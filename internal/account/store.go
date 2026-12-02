package account

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound          = errors.New("not found")
	ErrEmailTaken        = errors.New("email already registered")
	ErrSubjectLinked     = errors.New("identity already linked to another user")
	ErrAddressTaken      = errors.New("mailbox address already exists")
	ErrDomainInvalid     = errors.New("domain is missing or unverified")
	ErrNotCompanyAccount = errors.New("account is not a company-managed password account")
)

const uniqueViolation = "23505"

// Store is the only thing in this package that talks to Postgres.
type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// userColumns is for single-table queries; userColumnsQualified is for joins,
// where a bare `id` is ambiguous because identities and sessions have one too.
const (
	userColumns          = ` id, email, name, email_verified_at, created_at, updated_at, must_change_password`
	userColumnsQualified = ` u.id, u.email, u.name, u.email_verified_at, u.created_at, u.updated_at, u.must_change_password`
)

func scanUser(row pgx.Row) (*User, error) {
	var u User
	err := row.Scan(&u.ID, &u.Email, &u.Name, &u.EmailVerifiedAt, &u.CreatedAt, &u.UpdatedAt, &u.MustChangePassword)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// CreateWithPassword inserts the user and their password identity together: a
// user with no way to sign in would be unreachable state.
func (s *Store) CreateWithPassword(ctx context.Context, email, name string, passwordHash []byte) (*User, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	user, err := scanUser(tx.QueryRow(ctx,
		`INSERT INTO users (email, name) VALUES ($1, $2) RETURNING`+userColumns, email, name))
	if err != nil {
		if isUnique(err) {
			return nil, ErrEmailTaken
		}
		return nil, fmt.Errorf("insert user: %w", err)
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO identities (user_id, provider, subject, password_hash)
		VALUES ($1, 'password', lower($2), $3)`,
		user.ID, email, string(passwordHash))
	if err != nil {
		if isUnique(err) {
			return nil, ErrEmailTaken
		}
		return nil, fmt.Errorf("insert password identity: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return user, nil
}

// ProvisionWorkspaceUser atomically creates the account, restricted initial
// credential, workspace membership and private mailbox. Atomicity matters: a
// failed mailbox insert must not strand an account whose password was shown to
// nobody.
func (s *Store) ProvisionWorkspaceUser(ctx context.Context, workspaceID, email, name, localPart, domain string, passwordHash []byte) (*User, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var domainID string
	if err = tx.QueryRow(ctx, `SELECT id FROM domains WHERE workspace_id=$1 AND domain=lower($2) AND verified_at IS NOT NULL`, workspaceID, domain).Scan(&domainID); errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrDomainInvalid
	} else if err != nil {
		return nil, err
	}

	user, err := scanUser(tx.QueryRow(ctx, `INSERT INTO users (email,name,must_change_password) VALUES (lower($1),$2,true) RETURNING`+userColumns, email, name))
	if err != nil {
		if isUnique(err) {
			return nil, ErrEmailTaken
		}
		return nil, fmt.Errorf("insert provisioned user: %w", err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO identities(user_id,provider,subject,password_hash) VALUES($1,'password',lower($2),$3)`, user.ID, email, string(passwordHash)); err != nil {
		if isUnique(err) {
			return nil, ErrEmailTaken
		}
		return nil, fmt.Errorf("insert provisioned identity: %w", err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO workspace_members(workspace_id,user_id,role) VALUES($1,$2,'member')`, workspaceID, user.ID); err != nil {
		return nil, fmt.Errorf("insert provisioned membership: %w", err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mailboxes(domain_id,local_part,name,owner_user_id) VALUES($1,lower($2),nullif($3,''),$4)`, domainID, localPart, name, user.ID); err != nil {
		if isUnique(err) {
			return nil, ErrAddressTaken
		}
		return nil, fmt.Errorf("insert provisioned mailbox: %w", err)
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return user, nil
}

// ReissueTemporaryPassword replaces a member's password with an
// owner-issued one and restricts the account until the employee picks their
// own. Only non-owner members whose address is under one of the workspace's
// verified domains qualify: the owner controls that address, but not a
// personal account that merely joined the workspace.
func (s *Store) ReissueTemporaryPassword(ctx context.Context, workspaceID, userID string, passwordHash []byte) (*User, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	user, err := scanUser(tx.QueryRow(ctx, `SELECT`+userColumns+` FROM users WHERE id=$1 FOR UPDATE`, userID))
	if err != nil {
		return nil, err
	}
	var role string
	var companyAddress bool
	err = tx.QueryRow(ctx, `
		SELECT m.role, EXISTS (SELECT 1 FROM domains d WHERE d.workspace_id=m.workspace_id AND d.verified_at IS NOT NULL AND d.domain=split_part($2,'@',2))
		FROM workspace_members m WHERE m.workspace_id=$1 AND m.user_id=$3`, workspaceID, user.Email, userID).Scan(&role, &companyAddress)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	if role == "owner" || !companyAddress {
		return nil, ErrNotCompanyAccount
	}
	tag, err := tx.Exec(ctx, `UPDATE identities SET password_hash=$2 WHERE user_id=$1 AND provider='password'`, userID, string(passwordHash))
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotCompanyAccount
	}
	if _, err = tx.Exec(ctx, `UPDATE users SET must_change_password=true WHERE id=$1`, userID); err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, `UPDATE sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, userID); err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, `DELETE FROM user_tokens WHERE user_id=$1 AND purpose=$2 AND consumed_at IS NULL`, userID, PurposePasswordReset); err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	user.MustChangePassword = true
	return user, nil
}

// MemberUpdate is an owner's edit of a workspace member; nil fields are kept.
type MemberUpdate struct {
	Role, Name *string
	Disabled   *bool
}

// UpdateWorkspaceMember applies an owner's edit to a non-owner member. Name
// and deactivation change the global account, so they are limited to company
// accounts: password accounts under one of the workspace's verified domains.
// Deactivation revokes every session and pending reset token.
func (s *Store) UpdateWorkspaceMember(ctx context.Context, workspaceID, userID string, u MemberUpdate) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var role string
	var company bool
	err = tx.QueryRow(ctx, `
		SELECT m.role,
		  EXISTS (SELECT 1 FROM identities i WHERE i.user_id=m.user_id AND i.provider='password')
		  AND EXISTS (SELECT 1 FROM domains d WHERE d.workspace_id=m.workspace_id AND d.verified_at IS NOT NULL AND d.domain=split_part(us.email,'@',2))
		FROM workspace_members m JOIN users us ON us.id=m.user_id
		WHERE m.workspace_id=$1 AND m.user_id=$2 FOR UPDATE OF us`, workspaceID, userID).Scan(&role, &company)
	if errors.Is(err, pgx.ErrNoRows) || role == "owner" {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if (u.Name != nil || u.Disabled != nil) && !company {
		return ErrNotCompanyAccount
	}
	if u.Role != nil {
		if _, err = tx.Exec(ctx, `UPDATE workspace_members SET role=$3 WHERE workspace_id=$1 AND user_id=$2`, workspaceID, userID, *u.Role); err != nil {
			return err
		}
	}
	if u.Name != nil {
		if _, err = tx.Exec(ctx, `UPDATE users SET name=$2, updated_at=now() WHERE id=$1`, userID, *u.Name); err != nil {
			return err
		}
	}
	if u.Disabled != nil {
		if *u.Disabled {
			if _, err = tx.Exec(ctx, `UPDATE users SET disabled_at=coalesce(disabled_at, now()), updated_at=now() WHERE id=$1`, userID); err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `UPDATE sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, userID); err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `DELETE FROM user_tokens WHERE user_id=$1 AND consumed_at IS NULL`, userID); err != nil {
				return err
			}
		} else if _, err = tx.Exec(ctx, `UPDATE users SET disabled_at=NULL, updated_at=now() WHERE id=$1`, userID); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// PasswordIdentity returns the user and stored hash for an email address.
func (s *Store) PasswordIdentity(ctx context.Context, email string) (*User, []byte, error) {
	var u User
	var hash string
	err := s.pool.QueryRow(ctx, `
		SELECT u.id, u.email, u.name, u.email_verified_at, u.created_at, u.updated_at, u.must_change_password,
		       i.password_hash
		FROM identities i JOIN users u ON u.id = i.user_id
		WHERE i.provider = 'password' AND i.subject = lower($1) AND u.disabled_at IS NULL`, email,
	).Scan(&u.ID, &u.Email, &u.Name, &u.EmailVerifiedAt, &u.CreatedAt, &u.UpdatedAt, &u.MustChangePassword, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	return &u, []byte(hash), nil
}

// UserByExternalIdentity finds the user behind a provider subject.
func (s *Store) UserByExternalIdentity(ctx context.Context, provider Provider, subject string) (*User, error) {
	return scanUser(s.pool.QueryRow(ctx, `
		SELECT`+userColumnsQualified+`
		FROM users u JOIN identities i ON i.user_id = u.id
		WHERE i.provider = $1 AND i.subject = $2`, provider, subject))
}

func (s *Store) UserByID(ctx context.Context, id string) (*User, error) {
	return scanUser(s.pool.QueryRow(ctx, `SELECT`+userColumns+` FROM users WHERE id = $1`, id))
}

func (s *Store) UserByEmail(ctx context.Context, email string) (*User, error) {
	return scanUser(s.pool.QueryRow(ctx, `SELECT`+userColumns+` FROM users WHERE email = $1`, email))
}

// LinkIdentity attaches an external identity to an existing user.
func (s *Store) LinkIdentity(ctx context.Context, userID string, ext ExternalIdentity) error {
	metadata := ext.Metadata
	if len(metadata) == 0 {
		metadata = json.RawMessage("null")
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO identities (user_id, provider, subject, metadata, last_login_at)
		VALUES ($1, $2, $3, $4, now())`,
		userID, ext.Provider, ext.Subject, metadata)
	if isUnique(err) {
		return ErrSubjectLinked
	}
	return err
}

// CreateUserWithIdentity creates a user straight from an SSO assertion, with no
// password. This is the path a first Google or Entra sign-in takes.
func (s *Store) CreateUserWithIdentity(ctx context.Context, ext ExternalIdentity) (*User, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var verifiedAt any
	if ext.EmailVerified {
		verifiedAt = time.Now()
	}

	user, err := scanUser(tx.QueryRow(ctx,
		`INSERT INTO users (email, name, email_verified_at) VALUES ($1, $2, $3) RETURNING`+userColumns,
		ext.Email, ext.Name, verifiedAt))
	if err != nil {
		if isUnique(err) {
			return nil, ErrEmailTaken
		}
		return nil, err
	}

	metadata := ext.Metadata
	if len(metadata) == 0 {
		metadata = json.RawMessage("null")
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO identities (user_id, provider, subject, metadata, last_login_at)
		VALUES ($1, $2, $3, $4, now())`,
		user.ID, ext.Provider, ext.Subject, metadata); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return user, nil
}

func (s *Store) TouchIdentityLogin(ctx context.Context, provider Provider, subject string) {
	s.pool.Exec(ctx,
		`UPDATE identities SET last_login_at = now() WHERE provider = $1 AND subject = $2`,
		provider, subject)
}

// UpdatePassword replaces the hash on the user's password identity.
//
// It never creates one: an account that signs in only through SSO has no
// password, and letting a reset link mint one would quietly add a second way
// into an account the customer deliberately keeps behind their IdP.
func (s *Store) UpdatePassword(ctx context.Context, userID string, hash []byte) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, userID); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE identities SET password_hash=$2 WHERE user_id=$1 AND provider='password'`, userID, string(hash))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if _, err = tx.Exec(ctx, `UPDATE users SET must_change_password=false WHERE id=$1`, userID); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, userID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// HasPasswordIdentity reports whether the user can sign in with a password.
func (s *Store) HasPasswordIdentity(ctx context.Context, userID string) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM identities WHERE user_id = $1 AND provider = 'password')`,
		userID).Scan(&exists)
	return exists, err
}

// RevokeAllSessions ends every signed-in browser for a user.
func (s *Store) RevokeAllSessions(ctx context.Context, userID string) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`,
		userID)
	return err
}

// MarkEmailVerified is idempotent: verifying twice is not an error.
func (s *Store) MarkEmailVerified(ctx context.Context, userID string) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE users SET email_verified_at = coalesce(email_verified_at, now()) WHERE id = $1`,
		userID)
	return err
}

// ---------------------------------------------------------------- tokens

// IssueToken replaces any live token for this purpose with a new one, so an
// old link stops working the moment a new one is sent.
func (s *Store) IssueToken(ctx context.Context, userID string, purpose TokenPurpose, hash []byte, ttl time.Duration) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx,
		`DELETE FROM user_tokens WHERE user_id = $1 AND purpose = $2 AND consumed_at IS NULL`,
		userID, purpose); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO user_tokens (user_id, purpose, token_hash, expires_at)
		VALUES ($1, $2, $3, now() + $4::interval)`,
		userID, purpose, hash, ttl.String()); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ConsumeToken atomically marks a live token used and returns its user. The
// single UPDATE is what makes a token single-use even under concurrent clicks.
func (s *Store) ConsumeToken(ctx context.Context, purpose TokenPurpose, hash []byte) (string, error) {
	var userID string
	err := s.pool.QueryRow(ctx, `
		UPDATE user_tokens SET consumed_at = now()
		WHERE token_hash = $1 AND purpose = $2
		  AND consumed_at IS NULL AND expires_at > now()
		RETURNING user_id`, hash, purpose).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return userID, err
}

// OTPResult says how a code attempt ended. The caller needs the distinction to
// tell the user how many tries are left without leaking whether the code was
// close, and to report a lockout as a lockout rather than a wrong code.
type OTPResult struct {
	OK          bool
	Remaining   int
	LockedUntil *time.Time
}

// ConsumeOTP checks a code and counts the attempt, in one transaction.
//
// It is deliberately not a lookup by digest, the way link tokens work: a wrong
// guess produces a digest that matches nothing, and a guess that finds no row
// cannot be counted. So the live row is located by (user, purpose), locked, and
// the digest compared in memory.
//
// SELECT ... FOR UPDATE is what makes the cap real. Without it, seven parallel
// requests all read attempts=0, all decide they are within budget, and the
// counter records one failure instead of seven.
func (s *Store) ConsumeOTP(
	ctx context.Context, userID string, purpose TokenPurpose, hash []byte, maxAttempts int, lockFor time.Duration,
) (OTPResult, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return OTPResult{}, err
	}
	defer tx.Rollback(ctx)

	var (
		id          string
		stored      []byte
		attempts    int
		lockedUntil *time.Time
		expired     bool
	)
	err = tx.QueryRow(ctx, `
		SELECT id, token_hash, attempts, locked_until, expires_at <= now()
		FROM user_tokens
		WHERE user_id = $1 AND purpose = $2 AND consumed_at IS NULL
		FOR UPDATE`, userID, purpose).Scan(&id, &stored, &attempts, &lockedUntil, &expired)
	if errors.Is(err, pgx.ErrNoRows) {
		return OTPResult{}, ErrNotFound
	}
	if err != nil {
		return OTPResult{}, err
	}

	now := time.Now()
	if lockedUntil != nil && lockedUntil.After(now) {
		// Locked: a correct code is refused too. Otherwise the lock would tell
		// an attacker precisely when they had guessed right.
		return OTPResult{LockedUntil: lockedUntil}, nil
	}
	if lockedUntil != nil {
		// The lock has passed. Give a fresh budget rather than leaving the
		// counter at the cap, where a single wrong guess re-locks instantly.
		attempts = 0
	}
	if expired {
		return OTPResult{}, ErrNotFound
	}

	// Constant time: a byte-by-byte comparison that returns early leaks how
	// much of the digest matched through timing.
	if subtle.ConstantTimeCompare(stored, hash) == 1 {
		if _, err := tx.Exec(ctx,
			`UPDATE user_tokens SET consumed_at = now() WHERE id = $1`, id); err != nil {
			return OTPResult{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return OTPResult{}, err
		}
		return OTPResult{OK: true}, nil
	}

	attempts++
	var lock *time.Time
	if attempts >= maxAttempts {
		until := now.Add(lockFor)
		lock = &until
	}
	if _, err := tx.Exec(ctx,
		`UPDATE user_tokens SET attempts = $2, locked_until = $3 WHERE id = $1`,
		id, attempts, lock); err != nil {
		return OTPResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return OTPResult{}, err
	}

	remaining := maxAttempts - attempts
	if remaining < 0 {
		remaining = 0
	}
	return OTPResult{Remaining: remaining, LockedUntil: lock}, nil
}

// ---------------------------------------------------------------- sessions

// sessionAuth is what the middleware needs to know about a bearer token.
type sessionAuth struct {
	User      *User
	SessionID string
	LastSeen  *time.Time
}

// UserBySessionToken resolves a live session to its user. Expired and revoked
// sessions are ErrNotFound; a live mobile session whose short access token has
// run out is ErrAccessExpired, so the app refreshes instead of signing out.
func (s *Store) UserBySessionToken(ctx context.Context, hash []byte) (*sessionAuth, error) {
	var u User
	var a sessionAuth
	var accessExpires *time.Time
	err := s.pool.QueryRow(ctx, `
		SELECT u.id, u.email, u.name, u.email_verified_at, u.created_at, u.updated_at, u.must_change_password,
		       s.id, s.last_seen_at, s.access_expires_at
		FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > now() AND u.disabled_at IS NULL`, hash,
	).Scan(&u.ID, &u.Email, &u.Name, &u.EmailVerifiedAt, &u.CreatedAt, &u.UpdatedAt, &u.MustChangePassword,
		&a.SessionID, &a.LastSeen, &accessExpires)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if accessExpires != nil && !accessExpires.After(time.Now()) {
		return nil, ErrAccessExpired
	}
	a.User = &u
	return &a, nil
}

// TouchSession stamps last_seen_at and, for app sessions, the version the
// app reported in X-App-Version (so the devices list shows what is installed).
func (s *Store) TouchSession(ctx context.Context, sessionID, appVersion string) error {
	_, err := s.pool.Exec(ctx, `UPDATE sessions SET last_seen_at = now(),
		app_version = CASE WHEN client <> 'web' AND nullif($2, '') IS NOT NULL THEN left($2, 50) ELSE app_version END
		WHERE id = $1`, sessionID, strings.TrimSpace(appVersion))
	return err
}

func (s *Store) RevokeSession(ctx context.Context, hash []byte) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE sessions SET revoked_at = now() WHERE token_hash = $1 AND revoked_at IS NULL`, hash)
	return err
}

func isUnique(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == uniqueViolation
}
