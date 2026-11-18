// Command demo-seed (re)creates the App Store and Google Play review accounts
// (MAL-35): review@ with a populated mailbox, calendar and contacts, and
// review-delete@ for trying account deletion. Every run returns both to their
// initial state; mail is dated relative to now so the demo always looks fresh.
//
//	DEMO_PASSWORD=… DEMO_DELETE_PASSWORD=… demo-seed [-domain heromail.kz]
//	demo-seed -deliver            # one new letter to review@, with a push
//
// Both mailboxes may only send within their own domain. Passwords come from
// the environment and are never printed; deploy/review-demo.sh keeps them in
// secrets/review-demo.env. See docs/review-demo.md.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"log"
	"mime/quotedprintable"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"

	"github.com/rnm/heromail/backend/internal/account"
	"github.com/rnm/heromail/backend/internal/calendar"
	"github.com/rnm/heromail/backend/internal/inbound"
	"github.com/rnm/heromail/backend/internal/push"
)

const zone = "Asia/Almaty"

type demo struct {
	pool   *pgxpool.Pool
	mail   *inbound.Store
	domain string
	now    time.Time
}

type acct struct {
	local, name, slug string
	user, ws, box     string
}

func (a acct) address(domain string) string { return a.local + "@" + domain }

func main() {
	domain := flag.String("domain", "heromail.kz", "service domain hosting both mailboxes")
	deliver := flag.Bool("deliver", false, "only deliver one new letter to review@ (push check)")
	flag.Parse()
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, os.Getenv("DATABASE_URL"))
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	defer pool.Close()
	d := &demo{pool: pool, mail: inbound.NewStore(pool), domain: *domain, now: time.Now()}

	if *deliver {
		if err := d.deliverOne(ctx); err != nil {
			log.Fatal(err)
		}
		return
	}
	pass, delPass := os.Getenv("DEMO_PASSWORD"), os.Getenv("DEMO_DELETE_PASSWORD")
	if len(pass) < 12 || len(delPass) < 12 {
		log.Fatal("DEMO_PASSWORD and DEMO_DELETE_PASSWORD must be set (12+ characters)")
	}
	review := acct{local: "review", name: "App Review", slug: "review-demo"}
	del := acct{local: "review-delete", name: "Delete Test", slug: "review-delete"}
	for _, a := range []*acct{&review, &del} {
		p := pass
		if a == &del {
			p = delPass
		}
		if err := d.reset(ctx, a, p); err != nil {
			log.Fatalf("%s: %v", a.address(d.domain), err)
		}
	}
	if err := d.fill(ctx, review, del); err != nil {
		log.Fatalf("fill: %v", err)
	}
	if err := d.letter(ctx, del, welcomeDelete(d, review), 2*time.Hour, "people", true, false); err != nil {
		log.Fatalf("fill %s: %v", del.address(d.domain), err)
	}
	log.Printf("demo ready: %s and %s", review.address(d.domain), del.address(d.domain))
}

// reset drops the account's personal workspace (with its mailbox, mail,
// calendar and sent records) and personal data, then provisions it afresh.
// The user row is kept so the id stays stable; after an in-app deletion the
// old row is anonymised and a new one is created here.
func (d *demo) reset(ctx context.Context, a *acct, password string) error {
	address := a.address(d.domain)
	hash, err := bcrypt.GenerateFromPassword([]byte(password), account.BcryptCost)
	if err != nil {
		return err
	}
	tx, err := d.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var domainID string
	if err := tx.QueryRow(ctx, `SELECT id FROM domains WHERE domain=$1 AND verified_at IS NOT NULL`, d.domain).Scan(&domainID); err != nil {
		return fmt.Errorf("verified domain %s: %w", d.domain, err)
	}
	err = tx.QueryRow(ctx, `SELECT id FROM users WHERE email=lower($1) AND deleted_at IS NULL`, address).Scan(&a.user)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if err = tx.QueryRow(ctx, `INSERT INTO users(email,name) VALUES(lower($1),$2) RETURNING id`, address, a.name).Scan(&a.user); err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		// Refuse to touch a real person's account that happens to use the address.
		var foreign bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM workspace_members m JOIN workspaces w ON w.id=m.workspace_id
			WHERE m.user_id=$1 AND w.personal_owner_id IS DISTINCT FROM $1)`, a.user).Scan(&foreign); err != nil {
			return err
		}
		if foreign {
			return fmt.Errorf("user is a member of a non-demo workspace; not resetting")
		}
	}
	var taken bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mailboxes m LEFT JOIN workspaces w ON w.id=m.personal_workspace_id
		WHERE m.domain_id=$1 AND m.local_part=$2 AND w.personal_owner_id IS DISTINCT FROM $3)`, domainID, a.local, a.user).Scan(&taken); err != nil {
		return err
	}
	if taken {
		return fmt.Errorf("mailbox %s belongs to someone else", address)
	}
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM workspaces WHERE slug=$1 AND personal_owner_id IS DISTINCT FROM $2)`, a.slug, a.user).Scan(&taken); err != nil {
		return err
	}
	if taken {
		return fmt.Errorf("workspace slug %s is taken", a.slug)
	}

	for _, q := range []string{
		`DELETE FROM workspaces WHERE personal_owner_id = $1`,
		`DELETE FROM sessions WHERE user_id = $1`,
		`DELETE FROM identities WHERE user_id = $1`,
		`DELETE FROM user_tokens WHERE user_id = $1`,
		`DELETE FROM mailbox_assistant_keys WHERE user_id = $1`,
		`DELETE FROM oauth_grants WHERE user_id = $1`,
		`DELETE FROM oauth_codes WHERE user_id = $1`,
		`DELETE FROM mailbox_smtp_credentials WHERE issued_by = $1`,
		`DELETE FROM contacts WHERE user_id = $1`,
		`DELETE FROM mail_drafts WHERE user_id = $1`,
		`DELETE FROM mail_signatures WHERE user_id = $1`,
		`DELETE FROM signature_defaults WHERE user_id = $1`,
		`DELETE FROM user_signatures WHERE user_id = $1`,
		`DELETE FROM notification_settings WHERE user_id = $1`,
		`DELETE FROM mailbox_members WHERE user_id = $1`,
		`DELETE FROM workspace_members WHERE user_id = $1`,
		`UPDATE users SET email_verified_at = now(), must_change_password = false, updated_at = now() WHERE id = $1`,
	} {
		if _, err := tx.Exec(ctx, q, a.user); err != nil {
			return fmt.Errorf("reset: %w", err)
		}
	}
	if _, err = tx.Exec(ctx, `UPDATE users SET name=$2 WHERE id=$1`, a.user, a.name); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO identities(user_id,provider,subject,password_hash) VALUES($1,'password',lower($2),$3)`, a.user, address, string(hash)); err != nil {
		return err
	}
	if err = tx.QueryRow(ctx, `INSERT INTO workspaces(slug,name,personal_owner_id) VALUES($1,$2,$3) RETURNING id`, a.slug, a.name, a.user).Scan(&a.ws); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO workspace_members(workspace_id,user_id,role) VALUES($1,$2,'owner')`, a.ws, a.user); err != nil {
		return err
	}
	if err = tx.QueryRow(ctx, `INSERT INTO mailboxes(domain_id,local_part,name,personal_workspace_id,owner_user_id,internal_only_sending)
		VALUES($1,$2,$3,$4,$5,true) RETURNING id`, domainID, a.local, a.name, a.ws, a.user).Scan(&a.box); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// letter delivers raw as received mail ago before now, then fixes its tab,
// read and starred state so they do not depend on the classifier.
func (d *demo) letter(ctx context.Context, to acct, raw []byte, ago time.Duration, category string, read, starred bool) error {
	m, err := d.mail.Deliver(ctx, inbound.DeliverParams{MailboxID: to.box, EnvelopeTo: to.address(d.domain), Raw: raw})
	if err != nil {
		return err
	}
	at := d.now.Add(-ago)
	var readAt any
	if read {
		readAt = at.Add(10 * time.Minute)
	}
	_, err = d.pool.Exec(ctx, `UPDATE messages SET received_at=$2, read_at=$3, category=$4, category_reason='demo',
		imap_flags=CASE WHEN $5 THEN array_append(array_remove(imap_flags,'\Flagged'),'\Flagged') ELSE imap_flags END WHERE id=$1`,
		m.ID, at, readAt, category, starred)
	return err
}

func (d *demo) fill(ctx context.Context, a, del acct) error {
	me := a.address(d.domain)
	thread := "<q4-offsite-" + uuid.NewString()[:8] + "@example.com>"
	reply := "<reply-" + uuid.NewString()[:8] + "@" + d.domain + ">"
	type in struct {
		raw           []byte
		ago           time.Duration
		category      string
		read, starred bool
	}
	letters := []in{
		{msg(d, "Dana Sultanova <dana@example.com>", me, "Q4 offsite: venue and agenda", thread, "", nil,
			"Hi,\n\nI shortlisted two venues for the Q4 offsite: the lake house (40 people, from 3 December) and a city hotel with a conference hall.\n\nCould you check the agenda draft and tell me which option works better for the team?\n\nThanks,\nDana", nil), 50 * time.Hour, "people", true, false},
		{msg(d, "Dana Sultanova <dana@example.com>", me, "Re: Q4 offsite: venue and agenda", "<re2-"+uuid.NewString()[:8]+"@example.com>", reply, []string{thread, reply},
			"Great, the lake house it is. I'll book it today and send the invitation for the planning call.\n\n> Let's go with the lake house, the team voted for it.\n\nDana", nil), 3 * time.Hour, "people", false, false},
		{msg(d, "Arman Kassymov <arman@example.org>", me, "Service agreement draft for review", "", "", nil,
			"Hello,\n\nAttached are the service agreement draft and the signed cover page scan. Please review section 4 (payment terms) before Thursday.\n\nBest regards,\nArman Kassymov\nLegal, Example Org",
			[]attachment{{"Service-agreement-draft.pdf", "application/pdf", demoPDF()}, {"cover-page.png", "image/png", demoPNG()}}), 5 * time.Hour, "people", false, true},
		{msg(d, "Lena Ivanova <lena@example.net>", me, "Lunch on Friday?", "", "", nil,
			"Hi! A few of us are going to the new place across the street on Friday at 13:00. Want to join?\n\nLena", nil), 26 * time.Hour, "people", true, false},
		{msg(d, "Example Cloud Billing <no-reply@billing.example.net>", me, "Your invoice #2026-114 is ready", "", "", nil,
			"Your monthly invoice #2026-114 for 48,000 KZT is ready. It will be charged automatically on the 25th.\n\nThis is an automated message, please do not reply.", nil), 8 * time.Hour, "notifications", false, false},
		{msg(d, "Example Delivery <notifications@example.com>", me, "Your parcel is on its way", "", "", nil,
			"Parcel EX-4821 has left the sorting centre and will arrive tomorrow between 10:00 and 14:00.", nil), 30 * time.Hour, "notifications", true, false},
		{newsletter(d, me, "Product digest: 5 tips for a calmer inbox", 20*time.Hour), 20 * time.Hour, "newsletters", false, false},
		{newsletter(d, me, "Webinar: writing emails people actually read", 72*time.Hour), 72 * time.Hour, "newsletters", true, false},
	}
	for _, l := range letters {
		if err := d.letter(ctx, a, l.raw, l.ago, l.category, l.read, l.starred); err != nil {
			return err
		}
	}

	// Sent: our reply in the thread and a note to the second demo account.
	sent := []struct {
		to, subject, body, inReplyTo, refs, id string
		ago                                    time.Duration
	}{
		{"dana@example.com", "Re: Q4 offsite: venue and agenda", "Let's go with the lake house, the team voted for it.\n\n> Could you check the agenda draft and tell me which option works better for the team?", thread, thread, reply, 4 * time.Hour},
		{del.address(d.domain), "Welcome to Heromail", "Hi! This is a test message between the two demo accounts.", "", "", "<welcome-" + uuid.NewString()[:8] + "@" + d.domain + ">", 6 * time.Hour},
	}
	for _, s := range sent {
		at := d.now.Add(-s.ago)
		if _, err := d.pool.Exec(ctx, `INSERT INTO emails(workspace_id,from_addr,to_addrs,subject,text_body,status,provider_message_id,attempts,in_reply_to,reply_references,created_at,updated_at)
			VALUES($1,$2,$3,$4,$5,'sent',$6,1,$7,$8,$9,$9)`, a.ws, me, []string{s.to}, s.subject, s.body, s.id, s.inReplyTo, s.refs, at); err != nil {
			return fmt.Errorf("sent: %w", err)
		}
	}

	if _, err := d.pool.Exec(ctx, `INSERT INTO mail_drafts(id,workspace_id,user_id,data,updated_at) VALUES($1,$2,$3,$4,$5)`,
		uuid.NewString(), a.ws, a.user, map[string]any{
			"workspace": a.slug, "from": me, "to": "lena@example.net", "subject": "Friday lunch",
			"body": "Hi Lena,\n\nCount me in for Friday! ",
		}, d.now.Add(-time.Hour)); err != nil {
		return fmt.Errorf("draft: %w", err)
	}

	for _, c := range [][2]string{
		{"Dana Sultanova", "dana@example.com"}, {"Arman Kassymov", "arman@example.org"},
		{"Lena Ivanova", "lena@example.net"}, {"Delete Test", del.address(d.domain)},
	} {
		if _, err := d.pool.Exec(ctx, `INSERT INTO contacts(id,user_id,name,email) VALUES($1,$2,$3,$4)`, uuid.NewString(), a.user, c[0], c[1]); err != nil {
			return fmt.Errorf("contact: %w", err)
		}
	}

	var sig string
	if err := d.pool.QueryRow(ctx, `INSERT INTO user_signatures(user_id,name,html) VALUES($1,'Work',$2) RETURNING id`, a.user,
		`<p>Best regards,<br><b>App Review</b><br>Heromail demo account</p>`).Scan(&sig); err != nil {
		return fmt.Errorf("signature: %w", err)
	}
	if _, err := d.pool.Exec(ctx, `INSERT INTO signature_defaults(workspace_id,user_id,sender,new_signature_id,reply_signature_id) VALUES($1,$2,$3,$4,$4)`, a.ws, a.user, me, sig); err != nil {
		return fmt.Errorf("signature default: %w", err)
	}
	return d.events(ctx, a)
}

// events puts three meetings on the coming days in Almaty time.
func (d *demo) events(ctx context.Context, a acct) error {
	store := calendar.NewStore(d.pool)
	z := zone
	if _, err := store.Settings(ctx, a.ws, a.user, &z); err != nil {
		return fmt.Errorf("calendar settings: %w", err)
	}
	loc, err := time.LoadLocation(zone)
	if err != nil {
		return err
	}
	day := func(n, hour int) string {
		t := d.now.In(loc).AddDate(0, 0, n)
		return time.Date(t.Year(), t.Month(), t.Day(), hour, 0, 0, 0, loc).Format("2006-01-02T15:04")
	}
	me := a.address(d.domain)
	events := []calendar.Input{
		{Title: "Team stand-up", Description: "Daily sync: yesterday, today, blockers.", Location: "Google Meet", Start: day(1, 10), End: day(1, 11), ReminderMinutes: 10},
		{Title: "Q4 offsite planning call", Description: "Venue, agenda and budget for the offsite.", Location: "Meeting room 2", Start: day(2, 15), End: day(2, 16),
			Organizer: me, Attendees: []string{"dana@example.com", "arman@example.org"}, ReminderMinutes: 30},
		{Title: "Contract review with Legal", Description: "Section 4: payment terms.", Start: day(3, 12), End: day(3, 13)},
	}
	for _, in := range events {
		in.Timezone = zone
		e, err := store.Save(ctx, a.ws, a.user, "", in)
		if err != nil {
			return fmt.Errorf("event %q: %w", in.Title, err)
		}
		// Attendees are fictional: answer for them instead of mailing invitations.
		if len(in.Attendees) > 0 {
			if _, err := d.pool.Exec(ctx, `DELETE FROM calendar_jobs WHERE event_id=$1 AND kind='request'`, e.ID); err != nil {
				return err
			}
			if _, err := d.pool.Exec(ctx, `UPDATE calendar_attendees SET response=CASE WHEN email='dana@example.com' THEN 'accepted' ELSE 'tentative' END, responded_at=now() WHERE event_id=$1`, e.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// deliverOne stores a new letter for review@ and queues the new-mail push the
// way lmtpd does.
func (d *demo) deliverOne(ctx context.Context) error {
	address := "review@" + d.domain
	box, err := d.mail.MailboxByAddress(ctx, address)
	if err != nil {
		return fmt.Errorf("%s: %w (run the seed first)", address, err)
	}
	raw := msg(d, "Dana Sultanova <dana@example.com>", address, "New message "+d.now.Format("15:04"), "", "", nil,
		"This letter was delivered to test new-mail notifications.", nil)
	m, err := d.mail.Deliver(ctx, inbound.DeliverParams{MailboxID: box.ID, EnvelopeTo: address, Raw: raw})
	if err != nil {
		return err
	}
	if _, err = d.pool.Exec(ctx, `UPDATE messages SET category='people', category_reason='demo' WHERE id=$1`, m.ID); err != nil {
		return err
	}
	redis := os.Getenv("REDIS_ADDR")
	if redis == "" {
		log.Print("REDIS_ADDR is not set: delivered without a push")
		return nil
	}
	q := push.NewEnqueuer(redis)
	defer q.Close()
	if err := q.EnqueueNewMessage(ctx, m.ID); err != nil {
		return fmt.Errorf("queue push: %w", err)
	}
	log.Printf("delivered to %s, push queued", address)
	return nil
}

type attachment struct {
	name, contentType string
	data              []byte
}

func msg(d *demo, from, to, subject, id, inReplyTo string, refs []string, text string, files []attachment) []byte {
	if id == "" {
		id = "<" + uuid.NewString() + "@example.com>"
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: %s\r\nMIME-Version: 1.0\r\n",
		from, to, subject, d.now.Format(time.RFC1123Z), id)
	if inReplyTo != "" {
		fmt.Fprintf(&b, "In-Reply-To: %s\r\nReferences: %s\r\n", inReplyTo, strings.Join(refs, " "))
	}
	if len(files) == 0 {
		b.WriteString("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
		writeQP(&b, text)
		return b.Bytes()
	}
	const boundary = "demo-boundary-7f3a"
	fmt.Fprintf(&b, "Content-Type: multipart/mixed; boundary=%q\r\n\r\n--%s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", boundary, boundary)
	writeQP(&b, text)
	for _, f := range files {
		fmt.Fprintf(&b, "\r\n--%s\r\nContent-Type: %s; name=%q\r\nContent-Disposition: attachment; filename=%q\r\nContent-Transfer-Encoding: base64\r\n\r\n", boundary, f.contentType, f.name, f.name)
		enc := base64.StdEncoding.EncodeToString(f.data)
		for len(enc) > 76 {
			b.WriteString(enc[:76] + "\r\n")
			enc = enc[76:]
		}
		b.WriteString(enc + "\r\n")
	}
	fmt.Fprintf(&b, "--%s--\r\n", boundary)
	return b.Bytes()
}

func newsletter(d *demo, to, subject string, ago time.Duration) []byte {
	html := `<html><body style="font-family:sans-serif"><h2>` + subject + `</h2>
<p>Hello! Here is this week's selection from the Example Weekly team.</p>
<ol><li>Turn off notifications you never read.</li><li>Answer short emails right away.</li><li>Archive instead of deleting.</li></ol>
<p><a href="https://example.com">Read more</a></p><p style="color:#888;font-size:12px">You receive this because you subscribed at example.com.</p></body></html>`
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: Example Weekly <news@example.com>\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@example.com>\r\nMIME-Version: 1.0\r\n",
		to, subject, d.now.Add(-ago).Format(time.RFC1123Z), uuid.NewString())
	b.WriteString("List-Unsubscribe: <https://example.com/unsubscribe>\r\nPrecedence: bulk\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	writeQP(&b, html)
	return b.Bytes()
}

func writeQP(b *bytes.Buffer, s string) {
	w := quotedprintable.NewWriter(b)
	w.Write([]byte(strings.ReplaceAll(s, "\n", "\r\n")))
	w.Close()
	b.WriteString("\r\n")
}

func welcomeDelete(d *demo, from acct) []byte {
	return msg(d, from.name+" <"+from.address(d.domain)+">", "review-delete@"+d.domain, "Welcome to Heromail", "", "", nil,
		"This account exists to try account deletion: Menu → Settings → Delete account. It is recreated after the review.", nil)
}

// demoPNG is a small two-tone image so the attachment preview has something to show.
func demoPNG() []byte {
	img := image.NewRGBA(image.Rect(0, 0, 320, 200))
	for y := 0; y < 200; y++ {
		for x := 0; x < 320; x++ {
			c := color.RGBA{0x2f, 0x5b, 0xea, 0xff}
			if y > 140 {
				c = color.RGBA{0xf2, 0xf4, 0xf8, 0xff}
			}
			img.Set(x, y, c)
		}
	}
	var b bytes.Buffer
	png.Encode(&b, img)
	return b.Bytes()
}

// demoPDF is a one-page PDF with a line of text, built by hand with a valid xref.
func demoPDF() []byte {
	text := "BT /F1 18 Tf 72 720 Td (Service agreement - DRAFT) Tj 0 -32 Td /F1 12 Tf (Demo document for Heromail review. Not a real contract.) Tj ET"
	objs := []string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(text), text),
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
	}
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objs))
	for i, o := range objs {
		offsets[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, o := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref)
	return b.Bytes()
}
