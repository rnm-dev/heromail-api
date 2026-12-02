-- Owner-controlled deactivation of company-provisioned accounts. A disabled
-- account cannot sign in, keeps no live sessions and loses IMAP, SMTP and
-- assistant access; its mailbox and mail stay intact. See docs/workspaces.md.
ALTER TABLE users ADD COLUMN disabled_at timestamptz;
