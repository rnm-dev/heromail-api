-- A mailbox that may only write to addresses on its own domain: the App Store
-- and Google Play review accounts (MAL-35), so a reviewer cannot mail outside.
-- See docs/review-demo.md.
ALTER TABLE mailboxes ADD COLUMN internal_only_sending boolean NOT NULL DEFAULT false;
