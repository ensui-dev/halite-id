-- The owner (decided 2026-11-29): one admin above the others. Only the owner makes or
-- demotes admins, and disables or resets them; admins manage ordinary users. Exactly one
-- owner once there's an admin; ownership moves only by the owner's own action or on the
-- server's command line. The oldest active admin becomes the owner.
ALTER TABLE users ADD COLUMN is_owner INTEGER NOT NULL DEFAULT 0;
CREATE UNIQUE INDEX users_one_owner ON users (is_owner) WHERE is_owner = 1;
UPDATE users SET is_owner = 1
WHERE id = (SELECT id FROM users WHERE role = 'admin' AND disabled_at IS NULL ORDER BY created_at, id LIMIT 1);
