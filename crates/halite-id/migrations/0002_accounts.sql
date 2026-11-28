-- People who sign in through Halite ID. Passwords are Argon2id hashes; TOTP secrets are
-- base32. A user without a password or TOTP secret still has to complete setup.
-- role: 'admin' manages Halite ID itself (users, groups, clients); 'member' only signs in.
-- What someone may do in each app comes from their groups, mapped by that app.
CREATE TABLE users (
    id              INTEGER PRIMARY KEY,
    login           TEXT NOT NULL UNIQUE,
    display_name    TEXT NOT NULL,
    email           TEXT NOT NULL UNIQUE COLLATE NOCASE,
    role            TEXT NOT NULL CHECK (role IN ('admin', 'member')),
    password_hash   TEXT,
    totp_secret     TEXT,
    totp_last_step  INTEGER,
    created_at      INTEGER NOT NULL,
    disabled_at     INTEGER
) STRICT;

-- One-time setup links (choose a password, pair two-factor), stored as SHA-256 hashes.
CREATE TABLE user_setups (
    token_hash  TEXT PRIMARY KEY NOT NULL,
    user_id     INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    used_at     INTEGER
) STRICT;

-- Sessions, stored as SHA-256 hashes of the cookie. 'password' sessions have passed the
-- password step and wait for the second factor; 'full' sessions are signed in.
CREATE TABLE sessions (
    token_hash    TEXT PRIMARY KEY NOT NULL,
    user_id       INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    stage         TEXT NOT NULL CHECK (stage IN ('password', 'full')),
    csrf          TEXT NOT NULL,
    created_at    INTEGER NOT NULL,
    last_seen_at  INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    address       TEXT,
    user_agent    TEXT
) STRICT;
CREATE INDEX sessions_by_user ON sessions (user_id);

-- Groups, sent to apps in the `groups` claim; each app maps them to its own roles.
CREATE TABLE groups (
    id           INTEGER PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    description  TEXT NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL
) STRICT;

CREATE TABLE group_members (
    group_id  INTEGER NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    user_id   INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    added_at  INTEGER NOT NULL,
    PRIMARY KEY (group_id, user_id)
) STRICT;
CREATE INDEX group_members_by_user ON group_members (user_id);
