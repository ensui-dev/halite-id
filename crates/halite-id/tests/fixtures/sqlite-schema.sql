-- The SQLite schema Halite ID had before PostgreSQL (migrations 0001-0013 up to v0.2.0),
-- for testing migrate-from-sqlite.
-- Key-value settings of this installation (created_at, ...).
CREATE TABLE settings (
    key   TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL
) STRICT;

INSERT INTO settings (key, value) VALUES ('created_at', strftime('%Y-%m-%dT%H:%M:%SZ', 'now'));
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
-- Security-relevant events, append-only: the triggers refuse every UPDATE and DELETE,
-- so nothing recorded can be changed or removed through the application or SQL.
CREATE TABLE audit_log (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    at       INTEGER NOT NULL,
    actor    TEXT NOT NULL,
    action   TEXT NOT NULL,
    target   TEXT,
    outcome  TEXT NOT NULL CHECK (outcome IN ('ok', 'denied', 'failed')),
    address  TEXT,
    detail   TEXT
) STRICT;
CREATE INDEX audit_by_time ON audit_log (at);

CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'the audit log is append-only');
END;

CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'the audit log is append-only');
END;
-- One-time recovery codes, for signing in when the authenticator is lost. Stored as
-- SHA-256 hashes (each code has about 59 random bits, so a slow hash adds nothing).
CREATE TABLE recovery_codes (
    user_id     INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash   TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    used_at     INTEGER,
    PRIMARY KEY (user_id, code_hash)
) STRICT;
-- Keys that sign ID tokens (ES256). The private key (PKCS#8) is sealed with the data
-- directory's secret.key. One key is active; retired keys stay published in the JWKS
-- until tokens they signed can no longer be valid, then they're removed.
CREATE TABLE signing_keys (
    kid          TEXT PRIMARY KEY NOT NULL,
    private_key  BLOB NOT NULL,
    public_key   BLOB NOT NULL,
    created_at   INTEGER NOT NULL,
    retired_at   INTEGER
) STRICT;
-- Apps that sign people in through Halite ID (OpenID Connect clients).
--   confidential: a server-side app with a secret (stored as SHA-256; it has 256 random bits)
--   public: an app that can't keep a secret (the mobile app); must use PKCE
-- redirect_uris: a JSON array; authorization requests must match one exactly.
-- first_party: a Halite app or the owner's own; people aren't asked to consent.
CREATE TABLE clients (
    client_id      TEXT PRIMARY KEY NOT NULL,
    name           TEXT NOT NULL,
    kind           TEXT NOT NULL CHECK (kind IN ('confidential', 'public')),
    secret_hash    TEXT,
    redirect_uris  TEXT NOT NULL,
    first_party    INTEGER NOT NULL DEFAULT 0,
    created_at     INTEGER NOT NULL,
    disabled_at    INTEGER,
    CHECK ((kind = 'confidential') = (secret_hash IS NOT NULL))
) STRICT;
-- One-time authorization codes (stored as SHA-256), valid 60 seconds, bound to the client,
-- the redirect URI, the PKCE challenge and the person who signed in.
CREATE TABLE auth_codes (
    code_hash       TEXT PRIMARY KEY NOT NULL,
    client_id       TEXT NOT NULL REFERENCES clients (client_id) ON DELETE CASCADE,
    user_id         INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    redirect_uri    TEXT NOT NULL,
    scope           TEXT NOT NULL,
    nonce           TEXT,
    code_challenge  TEXT,
    auth_time       INTEGER NOT NULL,
    created_at      INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL,
    used_at         INTEGER
) STRICT;

-- What people agreed to share with third-party apps (first-party apps don't ask).
CREATE TABLE consents (
    user_id     INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client_id   TEXT NOT NULL REFERENCES clients (client_id) ON DELETE CASCADE,
    scope       TEXT NOT NULL,
    granted_at  INTEGER NOT NULL,
    PRIMARY KEY (user_id, client_id)
) STRICT;
-- Access tokens (opaque, for /userinfo) and refresh tokens, stored as SHA-256 hashes.
-- Tokens from one authorization share a family (the code's hash): reusing a code or an
-- already-used refresh token revokes the whole family.
CREATE TABLE access_tokens (
    token_hash  TEXT PRIMARY KEY NOT NULL,
    family      TEXT NOT NULL,
    client_id   TEXT NOT NULL REFERENCES clients (client_id) ON DELETE CASCADE,
    user_id     INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    scope       TEXT NOT NULL,
    expires_at  INTEGER NOT NULL,
    revoked_at  INTEGER
) STRICT;
CREATE INDEX access_tokens_by_family ON access_tokens (family);

CREATE TABLE refresh_tokens (
    token_hash  TEXT PRIMARY KEY NOT NULL,
    family      TEXT NOT NULL,
    client_id   TEXT NOT NULL REFERENCES clients (client_id) ON DELETE CASCADE,
    user_id     INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    scope       TEXT NOT NULL,
    auth_time   INTEGER NOT NULL,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    used_at     INTEGER,
    revoked_at  INTEGER
) STRICT;
CREATE INDEX refresh_tokens_by_family ON refresh_tokens (family);
-- Whether a user's email address is vouched for. Addresses entered by an admin are;
-- an address a user sets themselves isn't (Halite ID can't send a verification link
-- yet), so apps that link accounts by verified email can't be tricked by a self-chosen
-- address. Sent to apps as the email_verified claim.
ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 1;
-- Passkeys and security keys (WebAuthn credentials), a second factor at sign-in.
CREATE TABLE passkeys (
    id             INTEGER PRIMARY KEY,
    user_id        INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    credential_id  BLOB NOT NULL UNIQUE,
    alg            INTEGER NOT NULL,
    public_key     BLOB NOT NULL,
    sign_count     INTEGER NOT NULL DEFAULT 0,
    name           TEXT NOT NULL,
    created_at     INTEGER NOT NULL,
    last_used_at   INTEGER
) STRICT;
CREATE INDEX passkeys_by_user ON passkeys (user_id);

-- The challenge of a WebAuthn ceremony in progress, bound to the session that asked
-- (stored by the session token's hash), valid 5 minutes, used once.
CREATE TABLE webauthn_challenges (
    session_hash  TEXT NOT NULL,
    purpose       TEXT NOT NULL CHECK (purpose IN ('register', 'signin')),
    challenge     BLOB NOT NULL,
    expires_at    INTEGER NOT NULL,
    PRIMARY KEY (session_hash, purpose)
) STRICT;
-- Who may use which app (E5-S1). An app (OIDC client) may declare roles; each role is
-- granted by membership of one or more groups, and either applies at once ('auto', the
-- default) or needs an administrator's approval per person ('admin'). An app that declares
-- no roles is open to every signed-in user.
CREATE TABLE app_roles (
    client_id   TEXT NOT NULL REFERENCES clients (client_id) ON DELETE CASCADE,
    role        TEXT NOT NULL,
    approval    TEXT NOT NULL DEFAULT 'auto' CHECK (approval IN ('auto', 'admin')),
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (client_id, role)
) STRICT;

CREATE TABLE app_role_groups (
    client_id  TEXT NOT NULL,
    role       TEXT NOT NULL,
    group_id   INTEGER NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    PRIMARY KEY (client_id, role, group_id),
    FOREIGN KEY (client_id, role) REFERENCES app_roles (client_id, role) ON DELETE CASCADE
) STRICT;

-- Requests and decisions for roles that need approval. Approval is a gate on top of the
-- groups: a person who leaves every granting group loses the role even if approved.
CREATE TABLE app_access (
    user_id       INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client_id     TEXT NOT NULL,
    role          TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied')),
    requested_at  INTEGER NOT NULL,
    decided_at    INTEGER,
    decided_by    TEXT,
    PRIMARY KEY (user_id, client_id, role),
    FOREIGN KEY (client_id, role) REFERENCES app_roles (client_id, role) ON DELETE CASCADE
) STRICT;
CREATE INDEX app_access_pending ON app_access (status) WHERE status = 'pending';
-- How each sign-in was made (RFC 8176 authentication method references, space-separated),
-- carried from the session to authorization codes and refresh tokens into the ID token's
-- `amr` claim, so apps can require a second factor (E5-S4). Older rows have none.
ALTER TABLE sessions ADD COLUMN amr TEXT NOT NULL DEFAULT '';
ALTER TABLE auth_codes ADD COLUMN amr TEXT NOT NULL DEFAULT '';
ALTER TABLE refresh_tokens ADD COLUMN amr TEXT NOT NULL DEFAULT '';
-- The owner (decided 2026-11-29): one admin above the others. Only the owner makes or
-- demotes admins, and disables or resets them; admins manage ordinary users. Exactly one
-- owner once there's an admin; ownership moves only by the owner's own action or on the
-- server's command line. The oldest active admin becomes the owner.
ALTER TABLE users ADD COLUMN is_owner INTEGER NOT NULL DEFAULT 0;
CREATE UNIQUE INDEX users_one_owner ON users (is_owner) WHERE is_owner = 1;
UPDATE users SET is_owner = 1
WHERE id = (SELECT id FROM users WHERE role = 'admin' AND disabled_at IS NULL ORDER BY created_at, id LIMIT 1);
