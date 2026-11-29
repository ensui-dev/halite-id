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
