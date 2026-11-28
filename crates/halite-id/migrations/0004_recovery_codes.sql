-- One-time recovery codes, for signing in when the authenticator is lost. Stored as
-- SHA-256 hashes (each code has about 59 random bits, so a slow hash adds nothing).
CREATE TABLE recovery_codes (
    user_id     INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    code_hash   TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    used_at     INTEGER,
    PRIMARY KEY (user_id, code_hash)
) STRICT;
