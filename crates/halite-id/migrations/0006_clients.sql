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
