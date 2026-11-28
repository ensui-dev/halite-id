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
