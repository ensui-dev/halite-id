-- Access tokens for an API (RFC 8707 resource indicators, RFC 9068 JWT access tokens).
-- An API is a registered client whose `resource` names it (e.g. Halite CI/CD's public
-- URL). A first-party app may ask for a token for it; the authorization code and the
-- refresh tokens remember which one. '' means none: the old SQLite schema has no such
-- column, and the one-time import fills columns it lacks only from their default.
ALTER TABLE clients ADD COLUMN resource TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX clients_by_resource ON clients (resource) WHERE resource <> '';
ALTER TABLE auth_codes ADD COLUMN resource TEXT NOT NULL DEFAULT '';
ALTER TABLE refresh_tokens ADD COLUMN resource TEXT NOT NULL DEFAULT '';
