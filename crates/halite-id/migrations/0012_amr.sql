-- How each sign-in was made (RFC 8176 authentication method references, space-separated),
-- carried from the session to authorization codes and refresh tokens into the ID token's
-- `amr` claim, so apps can require a second factor (E5-S4). Older rows have none.
ALTER TABLE sessions ADD COLUMN amr TEXT NOT NULL DEFAULT '';
ALTER TABLE auth_codes ADD COLUMN amr TEXT NOT NULL DEFAULT '';
ALTER TABLE refresh_tokens ADD COLUMN amr TEXT NOT NULL DEFAULT '';
