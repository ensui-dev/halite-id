-- Where an app lists the phones that can act for a person (device keys, suite D40), e.g.
-- Halite CI/CD's "Phones that can deploy". After a password or authenticator change,
-- Halite ID links there, since device keys survive the change. '' means none (the
-- one-time SQLite import fills columns it lacks only from their default).
ALTER TABLE clients ADD COLUMN device_keys_url TEXT NOT NULL DEFAULT '';
-- What those phones can do, as a verb: the link reads "Review phones that can <verb>"
-- ('' = "Review phones in <name>").
ALTER TABLE clients ADD COLUMN device_keys_verb TEXT NOT NULL DEFAULT '';
