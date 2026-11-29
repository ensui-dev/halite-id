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
