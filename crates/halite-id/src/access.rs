//! Who may use which app (E5-S1): app roles granted by groups, with optional approval by
//! an administrator, and the decision made at each sign-in to an app.
//!
//! An app (OIDC client) that declares no roles is open to every signed-in user, and its
//! tokens carry no `roles` claim. Once it declares roles, a person gets the roles whose
//! groups they're in; an `auto` role applies at once, an `admin` role only after an
//! administrator approved that person for it. Approval is a gate on top of the groups:
//! leaving every granting group removes the role even if it was approved.

use sqlx::PgPool;

use crate::accounts::unix_now;

/// Longest role name.
pub const MAX_ROLE: usize = 32;

/// Whether a role applies at once or needs an administrator's approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Approval {
    /// Applies as soon as the person is in a granting group (the default).
    Auto,
    /// Needs an administrator to approve each person once.
    Admin,
}

impl Approval {
    /// The stored and displayed name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Admin => "admin",
        }
    }

    /// Parses `auto` or `admin`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "auto" => Some(Self::Auto),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }
}

/// Something went wrong managing app access.
#[derive(Debug, thiserror::Error)]
pub enum AccessError {
    /// The role name isn't usable.
    #[error("role names are 1–{MAX_ROLE} lowercase letters, digits or dashes")]
    BadRole,
    /// No such app.
    #[error("there's no app (client) {0}")]
    NoApp(String),
    /// No such group.
    #[error("there's no group {0}")]
    NoGroup(String),
    /// No such role.
    #[error("app {0} has no role {1}")]
    NoRole(String, String),
    /// No such person.
    #[error("there's no user {0}")]
    NoUser(String),
    /// The role doesn't need approval, or the person has no request for it.
    #[error("{0} has no request for {1}'s role {2} (only roles that need approval have requests)")]
    NoRequest(String, String, String),
    /// A database error.
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

fn now() -> i64 {
    i64::try_from(unix_now()).unwrap_or(i64::MAX)
}

fn valid_role(role: &str) -> bool {
    !role.is_empty()
        && role.len() <= MAX_ROLE
        && role.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !role.starts_with('-')
}

/// One role of an app, with its granting groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRole {
    /// The role's name, as it appears in the `roles` claim.
    pub role: String,
    /// Auto or admin approval.
    pub approval: Approval,
    /// The groups that grant it.
    pub groups: Vec<String>,
}

/// Declares (or redefines) an app's role: which groups grant it and how it's approved.
///
/// # Errors
/// [`AccessError`] for an unknown app or group, a bad role name, or the database error.
pub async fn set_role(
    pool: &PgPool,
    client_id: &str,
    role: &str,
    groups: &[String],
    approval: Approval,
) -> Result<(), AccessError> {
    if !valid_role(role) {
        return Err(AccessError::BadRole);
    }
    let mut tx = pool.begin().await?;
    let app: Option<(String,)> = sqlx::query_as("SELECT client_id FROM clients WHERE client_id = $1")
        .bind(client_id)
        .fetch_optional(&mut *tx)
        .await?;
    if app.is_none() {
        return Err(AccessError::NoApp(client_id.to_owned()));
    }
    let mut group_ids = Vec::new();
    for g in groups {
        let id: Option<(i64,)> =
            sqlx::query_as("SELECT id FROM groups WHERE name = $1").bind(g).fetch_optional(&mut *tx).await?;
        group_ids.push(id.ok_or_else(|| AccessError::NoGroup(g.clone()))?.0);
    }
    sqlx::query(
        "INSERT INTO app_roles (client_id, role, approval, created_at) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (client_id, role) DO UPDATE SET approval = excluded.approval",
    )
    .bind(client_id)
    .bind(role)
    .bind(approval.as_str())
    .bind(now())
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM app_role_groups WHERE client_id = $1 AND role = $2")
        .bind(client_id)
        .bind(role)
        .execute(&mut *tx)
        .await?;
    for id in group_ids {
        sqlx::query("INSERT INTO app_role_groups (client_id, role, group_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
            .bind(client_id)
            .bind(role)
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Removes an app's role (and its requests); `false` if it didn't exist.
///
/// # Errors
/// The database error.
pub async fn remove_role(pool: &PgPool, client_id: &str, role: &str) -> Result<bool, AccessError> {
    let done = sqlx::query("DELETE FROM app_roles WHERE client_id = $1 AND role = $2")
        .bind(client_id)
        .bind(role)
        .execute(pool)
        .await?;
    Ok(done.rows_affected() == 1)
}

/// An app's roles, by name.
///
/// # Errors
/// The database error.
pub async fn roles(pool: &PgPool, client_id: &str) -> Result<Vec<AppRole>, AccessError> {
    let rows: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT r.role, r.approval, g.name FROM app_roles r \
         LEFT JOIN app_role_groups rg ON rg.client_id = r.client_id AND rg.role = r.role \
         LEFT JOIN groups g ON g.id = rg.group_id \
         WHERE r.client_id = $1 ORDER BY r.role, g.name",
    )
    .bind(client_id)
    .fetch_all(pool)
    .await?;
    let mut out: Vec<AppRole> = Vec::new();
    for (role, approval, group) in rows {
        if out.last().is_none_or(|r| r.role != role) {
            out.push(AppRole {
                role,
                approval: Approval::parse(&approval).unwrap_or(Approval::Admin),
                groups: Vec::new(),
            });
        }
        if let (Some(g), Some(last)) = (group, out.last_mut()) {
            last.groups.push(g);
        }
    }
    Ok(out)
}

/// The roles a person's groups give them in an app, with each role's approval mode and
/// request status (`None` when there's no request).
async fn candidates(
    pool: &PgPool,
    user_id: i64,
    client_id: &str,
) -> Result<Vec<(String, Approval, Option<String>)>, sqlx::Error> {
    let rows: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT DISTINCT r.role, r.approval, a.status FROM app_roles r \
         JOIN app_role_groups rg ON rg.client_id = r.client_id AND rg.role = r.role \
         JOIN group_members m ON m.group_id = rg.group_id AND m.user_id = $1 \
         LEFT JOIN app_access a ON a.user_id = m.user_id AND a.client_id = r.client_id AND a.role = r.role \
         WHERE r.client_id = $2 ORDER BY r.role",
    )
    .bind(user_id)
    .bind(client_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(r, a, s)| (r, Approval::parse(&a).unwrap_or(Approval::Admin), s)).collect())
}

async fn declares_roles(pool: &PgPool, client_id: &str) -> Result<bool, sqlx::Error> {
    let n: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM app_roles WHERE client_id = $1")
        .bind(client_id)
        .fetch_one(pool)
        .await?;
    Ok(n.0 > 0)
}

/// A person's roles in an app right now: `None` if the app declares no roles (open to
/// everyone, no `roles` claim), else the roles that apply (empty: no access).
///
/// # Errors
/// The database error.
pub async fn effective_roles(
    pool: &PgPool,
    user_id: i64,
    client_id: &str,
) -> Result<Option<Vec<String>>, sqlx::Error> {
    if !declares_roles(pool, client_id).await? {
        return Ok(None);
    }
    let roles = candidates(pool, user_id, client_id)
        .await?
        .into_iter()
        .filter(|(_, approval, status)| *approval == Approval::Auto || status.as_deref() == Some("approved"))
        .map(|(role, ..)| role)
        .collect();
    Ok(Some(roles))
}

/// The outcome of someone signing in to an app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// The app declares no roles: everyone may use it.
    Open,
    /// These roles apply (other roles may still be waiting for approval).
    Granted(Vec<String>),
    /// No role applies yet; these are waiting for an administrator.
    Pending(Vec<String>),
    /// The person's only roles were denied by an administrator.
    Denied,
    /// The person is in no group that grants a role in this app.
    NoRole,
}

/// Decides whether someone may sign in to an app, recording a pending request for each
/// role that needs approval and has none yet.
///
/// # Errors
/// The database error.
pub async fn decide(pool: &PgPool, user_id: i64, client_id: &str) -> Result<Decision, sqlx::Error> {
    if !declares_roles(pool, client_id).await? {
        return Ok(Decision::Open);
    }
    let (mut granted, mut pending, mut denied) = (Vec::new(), Vec::new(), false);
    for (role, approval, status) in candidates(pool, user_id, client_id).await? {
        match (approval, status.as_deref()) {
            (Approval::Auto, _) | (Approval::Admin, Some("approved")) => granted.push(role),
            (Approval::Admin, Some("denied")) => denied = true,
            (Approval::Admin, Some(_)) => pending.push(role),
            (Approval::Admin, None) => {
                sqlx::query(
                    "INSERT INTO app_access (user_id, client_id, role, status, requested_at) VALUES ($1, $2, $3, 'pending', $4) ON CONFLICT DO NOTHING",
                )
                .bind(user_id)
                .bind(client_id)
                .bind(&role)
                .bind(now())
                .execute(pool)
                .await?;
                pending.push(role);
            }
        }
    }
    Ok(if !granted.is_empty() {
        Decision::Granted(granted)
    } else if !pending.is_empty() {
        Decision::Pending(pending)
    } else if denied {
        Decision::Denied
    } else {
        Decision::NoRole
    })
}

/// A request or decision, for the admin pages and the command line.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct AccessRow {
    /// The person.
    pub login: String,
    /// The app.
    pub client_id: String,
    /// The app's display name.
    pub app_name: String,
    /// The role.
    pub role: String,
    /// `pending`, `approved` or `denied`.
    pub status: String,
    /// When it was first requested.
    pub requested_at: i64,
    /// When an administrator decided.
    pub decided_at: Option<i64>,
    /// Who decided.
    pub decided_by: Option<String>,
}

/// Requests and decisions, pending first, newest first; only pending ones if asked.
///
/// # Errors
/// The database error.
pub async fn requests(pool: &PgPool, pending_only: bool) -> Result<Vec<AccessRow>, sqlx::Error> {
    sqlx::query_as::<_, AccessRow>(concat!(
        "SELECT u.login, a.client_id, c.name AS app_name, a.role, a.status, a.requested_at, a.decided_at, a.decided_by ",
        "FROM app_access a JOIN users u ON u.id = a.user_id JOIN clients c ON c.client_id = a.client_id ",
        "WHERE ($1 = 0 OR a.status = 'pending') ",
        "ORDER BY a.status = 'pending' DESC, a.requested_at DESC LIMIT 500"
    ))
    .bind(i64::from(pending_only))
    .fetch_all(pool)
    .await
}

/// Approves or denies someone's request for an app's role (also changing an earlier
/// decision). An administrator may also approve ahead of a request.
///
/// # Errors
/// [`AccessError`] for an unknown person, app or role, a role that doesn't need approval,
/// or the database error.
pub async fn decide_request(
    pool: &PgPool,
    login: &str,
    client_id: &str,
    role: &str,
    approve: bool,
    by: &str,
) -> Result<(), AccessError> {
    let user: Option<(i64,)> =
        sqlx::query_as("SELECT id FROM users WHERE login = $1").bind(login).fetch_optional(pool).await?;
    let Some((user_id,)) = user else { return Err(AccessError::NoUser(login.to_owned())) };
    let approval: Option<(String,)> =
        sqlx::query_as("SELECT approval FROM app_roles WHERE client_id = $1 AND role = $2")
            .bind(client_id)
            .bind(role)
            .fetch_optional(pool)
            .await?;
    match approval.as_ref().map(|(a,)| a.as_str()) {
        None => return Err(AccessError::NoRole(client_id.to_owned(), role.to_owned())),
        Some("admin") => {}
        Some(_) => {
            return Err(AccessError::NoRequest(login.to_owned(), client_id.to_owned(), role.to_owned()));
        }
    }
    let status = if approve { "approved" } else { "denied" };
    sqlx::query(
        "INSERT INTO app_access (user_id, client_id, role, status, requested_at, decided_at, decided_by) VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (user_id, client_id, role) DO UPDATE SET status = excluded.status, decided_at = excluded.decided_at, decided_by = excluded.decided_by",
    )
    .bind(user_id)
    .bind(client_id)
    .bind(role)
    .bind(status)
    .bind(now())
    .bind(now())
    .bind(by)
    .execute(pool)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::{NewUser, Role};
    use crate::{accounts, clients, db, groups};

    async fn setup() -> (tempfile::TempDir, PgPool, i64) {
        let dir = tempfile::tempdir().unwrap();
        let pool =
            db::open(&dir.path().join("data"), &halite_db::testing::database_url().await).await.unwrap();
        clients::add(
            &pool,
            "halite-deploy",
            "Halite Deploy",
            clients::Kind::Confidential,
            &["https://deploy.example.net/callback".to_owned()],
            true,
        )
        .await
        .unwrap();
        accounts::add(
            &pool,
            &NewUser {
                login: "mario-f",
                display_name: "Mario F",
                email: "m@example.net",
                role: Role::Member,
            },
        )
        .await
        .unwrap();
        for g in ["deploy-admins", "deploy-deployers"] {
            groups::add(&pool, g, "").await.unwrap();
        }
        let id = accounts::find(&pool, "mario-f").await.unwrap().id;
        (dir, pool, id)
    }

    #[tokio::test]
    async fn apps_without_roles_are_open_and_roles_come_from_groups() {
        let (_d, pool, mario) = setup().await;
        assert_eq!(decide(&pool, mario, "halite-deploy").await.unwrap(), Decision::Open);
        assert_eq!(effective_roles(&pool, mario, "halite-deploy").await.unwrap(), None);

        set_role(&pool, "halite-deploy", "deployer", &["deploy-deployers".to_owned()], Approval::Auto)
            .await
            .unwrap();
        assert_eq!(
            decide(&pool, mario, "halite-deploy").await.unwrap(),
            Decision::NoRole,
            "not in a granting group"
        );
        assert_eq!(effective_roles(&pool, mario, "halite-deploy").await.unwrap(), Some(vec![]));
        groups::add_member(&pool, "deploy-deployers", "mario-f").await.unwrap();
        assert_eq!(
            decide(&pool, mario, "halite-deploy").await.unwrap(),
            Decision::Granted(vec!["deployer".into()])
        );
        groups::remove_member(&pool, "deploy-deployers", "mario-f").await.unwrap();
        assert_eq!(
            effective_roles(&pool, mario, "halite-deploy").await.unwrap(),
            Some(vec![]),
            "leaving the group removes it"
        );
    }

    #[tokio::test]
    async fn admin_roles_wait_for_approval_and_can_be_denied() {
        let (_d, pool, mario) = setup().await;
        set_role(&pool, "halite-deploy", "admin", &["deploy-admins".to_owned()], Approval::Admin)
            .await
            .unwrap();
        set_role(&pool, "halite-deploy", "deployer", &["deploy-deployers".to_owned()], Approval::Auto)
            .await
            .unwrap();
        groups::add_member(&pool, "deploy-admins", "mario-f").await.unwrap();

        assert_eq!(
            decide(&pool, mario, "halite-deploy").await.unwrap(),
            Decision::Pending(vec!["admin".into()])
        );
        let pending = requests(&pool, true).await.unwrap();
        assert_eq!(
            (pending.len(), pending[0].role.as_str(), pending[0].status.as_str()),
            (1, "admin", "pending")
        );
        decide(&pool, mario, "halite-deploy").await.unwrap();
        assert_eq!(
            requests(&pool, true).await.unwrap().len(),
            1,
            "asking again doesn't duplicate the request"
        );

        decide_request(&pool, "mario-f", "halite-deploy", "admin", false, "ensui").await.unwrap();
        assert_eq!(decide(&pool, mario, "halite-deploy").await.unwrap(), Decision::Denied);
        decide_request(&pool, "mario-f", "halite-deploy", "admin", true, "ensui").await.unwrap();
        assert_eq!(
            decide(&pool, mario, "halite-deploy").await.unwrap(),
            Decision::Granted(vec!["admin".into()])
        );
        let all = requests(&pool, false).await.unwrap();
        assert_eq!((all[0].status.as_str(), all[0].decided_by.as_deref()), ("approved", Some("ensui")));

        // An auto role applies while an admin role is still pending.
        groups::add_member(&pool, "deploy-deployers", "mario-f").await.unwrap();
        decide_request(&pool, "mario-f", "halite-deploy", "admin", false, "ensui").await.unwrap();
        assert_eq!(
            decide(&pool, mario, "halite-deploy").await.unwrap(),
            Decision::Granted(vec!["deployer".into()])
        );

        // Approval is only a gate: outside every granting group, the approved role is gone.
        decide_request(&pool, "mario-f", "halite-deploy", "admin", true, "ensui").await.unwrap();
        groups::remove_member(&pool, "deploy-admins", "mario-f").await.unwrap();
        assert_eq!(
            effective_roles(&pool, mario, "halite-deploy").await.unwrap(),
            Some(vec!["deployer".into()])
        );
    }

    #[tokio::test]
    async fn bad_names_and_unknown_things_are_refused() {
        let (_d, pool, _) = setup().await;
        for bad in ["", "Admin", "-x", "a b", &"x".repeat(33)] {
            assert!(
                matches!(
                    set_role(&pool, "halite-deploy", bad, &[], Approval::Auto).await,
                    Err(AccessError::BadRole)
                ),
                "{bad:?}"
            );
        }
        assert!(matches!(
            set_role(&pool, "nope", "admin", &[], Approval::Auto).await,
            Err(AccessError::NoApp(_))
        ));
        assert!(matches!(
            set_role(&pool, "halite-deploy", "admin", &["nope".into()], Approval::Auto).await,
            Err(AccessError::NoGroup(_))
        ));
        set_role(&pool, "halite-deploy", "viewer", &[], Approval::Auto).await.unwrap();
        assert!(matches!(
            decide_request(&pool, "mario-f", "halite-deploy", "viewer", true, "x").await,
            Err(AccessError::NoRequest(..))
        ));
        assert!(matches!(
            decide_request(&pool, "mario-f", "halite-deploy", "admin", true, "x").await,
            Err(AccessError::NoRole(..))
        ));
        assert!(matches!(
            decide_request(&pool, "nobody", "halite-deploy", "viewer", true, "x").await,
            Err(AccessError::NoUser(_))
        ));

        set_role(
            &pool,
            "halite-deploy",
            "admin",
            &["deploy-admins".into(), "deploy-deployers".into()],
            Approval::Admin,
        )
        .await
        .unwrap();
        set_role(&pool, "halite-deploy", "admin", &["deploy-admins".into()], Approval::Admin).await.unwrap();
        let r = roles(&pool, "halite-deploy").await.unwrap();
        assert_eq!(
            r[0],
            AppRole { role: "admin".into(), approval: Approval::Admin, groups: vec!["deploy-admins".into()] },
            "redefining replaces groups"
        );
        assert_eq!(r[1].groups, Vec::<String>::new());
        assert!(remove_role(&pool, "halite-deploy", "viewer").await.unwrap());
        assert!(!remove_role(&pool, "halite-deploy", "viewer").await.unwrap());
    }
}
