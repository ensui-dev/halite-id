//! Groups: named sets of users, sent to apps in the `groups` claim. Each app maps group
//! names to its own roles (e.g. Halite CI/CD's `deployers` → deployer).

use sqlx::SqlitePool;

use crate::accounts::unix_now;

/// One group.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct GroupRow {
    /// Database ID.
    pub id: i64,
    /// Name (a-z 0-9 -, 1-39), as sent to apps.
    pub name: String,
    /// What it's for.
    pub description: String,
    /// How many users are in it.
    pub members: i64,
}

/// A group operation failed.
#[derive(Debug, thiserror::Error)]
pub enum GroupError {
    /// The name doesn't follow the rule.
    #[error("group names use lowercase letters, digits and dashes (1-39)")]
    BadName,
    /// The name is taken.
    #[error("a group named {0} already exists")]
    Exists(String),
    /// No such group or user.
    #[error("no {0}")]
    NotFound(String),
    /// The database failed.
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
}

fn now() -> i64 {
    i64::try_from(unix_now()).unwrap_or(i64::MAX)
}

fn valid_name(name: &str) -> bool {
    (1..=39).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
}

/// Adds a group.
///
/// # Errors
/// [`GroupError::BadName`] or [`GroupError::Exists`].
pub async fn add(pool: &SqlitePool, name: &str, description: &str) -> Result<(), GroupError> {
    if !valid_name(name) {
        return Err(GroupError::BadName);
    }
    let description: String = description.trim().chars().filter(|c| !c.is_control()).take(200).collect();
    match sqlx::query("INSERT INTO groups (name, description, created_at) VALUES (?, ?, ?)")
        .bind(name)
        .bind(description)
        .bind(now())
        .execute(pool)
        .await
    {
        Ok(_) => Ok(()),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => Err(GroupError::Exists(name.to_owned())),
        Err(e) => Err(e.into()),
    }
}

/// Removes a group (its memberships go with it); true if it existed.
///
/// # Errors
/// The database error.
pub async fn remove(pool: &SqlitePool, name: &str) -> Result<bool, GroupError> {
    Ok(sqlx::query("DELETE FROM groups WHERE name = ?").bind(name).execute(pool).await?.rows_affected() == 1)
}

/// Every group, by name, with its member count.
///
/// # Errors
/// The database error.
pub async fn list(pool: &SqlitePool) -> Result<Vec<GroupRow>, GroupError> {
    Ok(sqlx::query_as::<_, GroupRow>(
        "SELECT g.id, g.name, g.description, (SELECT count(*) FROM group_members m WHERE m.group_id = g.id) AS members \
         FROM groups g ORDER BY g.name",
    )
    .fetch_all(pool)
    .await?)
}

async fn ids(pool: &SqlitePool, group: &str, login: &str) -> Result<(i64, i64), GroupError> {
    let g: Option<(i64,)> =
        sqlx::query_as("SELECT id FROM groups WHERE name = ?").bind(group).fetch_optional(pool).await?;
    let u: Option<(i64,)> =
        sqlx::query_as("SELECT id FROM users WHERE login = ?").bind(login).fetch_optional(pool).await?;
    match (g, u) {
        (Some((g,)), Some((u,))) => Ok((g, u)),
        (None, _) => Err(GroupError::NotFound(format!("group {group}"))),
        (_, None) => Err(GroupError::NotFound(format!("user {login}"))),
    }
}

/// Puts a user in a group (no change if already there).
///
/// # Errors
/// [`GroupError::NotFound`] or the database error.
pub async fn add_member(pool: &SqlitePool, group: &str, login: &str) -> Result<(), GroupError> {
    let (g, u) = ids(pool, group, login).await?;
    sqlx::query("INSERT OR IGNORE INTO group_members (group_id, user_id, added_at) VALUES (?, ?, ?)")
        .bind(g)
        .bind(u)
        .bind(now())
        .execute(pool)
        .await?;
    Ok(())
}

/// Takes a user out of a group; true if they were in it.
///
/// # Errors
/// [`GroupError::NotFound`] or the database error.
pub async fn remove_member(pool: &SqlitePool, group: &str, login: &str) -> Result<bool, GroupError> {
    let (g, u) = ids(pool, group, login).await?;
    Ok(sqlx::query("DELETE FROM group_members WHERE group_id = ? AND user_id = ?")
        .bind(g)
        .bind(u)
        .execute(pool)
        .await?
        .rows_affected()
        == 1)
}

/// The logins in a group, sorted.
///
/// # Errors
/// [`GroupError::NotFound`] or the database error.
pub async fn members(pool: &SqlitePool, group: &str) -> Result<Vec<String>, GroupError> {
    let g: Option<(i64,)> =
        sqlx::query_as("SELECT id FROM groups WHERE name = ?").bind(group).fetch_optional(pool).await?;
    let Some((g,)) = g else { return Err(GroupError::NotFound(format!("group {group}"))) };
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT u.login FROM group_members m JOIN users u ON u.id = m.user_id WHERE m.group_id = ? ORDER BY u.login",
    )
    .bind(g)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(l,)| l).collect())
}

/// The group names a user belongs to, sorted (the `groups` claim).
///
/// # Errors
/// The database error.
pub async fn of_user(pool: &SqlitePool, user_id: i64) -> Result<Vec<String>, sqlx::Error> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT g.name FROM group_members m JOIN groups g ON g.id = m.group_id WHERE m.user_id = ? ORDER BY g.name",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(n,)| n).collect())
}
