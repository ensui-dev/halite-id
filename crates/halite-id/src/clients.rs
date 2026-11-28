//! OpenID Connect clients: the apps that sign people in through Halite ID. Registered by
//! an admin; confidential clients get a secret shown once (stored as a hash).

use halite_auth::token;
use sqlx::SqlitePool;

use crate::accounts::unix_now;

/// Most redirect URIs per client.
pub const MAX_REDIRECTS: usize = 10;

/// Whether a client can keep a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A server-side app with a client secret.
    Confidential,
    /// An app that can't keep a secret (e.g. the mobile app): PKCE only.
    Public,
}

impl Kind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Confidential => "confidential",
            Self::Public => "public",
        }
    }
}

/// One client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    /// Its ID (a-z 0-9 -, 1-39), sent by the app.
    pub client_id: String,
    /// The name shown to people.
    pub name: String,
    /// Confidential or public.
    pub kind: Kind,
    /// Where it may receive codes (exact matches).
    pub redirect_uris: Vec<String>,
    /// A Halite app or the owner's own: no consent screen.
    pub first_party: bool,
    /// Disabled clients can't sign anyone in.
    pub disabled: bool,
}

/// A client operation failed.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// Something about it doesn't follow the rules.
    #[error("{0}")]
    Invalid(String),
    /// The ID is taken.
    #[error("a client with ID {0} already exists")]
    Exists(String),
    /// No such client.
    #[error("no client {0}")]
    NotFound(String),
    /// The database failed.
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
}

fn now() -> i64 {
    i64::try_from(unix_now()).unwrap_or(i64::MAX)
}

/// Whether a redirect URI is acceptable: `https://host/...`; `http://` only for loopback
/// (`localhost`, `127.0.0.1`, `[::1]`); or a private-use scheme with a dot in it, like
/// `dev.ensui.halite:/callback` (RFC 8252, for the mobile app). No fragments, no spaces.
#[must_use]
pub fn valid_redirect(uri: &str) -> bool {
    if uri.len() > 500 || uri.contains('#') || uri.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Some((scheme, rest)) = uri.split_once(':') else { return false };
    match scheme {
        "https" => rest.strip_prefix("//").is_some_and(|r| !r.is_empty() && !r.starts_with('/')),
        "http" => rest.strip_prefix("//").is_some_and(|r| {
            let host = r.split(['/', '?']).next().unwrap_or("");
            let name = host.rsplit_once(':').map_or(host, |(h, _)| h);
            matches!(name, "localhost" | "127.0.0.1" | "[::1]")
        }),
        s => {
            s.contains('.')
                && s.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
                && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(&b))
                && !rest.is_empty()
        }
    }
}

fn check(client_id: &str, name: &str, redirects: &[String]) -> Result<(), ClientError> {
    let id_ok = (1..=39).contains(&client_id.len())
        && client_id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !client_id.starts_with('-');
    if !id_ok {
        return Err(ClientError::Invalid(
            "client IDs use lowercase letters, digits and dashes (1-39)".into(),
        ));
    }
    let n = name.trim();
    if n.is_empty() || n.chars().count() > 100 || n.chars().any(char::is_control) {
        return Err(ClientError::Invalid("client names have 1-100 characters".into()));
    }
    if redirects.is_empty() || redirects.len() > MAX_REDIRECTS {
        return Err(ClientError::Invalid(format!("give 1-{MAX_REDIRECTS} redirect URIs")));
    }
    if let Some(bad) = redirects.iter().find(|r| !valid_redirect(r)) {
        return Err(ClientError::Invalid(format!(
            "{bad:?} isn't an acceptable redirect URI (https://…, http://localhost…, or an app scheme like dev.example.app:/callback)"
        )));
    }
    Ok(())
}

/// Registers a client. Returns its secret for a confidential client (show it once).
///
/// # Errors
/// [`ClientError::Invalid`] or [`ClientError::Exists`].
pub async fn add(
    pool: &SqlitePool,
    client_id: &str,
    name: &str,
    kind: Kind,
    redirects: &[String],
    first_party: bool,
) -> Result<Option<String>, ClientError> {
    check(client_id, name, redirects)?;
    let secret = (kind == Kind::Confidential).then(|| token::new_token("hcs_"));
    let inserted = sqlx::query(
        "INSERT INTO clients (client_id, name, kind, secret_hash, redirect_uris, first_party, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(client_id)
    .bind(name.trim())
    .bind(kind.as_str())
    .bind(secret.as_deref().map(token::hash))
    .bind(serde_json::to_string(redirects).unwrap_or_else(|_| "[]".into()))
    .bind(first_party)
    .bind(now())
    .execute(pool)
    .await;
    match inserted {
        Ok(_) => Ok(secret),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            Err(ClientError::Exists(client_id.to_owned()))
        }
        Err(e) => Err(e.into()),
    }
}

/// A new secret for a confidential client (the old one stops working).
///
/// # Errors
/// [`ClientError::NotFound`] (or not confidential) or the database error.
pub async fn new_secret(pool: &SqlitePool, client_id: &str) -> Result<String, ClientError> {
    let secret = token::new_token("hcs_");
    let r = sqlx::query("UPDATE clients SET secret_hash = ? WHERE client_id = ? AND kind = 'confidential'")
        .bind(token::hash(&secret))
        .bind(client_id)
        .execute(pool)
        .await?;
    if r.rows_affected() == 0 {
        return Err(ClientError::NotFound(format!(
            "{client_id} (or it's a public client, which has no secret)"
        )));
    }
    Ok(secret)
}

/// Removes a client; true if it existed.
///
/// # Errors
/// The database error.
pub async fn remove(pool: &SqlitePool, client_id: &str) -> Result<bool, ClientError> {
    Ok(sqlx::query("DELETE FROM clients WHERE client_id = ?")
        .bind(client_id)
        .execute(pool)
        .await?
        .rows_affected()
        == 1)
}

type Row = (String, String, String, String, bool, Option<i64>);

fn from_row((client_id, name, kind, uris, first_party, disabled_at): Row) -> Client {
    Client {
        client_id,
        name,
        kind: if kind == "public" { Kind::Public } else { Kind::Confidential },
        redirect_uris: serde_json::from_str(&uris).unwrap_or_default(),
        first_party,
        disabled: disabled_at.is_some(),
    }
}

/// The client with this ID.
///
/// # Errors
/// The database error.
pub async fn find(pool: &SqlitePool, client_id: &str) -> Result<Option<Client>, ClientError> {
    let row: Option<Row> =
        sqlx::query_as("SELECT client_id, name, kind, redirect_uris, first_party, disabled_at FROM clients WHERE client_id = ?")
            .bind(client_id)
            .fetch_optional(pool)
            .await?;
    Ok(row.map(from_row))
}

/// Every client, by ID.
///
/// # Errors
/// The database error.
pub async fn list(pool: &SqlitePool) -> Result<Vec<Client>, ClientError> {
    let rows: Vec<Row> =
        sqlx::query_as("SELECT client_id, name, kind, redirect_uris, first_party, disabled_at FROM clients ORDER BY client_id")
            .fetch_all(pool)
            .await?;
    Ok(rows.into_iter().map(from_row).collect())
}

/// Whether `secret` is this confidential client's secret (constant time). False for
/// public, disabled or unknown clients.
///
/// # Errors
/// The database error.
pub async fn authenticate(pool: &SqlitePool, client_id: &str, secret: &str) -> Result<bool, ClientError> {
    let row: Option<(Option<String>,)> = sqlx::query_as(
        "SELECT secret_hash FROM clients WHERE client_id = ? AND kind = 'confidential' AND disabled_at IS NULL",
    )
    .bind(client_id)
    .fetch_optional(pool)
    .await?;
    let Some((Some(stored),)) = row else {
        // Same work for unknown clients.
        let _ = token::equal(token::hash(secret).as_bytes(), token::hash("").as_bytes());
        return Ok(false);
    };
    Ok(token::equal(token::hash(secret).as_bytes(), stored.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uris() {
        for ok in [
            "https://git.ensui.dev/user/oauth2/halite-id/callback",
            "https://halite-cicd.ensui.dev/auth/callback",
            "http://localhost:8080/callback",
            "http://127.0.0.1:3000/cb",
            "http://[::1]:3000/cb",
            "dev.ensui.halite:/callback",
        ] {
            assert!(valid_redirect(ok), "{ok}");
        }
        for bad in [
            "",
            "http://evil.example/cb",
            "https://",
            "https:///path",
            "https://app.example/cb#frag",
            "javascript:alert(1)",
            "halite:/cb",
            "https://app.example/c b",
            "ftp://x.y/z",
        ] {
            assert!(!valid_redirect(bad), "{bad}");
        }
    }
}
