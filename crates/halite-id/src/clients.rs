//! OpenID Connect clients: the apps that sign people in through Halite ID. Registered by
//! an admin; confidential clients get a secret shown once (stored as a hash).

use halite_auth::token;
use sqlx::PgPool;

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
    /// The API this client is, if it is one (RFC 8707 resource indicator, e.g. Halite
    /// CI/CD's `https://halite-cicd.example.net`): first-party apps may ask for access
    /// tokens for it, carrying the person's roles in this client.
    pub resource: Option<String>,
    /// Where this app lists the phones that can act for a person (device keys, suite D40),
    /// linked after a password or authenticator change.
    pub device_keys_url: Option<String>,
    /// What those phones can do, as a verb (`deploy`): the link reads "Review phones that
    /// can deploy".
    pub device_keys_verb: Option<String>,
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
    pool: &PgPool,
    client_id: &str,
    name: &str,
    kind: Kind,
    redirects: &[String],
    first_party: bool,
) -> Result<Option<String>, ClientError> {
    check(client_id, name, redirects)?;
    let secret = (kind == Kind::Confidential).then(|| token::new_token("hcs_"));
    let inserted = sqlx::query(
        "INSERT INTO clients (client_id, name, kind, secret_hash, redirect_uris, first_party, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)",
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
pub async fn new_secret(pool: &PgPool, client_id: &str) -> Result<String, ClientError> {
    let secret = token::new_token("hcs_");
    let r = sqlx::query("UPDATE clients SET secret_hash = $1 WHERE client_id = $2 AND kind = 'confidential'")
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
pub async fn remove(pool: &PgPool, client_id: &str) -> Result<bool, ClientError> {
    Ok(sqlx::query("DELETE FROM clients WHERE client_id = $1")
        .bind(client_id)
        .execute(pool)
        .await?
        .rows_affected()
        == 1)
}

type Row = (String, String, String, String, bool, Option<i64>, String, String, String);

const COLUMNS: &str = "client_id, name, kind, redirect_uris, first_party, disabled_at, resource, device_keys_url, device_keys_verb";

fn from_row(
    (client_id, name, kind, uris, first_party, disabled_at, resource, device_keys_url, device_keys_verb): Row,
) -> Client {
    Client {
        client_id,
        name,
        kind: if kind == "public" { Kind::Public } else { Kind::Confidential },
        redirect_uris: serde_json::from_str(&uris).unwrap_or_default(),
        first_party,
        disabled: disabled_at.is_some(),
        resource: Some(resource).filter(|r| !r.is_empty()),
        device_keys_url: Some(device_keys_url).filter(|u| !u.is_empty()),
        device_keys_verb: Some(device_keys_verb).filter(|l| !l.is_empty()),
    }
}

/// The client with this ID.
///
/// # Errors
/// The database error.
pub async fn find(pool: &PgPool, client_id: &str) -> Result<Option<Client>, ClientError> {
    let row: Option<Row> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLUMNS} FROM clients WHERE client_id = $1")))
            .bind(client_id)
            .fetch_optional(pool)
            .await?;
    Ok(row.map(from_row))
}

/// The enabled client that is the API named by this resource indicator.
///
/// # Errors
/// The database error.
pub async fn find_by_resource(pool: &PgPool, resource: &str) -> Result<Option<Client>, ClientError> {
    if resource.is_empty() {
        return Ok(None);
    }
    let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM clients WHERE resource = $1 AND disabled_at IS NULL"
    )))
    .bind(resource)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(from_row))
}

/// Whether a resource indicator is acceptable: an absolute `https://host[/path]` URI (or
/// `http://localhost…` for testing), without query or fragment (RFC 8707 §2).
#[must_use]
pub fn valid_resource(uri: &str) -> bool {
    let rest = uri.strip_prefix("https://").or_else(|| {
        uri.strip_prefix("http://").filter(|r| r.starts_with("localhost") || r.starts_with("127.0.0.1"))
    });
    rest.is_some_and(|r| {
        uri.len() <= 300
            && !r.is_empty()
            && !r.starts_with('/')
            && !uri.contains(['?', '#'])
            && !uri.chars().any(|c| c.is_whitespace() || c.is_control())
    })
}

/// Makes a client the API named by `resource`, or no API (`None`).
///
/// # Errors
/// [`ClientError::Invalid`] for an unacceptable URI or one another client already names,
/// [`ClientError::NotFound`], or the database error.
pub async fn set_resource(pool: &PgPool, client_id: &str, resource: Option<&str>) -> Result<(), ClientError> {
    if let Some(r) = resource
        && !valid_resource(r)
    {
        return Err(ClientError::Invalid(format!(
            "{r:?} isn't an acceptable resource (https://host[/path], no query or fragment)"
        )));
    }
    let updated = sqlx::query("UPDATE clients SET resource = $1 WHERE client_id = $2")
        .bind(resource.unwrap_or(""))
        .bind(client_id)
        .execute(pool)
        .await;
    match updated {
        Ok(r) if r.rows_affected() == 0 => Err(ClientError::NotFound(client_id.to_owned())),
        Ok(_) => Ok(()),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => Err(ClientError::Invalid(format!(
            "another client already is the API {}",
            resource.unwrap_or_default()
        ))),
        Err(e) => Err(e.into()),
    }
}

/// Whether a link to an app's page is acceptable: an absolute `https://host…` URL (or
/// `http://localhost…` for testing), at most 300 characters, no spaces or control characters.
#[must_use]
pub fn valid_page_url(url: &str) -> bool {
    let rest = url.strip_prefix("https://").or_else(|| {
        url.strip_prefix("http://").filter(|r| r.starts_with("localhost") || r.starts_with("127.0.0.1"))
    });
    rest.is_some_and(|r| {
        url.len() <= 300
            && !r.is_empty()
            && !r.starts_with(['/', '?', '#'])
            && !url.chars().any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == '<' || c == '>')
    })
}

/// Whether a verb for "Review phones that can <verb>" is acceptable: 1–30 lower-case
/// letters and single spaces (e.g. `deploy`, `approve sign-ins` isn't: no hyphens).
#[must_use]
pub fn valid_verb(verb: &str) -> bool {
    (1..=30).contains(&verb.len())
        && verb.chars().all(|c| c.is_ascii_lowercase() || c == ' ')
        && !verb.starts_with(' ')
        && !verb.ends_with(' ')
        && !verb.contains("  ")
}

/// Sets where a client lists the phones that can act for a person and what they can do
/// (a verb; `None`: the link reads "Review phones in <name>"), or no link (`url` `None`).
///
/// # Errors
/// [`ClientError::Invalid`] for an unacceptable URL or verb, [`ClientError::NotFound`], or
/// the database error.
pub async fn set_device_keys_url(
    pool: &PgPool,
    client_id: &str,
    url: Option<&str>,
    verb: Option<&str>,
) -> Result<(), ClientError> {
    if let Some(u) = url
        && !valid_page_url(u)
    {
        return Err(ClientError::Invalid(format!("{u:?} isn't an acceptable link (https://host/…)")));
    }
    if let Some(v) = verb
        && !valid_verb(v)
    {
        return Err(ClientError::Invalid(format!(
            "{v:?} isn't an acceptable verb (lower-case letters and spaces, e.g. deploy)"
        )));
    }
    let verb = if url.is_some() { verb.unwrap_or("") } else { "" };
    let updated =
        sqlx::query("UPDATE clients SET device_keys_url = $1, device_keys_verb = $2 WHERE client_id = $3")
            .bind(url.unwrap_or(""))
            .bind(verb)
            .bind(client_id)
            .execute(pool)
            .await?;
    if updated.rows_affected() == 0 { Err(ClientError::NotFound(client_id.to_owned())) } else { Ok(()) }
}

/// The enabled clients that list phones able to act for a person, by name.
///
/// # Errors
/// The database error.
pub async fn with_device_keys(pool: &PgPool) -> Result<Vec<Client>, ClientError> {
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM clients WHERE device_keys_url <> '' AND disabled_at IS NULL ORDER BY name"
    )))
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(from_row).collect())
}

/// Every client, by ID.
///
/// # Errors
/// The database error.
pub async fn list(pool: &PgPool) -> Result<Vec<Client>, ClientError> {
    let rows: Vec<Row> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLUMNS} FROM clients ORDER BY client_id")))
            .fetch_all(pool)
            .await?;
    Ok(rows.into_iter().map(from_row).collect())
}

/// Whether `secret` is this confidential client's secret (constant time). False for
/// public, disabled or unknown clients.
///
/// # Errors
/// The database error.
pub async fn authenticate(pool: &PgPool, client_id: &str, secret: &str) -> Result<bool, ClientError> {
    let row: Option<(Option<String>,)> = sqlx::query_as(
        "SELECT secret_hash FROM clients WHERE client_id = $1 AND kind = 'confidential' AND disabled_at IS NULL",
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

    #[test]
    fn verbs() {
        for ok in ["deploy", "approve sign ins"] {
            assert!(valid_verb(ok), "{ok}");
        }
        for bad in ["", "Deploy", "deploy ", "a  b", "approve sign-ins", "deploy<b>", &"a".repeat(31)] {
            assert!(!valid_verb(bad), "{bad}");
        }
    }

    #[test]
    fn page_links() {
        for ok in ["https://halite-cicd.example.net/account#phones", "http://localhost:8080/account"] {
            assert!(valid_page_url(ok), "{ok}");
        }
        for bad in [
            "",
            "javascript:alert(1)",
            "http://example.net/account",
            "https:///account",
            "https://a b",
            "https://example.net/\"onclick",
            "//example.net",
        ] {
            assert!(!valid_page_url(bad), "{bad}");
        }
    }

    #[test]
    fn resource_indicators() {
        for ok in ["https://halite-cicd.ensui.dev", "https://api.example.net/v1", "http://localhost:8080"] {
            assert!(valid_resource(ok), "{ok}");
        }
        for bad in [
            "",
            "halite-cicd",
            "https://",
            "https:///x",
            "http://ci.example.net",
            "https://ci.example.net/?a=1",
            "https://ci.example.net/#x",
            "https://ci.example.net/a b",
        ] {
            assert!(!valid_resource(bad), "{bad}");
        }
    }
}
