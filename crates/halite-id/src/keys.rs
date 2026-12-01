//! ID-token signing keys (ES256). The first key is made on first use. Rotating makes a
//! new active key and retires the old one, which stays in the JWKS for
//! [`RETIRED_KEEP`] so tokens it signed can still be checked, then disappears.

use std::time::Duration;

use sqlx::PgPool;

use crate::accounts::unix_now;
use crate::jose;
use crate::secrets::Sealer;

/// How long a retired key stays published (longer than any token it signed is valid).
pub const RETIRED_KEEP: Duration = Duration::from_hours(48);

/// A key operation failed.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// Making or using a key failed.
    #[error("signing key: {0}")]
    Crypto(String),
    /// A stored key couldn't be opened (wrong or replaced secret.key?).
    #[error("a stored signing key can't be opened: was secret.key replaced?")]
    Sealed,
    /// The database failed.
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
}

fn now() -> i64 {
    i64::try_from(unix_now()).unwrap_or(i64::MAX)
}

/// The active key: its ID and PKCS#8 private key. Made if there's none yet.
///
/// # Errors
/// [`KeyError`] if it can't be made, stored or opened.
pub async fn active(pool: &PgPool, keys: &Sealer) -> Result<(String, Vec<u8>), KeyError> {
    let row: Option<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT kid, private_key FROM signing_keys WHERE retired_at IS NULL ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(pool)
    .await?;
    match row {
        Some((kid, sealed)) => {
            let pkcs8 = keys.open(&format!("signing-key:{kid}"), &sealed).ok_or(KeyError::Sealed)?;
            Ok((kid, pkcs8))
        }
        None => create(pool, keys).await,
    }
}

async fn create(pool: &PgPool, keys: &Sealer) -> Result<(String, Vec<u8>), KeyError> {
    let pkcs8 = jose::new_es256_pkcs8().map_err(|e| KeyError::Crypto(e.to_string()))?;
    let point = jose::public_point(&pkcs8).map_err(|e| KeyError::Crypto(e.to_string()))?;
    let kid = jose::thumbprint(&point);
    sqlx::query(
        "INSERT INTO signing_keys (kid, private_key, public_key, created_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(&kid)
    .bind(keys.seal(&format!("signing-key:{kid}"), &pkcs8))
    .bind(&point)
    .bind(now())
    .execute(pool)
    .await?;
    Ok((kid, pkcs8))
}

/// Makes a new active key and retires the others; returns the new key's ID.
///
/// # Errors
/// [`KeyError`] if the key can't be made or stored.
pub async fn rotate(pool: &PgPool, keys: &Sealer) -> Result<String, KeyError> {
    sqlx::query("UPDATE signing_keys SET retired_at = $1 WHERE retired_at IS NULL")
        .bind(now())
        .execute(pool)
        .await?;
    Ok(create(pool, keys).await?.0)
}

/// The public point of a key that is still published (active or recently retired).
///
/// # Errors
/// The database error.
pub async fn public_point(pool: &PgPool, kid: &str) -> Result<Option<Vec<u8>>, sqlx::Error> {
    let row: Option<(Vec<u8>,)> = sqlx::query_as("SELECT public_key FROM signing_keys WHERE kid = $1")
        .bind(kid)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|(p,)| p))
}

/// The JWKS document: the active key and recently retired ones (older retired keys are
/// deleted here).
///
/// # Errors
/// The database error.
pub async fn jwks(pool: &PgPool) -> Result<serde_json::Value, sqlx::Error> {
    let cutoff = now() - i64::try_from(RETIRED_KEEP.as_secs()).unwrap_or(i64::MAX);
    sqlx::query("DELETE FROM signing_keys WHERE retired_at IS NOT NULL AND retired_at < $1")
        .bind(cutoff)
        .execute(pool)
        .await?;
    let rows: Vec<(String, Vec<u8>)> =
        sqlx::query_as("SELECT kid, public_key FROM signing_keys ORDER BY created_at DESC")
            .fetch_all(pool)
            .await?;
    Ok(
        serde_json::json!({ "keys": rows.iter().map(|(kid, point)| jose::jwk(kid, point)).collect::<Vec<_>>() }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn keys_are_made_once_rotated_and_published() {
        let dir = tempfile::tempdir().unwrap();
        let pool = crate::db::open(&dir.path().join("data"), &halite_db::testing::database_url().await)
            .await
            .unwrap();
        let sealer = Sealer::load_or_create(&dir.path().join("data")).unwrap();
        let (kid, pkcs8) = active(&pool, &sealer).await.unwrap();
        assert_eq!(active(&pool, &sealer).await.unwrap().0, kid, "made once, then reused");
        let stored: (Vec<u8>,) =
            sqlx::query_as("SELECT private_key FROM signing_keys").fetch_one(&pool).await.unwrap();
        assert!(!stored.0.windows(16).any(|w| pkcs8.windows(16).any(|p| p == w)), "stored sealed");
        let doc = jwks(&pool).await.unwrap();
        assert_eq!(doc["keys"].as_array().unwrap().len(), 1);
        assert_eq!(doc["keys"][0]["kid"], kid.as_str());
        assert!(doc["keys"][0].get("d").is_none(), "no private part published");

        let new = rotate(&pool, &sealer).await.unwrap();
        assert_ne!(new, kid);
        assert_eq!(active(&pool, &sealer).await.unwrap().0, new);
        let doc = jwks(&pool).await.unwrap();
        assert_eq!(doc["keys"].as_array().unwrap().len(), 2, "the retired key stays published for a while");
        sqlx::query("UPDATE signing_keys SET retired_at = 1 WHERE kid = $1")
            .bind(&kid)
            .execute(&pool)
            .await
            .unwrap();
        let doc = jwks(&pool).await.unwrap();
        assert_eq!(doc["keys"].as_array().unwrap().len(), 1, "then it's removed");

        let elsewhere = tempfile::tempdir().unwrap();
        let other = Sealer::load_or_create(elsewhere.path()).unwrap();
        assert!(matches!(active(&pool, &other).await, Err(KeyError::Sealed)), "unusable without secret.key");
    }
}
