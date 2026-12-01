//! The database: the own PostgreSQL database (decision D38), named by
//! `database_url` in the configuration, with migrations embedded in the binary and applied
//! at start. The data directory still holds `secret.key`.

use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

pub use halite_db::PgPool;

/// The database couldn't be opened or migrated.
#[derive(Debug, thiserror::Error)]
pub enum DbError {
    /// The data directory couldn't be created.
    #[error("cannot create the data directory {path}: {source}")]
    Dir {
        /// The directory.
        path: std::path::PathBuf,
        /// Why.
        source: std::io::Error,
    },
    /// The URL isn't usable.
    #[error(transparent)]
    Url(#[from] halite_db::UrlError),
    /// PostgreSQL refused the connection.
    #[error("cannot connect to the database: {0}")]
    Open(#[from] sqlx::Error),
    /// A migration failed.
    #[error("cannot migrate the database: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
}

/// Makes sure the data directory exists (0700), connects to `database_url` and applies
/// pending migrations.
///
/// # Errors
/// [`DbError`] if the directory, connection or migrations fail.
pub async fn open(data_dir: &Path, database_url: &str) -> Result<PgPool, DbError> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(data_dir)
        .map_err(|source| DbError::Dir { path: data_dir.to_owned(), source })?;
    let pool = halite_db::connect(halite_db::options(database_url, "halite-id")?).await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

/// A cheap query proving the database answers.
///
/// # Errors
/// The database error, if it doesn't.
pub async fn ping(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT 1").execute(pool).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[tokio::test]
    async fn opens_migrates_and_reopens() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("data");
        let url = halite_db::testing::database_url().await;
        let pool = open(&dir, &url).await.unwrap();
        ping(&pool).await.unwrap();
        let (created,): (String,) = sqlx::query_as("SELECT value FROM settings WHERE key = 'created_at'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(created.ends_with('Z'));
        pool.close().await;
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        let again = open(&dir, &url).await.unwrap();
        ping(&again).await.unwrap();
    }
}
