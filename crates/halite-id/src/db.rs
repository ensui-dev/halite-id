//! The database: one SQLite file in the data directory, WAL mode, foreign keys on,
//! migrations embedded in the binary and applied at start.

use std::os::unix::fs::DirBuilderExt;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteSynchronous,
};

/// The database couldn't be opened or migrated.
#[derive(Debug, thiserror::Error)]
pub enum DbError {
    /// A database file's permissions couldn't be made private.
    #[error("cannot make {path} private (0600): {source}")]
    Permissions {
        /// The file.
        path: std::path::PathBuf,
        /// Why.
        source: std::io::Error,
    },
    /// The data directory couldn't be created.
    #[error("cannot create the data directory {path}: {source}")]
    Dir {
        /// The directory.
        path: std::path::PathBuf,
        /// Why.
        source: std::io::Error,
    },
    /// SQLite refused to open the file.
    #[error("cannot open the database: {0}")]
    Open(#[from] sqlx::Error),
    /// A migration failed.
    #[error("cannot migrate the database: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
}

/// Opens (creating if needed) `<data_dir>/halite.db` and applies pending migrations.
///
/// # Errors
/// [`DbError`] if the directory, file or migrations fail.
pub async fn open(data_dir: &Path) -> Result<SqlitePool, DbError> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(data_dir)
        .map_err(|source| DbError::Dir { path: data_dir.to_owned(), source })?;
    let path = data_dir.join("halite.db");
    let options = SqliteConnectOptions::from_str(&format!("sqlite://{}", path.display()))?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));
    let pool = SqlitePoolOptions::new().max_connections(4).connect_with(options).await?;
    // Private whatever the umask was when it was created (e.g. by an admin command run
    // from a shell): SQLite gives the WAL and shared-memory files the database's mode.
    for suffix in ["", "-wal", "-shm"] {
        let file = data_dir.join(format!("halite.db{suffix}"));
        if file.exists() {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
                .map_err(|source| DbError::Permissions { path: file.clone(), source })?;
        }
    }
    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

/// A cheap query proving the database answers.
///
/// # Errors
/// The database error, if it doesn't.
pub async fn ping(pool: &SqlitePool) -> Result<(), sqlx::Error> {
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
        let pool = open(&dir).await.unwrap();
        ping(&pool).await.unwrap();
        let (created,): (String,) = sqlx::query_as("SELECT value FROM settings WHERE key = 'created_at'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(created.ends_with('Z'));
        let (mode,): (String,) = sqlx::query_as("PRAGMA journal_mode").fetch_one(&pool).await.unwrap();
        let file_mode = std::fs::metadata(dir.join("halite.db")).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600, "the database file is private");
        assert_eq!(mode, "wal");
        pool.close().await;
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        let again = open(&dir).await.unwrap();
        ping(&again).await.unwrap();
    }
}
