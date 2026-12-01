//! Backups and restore of Halite ID, through `halite-db`'s shared backup code.
//!
//! A backup is a directory `<UTC time>` (e.g. `20261201T030000Z`) holding:
//! - `database.dump`: `pg_dump` of Halite ID's database (safe while serving),
//! - `secret.key`, which seals the ID-token signing keys and client secrets kept in the
//!   database: without it they're lost (apps then need new secrets, and signed-in people
//!   sign in again),
//! - `MANIFEST`: the format, the program version and a SHA-256 of every file.
//!
//! Restoring needs Halite ID stopped (it holds `<data_dir>/halite-id.lock` while serving);
//! see [`halite_db::backup`] for how the database is replaced.

use std::path::{Path, PathBuf};

pub use halite_db::backup::{BackupError, list, stamp};
pub use halite_db::lock::{DataLock, LockError};

use crate::config::Config;

/// The app's name: in the manifest, the lock file and messages.
pub const APP: &str = "halite-id";
/// The files a backup holds besides the database, relative to the data directory.
pub const FILES: [&str; 1] = ["secret.key"];

fn spec(config: &Config) -> halite_db::backup::Spec<'_> {
    halite_db::backup::Spec {
        app: APP,
        version: env!("CARGO_PKG_VERSION"),
        database_url: &config.database_url,
        data_dir: &config.data_dir,
        files: &FILES,
    }
}

/// Makes a backup under `into`, keeping the newest `keep`. Returns its directory.
///
/// # Errors
/// [`BackupError`] if `pg_dump` fails or a file can't be copied.
pub fn create(config: &Config, into: &Path, keep: usize) -> Result<PathBuf, BackupError> {
    halite_db::backup::create(&spec(config), into, keep)
}

/// Checks a backup (checksums, the dump readable).
///
/// # Errors
/// [`BackupError`] describing the first problem.
pub fn verify(config: &Config, backup: &Path) -> Result<(), BackupError> {
    halite_db::backup::verify(&spec(config), backup)
}

/// Restores a backup (Halite ID must be stopped). Returns where the replaced database
/// dump and files were put.
///
/// # Errors
/// [`BackupError`] if Halite ID is running, the backup doesn't verify, or a step fails.
pub fn restore(config: &Config, backup: &Path) -> Result<PathBuf, BackupError> {
    halite_db::backup::restore(&spec(config), backup)
}

/// Takes the data directory's lock (held while serving).
///
/// # Errors
/// [`LockError::Running`] if Halite ID already holds it.
pub fn lock(data_dir: &Path) -> Result<DataLock, LockError> {
    halite_db::lock::lock(data_dir, APP)
}
