//! Backups while serving, restore onto a new server or over existing data, refusal while
//! Halite ID runs, and checks on damaged backups.

use std::path::Path;

use halite_id::accounts::{self, NewUser, Role};
use halite_id::backup::{self, BackupError, LockError};
use halite_id::config::Config;
use halite_id::db;

async fn config_at(data: &Path) -> Config {
    let mut c =
        Config::parse("[web]\nlisten = \"127.0.0.1:8081\"\npublic_url = \"https://id.example.net\"\n")
            .unwrap();
    c.data_dir = data.to_owned();
    c.database_url = halite_db::testing::database_url().await;
    c
}

fn user(login: &str) -> NewUser<'_> {
    NewUser { login, display_name: "Someone", email: "someone@example.net", role: Role::Member }
}

#[tokio::test]
async fn a_backup_restores_the_database_and_secret_key() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_at(&dir.path().join("data")).await;
    let pool = db::open(&config.data_dir, &config.database_url).await.unwrap();
    halite_id::secrets::Sealer::load_or_create(&config.data_dir).unwrap();
    accounts::add(&pool, &user("mario-f")).await.unwrap();
    let serving = backup::lock(&config.data_dir).unwrap();
    let made = backup::create(&config, &dir.path().join("backups"), 14).unwrap();
    backup::verify(&config, &made).unwrap();
    assert!(matches!(
        backup::restore(&config, &made, None),
        Err(BackupError::Lock(LockError::Running { .. }))
    ));
    drop(serving);

    let fresh = config_at(&dir.path().join("new-server")).await;
    backup::restore(&fresh, &made, None).unwrap();
    let restored = db::open(&fresh.data_dir, &fresh.database_url).await.unwrap();
    assert_eq!(accounts::find(&restored, "mario-f").await.unwrap().login, "mario-f");
    assert_eq!(
        std::fs::read(fresh.data_dir.join("secret.key")).unwrap(),
        std::fs::read(config.data_dir.join("secret.key")).unwrap(),
        "secret.key came along"
    );

    let other = NewUser { email: "later@example.net", ..user("later") };
    accounts::add(&pool, &other).await.unwrap();
    pool.close().await;
    let aside = backup::restore(&config, &made, None).unwrap().aside;
    assert!(aside.join("database.dump").is_file() && aside.join("secret.key").is_file());
    let back = db::open(&config.data_dir, &config.database_url).await.unwrap();
    assert!(accounts::find(&back, "later").await.is_err(), "the state from the backup");

    std::fs::write(made.join("secret.key"), [0u8; 32]).unwrap();
    assert!(backup::verify(&config, &made).unwrap_err().to_string().contains("checksum"));
}
