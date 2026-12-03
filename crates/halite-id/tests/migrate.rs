//! The one-time move from SQLite: every table of the old schema copies into the new one.

use halite_id::config::Config;
use halite_id::{accounts, db, migrate};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

#[tokio::test]
async fn an_installation_from_before_the_owner_role_gets_one() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("halite.db");
    let lite = SqlitePoolOptions::new()
        .connect_with(SqliteConnectOptions::new().filename(&file).create_if_missing(true))
        .await
        .unwrap();
    sqlx::raw_sql(include_str!("fixtures/sqlite-schema.sql")).execute(&lite).await.unwrap();
    // v0.1.0 had no owner column.
    sqlx::raw_sql(
        "DROP INDEX users_one_owner; ALTER TABLE users DROP COLUMN is_owner;
         INSERT INTO users (login, display_name, email, role, created_at, disabled_at) VALUES
           ('gone', 'Gone', 'g@example.net', 'admin', 50, 60), ('ensui', 'Ensui', 'e@example.net', 'admin', 100, NULL),
           ('rui', 'Rui', 'r@example.net', 'admin', 101, NULL);",
    )
    .execute(&lite)
    .await
    .unwrap();
    lite.close().await;
    let mut config =
        Config::parse("[web]\nlisten = \"127.0.0.1:8081\"\npublic_url = \"https://id.example.net\"\n")
            .unwrap();
    config.data_dir = dir.path().join("data");
    config.database_url = halite_db::testing::database_url().await;
    migrate::from_sqlite(&config, &file).await.unwrap();
    let pool = db::open(&config.data_dir, &config.database_url).await.unwrap();
    let owners: Vec<String> =
        accounts::list(&pool).await.unwrap().into_iter().filter(|u| u.owner).map(|u| u.login).collect();
    assert_eq!(owners, ["ensui"], "the oldest active admin");
}

#[tokio::test]
async fn an_old_installation_moves_across_with_everything() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("halite.db");
    let lite = SqlitePoolOptions::new()
        .connect_with(SqliteConnectOptions::new().filename(&file).create_if_missing(true).foreign_keys(true))
        .await
        .unwrap();
    sqlx::raw_sql(include_str!("fixtures/sqlite-schema.sql")).execute(&lite).await.unwrap();
    sqlx::raw_sql(
        "UPDATE settings SET value = '2026-11-29T02:00:00Z' WHERE key = 'created_at';
         INSERT INTO users (id, login, display_name, email, role, created_at, is_owner, email_verified) VALUES
           (1, 'ensui', 'Ensui', 'Ensui@Example.net', 'admin', 100, 1, 1), (2, 'ruislayer', 'Rui', 'rui@example.net', 'admin', 101, 0, 0);
         INSERT INTO groups (id, name, created_at) VALUES (1, 'deploy-admins', 102);
         INSERT INTO group_members VALUES (1, 1, 103);
         INSERT INTO clients (client_id, name, kind, secret_hash, redirect_uris, first_party, created_at)
           VALUES ('halite-deploy', 'Halite Deploy', 'confidential', 'h', '[\"https://ci/auth/callback\"]', 1, 104);
         INSERT INTO app_roles VALUES ('halite-deploy', 'admin', 'auto', 105);
         INSERT INTO app_role_groups VALUES ('halite-deploy', 'admin', 1);
         INSERT INTO signing_keys VALUES ('k1', x'0102', x'0304', 106, NULL);
         INSERT INTO passkeys (id, user_id, credential_id, alg, public_key, name, created_at) VALUES (5, 1, x'aa', -7, x'bb', 'phone', 107);
         INSERT INTO sessions (token_hash, user_id, stage, csrf, created_at, last_seen_at, expires_at, amr) VALUES ('s', 1, 'full', 'c', 108, 108, 9999999999, 'pwd otp mfa');
         INSERT INTO audit_log (at, actor, action, outcome) VALUES (109, 'ensui', 'signin.code', 'ok');",
    )
    .execute(&lite)
    .await
    .unwrap();
    lite.close().await;

    let mut config =
        Config::parse("[web]\nlisten = \"127.0.0.1:8081\"\npublic_url = \"https://id.example.net\"\n")
            .unwrap();
    config.data_dir = dir.path().join("data");
    config.database_url = halite_db::testing::database_url().await;
    let counts = migrate::from_sqlite(&config, &file).await.unwrap();
    assert_eq!(counts.len(), migrate::TABLES.len());
    assert!(counts.contains(&("users".into(), 2)) && counts.contains(&("passkeys".into(), 1)));

    let pool = db::open(&config.data_dir, &config.database_url).await.unwrap();
    let owner = accounts::find(&pool, "ensui").await.unwrap();
    assert!(owner.owner, "booleans come across");
    let (first_party, verified): (bool, bool) = sqlx::query_as(
        "SELECT c.first_party, u.email_verified FROM clients c, users u WHERE u.login = 'ruislayer'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(first_party && !verified);
    let dup = halite_id::accounts::NewUser {
        login: "other",
        display_name: "Other",
        email: "ENSUI@example.NET",
        role: halite_id::accounts::Role::Member,
    };
    assert!(accounts::add(&pool, &dup).await.is_err(), "emails stay unique ignoring case");
    let (next,): (i64,) = sqlx::query_as(
        "INSERT INTO passkeys (user_id, credential_id, alg, public_key, name, created_at) \
         VALUES (1, '\\xcc', -7, '\\xdd', 'key', 200) RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(next, 6, "ids continue after the copied ones");
    pool.close().await;

    let again = migrate::from_sqlite(&config, &file).await.unwrap_err();
    assert!(again.contains("already has data"), "{again}");
}
