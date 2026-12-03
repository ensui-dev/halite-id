//! Users with names and emails, groups and memberships, and the shared audit schema.

use halite_id::accounts::{self, AccountError, NewUser, Role};
use halite_id::{db, groups};

async fn pool() -> (tempfile::TempDir, sqlx::PgPool) {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open(&dir.path().join("data"), &halite_db::testing::database_url().await).await.unwrap();
    (dir, pool)
}

fn user<'a>(login: &'a str, email: &'a str) -> NewUser<'a> {
    NewUser { login, display_name: "Mario Ferreira", email, role: Role::Member }
}

#[tokio::test]
async fn users_have_a_valid_login_name_and_unique_email() {
    let (_d, pool) = pool().await;
    let link = accounts::add(&pool, &user("mario-f", "mario@example.net")).await.unwrap();
    assert!(link.starts_with("hs1_"));
    let row = accounts::find(&pool, "mario-f").await.unwrap();
    assert_eq!(
        (row.display_name.as_str(), row.email.as_str(), row.role()),
        ("Mario Ferreira", "mario@example.net", Role::Member)
    );
    for (login, email, expected) in [
        ("Bad", "x@example.net", "logins use"),
        ("ok", "not-an-email", "isn't an email"),
        ("ok", "a@b", "isn't an email"),
        ("ok", "a b@example.net", "isn't an email"),
    ] {
        let err = accounts::add(&pool, &user(login, email)).await.unwrap_err();
        assert!(err.to_string().contains(expected), "{login} {email}: {err}");
    }
    let blank = NewUser { login: "x", display_name: "  ", email: "x@example.net", role: Role::Member };
    assert!(matches!(accounts::add(&pool, &blank).await, Err(AccountError::Invalid(_))));
    assert!(
        matches!(
            accounts::add(&pool, &user("other", "MARIO@example.net")).await,
            Err(AccountError::Exists(_))
        ),
        "emails are unique, ignoring case"
    );
    assert!(matches!(
        accounts::add(&pool, &user("mario-f", "new@example.net")).await,
        Err(AccountError::Exists(_))
    ));

    accounts::update_profile(&pool, "mario-f", "Mário F.", "mf@example.net").await.unwrap();
    let row = accounts::find(&pool, "mario-f").await.unwrap();
    assert_eq!((row.display_name.as_str(), row.email.as_str()), ("Mário F.", "mf@example.net"));
    accounts::add(&pool, &user("someone", "someone@example.net")).await.unwrap();
    assert!(matches!(
        accounts::update_profile(&pool, "someone", "S", "mf@example.net").await,
        Err(AccountError::Exists(_))
    ));
    assert!(matches!(
        accounts::update_profile(&pool, "ghost", "G", "g@example.net").await,
        Err(AccountError::NotFound(_))
    ));
}

#[tokio::test]
async fn groups_hold_users_and_name_the_claim() {
    let (_d, pool) = pool().await;
    accounts::add(&pool, &user("mario-f", "mario@example.net")).await.unwrap();
    accounts::add(&pool, &user("rui-c", "rui@example.net")).await.unwrap();
    groups::add(&pool, "deployers", "Can deploy in Halite Deploy").await.unwrap();
    groups::add(&pool, "admins", "").await.unwrap();
    assert!(matches!(groups::add(&pool, "deployers", "").await, Err(groups::GroupError::Exists(_))));
    assert!(matches!(groups::add(&pool, "Bad Name", "").await, Err(groups::GroupError::BadName)));

    groups::add_member(&pool, "deployers", "mario-f").await.unwrap();
    groups::add_member(&pool, "deployers", "mario-f").await.unwrap();
    groups::add_member(&pool, "deployers", "rui-c").await.unwrap();
    groups::add_member(&pool, "admins", "mario-f").await.unwrap();
    assert!(matches!(
        groups::add_member(&pool, "nope", "mario-f").await,
        Err(groups::GroupError::NotFound(_))
    ));
    assert!(matches!(
        groups::add_member(&pool, "admins", "ghost").await,
        Err(groups::GroupError::NotFound(_))
    ));
    assert_eq!(groups::members(&pool, "deployers").await.unwrap(), ["mario-f", "rui-c"]);
    let mario = accounts::find(&pool, "mario-f").await.unwrap();
    assert_eq!(groups::of_user(&pool, mario.id).await.unwrap(), ["admins", "deployers"]);
    let listed = groups::list(&pool).await.unwrap();
    assert_eq!(
        listed.iter().map(|g| (g.name.as_str(), g.members)).collect::<Vec<_>>(),
        [("admins", 1), ("deployers", 2)]
    );

    assert!(groups::remove_member(&pool, "deployers", "rui-c").await.unwrap());
    assert!(!groups::remove_member(&pool, "deployers", "rui-c").await.unwrap());
    assert!(groups::remove(&pool, "admins").await.unwrap());
    assert_eq!(
        groups::of_user(&pool, mario.id).await.unwrap(),
        ["deployers"],
        "memberships go with the group"
    );
}

#[test]
fn the_audit_migration_is_the_shared_schema() {
    let migration = include_str!("../migrations/0002_audit.sql");
    assert_eq!(
        migration,
        halite_audit::SCHEMA,
        "keep migrations/0002_audit.sql identical to halite-audit's schema"
    );
}

#[tokio::test]
async fn a_reset_leaves_nothing_from_before_working() {
    // A reset is for a lost or compromised device or account: passkeys, recovery codes,
    // sessions and the tokens apps hold must all stop working, not just the password.
    let (_d, pool) = pool().await;
    accounts::add(&pool, &user("mario-f", "mario@example.net")).await.unwrap();
    let id = accounts::find(&pool, "mario-f").await.unwrap().id;
    for (sql, binds) in [
        (
            "INSERT INTO clients (client_id, name, kind, redirect_uris, created_at) VALUES ('app', 'App', 'public', '[]', 0)",
            0,
        ),
        (
            "INSERT INTO passkeys (user_id, credential_id, alg, public_key, name, created_at) VALUES ($1, '\\x01', -7, '\\x02', 'phone', 0)",
            1,
        ),
        ("INSERT INTO recovery_codes (user_id, code_hash, created_at) VALUES ($1, 'h', 0)", 1),
        (
            "INSERT INTO access_tokens (token_hash, family, client_id, user_id, scope, expires_at) VALUES ('a', 'f', 'app', $1, 'openid', 9999999999)",
            1,
        ),
        (
            "INSERT INTO refresh_tokens (token_hash, family, client_id, user_id, scope, auth_time, created_at, expires_at) VALUES ('r', 'f', 'app', $1, 'openid', 0, 0, 9999999999)",
            1,
        ),
    ] {
        let q = sqlx::query(sql);
        let q = if binds == 1 { q.bind(id) } else { q };
        q.execute(&pool).await.unwrap();
    }
    accounts::reset(&pool, "mario-f").await.unwrap();
    let count = |sql: &'static str| {
        let pool = pool.clone();
        async move { sqlx::query_as::<_, (i64,)>(sql).bind(id).fetch_one(&pool).await.unwrap().0 }
    };
    assert_eq!(count("SELECT count(*) FROM passkeys WHERE user_id = $1").await, 0, "passkeys");
    assert_eq!(count("SELECT count(*) FROM recovery_codes WHERE user_id = $1").await, 0, "recovery codes");
    assert_eq!(
        count("SELECT count(*) FROM access_tokens WHERE user_id = $1 AND revoked_at IS NULL").await,
        0,
        "access tokens"
    );
    assert_eq!(
        count("SELECT count(*) FROM refresh_tokens WHERE user_id = $1 AND revoked_at IS NULL").await,
        0,
        "refresh tokens"
    );
}
