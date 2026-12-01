//! Registering OpenID Connect clients, their secrets and redirect URIs.

use halite_id::clients::{self, ClientError, Kind};
use halite_id::db;

async fn pool() -> (tempfile::TempDir, sqlx::PgPool) {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open(&dir.path().join("data"), &halite_db::testing::database_url().await).await.unwrap();
    (dir, pool)
}

fn uris(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

#[tokio::test]
async fn confidential_clients_get_a_secret_shown_once() {
    let (_d, pool) = pool().await;
    let secret = clients::add(
        &pool,
        "forgejo",
        "Forgejo",
        Kind::Confidential,
        &uris(&["https://git.example.net/user/oauth2/halite-id/callback"]),
        false,
    )
    .await
    .unwrap()
    .expect("a secret");
    assert!(secret.starts_with("hcs_"));
    let stored: (String,) = sqlx::query_as("SELECT secret_hash FROM clients").fetch_one(&pool).await.unwrap();
    assert_ne!(stored.0, secret, "only a hash is stored");
    assert!(clients::authenticate(&pool, "forgejo", &secret).await.unwrap());
    assert!(!clients::authenticate(&pool, "forgejo", "hcs_wrong").await.unwrap());
    assert!(!clients::authenticate(&pool, "nobody", &secret).await.unwrap());

    let newer = clients::new_secret(&pool, "forgejo").await.unwrap();
    assert!(!clients::authenticate(&pool, "forgejo", &secret).await.unwrap(), "the old secret stops working");
    assert!(clients::authenticate(&pool, "forgejo", &newer).await.unwrap());

    let c = clients::find(&pool, "forgejo").await.unwrap().unwrap();
    assert_eq!(
        (c.name.as_str(), c.kind, c.first_party, c.disabled),
        ("Forgejo", Kind::Confidential, false, false)
    );
}

#[tokio::test]
async fn public_clients_have_no_secret_and_rules_are_enforced() {
    let (_d, pool) = pool().await;
    assert_eq!(
        clients::add(
            &pool,
            "halite-app",
            "Halite app",
            Kind::Public,
            &uris(&["dev.ensui.halite:/callback"]),
            true
        )
        .await
        .unwrap(),
        None
    );
    assert!(
        !clients::authenticate(&pool, "halite-app", "").await.unwrap(),
        "public clients never authenticate with a secret"
    );
    assert!(matches!(clients::new_secret(&pool, "halite-app").await, Err(ClientError::NotFound(_))));
    for (id, redirects, expected) in [
        ("Bad Id", vec!["https://a.example/cb"], "client IDs"),
        ("ok", vec![], "redirect URIs"),
        ("ok", vec!["http://evil.example/cb"], "isn't an acceptable redirect URI"),
        ("ok", vec!["https://a.example/cb#x"], "isn't an acceptable redirect URI"),
    ] {
        let err =
            clients::add(&pool, id, "Name", Kind::Confidential, &uris(&redirects), false).await.unwrap_err();
        assert!(err.to_string().contains(expected), "{id} {redirects:?}: {err}");
    }
    assert!(matches!(
        clients::add(&pool, "halite-app", "Again", Kind::Public, &uris(&["dev.ensui.halite:/cb"]), true)
            .await,
        Err(ClientError::Exists(_))
    ));
    assert_eq!(clients::list(&pool).await.unwrap().len(), 1);
    assert!(clients::remove(&pool, "halite-app").await.unwrap());
    assert!(clients::find(&pool, "halite-app").await.unwrap().is_none());
}
