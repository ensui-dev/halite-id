//! OpenID Connect discovery and JWKS.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use halite_core::About;
use halite_id::{AppState, db, router};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

const ISSUER: &str = "https://id.example.net";

async fn app() -> (axum::Router, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let pool = db::open(&data, &halite_db::testing::database_url().await).await.unwrap();
    let keys = Arc::new(halite_id::secrets::Sealer::load_or_create(&data).unwrap());
    (router(AppState::new(pool, About::new("halite-id", "0.1.0"), ISSUER, None).with_keys(keys)), dir)
}

async fn json(app: &axum::Router, uri: &str) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(Request::get(uri).body(Body::empty()).unwrap()).await.unwrap();
    let status = resp.status();
    (status, serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap())
}

#[tokio::test]
async fn discovery_describes_the_provider() {
    let (app, _dir) = app().await;
    let (status, doc) = json(&app, "/.well-known/openid-configuration").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(doc["issuer"], ISSUER);
    for (key, value) in [
        ("authorization_endpoint", "https://id.example.net/authorize"),
        ("token_endpoint", "https://id.example.net/token"),
        ("userinfo_endpoint", "https://id.example.net/userinfo"),
        ("jwks_uri", "https://id.example.net/jwks"),
        ("end_session_endpoint", "https://id.example.net/logout"),
        ("revocation_endpoint", "https://id.example.net/revoke"),
    ] {
        assert_eq!(doc[key], value, "{key}");
    }
    assert_eq!(doc["id_token_signing_alg_values_supported"], serde_json::json!(["ES256"]));
    assert_eq!(doc["code_challenge_methods_supported"], serde_json::json!(["S256"]));
    assert_eq!(doc["response_types_supported"], serde_json::json!(["code"]));
    assert!(doc["scopes_supported"].as_array().unwrap().iter().any(|s| s == "groups"));
}

#[tokio::test]
async fn the_jwks_publishes_one_es256_key() {
    let (app, _dir) = app().await;
    let (status, doc) = json(&app, "/jwks").await;
    assert_eq!(status, StatusCode::OK);
    let keys = doc["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    let k = &keys[0];
    assert_eq!(
        (k["kty"].as_str(), k["crv"].as_str(), k["alg"].as_str(), k["use"].as_str()),
        (Some("EC"), Some("P-256"), Some("ES256"), Some("sig"))
    );
    assert_eq!(k["x"].as_str().unwrap().len(), 43);
    assert!(k.get("d").is_none());
    let (_, again) = json(&app, "/jwks").await;
    assert_eq!(again["keys"][0]["kid"], k["kid"], "the same key until rotated");
}
