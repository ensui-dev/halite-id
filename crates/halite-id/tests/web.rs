//! The web server: health report, security headers, the same-origin rule, assets.

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use halite_core::About;
use halite_id::{AppState, db, router};
use http_body_util::BodyExt;
use tower::ServiceExt;

async fn app() -> (axum::Router, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open(&dir.path().join("data"), &halite_db::testing::database_url().await).await.unwrap();
    (router(AppState::new(pool, About::new("halite-id", "0.1.0"), "https://id.example.net", None)), dir)
}

#[tokio::test]
async fn health_and_pages_carry_the_shared_hardening() {
    let (app, _dir) = app().await;
    let resp = app.clone().oneshot(Request::get("/healthz").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let h = resp.headers().clone();
    assert_eq!(h[header::CONTENT_SECURITY_POLICY], halite_ui::web::CSP);
    assert_eq!(h[header::STRICT_TRANSPORT_SECURITY], "max-age=31536000");
    assert_eq!(h[header::REFERRER_POLICY], "same-origin");
    let body = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(body.contains(r#""status":"ok""#) && body.contains(r#""name":"halite-id""#));

    let home = app.clone().oneshot(Request::get("/").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(home.status(), StatusCode::SEE_OTHER, "signed-out visitors go to sign-in");
    assert_eq!(home.headers()[header::LOCATION], "/login");
    let page = app.clone().oneshot(Request::get("/login").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let html = String::from_utf8(page.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(
        html.contains("· Halite ID</title>") && html.contains(&halite_ui::assets::STYLESHEET.path),
        "{html}"
    );
    let css = app
        .clone()
        .oneshot(Request::get(halite_ui::assets::STYLESHEET.path.as_str()).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(css.status(), StatusCode::OK);
    let missing = app.oneshot(Request::get("/nope").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn posts_from_other_sites_are_refused() {
    let (app, _dir) = app().await;
    let post = |origin: Option<&'static str>| {
        let mut r = Request::post("/");
        if let Some(o) = origin {
            r = r.header(header::ORIGIN, o);
        }
        r.body(Body::empty()).unwrap()
    };
    assert_eq!(
        app.clone().oneshot(post(Some("https://evil.example"))).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(app.clone().oneshot(post(None)).await.unwrap().status(), StatusCode::FORBIDDEN);
    let ours = app.oneshot(post(Some("https://id.example.net"))).await.unwrap().status();
    assert_ne!(ours, StatusCode::FORBIDDEN, "same-origin posts reach the routes");
}

#[tokio::test]
async fn app_links_are_served_only_for_a_configured_android_app() {
    let (plain, _dir) = app().await;
    for uri in ["/.well-known/assetlinks.json", "/app/deploy/callback"] {
        let resp = plain.clone().oneshot(Request::get(uri).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{uri} without [android_app]");
    }

    let dir = tempfile::tempdir().unwrap();
    let pool = db::open(&dir.path().join("data"), &halite_db::testing::database_url().await).await.unwrap();
    let fingerprint = ["CE"; 32].join(":");
    let app = router(
        AppState::new(pool, About::new("halite-id", "0.1.0"), "https://id.example.net", None)
            .with_android_apps(vec![
                halite_id::config::AndroidApp {
                    name: "Halite Deploy".into(),
                    path: "deploy".into(),
                    package: "dev.ensui.halite.deploy".into(),
                    sha256_cert_fingerprints: vec![fingerprint.clone()],
                },
                halite_id::config::AndroidApp {
                    name: "Halite Vault".into(),
                    path: "vault".into(),
                    package: "dev.ensui.halite.vault".into(),
                    sha256_cert_fingerprints: vec![fingerprint.clone()],
                },
            ]),
    );
    let resp = app
        .clone()
        .oneshot(Request::get("/.well-known/assetlinks.json").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "no redirect: Android doesn't follow them");
    assert_eq!(resp.headers()[header::CONTENT_TYPE], "application/json");
    let doc: serde_json::Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(doc[0]["target"]["sha256_cert_fingerprints"][0], fingerprint.as_str());
    assert_eq!(doc[0]["target"]["namespace"], "android_app");
    assert_eq!(
        (&doc[0]["target"]["package_name"], &doc[1]["target"]["package_name"]),
        (&serde_json::json!("dev.ensui.halite.deploy"), &serde_json::json!("dev.ensui.halite.vault"))
    );

    let resp = app
        .clone()
        .oneshot(Request::get("/app/deploy/callback?code=hco_secret&state=s").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    let page = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(page.contains("Open the Halite Deploy app") && !page.contains("hco_secret"), "{page}");
    for unknown in ["/app/callback", "/app/projects/callback"] {
        let resp = app.clone().oneshot(Request::get(unknown).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{unknown}");
    }
}
