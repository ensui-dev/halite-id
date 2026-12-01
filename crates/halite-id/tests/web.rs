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
