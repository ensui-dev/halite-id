//! The authorization endpoint: request checks, sign-in round trip, consent, codes.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use halite_auth::totp;
use halite_core::About;
use halite_id::accounts::{self, NewUser, Origin, Role};
use halite_id::clients::{self, Kind};
use halite_id::{AppState, db, router};
use http_body_util::BodyExt;
use tower::ServiceExt;

const ISSUER: &str = "http://localhost:8081";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"; // RFC 7636 appendix B
const FORGEJO: &str = "https://git.example.net/user/oauth2/halite-id/callback";

struct Site {
    app: axum::Router,
    pool: sqlx::SqlitePool,
    _dir: tempfile::TempDir,
}

async fn site() -> Site {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let pool = db::open(&data).await.unwrap();
    let keys = Arc::new(halite_id::secrets::Sealer::load_or_create(&data).unwrap());
    let state = AppState::new(pool.clone(), About::new("halite-id", "0.1.0"), ISSUER, None).with_keys(keys);
    clients::add(&pool, "forgejo", "Forgejo", Kind::Confidential, &[FORGEJO.to_owned()], false)
        .await
        .unwrap();
    clients::add(
        &pool,
        "cicd",
        "Halite CI/CD",
        Kind::Confidential,
        &["https://ci.example.net/auth/callback".to_owned()],
        true,
    )
    .await
    .unwrap();
    clients::add(&pool, "app", "Halite app", Kind::Public, &["dev.ensui.halite:/callback".to_owned()], true)
        .await
        .unwrap();
    Site { app: router(state), pool, _dir: dir }
}

/// A signed-in member; returns (cookie, csrf).
async fn signed_in(s: &Site) -> (String, String) {
    let link = accounts::add(
        &s.pool,
        &NewUser {
            login: "mario-f",
            display_name: "Mario F",
            email: "mario@example.net",
            role: Role::Member,
        },
    )
    .await
    .unwrap();
    let secret = totp::base32_encode(&totp::new_secret());
    let step =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / totp::STEP;
    let code = |st: u64| format!("{:06}", totp::code_at(&totp::base32_decode(&secret).unwrap(), st));
    accounts::complete_setup(&s.pool, &link, "a long enough passphrase".into(), &secret, &code(step - 1))
        .await
        .unwrap();
    let pending =
        accounts::sign_in_password(&s.pool, "mario-f", "a long enough passphrase".into(), &Origin::default())
            .await
            .unwrap();
    let full = accounts::sign_in_code(&s.pool, &pending, &code(step), &Origin::default()).await.unwrap();
    let csrf = accounts::session(&s.pool, &full).await.unwrap().unwrap().csrf;
    (format!("halite_id={full}"), csrf)
}

async fn get(s: &Site, cookie: Option<&str>, uri: &str) -> (StatusCode, Option<String>, String) {
    let mut req = Request::get(uri);
    if let Some(c) = cookie {
        req = req.header(header::COOKIE, c);
    }
    let resp = s.app.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
    let status = resp.status();
    let location = resp.headers().get(header::LOCATION).map(|v| v.to_str().unwrap().to_owned());
    (
        status,
        location,
        String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap(),
    )
}

fn query_of(location: &str, key: &str) -> Option<String> {
    let q = location.split_once('?')?.1;
    q.split('&')
        .find_map(|kv| kv.strip_prefix(&format!("{key}=")))
        .map(|v| v.replace("%3A", ":").replace("%2F", "/").replace("%20", " "))
}

fn auth(client: &str, redirect: &str, extra: &str) -> String {
    let enc = |s: &str| s.replace(':', "%3A").replace('/', "%2F");
    format!(
        "/authorize?response_type=code&client_id={client}&redirect_uri={}&scope=openid%20profile%20email%20groups&state=st4te&nonce=n0nce{extra}",
        enc(redirect)
    )
}

#[tokio::test]
async fn bad_clients_and_redirects_get_a_page_not_a_redirect() {
    let s = site().await;
    let (status, loc, body) = get(&s, None, &auth("nobody", FORGEJO, "")).await;
    assert_eq!((status, loc), (StatusCode::BAD_REQUEST, None));
    assert!(body.contains("isn&#39;t registered") || body.contains("isn't registered"));
    let (status, loc, _) = get(&s, None, &auth("forgejo", "https://evil.example/cb", "")).await;
    assert_eq!((status, loc), (StatusCode::BAD_REQUEST, None), "never redirect to an unregistered address");
}

#[tokio::test]
async fn request_errors_go_back_to_the_app() {
    let s = site().await;
    let (cookie, _) = signed_in(&s).await;
    let (_, loc, _) = get(
        &s,
        Some(&cookie),
        &auth("forgejo", FORGEJO, "").replace("response_type=code", "response_type=token"),
    )
    .await;
    let loc = loc.unwrap();
    assert!(
        loc.starts_with(FORGEJO) && query_of(&loc, "error").as_deref() == Some("unsupported_response_type"),
        "{loc}"
    );
    assert_eq!(query_of(&loc, "state").as_deref(), Some("st4te"));
    let (_, loc, _) = get(&s, Some(&cookie), &auth("forgejo", FORGEJO, "").replace("openid%20", "")).await;
    assert_eq!(query_of(&loc.unwrap(), "error").as_deref(), Some("invalid_scope"));
    let (_, loc, _) = get(&s, Some(&cookie), &auth("app", "dev.ensui.halite:/callback", "")).await;
    let loc = loc.unwrap();
    assert!(loc.starts_with("dev.ensui.halite:/callback?"), "{loc}");
    assert_eq!(query_of(&loc, "error").as_deref(), Some("invalid_request"), "public clients need PKCE");
    let (_, loc, _) = get(
        &s,
        Some(&cookie),
        &auth(
            "app",
            "dev.ensui.halite:/callback",
            &format!("&code_challenge={CHALLENGE}&code_challenge_method=plain"),
        ),
    )
    .await;
    assert_eq!(query_of(&loc.unwrap(), "error").as_deref(), Some("invalid_request"), "only S256");
}

#[tokio::test]
async fn signed_out_people_sign_in_and_come_back() {
    let s = site().await;
    let (status, loc, _) = get(&s, None, &auth("cicd", "https://ci.example.net/auth/callback", "")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let loc = loc.unwrap();
    assert!(loc.starts_with("/login?next=%2Fauthorize%3Fresponse_type%3Dcode%26client_id%3Dcicd"), "{loc}");
    let (_, loc, _) =
        get(&s, None, &auth("cicd", "https://ci.example.net/auth/callback", "&prompt=none")).await;
    assert_eq!(query_of(&loc.unwrap(), "error").as_deref(), Some("login_required"));
}

#[tokio::test]
async fn first_party_apps_get_a_code_at_once() {
    let s = site().await;
    let (cookie, _) = signed_in(&s).await;
    let (status, loc, _) = get(
        &s,
        Some(&cookie),
        &auth(
            "app",
            "dev.ensui.halite:/callback",
            &format!("&code_challenge={CHALLENGE}&code_challenge_method=S256"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let loc = loc.unwrap();
    let code = query_of(&loc, "code").expect("a code");
    assert!(code.starts_with("hco_"));
    assert_eq!(query_of(&loc, "state").as_deref(), Some("st4te"));
    assert_eq!(query_of(&loc, "iss").as_deref(), Some(ISSUER));
    let row: (String, String, Option<String>, Option<String>, i64, i64) =
        sqlx::query_as("SELECT client_id, scope, nonce, code_challenge, expires_at - created_at, used_at IS NULL FROM auth_codes").fetch_one(&s.pool).await.unwrap();
    assert_eq!(
        row,
        (
            "app".into(),
            "openid profile email groups".into(),
            Some("n0nce".into()),
            Some(CHALLENGE.into()),
            60,
            1
        )
    );
    let stored: (String,) =
        sqlx::query_as("SELECT code_hash FROM auth_codes").fetch_one(&s.pool).await.unwrap();
    assert_ne!(stored.0, code, "only a hash is stored");
}

#[tokio::test]
async fn third_party_apps_ask_for_consent_once() {
    let s = site().await;
    let (cookie, csrf) = signed_in(&s).await;
    let (status, loc, page) = get(&s, Some(&cookie), &auth("forgejo", FORGEJO, "")).await;
    assert_eq!((status, loc), (StatusCode::OK, None));
    assert!(page.contains("Sign in to Forgejo?") && page.contains("see your email address"));
    let (_, loc, _) = get(&s, Some(&cookie), &auth("forgejo", FORGEJO, "&prompt=none")).await;
    assert_eq!(query_of(&loc.unwrap(), "error").as_deref(), Some("consent_required"));

    let post = |decision: &str| {
        let body = format!(
            "_csrf={csrf}&decision={decision}&response_type=code&client_id=forgejo&redirect_uri={}&scope=openid%20profile%20email%20groups&state=st4te",
            FORGEJO.replace(':', "%3A").replace('/', "%2F")
        );
        Request::post("/authorize")
            .header(header::COOKIE, &cookie)
            .header(header::ORIGIN, ISSUER)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap()
    };
    let denied = s.app.clone().oneshot(post("deny")).await.unwrap();
    let loc = denied.headers()[header::LOCATION].to_str().unwrap().to_owned();
    assert_eq!(query_of(&loc, "error").as_deref(), Some("access_denied"));
    let allowed = s.app.clone().oneshot(post("allow")).await.unwrap();
    let loc = allowed.headers()[header::LOCATION].to_str().unwrap().to_owned();
    assert!(loc.starts_with(FORGEJO) && query_of(&loc, "code").is_some(), "{loc}");
    let (status, loc, _) = get(&s, Some(&cookie), &auth("forgejo", FORGEJO, "")).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "consent remembered");
    assert!(query_of(&loc.unwrap(), "code").is_some());
    let audited = halite_audit::recent(&s.pool, 20).await.unwrap();
    assert!(audited.iter().any(|e| e.action == "oidc.consent" && e.outcome == "denied"));
    assert!(audited.iter().any(|e| e.action == "oidc.authorize" && e.target.as_deref() == Some("forgejo")));
}
