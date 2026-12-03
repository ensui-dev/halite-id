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
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const FORGEJO: &str = "https://git.example.net/user/oauth2/halite-id/callback";

struct Site {
    app: axum::Router,
    pool: sqlx::PgPool,
    forgejo_secret: String,
    _dir: tempfile::TempDir,
}

async fn site() -> Site {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let pool = db::open(&data, &halite_db::testing::database_url().await).await.unwrap();
    let keys = Arc::new(halite_id::secrets::Sealer::load_or_create(&data).unwrap());
    let state = AppState::new(pool.clone(), About::new("halite-id", "0.1.0"), ISSUER, None).with_keys(keys);
    let forgejo_secret =
        clients::add(&pool, "forgejo", "Forgejo", Kind::Confidential, &[FORGEJO.to_owned()], false)
            .await
            .unwrap()
            .unwrap();
    clients::add(
        &pool,
        "deploy",
        "Halite Deploy",
        Kind::Confidential,
        &["https://ci.example.net/auth/callback".to_owned()],
        true,
    )
    .await
    .unwrap();
    clients::add(&pool, "app", "Halite app", Kind::Public, &["dev.ensui.halite:/callback".to_owned()], true)
        .await
        .unwrap();
    Site { app: router(state), pool, forgejo_secret, _dir: dir }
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
    // Never in a step's last seconds: setup sends the previous step's code, which must still
    // be inside the server's one-step window when it's checked.
    let step = loop {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        if now % totp::STEP < totp::STEP - 5 {
            break now / totp::STEP;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    };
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

/// Where a form post's "continue" page sends the browser: posts that end on another
/// site get a page with a meta refresh, not a redirect (CSP `form-action` blocks those).
async fn continued(resp: axum::response::Response) -> String {
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(!resp.headers().contains_key(header::LOCATION));
    let page = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    let start = page.find("url='").expect("a meta refresh") + 5;
    let end = start + page[start..].find('\'').unwrap();
    page[start..end].replace("&amp;", "&")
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
    let (status, loc, _) = get(&s, None, &auth("deploy", "https://ci.example.net/auth/callback", "")).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let loc = loc.unwrap();
    assert!(loc.starts_with("/login?next=%2Fauthorize%3Fresponse_type%3Dcode%26client_id%3Ddeploy"), "{loc}");
    let (_, loc, _) =
        get(&s, None, &auth("deploy", "https://ci.example.net/auth/callback", "&prompt=none")).await;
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
    let row: (String, String, Option<String>, Option<String>, i64, bool) =
        sqlx::query_as("SELECT client_id, scope, nonce, code_challenge, expires_at - created_at, used_at IS NULL FROM auth_codes").fetch_one(&s.pool).await.unwrap();
    assert_eq!(
        row,
        (
            "app".into(),
            "openid profile email groups".into(),
            Some("n0nce".into()),
            Some(CHALLENGE.into()),
            60,
            true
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
    let loc = continued(s.app.clone().oneshot(post("deny")).await.unwrap()).await;
    assert_eq!(query_of(&loc, "error").as_deref(), Some("access_denied"));
    let loc = continued(s.app.clone().oneshot(post("allow")).await.unwrap()).await;
    assert!(loc.starts_with(FORGEJO) && query_of(&loc, "code").is_some(), "{loc}");
    let (status, loc, _) = get(&s, Some(&cookie), &auth("forgejo", FORGEJO, "")).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "consent remembered");
    assert!(query_of(&loc.unwrap(), "code").is_some());
    let audited = halite_audit::recent(&s.pool, 20).await.unwrap();
    assert!(audited.iter().any(|e| e.action == "oidc.consent" && e.outcome == "denied"));
    assert!(audited.iter().any(|e| e.action == "oidc.authorize" && e.target.as_deref() == Some("forgejo")));
}

// ---------- token endpoint and userinfo ----------

use serde_json::Value;

async fn token(s: &Site, basic: Option<(&str, &str)>, form: &str) -> (StatusCode, Value) {
    let mut req = Request::post("/token").header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some((id, secret)) = basic {
        let raw = format!("{id}:{secret}");
        req = req.header(header::AUTHORIZATION, format!("Basic {}", b64(raw.as_bytes())));
    }
    let resp = s.app.clone().oneshot(req.body(Body::from(form.to_owned())).unwrap()).await.unwrap();
    let status = resp.status();
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    (status, serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap())
}

fn b64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= c.len() { char::from(T[((n >> (18 - 6 * i)) & 63) as usize]) } else { '=' });
        }
    }
    out
}

fn b64url_decode(s: &str) -> Vec<u8> {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let (mut buf, mut bits, mut out) = (0u32, 0, Vec::new());
    for c in s.bytes() {
        buf = (buf << 6) | u32::try_from(T.iter().position(|&x| x == c).unwrap()).unwrap();
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buf >> bits) & 0xff).unwrap());
        }
    }
    out
}

/// Checks an ID token's ES256 signature against the published JWKS; returns its claims.
async fn verified_claims(s: &Site, jwt: &str) -> Value {
    let (_, _, jwks) = get(s, None, "/jwks").await;
    let jwks: Value = serde_json::from_str(&jwks).unwrap();
    let parts: Vec<&str> = jwt.split('.').collect();
    let header: Value = serde_json::from_slice(&b64url_decode(parts[0])).unwrap();
    let key =
        jwks["keys"].as_array().unwrap().iter().find(|k| k["kid"] == header["kid"]).expect("kid published");
    let mut point = vec![4u8];
    point.extend(b64url_decode(key["x"].as_str().unwrap()));
    point.extend(b64url_decode(key["y"].as_str().unwrap()));
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, &point)
        .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &b64url_decode(parts[2]))
        .expect("ID token verifies with the published key");
    serde_json::from_slice(&b64url_decode(parts[1])).unwrap()
}

async fn app_code(s: &Site, cookie: &str) -> String {
    let (_, loc, _) = get(
        s,
        Some(cookie),
        &auth(
            "app",
            "dev.ensui.halite:/callback",
            &format!("&code_challenge={CHALLENGE}&code_challenge_method=S256"),
        ),
    )
    .await;
    query_of(&loc.unwrap(), "code").unwrap()
}

#[tokio::test]
async fn codes_become_verified_id_tokens_and_userinfo_works() {
    let s = site().await;
    let (cookie, _) = signed_in(&s).await;
    halite_id::groups::add(&s.pool, "deployers", "").await.unwrap();
    halite_id::groups::add_member(&s.pool, "deployers", "mario-f").await.unwrap();
    let code = app_code(&s, &cookie).await;
    let form = format!(
        "grant_type=authorization_code&client_id=app&code={code}&redirect_uri=dev.ensui.halite%3A%2Fcallback&code_verifier={VERIFIER}"
    );
    let (status, body) = token(&s, None, &form).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!((body["token_type"].as_str(), body["expires_in"].as_i64()), (Some("Bearer"), Some(600)));
    let claims = verified_claims(&s, body["id_token"].as_str().unwrap()).await;
    let mario = accounts::find(&s.pool, "mario-f").await.unwrap();
    assert_eq!(claims["iss"], ISSUER);
    assert_eq!(claims["aud"], "app");
    assert_eq!(claims["sub"], mario.id.to_string());
    assert_eq!(claims["nonce"], "n0nce");
    assert_eq!(
        (claims["preferred_username"].as_str(), claims["email"].as_str()),
        (Some("mario-f"), Some("mario@example.net"))
    );
    assert_eq!(claims["groups"], serde_json::json!(["deployers"]));
    assert_eq!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(), 600);

    let resp = s
        .app
        .clone()
        .oneshot(
            Request::get("/userinfo")
                .header(header::AUTHORIZATION, format!("Bearer {}", body["access_token"].as_str().unwrap()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let info: Value = serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        (info["sub"].as_str(), info["name"].as_str()),
        (Some(mario.id.to_string().as_str()), Some("Mario F"))
    );
    let bad = s
        .app
        .clone()
        .oneshot(
            Request::get("/userinfo")
                .header(header::AUTHORIZATION, "Bearer hat_nope")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);

    let (status, again) = token(&s, None, &form).await;
    assert_eq!(
        (status, again["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_grant")),
        "codes work once"
    );
    let r = s
        .app
        .clone()
        .oneshot(
            Request::get("/userinfo")
                .header(header::AUTHORIZATION, format!("Bearer {}", body["access_token"].as_str().unwrap()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "reusing the code revoked what it produced");
}

#[tokio::test]
async fn token_requests_are_checked() {
    let s = site().await;
    let (cookie, csrf) = signed_in(&s).await;
    let code = app_code(&s, &cookie).await;
    let base = format!(
        "grant_type=authorization_code&client_id=app&code={code}&redirect_uri=dev.ensui.halite%3A%2Fcallback"
    );
    let (_, body) =
        token(&s, None, &format!("{base}&code_verifier=wrong-wrong-wrong-wrong-wrong-wrong-wrong-wrong"))
            .await;
    assert_eq!(body["error"], "invalid_grant", "PKCE verifier must match");
    let (_, body) =
        token(&s, None, &base.replace("dev.ensui.halite%3A%2Fcallback", "dev.ensui.halite%3A%2Fother")).await;
    assert_eq!(body["error"], "invalid_grant", "redirect_uri must match");
    let (status, body) = token(&s, None, "grant_type=password&client_id=app").await;
    assert_eq!((status, body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("unsupported_grant_type")));
    let (status, body) = token(&s, None, "grant_type=authorization_code&code=x").await;
    assert_eq!((status, body["error"].as_str()), (StatusCode::UNAUTHORIZED, Some("invalid_client")));
    let (status, _) = token(&s, Some(("forgejo", "hcs_wrong")), "grant_type=authorization_code&code=x").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "wrong client secret");

    // A confidential client with HTTP Basic, after consent.
    let consent = Request::post("/authorize")
        .header(header::COOKIE, &cookie)
        .header(header::ORIGIN, ISSUER)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "_csrf={csrf}&decision=allow&response_type=code&client_id=forgejo&redirect_uri={}&scope=openid%20email&state=s",
            FORGEJO.replace(':', "%3A").replace('/', "%2F")
        )))
        .unwrap();
    let resp = s.app.clone().oneshot(consent).await.unwrap();
    let code = query_of(&continued(resp).await, "code").unwrap();
    let form = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}",
        FORGEJO.replace(':', "%3A").replace('/', "%2F")
    );
    let (status, body) = token(&s, Some(("forgejo", &s.forgejo_secret)), &form).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let claims = verified_claims(&s, body["id_token"].as_str().unwrap()).await;
    assert!(
        claims.get("email").is_some() && claims.get("groups").is_none(),
        "only the granted scopes' claims"
    );
}

#[tokio::test]
async fn refresh_tokens_rotate_and_reuse_ends_the_sign_in() {
    let s = site().await;
    let (cookie, _) = signed_in(&s).await;
    let code = app_code(&s, &cookie).await;
    let (_, first) = token(&s, None, &format!("grant_type=authorization_code&client_id=app&code={code}&redirect_uri=dev.ensui.halite%3A%2Fcallback&code_verifier={VERIFIER}")).await;
    let r1 = first["refresh_token"].as_str().unwrap().to_owned();
    let (status, second) =
        token(&s, None, &format!("grant_type=refresh_token&client_id=app&refresh_token={r1}")).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    let r2 = second["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(r1, r2, "rotated");
    assert!(verified_claims(&s, second["id_token"].as_str().unwrap()).await.get("nonce").is_none());

    let (_, reused) =
        token(&s, None, &format!("grant_type=refresh_token&client_id=app&refresh_token={r1}")).await;
    assert_eq!(reused["error"], "invalid_grant");
    let (_, after) =
        token(&s, None, &format!("grant_type=refresh_token&client_id=app&refresh_token={r2}")).await;
    assert_eq!(after["error"], "invalid_grant", "reusing an old token revoked the whole chain");

    let code = app_code(&s, &cookie).await;
    let (_, fresh) = token(&s, None, &format!("grant_type=authorization_code&client_id=app&code={code}&redirect_uri=dev.ensui.halite%3A%2Fcallback&code_verifier={VERIFIER}")).await;
    accounts::disable(&s.pool, "mario-f").await.unwrap();
    let (_, disabled_refresh) = token(
        &s,
        None,
        &format!(
            "grant_type=refresh_token&client_id=app&refresh_token={}",
            fresh["refresh_token"].as_str().unwrap()
        ),
    )
    .await;
    assert_eq!(disabled_refresh["error"], "invalid_grant", "disabled users can't refresh");
}

#[tokio::test]
async fn a_self_chosen_email_is_not_sent_as_verified() {
    let s = site().await;
    let (cookie, _) = signed_in(&s).await;
    let exchange = |code: String| {
        format!(
            "grant_type=authorization_code&client_id=app&code={code}&redirect_uri=dev.ensui.halite%3A%2Fcallback&code_verifier={VERIFIER}"
        )
    };
    let (_, body) = token(&s, None, &exchange(app_code(&s, &cookie).await)).await;
    let claims = verified_claims(&s, body["id_token"].as_str().unwrap()).await;
    assert_eq!(claims["email_verified"], true, "an address an admin entered is vouched for");

    accounts::update_profile(&s.pool, "mario-f", "Mario F", "mario@example.net").await.unwrap();
    let (_, body) = token(&s, None, &exchange(app_code(&s, &cookie).await)).await;
    assert_eq!(
        verified_claims(&s, body["id_token"].as_str().unwrap()).await["email_verified"],
        true,
        "saving the same address keeps it"
    );

    accounts::update_profile(&s.pool, "mario-f", "Mario F", "someone-else@example.net").await.unwrap();
    let (_, body) = token(&s, None, &exchange(app_code(&s, &cookie).await)).await;
    let claims = verified_claims(&s, body["id_token"].as_str().unwrap()).await;
    assert_eq!(
        (claims["email"].as_str(), claims["email_verified"].as_bool()),
        (Some("someone-else@example.net"), Some(false)),
        "a self-chosen address isn't"
    );
}

// ---------- logout ----------

async fn alive(s: &Site, cookie: &str) -> bool {
    accounts::session(&s.pool, cookie.trim_start_matches("halite_id=")).await.unwrap().is_some()
}

#[tokio::test]
async fn logout_with_a_valid_hint_signs_out_at_once() {
    let s = site().await;
    let (cookie, _) = signed_in(&s).await;
    let code = app_code(&s, &cookie).await;
    let (_, body) = token(&s, None, &format!("grant_type=authorization_code&client_id=app&code={code}&redirect_uri=dev.ensui.halite%3A%2Fcallback&code_verifier={VERIFIER}")).await;
    let hint = body["id_token"].as_str().unwrap().to_owned();

    // A tampered hint proves nothing: Halite ID asks instead.
    // Change a character inside the signature (the last one may only carry padding bits).
    let mut chars: Vec<char> = hint.chars().collect();
    let i = chars.len() - 10;
    chars[i] = if chars[i] == 'A' { 'B' } else { 'A' };
    let tampered: String = chars.into_iter().collect();
    let (status, loc, page) = get(&s, Some(&cookie), &format!("/logout?id_token_hint={tampered}")).await;
    assert_eq!((status, loc), (StatusCode::OK, None));
    assert!(page.contains("Sign out of Halite ID?") && alive(&s, &cookie).await);
    let (_, _, page) = get(&s, Some(&cookie), "/logout").await;
    assert!(page.contains("Sign out of Halite ID?"), "no hint: ask");

    let (status, loc, _) =
        get(&s, Some(&cookie), &format!("/logout?id_token_hint={hint}&client_id=forgejo")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "the hint names another app");
    assert_eq!(loc, None);

    let (status, loc, _) = get(&s, Some(&cookie), &format!("/logout?id_token_hint={hint}")).await;
    assert_eq!((status, loc.as_deref()), (StatusCode::SEE_OTHER, Some("/login")));
    assert!(!alive(&s, &cookie).await, "signed out of Halite ID");
    let audited = halite_audit::recent(&s.pool, 10).await.unwrap();
    assert!(audited.iter().any(|e| e.action == "signout" && e.detail.as_deref() == Some("by app")));
}

#[tokio::test]
async fn logout_returns_only_to_the_apps_own_sites() {
    let s = site().await;
    let back = "https%3A%2F%2Fgit.example.net%2Fsigned-out";
    let (status, loc, _) =
        get(&s, None, &format!("/logout?client_id=forgejo&post_logout_redirect_uri={back}&state=s1")).await;
    assert_eq!(
        (status, loc.as_deref()),
        (StatusCode::SEE_OTHER, Some("https://git.example.net/signed-out?state=s1")),
        "on a registered site"
    );
    let (status, loc, page) =
        get(&s, None, "/logout?client_id=forgejo&post_logout_redirect_uri=https%3A%2F%2Fevil.example%2F")
            .await;
    assert_eq!((status, loc), (StatusCode::OK, None), "elsewhere: no redirect");
    assert!(page.contains("signed out of Halite ID"));
}

#[tokio::test]
async fn app_roles_gate_sign_in_and_reach_the_tokens() {
    use halite_id::access::{self, Approval};
    let s = site().await;
    let (cookie, _) = signed_in(&s).await;
    let ask = || {
        auth(
            "app",
            "dev.ensui.halite:/callback",
            &format!("&code_challenge={CHALLENGE}&code_challenge_method=S256"),
        )
    };
    let exchange = |code: String| {
        format!(
            "grant_type=authorization_code&client_id=app&code={code}&redirect_uri=dev.ensui.halite%3A%2Fcallback&code_verifier={VERIFIER}"
        )
    };
    for g in ["app-admins", "app-users"] {
        halite_id::groups::add(&s.pool, g, "").await.unwrap();
    }
    access::set_role(&s.pool, "app", "admin", &["app-admins".into()], Approval::Admin).await.unwrap();
    access::set_role(&s.pool, "app", "user", &["app-users".into()], Approval::Auto).await.unwrap();

    // In no granting group: no access, and prompt=none tells the app.
    let (status, _, body) = get(&s, Some(&cookie), &ask()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("doesn't have access to <strong>Halite app</strong>"), "{body}");
    let (_, loc, _) = get(&s, Some(&cookie), &format!("{}&prompt=none", ask())).await;
    assert_eq!(query_of(&loc.unwrap(), "error").as_deref(), Some("access_denied"));

    // An admin-approved role: waits, then works once approved.
    halite_id::groups::add_member(&s.pool, "app-admins", "mario-f").await.unwrap();
    let (status, _, body) = get(&s, Some(&cookie), &ask()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("Waiting for approval") && body.contains("(admin)"), "{body}");
    assert_eq!(access::requests(&s.pool, true).await.unwrap().len(), 1);
    access::decide_request(&s.pool, "mario-f", "app", "admin", true, "ensui").await.unwrap();
    let (_, loc, _) = get(&s, Some(&cookie), &ask()).await;
    let code = query_of(&loc.unwrap(), "code").expect("a code once approved");
    let (status, tokens) = token(&s, None, &exchange(code)).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let claims = verified_claims(&s, tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(claims["roles"], serde_json::json!(["admin"]));
    assert_eq!(
        claims["amr"],
        serde_json::json!(["pwd", "otp", "mfa"]),
        "signed in with an authenticator code"
    );

    // Roles follow the groups at refresh; with none left, the refresh is refused.
    halite_id::groups::add_member(&s.pool, "app-users", "mario-f").await.unwrap();
    let refresh = |t: &str| format!("grant_type=refresh_token&client_id=app&refresh_token={t}");
    let (status, next) = token(&s, None, &refresh(tokens["refresh_token"].as_str().unwrap())).await;
    assert_eq!(status, StatusCode::OK, "{next}");
    let refreshed = verified_claims(&s, next["id_token"].as_str().unwrap()).await;
    assert_eq!(refreshed["roles"], serde_json::json!(["admin", "user"]));
    assert_eq!(refreshed["amr"], serde_json::json!(["pwd", "otp", "mfa"]), "amr survives refreshes");
    halite_id::groups::remove_member(&s.pool, "app-admins", "mario-f").await.unwrap();
    halite_id::groups::remove_member(&s.pool, "app-users", "mario-f").await.unwrap();
    let (status, body) = token(&s, None, &refresh(next["refresh_token"].as_str().unwrap())).await;
    assert_eq!((status, body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")), "{body}");

    let audited = halite_audit::recent(&s.pool, 50).await.unwrap();
    assert!(audited.iter().any(|e| e.action == "oidc.access" && e.outcome == "denied"));
    assert!(audited.iter().any(|e| e.action == "oidc.access.request"));
}

#[tokio::test]
async fn a_verifier_without_a_challenge_is_a_pkce_downgrade_and_refused() {
    let s = site().await;
    let (cookie, _) = signed_in(&s).await;
    let mario = accounts::find(&s.pool, "mario-f").await.unwrap();
    sqlx::query("INSERT INTO consents (user_id, client_id, scope, granted_at) VALUES ($1, 'forgejo', 'openid profile email groups', 0)")
        .bind(mario.id)
        .execute(&s.pool)
        .await
        .unwrap();
    let code = || async {
        let (_, loc, body) = get(&s, Some(&cookie), &auth("forgejo", FORGEJO, "")).await;
        query_of(&loc.unwrap_or_else(|| panic!("{body}")), "code").unwrap()
    };
    let basic = Some(("forgejo", s.forgejo_secret.as_str()));
    let redirect = "https%3A%2F%2Fgit.example.net%2Fuser%2Foauth2%2Fhalite-id%2Fcallback";
    let c = code().await;
    let form =
        format!("grant_type=authorization_code&code={c}&redirect_uri={redirect}&code_verifier={VERIFIER}");
    let (status, body) = token(&s, basic, &form).await;
    assert_eq!((status, body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")), "{body}");
    assert!(body["error_description"].as_str().unwrap().contains("no code_challenge"));
    // Without PKCE on both sides, a confidential client's code still works.
    let c = code().await;
    let (status, body) =
        token(&s, basic, &format!("grant_type=authorization_code&code={c}&redirect_uri={redirect}")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn logout_redirects_with_control_characters_are_refused_not_crashed() {
    let s = site().await;
    let (status, loc, _) = get(
        &s,
        None,
        "/logout?client_id=forgejo&post_logout_redirect_uri=https%3A%2F%2Fgit.example.net%2F%0D%0ASet-Cookie%3A%20x%3Dy",
    )
    .await;
    assert_eq!((status, loc), (StatusCode::OK, None), "no redirect to it, and no crash");
}

#[tokio::test]
async fn a_consent_posted_directly_still_needs_a_role() {
    use halite_id::access::{self, Approval};
    let s = site().await;
    let (cookie, csrf) = signed_in(&s).await;
    halite_id::groups::add(&s.pool, "forgejo-users", "").await.unwrap();
    access::set_role(&s.pool, "forgejo", "user", &["forgejo-users".into()], Approval::Auto).await.unwrap();
    let redirect = "https%3A%2F%2Fgit.example.net%2Fuser%2Foauth2%2Fhalite-id%2Fcallback";
    let form = format!(
        "_csrf={csrf}&decision=allow&response_type=code&client_id=forgejo&redirect_uri={redirect}&scope=openid%20profile&state=st4te&nonce=n0nce"
    );
    let req = Request::post("/authorize")
        .header(header::COOKIE, &cookie)
        .header(header::ORIGIN, ISSUER)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    let resp = s.app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN, "no code without a role, consent or not");
    let codes: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM auth_codes").fetch_one(&s.pool).await.unwrap();
    assert_eq!(codes.0, 0);
}

// ---------- access tokens for an API (RFC 8707, RFC 9068) and revocation (RFC 7009) ----------

const API: &str = "https://ci.example.net";

fn api_request(resource: &str) -> String {
    auth(
        "app",
        "dev.ensui.halite:/callback",
        &format!(
            "&code_challenge={CHALLENGE}&code_challenge_method=S256&resource={}",
            resource.replace(':', "%3A").replace('/', "%2F")
        ),
    )
}

fn api_exchange(code: &str, extra: &str) -> String {
    format!(
        "grant_type=authorization_code&client_id=app&code={code}&redirect_uri=dev.ensui.halite%3A%2Fcallback&code_verifier={VERIFIER}{extra}"
    )
}

async fn revoke(s: &Site, basic: Option<(&str, &str)>, form: &str) -> StatusCode {
    let mut req = Request::post("/revoke").header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some((id, secret)) = basic {
        req =
            req.header(header::AUTHORIZATION, format!("Basic {}", b64(format!("{id}:{secret}").as_bytes())));
    }
    let resp = s.app.clone().oneshot(req.body(Body::from(form.to_owned())).unwrap()).await.unwrap();
    assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
    resp.status()
}

async fn userinfo_status(s: &Site, access: &str) -> StatusCode {
    let req = Request::get("/userinfo").header(header::AUTHORIZATION, format!("Bearer {access}"));
    s.app.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap().status()
}

#[tokio::test]
async fn first_party_apps_get_jwt_access_tokens_for_an_api() {
    use halite_id::access::{self, Approval};
    let s = site().await;
    let (cookie, _) = signed_in(&s).await;
    clients::set_resource(&s.pool, "deploy", Some(API)).await.unwrap();
    halite_id::groups::add(&s.pool, "deployers", "").await.unwrap();
    access::set_role(&s.pool, "deploy", "deployer", &["deployers".into()], Approval::Auto).await.unwrap();

    // Without a role in the API, the app can't get a token for it.
    let (status, _, body) = get(&s, Some(&cookie), &api_request(API)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("Halite Deploy"), "{body}");

    halite_id::groups::add_member(&s.pool, "deployers", "mario-f").await.unwrap();
    let (_, loc, _) = get(&s, Some(&cookie), &api_request(API)).await;
    let code = query_of(&loc.unwrap(), "code").expect("a code");
    let (status, tokens) = token(&s, None, &api_exchange(&code, &format!("&resource={API}"))).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let access_token = tokens["access_token"].as_str().unwrap();
    let header: Value =
        serde_json::from_slice(&b64url_decode(access_token.split('.').next().unwrap())).unwrap();
    assert_eq!(header["typ"], "at+jwt", "RFC 9068 §2.1");
    let at = verified_claims(&s, access_token).await;
    assert_eq!(at["iss"], ISSUER);
    assert_eq!(at["aud"], API);
    assert_eq!(at["client_id"], "app");
    assert_eq!(at["roles"], serde_json::json!(["deployer"]), "the roles in the API, not the app");
    assert_eq!(at["preferred_username"], "mario-f");
    assert_eq!(at["exp"].as_i64().unwrap() - at["iat"].as_i64().unwrap(), 600);
    assert_eq!(at["jti"].as_str().unwrap().len(), 22);
    let id = verified_claims(&s, tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(id["aud"], "app", "the ID token stays the app's");
    assert_eq!(at["sub"], id["sub"]);
    assert_eq!(userinfo_status(&s, access_token).await, StatusCode::OK);

    // Refreshes keep the API; naming another one is refused.
    let refresh =
        |t: &str, extra: &str| format!("grant_type=refresh_token&client_id=app&refresh_token={t}{extra}");
    let (status, body) = token(
        &s,
        None,
        &refresh(tokens["refresh_token"].as_str().unwrap(), "&resource=https%3A%2F%2Fother.example.net"),
    )
    .await;
    assert_eq!((status, body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_target")));
    let (status, next) = token(&s, None, &refresh(tokens["refresh_token"].as_str().unwrap(), "")).await;
    assert_eq!(status, StatusCode::OK, "{next}");
    assert_eq!(verified_claims(&s, next["access_token"].as_str().unwrap()).await["aud"], API);

    // Losing the API role ends the refreshes.
    halite_id::groups::remove_member(&s.pool, "deployers", "mario-f").await.unwrap();
    let (status, body) = token(&s, None, &refresh(next["refresh_token"].as_str().unwrap(), "")).await;
    assert_eq!((status, body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")), "{body}");
}

#[tokio::test]
async fn api_tokens_are_only_for_first_party_apps_and_known_apis() {
    let s = site().await;
    let (cookie, _) = signed_in(&s).await;
    clients::set_resource(&s.pool, "deploy", Some(API)).await.unwrap();
    let (_, loc, _) = get(&s, Some(&cookie), &api_request("https://unknown.example.net")).await;
    assert_eq!(query_of(&loc.unwrap(), "error").as_deref(), Some("invalid_target"));
    let (_, loc, _) =
        get(&s, Some(&cookie), &auth("forgejo", FORGEJO, "&resource=https%3A%2F%2Fci.example.net")).await;
    assert_eq!(query_of(&loc.unwrap(), "error").as_deref(), Some("invalid_target"), "a third-party app");

    // A code for the app alone can't be turned into an API token.
    let code = app_code(&s, &cookie).await;
    let (status, body) = token(&s, None, &api_exchange(&code, &format!("&resource={API}"))).await;
    assert_eq!((status, body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_target")));
    let code = app_code(&s, &cookie).await;
    let (status, tokens) = token(&s, None, &api_exchange(&code, "")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(tokens["access_token"].as_str().unwrap().starts_with("hat_"), "opaque without a resource");

    assert!(clients::set_resource(&s.pool, "forgejo", Some(API)).await.is_err(), "one client per API");
    assert!(clients::set_resource(&s.pool, "forgejo", Some("ci.example.net")).await.is_err());
}

#[tokio::test]
async fn revoking_a_refresh_token_ends_the_sign_in() {
    let s = site().await;
    let (cookie, _) = signed_in(&s).await;
    let code = app_code(&s, &cookie).await;
    let (_, tokens) = token(&s, None, &api_exchange(&code, "")).await;
    let (access_token, refresh) =
        (tokens["access_token"].as_str().unwrap(), tokens["refresh_token"].as_str().unwrap());

    // Another client's revocation, or a wrong secret, leaves the tokens alone.
    let forgejo = ("forgejo", s.forgejo_secret.as_str());
    assert_eq!(revoke(&s, Some(forgejo), &format!("token={refresh}")).await, StatusCode::OK);
    assert_eq!(
        revoke(&s, Some(("forgejo", "wrong")), &format!("token={refresh}")).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(userinfo_status(&s, access_token).await, StatusCode::OK);
    // Unknown tokens get the same answer as known ones.
    assert_eq!(revoke(&s, None, "client_id=app&token=hrt_nothing").await, StatusCode::OK);
    assert_eq!(revoke(&s, None, "client_id=app").await, StatusCode::BAD_REQUEST);

    let form = format!("token={refresh}&token_type_hint=refresh_token&client_id=app");
    assert_eq!(revoke(&s, None, &form).await, StatusCode::OK);
    assert_eq!(userinfo_status(&s, access_token).await, StatusCode::UNAUTHORIZED, "the whole sign-in");
    let (status, body) =
        token(&s, None, &format!("grant_type=refresh_token&client_id=app&refresh_token={refresh}")).await;
    assert_eq!((status, body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")));

    // An access token alone.
    let code = app_code(&s, &cookie).await;
    let (_, tokens) = token(&s, None, &api_exchange(&code, "")).await;
    let access_token = tokens["access_token"].as_str().unwrap();
    assert_eq!(revoke(&s, None, &format!("token={access_token}&client_id=app")).await, StatusCode::OK);
    assert_eq!(userinfo_status(&s, access_token).await, StatusCode::UNAUTHORIZED);
    let (status, _) = token(
        &s,
        None,
        &format!(
            "grant_type=refresh_token&client_id=app&refresh_token={}",
            tokens["refresh_token"].as_str().unwrap()
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the refresh token still works");
    let audited = halite_audit::recent(&s.pool, 50).await.unwrap();
    assert_eq!(audited.iter().filter(|e| e.action == "oidc.revoke").count(), 2);
}

#[tokio::test]
async fn prompt_login_and_max_age_ask_for_a_fresh_sign_in() {
    let s = site().await;
    let (cookie, _) = signed_in(&s).await;
    let extra = format!("&code_challenge={CHALLENGE}&code_challenge_method=S256");
    let (_, loc, _) =
        get(&s, Some(&cookie), &auth("app", "dev.ensui.halite:/callback", &format!("{extra}&max_age=3600")))
            .await;
    assert!(query_of(&loc.unwrap(), "code").is_some(), "a recent sign-in passes max_age");

    let (_, loc, _) = get(
        &s,
        Some(&cookie),
        &auth("app", "dev.ensui.halite:/callback", &format!("{extra}&prompt=none&max_age=0")),
    )
    .await;
    assert_eq!(query_of(&loc.unwrap(), "error").as_deref(), Some("login_required"));

    let (status, loc, _) =
        get(&s, Some(&cookie), &auth("app", "dev.ensui.halite:/callback", &format!("{extra}&prompt=login")))
            .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let loc = loc.unwrap();
    assert!(loc.starts_with("/login?next=%2Fauthorize%3F") && loc.ends_with("&login=mario-f"), "{loc}");
    assert!(!loc.contains("prompt"), "the way back doesn't ask again: {loc}");
    let (status, _, page) = get(&s, Some(&cookie), &loc).await;
    assert_eq!(status, StatusCode::OK, "the old session ended, so the sign-in form shows");
    assert!(page.contains("Sign in again") && page.contains(r#"value="mario-f""#), "{page}");
}
