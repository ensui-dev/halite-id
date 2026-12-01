//! Passkeys end to end: registering from the account page and signing in with one, with
//! a software authenticator (P-256) standing in for the browser and the device.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use halite_auth::totp;
use halite_core::About;
use halite_id::accounts::{self, NewUser, Origin, Role};
use halite_id::{AppState, db, router};
use http_body_util::BodyExt;
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use tower::ServiceExt;

const ORIGIN: &str = "http://localhost:8081";
const RP: &str = "localhost";

fn b64url(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            out.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

fn b64url_decode(s: &str) -> Vec<u8> {
    halite_id::jose::b64url_decode(s).unwrap()
}

fn head(major: u8, n: usize, out: &mut Vec<u8>) {
    if n < 24 {
        out.push((major << 5) | u8::try_from(n).unwrap());
    } else {
        out.extend([(major << 5) | 0x18, u8::try_from(n).unwrap()]);
    }
}
fn int(v: i64, out: &mut Vec<u8>) {
    if v >= 0 {
        head(0, usize::try_from(v).unwrap(), out);
    } else {
        head(1, usize::try_from(-1 - v).unwrap(), out);
    }
}
fn bytes(b: &[u8], out: &mut Vec<u8>) {
    head(2, b.len(), out);
    out.extend_from_slice(b);
}
fn text(t: &str, out: &mut Vec<u8>) {
    head(3, t.len(), out);
    out.extend_from_slice(t.as_bytes());
}

struct Device {
    key: EcdsaKeyPair,
    id: Vec<u8>,
}

impl Device {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        Self {
            key: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap(),
            id: b"device-credential-1".to_vec(),
        }
    }
    fn client_data(kind: &str, challenge: &str) -> Vec<u8> {
        json!({ "type": kind, "challenge": challenge, "origin": ORIGIN }).to_string().into_bytes()
    }
    fn auth_data(&self, attested: bool) -> Vec<u8> {
        let mut a = digest(&SHA256, RP.as_bytes()).as_ref().to_vec();
        a.push(0x01 | 0x04 | if attested { 0x40 } else { 0 });
        a.extend([0, 0, 0, 0]);
        if attested {
            a.extend([0u8; 16]);
            a.extend(u16::try_from(self.id.len()).unwrap().to_be_bytes());
            a.extend(&self.id);
            let p = self.key.public_key().as_ref();
            let mut cose = Vec::new();
            head(5, 5, &mut cose);
            for (k, v) in [(1, 2), (3, -7), (-1, 1)] {
                int(k, &mut cose);
                int(v, &mut cose);
            }
            int(-2, &mut cose);
            bytes(&p[1..33], &mut cose);
            int(-3, &mut cose);
            bytes(&p[33..], &mut cose);
            a.extend(cose);
        }
        a
    }
    fn register(&self, challenge: &str) -> Value {
        let mut att = Vec::new();
        head(5, 3, &mut att);
        text("fmt", &mut att);
        text("none", &mut att);
        text("attStmt", &mut att);
        head(5, 0, &mut att);
        text("authData", &mut att);
        bytes(&self.auth_data(true), &mut att);
        json!({ "name": "Laptop", "clientDataJSON": b64url(&Self::client_data("webauthn.create", challenge)), "attestationObject": b64url(&att) })
    }
    fn assert(&self, challenge: &str, next: &str) -> Value {
        let cd = Self::client_data("webauthn.get", challenge);
        let auth = self.auth_data(false);
        let mut signed = auth.clone();
        signed.extend_from_slice(digest(&SHA256, &cd).as_ref());
        let sig = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        json!({ "credentialId": b64url(&self.id), "clientDataJSON": b64url(&cd), "authenticatorData": b64url(&auth), "signature": b64url(sig.as_ref()), "next": next })
    }
}

struct Site {
    app: axum::Router,
    pool: sqlx::PgPool,
    secret: String,
    _dir: tempfile::TempDir,
}

async fn site() -> Site {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    let pool = db::open(&data, &halite_db::testing::database_url().await).await.unwrap();
    let keys = Arc::new(halite_id::secrets::Sealer::load_or_create(&data).unwrap());
    let app =
        router(AppState::new(pool.clone(), About::new("halite-id", "0.1.0"), ORIGIN, None).with_keys(keys));
    let link = accounts::add(
        &pool,
        &NewUser { login: "mario-f", display_name: "Mario F", email: "m@example.net", role: Role::Member },
    )
    .await
    .unwrap();
    let secret = totp::base32_encode(&totp::new_secret());
    let step =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / totp::STEP;
    accounts::complete_setup(
        &pool,
        &link,
        "a long enough passphrase".into(),
        &secret,
        &format!("{:06}", totp::code_at(&totp::base32_decode(&secret).unwrap(), step)),
    )
    .await
    .unwrap();
    sqlx::query("UPDATE users SET totp_last_step = NULL").execute(&pool).await.unwrap();
    Site { app, pool, secret, _dir: dir }
}

/// A password-stage session: (cookie, csrf).
async fn pending(s: &Site) -> (String, String) {
    let token =
        accounts::sign_in_password(&s.pool, "mario-f", "a long enough passphrase".into(), &Origin::default())
            .await
            .unwrap();
    let csrf = accounts::session(&s.pool, &token).await.unwrap().unwrap().csrf;
    (format!("halite_id={token}"), csrf)
}

async fn full(s: &Site) -> (String, String) {
    let (cookie, _) = pending(s).await;
    let step =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / totp::STEP;
    let code = format!("{:06}", totp::code_at(&totp::base32_decode(&s.secret).unwrap(), step));
    sqlx::query("UPDATE users SET totp_last_step = NULL").execute(&s.pool).await.unwrap();
    let full =
        accounts::sign_in_code(&s.pool, cookie.trim_start_matches("halite_id="), &code, &Origin::default())
            .await
            .unwrap();
    let csrf = accounts::session(&s.pool, &full).await.unwrap().unwrap().csrf;
    (format!("halite_id={full}"), csrf)
}

/// The reauthentication a passkey registration starts with: the password and a fresh code.
async fn reauth(s: &Site) -> Value {
    sqlx::query("UPDATE users SET totp_last_step = NULL").execute(&s.pool).await.unwrap();
    let step =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / totp::STEP;
    let code = format!("{:06}", totp::code_at(&totp::base32_decode(&s.secret).unwrap(), step));
    json!({ "current": "a long enough passphrase", "code": code })
}

async fn post_json(
    s: &Site,
    cookie: &str,
    csrf: &str,
    uri: &str,
    body: &Value,
) -> (StatusCode, Value, Option<String>) {
    let req = Request::post(uri)
        .header(header::COOKIE, cookie)
        .header(header::ORIGIN, ORIGIN)
        .header("x-csrf-token", csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = s.app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let cookie = resp.headers().get(header::SET_COOKIE).map(|v| v.to_str().unwrap().to_owned());
    (
        status,
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap_or(Value::Null),
        cookie,
    )
}

async fn page(s: &Site, cookie: &str, uri: &str) -> String {
    let resp = s
        .app
        .clone()
        .oneshot(Request::get(uri).header(header::COOKIE, cookie).body(Body::empty()).unwrap())
        .await
        .unwrap();
    String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

#[tokio::test]
async fn register_a_passkey_then_sign_in_with_it() {
    let s = site().await;
    let device = Device::new();
    let (cookie, csrf) = full(&s).await;
    assert!(page(&s, &cookie, "/account").await.contains("No passkeys yet."));
    let (status, _, _) = post_json(&s, &cookie, "wrong", "/account/passkeys/options", &json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the CSRF header is required");
    let (status, refused, _) = post_json(&s, &cookie, &csrf, "/account/passkeys/options", &json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "adding a passkey needs the password and a code: {refused}");
    let wrong = json!({ "current": "not the password at all", "code": "000000" });
    let (status, _, _) = post_json(&s, &cookie, &csrf, "/account/passkeys/options", &wrong).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let challenges: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM webauthn_challenges").fetch_one(&s.pool).await.unwrap();
    assert_eq!(challenges.0, 0, "no challenge without reauthentication");
    let (status, opts, _) =
        post_json(&s, &cookie, &csrf, "/account/passkeys/options", &reauth(&s).await).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (opts["rp"]["id"].as_str(), opts["authenticatorSelection"]["userVerification"].as_str()),
        (Some(RP), Some("required"))
    );
    let challenge = opts["challenge"].as_str().unwrap();
    assert_eq!(b64url_decode(challenge).len(), 32);
    let (status, done, _) =
        post_json(&s, &cookie, &csrf, "/account/passkeys", &device.register(challenge)).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    let (status, again, _) =
        post_json(&s, &cookie, &csrf, "/account/passkeys", &device.register(challenge)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "the challenge works once: {again}");
    let account = page(&s, &cookie, "/account").await;
    assert!(account.contains("<td>Laptop</td>") && account.contains("hl-passkey-"));

    // Sign in again with the passkey as the second factor.
    let (pcookie, pcsrf) = pending(&s).await;
    let code_page = page(&s, &pcookie, "/login/code").await;
    assert!(code_page.contains(r#"data-passkey="signin""#), "the code step offers the passkey");
    let (status, opts, _) = post_json(&s, &pcookie, &pcsrf, "/login/passkey/options", &json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(opts["allowCredentials"], json!([b64url(&device.id)]));
    let challenge = opts["challenge"].as_str().unwrap().to_owned();
    let (status, done, set) =
        post_json(&s, &pcookie, &pcsrf, "/login/passkey", &device.assert(&challenge, "/authorize?x=1")).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(done["next"], "/authorize?x=1");
    let full_cookie = set.unwrap().split(';').next().unwrap().to_owned();
    let signed_in =
        accounts::session(&s.pool, full_cookie.trim_start_matches("halite_id=")).await.unwrap().unwrap();
    assert_eq!(signed_in.stage, "full");
    let (amr,): (String,) = sqlx::query_as("SELECT amr FROM sessions WHERE token_hash = $1")
        .bind(halite_auth::token::hash(full_cookie.trim_start_matches("halite_id=")))
        .fetch_one(&s.pool)
        .await
        .unwrap();
    assert_eq!(
        amr, "pwd hwk user mfa",
        "a passkey sign-in is recorded as a hardware key with user verification"
    );
    assert!(
        accounts::session(&s.pool, pcookie.trim_start_matches("halite_id=")).await.unwrap().is_none(),
        "the pending session is gone"
    );

    let (rcookie, rcsrf) = pending(&s).await;
    let (status, _, _) =
        post_json(&s, &rcookie, &rcsrf, "/login/passkey", &device.assert(&challenge, "/")).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a replayed assertion (no challenge for this session) fails"
    );
    let audited = halite_audit::recent(&s.pool, 20).await.unwrap();
    assert!(audited.iter().any(|e| e.action == "passkey.add" && e.outcome == "ok"));
    assert!(audited.iter().any(|e| e.action == "signin.passkey" && e.outcome == "ok"));
    assert!(audited.iter().any(|e| e.action == "signin.passkey" && e.outcome == "denied"));
}

#[tokio::test]
async fn a_passkey_can_be_removed() {
    let s = site().await;
    let device = Device::new();
    let (cookie, csrf) = full(&s).await;
    let (_, opts, _) = post_json(&s, &cookie, &csrf, "/account/passkeys/options", &reauth(&s).await).await;
    post_json(&s, &cookie, &csrf, "/account/passkeys", &device.register(opts["challenge"].as_str().unwrap()))
        .await;
    let mario = accounts::find(&s.pool, "mario-f").await.unwrap();
    let keys = halite_id::passkeys::list(&s.pool, mario.id).await.unwrap();
    assert_eq!(keys.len(), 1);
    let req = Request::post(format!("/account/passkeys/{}/remove", keys[0].id))
        .header(header::COOKIE, &cookie)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!("_csrf={csrf}")))
        .unwrap();
    assert_eq!(s.app.clone().oneshot(req).await.unwrap().status(), StatusCode::SEE_OTHER);
    assert_eq!(halite_id::passkeys::list(&s.pool, mario.id).await.unwrap().len(), 0);
    let (pcookie, _) = pending(&s).await;
    assert!(
        !page(&s, &pcookie, "/login/code").await.contains(r#"data-passkey="signin""#),
        "no passkeys, no button"
    );
}
