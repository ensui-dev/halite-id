//! Passkeys and security keys: registration from the account page (E4-S2) and their
//! storage. Sign-in with them is in `signin` (E4-S3). The browser side is
//! `assets/hl-passkey.js`, served from this origin under a content-hashed name.

use std::sync::LazyLock;

use axum::Json;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use halite_audit::{Event, Outcome};
use halite_auth::token;
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;

use crate::accounts::{Session, unix_now};
use crate::signin::{self, Client, require};
use crate::web::AppState;
use crate::webauthn::{self, EDDSA, ES256, Expect};

/// How long a ceremony's challenge is valid.
pub const CHALLENGE_LIFETIME: i64 = 300;
/// Most passkeys per user.
pub const MAX_PER_USER: i64 = 10;

/// The browser script, served at a content-hashed path.
pub static SCRIPT_PATH: LazyLock<String> = LazyLock::new(|| {
    let body = include_bytes!("../assets/hl-passkey.js");
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in body {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("/static/hl-passkey-{hash:016x}.js")
});

/// The routes of this module.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(SCRIPT_PATH.as_str(), get(script))
        .route("/account/passkeys/options", post(register_options))
        .route("/account/passkeys", post(register))
        .route("/account/passkeys/{id}/remove", post(remove))
        .route("/login/passkey/options", post(signin_options))
        .route("/login/passkey", post(signin_submit))
}

async fn script() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=31536000, immutable"),
        ],
        &include_bytes!("../assets/hl-passkey.js")[..],
    )
        .into_response()
}

/// One stored passkey.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct PasskeyRow {
    /// Database ID.
    pub id: i64,
    /// The name the person gave it.
    pub name: String,
    /// When it was added.
    pub created_at: i64,
    /// When it was last used to sign in.
    pub last_used_at: Option<i64>,
}

fn now() -> i64 {
    i64::try_from(unix_now()).unwrap_or(i64::MAX)
}

/// The relying party ID: Halite ID's host name (without port).
#[must_use]
pub fn rp_id(public_url: &str) -> String {
    let host = public_url.split_once("://").map_or(public_url, |(_, r)| r).split('/').next().unwrap_or("");
    let host = if host.starts_with('[') {
        host.split(']').next().map_or(host, |h| &h[1..])
    } else {
        host.rsplit_once(':').map_or(host, |(h, _)| h)
    };
    host.to_owned()
}

/// A user's passkeys, newest first.
///
/// # Errors
/// The database error.
pub async fn list(pool: &PgPool, user_id: i64) -> Result<Vec<PasskeyRow>, sqlx::Error> {
    sqlx::query_as::<_, PasskeyRow>(
        "SELECT id, name, created_at, last_used_at FROM passkeys WHERE user_id = $1 ORDER BY id DESC",
    )
    .bind(user_id)
    .fetch_all(pool)
    .await
}

/// The credential IDs of a user's passkeys (for allow/exclude lists).
///
/// # Errors
/// The database error.
pub async fn credential_ids(pool: &PgPool, user_id: i64) -> Result<Vec<Vec<u8>>, sqlx::Error> {
    let rows: Vec<(Vec<u8>,)> = sqlx::query_as("SELECT credential_id FROM passkeys WHERE user_id = $1")
        .bind(user_id)
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().map(|(c,)| c).collect())
}

/// Stores a new challenge for this session and purpose (replacing any earlier one).
///
/// # Errors
/// The database error.
pub async fn new_challenge(
    pool: &PgPool,
    session_cookie: &str,
    purpose: &str,
) -> Result<Vec<u8>, sqlx::Error> {
    let challenge = token::random::<32>().to_vec();
    sqlx::query(
        "INSERT INTO webauthn_challenges (session_hash, purpose, challenge, expires_at) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (session_hash, purpose) DO UPDATE SET challenge = excluded.challenge, expires_at = excluded.expires_at",
    )
    .bind(token::hash(session_cookie))
    .bind(purpose)
    .bind(&challenge)
    .bind(now() + CHALLENGE_LIFETIME)
    .execute(pool)
    .await?;
    Ok(challenge)
}

/// Takes (and removes) the session's unexpired challenge for this purpose.
///
/// # Errors
/// The database error.
pub async fn take_challenge(
    pool: &PgPool,
    session_cookie: &str,
    purpose: &str,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    let row: Option<(Vec<u8>, i64)> = sqlx::query_as(
        "DELETE FROM webauthn_challenges WHERE session_hash = $1 AND purpose = $2 RETURNING challenge, expires_at",
    )
    .bind(token::hash(session_cookie))
    .bind(purpose)
    .fetch_optional(pool)
    .await?;
    Ok(row.filter(|(_, exp)| *exp > now()).map(|(c, _)| c))
}

fn json_error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

/// The full session and cookie, with the CSRF header checked (JSON endpoints).
async fn json_session(state: &AppState, headers: &HeaderMap) -> Result<(String, Session), Box<Response>> {
    let Some((cookie, session)) = signin::current(state, headers).await.filter(|(_, s)| s.stage == "full")
    else {
        return Err(Box::new(json_error(StatusCode::UNAUTHORIZED, "Sign in again.")));
    };
    let given = headers.get("x-csrf-token").and_then(|v| v.to_str().ok()).unwrap_or("");
    if !signin::csrf_ok(&session, given) {
        return Err(Box::new(json_error(
            StatusCode::FORBIDDEN,
            "The security token didn't match; reload the page.",
        )));
    }
    Ok((cookie, session))
}

#[derive(Deserialize)]
struct ReauthBody {
    #[serde(default)]
    current: String,
    #[serde(default)]
    code: String,
}

/// Starting to add a passkey needs the current password and an authenticator code, like
/// changing the password or the recovery codes: a stolen session alone can't add one.
async fn register_options(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Json(body): Json<ReauthBody>,
) -> Response {
    let (cookie, session) = match json_session(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    let checked = {
        let _slot = state.hash_slots.acquire().await;
        crate::accounts::reauthenticate(&state.db, session.user.id, body.current, &body.code).await
    };
    if checked.is_err() {
        halite_audit::record(
            &state.db,
            Event {
                actor: &session.user.login,
                action: "passkey.add",
                target: None,
                outcome: Outcome::Denied,
                address: origin.address.as_deref(),
                detail: Some("wrong password or code"),
            },
        )
        .await;
        return json_error(StatusCode::FORBIDDEN, "The password or code is wrong.");
    }
    let existing = credential_ids(&state.db, session.user.id).await.unwrap_or_default();
    if i64::try_from(existing.len()).unwrap_or(i64::MAX) >= MAX_PER_USER {
        return json_error(
            StatusCode::CONFLICT,
            "You already have the most passkeys allowed (10); remove one first.",
        );
    }
    let Ok(challenge) = new_challenge(&state.db, &cookie, "register").await else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Try again.");
    };
    let b = crate::jose::b64url;
    Json(json!({
        "challenge": b(&challenge),
        "rp": { "id": rp_id(&state.public_url), "name": "Halite ID" },
        "user": { "id": b(session.user.id.to_string().as_bytes()), "name": session.user.login, "displayName": session.user.display_name },
        "pubKeyCredParams": [{ "type": "public-key", "alg": ES256 }, { "type": "public-key", "alg": EDDSA }],
        "authenticatorSelection": { "residentKey": "preferred", "userVerification": "required" },
        "timeout": CHALLENGE_LIFETIME * 1000,
        "excludeCredentials": existing.iter().map(|c| b(c)).collect::<Vec<_>>(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct RegisterBody {
    #[serde(default)]
    name: String,
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "attestationObject")]
    attestation_object: String,
}

async fn register(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Json(body): Json<RegisterBody>,
) -> Response {
    let (cookie, session) = match json_session(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    let Ok(Some(challenge)) = take_challenge(&state.db, &cookie, "register").await else {
        return json_error(StatusCode::BAD_REQUEST, "The passkey request expired; try again.");
    };
    let (Some(cd), Some(att)) = (
        crate::jose::b64url_decode(&body.client_data_json),
        crate::jose::b64url_decode(&body.attestation_object),
    ) else {
        return json_error(StatusCode::BAD_REQUEST, "The browser's answer was malformed.");
    };
    let rp = rp_id(&state.public_url);
    let expect = Expect { rp_id: &rp, origin: &state.public_origin, challenge: &challenge, require_uv: true };
    let cred = match webauthn::verify_registration(&expect, &cd, &att) {
        Ok(c) => c,
        Err(e) => {
            halite_audit::record(
                &state.db,
                Event {
                    actor: &session.user.login,
                    action: "passkey.add",
                    target: None,
                    outcome: Outcome::Denied,
                    address: origin.address.as_deref(),
                    detail: Some(&e),
                },
            )
            .await;
            return json_error(StatusCode::BAD_REQUEST, &format!("The passkey couldn't be added: {e}."));
        }
    };
    let name: String = body.name.trim().chars().filter(|c| !c.is_control()).take(60).collect();
    let name = if name.is_empty() { "Passkey".to_owned() } else { name };
    let inserted = sqlx::query("INSERT INTO passkeys (user_id, credential_id, alg, public_key, sign_count, name, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)")
        .bind(session.user.id)
        .bind(&cred.credential_id)
        .bind(cred.alg)
        .bind(&cred.public_key)
        .bind(i64::from(cred.sign_count))
        .bind(&name)
        .bind(now())
        .execute(&state.db)
        .await;
    match inserted {
        Ok(_) => {
            halite_audit::record(
                &state.db,
                Event {
                    actor: &session.user.login,
                    action: "passkey.add",
                    target: Some(&name),
                    outcome: Outcome::Ok,
                    address: origin.address.as_deref(),
                    detail: None,
                },
            )
            .await;
            Json(json!({ "next": "/account" })).into_response()
        }
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            json_error(StatusCode::CONFLICT, "That passkey is already registered.")
        }
        Err(e) => {
            tracing::error!("cannot store a passkey: {e}");
            json_error(StatusCode::INTERNAL_SERVER_ERROR, "Try again.")
        }
    }
}

#[derive(Deserialize)]
struct CsrfForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
}

async fn remove(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Path(id): Path<i64>,
    axum::Form(form): axum::Form<CsrfForm>,
) -> Response {
    let session = match require(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    if !signin::csrf_ok(&session, &form.csrf) {
        return (
            StatusCode::FORBIDDEN,
            "Forbidden: the form's security token didn't match; reload the page.",
        )
            .into_response();
    }
    let removed: Option<(String,)> =
        sqlx::query_as("DELETE FROM passkeys WHERE id = $1 AND user_id = $2 RETURNING name")
            .bind(id)
            .bind(session.user.id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    if let Some((name,)) = removed {
        halite_audit::record(
            &state.db,
            Event {
                actor: &session.user.login,
                action: "passkey.remove",
                target: Some(&name),
                outcome: Outcome::Ok,
                address: origin.address.as_deref(),
                detail: None,
            },
        )
        .await;
    }
    Redirect::to("/account").into_response()
}

/// The pending (`password`-stage) session and cookie, CSRF header checked.
async fn pending_session(state: &AppState, headers: &HeaderMap) -> Result<(String, Session), Box<Response>> {
    let Some((cookie, session)) =
        signin::current(state, headers).await.filter(|(_, s)| s.stage == "password")
    else {
        return Err(Box::new(json_error(StatusCode::UNAUTHORIZED, "Start signing in again.")));
    };
    let given = headers.get("x-csrf-token").and_then(|v| v.to_str().ok()).unwrap_or("");
    if !signin::csrf_ok(&session, given) {
        return Err(Box::new(json_error(
            StatusCode::FORBIDDEN,
            "The security token didn't match; reload the page.",
        )));
    }
    Ok((cookie, session))
}

async fn signin_options(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let (cookie, session) = match pending_session(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    let ids = credential_ids(&state.db, session.user.id).await.unwrap_or_default();
    if ids.is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "You have no passkeys; use a code.");
    }
    let Ok(challenge) = new_challenge(&state.db, &cookie, "signin").await else {
        return json_error(StatusCode::INTERNAL_SERVER_ERROR, "Try again.");
    };
    Json(json!({
        "challenge": crate::jose::b64url(&challenge),
        "rpId": rp_id(&state.public_url),
        "timeout": CHALLENGE_LIFETIME * 1000,
        "userVerification": "required",
        "allowCredentials": ids.iter().map(|c| crate::jose::b64url(c)).collect::<Vec<_>>(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct SigninBody {
    #[serde(rename = "credentialId")]
    credential_id: String,
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "authenticatorData")]
    authenticator_data: String,
    signature: String,
    #[serde(default)]
    next: Option<String>,
}

async fn record_signin(
    state: &AppState,
    login: &str,
    origin: &crate::accounts::Origin,
    outcome: Outcome,
    detail: Option<&str>,
) {
    halite_audit::record(
        &state.db,
        Event {
            actor: login,
            action: "signin.passkey",
            target: None,
            outcome,
            address: origin.address.as_deref(),
            detail,
        },
    )
    .await;
}

/// A failed passkey sign-in: counts towards the lockout, audited, one vague answer.
async fn deny(state: &AppState, login: &str, origin: &crate::accounts::Origin, why: String) -> Response {
    signin::failed(&state.limits, login, origin.address.as_deref());
    record_signin(state, login, origin, Outcome::Denied, Some(&why)).await;
    json_error(StatusCode::UNAUTHORIZED, "The passkey sign-in didn't work; try again or use a code.")
}

async fn signin_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Json(body): Json<SigninBody>,
) -> Response {
    let (cookie, session) = match pending_session(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    let login = session.user.login.clone();
    if signin::locked(&state.limits, &login, origin.address.as_deref()).is_some() {
        record_signin(&state, &login, &origin, Outcome::Denied, Some("locked out")).await;
        return json_error(StatusCode::TOO_MANY_REQUESTS, "Too many attempts; wait a minute and try again.");
    }
    let Ok(Some(challenge)) = take_challenge(&state.db, &cookie, "signin").await else {
        return deny(&state, &login, &origin, "no or expired challenge".into()).await;
    };
    let decoded = (
        crate::jose::b64url_decode(&body.credential_id),
        crate::jose::b64url_decode(&body.client_data_json),
        crate::jose::b64url_decode(&body.authenticator_data),
        crate::jose::b64url_decode(&body.signature),
    );
    let (Some(cred_id), Some(cd), Some(auth), Some(sig)) = decoded else {
        return deny(&state, &login, &origin, "malformed".into()).await;
    };
    let stored: Option<(i64, i64, Vec<u8>, i64)> = sqlx::query_as(
        "SELECT id, alg, public_key, sign_count FROM passkeys WHERE credential_id = $1 AND user_id = $2",
    )
    .bind(&cred_id)
    .bind(session.user.id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    let Some((id, alg, public_key, count)) = stored else {
        return deny(&state, &login, &origin, "not one of this person's passkeys".into()).await;
    };
    let rp = rp_id(&state.public_url);
    let expect = Expect { rp_id: &rp, origin: &state.public_origin, challenge: &challenge, require_uv: true };
    let new_count = match webauthn::verify_assertion(
        &expect,
        alg,
        &public_key,
        u32::try_from(count).unwrap_or(0),
        &cd,
        &auth,
        &sig,
    ) {
        Ok(c) => c,
        Err(e) => return deny(&state, &login, &origin, e).await,
    };
    let _ = sqlx::query("UPDATE passkeys SET sign_count = $1, last_used_at = $2 WHERE id = $3")
        .bind(i64::from(new_count))
        .bind(now())
        .bind(id)
        .execute(&state.db)
        .await;
    match crate::accounts::finish_second_factor(&state.db, &cookie, &origin).await {
        Ok(full) => {
            record_signin(&state, &login, &origin, Outcome::Ok, None).await;
            let next = signin::safe_next(body.next.as_deref());
            ([(header::SET_COOKIE, signin::set_cookie(&state, &full))], Json(json!({ "next": next })))
                .into_response()
        }
        Err(_) => deny(&state, &login, &origin, "pending session gone".into()).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rp_ids_are_host_names() {
        assert_eq!(rp_id("https://halite-id.ensui.dev"), "halite-id.ensui.dev");
        assert_eq!(rp_id("http://localhost:8081"), "localhost");
        assert_eq!(rp_id("http://[::1]:8081"), "::1");
        assert!(SCRIPT_PATH.starts_with("/static/hl-passkey-") && SCRIPT_PATH.ends_with(".js"));
    }
}
