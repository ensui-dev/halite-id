//! The token endpoint (`POST /token`), token revocation (`POST /revoke`, RFC 7009) and the
//! user info endpoint (`/userinfo`).
//!
//! - `authorization_code`: exchanges a one-time code (same client, same redirect URI,
//!   PKCE verifier matching the S256 challenge) for an ID token (ES256, 10 minutes), an
//!   access token (10 minutes) and a refresh token (30 days).
//! - The access token is opaque (for `/userinfo`), unless the authorization request named
//!   an API (`resource`, RFC 8707): then it's a JWT for that API (RFC 9068: `typ` `at+jwt`,
//!   `aud` the resource, the person's roles in the API, signed with the ID-token keys), which
//!   the API checks offline against `/jwks`. A token request may repeat the same `resource`
//!   but not name another one; refreshes keep it.
//! - `refresh_token`: rotates the refresh token (the old one stops working) and issues
//!   new tokens. Reusing a used refresh token, or a used code, revokes every token from
//!   that sign-in (its family). Disabled users can't refresh.
//! - Confidential clients authenticate with HTTP Basic or `client_secret` in the form;
//!   public clients send only `client_id` and must have used PKCE.
//! - Errors follow RFC 6749 §5.2 (`invalid_grant`, `invalid_client`, …); responses are
//!   never cached.

use axum::Form;
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use halite_audit::{Event, Outcome};
use halite_auth::token;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::accounts::unix_now;
use crate::clients::{self, Client, Kind};
use crate::web::AppState;

/// How long ID and access tokens are valid.
pub const TOKEN_LIFETIME: i64 = 600;
/// How long a refresh token is valid.
pub const REFRESH_LIFETIME: i64 = 30 * 24 * 3600;

/// The routes of this module.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/token", post(token_endpoint))
        .route("/revoke", post(revoke))
        .route("/userinfo", get(userinfo).post(userinfo))
}

fn now() -> i64 {
    i64::try_from(unix_now()).unwrap_or(i64::MAX)
}

/// An RFC 6749 error response (boxed: it travels in `Err`, which clippy wants small).
#[allow(clippy::unnecessary_box_returns)]
fn oauth_error(status: StatusCode, error: &str, description: &str) -> Box<Response> {
    let mut resp =
        (status, axum::Json(json!({ "error": error, "error_description": description }))).into_response();
    no_store(&mut resp);
    if status == StatusCode::UNAUTHORIZED {
        resp.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"halite-id\""));
    }
    Box::new(resp)
}

fn no_store(resp: &mut Response) {
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

#[derive(Debug, Default, Deserialize)]
struct TokenForm {
    #[serde(default)]
    grant_type: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    code_verifier: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    resource: Option<String>,
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(b) = hex {
                    out.push(b);
                    i += 3;
                    continue;
                }
                out.push(b'%');
            }
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let s = s.trim_end_matches('=');
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0;
    for c in s.bytes() {
        let v = u32::try_from(T.iter().position(|&x| x == c)?).ok()?;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buf >> bits) & 0xff).ok()?);
        }
    }
    Some(out)
}

/// The client making the request, authenticated. Basic credentials are URL-encoded
/// `client_id:client_secret` (RFC 6749 §2.3.1).
async fn authenticate(pool: &PgPool, headers: &HeaderMap, form: &TokenForm) -> Result<Client, Box<Response>> {
    let basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic "))
        .and_then(|b| b64_decode(b.trim()))
        .and_then(|raw| String::from_utf8(raw).ok())
        .and_then(|pair| {
            pair.split_once(':').map(|(id, secret)| (percent_decode(id), percent_decode(secret)))
        });
    let (id, secret) = match (basic, &form.client_id, &form.client_secret) {
        (Some((id, secret)), _, _) => (id, Some(secret)),
        (None, Some(id), secret) => (id.clone(), secret.clone()),
        (None, None, _) => {
            return Err(oauth_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "client authentication is required",
            ));
        }
    };
    let bad = || oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", "unknown client or wrong secret");
    let Ok(Some(client)) = clients::find(pool, &id).await else { return Err(bad()) };
    if client.disabled {
        return Err(bad());
    }
    match (client.kind, secret) {
        (Kind::Confidential, Some(s)) if clients::authenticate(pool, &id, &s).await.unwrap_or(false) => {
            Ok(client)
        }
        (Kind::Public, None) => Ok(client),
        (Kind::Public, Some(s)) if s.is_empty() => Ok(client),
        _ => Err(bad()),
    }
}

/// `base64url(SHA-256(verifier))`, the S256 transform (RFC 7636 §4.2).
#[must_use]
pub fn s256(verifier: &str) -> String {
    crate::jose::b64url(ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes()).as_ref())
}

/// The ID token's and userinfo's claims for a user and the granted scopes.
/// `None` if the account is disabled, or the app declares roles and none applies to the
/// person any more (they left its groups, or an approval was withdrawn).
async fn claims_for(pool: &PgPool, user_id: i64, client_id: &str, scope: &str) -> Option<(Value, String)> {
    let row: Option<(String, String, String, bool, Option<i64>)> = sqlx::query_as(
        "SELECT login, display_name, email, email_verified, disabled_at FROM users WHERE id = $1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .ok()?;
    let (login, name, email, email_verified, disabled) = row?;
    if disabled.is_some() {
        return None;
    }
    let mut claims = json!({ "sub": user_id.to_string() });
    let scopes: Vec<&str> = scope.split(' ').collect();
    if scopes.contains(&"profile") {
        claims["preferred_username"] = json!(login);
        claims["name"] = json!(name);
    }
    if scopes.contains(&"email") {
        claims["email"] = json!(email);
        // True only for addresses an admin entered; a self-chosen address isn't vouched
        // for, so apps mustn't link accounts by it.
        claims["email_verified"] = json!(email_verified);
    }
    if scopes.contains(&"groups") {
        claims["groups"] = json!(crate::groups::of_user(pool, user_id).await.ok()?);
    }
    // The person's roles in this app (E5-S1), whatever the scope: the app relies on them.
    match crate::access::effective_roles(pool, user_id, client_id).await.ok()? {
        None => {}
        Some(roles) if roles.is_empty() => return None,
        Some(roles) => claims["roles"] = json!(roles),
    }
    Some((claims, login))
}

struct Grant {
    family: String,
    client_id: String,
    user_id: i64,
    scope: String,
    auth_time: i64,
    /// How the person signed in (space-separated), for `amr`.
    amr: String,
    nonce: Option<String>,
    /// The API the access token is for; empty for none.
    resource: String,
}

async fn issue(state: &AppState, grant: &Grant) -> Result<Response, Box<Response>> {
    let server_error = |what: &str| {
        tracing::error!("token endpoint: {what}");
        oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "try again")
    };
    let Some((mut claims, login)) =
        claims_for(&state.db, grant.user_id, &grant.client_id, &grant.scope).await
    else {
        return Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "the account is disabled or has no access to this app",
        ));
    };
    let Some(keys) = &state.keys else { return Err(server_error("no signing keys")) };
    let (kid, pkcs8) =
        crate::keys::active(&state.db, keys).await.map_err(|e| server_error(&e.to_string()))?;
    let now = now();
    claims["iss"] = json!(state.public_url);
    claims["aud"] = json!(grant.client_id);
    claims["iat"] = json!(now);
    claims["exp"] = json!(now + TOKEN_LIFETIME);
    claims["auth_time"] = json!(grant.auth_time);
    if !grant.amr.is_empty() {
        claims["amr"] = json!(grant.amr.split(' ').collect::<Vec<_>>());
    }
    if let Some(n) = &grant.nonce {
        claims["nonce"] = json!(n);
    }
    let id_token = crate::jose::sign_es256(&pkcs8, &kid, &claims).map_err(|e| server_error(&e))?;
    let access = if grant.resource.is_empty() {
        token::new_token("hat_")
    } else {
        let at = api_claims(state, grant, &claims, now).await?;
        crate::jose::sign_es256_typed(&pkcs8, &kid, "at+jwt", &at).map_err(|e| server_error(&e))?
    };
    let refresh = token::new_token("hrt_");
    let mut tx = state.db.begin().await.map_err(|e| server_error(&e.to_string()))?;
    sqlx::query("INSERT INTO access_tokens (token_hash, family, client_id, user_id, scope, expires_at) VALUES ($1, $2, $3, $4, $5, $6)")
        .bind(token::hash(&access))
        .bind(&grant.family)
        .bind(&grant.client_id)
        .bind(grant.user_id)
        .bind(&grant.scope)
        .bind(now + TOKEN_LIFETIME)
        .execute(&mut *tx)
        .await
        .map_err(|e| server_error(&e.to_string()))?;
    sqlx::query(
        "INSERT INTO refresh_tokens (token_hash, family, client_id, user_id, scope, auth_time, amr, created_at, expires_at, resource) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(token::hash(&refresh))
    .bind(&grant.family)
    .bind(&grant.client_id)
    .bind(grant.user_id)
    .bind(&grant.scope)
    .bind(grant.auth_time)
    .bind(&grant.amr)
    .bind(now)
    .bind(now + REFRESH_LIFETIME)
    .bind(&grant.resource)
    .execute(&mut *tx)
    .await
    .map_err(|e| server_error(&e.to_string()))?;
    tx.commit().await.map_err(|e| server_error(&e.to_string()))?;
    halite_audit::record(
        &state.db,
        Event {
            actor: &login,
            action: "oidc.token",
            target: Some(&grant.client_id),
            outcome: Outcome::Ok,
            address: None,
            detail: None,
        },
    )
    .await;
    let mut resp = axum::Json(json!({
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": TOKEN_LIFETIME,
        "refresh_token": refresh,
        "id_token": id_token,
        "scope": grant.scope,
    }))
    .into_response();
    no_store(&mut resp);
    Ok(resp)
}

/// The claims of a JWT access token for the grant's API (RFC 9068 §2.2): the person's
/// roles in that API, which must still have them (or declare no roles).
async fn api_claims(state: &AppState, grant: &Grant, id: &Value, now: i64) -> Result<Value, Box<Response>> {
    let refused = |d: &str| oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", d);
    let api = match clients::find_by_resource(&state.db, &grant.resource).await {
        Ok(Some(api)) => api,
        Ok(None) => {
            return Err(oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_target",
                "the API is no longer registered",
            ));
        }
        Err(e) => {
            tracing::error!("token endpoint: {e}");
            return Err(oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "try again"));
        }
    };
    let roles = match crate::access::effective_roles(&state.db, grant.user_id, &api.client_id).await {
        Ok(None) => None,
        Ok(Some(roles)) if roles.is_empty() => return Err(refused("the account has no access to this API")),
        Ok(Some(roles)) => Some(roles),
        Err(e) => {
            tracing::error!("token endpoint: {e}");
            return Err(oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "try again"));
        }
    };
    let mut jti = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut jti)
        .map_err(|_| oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "try again"))?;
    let mut claims = json!({
        "iss": state.public_url,
        "sub": id["sub"],
        "aud": grant.resource,
        "client_id": grant.client_id,
        "iat": now,
        "exp": now + TOKEN_LIFETIME,
        "jti": crate::jose::b64url(&jti),
        "scope": grant.scope,
        "auth_time": grant.auth_time,
    });
    for name in ["amr", "preferred_username", "name"] {
        if let Some(v) = id.get(name) {
            claims[name] = v.clone();
        }
    }
    if let Some(roles) = roles {
        claims["roles"] = json!(roles);
    }
    Ok(claims)
}

/// Whether a token request's `resource`, if it names one, is the grant's (a request may
/// repeat it but not switch to another API).
fn same_resource(form: &TokenForm, granted: &str) -> Result<(), Box<Response>> {
    match form.resource.as_deref() {
        Some(r) if r != granted => Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_target",
            "resource differs from the one the sign-in was for",
        )),
        _ => Ok(()),
    }
}

/// Revokes every token of a family (a reused code or refresh token).
async fn revoke_family(pool: &PgPool, family: &str) {
    let now = now();
    for sql in [
        "UPDATE access_tokens SET revoked_at = coalesce(revoked_at, $1) WHERE family = $2",
        "UPDATE refresh_tokens SET revoked_at = coalesce(revoked_at, $1) WHERE family = $2",
    ] {
        if let Err(e) = sqlx::query(sql).bind(now).bind(family).execute(pool).await {
            tracing::error!("cannot revoke a token family: {e}");
        }
    }
}

type CodeRow =
    (String, i64, String, String, Option<String>, Option<String>, i64, String, i64, Option<i64>, String);

async fn code_grant(state: &AppState, client: &Client, form: &TokenForm) -> Result<Grant, Box<Response>> {
    let invalid = |d: &str| oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", d);
    let Some(code) = form.code.as_deref() else {
        return Err(oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "code is required"));
    };
    let hash = token::hash(code);
    let row: Option<CodeRow> = sqlx::query_as(
        "SELECT client_id, user_id, redirect_uri, scope, nonce, code_challenge, auth_time, amr, expires_at, used_at, resource FROM auth_codes WHERE code_hash = $1",
    )
    .bind(&hash)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| invalid("unknown code"))?;
    let Some((
        client_id,
        user_id,
        redirect_uri,
        scope,
        nonce,
        challenge,
        auth_time,
        amr,
        expires_at,
        used_at,
        resource,
    )) = row
    else {
        return Err(invalid("unknown code"));
    };
    if used_at.is_some() {
        // A code used twice: someone may have intercepted it. Revoke what it produced.
        revoke_family(&state.db, &hash).await;
        return Err(invalid("the code was already used"));
    }
    if client_id != client.client_id {
        return Err(invalid("the code was issued to another client"));
    }
    if expires_at <= now() {
        return Err(invalid("the code expired"));
    }
    if form.redirect_uri.as_deref() != Some(redirect_uri.as_str()) {
        return Err(invalid("redirect_uri doesn't match the authorization request"));
    }
    same_resource(form, &resource)?;
    match (challenge, form.code_verifier.as_deref()) {
        (Some(c), Some(v)) if (43..=128).contains(&v.len()) && s256(v) == c => {}
        (Some(_), _) => return Err(invalid("code_verifier doesn't match the code_challenge")),
        (None, _) if client.kind == Kind::Public => return Err(invalid("public clients must use PKCE")),
        // RFC 9700 §2.1.1: a verifier without a challenge means PKCE was stripped from the
        // authorization request (a downgrade); refuse it.
        (None, Some(_)) => {
            return Err(invalid("code_verifier sent, but the authorization request had no code_challenge"));
        }
        (None, None) => {}
    }
    let used = sqlx::query("UPDATE auth_codes SET used_at = $1 WHERE code_hash = $2 AND used_at IS NULL")
        .bind(now())
        .bind(&hash)
        .execute(&state.db)
        .await
        .map_err(|_| invalid("unknown code"))?;
    if used.rows_affected() != 1 {
        revoke_family(&state.db, &hash).await;
        return Err(invalid("the code was already used"));
    }
    Ok(Grant { family: hash, client_id, user_id, scope, auth_time, amr, nonce, resource })
}

type RefreshRow = (String, String, i64, String, i64, String, i64, Option<i64>, Option<i64>, String);

async fn refresh_grant(state: &AppState, client: &Client, form: &TokenForm) -> Result<Grant, Box<Response>> {
    let invalid = |d: &str| oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", d);
    let Some(refresh) = form.refresh_token.as_deref() else {
        return Err(oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "refresh_token is required"));
    };
    let hash = token::hash(refresh);
    let row: Option<RefreshRow> = sqlx::query_as(
        "SELECT family, client_id, user_id, scope, auth_time, amr, expires_at, used_at, revoked_at, resource FROM refresh_tokens WHERE token_hash = $1",
    )
    .bind(&hash)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| invalid("unknown refresh token"))?;
    let Some((family, client_id, user_id, scope, auth_time, amr, expires_at, used_at, revoked_at, resource)) =
        row
    else {
        return Err(invalid("unknown refresh token"));
    };
    if client_id != client.client_id {
        return Err(invalid("the refresh token was issued to another client"));
    }
    if revoked_at.is_some() {
        return Err(invalid("the refresh token was revoked"));
    }
    if used_at.is_some() {
        // A rotated-out token came back: it may have been stolen. End this sign-in.
        revoke_family(&state.db, &family).await;
        return Err(invalid("the refresh token was already used; sign in again"));
    }
    if expires_at <= now() {
        return Err(invalid("the refresh token expired"));
    }
    same_resource(form, &resource)?;
    let used =
        sqlx::query("UPDATE refresh_tokens SET used_at = $1 WHERE token_hash = $2 AND used_at IS NULL")
            .bind(now())
            .bind(&hash)
            .execute(&state.db)
            .await
            .map_err(|_| invalid("unknown refresh token"))?;
    if used.rows_affected() != 1 {
        revoke_family(&state.db, &family).await;
        return Err(invalid("the refresh token was already used; sign in again"));
    }
    Ok(Grant { family, client_id, user_id, scope, auth_time, amr, nonce: None, resource })
}

async fn token_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    let client = match authenticate(&state.db, &headers, &form).await {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let grant = match form.grant_type.as_str() {
        "authorization_code" => code_grant(&state, &client, &form).await,
        "refresh_token" => refresh_grant(&state, &client, &form).await,
        _ => Err(oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "use authorization_code or refresh_token",
        )),
    };
    let result = match grant {
        Ok(g) => issue(&state, &g).await,
        Err(r) => Err(r),
    };
    result.unwrap_or_else(|r| *r)
}

#[derive(Debug, Default, Deserialize)]
struct RevokeForm {
    #[serde(default)]
    token: String,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_secret: Option<String>,
}

/// `POST /revoke` (RFC 7009), with the same client authentication as `/token`. A refresh
/// token ends its whole sign-in (every token of its family); an access token stops working
/// at `/userinfo` (an API checking JWTs offline accepts one until it expires, at most 10
/// minutes). Unknown tokens, and tokens of another client, are left alone with the same
/// answer, so the endpoint can't be used to test tokens.
async fn revoke(State(state): State<AppState>, headers: HeaderMap, Form(form): Form<RevokeForm>) -> Response {
    let auth = TokenForm {
        client_id: form.client_id.clone(),
        client_secret: form.client_secret.clone(),
        ..TokenForm::default()
    };
    let client = match authenticate(&state.db, &headers, &auth).await {
        Ok(c) => c,
        Err(r) => return *r,
    };
    if form.token.is_empty() {
        return *oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "token is required");
    }
    let hash = token::hash(form.token.trim());
    let refresh: Option<(String, i64)> =
        sqlx::query_as("SELECT family, user_id FROM refresh_tokens WHERE token_hash = $1 AND client_id = $2")
            .bind(&hash)
            .bind(&client.client_id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    let revoked = if let Some((family, user_id)) = refresh {
        revoke_family(&state.db, &family).await;
        Some((user_id, "refresh token"))
    } else {
        sqlx::query_as::<_, (i64,)>(
            "UPDATE access_tokens SET revoked_at = coalesce(revoked_at, $1) WHERE token_hash = $2 AND client_id = $3 RETURNING user_id",
        )
        .bind(now())
        .bind(&hash)
        .bind(&client.client_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .map(|(user_id,)| (user_id, "access token"))
    };
    if let Some((user_id, what)) = revoked {
        let login: Option<(String,)> = sqlx::query_as("SELECT login FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
        let actor = login.map_or_else(|| format!("user {user_id}"), |(l,)| l);
        halite_audit::record(
            &state.db,
            Event {
                actor: &actor,
                action: "oidc.revoke",
                target: Some(&client.client_id),
                outcome: Outcome::Ok,
                address: None,
                detail: Some(what),
            },
        )
        .await;
    }
    let mut resp = StatusCode::OK.into_response();
    no_store(&mut resp);
    resp
}

/// `/userinfo`: the claims for a valid, unrevoked access token (Bearer).
async fn userinfo(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let unauthorized = || {
        let mut r =
            (StatusCode::UNAUTHORIZED, axum::Json(json!({ "error": "invalid_token" }))).into_response();
        r.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer error=\"invalid_token\""));
        no_store(&mut r);
        r
    };
    let Some(bearer) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return unauthorized();
    };
    let row: Option<(i64, String, String)> = sqlx::query_as(
        "SELECT user_id, scope, client_id FROM access_tokens WHERE token_hash = $1 AND expires_at > $2 AND revoked_at IS NULL",
    )
    .bind(token::hash(bearer.trim()))
    .bind(now())
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    let Some((user_id, scope, client_id)) = row else { return unauthorized() };
    let Some((claims, _)) = claims_for(&state.db, user_id, &client_id, &scope).await else {
        return unauthorized();
    };
    let mut resp = axum::Json(claims).into_response();
    no_store(&mut resp);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s256_matches_rfc7636() {
        assert_eq!(
            s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn basic_credentials_decode() {
        assert_eq!(b64_decode("Zm9yZ2VqbzpzM2NyZXQ=").unwrap(), b"forgejo:s3cret");
        assert_eq!(percent_decode("a%3Ab%2Bc+d"), "a:b+c d");
        assert_eq!(percent_decode("100%"), "100%");
    }
}
