//! The authorization endpoint (OpenID Connect authorization code flow, with PKCE).
//!
//! `GET /authorize` checks the request, sends people who aren't signed in to sign in and
//! back, asks third-party apps' users to consent (first-party apps don't ask), then
//! redirects to the app with a one-time code (60 seconds), its `state` and the issuer
//! (`iss`, RFC 9207). Requests naming an unknown client or a redirect URI it didn't
//! register get an error page, never a redirect.
//!
//! A first-party app may name an API with `resource` (RFC 8707): a registered client
//! that is that API. The person must have access to the API too; the code remembers it,
//! and the token endpoint then issues a JWT access token for it.

use axum::Form;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use halite_audit::{Event, Outcome};
use halite_auth::token;
use serde::Deserialize;
use sqlx::PgPool;

use crate::accounts::{Session, unix_now};
use crate::clients::{self, Client, Kind};
use crate::signin::{self, Client as ClientAddr};
use crate::ui::{self, Markup, Nav, html};
use crate::web::{AppState, html_response, page};

/// How long a code can be exchanged.
pub const CODE_LIFETIME: i64 = 60;

/// The routes of this module.
pub fn routes() -> Router<AppState> {
    Router::new().route("/authorize", get(authorize).post(consent))
}

/// An authorization request's parameters (as query or, on consent, as form fields).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuthRequest {
    /// Must be `code`.
    #[serde(default)]
    pub response_type: String,
    /// The app.
    #[serde(default)]
    pub client_id: String,
    /// Where to send the code; must be registered.
    #[serde(default)]
    pub redirect_uri: String,
    /// Space-separated; must include `openid`.
    #[serde(default)]
    pub scope: String,
    /// Returned unchanged.
    #[serde(default)]
    pub state: Option<String>,
    /// Put into the ID token.
    #[serde(default)]
    pub nonce: Option<String>,
    /// PKCE challenge (S256).
    #[serde(default)]
    pub code_challenge: Option<String>,
    /// Must be `S256` when a challenge is given.
    #[serde(default)]
    pub code_challenge_method: Option<String>,
    /// `none`: don't show any page; fail if not signed in or consent is needed. `login`:
    /// sign in again first, even if already signed in (a fresh second factor).
    #[serde(default)]
    pub prompt: Option<String>,
    /// The longest time since the person signed in (seconds) the app accepts; an older
    /// sign-in has to be done again first. `0` is the same as `prompt=login`.
    #[serde(default)]
    pub max_age: Option<String>,
    /// The API the access token is for (RFC 8707), e.g. Halite Deploy's public URL.
    #[serde(default)]
    pub resource: Option<String>,
}

fn now() -> i64 {
    i64::try_from(unix_now()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod fresh_tests {
    use super::*;

    fn req(prompt: Option<&str>, max_age: Option<&str>) -> AuthRequest {
        serde_json::from_value(serde_json::json!({
            "response_type": "code", "client_id": "c", "redirect_uri": "https://a/cb", "scope": "openid",
            "prompt": prompt, "max_age": max_age,
        }))
        .unwrap()
    }

    #[test]
    fn prompt_login_and_max_age_ask_for_a_fresh_sign_in() {
        assert!(!must_sign_in_again(&req(None, None), 0, 1000));
        assert!(!must_sign_in_again(&req(Some("none"), None), 0, 1000));
        assert!(must_sign_in_again(&req(Some("login"), None), 999, 1000));
        assert!(must_sign_in_again(&req(Some("consent login"), None), 999, 1000));
        assert!(must_sign_in_again(&req(None, Some("0")), 1000, 1000));
        assert!(must_sign_in_again(&req(None, Some("300")), 600, 1000));
        assert!(!must_sign_in_again(&req(None, Some("300")), 700, 1000));
        assert!(must_sign_in_again(&req(None, Some("soon")), 1000, 1000), "unreadable counts as 0");
    }
}

fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

impl AuthRequest {
    /// The request again as a query string (to come back after sign-in).
    fn query(&self) -> String {
        let mut pairs = vec![
            ("response_type", Some(self.response_type.as_str())),
            ("client_id", Some(self.client_id.as_str())),
            ("redirect_uri", Some(self.redirect_uri.as_str())),
            ("scope", Some(self.scope.as_str())),
        ];
        for (k, v) in [
            ("state", &self.state),
            ("nonce", &self.nonce),
            ("code_challenge", &self.code_challenge),
            ("code_challenge_method", &self.code_challenge_method),
            ("resource", &self.resource),
        ] {
            pairs.push((k, v.as_deref()));
        }
        pairs.iter().filter_map(|(k, v)| v.map(|v| format!("{k}={}", enc(v)))).collect::<Vec<_>>().join("&")
    }

    /// The scopes asked for that Halite ID knows, in a stable order.
    fn scopes(&self) -> Vec<&'static str> {
        let asked: Vec<&str> = self.scope.split(' ').collect();
        crate::oidc::SCOPES.iter().copied().filter(|s| asked.contains(s)).collect()
    }
}

/// `redirect_uri` with these parameters added (and the issuer, RFC 9207).
fn back_to_app(redirect_uri: &str, params: &[(&str, &str)], state: Option<&str>, issuer: &str) -> Response {
    let mut url = redirect_uri.to_owned();
    url.push(if url.contains('?') { '&' } else { '?' });
    let mut all: Vec<(&str, &str)> = params.to_vec();
    if let Some(s) = state {
        all.push(("state", s));
    }
    all.push(("iss", issuer));
    url.push_str(&all.iter().map(|(k, v)| format!("{k}={}", enc(v))).collect::<Vec<_>>().join("&"));
    Redirect::to(&url).into_response()
}

fn error_to_app(req: &AuthRequest, error: &str, description: &str, issuer: &str) -> Response {
    back_to_app(
        &req.redirect_uri,
        &[("error", error), ("error_description", description)],
        req.state.as_deref(),
        issuer,
    )
}

fn error_page(message: &str) -> Response {
    let body = html! {
        h1 { "This sign-in request can't be used" }
        p.error role="alert" { (message) }
        p.muted { "Go back to the app and try again. If it keeps happening, the app's registration in Halite ID needs fixing." }
    };
    html_response(StatusCode::BAD_REQUEST, page("Sign-in request", &body))
}

fn fail<T>(response: Response) -> Result<T, Box<Response>> {
    Err(Box::new(response))
}

/// Checks the request; on success, the client and the granted scopes.
fn validate<'a>(
    req: &AuthRequest,
    client: Option<&'a Client>,
    issuer: &str,
) -> Result<(&'a Client, Vec<&'static str>), Box<Response>> {
    let Some(client) = client.filter(|c| !c.disabled) else {
        return fail(error_page(
            "The app asking you to sign in isn't registered with Halite ID (unknown client).",
        ));
    };
    if !client.redirect_uris.iter().any(|r| r == &req.redirect_uri) {
        return fail(error_page(
            "The app asked to send you back to an address it didn't register (redirect_uri).",
        ));
    }
    if req.response_type != "code" {
        return fail(error_to_app(
            req,
            "unsupported_response_type",
            "only response_type=code is supported",
            issuer,
        ));
    }
    let scopes = req.scopes();
    if !scopes.contains(&"openid") {
        return fail(error_to_app(req, "invalid_scope", "the openid scope is required", issuer));
    }
    match (&req.code_challenge, req.code_challenge_method.as_deref()) {
        (Some(c), Some("S256"))
            if (43..=128).contains(&c.len())
                && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') => {}
        (Some(_), _) => {
            return fail(error_to_app(
                req,
                "invalid_request",
                "code_challenge must be S256 (43-128 base64url characters)",
                issuer,
            ));
        }
        (None, _) if client.kind == Kind::Public => {
            return fail(error_to_app(req, "invalid_request", "public clients must use PKCE (S256)", issuer));
        }
        (None, _) => {}
    }
    if req.state.as_deref().is_some_and(|s| s.len() > 500)
        || req.nonce.as_deref().is_some_and(|n| n.len() > 500)
    {
        return fail(error_to_app(
            req,
            "invalid_request",
            "state and nonce are limited to 500 characters",
            issuer,
        ));
    }
    Ok((client, scopes))
}

/// The API named by `resource`, if any: only first-party apps may ask for one, and it must
/// be a registered, enabled client that is that API.
async fn api_for(
    state: &AppState,
    req: &AuthRequest,
    client: &Client,
    issuer: &str,
) -> Result<Option<Client>, Box<Response>> {
    let Some(resource) = req.resource.as_deref() else { return Ok(None) };
    if !client.first_party {
        return fail(error_to_app(
            req,
            "invalid_target",
            "only first-party apps may ask for an API's access token",
            issuer,
        ));
    }
    match clients::find_by_resource(&state.db, resource).await {
        Ok(Some(api)) => Ok(Some(api)),
        Ok(None) => fail(error_to_app(req, "invalid_target", "unknown resource", issuer)),
        Err(e) => {
            tracing::error!("cannot look up a resource: {e}");
            fail(error_to_app(req, "server_error", "try again", issuer))
        }
    }
}

async fn has_consent(pool: &PgPool, user_id: i64, client_id: &str, scopes: &[&str]) -> bool {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT scope FROM consents WHERE user_id = $1 AND client_id = $2")
            .bind(user_id)
            .bind(client_id)
            .fetch_optional(pool)
            .await
            .ok()
            .flatten();
    row.is_some_and(|(granted,)| scopes.iter().all(|s| granted.split(' ').any(|g| g == *s)))
}

/// When and how the person signed in (the session's start and methods), for the ID
/// token's `auth_time` and `amr`.
async fn auth_time(pool: &PgPool, cookie: &str) -> (i64, String) {
    sqlx::query_as::<_, (i64, String)>("SELECT created_at, amr FROM sessions WHERE token_hash = $1")
        .bind(token::hash(cookie))
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| (now(), String::new()))
}

async fn issue_code(
    state: &AppState,
    req: &AuthRequest,
    client: &Client,
    session: &Session,
    scopes: &[&str],
    (auth_time, amr): (i64, String),
    origin: &crate::accounts::Origin,
) -> Response {
    let code = token::new_token("hco_");
    let stored = sqlx::query(
        "INSERT INTO auth_codes (code_hash, client_id, user_id, redirect_uri, scope, nonce, code_challenge, auth_time, amr, created_at, expires_at, resource) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(token::hash(&code))
    .bind(&client.client_id)
    .bind(session.user.id)
    .bind(&req.redirect_uri)
    .bind(scopes.join(" "))
    .bind(&req.nonce)
    .bind(&req.code_challenge)
    .bind(auth_time)
    .bind(&amr)
    .bind(now())
    .bind(now() + CODE_LIFETIME)
    .bind(req.resource.as_deref().unwrap_or(""))
    .execute(&state.db)
    .await;
    if let Err(e) = stored {
        tracing::error!("cannot store an authorization code: {e}");
        return error_to_app(req, "server_error", "try again", &state.public_url);
    }
    halite_audit::record(
        &state.db,
        Event {
            actor: &session.user.login,
            action: "oidc.authorize",
            target: Some(&client.client_id),
            outcome: Outcome::Ok,
            address: origin.address.as_deref(),
            detail: Some(&scopes.join(" ")),
        },
    )
    .await;
    back_to_app(&req.redirect_uri, &[("code", &code)], req.state.as_deref(), &state.public_url)
}

fn consent_page(session: &Session, client: &Client, req: &AuthRequest, scopes: &[&str]) -> Markup {
    let describe = |s: &str| match s {
        "openid" => "know who you are (a stable ID)",
        "profile" => "see your login and name",
        "email" => "see your email address",
        "groups" => "see which groups you're in",
        _ => "",
    };
    let hidden = |name: &'static str, value: &str| html! { input type="hidden" name=(name) value=(value); };
    html! {
        h1 { "Sign in to " (client.name) "?" }
        p { (client.name) " wants to:" }
        ul { @for s in scopes { li { (describe(s)) } } }
        p.muted { "Signed in as " strong { (session.user.display_name) } " (" (session.user.login) "). You'll be sent back to " code { (req.redirect_uri) } "." }
        form method="post" action="/authorize" {
            input type="hidden" name="_csrf" value=(session.csrf);
            (hidden("response_type", &req.response_type))
            (hidden("client_id", &req.client_id))
            (hidden("redirect_uri", &req.redirect_uri))
            (hidden("scope", &req.scope))
            @if let Some(v) = &req.state { (hidden("state", v)) }
            @if let Some(v) = &req.nonce { (hidden("nonce", v)) }
            @if let Some(v) = &req.code_challenge { (hidden("code_challenge", v)) }
            @if let Some(v) = &req.code_challenge_method { (hidden("code_challenge_method", v)) }
            @if let Some(v) = &req.resource { (hidden("resource", v)) }
            div.actions {
                button type="submit" name="decision" value="allow" { "Allow" }
                button.link type="submit" name="decision" value="deny" { "Don't allow" }
            }
        }
    }
}

/// Whether this person may use this app (E5-S1). `None` lets them through; otherwise the
/// page (or, with `prompt=none`, the error to the app) to answer with.
async fn check_access(
    state: &AppState,
    req: &AuthRequest,
    client: &Client,
    session: &Session,
    origin: &crate::accounts::Origin,
    none: bool,
    issuer: &str,
) -> Option<Response> {
    let decision = match crate::access::decide(&state.db, session.user.id, &client.client_id).await {
        Ok(d) => d,
        Err(e) => {
            tracing::error!("cannot decide access to {}: {e}", client.client_id);
            return Some(html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                page("Error", &html! { p { "Something went wrong; try again." } }),
            ));
        }
    };
    let (detail, title, body) = match &decision {
        crate::access::Decision::Open | crate::access::Decision::Granted(_) => return None,
        crate::access::Decision::Pending(roles) => (
            format!("waiting for approval: {}", roles.join(", ")),
            "Waiting for approval",
            html! {
                h1 { "Waiting for approval" }
                p { "An administrator needs to approve your access to " strong { (client.name) } " (" (roles.join(", ")) "). They've been asked; try again once they have." }
            },
        ),
        crate::access::Decision::Denied => (
            "access denied by an administrator".to_owned(),
            "No access",
            html! {
                h1 { "No access" }
                p { "An administrator declined your access to " strong { (client.name) } ". Ask them if you think that's a mistake." }
            },
        ),
        crate::access::Decision::NoRole => (
            "no role in this app".to_owned(),
            "No access",
            html! {
                h1 { "No access" }
                p { "Your account doesn't have access to " strong { (client.name) } ". Ask an administrator to add you to one of its groups." }
            },
        ),
    };
    let outcome =
        if matches!(decision, crate::access::Decision::Pending(_)) { Outcome::Ok } else { Outcome::Denied };
    let action = if outcome == Outcome::Ok { "oidc.access.request" } else { "oidc.access" };
    halite_audit::record(
        &state.db,
        Event {
            actor: &session.user.login,
            action,
            target: Some(&client.client_id),
            outcome,
            address: origin.address.as_deref(),
            detail: Some(&detail),
        },
    )
    .await;
    if none {
        return Some(error_to_app(req, "access_denied", &detail, issuer));
    }
    Some(html_response(StatusCode::FORBIDDEN, ui::app_page(title, session, Nav::Home, &body)))
}

async fn authorize(
    State(state): State<AppState>,
    headers: HeaderMap,
    ClientAddr(origin): ClientAddr,
    Query(req): Query<AuthRequest>,
) -> Response {
    let issuer = state.public_url.clone();
    let found = clients::find(&state.db, &req.client_id).await.ok().flatten();
    let (client, scopes) = match validate(&req, found.as_ref(), &issuer) {
        Ok(ok) => ok,
        Err(r) => return *r,
    };
    let api = match api_for(&state, &req, client, &issuer).await {
        Ok(api) => api,
        Err(r) => return *r,
    };
    let none = req.prompt.as_deref() == Some("none");
    let signed_in = signin::current(&state, &headers).await.filter(|(_, s)| s.stage == "full");
    let Some((cookie, session)) = signed_in else {
        if none {
            return error_to_app(&req, "login_required", "not signed in", &issuer);
        }
        let back = format!("/authorize?{}", req.query());
        return Redirect::to(&format!("/login?next={}", enc(&back))).into_response();
    };
    let at = auth_time(&state.db, &cookie).await;
    if must_sign_in_again(&req, at.0, now()) {
        if none {
            return error_to_app(&req, "login_required", "a fresh sign-in is needed", &issuer);
        }
        // Sign in again as the same person: this session ends, and the sign-in pages come
        // back here without prompt and max_age, so a fresh sign-in passes. The app checks
        // the ID token's auth_time.
        if let Err(e) = crate::accounts::sign_out(&state.db, &cookie).await {
            tracing::error!("cannot end a session for a fresh sign-in: {e}");
        }
        let back = format!("/authorize?{}", req.query());
        return Redirect::to(&format!("/login?next={}&login={}", enc(&back), enc(&session.user.login)))
            .into_response();
    }
    for app in std::iter::once(client).chain(api.as_ref()) {
        if let Some(refusal) = check_access(&state, &req, app, &session, &origin, none, &issuer).await {
            return refusal;
        }
    }
    if !client.first_party && !has_consent(&state.db, session.user.id, &client.client_id, &scopes).await {
        if none {
            return error_to_app(&req, "consent_required", "consent needed", &issuer);
        }
        let body = consent_page(&session, client, &req, &scopes);
        return html_response(StatusCode::OK, ui::app_page("Allow access", &session, Nav::Home, &body));
    }
    issue_code(&state, &req, client, &session, &scopes, at, &origin).await
}

/// Whether the request asks for a fresher sign-in than the session's (`prompt=login`, or a
/// `max_age` the session is older than). An unreadable `max_age` counts as `0`.
fn must_sign_in_again(req: &AuthRequest, signed_in_at: i64, now: i64) -> bool {
    if req.prompt.as_deref().is_some_and(|p| p.split(' ').any(|v| v == "login")) {
        return true;
    }
    req.max_age.as_deref().is_some_and(|m| {
        let max = m.trim().parse::<i64>().unwrap_or(0);
        max == 0 || now.saturating_sub(signed_in_at) > max
    })
}

#[derive(Debug, Deserialize)]
struct ConsentForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    #[serde(default)]
    decision: String,
    #[serde(flatten)]
    req: AuthRequest,
}

async fn consent(
    State(state): State<AppState>,
    headers: HeaderMap,
    ClientAddr(origin): ClientAddr,
    Form(form): Form<ConsentForm>,
) -> Response {
    let issuer = state.public_url.clone();
    let req = form.req;
    let Some((cookie, session)) = signin::current(&state, &headers).await.filter(|(_, s)| s.stage == "full")
    else {
        return Redirect::to("/login").into_response();
    };
    if !signin::csrf_ok(&session, &form.csrf) {
        return (
            StatusCode::FORBIDDEN,
            "Forbidden: the form's security token didn't match; reload the page.",
        )
            .into_response();
    }
    let found = clients::find(&state.db, &req.client_id).await.ok().flatten();
    let (client, scopes) = match validate(&req, found.as_ref(), &issuer) {
        Ok(ok) => ok,
        Err(r) => return *r,
    };
    if let Err(r) = api_for(&state, &req, client, &issuer).await {
        return *r;
    }
    let event = |outcome| Event {
        actor: &session.user.login,
        action: "oidc.consent",
        target: Some(&client.client_id),
        outcome,
        address: origin.address.as_deref(),
        detail: None,
    };
    if form.decision != "allow" {
        halite_audit::record(&state.db, event(Outcome::Denied)).await;
        return error_to_app(&req, "access_denied", "the person didn't allow it", &issuer);
    }
    // The same access check as /authorize: a consent form posted directly mustn't get a
    // code for an app the person has no role in.
    if let Some(refusal) = check_access(&state, &req, client, &session, &origin, false, &issuer).await {
        return refusal;
    }
    let saved = sqlx::query(
        "INSERT INTO consents (user_id, client_id, scope, granted_at) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (user_id, client_id) DO UPDATE SET scope = excluded.scope, granted_at = excluded.granted_at",
    )
    .bind(session.user.id)
    .bind(&client.client_id)
    .bind(scopes.join(" "))
    .bind(now())
    .execute(&state.db)
    .await;
    if let Err(e) = saved {
        tracing::error!("cannot save consent: {e}");
    }
    halite_audit::record(&state.db, event(Outcome::Ok)).await;
    let at = auth_time(&state.db, &cookie).await;
    issue_code(&state, &req, client, &session, &scopes, at, &origin).await
}
