//! Sign-in pages and the request guards: setup, password and code steps, sign-out,
//! the session cookie, the Origin check and CSRF tokens.
//!
//! - Every state-changing request (POST, PUT, PATCH, DELETE) must carry an `Origin`
//!   header equal to Halite ID's own origin; others get 403. Together with
//!   the Origin check this stops cross-site form posts, also on the sign-in
//!   forms (which have no session yet).
//! - Forms of signed-in users also carry the session's CSRF token.
//! - The session cookie is `HttpOnly`, `SameSite=Lax` (sent when an app sends someone
//!   here to sign in, a top-level navigation; never on cross-site posts), `Path=/`, and over HTTPS
//!   `Secure` with the `__Host-` prefix (so no subdomain can set or read it).
//! - Repeated failures lock out the login and the client address separately (see
//!   halite-auth's limiter); locked attempts get 429 without checking the password.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use axum::extract::{FromRequestParts, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::{Form, Router};
use halite_auth::limit::Limiter;
use halite_auth::{token, totp};
use maud::{Markup, html};
use serde::Deserialize;

use crate::accounts::{self, AccountError, Origin, Session};
use crate::web::{AppState, html_response, page};
use halite_audit::{self as audit, Event, Outcome};

/// Lockouts for sign-in: one limiter for logins, one for client addresses.
#[derive(Debug, Default)]
pub struct Limits {
    /// Keyed by login and client address (see `login_key`).
    pub logins: Limiter,
    /// Keyed by client address.
    pub addresses: Limiter,
}

/// Shared handle to the lockouts.
pub type SharedLimits = Arc<Mutex<Limits>>;

/// The signed-in (full) session, or the redirect to sign in (or to the code step).
///
/// # Errors
/// The redirect to show instead.
pub async fn require(state: &AppState, headers: &HeaderMap) -> Result<Session, Box<Response>> {
    match current(state, headers).await {
        Some((_, s)) if s.stage == "full" => Ok(s),
        Some(_) => Err(Box::new(Redirect::to("/login/code").into_response())),
        None => Err(Box::new(Redirect::to("/login").into_response())),
    }
}

/// The routes of this module.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/login", axum::routing::get(login_page).post(login_submit))
        .route("/login/code", axum::routing::get(code_page).post(code_submit))
        .route("/logout", axum::routing::get(crate::logout::rp_logout).post(logout))
        .route("/setup/{token}", axum::routing::get(setup_page).post(setup_submit))
}

/// The cookie's name: `__Host-halite-id` over HTTPS, `halite_id` otherwise (local testing).
#[must_use]
pub const fn cookie_name(https: bool) -> &'static str {
    if https { "__Host-halite-id" } else { "halite_id" }
}

pub(crate) fn set_cookie(state: &AppState, value: &str) -> String {
    let secure = if state.https { "; Secure" } else { "" };
    format!("{}={value}; Path=/; HttpOnly; SameSite=Lax{secure}", cookie_name(state.https))
}

/// The `Set-Cookie` value that ends the session cookie.
#[must_use]
pub fn clear_cookie_header(state: &AppState) -> String {
    clear_cookie(state)
}

fn clear_cookie(state: &AppState) -> String {
    let secure = if state.https { "; Secure" } else { "" };
    format!("{}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}", cookie_name(state.https))
}

/// The session cookie's value in a request, if any.
#[must_use]
pub fn cookie_value(headers: &HeaderMap, https: bool) -> Option<String> {
    let name = cookie_name(https);
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_owned())
}

/// Rejects state-changing requests whose `Origin` isn't this site's own.
pub async fn check_origin(State(state): State<AppState>, request: Request, next: Next) -> Response {
    // Webhooks come from other services (no Origin); they're authenticated by signature.
    // The token, revocation and userinfo endpoints are called by apps (no browser Origin);
    // they authenticate the client or the bearer token instead.
    let server_to_server = matches!(request.uri().path(), "/token" | "/revoke" | "/userinfo");
    if !server_to_server
        && !halite_ui::web::same_origin(request.method(), request.headers(), &state.public_origin)
    {
        return (StatusCode::FORBIDDEN, "Forbidden: this request didn't come from this site.")
            .into_response();
    }
    next.run(request).await
}

/// Where a request comes from: the configured client-address header (e.g. from
/// Cloudflare) if set, else the connection's address.
#[derive(Debug, Clone)]
pub struct Client(pub Origin);

impl FromRequestParts<AppState> for Client {
    type Rejection = std::convert::Infallible;

    #[allow(clippy::unused_async_trait_impl)] // axum's trait asks for a future
    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let from_header = state
            .client_ip_header
            .as_ref()
            .and_then(|h| parts.headers.get(h))
            .and_then(|v| v.to_str().ok())
            .map(|v| v.trim().chars().take(64).collect::<String>());
        let from_connection = parts
            .extensions
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|c| c.0.ip().to_string());
        let user_agent =
            parts.headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(str::to_owned);
        Ok(Self(Origin { address: from_header.or(from_connection), user_agent }))
    }
}

/// The current session, if the request has a valid one.
pub async fn current(state: &AppState, headers: &HeaderMap) -> Option<(String, Session)> {
    let value = cookie_value(headers, state.https)?;
    let session = accounts::session(&state.db, &value).await.ok().flatten()?;
    Some((value, session))
}

/// Whether a form's CSRF token matches the session's.
#[must_use]
pub fn csrf_ok(session: &Session, given: &str) -> bool {
    token::equal(session.csrf.as_bytes(), given.as_bytes())
}

fn form_page(title: &str, error: Option<&str>, body: &Markup) -> Markup {
    let content = html! {
        div.signin {
            h1 { (title) }
            @if let Some(e) = error { p.error role="alert" { (e) } }
            (body)
        }
    };
    page(title, &content)
}

async fn audit(
    state: &AppState,
    actor: &str,
    action: &str,
    outcome: Outcome,
    origin: &Origin,
    detail: Option<&str>,
) {
    let e = Event { actor, action, target: None, outcome, address: origin.address.as_deref(), detail };
    audit::record(&state.db, e).await;
}

fn minutes(d: std::time::Duration) -> u64 {
    d.as_secs().div_ceil(60).max(1)
}

// ---------- password step ----------

#[derive(Debug, Deserialize)]
struct LoginForm {
    login: String,
    password: String,
    #[serde(default)]
    next: Option<String>,
}

fn login_form(error: Option<&str>, login: &str, next: &str) -> Markup {
    login_form_titled("Sign in", None, error, login, next)
}

fn login_form_titled(
    title: &str,
    note: Option<&str>,
    error: Option<&str>,
    login: &str,
    next: &str,
) -> Markup {
    form_page(
        title,
        error,
        &html! {
            @if let Some(n) = note { p { (n) } }
            form method="post" action="/login" {
                label for="login" { "Login" }
                input #login name="login" autocomplete="username" required value=(login) autofocus;
                label for="password" { "Password" }
                input #password name="password" type="password" autocomplete="current-password" required;
                input type="hidden" name="next" value=(next);
                button type="submit" { "Continue" }
            }
        },
    )
}

async fn login_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<NextQuery>,
) -> Response {
    let next = safe_next(q.next.as_deref());
    if let Some((_, s)) = current(&state, &headers).await {
        return if s.stage == "full" {
            Redirect::to(&next).into_response()
        } else {
            Redirect::to(&code_url(&next)).into_response()
        };
    }
    match q.login.as_deref().filter(|l| !l.is_empty() && l.len() <= 64) {
        Some(again) => html_response(
            StatusCode::OK,
            login_form_titled(
                "Sign in again",
                Some("The app asks you to confirm it's you: sign in again, with your second factor."),
                None,
                again,
                &next,
            ),
        ),
        None => html_response(StatusCode::OK, login_form(None, "", &next)),
    }
}

/// Where to go after signing in: a path on this site only (starts with one `/`, no
/// scheme, no `//` or `\\`, at most 2000 characters), else the home page. Stops the
/// sign-in pages from being used to send people to other sites.
#[must_use]
pub fn safe_next(next: Option<&str>) -> String {
    match next {
        Some(n)
            if n.starts_with('/')
                && !n.starts_with("//")
                && !n.contains('\\')
                && n.len() <= 2000
                && !n.chars().any(char::is_control) =>
        {
            n.to_owned()
        }
        _ => "/".to_owned(),
    }
}

fn encode_next(next: &str) -> String {
    next.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// The code step's address, carrying `next` only when it isn't the home page.
fn code_url(next: &str) -> String {
    if next == "/" { "/login/code".to_owned() } else { format!("/login/code?next={}", encode_next(next)) }
}

#[derive(Debug, Default, Deserialize)]
struct NextQuery {
    next: Option<String>,
    /// Set when an app asked for a fresh sign-in: the login to fill in.
    #[serde(default)]
    login: Option<String>,
}

/// The lockout key for a login: per login *and* client address, so failures from one
/// place can't lock the account's owner out everywhere else. Without a known address,
/// the login alone.
fn login_key(login: &str, address: Option<&str>) -> String {
    match address {
        Some(a) => format!("{login}\u{1f}{a}"),
        None => login.to_owned(),
    }
}

pub(crate) fn locked(
    limits: &SharedLimits,
    login: &str,
    address: Option<&str>,
) -> Option<std::time::Duration> {
    let l = limits.lock().unwrap_or_else(PoisonError::into_inner);
    let now = Instant::now();
    let by_login = l.logins.check(&login_key(login, address), now).err();
    let by_address = address.and_then(|a| l.addresses.check(a, now).err());
    by_login.max(by_address)
}

pub(crate) fn failed(limits: &SharedLimits, login: &str, address: Option<&str>) {
    let mut l = limits.lock().unwrap_or_else(PoisonError::into_inner);
    let now = Instant::now();
    l.logins.failure(&login_key(login, address), now);
    if let Some(a) = address {
        l.addresses.failure(a, now);
    }
}

async fn login_submit(
    State(state): State<AppState>,
    Client(origin): Client,
    Form(form): Form<LoginForm>,
) -> Response {
    let login: String = form.login.trim().to_lowercase().chars().take(64).collect();
    // The audit log is permanent: a typed login that matches no account (maybe a password
    // typed in the wrong field) is recorded as "unknown-login", never as typed.
    let actor = if accounts::exists(&state.db, &login).await.unwrap_or(false) {
        login.clone()
    } else {
        "unknown-login".to_owned()
    };
    if let Some(wait) = locked(&state.limits, &login, origin.address.as_deref()) {
        audit(&state, &actor, "signin.password", Outcome::Denied, &origin, Some("locked out")).await;
        let msg = format!("Too many attempts; try again in {} minute(s).", minutes(wait));
        return html_response(
            StatusCode::TOO_MANY_REQUESTS,
            login_form(Some(&msg), &login, &safe_next(form.next.as_deref())),
        );
    }
    let _slot = state.hash_slots.acquire().await;
    match accounts::sign_in_password(&state.db, &login, form.password, &origin).await {
        Ok(pending) => {
            audit(&state, &actor, "signin.password", Outcome::Ok, &origin, None).await;
            (
                [(header::SET_COOKIE, set_cookie(&state, &pending))],
                Redirect::to(&code_url(&safe_next(form.next.as_deref()))),
            )
                .into_response()
        }
        Err(AccountError::SignIn) => {
            audit(&state, &actor, "signin.password", Outcome::Denied, &origin, None).await;
            failed(&state.limits, &login, origin.address.as_deref());
            html_response(
                StatusCode::UNAUTHORIZED,
                login_form(Some("Wrong login, password or code."), &login, &safe_next(form.next.as_deref())),
            )
        }
        Err(e) => {
            tracing::error!("sign-in failed: {e}");
            audit(&state, &actor, "signin.password", Outcome::Failed, &origin, Some(&e.to_string())).await;
            html_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                login_form(
                    Some("Something went wrong; try again."),
                    &login,
                    &safe_next(form.next.as_deref()),
                ),
            )
        }
    }
}

// ---------- code step ----------

#[derive(Debug, Deserialize)]
struct CodeForm {
    code: String,
    #[serde(default)]
    next: Option<String>,
}

fn code_form(error: Option<&str>, next: &str) -> Markup {
    code_form_with(error, next, None)
}

/// The code step, with a passkey button when the person has passkeys (`Some(csrf)`).
fn code_form_with(error: Option<&str>, next: &str, passkey_csrf: Option<&str>) -> Markup {
    form_page(
        "Enter your code",
        error,
        &html! {
            p.muted { "Open your authenticator app and enter the 6-digit code for Halite ID." }
            form method="post" action="/login/code" {
                label for="code" { "Code" }
                input #code name="code" maxlength="20" autocomplete="one-time-code" required autofocus;
                input type="hidden" name="next" value=(next);
                button type="submit" { "Sign in" }
            }
            p.muted { "Lost your authenticator? Enter one of your recovery codes instead (xxxx-xxxx-xxxx)." }
            @if let Some(csrf) = passkey_csrf {
                p { "Or " button.link type="button" data-passkey="signin" data-csrf=(csrf) data-next=(next) { "use a passkey" } "." }
                p.muted data-passkey-status aria-live="polite" {}
                script src=(crate::passkeys::SCRIPT_PATH.as_str()) defer {}
            }
            p { a href="/login" { "Start again" } }
        },
    )
}

async fn code_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<NextQuery>,
) -> Response {
    let next = safe_next(q.next.as_deref());
    match current(&state, &headers).await {
        Some((_, s)) if s.stage == "full" => Redirect::to(&next).into_response(),
        Some((_, s)) => {
            let has_passkeys =
                !crate::passkeys::credential_ids(&state.db, s.user.id).await.unwrap_or_default().is_empty();
            html_response(
                StatusCode::OK,
                code_form_with(None, &next, has_passkeys.then_some(s.csrf.as_str())),
            )
        }
        None => Redirect::to("/login").into_response(),
    }
}

async fn code_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Form(form): Form<CodeForm>,
) -> Response {
    let Some((pending, session)) = current(&state, &headers).await.filter(|(_, s)| s.stage == "password")
    else {
        return Redirect::to("/login").into_response();
    };
    let login = session.user.login.clone();
    if let Some(wait) = locked(&state.limits, &login, origin.address.as_deref()) {
        audit(&state, &login, "signin.code", Outcome::Denied, &origin, Some("locked out")).await;
        let msg = format!("Too many attempts; try again in {} minute(s).", minutes(wait));
        return html_response(
            StatusCode::TOO_MANY_REQUESTS,
            code_form(Some(&msg), &safe_next(form.next.as_deref())),
        );
    }
    // Six digits: an authenticator code. Anything else: a recovery code.
    let digits = form.code.trim().len() == 6 && form.code.trim().bytes().all(|b| b.is_ascii_digit());
    let (action, result) = if digits {
        ("signin.code", accounts::sign_in_code(&state.db, &pending, &form.code, &origin).await)
    } else {
        ("signin.recovery", accounts::sign_in_recovery(&state.db, &pending, &form.code, &origin).await)
    };
    if let Ok(full) = result {
        audit(&state, &login, action, Outcome::Ok, &origin, None).await;
        state.limits.lock().unwrap_or_else(PoisonError::into_inner).logins.success(&login);
        ([(header::SET_COOKIE, set_cookie(&state, &full))], Redirect::to(&safe_next(form.next.as_deref())))
            .into_response()
    } else {
        audit(&state, &login, action, Outcome::Denied, &origin, None).await;
        failed(&state.limits, &login, origin.address.as_deref());
        html_response(
            StatusCode::UNAUTHORIZED,
            code_form(Some("Wrong login, password or code."), &safe_next(form.next.as_deref())),
        )
    }
}

/// The first recovery codes, shown once after setup.
fn recovery_codes_block(codes: &[String]) -> Markup {
    html! {
        p { "Your account is set up." }
        @if !codes.is_empty() {
            p { strong { "Save these recovery codes now" } ": each signs you in once if you lose your authenticator. They aren't shown again." }
            ul.codes { @for c in codes { li { code { (c) } } } }
        }
        p { a href="/login" { "Sign in" } }
    }
}

// ---------- sign-out ----------

#[derive(Debug, Deserialize)]
struct CsrfForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
}

/// The CSRF token a request carries: the form field, or the `X-CSRF-Token` header htmx
/// adds to its requests.
fn request_csrf<'a>(form_value: &'a str, headers: &'a HeaderMap) -> &'a str {
    if form_value.is_empty() {
        headers.get("x-csrf-token").and_then(|v| v.to_str().ok()).unwrap_or("")
    } else {
        form_value
    }
}

async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Form(form): Form<CsrfForm>,
) -> Response {
    if let Some((value, session)) = current(&state, &headers).await {
        if !csrf_ok(&session, request_csrf(&form.csrf, &headers)) {
            audit(
                &state,
                &session.user.login,
                "signout",
                Outcome::Denied,
                &origin,
                Some("CSRF token mismatch"),
            )
            .await;
            return (
                StatusCode::FORBIDDEN,
                "Forbidden: the form's security token didn't match; reload the page.",
            )
                .into_response();
        }
        let _ = accounts::sign_out(&state.db, &value).await;
        audit(&state, &session.user.login, "signout", Outcome::Ok, &origin, None).await;
    }
    ([(header::SET_COOKIE, clear_cookie(&state))], Redirect::to("/login")).into_response()
}

// ---------- setup ----------

#[derive(Debug, Deserialize)]
struct SetupForm {
    password: String,
    confirm: String,
    secret: String,
    code: String,
}

fn setup_form(login: &str, link: &str, secret_b32: &str, error: Option<&str>) -> Markup {
    let grouped: Vec<String> =
        secret_b32.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect();
    let secret = totp::base32_decode(secret_b32).unwrap_or_default();
    let uri = totp::otpauth_uri("Halite ID", login, &secret);
    form_page(
        "Set up your account",
        error,
        &html! {
            p { "Welcome, " strong { (login) } ". Choose a password and pair an authenticator app." }
            form method="post" action=(format!("/setup/{link}")) {
                label for="password" { "Password (at least 12 characters)" }
                input #password name="password" type="password" autocomplete="new-password" minlength="12" maxlength="128" required autofocus;
                label for="confirm" { "Password again" }
                input #confirm name="confirm" type="password" autocomplete="new-password" required;
                fieldset {
                    legend { "Two-factor authentication" }
                    p { "Scan this with your authenticator app, or type the key below:" }
                    (crate::ui::qr(&uri))
                    p { code.secret { (grouped.join(" ")) } }
                    p { a href=(uri) { "Open in authenticator app" } }
                    label for="code" { "Then enter the 6-digit code it shows" }
                    input #code name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required;
                }
                input type="hidden" name="secret" value=(secret_b32);
                button type="submit" { "Finish setup" }
            }
        },
    )
}

async fn setup_page(State(state): State<AppState>, Path(link): Path<String>) -> Response {
    match accounts::setup_user(&state.db, &link).await {
        Ok(user) => {
            let secret = totp::base32_encode(&totp::new_secret());
            html_response(StatusCode::OK, setup_form(&user.login, &link, &secret, None))
        }
        Err(e) => html_response(
            StatusCode::NOT_FOUND,
            form_page("Setup link", Some(&e.to_string()), &html! { p { a href="/login" { "Sign in" } } }),
        ),
    }
}

async fn setup_submit(
    State(state): State<AppState>,
    Path(link): Path<String>,
    Client(origin): Client,
    Form(form): Form<SetupForm>,
) -> Response {
    let user = match accounts::setup_user(&state.db, &link).await {
        Ok(u) => u,
        Err(e) => {
            return html_response(
                StatusCode::NOT_FOUND,
                form_page("Setup link", Some(&e.to_string()), &html! {}),
            );
        }
    };
    if form.password != form.confirm {
        return html_response(
            StatusCode::BAD_REQUEST,
            setup_form(&user.login, &link, &form.secret, Some("The passwords don't match.")),
        );
    }
    let _slot = state.hash_slots.acquire().await;
    match accounts::complete_setup(&state.db, &link, form.password, &form.secret, &form.code).await {
        Ok(user) => {
            audit(&state, &user.login, "account.setup", Outcome::Ok, &origin, None).await;
            let codes = crate::recovery::new_set(&state.db, user.id).await.unwrap_or_default();
            html_response(StatusCode::OK, form_page("Account ready", None, &recovery_codes_block(&codes)))
        }
        Err(e @ (AccountError::Password(_) | AccountError::BadCode)) => html_response(
            StatusCode::BAD_REQUEST,
            setup_form(&user.login, &link, &form.secret, Some(&e.to_string())),
        ),
        Err(e) => {
            html_response(StatusCode::BAD_REQUEST, form_page("Setup link", Some(&e.to_string()), &html! {}))
        }
    }
}
