//! Account pages: your own password, authenticator and sessions (everyone), and user
//! management (admins). Changes to your own account need your current password and a
//! code; each change ends your other sessions, signs out apps, and is audited.

use axum::Form;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use halite_auth::totp;
use maud::{Markup, html};
use serde::Deserialize;

use crate::accounts::{self, AccountError, Origin, Role, Session};
use halite_audit::{self as audit, Event, Outcome};

use crate::accounts::{NewUser, unix_now};
use crate::signin::require;
use crate::signin::{self, Client};
use crate::ui::{self, Nav, Tone};
use crate::web::{AppState, html_response};

/// The routes of this module.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/account", get(account))
        .route("/account/password", post(change_password))
        .route("/account/totp", get(totp_page).post(replace_totp))
        .route("/account/profile", post(change_profile))
        .route("/account/recovery", post(new_recovery_codes))
        .route("/account/sessions/{id}/end", post(end_session))
        .route("/account/sessions/end-others", post(end_others))
        .route("/users", get(users).post(add_user))
        .route("/users/{login}/role", post(set_role))
        .route("/users/{login}/reset", post(reset_user))
        .route("/users/{login}/disable", post(disable_user))
        .route("/users/{login}/owner", post(make_owner))
}

async fn record(
    state: &AppState,
    actor: &str,
    action: &str,
    target: Option<&str>,
    outcome: Outcome,
    origin: &Origin,
) {
    audit::record(
        &state.db,
        Event { actor, action, target, outcome, address: origin.address.as_deref(), detail: None },
    )
    .await;
}

fn csrf_refused(session: &Session, csrf: &str, headers: &HeaderMap) -> Option<Response> {
    let given = if csrf.is_empty() {
        headers.get("x-csrf-token").and_then(|v| v.to_str().ok()).unwrap_or("")
    } else {
        csrf
    };
    (!signin::csrf_ok(session, given)).then(|| {
        (StatusCode::FORBIDDEN, "Forbidden: the form's security token didn't match; reload the page.")
            .into_response()
    })
}

// ---------- your account ----------

/// The passkeys card: the list, and adding one (which needs the password and a code).
fn passkeys_card(session: &Session, passkeys: &[crate::passkeys::PasskeyRow], now: i64) -> Markup {
    ui::card(
        "Passkeys and security keys",
        &html! {
            p { "Sign in with your fingerprint, face, device PIN or a security key instead of a code." }
            @if passkeys.is_empty() { (ui::empty("No passkeys yet.")) } @else {
                (ui::table(&["Name", "Added", "Last used", ""], &passkeys.iter().map(|k| vec![
                    html! { (k.name) },
                    ui::ago(Some(k.created_at), now),
                    ui::ago(k.last_used_at, now),
                    html! {
                        form method="post" action=(format!("/account/passkeys/{}/remove", k.id)) hx-confirm=(format!("Remove the passkey {}?", k.name)) {
                            input type="hidden" name="_csrf" value=(session.csrf);
                            button.link.danger type="submit" { "Remove" }
                        }
                    },
                ]).collect::<Vec<_>>()))
            }
            label for="passkey-name" { "Name for a new one" }
            input #passkey-name maxlength="60" placeholder="Laptop, phone, YubiKey…";
            label for="passkey-current" { "Current password" }
            input #passkey-current type="password" autocomplete="current-password";
            label for="passkey-code" { "Code from your authenticator" }
            input #passkey-code inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code";
            button type="button" data-passkey="register" data-csrf=(session.csrf) data-name-field="passkey-name"
                data-current-field="passkey-current" data-code-field="passkey-code" { "Add a passkey" }
            p.muted data-passkey-status aria-live="polite" {}
            script src=(crate::passkeys::SCRIPT_PATH.as_str()) defer {}
        },
    )
}

async fn account_body(
    state: &AppState,
    session: &Session,
    cookie: &str,
    message: Option<(Tone, &str)>,
    phones: &[crate::clients::Client],
) -> Markup {
    let recovery_left = crate::recovery::remaining(&state.db, session.user.id).await.unwrap_or(0);
    let passkeys = crate::passkeys::list(&state.db, session.user.id).await.unwrap_or_default();
    let now = i64::try_from(unix_now()).unwrap_or(i64::MAX);
    let sessions = accounts::user_sessions(&state.db, session.user.id, cookie).await.unwrap_or_default();
    let others = sessions.iter().filter(|s| !s.current).count();
    html! {
        h1 { "Your account" }
        @if let Some((tone, text)) = message {
            p class=(if tone == Tone::Good { "notice" } else { "error" }) role=(if tone == Tone::Good { "status" } else { "alert" }) {
                (text)
                // Device keys survive the change: point to where an unknown phone can be removed.
                @for app in phones {
                    @if let Some(url) = &app.device_keys_url {
                        " " a href=(url) {
                            @if let Some(verb) = &app.device_keys_verb { "Review phones that can " (verb) }
                            @else { "Review phones in " (app.name) }
                        }
                    }
                }
            }
        }
        p { "Signed in as " strong { (session.user.login) } " (" (session.user.role) ")." }
        (ui::card("Change your password", &html! {
            form method="post" action="/account/password" {
                input type="hidden" name="_csrf" value=(session.csrf);
                label for="current" { "Current password" }
                input #current name="current" type="password" autocomplete="current-password" required;
                label for="password" { "New password (at least 12 characters)" }
                input #password name="password" type="password" autocomplete="new-password" minlength="12" maxlength="128" required;
                label for="confirm" { "New password again" }
                input #confirm name="confirm" type="password" autocomplete="new-password" required;
                label for="code" { "Code from your authenticator" }
                input #code name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required;
                button type="submit" { "Change password" }
            }
            p.muted { "Your other sessions and apps are signed out within 10 minutes." }
        }))
        (ui::card("Your profile", &html! {
            form method="post" action="/account/profile" {
                input type="hidden" name="_csrf" value=(session.csrf);
                label for="pname" { "Name" }
                input #pname name="name" required maxlength="100" value=(session.user.display_name);
                label for="pemail" { "Email" }
                input #pemail name="email" type="email" required maxlength="254" value=(session.user.email);
                button type="submit" { "Save" }
            }
            p.muted { "Apps that sign in through Halite ID receive this name and email." }
        }))
        (ui::card("Authenticator", &html! {
            p { "Moving to a new phone or app? Pair the new one; the old one stops working." }
            p { a href="/account/totp" { "Pair a new authenticator" } }
        }))
        (passkeys_card(session, &passkeys, now))
        (ui::card("Recovery codes", &html! {
            p { "You have " strong { (recovery_left) } " unused recovery code(s). Each signs you in once if you lose your authenticator." }
            form method="post" action="/account/recovery" {
                input type="hidden" name="_csrf" value=(session.csrf);
                label for="rcurrent" { "Current password" }
                input #rcurrent name="current" type="password" autocomplete="current-password" required;
                label for="rcode" { "Code from your authenticator" }
                input #rcode name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required;
                button type="submit" { "Make new recovery codes" }
            }
            p.muted { "The old codes stop working." }
        }))
        (ui::card("Where you're signed in", &html! {
            (ui::table(&["Signed in", "Last active", "From", "Browser", ""], &sessions.iter().map(|s| vec![
                ui::ago(Some(s.created_at), now),
                ui::ago(Some(s.last_seen_at), now),
                html! { (s.address.as_deref().unwrap_or("–")) },
                html! { span.muted { (s.user_agent.as_deref().map_or("–", |u| u.get(..80).unwrap_or(u))) } },
                if s.current { ui::badge(Tone::Good, "this one") } else { html! {
                    form method="post" action=(format!("/account/sessions/{}/end", s.id)) {
                        input type="hidden" name="_csrf" value=(session.csrf);
                        button.link type="submit" { "Sign out" }
                    }
                } },
            ]).collect::<Vec<_>>()))
            @if others > 0 {
                form method="post" action="/account/sessions/end-others" {
                    input type="hidden" name="_csrf" value=(session.csrf);
                    button.danger type="submit" { "Sign out everywhere else" }
                }
            }
        }))
    }
}

async fn page_with(
    state: &AppState,
    headers: &HeaderMap,
    session: &Session,
    status: StatusCode,
    message: Option<(Tone, &str)>,
) -> Response {
    let cookie = signin::cookie_value(headers, state.https).unwrap_or_default();
    let body = account_body(state, session, &cookie, message, &[]).await;
    html_response(status, ui::app_page("Your account", session, Nav::Account, &body))
}

/// The account page after a password or authenticator change: the confirmation links to
/// each installed app's list of phones that can act for the person (device keys keep
/// working after the change, so an unknown phone can be removed there).
async fn changed_page(state: &AppState, headers: &HeaderMap, session: &Session, text: &str) -> Response {
    let cookie = signin::cookie_value(headers, state.https).unwrap_or_default();
    let phones = crate::clients::with_device_keys(&state.db).await.unwrap_or_default();
    let body = account_body(state, session, &cookie, Some((Tone::Good, text)), &phones).await;
    html_response(StatusCode::OK, ui::app_page("Your account", session, Nav::Account, &body))
}

async fn account(State(state): State<AppState>, headers: HeaderMap) -> Response {
    match require(&state, &headers).await {
        Ok(session) => page_with(&state, &headers, &session, StatusCode::OK, None).await,
        Err(r) => *r,
    }
}

#[derive(Deserialize)]
struct PasswordForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    current: String,
    password: String,
    confirm: String,
    code: String,
}

async fn change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Form(form): Form<PasswordForm>,
) -> Response {
    let session = match require(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    if let Some(r) = csrf_refused(&session, &form.csrf, &headers) {
        return r;
    }
    if form.password != form.confirm {
        return page_with(
            &state,
            &headers,
            &session,
            StatusCode::BAD_REQUEST,
            Some((Tone::Bad, "The new passwords don't match.")),
        )
        .await;
    }
    let cookie = signin::cookie_value(&headers, state.https).unwrap_or_default();
    let result = {
        let _slot = state.hash_slots.acquire().await;
        accounts::change_password(
            &state.db,
            session.user.id,
            form.current,
            &form.code,
            form.password,
            &cookie,
        )
        .await
    };
    let login = session.user.login.clone();
    match result {
        Ok(()) => {
            record(&state, &login, "account.password", Some(&login), Outcome::Ok, &origin).await;
            changed_page(
                &state,
                &headers,
                &session,
                "Password changed. Your other sessions and apps are signed out within 10 minutes.",
            )
            .await
        }
        Err(AccountError::Password(problem)) => {
            page_with(&state, &headers, &session, StatusCode::BAD_REQUEST, Some((Tone::Bad, &problem))).await
        }
        Err(_) => {
            record(&state, &login, "account.password", Some(&login), Outcome::Denied, &origin).await;
            page_with(
                &state,
                &headers,
                &session,
                StatusCode::BAD_REQUEST,
                Some((Tone::Bad, "Wrong current password or code.")),
            )
            .await
        }
    }
}

fn totp_form(session: &Session, secret_b32: &str, error: Option<&str>) -> Markup {
    let grouped: Vec<String> =
        secret_b32.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect();
    let uri = totp::otpauth_uri(
        "Halite ID",
        &session.user.login,
        &totp::base32_decode(secret_b32).unwrap_or_default(),
    );
    html! {
        p { a href="/account" { "← Your account" } }
        h1 { "Pair a new authenticator" }
        @if let Some(e) = error { p.error role="alert" { (e) } }
        form method="post" action="/account/totp" {
            input type="hidden" name="_csrf" value=(session.csrf);
            input type="hidden" name="secret" value=(secret_b32);
            fieldset {
                legend { "1. Confirm it's you" }
                label for="current" { "Current password" }
                input #current name="current" type="password" autocomplete="current-password" required;
                label for="code" { "Code from your current authenticator" }
                input #code name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required;
            }
            fieldset {
                legend { "2. Pair the new one" }
                p { "Scan this with the new authenticator app, or type the key:" }
                (ui::qr(&uri))
                p { code.secret { (grouped.join(" ")) } }
                p { a href=(uri) { "Open in authenticator app" } }
                label for="new_code" { "Code the new authenticator shows" }
                input #new_code name="new_code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" required;
            }
            button type="submit" { "Switch to the new authenticator" }
        }
    }
}

async fn totp_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let session = match require(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    let secret = totp::base32_encode(&totp::new_secret());
    html_response(
        StatusCode::OK,
        ui::app_page("New authenticator", &session, Nav::Account, &totp_form(&session, &secret, None)),
    )
}

#[derive(Deserialize)]
struct TotpForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    current: String,
    code: String,
    secret: String,
    new_code: String,
}

async fn replace_totp(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Form(form): Form<TotpForm>,
) -> Response {
    let session = match require(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    if let Some(r) = csrf_refused(&session, &form.csrf, &headers) {
        return r;
    }
    let cookie = signin::cookie_value(&headers, state.https).unwrap_or_default();
    let result = {
        let _slot = state.hash_slots.acquire().await;
        accounts::replace_totp(
            &state.db,
            session.user.id,
            form.current,
            &form.code,
            &form.secret,
            &form.new_code,
            &cookie,
        )
        .await
    };
    let login = session.user.login.clone();
    let again = |msg: &str| {
        html_response(
            StatusCode::BAD_REQUEST,
            ui::app_page(
                "New authenticator",
                &session,
                Nav::Account,
                &totp_form(&session, &form.secret, Some(msg)),
            ),
        )
    };
    match result {
        Ok(()) => {
            record(&state, &login, "account.totp", Some(&login), Outcome::Ok, &origin).await;
            changed_page(&state, &headers, &session, "New authenticator paired. The old one no longer works, and your other sessions and apps are signed out within 10 minutes.").await
        }
        Err(AccountError::BadCode) => {
            again("The code from the new authenticator doesn't match; check its clock and try the next code.")
        }
        Err(_) => {
            record(&state, &login, "account.totp", Some(&login), Outcome::Denied, &origin).await;
            again("Wrong current password or code.")
        }
    }
}

#[derive(Deserialize)]
struct CsrfForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
}

async fn end_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Path(id): Path<i64>,
    Form(form): Form<CsrfForm>,
) -> Response {
    let session = match require(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    if let Some(r) = csrf_refused(&session, &form.csrf, &headers) {
        return r;
    }
    let cookie = signin::cookie_value(&headers, state.https).unwrap_or_default();
    if accounts::end_session(&state.db, session.user.id, id, &cookie).await.unwrap_or(false) {
        record(
            &state,
            &session.user.login,
            "account.signout_session",
            Some(&session.user.login),
            Outcome::Ok,
            &origin,
        )
        .await;
    }
    Redirect::to("/account").into_response()
}

async fn end_others(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Form(form): Form<CsrfForm>,
) -> Response {
    let session = match require(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    if let Some(r) = csrf_refused(&session, &form.csrf, &headers) {
        return r;
    }
    let cookie = signin::cookie_value(&headers, state.https).unwrap_or_default();
    if accounts::end_other_sessions(&state.db, session.user.id, &cookie).await.unwrap_or(0) > 0 {
        record(
            &state,
            &session.user.login,
            "account.signout_others",
            Some(&session.user.login),
            Outcome::Ok,
            &origin,
        )
        .await;
    }
    Redirect::to("/account").into_response()
}

#[derive(Deserialize)]
struct ProfileForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    email: String,
}

async fn change_profile(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Form(form): Form<ProfileForm>,
) -> Response {
    let session = match require(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    if let Some(r) = csrf_refused(&session, &form.csrf, &headers) {
        return r;
    }
    match accounts::update_profile(&state.db, &session.user.login, &form.name, form.email.trim()).await {
        Ok(()) => {
            record(
                &state,
                &session.user.login,
                "account.profile",
                Some(&session.user.login),
                Outcome::Ok,
                &origin,
            )
            .await;
            let mut fresh = session.clone();
            fresh.user = accounts::find(&state.db, &session.user.login).await.unwrap_or(session.user.clone());
            page_with(&state, &headers, &fresh, StatusCode::OK, Some((Tone::Good, "Profile saved."))).await
        }
        Err(e) => {
            page_with(&state, &headers, &session, StatusCode::BAD_REQUEST, Some((Tone::Bad, &e.to_string())))
                .await
        }
    }
}

#[derive(Deserialize)]
struct RecoveryForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    current: String,
    code: String,
}

async fn new_recovery_codes(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Form(form): Form<RecoveryForm>,
) -> Response {
    let session = match require(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    if let Some(r) = csrf_refused(&session, &form.csrf, &headers) {
        return r;
    }
    let checked = {
        let _slot = state.hash_slots.acquire().await;
        accounts::reauthenticate(&state.db, session.user.id, form.current, &form.code).await
    };
    let login = session.user.login.clone();
    if checked.is_err() {
        record(&state, &login, "account.recovery_codes", Some(&login), Outcome::Denied, &origin).await;
        return page_with(
            &state,
            &headers,
            &session,
            StatusCode::BAD_REQUEST,
            Some((Tone::Bad, "Wrong current password or code.")),
        )
        .await;
    }
    let codes = match crate::recovery::new_set(&state.db, session.user.id).await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("cannot make recovery codes: {e}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    record(&state, &login, "account.recovery_codes", Some(&login), Outcome::Ok, &origin).await;
    let body = html! {
        p { a href="/account" { "← Your account" } }
        h1 { "New recovery codes" }
        p { strong { "Save these now" } ": each signs you in once if you lose your authenticator. They aren't shown again, and your old codes no longer work." }
        ul.codes { @for c in &codes { li { code { (c) } } } }
    };
    html_response(StatusCode::OK, ui::app_page("Recovery codes", &session, Nav::Account, &body))
}

// ---------- user management (admins) ----------

/// The session if it's an admin's, else the response to send.
async fn admin(state: &AppState, headers: &HeaderMap, csrf: Option<&str>) -> Result<Session, Box<Response>> {
    let session = require(state, headers).await?;
    if let Some(csrf) = csrf
        && let Some(r) = csrf_refused(&session, csrf, headers)
    {
        return Err(Box::new(r));
    }
    if session.user.role() < Role::Admin {
        let body = html! { h1 { "Not allowed" } p { "Only admins can manage users." } };
        return Err(Box::new(html_response(
            StatusCode::FORBIDDEN,
            ui::app_page("Not allowed", &session, Nav::Users, &body),
        )));
    }
    Ok(session)
}

async fn users_body(state: &AppState, session: &Session, message: Option<(Tone, Markup)>) -> Markup {
    let all = accounts::list(&state.db).await.unwrap_or_default();
    let roles: &[Role] = if session.user.owner { &[Role::Member, Role::Admin] } else { &[Role::Member] };
    html! {
        h1 { "Users" }
        @if let Some((tone, text)) = message {
            div class=(if tone == Tone::Good { "notice" } else { "error" }) role=(if tone == Tone::Good { "status" } else { "alert" }) { (text) }
        }
        (ui::card("Add a user", &html! {
            form.inline method="post" action="/users" {
                input type="hidden" name="_csrf" value=(session.csrf);
                label for="login" { "Login" }
                input #login name="login" required pattern="[a-z0-9][a-z0-9-]{0,38}" placeholder="mario-f";
                label for="name" { "Name" }
                input #name name="name" required maxlength="100" placeholder="Mario Ferreira";
                label for="email" { "Email" }
                input #email name="email" type="email" required maxlength="254" placeholder="mario@example.net";
                label for="role" { "Role" }
                select #role name="role" { @for r in roles { option value=(r.as_str()) selected[*r == Role::Member] { (r.as_str()) } } }
                button type="submit" { "Add and show the setup link" }
            }
            p.muted { "Members sign in to the Halite apps; admins also manage users, groups and the apps that sign in here. Only the owner makes, changes, resets or disables admins. What someone may do in each app comes from their groups." }
        }))
        (ui::table(&["User", "Role", "Status", ""], &all.iter().map(|u| {
            let me = u.id == session.user.id;
            // Admin rows are the owner's to change; the owner's own row is changed by
            // making someone else the owner first.
            let locked = me || u.owner || (u.role() == Role::Admin && !session.user.owner);
            let status = if u.disabled_at.is_some() { ui::badge(Tone::Bad, "disabled") } else if u.ready { ui::badge(Tone::Good, "active") } else { ui::badge(Tone::Warn, "setup pending") };
            vec![
                html! { strong { (u.login) } @if me { " " span.muted { "(you)" } } },
                if locked || u.disabled_at.is_some() { html! { (u.role) @if u.owner { " · owner" } } } else { html! {
                    form.inline method="post" action=(format!("/users/{}/role", u.login)) {
                        input type="hidden" name="_csrf" value=(session.csrf);
                        select name="role" aria-label=(format!("Role of {}", u.login)) {
                            @for r in roles { option value=(r.as_str()) selected[*r == u.role()] { (r.as_str()) } }
                        }
                        button.link type="submit" { "Change" }
                    }
                } },
                status,
                if me { html! { a href="/account" { "Your account" } } } else if locked { html! {
                    @if u.owner { span.muted { "The owner" } } @else { span.muted { "Only the owner changes admins" } }
                } } else { html! {
                    div.actions {
                        @if session.user.owner && u.role() == Role::Admin && u.disabled_at.is_none() {
                            form method="post" action=(format!("/users/{}/owner", u.login))
                                hx-confirm=(format!("Make {} the owner? You stay an admin, but only {} will then manage admins.", u.login, u.login)) {
                                input type="hidden" name="_csrf" value=(session.csrf);
                                button.link type="submit" { "Make owner" }
                            }
                        }
                        form method="post" action=(format!("/users/{}/reset", u.login))
                            hx-confirm=(format!("Reset {}? Their password, authenticator, passkeys and recovery codes are cleared, they're signed out everywhere, and they get a new setup link.", u.login)) {
                            input type="hidden" name="_csrf" value=(session.csrf);
                            button.link type="submit" { @if u.disabled_at.is_some() { "Re-enable with a setup link" } @else { "Reset" } }
                        }
                        @if u.disabled_at.is_none() {
                            form method="post" action=(format!("/users/{}/disable", u.login))
                                hx-confirm=(format!("Disable {}? They're signed out at once.", u.login)) {
                                input type="hidden" name="_csrf" value=(session.csrf);
                                button.link.danger type="submit" { "Disable" }
                            }
                        }
                    }
                } },
            ]
        }).collect::<Vec<_>>()))
    }
}

async fn users_page(
    state: &AppState,
    session: &Session,
    status: StatusCode,
    message: Option<(Tone, Markup)>,
) -> Response {
    let body = users_body(state, session, message).await;
    html_response(status, ui::app_page("Users", session, Nav::Users, &body))
}

fn setup_message(state: &AppState, login: &str, token: &str, what: &str) -> Markup {
    let minutes = accounts::SETUP_LIFETIME.as_secs() / 60;
    html! {
        p { (what) " Send " strong { (login) } " this setup link; it works once, for " (minutes) " minutes, and isn't shown again:" }
        pre.command { code { (state.public_url) "/setup/" (token) } }
    }
}

async fn users(State(state): State<AppState>, headers: HeaderMap) -> Response {
    match admin(&state, &headers, None).await {
        Ok(session) => users_page(&state, &session, StatusCode::OK, None).await,
        Err(r) => *r,
    }
}

#[derive(Deserialize)]
struct AddForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    #[serde(default)]
    login: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    role: String,
}

async fn add_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Form(form): Form<AddForm>,
) -> Response {
    let session = match admin(&state, &headers, Some(&form.csrf)).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    let login = form.login.trim();
    let Ok(role) = form.role.parse::<Role>() else {
        return users_page(
            &state,
            &session,
            StatusCode::BAD_REQUEST,
            Some((Tone::Bad, html! { "Choose a role." })),
        )
        .await;
    };
    if role == Role::Admin && !session.user.owner {
        return users_page(
            &state,
            &session,
            StatusCode::FORBIDDEN,
            Some((Tone::Bad, html! { "Only the owner can add admins. Add them as a member; the owner can make them an admin." })),
        )
        .await;
    }
    let email = form.email.trim();
    let new = NewUser { login, display_name: &form.name, email, role };
    match accounts::add(&state.db, &new).await {
        Ok(token) => {
            record(&state, &session.user.login, "user.add", Some(login), Outcome::Ok, &origin).await;
            let msg = setup_message(&state, login, &token, &format!("Added {login} as {}.", role.as_str()));
            users_page(&state, &session, StatusCode::OK, Some((Tone::Good, msg))).await
        }
        Err(e) => {
            let status = if matches!(e, AccountError::Invalid(_)) {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::CONFLICT
            };
            users_page(&state, &session, status, Some((Tone::Bad, html! { (e.to_string()) }))).await
        }
    }
}

/// Refuses changes that would lock everyone out: acting on yourself, or demoting or
/// disabling the last enabled admin.
async fn guard(
    state: &AppState,
    session: &Session,
    login: &str,
    removes_admin: bool,
    promotes: bool,
) -> Result<accounts::UserRow, Markup> {
    if login == session.user.login {
        return Err(
            html! { "Change your own account on " a href="/account" { "Your account" } "; another admin must change your role or disable you." },
        );
    }
    let target = accounts::find(&state.db, login).await.map_err(|e| html! { (e.to_string()) })?;
    // Admins manage members; only the owner makes, changes, resets or disables admins.
    if (target.role() == Role::Admin || promotes) && !session.user.owner {
        return Err(
            html! { "Only the owner can make someone an admin, or change, reset or disable an admin." },
        );
    }
    if target.owner {
        return Err(html! { (login) " is the owner. Make another admin the owner first." });
    }
    if removes_admin
        && target.role() == Role::Admin
        && target.disabled_at.is_none()
        && accounts::active_admins(&state.db).await.unwrap_or(0) <= 1
    {
        return Err(html! { (login) " is the last admin." });
    }
    Ok(target)
}

#[derive(Deserialize)]
struct RoleForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    #[serde(default)]
    role: String,
}

async fn set_role(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Path(login): Path<String>,
    Form(form): Form<RoleForm>,
) -> Response {
    let session = match admin(&state, &headers, Some(&form.csrf)).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    let Ok(role) = form.role.parse::<Role>() else {
        return users_page(
            &state,
            &session,
            StatusCode::BAD_REQUEST,
            Some((Tone::Bad, html! { "Unknown role." })),
        )
        .await;
    };
    if let Err(m) = guard(&state, &session, &login, role != Role::Admin, role == Role::Admin).await {
        return users_page(&state, &session, StatusCode::CONFLICT, Some((Tone::Bad, m))).await;
    }
    if accounts::set_role(&state.db, &login, role).await.is_ok() {
        let detail = format!("role {}", role.as_str());
        audit::record(
            &state.db,
            Event {
                actor: &session.user.login,
                action: "user.role",
                target: Some(&login),
                outcome: Outcome::Ok,
                address: origin.address.as_deref(),
                detail: Some(&detail),
            },
        )
        .await;
    }
    Redirect::to("/users").into_response()
}

async fn reset_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Path(login): Path<String>,
    Form(form): Form<CsrfForm>,
) -> Response {
    let session = match admin(&state, &headers, Some(&form.csrf)).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    if let Err(m) = guard(&state, &session, &login, false, false).await {
        return users_page(&state, &session, StatusCode::CONFLICT, Some((Tone::Bad, m))).await;
    }
    match accounts::reset(&state.db, &login).await {
        Ok(token) => {
            record(&state, &session.user.login, "user.reset", Some(&login), Outcome::Ok, &origin).await;
            let msg = setup_message(
                &state,
                &login,
                &token,
                &format!(
                    "Reset {login}: signed out everywhere, password, authenticator, passkeys and recovery codes cleared."
                ),
            );
            users_page(&state, &session, StatusCode::OK, Some((Tone::Good, msg))).await
        }
        Err(e) => {
            users_page(&state, &session, StatusCode::NOT_FOUND, Some((Tone::Bad, html! { (e.to_string()) })))
                .await
        }
    }
}

async fn disable_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Path(login): Path<String>,
    Form(form): Form<CsrfForm>,
) -> Response {
    let session = match admin(&state, &headers, Some(&form.csrf)).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    if let Err(m) = guard(&state, &session, &login, true, false).await {
        return users_page(&state, &session, StatusCode::CONFLICT, Some((Tone::Bad, m))).await;
    }
    if accounts::disable(&state.db, &login).await.is_ok() {
        record(&state, &session.user.login, "user.disable", Some(&login), Outcome::Ok, &origin).await;
    }
    Redirect::to("/users").into_response()
}

/// Hands ownership to another enabled admin (the owner only).
async fn make_owner(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Path(login): Path<String>,
    Form(form): Form<RoleForm>,
) -> Response {
    let session = match admin(&state, &headers, Some(&form.csrf)).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    if !session.user.owner {
        let m = html! { "Only the owner can hand over ownership." };
        return users_page(&state, &session, StatusCode::FORBIDDEN, Some((Tone::Bad, m))).await;
    }
    match accounts::transfer_ownership(&state.db, &login).await {
        Ok(()) => {
            record(&state, &session.user.login, "user.owner", Some(&login), Outcome::Ok, &origin).await;
            // A fresh page: this request's session still says we're the owner.
            Redirect::to("/users").into_response()
        }
        Err(e) => {
            users_page(&state, &session, StatusCode::CONFLICT, Some((Tone::Bad, html! { (e.to_string()) })))
                .await
        }
    }
}
