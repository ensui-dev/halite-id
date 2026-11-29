//! App access (admins, E5-S2): each app's roles and the groups that grant them, and the
//! queue of access requests for roles that need an administrator's approval.

use axum::Form;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use halite_audit::{Event, Outcome};
use serde::Deserialize;

use crate::access::{self, AccessError, Approval};
use crate::accounts::{Origin, Role, Session, unix_now};
use crate::clients;
use crate::groups;
use crate::signin::{self, Client, require};
use crate::ui::{self, Markup, Nav, Tone, html};
use crate::web::{AppState, html_response};

/// The routes of this module.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/apps", get(apps_page))
        .route("/apps/{client}", get(app_page))
        .route("/apps/{client}/roles", post(set_role))
        .route("/apps/{client}/roles/{role}/remove", post(remove_role))
        .route("/access", get(access_page))
        .route("/access/decide", post(decide))
}

/// The session if it's an admin's (and the CSRF token matches, for posts).
async fn admin(
    state: &AppState,
    headers: &HeaderMap,
    csrf: Option<&str>,
    nav: Nav,
) -> Result<Session, Box<Response>> {
    let session = require(state, headers).await?;
    if csrf.is_some_and(|c| !signin::csrf_ok(&session, c)) {
        return Err(Box::new(
            (StatusCode::FORBIDDEN, "Forbidden: the form's security token didn't match; reload the page.")
                .into_response(),
        ));
    }
    if session.user.role() < Role::Admin {
        let body = html! { h1 { "Not allowed" } p { "Only admins can manage app access." } };
        return Err(Box::new(html_response(
            StatusCode::FORBIDDEN,
            ui::app_page("Not allowed", &session, nav, &body),
        )));
    }
    Ok(session)
}

async fn record(
    state: &AppState,
    actor: &str,
    action: &str,
    target: &str,
    detail: Option<&str>,
    origin: &Origin,
) {
    halite_audit::record(
        &state.db,
        Event {
            actor,
            action,
            target: Some(target),
            outcome: Outcome::Ok,
            address: origin.address.as_deref(),
            detail,
        },
    )
    .await;
}

fn notice(message: Option<(Tone, Markup)>) -> Markup {
    html! {
        @if let Some((tone, text)) = message {
            div class=(if tone == Tone::Good { "notice" } else { "error" }) role=(if tone == Tone::Good { "status" } else { "alert" }) { (text) }
        }
    }
}

fn now() -> i64 {
    i64::try_from(unix_now()).unwrap_or(i64::MAX)
}

/// How many requests wait for a decision (for the home page and the apps page).
pub async fn pending_count(state: &AppState) -> usize {
    access::requests(&state.db, true).await.map_or(0, |r| r.len())
}

fn waiting_link(n: usize) -> Markup {
    html! {
        @if n > 0 {
            div.notice role="status" {
                a href="/access" { (n) (if n == 1 { " access request is" } else { " access requests are" }) " waiting for a decision." }
            }
        }
    }
}

async fn apps_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let session = match admin(&state, &headers, None, Nav::Apps).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    let apps = clients::list(&state.db).await.unwrap_or_default();
    let mut rows = Vec::new();
    for c in &apps {
        let roles = access::roles(&state.db, &c.client_id).await.unwrap_or_default();
        let summary = if roles.is_empty() {
            html! { span.muted { "Open to every signed-in user" } }
        } else {
            html! { (roles.iter().map(|r| r.role.as_str()).collect::<Vec<_>>().join(", ")) }
        };
        rows.push(vec![
            html! { a href=(format!("/apps/{}", c.client_id)) preload { strong { (c.name) } } " " span.muted { (c.client_id) } },
            summary,
        ]);
    }
    let body = html! {
        h1 { "Apps" }
        (waiting_link(pending_count(&state).await))
        p.muted { "Who may use each app. An app with no roles is open to every signed-in user; give it roles to limit it to the groups you choose." }
        @if apps.is_empty() {
            (ui::empty("No apps yet: register one with `halite-id client add`."))
        } @else {
            (ui::table(&["App", "Roles"], &rows))
        }
    };
    html_response(StatusCode::OK, ui::app_page("Apps", &session, Nav::Apps, &body))
}

async fn render_app(
    state: &AppState,
    session: &Session,
    client_id: &str,
    status: StatusCode,
    message: Option<(Tone, Markup)>,
) -> Response {
    let Some(app) = clients::find(&state.db, client_id).await.ok().flatten() else {
        return html_response(
            StatusCode::NOT_FOUND,
            ui::app_page("Not found", session, Nav::Apps, &html! { h1 { "No app " (client_id) } }),
        );
    };
    let roles = access::roles(&state.db, client_id).await.unwrap_or_default();
    let all_groups = groups::list(&state.db).await.unwrap_or_default();
    let body = html! {
        p { a href="/apps" { "← Apps" } }
        h1 { (app.name) }
        (notice(message))
        @if roles.is_empty() {
            p { "This app has no roles, so " strong { "every signed-in user" } " may use it. Add a role to limit it to some groups." }
        } @else {
            (ui::card("Roles", &html! {
            p.muted { "People get the roles their groups grant. Roles that need approval wait until an admin approves each person once, on the Access requests page." }
            (ui::table(&["Role", "Granted by", "Approval", ""], &roles.iter().map(|r| vec![
                html! { strong { (r.role) } },
                html! { @if r.groups.is_empty() { span.muted { "No group yet" } } @else { (r.groups.join(", ")) } },
                html! { (if r.approval == Approval::Admin { "An admin approves each person" } else { "Automatic" }) },
                html! {
                    form method="post" action=(format!("/apps/{}/roles/{}/remove", app.client_id, r.role))
                        hx-confirm=(format!("Remove the role {}? People who have only this role lose access to {}.", r.role, app.name)) {
                        input type="hidden" name="_csrf" value=(session.csrf);
                        button.link.danger type="submit" { "Remove" }
                    }
                },
            ]).collect::<Vec<_>>()))
            }))
        }
        (ui::card("Add or change a role", &html! {
            form method="post" action=(format!("/apps/{}/roles", app.client_id)) {
                input type="hidden" name="_csrf" value=(session.csrf);
                label for="role" { "Role" }
                input #role name="role" required pattern="[a-z0-9][a-z0-9-]{0,31}" placeholder="deployer"
                    aria-describedby="role-help";
                p.muted #role-help { "The name the app receives in its roles claim. Using an existing name changes that role." }
                fieldset {
                    legend { "Granted by these groups" }
                    @if all_groups.is_empty() { p.muted { "No groups yet: add them on the Groups page." } }
                    @for g in &all_groups {
                        div { label.check { input type="checkbox" name="group" value=(g.name); " " (g.name) } }
                    }
                }
                fieldset {
                    legend { "Approval" }
                    div { label.check { input type="radio" name="approval" value="auto" checked; " Automatic: members of these groups get the role at once" } }
                    div { label.check { input type="radio" name="approval" value="admin"; " An admin approves each person once" } }
                }
                button type="submit" { "Save role" }
            }
        }))
    };
    html_response(status, ui::app_page(&app.name, session, Nav::Apps, &body))
}

async fn app_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
) -> Response {
    match admin(&state, &headers, None, Nav::Apps).await {
        Ok(session) => render_app(&state, &session, &client_id, StatusCode::OK, None).await,
        Err(r) => *r,
    }
}

/// The role form: repeated `group` fields, so read as pairs.
async fn set_role(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Path(client_id): Path<String>,
    Form(pairs): Form<Vec<(String, String)>>,
) -> Response {
    let field = |k: &str| {
        pairs.iter().find(|(key, _)| key == k).map_or_else(String::new, |(_, v)| v.trim().to_owned())
    };
    let session = match admin(&state, &headers, Some(&field("_csrf")), Nav::Apps).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    let role = field("role");
    let groups: Vec<String> = pairs.iter().filter(|(k, _)| k == "group").map(|(_, v)| v.clone()).collect();
    let Some(approval) = Approval::parse(&field("approval")) else {
        return render_app(
            &state,
            &session,
            &client_id,
            StatusCode::BAD_REQUEST,
            Some((Tone::Bad, html! { "Choose how the role is approved." })),
        )
        .await;
    };
    match access::set_role(&state.db, &client_id, &role, &groups, approval).await {
        Ok(()) => {
            let detail = format!(
                "groups {}; approval {}",
                if groups.is_empty() { "none".to_owned() } else { groups.join(", ") },
                approval.as_str()
            );
            record(
                &state,
                &session.user.login,
                "app.role.set",
                &format!("{client_id}/{role}"),
                Some(&detail),
                &origin,
            )
            .await;
            let msg = html! { "Role " strong { (role) } " saved." @if groups.is_empty() { " No group grants it yet." } };
            render_app(&state, &session, &client_id, StatusCode::OK, Some((Tone::Good, msg))).await
        }
        Err(AccessError::NoApp(_)) => {
            render_app(&state, &session, &client_id, StatusCode::NOT_FOUND, None).await
        }
        Err(e @ (AccessError::BadRole | AccessError::NoGroup(_))) => {
            render_app(
                &state,
                &session,
                &client_id,
                StatusCode::BAD_REQUEST,
                Some((Tone::Bad, html! { (e.to_string()) })),
            )
            .await
        }
        Err(e) => {
            tracing::error!("cannot save a role: {e}");
            render_app(
                &state,
                &session,
                &client_id,
                StatusCode::INTERNAL_SERVER_ERROR,
                Some((Tone::Bad, html! { "Something went wrong; try again." })),
            )
            .await
        }
    }
}

#[derive(Deserialize)]
struct CsrfForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
}

async fn remove_role(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Path((client_id, role)): Path<(String, String)>,
    Form(form): Form<CsrfForm>,
) -> Response {
    let session = match admin(&state, &headers, Some(&form.csrf), Nav::Apps).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    if access::remove_role(&state.db, &client_id, &role).await.unwrap_or(false) {
        record(&state, &session.user.login, "app.role.remove", &format!("{client_id}/{role}"), None, &origin)
            .await;
    }
    Redirect::to(&format!("/apps/{client_id}")).into_response()
}

async fn render_access(
    state: &AppState,
    session: &Session,
    status: StatusCode,
    message: Option<(Tone, Markup)>,
) -> Response {
    let rows = access::requests(&state.db, false).await.unwrap_or_default();
    let (pending, decided): (Vec<_>, Vec<_>) = rows.into_iter().partition(|r| r.status == "pending");
    let now = now();
    let buttons = |r: &access::AccessRow, approve: bool, deny: bool| {
        html! {
            form.inline method="post" action="/access/decide" {
                input type="hidden" name="_csrf" value=(session.csrf);
                input type="hidden" name="login" value=(r.login);
                input type="hidden" name="client" value=(r.client_id);
                input type="hidden" name="role" value=(r.role);
                @if approve { button type="submit" name="decision" value="approve" { "Approve" } }
                @if deny { button.link.danger type="submit" name="decision" value="deny" { "Deny" } }
            }
        }
    };
    let body = html! {
        h1 { "Access requests" }
        (notice(message))
        p.muted { "People who signed in to an app whose role needs an admin's approval. Approving lets them in from their next sign-in." }
        @if pending.is_empty() {
            (ui::empty("No requests waiting."))
        } @else {
            (ui::table(&["Person", "App", "Role", "Asked", ""], &pending.iter().map(|r| vec![
                html! { strong { (r.login) } },
                html! { (r.app_name) },
                html! { (r.role) },
                ui::ago(Some(r.requested_at), now),
                buttons(r, true, true),
            ]).collect::<Vec<_>>()))
        }
        @if !decided.is_empty() {
            h2 { "Decided" }
            (ui::table(&["Person", "App", "Role", "Decision", "By", ""], &decided.iter().map(|r| vec![
                html! { (r.login) },
                html! { (r.app_name) },
                html! { (r.role) },
                html! { (if r.status == "approved" { "Approved" } else { "Denied" }) " " (ui::ago(r.decided_at, now)) },
                html! { (r.decided_by.as_deref().unwrap_or("")) },
                buttons(r, r.status != "approved", r.status != "denied"),
            ]).collect::<Vec<_>>()))
        }
    };
    html_response(status, ui::app_page("Access requests", session, Nav::Access, &body))
}

async fn access_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    match admin(&state, &headers, None, Nav::Access).await {
        Ok(session) => render_access(&state, &session, StatusCode::OK, None).await,
        Err(r) => *r,
    }
}

#[derive(Deserialize)]
struct DecideForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    #[serde(default)]
    login: String,
    #[serde(default)]
    client: String,
    #[serde(default)]
    role: String,
    #[serde(default)]
    decision: String,
}

async fn decide(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Form(form): Form<DecideForm>,
) -> Response {
    let session = match admin(&state, &headers, Some(&form.csrf), Nav::Access).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    let approve = match form.decision.as_str() {
        "approve" => true,
        "deny" => false,
        _ => {
            return render_access(
                &state,
                &session,
                StatusCode::BAD_REQUEST,
                Some((Tone::Bad, html! { "Choose approve or deny." })),
            )
            .await;
        }
    };
    match access::decide_request(
        &state.db,
        &form.login,
        &form.client,
        &form.role,
        approve,
        &session.user.login,
    )
    .await
    {
        Ok(()) => {
            let (action, word) =
                if approve { ("access.approve", "approved") } else { ("access.deny", "denied") };
            record(
                &state,
                &session.user.login,
                action,
                &format!("{} {}/{}", form.login, form.client, form.role),
                None,
                &origin,
            )
            .await;
            let msg = html! { strong { (form.login) } "'s " (form.role) " access to " (form.client) " " (word) "." };
            render_access(&state, &session, StatusCode::OK, Some((Tone::Good, msg))).await
        }
        Err(e) => {
            render_access(
                &state,
                &session,
                StatusCode::BAD_REQUEST,
                Some((Tone::Bad, html! { (e.to_string()) })),
            )
            .await
        }
    }
}
