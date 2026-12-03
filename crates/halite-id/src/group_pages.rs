//! Groups (admins): list, add, remove, and manage members. Apps receive a user's groups
//! in the `groups` claim and map them to their own roles.

use axum::Form;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use halite_audit::{Event, Outcome};
use serde::Deserialize;

use crate::accounts::{self, Origin, Role, Session};
use crate::groups;
use crate::signin::{self, Client, require};
use crate::ui::{self, Markup, Nav, Tone, html};
use crate::web::{AppState, html_response};

/// The routes of this module.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/groups", get(list_page).post(add_group))
        .route("/groups/{name}", get(group_page))
        .route("/groups/{name}/remove", post(remove_group))
        .route("/groups/{name}/members", post(add_member))
        .route("/groups/{name}/members/{login}/remove", post(remove_member))
}

/// The session if it's an admin's (and the CSRF token matches, for posts).
async fn admin(state: &AppState, headers: &HeaderMap, csrf: Option<&str>) -> Result<Session, Box<Response>> {
    let session = require(state, headers).await?;
    if let Some(csrf) = csrf {
        let given = if csrf.is_empty() {
            headers.get("x-csrf-token").and_then(|v| v.to_str().ok()).unwrap_or("")
        } else {
            csrf
        };
        if !signin::csrf_ok(&session, given) {
            return Err(Box::new(
                (
                    StatusCode::FORBIDDEN,
                    "Forbidden: the form's security token didn't match; reload the page.",
                )
                    .into_response(),
            ));
        }
    }
    if session.user.role() < Role::Admin {
        let body = html! { h1 { "Not allowed" } p { "Only admins can manage groups." } };
        return Err(Box::new(html_response(
            StatusCode::FORBIDDEN,
            ui::app_page("Not allowed", &session, Nav::Groups, &body),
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

async fn render_list(
    state: &AppState,
    session: &Session,
    status: StatusCode,
    message: Option<(Tone, Markup)>,
) -> Response {
    let all = groups::list(&state.db).await.unwrap_or_default();
    let body = html! {
        h1 { "Groups" }
        (notice(message))
        p.muted { "Apps receive each user's groups and map them to their own roles (for example Halite Deploy: deployers → deployer)." }
        (ui::card("Add a group", &html! {
            form.inline method="post" action="/groups" {
                input type="hidden" name="_csrf" value=(session.csrf);
                label for="gname" { "Name" }
                input #gname name="name" required pattern="[a-z0-9][a-z0-9-]{0,38}" placeholder="deployers";
                label for="gdesc" { "What it's for" }
                input #gdesc name="description" maxlength="200" placeholder="Can deploy in Halite Deploy";
                button type="submit" { "Add group" }
            }
        }))
        @if all.is_empty() { (ui::empty("No groups yet.")) } @else {
            (ui::table(&["Group", "Members", "What it's for"], &all.iter().map(|g| vec![
                html! { a href=(format!("/groups/{}", g.name)) preload { strong { (g.name) } } },
                html! { (g.members) },
                html! { span.muted { (g.description) } },
            ]).collect::<Vec<_>>()))
        }
    };
    html_response(status, ui::app_page("Groups", session, Nav::Groups, &body))
}

async fn list_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    match admin(&state, &headers, None).await {
        Ok(session) => render_list(&state, &session, StatusCode::OK, None).await,
        Err(r) => *r,
    }
}

#[derive(Deserialize)]
struct GroupForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
}

async fn add_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Form(form): Form<GroupForm>,
) -> Response {
    let session = match admin(&state, &headers, Some(&form.csrf)).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    let name = form.name.trim();
    match groups::add(&state.db, name, &form.description).await {
        Ok(()) => {
            record(&state, &session.user.login, "group.add", name, None, &origin).await;
            Redirect::to(&format!("/groups/{name}")).into_response()
        }
        Err(e) => {
            let status = if matches!(e, groups::GroupError::Exists(_)) {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            render_list(&state, &session, status, Some((Tone::Bad, html! { (e.to_string()) }))).await
        }
    }
}

async fn group_page(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> Response {
    let session = match admin(&state, &headers, None).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    let Ok(members) = groups::members(&state.db, &name).await else {
        return html_response(
            StatusCode::NOT_FOUND,
            ui::app_page("Not found", &session, Nav::Groups, &html! { h1 { "No group named " (name) } }),
        );
    };
    let others: Vec<String> = accounts::list(&state.db)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|u| u.disabled_at.is_none() && !members.contains(&u.login))
        .map(|u| u.login)
        .collect();
    let body = html! {
        p { a href="/groups" { "← Groups" } }
        h1 { (name) }
        @if !others.is_empty() {
            (ui::card("Add a member", &html! {
                form.inline method="post" action=(format!("/groups/{name}/members")) {
                    input type="hidden" name="_csrf" value=(session.csrf);
                    label for="login" { "User" }
                    select #login name="login" required { @for l in &others { option value=(l) { (l) } } }
                    button type="submit" { "Add to " (name) }
                }
            }))
        }
        @if members.is_empty() { (ui::empty("No members yet.")) } @else {
            (ui::table(&["Member", ""], &members.iter().map(|m| vec![
                html! { (m) },
                html! {
                    form method="post" action=(format!("/groups/{name}/members/{m}/remove")) {
                        input type="hidden" name="_csrf" value=(session.csrf);
                        button.link.danger type="submit" { "Remove from group" }
                    }
                },
            ]).collect::<Vec<_>>()))
        }
        form method="post" action=(format!("/groups/{name}/remove")) hx-confirm=(format!("Remove the group {name}? Its members lose what it gives them in every app.")) {
            input type="hidden" name="_csrf" value=(session.csrf);
            button.danger type="submit" { "Remove this group" }
        }
    };
    html_response(StatusCode::OK, ui::app_page(&name, &session, Nav::Groups, &body))
}

#[derive(Deserialize)]
struct CsrfForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
}

#[derive(Deserialize)]
struct MemberForm {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    #[serde(default)]
    login: String,
}

async fn remove_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Path(name): Path<String>,
    Form(form): Form<CsrfForm>,
) -> Response {
    let session = match admin(&state, &headers, Some(&form.csrf)).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    if groups::remove(&state.db, &name).await.unwrap_or(false) {
        record(&state, &session.user.login, "group.remove", &name, None, &origin).await;
    }
    Redirect::to("/groups").into_response()
}

async fn add_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Path(name): Path<String>,
    Form(form): Form<MemberForm>,
) -> Response {
    let session = match admin(&state, &headers, Some(&form.csrf)).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    match groups::add_member(&state.db, &name, &form.login).await {
        Ok(()) => {
            record(&state, &session.user.login, "group.join", &name, Some(&form.login), &origin).await;
            Redirect::to(&format!("/groups/{name}")).into_response()
        }
        Err(e) => {
            render_list(&state, &session, StatusCode::NOT_FOUND, Some((Tone::Bad, html! { (e.to_string()) })))
                .await
        }
    }
}

async fn remove_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Client(origin): Client,
    Path((name, login)): Path<(String, String)>,
    Form(form): Form<CsrfForm>,
) -> Response {
    let session = match admin(&state, &headers, Some(&form.csrf)).await {
        Ok(s) => s,
        Err(r) => return *r,
    };
    if groups::remove_member(&state.db, &name, &login).await.unwrap_or(false) {
        record(&state, &session.user.login, "group.leave", &name, Some(&login), &origin).await;
    }
    Redirect::to(&format!("/groups/{name}")).into_response()
}
