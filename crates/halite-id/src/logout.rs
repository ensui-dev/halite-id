//! RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0), `GET /logout`.
//!
//! - With a valid `id_token_hint` (one of our own ID tokens, naming the app as its
//!   audience) the person is signed out of Halite ID at once and, if the app gave a
//!   `post_logout_redirect_uri` on the same site as one of its registered redirect URIs,
//!   sent back there with its `state`.
//! - Without one, Halite ID asks first ("Sign out of Halite ID?"), so another site can't
//!   sign people out just by linking here.
//!
//! Apps' own sessions aren't ended by Halite ID (no back-channel logout yet).

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use halite_audit::{Event, Outcome};
use serde::Deserialize;

use crate::clients;
use crate::signin::{self, Client as ClientAddr};
use crate::ui::html;
use crate::web::{AppState, html_response, page};

/// The logout request's parameters.
#[derive(Debug, Default, Deserialize)]
pub struct LogoutQuery {
    id_token_hint: Option<String>,
    post_logout_redirect_uri: Option<String>,
    state: Option<String>,
    client_id: Option<String>,
}

/// `scheme://host[:port]` of an absolute URL.
fn origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let host = rest.split(['/', '?', '#']).next()?;
    (!host.is_empty()).then(|| format!("{scheme}://{host}"))
}

/// The client a valid hint names (its `aud`), checking signature and issuer.
async fn hinted_client(state: &AppState, hint: &str) -> Option<String> {
    let kid = crate::jose::kid_of(hint)?;
    let point = crate::keys::public_point(&state.db, &kid).await.ok()??;
    let claims = crate::jose::verify_es256(hint, &point)?;
    if claims.get("iss")?.as_str()? != state.public_url {
        return None;
    }
    claims.get("aud")?.as_str().map(str::to_owned)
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

/// `GET /logout`.
pub async fn rp_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    ClientAddr(addr): ClientAddr,
    Query(q): Query<LogoutQuery>,
) -> Response {
    let hinted = match &q.id_token_hint {
        Some(h) => hinted_client(&state, h).await,
        None => None,
    };
    let client_id = hinted.clone().or_else(|| q.client_id.clone());
    if let (Some(h), Some(c)) = (&hinted, &q.client_id)
        && h != c
    {
        return html_response(
            StatusCode::BAD_REQUEST,
            page(
                "Sign out",
                &html! { h1 { "Sign out" } p.error { "The sign-out request names two different apps." } },
            ),
        );
    }
    // Where to go afterwards: only somewhere on a site the app registered.
    let back = match (&client_id, &q.post_logout_redirect_uri) {
        (Some(id), Some(uri)) => {
            let client = clients::find(&state.db, id).await.ok().flatten().filter(|c| !c.disabled);
            // Nothing that can't be a URL (control characters would also break the
            // Location header).
            let clean = !uri.chars().any(|c| c.is_control() || c.is_whitespace());
            let allowed = clean
                && client.is_some_and(|c| {
                    c.redirect_uris
                        .iter()
                        .filter_map(|r| origin(r))
                        .any(|o| origin(uri).as_deref() == Some(o.as_str()))
                });
            allowed.then(|| {
                let mut url = uri.clone();
                if let Some(s) = &q.state {
                    url.push(if url.contains('?') { '&' } else { '?' });
                    url.push_str("state=");
                    url.push_str(&enc(s));
                }
                url
            })
        }
        _ => None,
    };
    let session = signin::current(&state, &headers).await;
    if hinted.is_some() {
        if let Some((value, s)) = &session {
            let _ = crate::accounts::sign_out(&state.db, value).await;
            let detail = format!("by {}", hinted.as_deref().unwrap_or(""));
            halite_audit::record(
                &state.db,
                Event {
                    actor: &s.user.login,
                    action: "signout",
                    target: None,
                    outcome: Outcome::Ok,
                    address: addr.address.as_deref(),
                    detail: Some(&detail),
                },
            )
            .await;
        }
        let target = back.unwrap_or_else(|| "/login".to_owned());
        return ([(header::SET_COOKIE, signin::clear_cookie_header(&state))], Redirect::to(&target))
            .into_response();
    }
    // No proof the app asked: ask the person.
    let Some((_, s)) = session else {
        return match back {
            Some(b) => Redirect::to(&b).into_response(),
            None => html_response(
                StatusCode::OK,
                page(
                    "Signed out",
                    &html! { h1 { "You're signed out of Halite ID" } p { a href="/login" { "Sign in" } } },
                ),
            ),
        };
    };
    let body = html! {
        h1 { "Sign out of Halite ID?" }
        p { "Signed in as " strong { (s.user.display_name) } " (" (s.user.login) "). Apps you're signed in to keep their own sessions." }
        form method="post" action="/logout" {
            input type="hidden" name="_csrf" value=(s.csrf);
            button type="submit" { "Sign out" }
        }
        p { a href="/" { "Stay signed in" } }
    };
    html_response(StatusCode::OK, page("Sign out", &body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins() {
        assert_eq!(
            origin("https://git.example.net/user/oauth2/x/callback").as_deref(),
            Some("https://git.example.net")
        );
        assert_eq!(origin("http://localhost:8080/cb?x").as_deref(), Some("http://localhost:8080"));
        assert_eq!(origin("dev.ensui.halite:/callback"), None);
        assert_eq!(origin("https:///x"), None);
    }
}
