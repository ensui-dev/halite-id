//! The web server: shared Halite hardening (halite-ui), the public pages and the health
//! report. Sign-in and the OpenID Connect endpoints arrive in E2 and E3.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderName, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use halite_core::{About, Check, Health, Status};
use halite_ui::{Markup, html};
use sqlx::PgPool;

use crate::db;

/// The app's name, in page titles.
pub const APP: &str = "Halite ID";

/// What every request handler can reach.
#[derive(Debug, Clone)]
pub struct AppState {
    /// The database.
    pub db: PgPool,
    /// Name and version, for the health report.
    pub about: About,
    /// `scheme://host[:port]` of the public URL (the Origin browsers must send).
    pub public_origin: String,
    /// Whether the public URL is HTTPS (secure cookies, HSTS).
    pub https: bool,
    /// The public URL (links in setup messages; the OpenID Connect issuer).
    pub public_url: String,
    /// Header carrying the client's address from a trusted proxy (e.g. `CF-Connecting-IP`).
    pub client_ip_header: Option<HeaderName>,
    /// Sign-in lockouts.
    pub limits: crate::signin::SharedLimits,
    /// Password hashes computed at once (each takes 19 MiB for a moment).
    pub hash_slots: Arc<tokio::sync::Semaphore>,
    /// Seals the signing keys and other stored secrets (from `<data_dir>/secret.key`).
    pub keys: Option<Arc<crate::secrets::Sealer>>,
    /// The Android apps signing in through App Links on this site.
    pub android_apps: Arc<Vec<crate::config::AndroidApp>>,
}

impl AppState {
    /// The state for a database and public URL.
    ///
    /// # Panics
    /// If `client_ip_header` isn't a valid header name (validated with the config).
    #[must_use]
    pub fn new(db: PgPool, about: About, public_url: &str, client_ip_header: Option<&str>) -> Self {
        Self {
            db,
            about,
            public_origin: halite_ui::web::origin_of(public_url),
            https: public_url.starts_with("https://"),
            public_url: public_url.trim_end_matches('/').to_owned(),
            client_ip_header: client_ip_header
                .map(|h| HeaderName::from_bytes(h.as_bytes()).expect("valid header name")),
            limits: Arc::default(),
            hash_slots: Arc::new(tokio::sync::Semaphore::new(2)),
            keys: None,
            android_apps: Arc::new(Vec::new()),
        }
    }

    /// The same state, serving App Links for these Android apps.
    #[must_use]
    pub fn with_android_apps(mut self, apps: Vec<crate::config::AndroidApp>) -> Self {
        self.android_apps = Arc::new(apps);
        self
    }

    /// The same state, able to sign tokens (keys sealed with this `secret.key`).
    #[must_use]
    pub fn with_keys(mut self, keys: Arc<crate::secrets::Sealer>) -> Self {
        self.keys = Some(keys);
        self
    }
}

/// A page for people who aren't signed in.
pub(crate) fn page(title: &str, content: &Markup) -> Markup {
    halite_ui::public_page(APP, title, content)
}

/// An HTML response that browsers mustn't store (pages may show private data).
pub(crate) fn html_response(status: StatusCode, page: Markup) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Html(page.into_string())).into_response()
}

/// Browsers apply CSP `form-action` to every redirect that follows a form post, so a post
/// that ends on another site (the app's `redirect_uri`, directly from the consent form or
/// through `/authorize` after the sign-in code) would be blocked. Such posts get a page
/// that moves on by itself instead: a meta refresh isn't a form navigation. Same-site
/// redirects stay redirects.
async fn leave_form(request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let posted = request.method() == axum::http::Method::POST;
    let response = next.run(request).await;
    if !posted || !response.status().is_redirection() {
        return response;
    }
    let Some(target) = response.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()) else {
        return response;
    };
    if !leaves_site(target) {
        return response;
    }
    // Quotes can't end the URL early in the refresh value.
    let target = target.replace('\'', "%27");
    let body = html! {
        (maud::DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta http-equiv="refresh" content=(format!("0; url='{target}'"));
                title { "Continue" }
            }
            body { p { "Taking you back to the app. " a href=(target) { "Continue" } } }
        }
    };
    let mut page = html_response(StatusCode::OK, body);
    for cookie in response.headers().get_all(header::SET_COOKIE) {
        page.headers_mut().append(header::SET_COOKIE, cookie.clone());
    }
    page
}

/// Whether a redirect target is on another site, or is `/authorize` (which may send the
/// browser on to one).
fn leaves_site(target: &str) -> bool {
    let local = target.starts_with('/') && !target.starts_with("//") && !target.starts_with("/\\");
    !local || target == "/authorize" || target.starts_with("/authorize?")
}

/// The router with every route and layer.
pub fn router(state: AppState) -> Router {
    let https = state.https;
    let app = halite_ui::web::asset_routes()
        .route("/", get(home))
        .route("/healthz", get(healthz))
        .route("/.well-known/assetlinks.json", get(assetlinks))
        .route("/app/{path}/callback", get(app_callback))
        .merge(crate::signin::routes())
        .merge(crate::account_pages::routes())
        .merge(crate::group_pages::routes())
        .merge(crate::access_pages::routes())
        .merge(crate::oidc::routes())
        .merge(crate::authorize::routes())
        .merge(crate::tokens::routes())
        .merge(crate::passkeys::routes())
        .fallback(not_found)
        .layer(axum::middleware::from_fn(leave_form))
        .layer(axum::middleware::from_fn_with_state(state.clone(), crate::signin::check_origin))
        .with_state(state);
    halite_ui::web::harden(app, https)
}

async fn home(State(state): State<AppState>, headers: HeaderMap) -> Response {
    match crate::signin::current(&state, &headers).await {
        Some((_, s)) if s.stage == "full" => {
            let waiting = if s.user.role() >= crate::accounts::Role::Admin {
                crate::access_pages::pending_count(&state).await
            } else {
                0
            };
            let body = html! {
                h1 { "Halite ID" }
                p { "Signed in as " strong { (s.user.display_name) } " (" (s.user.login) ")." }
                @if waiting > 0 {
                    div.notice role="status" {
                        a href="/access" { (waiting) (if waiting == 1 { " access request is" } else { " access requests are" }) " waiting for your decision." }
                    }
                }
            };
            html_response(StatusCode::OK, crate::ui::app_page("Halite ID", &s, crate::ui::Nav::Home, &body))
        }
        Some(_) => Redirect::to("/login/code").into_response(),
        None => Redirect::to("/login").into_response(),
    }
}

async fn healthz(State(state): State<AppState>) -> Response {
    let database = match db::ping(&state.db).await {
        Ok(()) => Check { name: "database", status: Status::Ok, detail: None },
        Err(e) => Check { name: "database", status: Status::Down, detail: Some(e.to_string()) },
    };
    let health = Health::new(state.about, vec![database]);
    let code = if health.status == Status::Down { StatusCode::SERVICE_UNAVAILABLE } else { StatusCode::OK };
    (code, [(header::CACHE_CONTROL, "no-store")], axum::Json(health)).into_response()
}

/// Digital Asset Links: lets the configured Android apps open this site's links.
async fn assetlinks(State(state): State<AppState>) -> Response {
    if state.android_apps.is_empty() {
        return not_found().await;
    }
    (
        [(header::CACHE_CONTROL, "public, max-age=3600")],
        axum::Json(crate::config::assetlinks(&state.android_apps)),
    )
        .into_response()
}

/// Where the app's sign-in returns. Android hands verified App Links to the app, so a
/// browser only gets here when the app isn't installed or its link isn't verified. The
/// page never shows the query (the one-time code).
async fn app_callback(State(state): State<AppState>, Path(path): Path<String>) -> Response {
    let Some(app) = state.android_apps.iter().find(|a| a.path == path) else {
        return not_found().await;
    };
    let body = html! {
        h1 { "Open the " (app.name) " app" }
        p { "This address finishes signing in to the " (app.name) " app on your phone, but the app didn't open." }
        p.muted { "Install the app, or update it, then sign in again from the app." }
    };
    html_response(StatusCode::OK, halite_ui::public_page(APP, &app.name, &body))
}

async fn not_found() -> Response {
    let body = html! { h1 { "Not found" } p { a href="/" { "Halite ID" } } };
    html_response(StatusCode::NOT_FOUND, halite_ui::public_page(APP, "Not found", &body))
}

#[cfg(test)]
mod tests {
    use super::leaves_site;

    #[test]
    fn which_redirects_leave_the_site() {
        for local in ["/", "/login/code?next=%2Fauthorize", "/account", "/authorized"] {
            assert!(!leaves_site(local), "{local}");
        }
        for away in [
            "https://ci.example.net/cb?code=x",
            "//evil.example/",
            "/\\evil.example",
            "/authorize",
            "/authorize?x=1",
        ] {
            assert!(leaves_site(away), "{away}");
        }
    }
}
