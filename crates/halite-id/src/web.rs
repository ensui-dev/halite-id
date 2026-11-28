//! The web server: shared Halite hardening (halite-ui), the public pages and the health
//! report. Sign-in and the OpenID Connect endpoints arrive in E2 and E3.

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use halite_core::{About, Check, Health, Status};
use halite_ui::{Markup, html};
use sqlx::SqlitePool;

use crate::db;

/// The app's name, in page titles.
pub const APP: &str = "Halite ID";

/// What every request handler can reach.
#[derive(Debug, Clone)]
pub struct AppState {
    /// The database.
    pub db: SqlitePool,
    /// Name and version, for the health report.
    pub about: About,
    /// `scheme://host[:port]` of the public URL (the Origin browsers must send).
    pub public_origin: String,
    /// Whether the public URL is HTTPS (secure cookies, HSTS).
    pub https: bool,
}

impl AppState {
    /// The state for a database and public URL.
    #[must_use]
    pub fn new(db: SqlitePool, about: About, public_url: &str) -> Self {
        Self {
            db,
            about,
            public_origin: halite_ui::web::origin_of(public_url),
            https: public_url.starts_with("https://"),
        }
    }
}

fn html_response(status: StatusCode, page: Markup) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Html(page.into_string())).into_response()
}

/// State-changing requests must come from this site (see `halite_ui::web::same_origin`).
async fn check_origin(State(state): State<AppState>, request: Request, next: Next) -> Response {
    if !halite_ui::web::same_origin(request.method(), request.headers(), &state.public_origin) {
        return (StatusCode::FORBIDDEN, "Forbidden: this request didn't come from this site.")
            .into_response();
    }
    next.run(request).await
}

/// The router with every route and layer.
pub fn router(state: AppState) -> Router {
    let https = state.https;
    let app = halite_ui::web::asset_routes()
        .route("/", get(home))
        .route("/healthz", get(healthz))
        .fallback(not_found)
        .layer(axum::middleware::from_fn_with_state(state.clone(), check_origin))
        .with_state(state);
    halite_ui::web::harden(app, https)
}

async fn home() -> Response {
    let body = html! {
        h1 { "Halite ID" }
        p { "Single sign-on for the Halite suite. Sign-in arrives soon." }
    };
    html_response(StatusCode::OK, halite_ui::public_page(APP, "Halite ID", &body))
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

async fn not_found() -> Response {
    let body = html! { h1 { "Not found" } p { a href="/" { "Halite ID" } } };
    html_response(StatusCode::NOT_FOUND, halite_ui::public_page(APP, "Not found", &body))
}
