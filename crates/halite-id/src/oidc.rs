//! The OpenID Connect provider's public documents: discovery and the signing keys (JWKS).
//! The authorization, token, userinfo and logout endpoints follow in E3-S3 to S5.

use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::json;

use crate::web::AppState;

/// Scopes Halite ID understands.
pub const SCOPES: [&str; 4] = ["openid", "profile", "email", "groups"];

/// The routes of this module.
pub fn routes() -> Router<AppState> {
    Router::new().route("/.well-known/openid-configuration", get(discovery)).route("/jwks", get(jwks))
}

/// The discovery document (OpenID Connect Discovery 1.0).
#[must_use]
pub fn discovery_document(issuer: &str) -> serde_json::Value {
    json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "userinfo_endpoint": format!("{issuer}/userinfo"),
        "jwks_uri": format!("{issuer}/jwks"),
        "end_session_endpoint": format!("{issuer}/logout"),
        "revocation_endpoint": format!("{issuer}/revoke"),
        "revocation_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "scopes_supported": SCOPES,
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "code_challenge_methods_supported": ["S256"],
        "prompt_values_supported": ["none", "login"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "amr", "roles", "nonce", "preferred_username", "name", "email", "email_verified", "groups"],
    })
}

async fn discovery(State(state): State<AppState>) -> Response {
    let doc = discovery_document(&state.public_url);
    ([(header::CACHE_CONTROL, "public, max-age=3600")], axum::Json(doc)).into_response()
}

async fn jwks(State(state): State<AppState>) -> Response {
    let Some(keys) = &state.keys else {
        return (StatusCode::SERVICE_UNAVAILABLE, "no signing keys").into_response();
    };
    // Make sure there is an active key before publishing.
    if let Err(e) = crate::keys::active(&state.db, keys).await {
        tracing::error!("{e}");
        return (StatusCode::SERVICE_UNAVAILABLE, "signing keys unavailable").into_response();
    }
    match crate::keys::jwks(&state.db).await {
        Ok(doc) => ([(header::CACHE_CONTROL, "public, max-age=300")], axum::Json(doc)).into_response(),
        Err(e) => {
            tracing::error!("cannot read signing keys: {e}");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}
