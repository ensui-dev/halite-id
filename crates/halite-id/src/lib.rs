//! Halite ID: single sign-on for the Halite suite (an OpenID Connect provider), with
//! users, groups, two-factor authentication and sessions.

pub mod access;
pub mod access_pages;
pub mod account_pages;
pub mod accounts;
pub mod authorize;
pub mod backup;
pub mod cbor;
pub mod clients;
pub mod config;
pub mod db;
pub mod group_pages;
pub mod groups;
pub mod jose;
pub mod keys;
pub mod logout;
pub mod migrate;
pub mod oidc;
pub mod passkeys;
pub mod recovery;
pub mod secrets;
pub mod signin;
pub mod tokens;
pub mod ui;
pub mod web;
pub mod webauthn;

pub use config::Config;
pub use web::{AppState, router};
