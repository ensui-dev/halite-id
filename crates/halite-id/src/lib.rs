//! Halite ID: single sign-on for the Halite suite (an OpenID Connect provider), with
//! users, groups, two-factor authentication and sessions.

pub mod accounts;
pub mod config;
pub mod db;
pub mod groups;
pub mod recovery;
pub mod signin;
pub mod ui;
pub mod web;

pub use config::Config;
pub use web::{AppState, router};
