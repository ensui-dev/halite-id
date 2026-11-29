//! Halite ID's page frame: the shared Halite UI with this app's name, navigation and
//! signed-in user.

pub use halite_ui::{Markup, NavItem, Shell, Tone, ago, badge, card, empty, html, icon, qr, table};

use crate::accounts::{Role, Session};

/// The app's name, in the top bar and page titles.
pub const APP: &str = "Halite ID";

/// The sections of the navigation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nav {
    /// The start page.
    Home,
    /// Users (admins).
    Users,
    /// Groups (admins).
    Groups,
    /// Apps and their roles (admins).
    Apps,
    /// Access requests (admins).
    Access,
    /// Your own account (linked from your name).
    Account,
}

/// A page for a signed-in user.
#[must_use]
pub fn app_page(title: &str, session: &Session, active: Nav, content: &Markup) -> Markup {
    let main = [NavItem { href: "/", label: "Home", icon: icon::OVERVIEW, current: active == Nav::Home }];
    let admin_items = [
        NavItem { href: "/users", label: "Users", icon: icon::USERS, current: active == Nav::Users },
        NavItem { href: "/groups", label: "Groups", icon: icon::PROJECTS, current: active == Nav::Groups },
        NavItem { href: "/apps", label: "Apps", icon: icon::SERVERS, current: active == Nav::Apps },
        NavItem {
            href: "/access",
            label: "Access requests",
            icon: icon::AUDIT,
            current: active == Nav::Access,
        },
    ];
    let admin: &[NavItem<'_>] = if session.user.role() >= Role::Admin { &admin_items } else { &[] };
    let shell = Shell {
        app: APP,
        nav: &main,
        admin_nav: admin,
        login: &session.user.login,
        role: &session.user.role,
        account: NavItem {
            href: "/account",
            label: "Your account",
            icon: icon::ACCOUNT,
            current: active == Nav::Account,
        },
        csrf: &session.csrf,
    };
    halite_ui::app_page(&shell, title, content)
}
