//! Command line of halite-id, Halite's single sign-on.
//!
//! - `halite-id --version`
//! - `halite-id check [--config PATH]`: validate the configuration
//! - `halite-id serve [--config PATH]`: open the database (applying migrations) and serve
//!   until SIGTERM or Ctrl-C. Log level from `HALITE_LOG`.
//!
//! Administration (run as the data directory's owner, e.g. `sudo -u halite-id …`; every
//! change is audited):
//! - `halite-id user add <login> --email EMAIL --name "NAME" [--admin]`: prints a one-time
//!   setup link (password and two-factor)
//! - `halite-id user reset|disable <login>` and `halite-id user list`
//! - `halite-id user role <login> admin|member` and `halite-id user owner <login>` (make an
//!   enabled admin the owner; also the way to recover ownership if the owner's account is lost)
//! - `halite-id group add <name> [--description TEXT]`, `group remove <name>`, `group list`
//! - `halite-id group join|leave <group> <login>`, `group members <group>`
//! - `halite-id audit [--limit N]`: the latest audit events
//! - `halite-id client add <id> --name NAME --redirect URI [--redirect URI…] [--public]
//!   [--first-party]`: register an app; prints a confidential client's secret once
//! - `halite-id client secret <id>` (a new secret), `client remove <id>`, `client list`
//! - `halite-id client resource <id> <https://…>|--none`: make a client an API that
//!   first-party apps may ask access tokens for (RFC 8707), e.g. Halite Deploy
//! - `halite-id client device-keys-url <id> <https://…> [--verb VERB]|--none`: where the
//!   app lists the phones that can act for a person and what they can do ("Review phones
//!   that can deploy"), linked after a password or authenticator change
//! - `halite-id keys rotate`: a new ID-token signing key (the old one stays published 48 h)
//! - `halite-id app role set <client> <role> [--group G…] [--approval auto|admin]`: declare
//!   an app's role, granted by those groups, applying at once (`auto`, the default) or after
//!   an administrator approves each person (`admin`); `app role remove <client> <role>`,
//!   `app roles <client>`. An app with no roles is open to every signed-in user.
//! - `halite-id access list [--pending]`, `access approve|deny <login> <client> <role>`
//!
//! The database (installed by install-id.sh, run as root):
//! - `halite-id migrate`: apply pending migrations and exit
//! - `halite-id db-setup-sql`, `db-protect-sql`: the SQL the PostgreSQL superuser runs
//!   before and after migrations (roles, database, the audit log out of Halite ID's reach;
//!   see `halite_db::roles`)
//!
//! Moving to PostgreSQL (once, see the migrate module):
//! - `halite-id migrate-from-sqlite <halite.db>`: copy an installation's old SQLite
//!   database into the configured, new and empty PostgreSQL database (Halite ID stopped;
//!   the SQLite file isn't changed)
//!
//! Backups (see the backup module):
//! - `halite-id backup [--to DIR] [--keep N]`: a dump of the database and
//!   secret.key under DIR (default `<data_dir>/backups`), keeping the newest N (default 14);
//!   safe while serving
//! - `halite-id restore <backup>`: verify, then restore, as root for the installed
//!   (protected) database (Halite ID stopped; replaced files
//!   are kept in `<data_dir>/pre-restore-<time>/`)

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use halite_audit::{Event, Outcome};
use halite_core::About;
use halite_id::access::{self, Approval};
use halite_id::accounts::{self, NewUser, Role};
use halite_id::config::{self, Config};
use halite_id::{AppState, db, groups, router};
use tracing::{error, info};

const ABOUT: About = About::new(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Version,
    Check { config: PathBuf },
    Serve { config: PathBuf },
    Admin { config: PathBuf, action: AdminAction },
    DbSql { protect: bool },
    Usage,
}

#[derive(Debug, PartialEq, Eq)]
enum AdminAction {
    UserAdd { login: String, email: String, name: String, admin: bool },
    UserReset(String),
    UserDisable(String),
    UserList,
    UserRole { login: String, role: Role },
    UserOwner(String),
    GroupAdd { name: String, description: String },
    GroupRemove(String),
    GroupList,
    GroupJoin { group: String, login: String },
    GroupLeave { group: String, login: String },
    GroupMembers(String),
    Audit(i64),
    ClientAdd { id: String, name: String, redirects: Vec<String>, public: bool, first_party: bool },
    ClientSecret(String),
    ClientRemove(String),
    ClientList,
    ClientResource { id: String, resource: Option<String> },
    ClientDeviceKeysUrl { id: String, url: Option<String>, verb: Option<String> },
    KeysRotate,
    AppRoleSet { client: String, role: String, groups: Vec<String>, approval: Approval },
    AppRoleRemove { client: String, role: String },
    AppRoles(String),
    AccessList { pending: bool },
    AccessDecide { login: String, client: String, role: String, approve: bool },
    Backup { to: Option<PathBuf>, keep: usize },
    Restore(PathBuf),
    MigrateFromSqlite(PathBuf),
    Migrate,
}

/// `backup`'s `--to DIR` and `--keep N` (1–1000, default 14), in any order.
fn backup_options(mut rest: &[String]) -> Option<AdminAction> {
    let (mut to, mut keep) = (None, 14);
    loop {
        match rest {
            [] => return Some(AdminAction::Backup { to, keep }),
            [flag, dir, more @ ..] if flag == "--to" => (to, rest) = (Some(PathBuf::from(dir)), more),
            [flag, n, more @ ..] if flag == "--keep" => match n.parse::<usize>() {
                Ok(n) if (1..=1000).contains(&n) => (keep, rest) = (n, more),
                _ => return None,
            },
            _ => return None,
        }
    }
}

/// `app role set`'s options in any order.
fn app_role_set(client: &str, role: &str, mut rest: &[String]) -> Option<AdminAction> {
    let (mut groups, mut approval) = (Vec::new(), Approval::Auto);
    loop {
        match rest {
            [] => break,
            [flag, g, more @ ..] if flag == "--group" => {
                groups.push(g.clone());
                rest = more;
            }
            [flag, a, more @ ..] if flag == "--approval" => (approval, rest) = (Approval::parse(a)?, more),
            _ => return None,
        }
    }
    Some(AdminAction::AppRoleSet { client: client.to_owned(), role: role.to_owned(), groups, approval })
}

/// `client add`'s options in any order.
fn client_add(id: &str, mut rest: &[String]) -> Option<AdminAction> {
    let (mut name, mut redirects, mut public, mut first_party) = (None, Vec::new(), false, false);
    loop {
        match rest {
            [] => break,
            [flag, v, more @ ..] if flag == "--name" => (name, rest) = (Some(v.clone()), more),
            [flag, v, more @ ..] if flag == "--redirect" => {
                redirects.push(v.clone());
                rest = more;
            }
            [flag, more @ ..] if flag == "--public" => (public, rest) = (true, more),
            [flag, more @ ..] if flag == "--first-party" => (first_party, rest) = (true, more),
            _ => return None,
        }
    }
    Some(AdminAction::ClientAdd { id: id.to_owned(), name: name?, redirects, public, first_party })
}

/// Splits trailing `--config PATH` off the arguments.
fn split_config(args: &[String]) -> (&[String], Option<PathBuf>) {
    match args {
        [rest @ .., flag, path] if flag == "--config" => (rest, Some(PathBuf::from(path))),
        rest => (rest, None),
    }
}

/// `user add`'s options in any order: `--email E`, `--name N`, `--admin`.
fn user_add(login: &str, mut rest: &[String]) -> Option<AdminAction> {
    let (mut email, mut name, mut admin) = (None, None, false);
    loop {
        match rest {
            [] => break,
            [flag, v, more @ ..] if flag == "--email" => (email, rest) = (Some(v.clone()), more),
            [flag, v, more @ ..] if flag == "--name" => (name, rest) = (Some(v.clone()), more),
            [flag, more @ ..] if flag == "--admin" => (admin, rest) = (true, more),
            _ => return None,
        }
    }
    Some(AdminAction::UserAdd { login: login.to_owned(), email: email?, name: name?, admin })
}

fn admin_action(args: &[String]) -> Option<AdminAction> {
    let s = |v: &String| v.clone();
    Some(match args {
        [c, a, login, rest @ ..] if c == "user" && a == "add" => return user_add(login, rest),
        [c, a, login] if c == "user" && a == "reset" => AdminAction::UserReset(s(login)),
        [c, a, login] if c == "user" && a == "disable" => AdminAction::UserDisable(s(login)),
        [c, a] if c == "user" && a == "list" => AdminAction::UserList,
        [c, a, login, role] if c == "user" && a == "role" => {
            AdminAction::UserRole { login: s(login), role: role.parse().ok()? }
        }
        [c, a, login] if c == "user" && a == "owner" => AdminAction::UserOwner(s(login)),
        [c, a, name] if c == "group" && a == "add" => {
            AdminAction::GroupAdd { name: s(name), description: String::new() }
        }
        [c, a, name, flag, d] if c == "group" && a == "add" && flag == "--description" => {
            AdminAction::GroupAdd { name: s(name), description: s(d) }
        }
        [c, a, name] if c == "group" && a == "remove" => AdminAction::GroupRemove(s(name)),
        [c, a] if c == "group" && a == "list" => AdminAction::GroupList,
        [c, a, group, login] if c == "group" && a == "join" => {
            AdminAction::GroupJoin { group: s(group), login: s(login) }
        }
        [c, a, group, login] if c == "group" && a == "leave" => {
            AdminAction::GroupLeave { group: s(group), login: s(login) }
        }
        [c, a, g] if c == "group" && a == "members" => AdminAction::GroupMembers(s(g)),
        [c, a, id, rest @ ..] if c == "client" && a == "add" => return client_add(id, rest),
        [c, a, id] if c == "client" && a == "secret" => AdminAction::ClientSecret(s(id)),
        [c, a, id] if c == "client" && a == "remove" => AdminAction::ClientRemove(s(id)),
        [c, a] if c == "client" && a == "list" => AdminAction::ClientList,
        [c, a, id, r] if c == "client" && a == "resource" => {
            AdminAction::ClientResource { id: s(id), resource: (r != "--none").then(|| s(r)) }
        }
        [c, a, id, u] if c == "client" && a == "device-keys-url" => {
            AdminAction::ClientDeviceKeysUrl { id: s(id), url: (u != "--none").then(|| s(u)), verb: None }
        }
        [c, a, id, url, flag, verb]
            if c == "client" && a == "device-keys-url" && flag == "--verb" && url != "--none" =>
        {
            AdminAction::ClientDeviceKeysUrl { id: s(id), url: Some(s(url)), verb: Some(s(verb)) }
        }
        [c, a] if c == "keys" && a == "rotate" => AdminAction::KeysRotate,
        [c, r, a, client, role, rest @ ..] if c == "app" && r == "role" && a == "set" => {
            return app_role_set(client, role, rest);
        }
        [c, r, a, client, role] if c == "app" && r == "role" && a == "remove" => {
            AdminAction::AppRoleRemove { client: s(client), role: s(role) }
        }
        [c, r, client] if c == "app" && r == "roles" => AdminAction::AppRoles(s(client)),
        [c, rest @ ..] if c == "backup" => return backup_options(rest),
        [c, from] if c == "restore" && !from.starts_with("--") => AdminAction::Restore(PathBuf::from(from)),
        [c] if c == "migrate" => AdminAction::Migrate,
        [c, from] if c == "migrate-from-sqlite" && !from.starts_with("--") => {
            AdminAction::MigrateFromSqlite(PathBuf::from(from))
        }
        [c, a] if c == "access" && a == "list" => AdminAction::AccessList { pending: false },
        [c, a, flag] if c == "access" && a == "list" && flag == "--pending" => {
            AdminAction::AccessList { pending: true }
        }
        [c, a, login, client, role] if c == "access" && (a == "approve" || a == "deny") => {
            AdminAction::AccessDecide {
                login: s(login),
                client: s(client),
                role: s(role),
                approve: a == "approve",
            }
        }
        [c] if c == "audit" => AdminAction::Audit(50),
        [c, flag, n] if c == "audit" && flag == "--limit" => {
            AdminAction::Audit(n.parse().ok().filter(|n| (1..=10_000).contains(n))?)
        }
        _ => return None,
    })
}

fn parse(args: &[String]) -> Command {
    let config = |rest: &[String]| match rest {
        [] => Some(PathBuf::from(config::DEFAULT_PATH)),
        [flag, path] if flag == "--config" => Some(PathBuf::from(path)),
        _ => None,
    };
    match args {
        [flag] if flag == "--version" || flag == "-V" => Command::Version,
        [cmd] if cmd == "db-setup-sql" || cmd == "db-protect-sql" => {
            Command::DbSql { protect: cmd == "db-protect-sql" }
        }
        [cmd, rest @ ..] if cmd == "check" => {
            config(rest).map_or(Command::Usage, |config| Command::Check { config })
        }
        [cmd, rest @ ..] if cmd == "serve" => {
            config(rest).map_or(Command::Usage, |config| Command::Serve { config })
        }
        rest => {
            let (args, path) = split_config(rest);
            match admin_action(args) {
                Some(action) => Command::Admin {
                    config: path.unwrap_or_else(|| PathBuf::from(config::DEFAULT_PATH)),
                    action,
                },
                None => Command::Usage,
            }
        }
    }
}

fn usage() -> String {
    format!(
        "usage: {0} --version\n       {0} check [--config PATH]\n       {0} serve [--config PATH]\n       \
         {0} user add <login> --email EMAIL --name NAME [--admin] [--config PATH]\n       \
         {0} user reset|disable <login> [--config PATH]\n       {0} user list [--config PATH]\n       \
         {0} user role <login> admin|member [--config PATH]\n       {0} user owner <login> [--config PATH]\n       \
         {0} group add <name> [--description TEXT] [--config PATH]\n       {0} group remove <name> [--config PATH]\n       \
         {0} group list [--config PATH]\n       {0} group join|leave <group> <login> [--config PATH]\n       \
         {0} group members <group> [--config PATH]\n       {0} audit [--limit N] [--config PATH]\n       \
         {0} client add <id> --name NAME --redirect URI [--redirect URI…] [--public] [--first-party] [--config PATH]\n       \
         {0} client secret|remove <id> [--config PATH]\n       {0} client list [--config PATH]\n       \
         {0} client resource <id> <https://…>|--none [--config PATH]\n       \
         {0} client device-keys-url <id> <https://…> [--verb VERB]|--none [--config PATH]\n       \
         {0} keys rotate [--config PATH]\n       \
         {0} app role set <client> <role> [--group G…] [--approval auto|admin] [--config PATH]\n       \
         {0} app role remove <client> <role> [--config PATH]\n       {0} app roles <client> [--config PATH]\n       \
         {0} access list [--pending] [--config PATH]\n       {0} access approve|deny <login> <client> <role> [--config PATH]\n       \
         {0} backup [--to DIR] [--keep N] [--config PATH]\n       {0} restore <backup dir> [--config PATH]\n       \
         {0} migrate-from-sqlite <halite.db> [--config PATH]\n       {0} migrate [--config PATH]\n       \
         {0} db-setup-sql|db-protect-sql   (for the PostgreSQL superuser, see install-id.sh)\n\
         (default config {1})",
        ABOUT.name,
        config::DEFAULT_PATH
    )
}

fn log_level() -> tracing::Level {
    match std::env::var("HALITE_LOG").as_deref() {
        Ok("error") => tracing::Level::ERROR,
        Ok("warn") => tracing::Level::WARN,
        Ok("debug") => tracing::Level::DEBUG,
        _ => tracing::Level::INFO,
    }
}

async fn wait_for_signal() {
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        () = terminate => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

fn check(path: &Path) -> ExitCode {
    match Config::load(path) {
        Ok(c) => {
            println!(
                "configuration OK: {} on {} ({}), data in {}",
                ABOUT.name,
                c.web.listen,
                c.web.public_url,
                c.data_dir.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

async fn serve(config: Config) -> Result<(), String> {
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&config.data_dir)
            .map_err(|e| format!("{}: {e}", config.data_dir.display()))?;
    }
    // Held while serving, so a restore can't replace the database underneath.
    let _lock = halite_id::backup::lock(&config.data_dir).map_err(|e| match e {
        halite_id::backup::LockError::Running { path, .. } => {
            format!("another halite-id is already serving this data directory (it holds {})", path.display())
        }
        other @ halite_id::backup::LockError::Io { .. } => other.to_string(),
    })?;
    let pool = db::open(&config.data_dir, &config.database_url).await.map_err(|e| e.to_string())?;
    let listener = tokio::net::TcpListener::bind(config.web.listen)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", config.web.listen))?;
    let keys = halite_id::secrets::Sealer::load_or_create(&config.data_dir).map_err(|e| e.to_string())?;
    let mut state =
        AppState::new(pool.clone(), ABOUT, &config.web.public_url, config.web.client_ip_header.as_deref())
            .with_keys(std::sync::Arc::new(keys));
    if !config.android_app.is_empty() {
        state = state.with_android_apps(config.android_app.clone());
    }
    let app = router(state);
    info!("{ABOUT}: on http://{} (public {})", config.web.listen, config.web.public_url);
    axum::serve(listener, app).with_graceful_shutdown(wait_for_signal()).await.map_err(|e| e.to_string())?;
    pool.close().await;
    info!("stopped");
    Ok(())
}

fn wrong_user(data_dir: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let owner = std::fs::metadata(data_dir).ok()?.uid();
    let me = rustix::process::geteuid().as_raw();
    (me != owner).then(|| {
        format!(
            "{} belongs to another user (uid {owner}); run admin commands as that user, e.g. `sudo -u halite-id halite-id ...`",
            data_dir.display()
        )
    })
}

async fn audit_cli(pool: &sqlx::PgPool, action: &str, target: &str, detail: Option<&str>) {
    let actor = halite_audit::cli_actor();
    halite_audit::record(
        pool,
        Event { actor: &actor, action, target: Some(target), outcome: Outcome::Ok, address: None, detail },
    )
    .await;
}

async fn user_admin(pool: &sqlx::PgPool, config: &Config, action: AdminAction) -> Result<(), String> {
    let link = |token: &str| format!("{}/setup/{token}", config.web.public_url);
    let hours = accounts::SETUP_LIFETIME.as_secs() / 3600;
    match action {
        AdminAction::UserAdd { login, email, name, admin } => {
            let role = if admin { Role::Admin } else { Role::Member };
            let token =
                accounts::add(pool, &NewUser { login: &login, display_name: &name, email: &email, role })
                    .await
                    .map_err(|x| x.to_string())?;
            audit_cli(pool, "user.add", &login, Some(role.as_str())).await;
            println!(
                "User {login} added ({}). Send them this link, valid {hours} hour(s), to choose a password and set up two-factor:\n\n  {}\n",
                role.as_str(),
                link(&token)
            );
        }
        AdminAction::UserReset(login) => {
            let token = accounts::reset(pool, &login).await.map_err(|x| x.to_string())?;
            audit_cli(pool, "user.reset", &login, None).await;
            println!(
                "{login}'s password, authenticator, passkeys and recovery codes were cleared, their sessions ended and apps' tokens for them revoked. New setup link, valid {hours} hour(s):\n\n  {}\n",
                link(&token)
            );
        }
        AdminAction::UserDisable(login) => {
            accounts::disable(pool, &login).await.map_err(|x| x.to_string())?;
            audit_cli(pool, "user.disable", &login, None).await;
            println!("{login} disabled and signed out everywhere (re-enable with `user reset`).");
        }
        AdminAction::UserList => {
            let all = accounts::list(pool).await.map_err(|x| x.to_string())?;
            if all.is_empty() {
                println!(
                    "No users yet: add one with `halite-id user add <login> --email … --name … --admin`."
                );
            }
            for u in all {
                let state = if u.disabled_at.is_some() {
                    "disabled"
                } else if u.ready {
                    "active"
                } else {
                    "setup pending"
                };
                let owner = if u.owner { " (owner)" } else { "" };
                println!("{}: {} <{}>, {}{owner}, {state}", u.login, u.display_name, u.email, u.role);
            }
        }
        // The server's command line can do what the owner does, including recovering
        // ownership if the owner's account is lost.
        AdminAction::UserRole { login, role } => {
            let target = accounts::find(pool, &login).await.map_err(|x| x.to_string())?;
            if role != Role::Admin
                && target.role() == Role::Admin
                && target.disabled_at.is_none()
                && accounts::active_admins(pool).await.map_err(|x| x.to_string())? <= 1
            {
                return Err(format!("{login} is the last admin"));
            }
            accounts::set_role(pool, &login, role).await.map_err(|x| x.to_string())?;
            audit_cli(pool, "user.role", &login, Some(&format!("role {}", role.as_str()))).await;
            println!("{login} is now {}.", role.as_str());
        }
        AdminAction::UserOwner(login) => {
            accounts::transfer_ownership(pool, &login).await.map_err(|x| x.to_string())?;
            audit_cli(pool, "user.owner", &login, None).await;
            println!("{login} is now the owner: they make, change, reset and disable admins.");
        }
        _ => unreachable!("only user actions reach user_admin"),
    }
    Ok(())
}

async fn group_admin(pool: &sqlx::PgPool, action: AdminAction) -> Result<(), String> {
    let e = |x: groups::GroupError| x.to_string();
    match action {
        AdminAction::GroupAdd { name, description } => {
            groups::add(pool, &name, &description).await.map_err(e)?;
            audit_cli(pool, "group.add", &name, None).await;
            println!("Group {name} added.");
        }
        AdminAction::GroupRemove(name) => {
            if !groups::remove(pool, &name).await.map_err(e)? {
                return Err(format!("no group {name}"));
            }
            audit_cli(pool, "group.remove", &name, None).await;
            println!("Group {name} removed.");
        }
        AdminAction::GroupList => {
            let all = groups::list(pool).await.map_err(e)?;
            if all.is_empty() {
                println!("No groups yet: add one with `halite-id group add <name>`.");
            }
            for g in all {
                let what =
                    if g.description.is_empty() { String::new() } else { format!(" ({})", g.description) };
                println!("{}: {} member(s){what}", g.name, g.members);
            }
        }
        AdminAction::GroupJoin { group, login } => {
            groups::add_member(pool, &group, &login).await.map_err(e)?;
            audit_cli(pool, "group.join", &group, Some(&login)).await;
            println!("{login} is in {group}.");
        }
        AdminAction::GroupLeave { group, login } => {
            if groups::remove_member(pool, &group, &login).await.map_err(e)? {
                audit_cli(pool, "group.leave", &group, Some(&login)).await;
            }
            println!("{login} is not in {group}.");
        }
        AdminAction::GroupMembers(group) => {
            for login in groups::members(pool, &group).await.map_err(e)? {
                println!("{login}");
            }
        }
        _ => unreachable!("only group actions reach group_admin"),
    }
    Ok(())
}

async fn client_admin(pool: &sqlx::PgPool, action: AdminAction) -> Result<(), String> {
    use halite_id::clients::{self, Kind};
    let e = |x: clients::ClientError| x.to_string();
    match action {
        AdminAction::ClientAdd { id, name, redirects, public, first_party } => {
            let kind = if public { Kind::Public } else { Kind::Confidential };
            let secret = clients::add(pool, &id, &name, kind, &redirects, first_party).await.map_err(e)?;
            audit_cli(pool, "client.add", &id, Some(if public { "public" } else { "confidential" })).await;
            println!("Client {id} registered.");
            if let Some(s) = secret {
                println!("Its client secret (shown once; give it to the app):\n\n  {s}\n");
            }
        }
        AdminAction::ClientSecret(id) => {
            let s = clients::new_secret(pool, &id).await.map_err(e)?;
            audit_cli(pool, "client.secret", &id, None).await;
            println!("New secret for {id} (the old one no longer works):\n\n  {s}\n");
        }
        AdminAction::ClientRemove(id) => {
            if !clients::remove(pool, &id).await.map_err(e)? {
                return Err(format!("no client {id}"));
            }
            audit_cli(pool, "client.remove", &id, None).await;
            println!("Client {id} removed.");
        }
        AdminAction::ClientList => {
            let all = clients::list(pool).await.map_err(e)?;
            if all.is_empty() {
                println!("No clients yet: add one with `halite-id client add <id> --name … --redirect …`.");
            }
            for c in all {
                let kind = if c.kind == Kind::Public { "public" } else { "confidential" };
                let party = if c.first_party { ", first-party" } else { "" };
                let api = c.resource.as_deref().map_or_default(|r| format!("; the API {r}"));
                let phones =
                    c.device_keys_url.as_deref().map_or_default(|u| format!("; phones listed at {u}"));
                println!(
                    "{} ({}): {kind}{party}; redirects {}{api}{phones}",
                    c.client_id,
                    c.name,
                    c.redirect_uris.join(" ")
                );
            }
        }
        AdminAction::ClientResource { id, resource } => {
            clients::set_resource(pool, &id, resource.as_deref()).await.map_err(e)?;
            audit_cli(pool, "client.resource", &id, Some(resource.as_deref().unwrap_or("none"))).await;
            match resource {
                Some(r) => println!(
                    "Client {id} is now the API {r}: first-party apps may ask for access tokens for it."
                ),
                None => println!("Client {id} is no longer an API."),
            }
        }
        AdminAction::ClientDeviceKeysUrl { id, url, verb } => {
            clients::set_device_keys_url(pool, &id, url.as_deref(), verb.as_deref()).await.map_err(e)?;
            audit_cli(pool, "client.device_keys_url", &id, Some(url.as_deref().unwrap_or("none"))).await;
            match url {
                Some(u) => println!(
                    "After a password or authenticator change, people are pointed to {u} to review the phones {id} trusts."
                ),
                None => println!("Client {id} no longer lists phones."),
            }
        }
        _ => unreachable!("only client actions reach client_admin"),
    }
    Ok(())
}

async fn access_admin(pool: &sqlx::PgPool, action: AdminAction) -> Result<(), String> {
    let e = |e: halite_id::access::AccessError| e.to_string();
    match action {
        AdminAction::AppRoleSet { client, role, groups, approval } => {
            access::set_role(pool, &client, &role, &groups, approval).await.map_err(e)?;
            let detail = format!(
                "groups {}; approval {}",
                if groups.is_empty() { "none".into() } else { groups.join(", ") },
                approval.as_str()
            );
            audit_cli(pool, "app.role.set", &format!("{client}/{role}"), Some(&detail)).await;
            println!("{client} role {role}: {detail}.");
            if groups.is_empty() {
                println!("No group grants it yet: add --group to give it to people.");
            }
        }
        AdminAction::AppRoleRemove { client, role } => {
            if !access::remove_role(pool, &client, &role).await.map_err(e)? {
                return Err(format!("{client} has no role {role}"));
            }
            audit_cli(pool, "app.role.remove", &format!("{client}/{role}"), None).await;
            println!("{client} role {role} removed.");
        }
        AdminAction::AppRoles(client) => {
            let roles = access::roles(pool, &client).await.map_err(e)?;
            if roles.is_empty() {
                println!("{client} declares no roles: every signed-in user may use it.");
            }
            for r in roles {
                let groups =
                    if r.groups.is_empty() { "no group yet".to_owned() } else { r.groups.join(", ") };
                println!("{}: granted by {groups}; approval {}", r.role, r.approval.as_str());
            }
        }
        AdminAction::AccessList { pending } => {
            let rows = access::requests(pool, pending).await.map_err(|e| e.to_string())?;
            if rows.is_empty() {
                println!(
                    "{}",
                    if pending { "No requests waiting." } else { "No requests or decisions yet." }
                );
            }
            for r in rows {
                let by = r.decided_by.map_or(String::new(), |b| format!(" by {b}"));
                println!("{} → {} ({}) role {}: {}{by}", r.login, r.client_id, r.app_name, r.role, r.status);
            }
        }
        AdminAction::AccessDecide { login, client, role, approve } => {
            access::decide_request(pool, &login, &client, &role, approve, &halite_audit::cli_actor())
                .await
                .map_err(e)?;
            let (action, word) =
                if approve { ("access.approve", "approved") } else { ("access.deny", "denied") };
            audit_cli(pool, action, &format!("{login} {client}/{role}"), None).await;
            println!("{login}'s {client} role {role}: {word}.");
        }
        _ => unreachable!("not an access action"),
    }
    Ok(())
}

async fn migrate_command(config: &Config, from: &Path) -> Result<(), String> {
    let counts = halite_id::migrate::from_sqlite(config, from).await?;
    let pool = db::open(&config.data_dir, &config.database_url).await.map_err(|e| e.to_string())?;
    audit_cli(&pool, "db.migrate_from_sqlite", &from.display().to_string(), None).await;
    pool.close().await;
    println!("Copied {} into the PostgreSQL database:", from.display());
    for (table, rows) in counts {
        println!("  {table}: {rows}");
    }
    println!(
        "{} is unchanged (keep it until the new database has run for a while).\nStart Halite ID again: systemctl start halite-id",
        from.display()
    );
    Ok(())
}

async fn restore_command(config: &Config, from: &Path) -> Result<(), String> {
    // The installed database is protected (the audit log is out of Halite ID's reach): only
    // PostgreSQL's superuser replaces it, so root restores through runuser and records the
    // restore in the same transaction.
    let aside = if rustix::process::geteuid().is_root() {
        if config.database_url != config::DEFAULT_DATABASE_URL {
            return Err("as root, only the local database the installer set up can be restored; \
                        for another database_url run restore as the service user"
                .into());
        }
        let now = halite_id::accounts::unix_now();
        let note = format!(
            "INSERT INTO audit_log (at, actor, action, target, outcome) VALUES ({now}, {}, 'backup.restore', {}, 'ok');",
            halite_db::roles::literal(&halite_audit::cli_actor()),
            halite_db::roles::literal(&from.display().to_string())
        );
        halite_id::backup::restore(config, from, Some((halite_db::backup::Admin::Peer, Some(&note))))
            .map_err(|e| e.to_string())?
    } else {
        let aside = halite_id::backup::restore(config, from, None).map_err(|e| e.to_string())?;
        let pool = db::open(&config.data_dir, &config.database_url).await.map_err(|e| e.to_string())?;
        audit_cli(&pool, "backup.restore", &from.display().to_string(), None).await;
        pool.close().await;
        aside
    };
    println!("Restored {} into {}.", from.display(), config.data_dir.display());
    println!(
        "The database and files it replaced are in {} (restore that to go back).",
        aside.aside.display()
    );
    if let Some(kept) = &aside.kept_database {
        println!(
            "The previous database is kept as {kept}; drop it once all is well: sudo -u postgres dropdb {kept}"
        );
    }
    println!("Start Halite ID again: systemctl start halite-id");
    Ok(())
}

async fn run_admin(config: &Config, action: AdminAction) -> Result<(), String> {
    let pool = db::open(&config.data_dir, &config.database_url).await.map_err(|e| e.to_string())?;
    let result = match action {
        a @ (AdminAction::UserAdd { .. }
        | AdminAction::UserReset(_)
        | AdminAction::UserDisable(_)
        | AdminAction::UserList
        | AdminAction::UserRole { .. }
        | AdminAction::UserOwner(_)) => user_admin(&pool, config, a).await,
        AdminAction::Audit(limit) => {
            let mut entries = halite_audit::recent(&pool, limit).await.map_err(|e| e.to_string())?;
            entries.reverse();
            for x in entries {
                let detail = x.detail.map_or(String::new(), |d| format!(" ({d})"));
                let from = x.address.map_or(String::new(), |a| format!(" from {a}"));
                println!(
                    "#{} {}: {} {} {} {}{from}{detail}",
                    x.id,
                    x.at,
                    x.actor,
                    x.action,
                    x.target.unwrap_or_default(),
                    x.outcome
                );
            }
            Ok(())
        }
        a @ (AdminAction::ClientAdd { .. }
        | AdminAction::ClientSecret(_)
        | AdminAction::ClientRemove(_)
        | AdminAction::ClientList
        | AdminAction::ClientResource { .. }
        | AdminAction::ClientDeviceKeysUrl { .. }) => client_admin(&pool, a).await,
        AdminAction::KeysRotate => {
            let keys =
                halite_id::secrets::Sealer::load_or_create(&config.data_dir).map_err(|e| e.to_string())?;
            let kid = halite_id::keys::rotate(&pool, &keys).await.map_err(|e| e.to_string())?;
            audit_cli(&pool, "keys.rotate", &kid, None).await;
            println!(
                "New signing key {kid}. The previous key stays published for 48 hours, then disappears."
            );
            Ok(())
        }
        AdminAction::Backup { to, keep } => {
            // secret.key exists once Halite ID has served; before that a backup creates it.
            halite_id::secrets::Sealer::load_or_create(&config.data_dir).map_err(|e| e.to_string())?;
            let into = to.unwrap_or_else(|| config.data_dir.join("backups"));
            let done = halite_id::backup::create(config, &into, keep).map_err(|e| e.to_string())?;
            audit_cli(&pool, "backup.create", &done.display().to_string(), None).await;
            println!(
                "Backup written to {} (keeping the newest {keep}). Copy it off this server too, encrypted: it holds secret.key.",
                done.display()
            );
            Ok(())
        }
        AdminAction::Migrate => {
            println!("The database is up to date.");
            Ok(())
        }
        AdminAction::Restore(_) | AdminAction::MigrateFromSqlite(_) => {
            unreachable!("restores and migrations run without an open database")
        }
        a @ (AdminAction::AppRoleSet { .. }
        | AdminAction::AppRoleRemove { .. }
        | AdminAction::AppRoles(_)
        | AdminAction::AccessList { .. }
        | AdminAction::AccessDecide { .. }) => access_admin(&pool, a).await,
        a => group_admin(&pool, a).await,
    };
    pool.close().await;
    result
}

/// Loads the configuration and runs an admin command on a small runtime.
fn admin(path: &Path, action: AdminAction) -> ExitCode {
    let config = match Config::load(path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    // A restore of the protected database runs as root (it goes through PostgreSQL's
    // superuser and gives the files it writes to the service's user).
    let root_restore = matches!(action, AdminAction::Restore(_)) && rustix::process::geteuid().is_root();
    if let Some(problem) = (!root_restore).then(|| wrong_user(&config.data_dir)).flatten() {
        eprintln!("{problem}");
        return ExitCode::FAILURE;
    }
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
        .and_then(|rt| {
            rt.block_on(async {
                match action {
                    // A restore replaces the database: it mustn't be opened first.
                    AdminAction::Restore(from) => restore_command(&config, &from).await,
                    AdminAction::MigrateFromSqlite(from) => migrate_command(&config, &from).await,
                    other => run_admin(&config, other).await,
                }
            })
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse(&args) {
        Command::Version => {
            println!("{ABOUT}");
            ExitCode::SUCCESS
        }
        Command::Check { config } => check(&config),
        Command::Serve { config } => {
            tracing_subscriber::fmt()
                .with_writer(std::io::stderr)
                .with_max_level(log_level())
                .with_target(false)
                .init();
            let config = match Config::load(&config) {
                Ok(c) => c,
                Err(e) => {
                    error!("{e}");
                    return ExitCode::FAILURE;
                }
            };
            let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(rt) => rt,
                Err(e) => {
                    error!("cannot start the runtime: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match runtime.block_on(serve(config)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    error!("{e}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Admin { config, action } => admin(&config, action),
        Command::DbSql { protect } => {
            let roles = halite_id::backup::ROLES;
            print!("{}", if protect { roles.protect_script() } else { roles.setup_sql() });
            ExitCode::SUCCESS
        }
        Command::Usage => {
            eprintln!("{}", usage());
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_backup_and_restore() {
        let a = |s: &str| admin_action(&s.split(' ').map(str::to_owned).collect::<Vec<_>>());
        assert_eq!(a("backup"), Some(AdminAction::Backup { to: None, keep: 14 }));
        assert_eq!(
            a("backup --keep 3 --to /b"),
            Some(AdminAction::Backup { to: Some(PathBuf::from("/b")), keep: 3 })
        );
        assert_eq!(a("backup --keep 0"), None);
        assert_eq!(
            a("restore /b/20261129T030000Z"),
            Some(AdminAction::Restore(PathBuf::from("/b/20261129T030000Z")))
        );
        assert_eq!(a("restore"), None);
        assert_eq!(a("migrate"), Some(AdminAction::Migrate));
        assert_eq!(
            a("migrate-from-sqlite /var/lib/halite-id/halite.db"),
            Some(AdminAction::MigrateFromSqlite(PathBuf::from("/var/lib/halite-id/halite.db")))
        );
    }

    #[test]
    fn parses_the_access_commands() {
        let a = |s: &str| admin_action(&s.split(' ').map(str::to_owned).collect::<Vec<_>>());
        assert_eq!(
            a("app role set halite-deploy admin --group deploy-admins --approval admin --group ops"),
            Some(AdminAction::AppRoleSet {
                client: "halite-deploy".into(),
                role: "admin".into(),
                groups: vec!["deploy-admins".into(), "ops".into()],
                approval: Approval::Admin
            })
        );
        assert_eq!(
            a("app role set halite-deploy viewer"),
            Some(AdminAction::AppRoleSet {
                client: "halite-deploy".into(),
                role: "viewer".into(),
                groups: vec![],
                approval: Approval::Auto
            })
        );
        assert_eq!(a("app role set halite-deploy admin --approval sometimes"), None);
        assert_eq!(
            a("app role remove forgejo user"),
            Some(AdminAction::AppRoleRemove { client: "forgejo".into(), role: "user".into() })
        );
        assert_eq!(a("app roles forgejo"), Some(AdminAction::AppRoles("forgejo".into())));
        assert_eq!(a("access list --pending"), Some(AdminAction::AccessList { pending: true }));
        assert_eq!(
            a("access deny mario-f halite-deploy admin"),
            Some(AdminAction::AccessDecide {
                login: "mario-f".into(),
                client: "halite-deploy".into(),
                role: "admin".into(),
                approve: false
            })
        );
        assert_eq!(a("access approve mario-f halite-deploy"), None);
    }

    #[test]
    fn parses_the_commands() {
        let args = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(parse(&args(&["--version"])), Command::Version);
        assert_eq!(parse(&args(&["serve"])), Command::Serve { config: PathBuf::from(config::DEFAULT_PATH) });
        assert_eq!(
            parse(&args(&["check", "--config", "/c"])),
            Command::Check { config: PathBuf::from("/c") }
        );
        assert_eq!(parse(&args(&["serve", "extra"])), Command::Usage);
        let d = || PathBuf::from(config::DEFAULT_PATH);
        assert_eq!(
            parse(&args(&[
                "user",
                "add",
                "mario-f",
                "--name",
                "Mario F",
                "--email",
                "m@example.net",
                "--admin"
            ])),
            Command::Admin {
                config: d(),
                action: AdminAction::UserAdd {
                    login: "mario-f".into(),
                    email: "m@example.net".into(),
                    name: "Mario F".into(),
                    admin: true
                }
            }
        );
        assert_eq!(
            parse(&args(&["user", "add", "mario-f", "--name", "Mario F"])),
            Command::Usage,
            "email is required"
        );
        assert_eq!(
            parse(&args(&["group", "join", "deployers", "mario-f", "--config", "/c"])),
            Command::Admin {
                config: PathBuf::from("/c"),
                action: AdminAction::GroupJoin { group: "deployers".into(), login: "mario-f".into() }
            }
        );
        assert_eq!(parse(&args(&["audit", "--limit", "0"])), Command::Usage);
        assert_eq!(
            parse(&args(&[
                "client",
                "add",
                "forgejo",
                "--name",
                "Forgejo",
                "--redirect",
                "https://a/cb",
                "--redirect",
                "https://b/cb"
            ])),
            Command::Admin {
                config: d(),
                action: AdminAction::ClientAdd {
                    id: "forgejo".into(),
                    name: "Forgejo".into(),
                    redirects: vec!["https://a/cb".into(), "https://b/cb".into()],
                    public: false,
                    first_party: false
                }
            }
        );
        assert_eq!(
            parse(&args(&["client", "add", "x", "--redirect", "https://a/cb"])),
            Command::Usage,
            "name required"
        );
        assert_eq!(
            parse(&args(&["keys", "rotate"])),
            Command::Admin { config: d(), action: AdminAction::KeysRotate }
        );
        assert_eq!(
            parse(&args(&["group", "add", "ops", "--description", "Operators"])),
            Command::Admin {
                config: d(),
                action: AdminAction::GroupAdd { name: "ops".into(), description: "Operators".into() }
            }
        );
    }
}
