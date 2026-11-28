//! Command line of halite-id, Halite's single sign-on.
//!
//! - `halite-id --version`
//! - `halite-id check [--config PATH]`: validate the configuration
//! - `halite-id serve [--config PATH]`: open the database (applying migrations) and serve
//!   until SIGTERM or Ctrl-C. Log level from `HALITE_LOG`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use halite_core::About;
use halite_id::config::{self, Config};
use halite_id::{AppState, db, router};
use tracing::{error, info};

const ABOUT: About = About::new(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Version,
    Check { config: PathBuf },
    Serve { config: PathBuf },
    Usage,
}

fn parse(args: &[String]) -> Command {
    let config = |rest: &[String]| match rest {
        [] => Some(PathBuf::from(config::DEFAULT_PATH)),
        [flag, path] if flag == "--config" => Some(PathBuf::from(path)),
        _ => None,
    };
    match args {
        [flag] if flag == "--version" || flag == "-V" => Command::Version,
        [cmd, rest @ ..] if cmd == "check" => {
            config(rest).map_or(Command::Usage, |config| Command::Check { config })
        }
        [cmd, rest @ ..] if cmd == "serve" => {
            config(rest).map_or(Command::Usage, |config| Command::Serve { config })
        }
        _ => Command::Usage,
    }
}

fn usage() -> String {
    format!(
        "usage: {0} --version\n       {0} check [--config PATH]\n       {0} serve [--config PATH]\n(default config {1})",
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
    let pool = db::open(&config.data_dir).await.map_err(|e| e.to_string())?;
    let listener = tokio::net::TcpListener::bind(config.web.listen)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", config.web.listen))?;
    let app = router(AppState::new(pool.clone(), ABOUT, &config.web.public_url));
    info!("{ABOUT}: on http://{} (public {})", config.web.listen, config.web.public_url);
    axum::serve(listener, app).with_graceful_shutdown(wait_for_signal()).await.map_err(|e| e.to_string())?;
    pool.close().await;
    info!("stopped");
    Ok(())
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
    fn parses_the_commands() {
        let args = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(parse(&args(&["--version"])), Command::Version);
        assert_eq!(parse(&args(&["serve"])), Command::Serve { config: PathBuf::from(config::DEFAULT_PATH) });
        assert_eq!(
            parse(&args(&["check", "--config", "/c"])),
            Command::Check { config: PathBuf::from("/c") }
        );
        assert_eq!(parse(&args(&["serve", "extra"])), Command::Usage);
    }
}
