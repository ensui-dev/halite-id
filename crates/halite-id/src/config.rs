//! The configuration file (TOML), e.g. `/etc/halite-id/config.toml`.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// Where the configuration is read from unless `--config` says otherwise.
pub const DEFAULT_PATH: &str = "/etc/halite-id/config.toml";

/// The whole configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Where `secret.key` lives (it seals the signing keys and client secrets stored in
    /// the database). Default `/var/lib/halite-id`.
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// The PostgreSQL database. Default `postgres:///halite_id?host=/run/postgresql`: the
    /// local server's Unix socket with peer authentication (the service's user is the
    /// database role, no password).
    #[serde(default = "default_database_url")]
    pub database_url: String,
    /// The web listener.
    pub web: WebConfig,
}

/// The database the installer sets up: the local server's socket, peer authentication.
pub const DEFAULT_DATABASE_URL: &str = "postgres:///halite_id?host=/run/postgresql";

fn default_database_url() -> String {
    DEFAULT_DATABASE_URL.to_owned()
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("/var/lib/halite-id")
}

/// The web listener (sign-in pages and the OpenID Connect endpoints).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebConfig {
    /// Address to listen on (loopback behind a tunnel or proxy).
    pub listen: SocketAddr,
    /// The public address (https), the OpenID Connect issuer: used for links, the Origin
    /// check, HSTS and in every token.
    pub public_url: String,
    /// The header carrying the client's address behind a proxy (e.g. `CF-Connecting-IP`).
    #[serde(default)]
    pub client_ip_header: Option<String>,
}

/// The configuration couldn't be loaded.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file couldn't be read.
    #[error("cannot read {path}: {source}")]
    Read {
        /// The file.
        path: PathBuf,
        /// Why.
        source: std::io::Error,
    },
    /// The file isn't valid TOML or doesn't match the settings.
    #[error("invalid configuration in {path}: {message}")]
    Parse {
        /// The file.
        path: PathBuf,
        /// The parser's explanation.
        message: String,
    },
    /// The file parsed, but some settings are unusable.
    #[error("invalid configuration in {path}:\n{}", .problems.iter().map(|p| format!("  - {p}")).collect::<Vec<_>>().join("\n"))]
    Invalid {
        /// The file.
        path: PathBuf,
        /// Every problem found.
        problems: Vec<String>,
    },
}

impl Config {
    /// Reads, parses and validates a configuration file.
    ///
    /// # Errors
    /// [`ConfigError`] naming the file and every problem found.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|source| ConfigError::Read { path: path.to_owned(), source })?;
        let config =
            Self::parse(&text).map_err(|message| ConfigError::Parse { path: path.to_owned(), message })?;
        let problems = config.validate();
        if problems.is_empty() {
            Ok(config)
        } else {
            Err(ConfigError::Invalid { path: path.to_owned(), problems })
        }
    }

    /// Parses configuration text.
    ///
    /// # Errors
    /// The parser's message when the text is invalid.
    pub fn parse(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|e| e.to_string())
    }

    /// Every problem with the settings; empty when usable.
    #[must_use]
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if let Err(e) = halite_db::options(&self.database_url, "halite-id") {
            problems.push(e.to_string());
        }
        if !self.data_dir.is_absolute() {
            problems.push(format!("data_dir {} must be an absolute path", self.data_dir.display()));
        }
        let url = &self.web.public_url;
        let https = url.starts_with("https://") && url.len() > "https://".len();
        let local_http = url.starts_with("http://localhost") || url.starts_with("http://127.0.0.1");
        if !(https || local_http) {
            problems
                .push(format!("web.public_url {url:?} must be https:// (or http://localhost for testing)"));
        }
        if url.ends_with('/') {
            problems.push(format!("web.public_url {url:?} must not end with /"));
        }
        if let Some(h) = &self.web.client_ip_header
            && (h.is_empty() || !h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        {
            problems.push(format!("web.client_ip_header {h:?} must be a header name like CF-Connecting-IP"));
        }
        problems
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_good_configuration_and_the_problems_of_a_bad_one() {
        let good = Config::parse("[web]\nlisten = \"127.0.0.1:8081\"\npublic_url = \"https://id.example.net\"\nclient_ip_header = \"CF-Connecting-IP\"\n").unwrap();
        assert_eq!(good.data_dir, PathBuf::from("/var/lib/halite-id"));
        assert_eq!(good.validate(), Vec::<String>::new());
        let bad = Config::parse("data_dir = \"rel\"\n[web]\nlisten = \"127.0.0.1:1\"\npublic_url = \"http://id.example.net/\"\nclient_ip_header = \"bad header\"\n").unwrap();
        let all = bad.validate().join("\n");
        for expected in
            ["must be an absolute path", "must be https://", "must not end with /", "must be a header name"]
        {
            assert!(all.contains(expected), "{expected} in {all}");
        }
        assert!(
            Config::parse("[web]\nlisten = \"127.0.0.1:1\"\npublic_url = \"https://x\"\nsurprise = 1\n")
                .is_err(),
            "unknown keys refused"
        );
    }
}
