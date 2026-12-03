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
    /// The Android apps whose sign-in returns through an App Link on this site, one
    /// `[[android_app]]` table each (e.g. Halite Deploy's phone app): Halite ID serves
    /// `/.well-known/assetlinks.json` for all of them and a plain page at each one's
    /// `/app/<path>/callback`. Optional.
    #[serde(default)]
    pub android_app: Vec<AndroidApp>,
}

/// An Android app allowed to open this site's `/app/<path>/…` links (Digital Asset Links).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AndroidApp {
    /// The name shown on its fallback page, e.g. `Halite Deploy`.
    pub name: String,
    /// Its part of the callback address, `/app/<path>/callback` (a-z, 0-9, -), e.g. `deploy`.
    pub path: String,
    /// Its package name, e.g. `dev.ensui.halite.deploy`.
    pub package: String,
    /// The SHA-256 fingerprints of its signing certificates (`AA:BB:…`, 32 bytes).
    pub sha256_cert_fingerprints: Vec<String>,
}

/// The `assetlinks.json` document: one statement per app.
#[must_use]
pub fn assetlinks(apps: &[AndroidApp]) -> serde_json::Value {
    serde_json::Value::Array(
        apps.iter()
            .map(|app| {
                serde_json::json!({
                    "relation": ["delegate_permission/common.handle_all_urls"],
                    "target": {
                        "namespace": "android_app",
                        "package_name": app.package,
                        "sha256_cert_fingerprints": app.sha256_cert_fingerprints,
                    }
                })
            })
            .collect(),
    )
}

impl AndroidApp {
    fn problems(&self) -> Vec<String> {
        let mut problems = Vec::new();
        if self.name.trim().is_empty() || self.name.chars().count() > 60 {
            problems.push(format!("android_app.name {:?} must be 1-60 characters", self.name));
        }
        if self.path.is_empty()
            || self.path.len() > 32
            || !self.path.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            problems.push(format!("android_app.path {:?} must be 1-32 of a-z, 0-9 and -", self.path));
        }
        let segment = |s: &str| {
            s.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        };
        if self.package.split('.').count() < 2 || !self.package.split('.').all(segment) {
            problems.push(format!(
                "android_app.package {:?} must be a package name like dev.example.app",
                self.package
            ));
        }
        if self.sha256_cert_fingerprints.is_empty() {
            problems.push("android_app.sha256_cert_fingerprints needs at least one fingerprint".into());
        }
        for f in &self.sha256_cert_fingerprints {
            let ok = f.split(':').count() == 32
                && f.split(':').all(|h| {
                    h.len() == 2 && h.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
                });
            if !ok {
                problems.push(format!(
                    "android_app fingerprint {f:?} must be 32 uppercase hex bytes separated by colons"
                ));
            }
        }
        problems
    }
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
        for (i, app) in self.android_app.iter().enumerate() {
            problems.extend(app.problems());
            let earlier = &self.android_app[..i];
            if earlier.iter().any(|a| a.path == app.path) {
                problems.push(format!("two [[android_app]] tables use the path {:?}", app.path));
            }
            if earlier.iter().any(|a| a.package == app.package) {
                problems.push(format!("two [[android_app]] tables use the package {:?}", app.package));
            }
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

    #[test]
    fn an_android_app_is_checked() {
        let fp = ["CE"; 32].join(":");
        let web = "[web]\nlisten = \"127.0.0.1:1\"\npublic_url = \"https://id.example.net\"\n";
        let app = |name: &str, path: &str, package: &str| {
            format!(
                "[[android_app]]\nname = \"{name}\"\npath = \"{path}\"\npackage = \"{package}\"\nsha256_cert_fingerprints = [\"{fp}\"]\n"
            )
        };
        let good = Config::parse(&format!(
            "{web}{}{}",
            app("Halite Deploy", "deploy", "dev.ensui.halite.deploy"),
            app("Halite Vault", "vault", "dev.ensui.halite.vault")
        ))
        .unwrap();
        assert_eq!(good.validate(), Vec::<String>::new());
        let doc = assetlinks(&good.android_app);
        assert_eq!(doc[0]["target"]["package_name"], "dev.ensui.halite.deploy");
        assert_eq!(doc[1]["target"]["package_name"], "dev.ensui.halite.vault");
        assert_eq!(doc[0]["relation"][0], "delegate_permission/common.handle_all_urls");
        let bad = Config::parse(&format!(
            "{web}[[android_app]]\nname = \"\"\npath = \"CI\"\npackage = \"halite\"\nsha256_cert_fingerprints = [\"ce:d0\"]\n"
        ))
        .unwrap();
        let all = bad.validate().join("\n");
        assert!(
            all.contains("package name")
                && all.contains("uppercase hex")
                && all.contains("path")
                && all.contains("name"),
            "{all}"
        );
        let twice = Config::parse(&format!(
            "{web}{}{}",
            app("A", "deploy", "dev.ensui.a"),
            app("B", "deploy", "dev.ensui.a")
        ))
        .unwrap();
        let all = twice.validate().join("\n");
        assert!(all.contains("the path \"deploy\"") && all.contains("the package"), "{all}");
    }
}
