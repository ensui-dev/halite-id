//! Secrets kept in the database (registry credentials, webhook secrets) are sealed with
//! ChaCha20-Poly1305 under a key in `<data_dir>/secret.key` (32 random bytes, 0600,
//! created on first use). A copy of the database alone doesn't reveal them; the key
//! file must be backed up with the database.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};

/// The sealing key.
pub struct Sealer {
    key: LessSafeKey,
}

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sealer(…)")
    }
}

/// The key file couldn't be read or created.
#[derive(Debug, thiserror::Error)]
#[error("secret key {path}: {message}")]
pub struct KeyError {
    /// The key file.
    pub path: std::path::PathBuf,
    /// Why.
    pub message: String,
}

impl Sealer {
    /// Loads `<data_dir>/secret.key`, creating it (0600) if missing.
    ///
    /// # Errors
    /// [`KeyError`] if it can't be read, created, or is the wrong size.
    pub fn load_or_create(data_dir: &Path) -> Result<Self, KeyError> {
        let path = data_dir.join("secret.key");
        let err = |m: String| KeyError { path: path.clone(), message: m };
        if !path.exists() {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .map_err(|e| err(e.to_string()))?;
            f.write_all(&halite_auth::token::random::<32>()).map_err(|e| err(e.to_string()))?;
            f.sync_all().map_err(|e| err(e.to_string()))?;
        }
        let bytes = fs::read(&path).map_err(|e| err(e.to_string()))?;
        let key = UnboundKey::new(&CHACHA20_POLY1305, &bytes)
            .map_err(|_| err("must be exactly 32 bytes".into()))?;
        Ok(Self { key: LessSafeKey::new(key) })
    }

    /// Seals `plain`, bound to `context` (e.g. `registry:ghcr.io`), so a sealed value
    /// can't be moved to another row. Output: nonce followed by ciphertext and tag.
    ///
    /// # Panics
    /// Only if sealing fails, which ring doesn't do for valid keys and sizes.
    #[must_use]
    pub fn seal(&self, context: &str, plain: &[u8]) -> Vec<u8> {
        let nonce_bytes = halite_auth::token::random::<NONCE_LEN>();
        let mut data = plain.to_vec();
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(context.as_bytes()),
                &mut data,
            )
            .expect("sealing works");
        let mut out = nonce_bytes.to_vec();
        out.extend_from_slice(&data);
        out
    }

    /// Opens a sealed value for `context`; `None` if it was altered, moved or sealed
    /// under another key.
    #[must_use]
    pub fn open(&self, context: &str, sealed: &[u8]) -> Option<Vec<u8>> {
        if sealed.len() < NONCE_LEN {
            return None;
        }
        let (nonce, rest) = sealed.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
        let mut data = rest.to_vec();
        let plain = self.key.open_in_place(nonce, Aad::from(context.as_bytes()), &mut data).ok()?;
        Some(plain.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn seals_and_opens_only_in_the_same_context_and_key() {
        let dir = tempfile::tempdir().unwrap();
        let s = Sealer::load_or_create(dir.path()).unwrap();
        assert_eq!(fs::metadata(dir.path().join("secret.key")).unwrap().permissions().mode() & 0o777, 0o600);
        let sealed = s.seal("registry:ghcr.io", b"token-123");
        assert_ne!(&sealed[NONCE_LEN..], b"token-123");
        assert_eq!(s.open("registry:ghcr.io", &sealed).unwrap(), b"token-123");
        assert_eq!(s.open("registry:other.io", &sealed), None, "bound to its context");
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(s.open("registry:ghcr.io", &tampered), None);
        let again = Sealer::load_or_create(dir.path()).unwrap();
        assert_eq!(again.open("registry:ghcr.io", &sealed).unwrap(), b"token-123", "same key after reload");
        let other = Sealer::load_or_create(tempfile::tempdir().unwrap().path()).unwrap();
        assert_eq!(other.open("registry:ghcr.io", &sealed), None);
        assert_ne!(s.seal("c", b"x"), s.seal("c", b"x"), "fresh nonce each time");
    }
}
