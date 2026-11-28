//! Recovery codes: ten one-time codes per user, shown once, for signing in when the
//! authenticator is lost. Each is 12 symbols (about 59 random bits) written as
//! `xxxx-xxxx-xxxx` from an alphabet without look-alike characters; only SHA-256 hashes
//! are stored. Making a new set replaces the old one.

use halite_auth::token;
use sqlx::SqlitePool;

use crate::accounts::unix_now;

/// Codes per set.
pub const CODES: usize = 10;
/// Lowercase letters and digits without the look-alikes 0/o and 1/l/i: 31 symbols.
const ALPHABET: &[u8; 31] = b"abcdefghjkmnpqrstuvwxyz23456789";

fn now() -> i64 {
    i64::try_from(unix_now()).unwrap_or(i64::MAX)
}

fn one_code() -> String {
    let mut out = String::with_capacity(14);
    for i in 0..12 {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        // A 64-bit draw per symbol: the bias of `% 31` is below 2^-58, negligible.
        let r = u64::from_le_bytes(token::random::<8>());
        out.push(char::from(ALPHABET[usize::try_from(r % 31).unwrap_or(0)]));
    }
    out
}

/// Normalises what someone typed: lowercase, spaces removed, dashes put back.
#[must_use]
pub fn normalise(typed: &str) -> Option<String> {
    let bare: String =
        typed.chars().filter(|c| !c.is_whitespace() && *c != '-').collect::<String>().to_lowercase();
    if bare.len() != 12 || !bare.bytes().all(|b| ALPHABET.contains(&b)) {
        return None;
    }
    Some(format!("{}-{}-{}", &bare[..4], &bare[4..8], &bare[8..]))
}

/// Makes a new set for a user (replacing any earlier one) and returns the codes to show
/// once.
///
/// # Errors
/// The database error.
pub async fn new_set(pool: &SqlitePool, user_id: i64) -> Result<Vec<String>, sqlx::Error> {
    let codes: Vec<String> = (0..CODES).map(|_| one_code()).collect();
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?").bind(user_id).execute(&mut *tx).await?;
    for c in &codes {
        sqlx::query("INSERT INTO recovery_codes (user_id, code_hash, created_at) VALUES (?, ?, ?)")
            .bind(user_id)
            .bind(token::hash(c))
            .bind(now())
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(codes)
}

/// Uses up one of the user's codes; true if it was valid and unused.
///
/// # Errors
/// The database error.
pub async fn use_code(pool: &SqlitePool, user_id: i64, typed: &str) -> Result<bool, sqlx::Error> {
    let Some(code) = normalise(typed) else { return Ok(false) };
    let r = sqlx::query(
        "UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
    )
    .bind(now())
    .bind(user_id)
    .bind(token::hash(&code))
    .execute(pool)
    .await?;
    Ok(r.rows_affected() == 1)
}

/// How many unused codes the user has.
///
/// # Errors
/// The database error.
pub async fn remaining(pool: &SqlitePool, user_id: i64) -> Result<i64, sqlx::Error> {
    let (n,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL")
            .bind(user_id)
            .fetch_one(pool)
            .await?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_have_the_expected_shape_and_normalise() {
        let c = one_code();
        assert_eq!(c.len(), 14);
        assert_eq!(normalise(&c).as_deref(), Some(c.as_str()));
        assert_eq!(normalise(&c.to_uppercase().replace('-', " ")).as_deref(), Some(c.as_str()));
        assert_eq!(normalise("abcd-efgh-jkm"), None, "too short");
        assert_eq!(normalise("abcd-efgh-jk0m"), None, "0 isn't in the alphabet");
        assert_ne!(one_code(), one_code());
    }
}
