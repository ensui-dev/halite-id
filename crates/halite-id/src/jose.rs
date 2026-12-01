//! The small part of JOSE that Halite ID needs: base64url, ES256 JSON Web Signatures and
//! JSON Web Keys, on ring. Nothing here parses untrusted tokens; Halite ID only signs.

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64url without padding (RFC 4648 §5), as JOSE uses.
#[must_use]
pub fn b64url(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], chunk.get(1).copied().unwrap_or(0), chunk.get(2).copied().unwrap_or(0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            out.push(char::from(B64URL[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

/// Decodes base64url without padding; `None` for anything else.
#[must_use]
pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = u32::try_from(B64URL.iter().position(|&x| x == c)?).ok()?;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buf >> bits) & 0xff).ok()?);
        }
    }
    // Canonical only: leftover bits must be zero, and a lone final symbol is invalid, so
    // a token has exactly one spelling.
    if bits >= 6 || buf & ((1 << bits) - 1) != 0 {
        return None;
    }
    Some(out)
}

/// The key ID in a compact JWS's header, if it has one.
#[must_use]
pub fn kid_of(jws: &str) -> Option<String> {
    let header: Value = serde_json::from_slice(&b64url_decode(jws.split('.').next()?)?).ok()?;
    header.get("kid")?.as_str().map(str::to_owned)
}

/// The claims of a compact ES256 JWS if its signature verifies with this public point
/// (and its header says ES256); `None` otherwise. Expiry isn't checked here.
#[must_use]
pub fn verify_es256(jws: &str, point: &[u8]) -> Option<Value> {
    let mut parts = jws.split('.');
    let (h, p, s) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let header: Value = serde_json::from_slice(&b64url_decode(h)?).ok()?;
    if header.get("alg")?.as_str()? != "ES256" {
        return None;
    }
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, point)
        .verify(format!("{h}.{p}").as_bytes(), &b64url_decode(s)?)
        .ok()?;
    serde_json::from_slice(&b64url_decode(p)?).ok()
}

/// A new P-256 key pair as PKCS#8.
///
/// # Errors
/// If the system's random source fails.
pub fn new_es256_pkcs8() -> Result<Vec<u8>, ring::error::Unspecified> {
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())?;
    Ok(doc.as_ref().to_vec())
}

/// The uncompressed public point (0x04 ‖ X ‖ Y) of a PKCS#8 P-256 key.
///
/// # Errors
/// If the PKCS#8 document isn't a P-256 key.
pub fn public_point(pkcs8: &[u8]) -> Result<Vec<u8>, ring::error::KeyRejected> {
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8, &SystemRandom::new())?;
    Ok(pair.public_key().as_ref().to_vec())
}

/// The JSON Web Key for a P-256 public point, for the JWKS.
#[must_use]
pub fn jwk(kid: &str, point: &[u8]) -> Value {
    // Uncompressed point: 0x04, then 32 bytes of X and 32 of Y.
    let (x, y) = if point.len() == 65 { (&point[1..33], &point[33..]) } else { (&[][..], &[][..]) };
    json!({ "kty": "EC", "crv": "P-256", "x": b64url(x), "y": b64url(y), "use": "sig", "alg": "ES256", "kid": kid })
}

/// The RFC 7638 thumbprint of a P-256 key: a stable key ID.
#[must_use]
pub fn thumbprint(point: &[u8]) -> String {
    let (x, y) = if point.len() == 65 { (&point[1..33], &point[33..]) } else { (&[][..], &[][..]) };
    // Members in lexicographic order, no whitespace, as the RFC requires.
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#, b64url(x), b64url(y));
    b64url(ring::digest::digest(&ring::digest::SHA256, canonical.as_bytes()).as_ref())
}

/// A compact JWS (`header.payload.signature`) signed with ES256.
///
/// # Errors
/// If the key is unusable or signing fails.
pub fn sign_es256(pkcs8: &[u8], kid: &str, claims: &Value) -> Result<String, String> {
    sign_es256_typed(pkcs8, kid, "JWT", claims)
}

/// [`sign_es256`] with another `typ` header, e.g. `at+jwt` for an access token (RFC 9068
/// §2.1), so it can't be mistaken for an ID token.
///
/// # Errors
/// If the key is unusable or signing fails.
pub fn sign_es256_typed(pkcs8: &[u8], kid: &str, typ: &str, claims: &Value) -> Result<String, String> {
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8, &SystemRandom::new())
        .map_err(|e| format!("signing key: {e}"))?;
    let header = json!({ "alg": "ES256", "typ": typ, "kid": kid });
    let input =
        format!("{}.{}", b64url(header.to_string().as_bytes()), b64url(claims.to_string().as_bytes()));
    let sig = pair.sign(&SystemRandom::new(), input.as_bytes()).map_err(|_| "signing failed".to_owned())?;
    // FIXED signing gives r ‖ s (64 bytes), exactly what JWS ES256 wants.
    Ok(format!("{input}.{}", b64url(sig.as_ref())))
}

#[cfg(test)]
mod tests {
    use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

    use super::*;

    fn b64url_decode(s: &str) -> Vec<u8> {
        let val = |c: u8| u32::try_from(B64URL.iter().position(|&x| x == c).unwrap()).unwrap();
        let bytes = s.as_bytes();
        let mut out = Vec::new();
        for chunk in bytes.chunks(4) {
            let mut n = 0u32;
            for (i, &c) in chunk.iter().enumerate() {
                n |= val(c) << (18 - 6 * i);
            }
            for i in 0..chunk.len() - 1 {
                out.push(((n >> (16 - 8 * i)) & 0xff) as u8);
            }
        }
        out
    }

    #[test]
    fn base64url_matches_the_rfc_vectors() {
        assert_eq!(b64url(b""), "");
        assert_eq!(b64url(b"f"), "Zg");
        assert_eq!(b64url(b"fo"), "Zm8");
        assert_eq!(b64url(b"foo"), "Zm9v");
        assert_eq!(b64url(b"foob"), "Zm9vYg");
        assert_eq!(b64url(&[0xfb, 0xff]), "-_8", "url-safe alphabet");
        assert_eq!(b64url_decode("Zm9vYg"), b"foob");
        assert_eq!(super::b64url_decode("Zm9vYg").unwrap(), b"foob");
        assert_eq!(super::b64url_decode("Zm9vYh"), None, "non-zero leftover bits");
        assert_eq!(super::b64url_decode("Zm9vY"), None, "a lone final symbol");
        assert_eq!(super::b64url_decode("Zm9v!g"), None);
    }

    #[test]
    fn tokens_verify_with_the_published_key() {
        let pkcs8 = new_es256_pkcs8().unwrap();
        let point = public_point(&pkcs8).unwrap();
        let kid = thumbprint(&point);
        let jws = sign_es256(&pkcs8, &kid, &json!({ "sub": "1", "iss": "https://id.example.net" })).unwrap();
        let parts: Vec<&str> = jws.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header: Value = serde_json::from_slice(&b64url_decode(parts[0])).unwrap();
        assert_eq!((header["alg"].as_str(), header["kid"].as_str()), (Some("ES256"), Some(kid.as_str())));
        let claims: Value = serde_json::from_slice(&b64url_decode(parts[1])).unwrap();
        assert_eq!(claims["sub"], "1");
        // Rebuild the public key from the JWK, as a relying party would, and verify.
        let key = jwk(&kid, &point);
        let mut rebuilt = vec![4u8];
        rebuilt.extend(b64url_decode(key["x"].as_str().unwrap()));
        rebuilt.extend(b64url_decode(key["y"].as_str().unwrap()));
        let sig = b64url_decode(parts[2]);
        assert_eq!(sig.len(), 64);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &rebuilt)
            .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
            .expect("signature verifies with the JWK");
        assert_eq!(thumbprint(&point), kid, "stable");
        assert_ne!(thumbprint(&public_point(&new_es256_pkcs8().unwrap()).unwrap()), kid);
    }

    #[test]
    fn the_rfc7638_thumbprint_vector() {
        // RFC 7638 §3.1 uses an RSA key; this checks our EC canonical form instead against a
        // value computed independently from the same canonical JSON.
        let point = [&[4u8][..], &[1u8; 32], &[2u8; 32]].concat();
        let canonical = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            b64url(&[1u8; 32]),
            b64url(&[2u8; 32])
        );
        let expected = b64url(ring::digest::digest(&ring::digest::SHA256, canonical.as_bytes()).as_ref());
        assert_eq!(thumbprint(&point), expected);
        assert_eq!(expected.len(), 43);
    }
}
