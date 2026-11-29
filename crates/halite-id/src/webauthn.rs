//! WebAuthn (passkeys and security keys) verification on ring: registration with
//! `attestation: "none"` and sign-in assertions, for ES256 (P-256) and EdDSA (Ed25519)
//! keys. What's checked (WebAuthn Level 2, §7.1 and §7.2):
//!
//! - client data: the right `type`, our challenge, our origin, not cross-origin;
//! - authenticator data: the SHA-256 of our RP ID, user presence, user verification when
//!   required, and on registration attested credential data with a supported COSE key;
//! - assertions: the signature over `authenticatorData ‖ SHA-256(clientDataJSON)` with the
//!   stored key, and a sign counter that only goes up (when the authenticator keeps one).
//!
//! Attestation statements aren't evaluated (we ask for none): a passkey proves possession,
//! not which make of authenticator holds it.

use ring::digest::{SHA256, digest};
use ring::signature::{ECDSA_P256_SHA256_ASN1, ED25519, UnparsedPublicKey};
use serde::Deserialize;

use crate::cbor::{self, Value};

/// COSE algorithm: ECDSA with P-256 and SHA-256.
pub const ES256: i64 = -7;
/// COSE algorithm: EdDSA (Ed25519).
pub const EDDSA: i64 = -8;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;

/// What's expected of a ceremony.
#[derive(Debug, Clone, Copy)]
pub struct Expect<'a> {
    /// The relying party ID (Halite ID's host name).
    pub rp_id: &'a str,
    /// The exact origin (`https://host`).
    pub origin: &'a str,
    /// The challenge we issued.
    pub challenge: &'a [u8],
    /// Whether user verification (PIN, biometrics) is required.
    pub require_uv: bool,
}

/// A credential to store after registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCredential {
    /// The authenticator's credential ID.
    pub credential_id: Vec<u8>,
    /// [`ES256`] or [`EDDSA`].
    pub alg: i64,
    /// The public key: an uncompressed P-256 point (65 bytes) or an Ed25519 key (32).
    pub public_key: Vec<u8>,
    /// The initial signature counter.
    pub sign_count: u32,
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default, rename = "crossOrigin")]
    cross_origin: bool,
}

fn check_client_data(json: &[u8], kind: &str, expect: &Expect<'_>) -> Result<(), String> {
    let cd: ClientData =
        serde_json::from_slice(json).map_err(|_| "client data isn't valid JSON".to_owned())?;
    if cd.kind != kind {
        return Err(format!("client data type is {:?}, expected {kind}", cd.kind));
    }
    if crate::jose::b64url_decode(&cd.challenge).as_deref() != Some(expect.challenge) {
        return Err("the challenge doesn't match".into());
    }
    if cd.origin != expect.origin {
        return Err(format!("origin {:?} isn't {}", cd.origin, expect.origin));
    }
    if cd.cross_origin {
        return Err("cross-origin ceremonies aren't allowed".into());
    }
    Ok(())
}

/// Checks the RP ID hash and flags; returns (flags, sign counter).
fn check_auth_data(auth: &[u8], expect: &Expect<'_>) -> Result<(u8, u32), String> {
    if auth.len() < 37 {
        return Err("authenticator data is too short".into());
    }
    if auth[..32] != *digest(&SHA256, expect.rp_id.as_bytes()).as_ref() {
        return Err("the credential belongs to another site (RP ID hash)".into());
    }
    let flags = auth[32];
    if flags & FLAG_UP == 0 {
        return Err("the authenticator didn't confirm user presence".into());
    }
    if expect.require_uv && flags & FLAG_UV == 0 {
        return Err("the authenticator didn't verify the user (PIN or biometrics)".into());
    }
    let count = u32::from_be_bytes([auth[33], auth[34], auth[35], auth[36]]);
    Ok((flags, count))
}

fn bytes(v: Option<&Value>) -> Option<&[u8]> {
    match v {
        Some(Value::Bytes(b)) => Some(b),
        _ => None,
    }
}

/// The algorithm and raw public key of a COSE key we support.
fn cose_key(key: &Value) -> Result<(i64, Vec<u8>), String> {
    match (key.get_int(1), key.get_int(3)) {
        (Some(Value::Int(2)), Some(Value::Int(-7))) => {
            if key.get_int(-1) != Some(&Value::Int(1)) {
                return Err("only the P-256 curve is supported for ES256".into());
            }
            let (Some(x), Some(y)) = (bytes(key.get_int(-2)), bytes(key.get_int(-3))) else {
                return Err("the EC2 key lacks coordinates".into());
            };
            if x.len() != 32 || y.len() != 32 {
                return Err("bad P-256 coordinates".into());
            }
            Ok((ES256, [&[4u8][..], x, y].concat()))
        }
        (Some(Value::Int(1)), Some(Value::Int(-8))) => {
            if key.get_int(-1) != Some(&Value::Int(6)) {
                return Err("only Ed25519 is supported for EdDSA".into());
            }
            match bytes(key.get_int(-2)) {
                Some(x) if x.len() == 32 => Ok((EDDSA, x.to_vec())),
                _ => Err("bad Ed25519 key".into()),
            }
        }
        _ => Err("unsupported key type (supported: ES256 on P-256, EdDSA on Ed25519)".into()),
    }
}

/// Verifies a registration (`navigator.credentials.create`) response.
///
/// # Errors
/// What's wrong, in words a log or page can show.
pub fn verify_registration(
    expect: &Expect<'_>,
    client_data_json: &[u8],
    attestation_object: &[u8],
) -> Result<NewCredential, String> {
    check_client_data(client_data_json, "webauthn.create", expect)?;
    let (att, _) = cbor::decode(attestation_object).map_err(|e| format!("attestation object: {e}"))?;
    match att.get_text("fmt") {
        Some(Value::Text(f)) if f == "none" => {}
        _ => return Err("only attestation \"none\" is accepted".into()),
    }
    let auth = bytes(att.get_text("authData")).ok_or("the attestation object has no authenticator data")?;
    let (flags, sign_count) = check_auth_data(auth, expect)?;
    if flags & FLAG_AT == 0 {
        return Err("no attested credential data".into());
    }
    let rest = &auth[37..];
    if rest.len() < 18 {
        return Err("attested credential data is too short".into());
    }
    let id_len = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
    if id_len == 0 || id_len > 1023 || rest.len() < 18 + id_len {
        return Err("bad credential ID length".into());
    }
    let credential_id = rest[18..18 + id_len].to_vec();
    let (key, _) = cbor::decode(&rest[18 + id_len..]).map_err(|e| format!("credential public key: {e}"))?;
    let (alg, public_key) = cose_key(&key)?;
    Ok(NewCredential { credential_id, alg, public_key, sign_count })
}

/// Verifies a sign-in (`navigator.credentials.get`) response against a stored credential;
/// returns the new signature counter to store.
///
/// # Errors
/// What's wrong.
pub fn verify_assertion(
    expect: &Expect<'_>,
    alg: i64,
    public_key: &[u8],
    stored_count: u32,
    client_data_json: &[u8],
    authenticator_data: &[u8],
    signature: &[u8],
) -> Result<u32, String> {
    check_client_data(client_data_json, "webauthn.get", expect)?;
    let (_, count) = check_auth_data(authenticator_data, expect)?;
    let mut signed = authenticator_data.to_vec();
    signed.extend_from_slice(digest(&SHA256, client_data_json).as_ref());
    let verified = match alg {
        ES256 => UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public_key).verify(&signed, signature),
        EDDSA => UnparsedPublicKey::new(&ED25519, public_key).verify(&signed, signature),
        _ => return Err("unsupported algorithm".into()),
    };
    verified.map_err(|_| "the signature doesn't verify".to_owned())?;
    // Counters only go up; equal or lower means the key may have been cloned. Both zero
    // means the authenticator doesn't keep one (most passkeys).
    if (count != 0 || stored_count != 0) && count <= stored_count {
        return Err("the authenticator's signature counter went backwards (cloned key?)".into());
    }
    Ok(count)
}

#[cfg(test)]
pub(crate) mod test_authenticator {
    //! A software authenticator for tests: makes registration and assertion responses the
    //! way a real one would.

    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    use super::*;

    fn cbor_head(major: u8, n: usize, out: &mut Vec<u8>) {
        let n = u64::try_from(n).unwrap();
        match n {
            0..=23 => out.push((major << 5) | u8::try_from(n).unwrap()),
            24..=255 => out.extend([(major << 5) | 0x18, u8::try_from(n).unwrap()]),
            _ => {
                out.push((major << 5) | 0x19);
                out.extend(u16::try_from(n).unwrap().to_be_bytes());
            }
        }
    }

    fn cbor_int(v: i64, out: &mut Vec<u8>) {
        if v >= 0 {
            cbor_head(0, usize::try_from(v).unwrap(), out);
        } else {
            cbor_head(1, usize::try_from(-1 - v).unwrap(), out);
        }
    }

    fn cbor_bytes(b: &[u8], out: &mut Vec<u8>) {
        cbor_head(2, b.len(), out);
        out.extend_from_slice(b);
    }

    fn cbor_text(t: &str, out: &mut Vec<u8>) {
        cbor_head(3, t.len(), out);
        out.extend_from_slice(t.as_bytes());
    }

    /// A P-256 authenticator.
    pub struct Authenticator {
        pub key: EcdsaKeyPair,
        pub credential_id: Vec<u8>,
        pub counter: u32,
        pub uv: bool,
    }

    impl Authenticator {
        pub fn new(counter: u32) -> Self {
            let rng = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            let key =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
            Self { key, credential_id: vec![7; 16], counter, uv: true }
        }

        pub fn client_data(kind: &str, challenge: &[u8], origin: &str) -> Vec<u8> {
            serde_json::json!({ "type": kind, "challenge": crate::jose::b64url(challenge), "origin": origin })
                .to_string()
                .into_bytes()
        }

        fn auth_data(&self, rp_id: &str, attested: bool) -> Vec<u8> {
            let mut a = digest(&SHA256, rp_id.as_bytes()).as_ref().to_vec();
            let flags = FLAG_UP | if self.uv { FLAG_UV } else { 0 } | if attested { FLAG_AT } else { 0 };
            a.push(flags);
            a.extend(self.counter.to_be_bytes());
            if attested {
                a.extend([0u8; 16]);
                a.extend(u16::try_from(self.credential_id.len()).unwrap().to_be_bytes());
                a.extend(&self.credential_id);
                let point = self.key.public_key().as_ref();
                let mut cose = Vec::new();
                cbor_head(5, 5, &mut cose);
                cbor_int(1, &mut cose);
                cbor_int(2, &mut cose);
                cbor_int(3, &mut cose);
                cbor_int(-7, &mut cose);
                cbor_int(-1, &mut cose);
                cbor_int(1, &mut cose);
                cbor_int(-2, &mut cose);
                cbor_bytes(&point[1..33], &mut cose);
                cbor_int(-3, &mut cose);
                cbor_bytes(&point[33..], &mut cose);
                a.extend(cose);
            }
            a
        }

        /// (clientDataJSON, attestationObject).
        pub fn register(&self, rp_id: &str, origin: &str, challenge: &[u8]) -> (Vec<u8>, Vec<u8>) {
            let mut att = Vec::new();
            cbor_head(5, 3, &mut att);
            cbor_text("fmt", &mut att);
            cbor_text("none", &mut att);
            cbor_text("attStmt", &mut att);
            cbor_head(5, 0, &mut att);
            cbor_text("authData", &mut att);
            cbor_bytes(&self.auth_data(rp_id, true), &mut att);
            (Self::client_data("webauthn.create", challenge, origin), att)
        }

        /// (clientDataJSON, authenticatorData, signature).
        pub fn assert(&mut self, rp_id: &str, origin: &str, challenge: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
            if self.counter > 0 {
                self.counter += 1;
            }
            let cd = Self::client_data("webauthn.get", challenge, origin);
            let auth = self.auth_data(rp_id, false);
            let mut signed = auth.clone();
            signed.extend_from_slice(digest(&SHA256, &cd).as_ref());
            let sig = self.key.sign(&SystemRandom::new(), &signed).unwrap().as_ref().to_vec();
            (cd, auth, sig)
        }
    }
}

#[cfg(test)]
mod tests {
    use ring::signature::KeyPair as _;

    use super::test_authenticator::Authenticator;
    use super::*;

    const RP: &str = "id.example.net";
    const ORIGIN: &str = "https://id.example.net";

    fn expect(challenge: &[u8]) -> Expect<'_> {
        Expect { rp_id: RP, origin: ORIGIN, challenge, require_uv: true }
    }

    #[test]
    fn a_registered_key_signs_in_and_counters_must_rise() {
        let mut a = Authenticator::new(5);
        let (cd, att) = a.register(RP, ORIGIN, b"register-challenge");
        let cred = verify_registration(&expect(b"register-challenge"), &cd, &att).unwrap();
        assert_eq!(
            (cred.alg, cred.public_key.len(), cred.credential_id.clone(), cred.sign_count),
            (ES256, 65, vec![7; 16], 5)
        );

        let (cd, auth, sig) = a.assert(RP, ORIGIN, b"sign-in-challenge");
        let count = verify_assertion(
            &expect(b"sign-in-challenge"),
            cred.alg,
            &cred.public_key,
            cred.sign_count,
            &cd,
            &auth,
            &sig,
        )
        .unwrap();
        assert_eq!(count, 6);
        let replay = verify_assertion(
            &expect(b"sign-in-challenge"),
            cred.alg,
            &cred.public_key,
            count,
            &cd,
            &auth,
            &sig,
        );
        assert!(replay.unwrap_err().contains("counter went backwards"), "a replayed assertion is refused");
    }

    #[test]
    fn wrong_origin_challenge_site_type_or_signature_are_refused() {
        let mut a = Authenticator::new(0);
        let (cd, att) = a.register(RP, ORIGIN, b"c1");
        let cred = verify_registration(&expect(b"c1"), &cd, &att).unwrap();
        assert!(verify_registration(&expect(b"other"), &cd, &att).unwrap_err().contains("challenge"));
        let (cd_evil, att_evil) = a.register(RP, "https://evil.example", b"c1");
        assert!(verify_registration(&expect(b"c1"), &cd_evil, &att_evil).unwrap_err().contains("origin"));
        let (cd_site, att_site) = a.register("evil.example", ORIGIN, b"c1");
        assert!(
            verify_registration(&expect(b"c1"), &cd_site, &att_site).unwrap_err().contains("another site")
        );

        let (cd, auth, mut sig) = a.assert(RP, ORIGIN, b"c2");
        assert!(
            verify_registration(&expect(b"c2"), &cd, &auth).is_err(),
            "a get response isn't a registration"
        );
        let last = sig.len() - 1;
        sig[last] ^= 1;
        assert!(
            verify_assertion(&expect(b"c2"), cred.alg, &cred.public_key, 0, &cd, &auth, &sig)
                .unwrap_err()
                .contains("signature")
        );
        let other = Authenticator::new(0);
        let (cd2, auth2, sig2) = a.assert(RP, ORIGIN, b"c3");
        let other_key = other.key.public_key().as_ref().to_vec();
        assert!(
            verify_assertion(&expect(b"c3"), ES256, &other_key, 0, &cd2, &auth2, &sig2).is_err(),
            "another key's signature"
        );
        let ok = verify_assertion(&expect(b"c3"), cred.alg, &cred.public_key, 0, &cd2, &auth2, &sig2);
        assert_eq!(ok, Ok(0), "authenticators without a counter (0) are fine");
    }

    #[test]
    fn user_verification_is_enforced_when_required() {
        let mut a = Authenticator::new(0);
        a.uv = false;
        let (cd, att) = a.register(RP, ORIGIN, b"c");
        assert!(verify_registration(&expect(b"c"), &cd, &att).unwrap_err().contains("verify the user"));
        let lenient = Expect { require_uv: false, ..expect(b"c") };
        assert!(verify_registration(&lenient, &cd, &att).is_ok());
    }
}

#[cfg(test)]
mod ed25519_tests {
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair as _};

    use super::*;

    #[test]
    fn ed25519_keys_parse_and_verify() {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let x = pair.public_key().as_ref().to_vec();
        let key = Value::Map(vec![
            (Value::Int(1), Value::Int(1)),
            (Value::Int(3), Value::Int(-8)),
            (Value::Int(-1), Value::Int(6)),
            (Value::Int(-2), Value::Bytes(x.clone())),
        ]);
        assert_eq!(cose_key(&key).unwrap(), (EDDSA, x.clone()));
        let wrong_curve = Value::Map(vec![
            (Value::Int(1), Value::Int(1)),
            (Value::Int(3), Value::Int(-8)),
            (Value::Int(-1), Value::Int(5)),
            (Value::Int(-2), Value::Bytes(x.clone())),
        ]);
        assert!(cose_key(&wrong_curve).is_err());
        let rs256 = Value::Map(vec![(Value::Int(1), Value::Int(3)), (Value::Int(3), Value::Int(-257))]);
        assert!(cose_key(&rs256).unwrap_err().contains("unsupported"), "RSA isn't supported");

        let expect = Expect {
            rp_id: "id.example.net",
            origin: "https://id.example.net",
            challenge: b"c",
            require_uv: false,
        };
        let cd = serde_json::json!({ "type": "webauthn.get", "challenge": crate::jose::b64url(b"c"), "origin": "https://id.example.net" }).to_string().into_bytes();
        let mut auth = digest(&SHA256, b"id.example.net").as_ref().to_vec();
        auth.extend([FLAG_UP, 0, 0, 0, 0]);
        let mut signed = auth.clone();
        signed.extend_from_slice(digest(&SHA256, &cd).as_ref());
        let sig = pair.sign(&signed).as_ref().to_vec();
        assert_eq!(verify_assertion(&expect, EDDSA, &x, 0, &cd, &auth, &sig), Ok(0));
    }
}
