//! Sign-in assertions come from the browser (authenticator data, signature, client
//! data). Verification against a stored key must never panic.
#![no_main]
use halite_id::webauthn::{ES256, EDDSA, Expect, verify_assertion};
use libfuzzer_sys::fuzz_target;

const CHALLENGE: &[u8] = b"fuzz-challenge-0123456789abcdef";

fuzz_target!(|data: &[u8]| {
    let expect = Expect { rp_id: "localhost", origin: "http://localhost:8081", challenge: CHALLENGE, require_uv: true };
    let valid = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"http://localhost:8081"}}"#,
        halite_id::jose::b64url(CHALLENGE)
    );
    let mid = data.len() / 2;
    let (auth, sig) = data.split_at(mid);
    let p256 = [&[4u8][..], &[1u8; 64]].concat();
    let _ = verify_assertion(&expect, ES256, &p256, 0, valid.as_bytes(), auth, sig);
    let _ = verify_assertion(&expect, EDDSA, &[2u8; 32], 7, valid.as_bytes(), auth, sig);
    let _ = verify_assertion(&expect, ES256, &p256, 0, data, auth, sig);
});
