//! Registration responses come from the browser: both the client data and the
//! attestation object (authenticator data, attested credential data, COSE key) are
//! attacker-controlled. Verification must never panic, whatever they hold.
#![no_main]
use halite_id::webauthn::{Expect, verify_registration};
use libfuzzer_sys::fuzz_target;

const CHALLENGE: &[u8] = b"fuzz-challenge-0123456789abcdef";

fuzz_target!(|data: &[u8]| {
    let expect = Expect { rp_id: "localhost", origin: "http://localhost:8081", challenge: CHALLENGE, require_uv: false };
    // Split the input into client data and attestation object at a position it chooses.
    let (split, rest) = match data.split_first() {
        Some((&b, rest)) => (usize::from(b), rest),
        None => return,
    };
    let at = split.min(rest.len());
    let (client_data, attestation) = rest.split_at(at);
    let _ = verify_registration(&expect, client_data, attestation);
    // Also with valid client data, so the attestation object parsing is reached often.
    let valid = format!(
        r#"{{"type":"webauthn.create","challenge":"{}","origin":"http://localhost:8081"}}"#,
        halite_id::jose::b64url(CHALLENGE)
    );
    let _ = verify_registration(&expect, valid.as_bytes(), rest);
});
