//! Logout hints are tokens from the outside: base64url decoding, the header's key ID and
//! ES256 verification must never panic on any input.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    if let Some(bytes) = halite_id::jose::b64url_decode(text) {
        // Canonical encoding round-trips exactly.
        assert_eq!(halite_id::jose::b64url(&bytes), text);
    }
    let _ = halite_id::jose::kid_of(text);
    let point = [&[4u8][..], &[1u8; 64]].concat();
    let _ = halite_id::jose::verify_es256(text, &point);
});
