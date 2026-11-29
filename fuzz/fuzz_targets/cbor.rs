//! The CBOR reader takes browser-supplied bytes: it must never panic or loop, and a
//! decoded value must not claim to use more bytes than it was given.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok((_, used)) = halite_id::cbor::decode(data) {
        assert!(used <= data.len());
    }
});
