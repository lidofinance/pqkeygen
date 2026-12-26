//! Hex decoding, which reads every public key, root and hash in the JSON files: only hex digits decode, and
//! encoding the bytes gives the digits back.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqkeygen_core::hex;

fuzz_target!(|s: &str| {
    let digits = s.strip_prefix("0x").unwrap_or(s);
    let want = digits.len().is_multiple_of(2) && digits.bytes().all(|b| b.is_ascii_hexdigit());
    let got = hex::decode(s);
    assert_eq!(got.is_some(), want, "{s:?}");
    if let Some(bytes) = got {
        assert_eq!(hex::encode(&bytes), digits.to_lowercase());
    }
});
