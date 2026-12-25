//! Lower-case hexadecimal.

pub fn encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `None` unless `s` is an even number of hex digits (either case), with an optional `0x`.
pub fn decode(s: &str) -> Option<Vec<u8>> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

/// [`decode`] into exactly `N` bytes.
pub fn decode_array<const N: usize>(s: &str) -> Option<[u8; N]> {
    decode(s)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_hex_digits_decode() {
        assert_eq!(decode("0x00fFa1"), Some(vec![0, 0xff, 0xa1]));
        assert_eq!(decode(""), Some(vec![]));
        // from_str_radix takes a sign.
        for bad in ["+1", "0x+1", "-1", "1", "0x0", "0x0x", "g0", "é"] {
            assert_eq!(decode(bad), None, "{bad:?}");
        }
    }
}
