//! Account seeds without a mnemonic, as `generate --account-seeds-file` reads them from a pipe: for a machine that must not
//! have the mnemonic.
//!
//! ```text
//! pqkeygen account seeds 1
//! chain 560048
//! 7 <64 hex digits>
//! 8 <64 hex digits>
//! ```
//!
//! One line per key: its index and its ERC-8517 account seed. The indices rise. Every line ends with a newline, so a pipe
//! that breaks inside a line is noticed.

use std::io::Read;

use zeroize::{Zeroize, Zeroizing};

use crate::derive::Path;

const HEAD: &str = "pqkeygen account seeds 1";
/// The most keys of one file.
pub const MAX_KEYS: usize = 1000;
/// The most bytes: every line has at most 10 digits, a space, 64 digits and a newline.
const MAX_BYTES: usize = 64 + MAX_KEYS * 76;

pub type AccountSeed = Zeroizing<[u8; 32]>;

/// The account seeds of some validator keys of one chain.
pub struct AccountSeeds {
    chain_id: u32,
    keys: Vec<(u32, AccountSeed)>,
}

/// Decodes 64 hex digits in place, so that no copy is left behind.
fn seed(hex: &[u8]) -> Option<AccountSeed> {
    let digit = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut out = Zeroizing::new([0u8; 32]);
    if hex.len() != 64 {
        return None;
    }
    for (o, pair) in out.iter_mut().zip(hex.as_chunks::<2>().0) {
        *o = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

impl AccountSeeds {
    /// `keys` need rising indices.
    pub fn new(chain_id: u32, keys: Vec<(u32, AccountSeed)>) -> Result<Self, String> {
        if keys.is_empty() || keys.len() > MAX_KEYS {
            return Err(format!("account seeds: {} keys, want 1 to {MAX_KEYS}", keys.len()));
        }
        for (index, _) in &keys {
            Path::validator(chain_id, *index).map_err(|e| format!("account seeds: {e}"))?;
        }
        if !keys.is_sorted_by(|a, b| a.0 < b.0) {
            return Err("account seeds: the indices do not rise".into());
        }
        Ok(Self { chain_id, keys })
    }

    pub fn chain_id(&self) -> u32 {
        self.chain_id
    }

    pub fn keys(&self) -> &[(u32, AccountSeed)] {
        &self.keys
    }

    /// Parses the text. No error shows a part of it.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let text = bytes.strip_suffix(b"\n").ok_or("account seeds: the last line is cut")?;
        let mut lines = text.split(|b| *b == b'\n');
        if lines.next() != Some(HEAD.as_bytes()) {
            return Err(format!("account seeds: the first line is not {HEAD:?}"));
        }
        // Only the plain form of a number: no sign and no zero before it.
        let number = |b: &[u8]| {
            let s = std::str::from_utf8(b).ok()?;
            s.parse::<u32>().ok().filter(|n| n.to_string() == s)
        };
        let chain = lines.next().and_then(|l| l.strip_prefix(b"chain ")).and_then(number);
        let chain_id = chain.ok_or("account seeds: the second line has no chain id")?;
        let mut keys = Vec::with_capacity(MAX_KEYS.min(bytes.len() / 66));
        for (i, line) in lines.enumerate() {
            if i == MAX_KEYS {
                return Err(format!("account seeds: more than {MAX_KEYS} keys"));
            }
            let at = line.iter().position(|b| *b == b' ').unwrap_or(0);
            let key = number(&line[..at]).zip(line.get(at + 1..).and_then(seed));
            keys.push(key.ok_or_else(|| format!("account seeds: key {} is not an index and 64 hex digits", i + 1))?);
        }
        Self::new(chain_id, keys)
    }

    /// Reads and parses all of `from`, for example a pipe.
    pub fn read(from: impl Read) -> Result<Self, String> {
        // The room for all of it: a buffer that grows leaves copies.
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_BYTES + 1));
        from.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes).map_err(|e| format!("account seeds: {e}"))?;
        if bytes.len() > MAX_BYTES {
            return Err(format!("account seeds: more than {MAX_BYTES} bytes"));
        }
        Self::parse(&bytes)
    }

    pub fn to_text(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(MAX_BYTES));
        out.extend_from_slice(format!("{HEAD}\nchain {}\n", self.chain_id).as_bytes());
        for (index, seed) in &self.keys {
            out.extend_from_slice(format!("{index} ").as_bytes());
            for b in seed.iter() {
                let mut pair = [b >> 4, b & 15].map(|d| b"0123456789abcdef"[usize::from(d)]);
                out.extend_from_slice(&pair);
                pair.zeroize();
            }
            out.push(b'\n');
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn two() -> AccountSeeds {
        AccountSeeds::new(560048, vec![(7, Zeroizing::new([0xab; 32])), (4_000, Zeroizing::new([1; 32]))]).unwrap()
    }

    #[test]
    fn text_and_back() {
        let text = two().to_text();
        assert!(text.starts_with(b"pqkeygen account seeds 1\nchain 560048\n7 abab"));
        let back = AccountSeeds::read(&text[..]).unwrap();
        assert_eq!((back.chain_id(), back.keys()), (560048, two().keys()));
    }

    #[test]
    fn a_damaged_text_is_refused_and_not_shown() {
        let text = String::from_utf8(two().to_text().to_vec()).unwrap();
        // Every cut: a pipe can break anywhere.
        for n in 0..text.len() {
            let whole_lines = n == text.find("4000").unwrap();
            assert_eq!(AccountSeeds::parse(&text.as_bytes()[..n]).is_ok(), whole_lines, "cut at {n}");
        }
        for (from, to) in [
            ("seeds 1", "seeds 2"),
            ("chain 560048", "chain 0"),
            ("chain 560048", "chain +560048"),
            ("\n7 ", "\n07 "),
            ("\n7 ", "\n4000 "),
            ("\n7 ", "\n4001 "),
            ("\n7 ", "\n2147483648 "),
            ("\n7 ", "\n7  "),
            ("7 ab", "7 zz"),
            ("7 ab", "7 a"),
            ("\n4000", "\r\n4000"),
        ] {
            let bad = text.replacen(from, to, 1);
            assert_ne!(bad, text, "{from}");
            let e = AccountSeeds::parse(bad.as_bytes()).err().unwrap_or_else(|| panic!("{from:?} to {to:?}"));
            assert!(!e.contains("abab"), "{e}");
        }
        let line = |i: usize| format!("{i} {}\n", "00".repeat(32));
        let many = |n: usize| format!("{HEAD}\nchain 5\n{}", (0..n).map(line).collect::<String>());
        assert_eq!(AccountSeeds::read(many(MAX_KEYS).as_bytes()).unwrap().keys().len(), MAX_KEYS);
        assert!(AccountSeeds::read(many(MAX_KEYS + 1).as_bytes()).is_err());
        assert!(AccountSeeds::read(std::io::repeat(b'1')).is_err());
    }
}
