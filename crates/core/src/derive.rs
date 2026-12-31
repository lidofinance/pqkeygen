//! ERC-8517: the post-quantum seeds of a validator from a BIP-39 mnemonic.
//!
//! `m / 5326 / 3600 / chain_id / role / account / generation`, hardened HMAC-SHA512 (SLIP-0010 with the domain
//! "Ethereum PQ seed"), then `HKDF-Expand(SHA-256, account_seed, info, 32)` for the leanXMSS and VRF seeds.

use std::fmt;

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

pub const MASTER_KEY_DOMAIN: &[u8] = b"Ethereum PQ seed";
pub const PQ_PURPOSE: u32 = 5326;
pub const COIN_TYPE: u32 = 3600;
pub const HARDENED_OFFSET: u32 = 1 << 31;
pub const XMSS_SEED_INFO: &[u8] = b"leanXMSS key";
pub const VRF_SEED_INFO: &[u8] = b"VRF key";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("seed must be 16 to 64 bytes, got {0}")]
    SeedLength(usize),
    #[error("{0} must be below 2^31, got {1}")]
    Index(&'static str, u64),
    #[error("chain id must be at least 1")]
    ChainId,
    #[error("mnemonic: {0}")]
    Mnemonic(String),
}

/// The account's role: ERC-8517 `ROLE_VALIDATOR` (0) or `ROLE_BUILDER` (1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Validator = 0,
    Builder = 1,
}

/// `m / 5326 / 3600 / chain_id / role / account / generation`. The text always has the generation, also 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Path {
    pub chain_id: u32,
    pub role: Role,
    pub account: u32,
    /// The number of times that the account has got new keys. pqkeygen makes generation 0.
    pub generation: u32,
}

impl Path {
    /// The highest account index: ERC-8517 indices are hardened.
    pub const MAX_INDEX: u32 = HARDENED_OFFSET - 1;

    /// Refuses `chain_id` outside `[1, 2^31)`, and `account` and `generation` outside `[0, 2^31)`; never reduces them.
    pub fn new(chain_id: u32, role: Role, account: u32, generation: u32) -> Result<Self, Error> {
        if chain_id == 0 {
            return Err(Error::ChainId);
        }
        if chain_id >= HARDENED_OFFSET {
            return Err(Error::Index("chain id", chain_id.into()));
        }
        if account >= HARDENED_OFFSET {
            return Err(Error::Index("account", account.into()));
        }
        if generation >= HARDENED_OFFSET {
            return Err(Error::Index("generation", generation.into()));
        }
        Ok(Self { chain_id, role, account, generation })
    }

    /// The first keys of a validator: generation 0, ERC-8517's default for a new account.
    pub fn validator(chain_id: u32, account: u32) -> Result<Self, Error> {
        Self::new(chain_id, Role::Validator, account, 0)
    }

    /// The path that `text` is, written as [`Path`] writes it.
    pub fn parse(text: &str) -> Option<Self> {
        let mut levels = text.rsplit('/').map(|l| l.parse().ok());
        let mut next = || levels.next().flatten();
        let (generation, account, role, chain_id) = (next()?, next()?, next()?, next()?);
        let role = match role {
            0 => Role::Validator,
            1 => Role::Builder,
            _ => return None,
        };
        Self::new(chain_id, role, account, generation).ok().filter(|p| p.to_string() == text)
    }

    /// Whether `text` is a path from before ethereum/ERCs PR 2454, which has no generation.
    pub fn is_old_form(text: &str) -> bool {
        Self::parse(&format!("{text}/0")).is_some()
    }
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { chain_id, role, account, generation } = *self;
        write!(f, "m/{PQ_PURPOSE}/{COIN_TYPE}/{chain_id}/{}/{account}/{generation}", role as u32)
    }
}

/// A BIP-39 word list. [`MnemonicLanguage::name`] is the list's file name in the BIP-39 repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MnemonicLanguage {
    English,
    ChineseSimplified,
    ChineseTraditional,
    Czech,
    French,
    Italian,
    Japanese,
    Korean,
    Portuguese,
    Spanish,
}

impl MnemonicLanguage {
    /// The ten word lists of BIP-39, in the order of its `bip-0039-wordlists.md`, English first.
    pub const ALL: [Self; 10] = [
        Self::English,
        Self::ChineseSimplified,
        Self::ChineseTraditional,
        Self::Czech,
        Self::French,
        Self::Italian,
        Self::Japanese,
        Self::Korean,
        Self::Portuguese,
        Self::Spanish,
    ];

    /// `english`, `chinese_simplified`, ...: the file name of the list in the BIP-39 repository.
    pub fn name(self) -> &'static str {
        match self {
            Self::English => "english",
            Self::ChineseSimplified => "chinese_simplified",
            Self::ChineseTraditional => "chinese_traditional",
            Self::Czech => "czech",
            Self::French => "french",
            Self::Italian => "italian",
            Self::Japanese => "japanese",
            Self::Korean => "korean",
            Self::Portuguese => "portuguese",
            Self::Spanish => "spanish",
        }
    }

    /// The list's 2048 words, in BIP-39 order.
    pub fn word_list(self) -> &'static [&'static str; 2048] {
        self.bip39().word_list()
    }

    fn bip39(self) -> bip39::Language {
        use bip39::Language as B;
        match self {
            Self::English => B::English,
            Self::ChineseSimplified => B::SimplifiedChinese,
            Self::ChineseTraditional => B::TraditionalChinese,
            Self::Czech => B::Czech,
            Self::French => B::French,
            Self::Italian => B::Italian,
            Self::Japanese => B::Japanese,
            Self::Korean => B::Korean,
            Self::Portuguese => B::Portuguese,
            Self::Spanish => B::Spanish,
        }
    }
}

impl fmt::Display for MnemonicLanguage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl std::str::FromStr for MnemonicLanguage {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|l| l.name() == s)
            .ok_or_else(|| format!("{s:?} is not one of: {}", names(&Self::ALL)))
    }
}

fn names(langs: &[MnemonicLanguage]) -> String {
    langs.iter().map(|l| l.name()).collect::<Vec<_>>().join(", ")
}

/// A BIP-39 mnemonic with a valid checksum, NFKD-normalized, and the word list it is in. The phrase is wiped on
/// drop and never printed.
pub struct Mnemonic {
    phrase: Zeroizing<String>,
    languages: Vec<MnemonicLanguage>,
}

impl fmt::Debug for Mnemonic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mnemonic").field("languages", &self.languages).finish_non_exhaustive()
    }
}

/// The result of checking the words against one list.
enum Check {
    Valid,
    /// The 0-based position of the first word not in the list.
    UnknownWord(usize),
    BadChecksum,
}

/// BIP-39's checksum over `words` in `language`: the first `n / 3` bits of SHA-256 over the entropy bits. The
/// word bits and the hash are wiped.
fn check(language: MnemonicLanguage, words: &[&str]) -> Check {
    let list = language.bip39();
    let mut bits = Zeroizing::new([0u8; 33]);
    for (i, word) in words.iter().enumerate() {
        let Some(index) = list.find_word(word) else { return Check::UnknownWord(i) };
        for j in 0..11 {
            if index >> (10 - j) & 1 == 1 {
                let bit = i * 11 + j;
                bits[bit / 8] |= 0x80 >> (bit % 8);
            }
        }
    }
    let entropy_bytes = words.len() * 4 / 3;
    let checksum_bits = words.len() / 3;
    let mut hash: [u8; 32] = Sha256::digest(&bits[..entropy_bytes]).into();
    let mask = 0xffu8 << (8 - checksum_bits);
    let ok = (bits[entropy_bytes] ^ hash[0]) & mask == 0;
    hash.zeroize();
    if ok { Check::Valid } else { Check::BadChecksum }
}

impl Mnemonic {
    /// Parses `mnemonic` in `language`, or in the one BIP-39 list where its words and checksum are valid.
    ///
    /// The mnemonic is NFKD-normalized first, then must be 12, 15, 18, 21 or 24 words with a valid checksum,
    /// separated by one space, with nothing before or after. NFKD maps the ideographic space U+3000, which
    /// Japanese mnemonics use, to U+0020, so U+3000 and ASCII spaces both work, also mixed. BIP-39 hashes the
    /// normalized string as it is, so a double space or a tab gives another seed; this refuses such input instead
    /// of silently re-joining the words. The caller strips one trailing newline from a line it read.
    ///
    /// Without `language`, a mnemonic valid in more than one list keeps every one of them as a candidate. The
    /// seed is the same in each, since BIP-39 hashes the string, so the candidates only matter for the manifest.
    pub fn parse(mnemonic: &str, language: Option<MnemonicLanguage>) -> Result<Self, Error> {
        let phrase = Zeroizing::new(mnemonic.nfkd().collect::<String>());
        let words: Vec<&str> = phrase.split(' ').collect();
        if words.iter().any(|w| w.is_empty() || w.chars().any(char::is_whitespace)) {
            return Err(Error::Mnemonic(
                "words must be separated by single spaces, with no space before or after".into(),
            ));
        }
        if ![12, 15, 18, 21, 24].contains(&words.len()) {
            return Err(Error::Mnemonic(format!("{} words; BIP-39 mnemonics have 12, 15, 18, 21 or 24", words.len())));
        }
        let candidates = match language {
            Some(l) => vec![l],
            None => MnemonicLanguage::ALL.to_vec(),
        };
        let (mut valid, mut bad_checksum, mut furthest) = (Vec::new(), Vec::new(), 0);
        for l in candidates {
            match check(l, &words) {
                Check::Valid => valid.push(l),
                Check::BadChecksum => bad_checksum.push(l),
                Check::UnknownWord(i) => furthest = furthest.max(i),
            }
        }
        drop(words);
        match (valid.as_slice(), language) {
            ([_, ..], _) => Ok(Self { phrase, languages: valid }),
            ([], _) if !bad_checksum.is_empty() => Err(Error::Mnemonic(format!(
                "bad checksum: every word is in the {} word list, but a word is wrong or out of place",
                names(&bad_checksum)
            ))),
            ([], Some(l)) => Err(Error::Mnemonic(format!("word {} is not in the {l} word list", furthest + 1))),
            ([], None) => Err(Error::Mnemonic(format!(
                "word {} is in no BIP-39 word list that has the words before it",
                furthest + 1
            ))),
        }
    }

    /// The word lists where the words and checksum are valid, in [`MnemonicLanguage::ALL`] order: one, or
    /// several for a mnemonic valid in more than one list and parsed without a language.
    pub fn languages(&self) -> &[MnemonicLanguage] {
        &self.languages
    }

    /// The 64-byte BIP-39 seed: PBKDF2 over the normalized mnemonic, with `passphrase` NFKD-normalized.
    pub fn to_seed(&self, passphrase: &str) -> Zeroizing<[u8; 64]> {
        let passphrase = Zeroizing::new(passphrase.nfkd().collect::<String>());
        bip39_seed(self.phrase.as_bytes(), passphrase.as_bytes())
    }
}

/// The 24-word English mnemonic of 32 bytes of entropy (BIP-39: the entropy bits, then the first 8 bits of its
/// SHA-256, in 11-bit word indices). The entropy bits are wiped.
pub fn english_mnemonic(entropy: &[u8; 32]) -> Zeroizing<String> {
    let mut bits = Zeroizing::new([0u8; 33]);
    bits[..32].copy_from_slice(entropy);
    let mut hash: [u8; 32] = Sha256::digest(entropy).into();
    bits[32] = hash[0];
    hash.zeroize();
    let list = MnemonicLanguage::English.word_list();
    let mut out = Zeroizing::new(String::with_capacity(24 * 9));
    for i in 0..24 {
        let mut index = 0usize;
        for j in 0..11 {
            let bit = i * 11 + j;
            index = index << 1 | usize::from(bits[bit / 8] >> (7 - bit % 8) & 1);
        }
        if i > 0 {
            out.push(' ');
        }
        out.push_str(list[index]);
    }
    out
}

/// The 64-byte BIP-39 seed of `mnemonic` and `passphrase`: [`Mnemonic::parse`] with the language detected, then
/// [`Mnemonic::to_seed`].
pub fn mnemonic_to_seed(mnemonic: &str, passphrase: &str) -> Result<Zeroizing<[u8; 64]>, Error> {
    Ok(Mnemonic::parse(mnemonic, None)?.to_seed(passphrase))
}

/// PBKDF2-HMAC-SHA512, 2048 iterations, salt "mnemonic" | passphrase: BIP-39 on already normalized bytes.
fn bip39_seed(mnemonic: &[u8], passphrase: &[u8]) -> Zeroizing<[u8; 64]> {
    let mut salt = Zeroizing::new([b"mnemonic".as_slice(), passphrase].concat());
    let mut seed = Zeroizing::new([0u8; 64]);
    pbkdf2::pbkdf2_hmac::<Sha512>(mnemonic, &salt, 2048, &mut seed[..]);
    salt.zeroize();
    seed
}

/// A tree node: `(key, chain_code)`. Both halves are wiped on drop.
pub type Node = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

fn split(mut i: [u8; 64]) -> Node {
    let node = (Zeroizing::new(i[..32].try_into().unwrap()), Zeroizing::new(i[32..].try_into().unwrap()));
    i.zeroize();
    node
}

fn hmac512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

/// `master(seed)`: HMAC-SHA512 keyed with "Ethereum PQ seed". Refuses a seed outside 16..=64 bytes.
pub fn master(seed: &[u8]) -> Result<Node, Error> {
    if !(16..=64).contains(&seed.len()) {
        return Err(Error::SeedLength(seed.len()));
    }
    Ok(split(hmac512(MASTER_KEY_DOMAIN, &[seed])))
}

/// `child(node, index)`, hardened, for `index < 2^31`.
pub fn child(node: &Node, index: u32) -> Result<Node, Error> {
    if index >= HARDENED_OFFSET {
        return Err(Error::Index("child index", index.into()));
    }
    Ok(split(hmac512(&node.1[..], &[&[0], &node.0[..], &(index + HARDENED_OFFSET).to_be_bytes()])))
}

/// The account seed of one generation: the key of the node at `path`.
pub fn account_seed(seed: &[u8], path: &Path) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut node = master(seed)?;
    for index in [PQ_PURPOSE, COIN_TYPE, path.chain_id, path.role as u32, path.account, path.generation] {
        node = child(&node, index)?;
    }
    Ok(node.0)
}

/// The two key seeds of one account. Wiped on drop.
pub struct KeySeeds {
    pub xmss: Zeroizing<[u8; 32]>,
    pub vrf: Zeroizing<[u8; 32]>,
}

impl KeySeeds {
    pub fn from_account_seed(account_seed: &[u8; 32]) -> Self {
        Self { xmss: hkdf_expand(account_seed, XMSS_SEED_INFO), vrf: hkdf_expand(account_seed, VRF_SEED_INFO) }
    }
}

/// HKDF-Expand with SHA-256, 32 bytes, the account seed as the PRK (no Extract step, as ERC-8517 says).
fn hkdf_expand(prk: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = hkdf::Hkdf::<Sha256>::from_prk(prk).expect("a 32-byte PRK is long enough");
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, &mut out[..]).expect("32 bytes is a valid length");
    out
}
