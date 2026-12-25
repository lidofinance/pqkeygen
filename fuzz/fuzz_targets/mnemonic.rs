//! Mnemonic input: accepted in exactly the word lists where the bip39 crate accepts it, given single spaces, and
//! naming one of those lists accepts it too.
#![no_main]

use bip39::Language as B;
use libfuzzer_sys::fuzz_target;
use pqkeygen_core::derive::{Mnemonic, MnemonicLanguage as L};
use unicode_normalization::UnicodeNormalization;

const LISTS: [(L, B); 10] = [
    (L::English, B::English),
    (L::ChineseSimplified, B::SimplifiedChinese),
    (L::ChineseTraditional, B::TraditionalChinese),
    (L::Czech, B::Czech),
    (L::French, B::French),
    (L::Italian, B::Italian),
    (L::Japanese, B::Japanese),
    (L::Korean, B::Korean),
    (L::Portuguese, B::Portuguese),
    (L::Spanish, B::Spanish),
];

fuzz_target!(|s: &str| {
    let normalized: String = s.nfkd().collect();
    let single_spaced = normalized.split_whitespace().collect::<Vec<_>>().join(" ") == normalized;
    let want: Vec<L> = LISTS
        .iter()
        .filter(|(_, b)| single_spaced && bip39::Mnemonic::parse_in_normalized(*b, &normalized).is_ok())
        .map(|(l, _)| *l)
        .collect();
    match Mnemonic::parse(s, None) {
        Ok(m) => assert_eq!(m.languages(), want),
        Err(_) => assert!(want.is_empty(), "refused a mnemonic valid in {want:?}"),
    }
    for (l, _) in LISTS {
        assert_eq!(Mnemonic::parse(s, Some(l)).is_ok(), want.contains(&l), "{l}");
    }
});
