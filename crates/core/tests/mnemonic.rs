//! BIP-39 mnemonics in the ten official word lists: detection, separators, checksums and seeds.
//!
//! Vectors, copied verbatim into `tests/vectors/`:
//! - `trezor-python-mnemonic-vectors.json`: `vectors.json` of trezor/python-mnemonic at commit
//!   b57a5ad77a981e743f4167ab2f7927a55c1e82a8 (MIT). `[entropy, mnemonic, seed, xprv]` per language, passphrase
//!   "TREZOR". Its "russian" and "turkish" lists are not BIP-39 word lists and are skipped.
//! - `bip32jp-test_JP_BIP39.json`: `test_JP_BIP39.json` of bip32JP/bip32JP.github.io at commit
//!   5a43706289c55473c120e552244f6de348d0035b (public domain). Japanese mnemonics joined with U+3000 and a
//!   passphrase that NFKD changes.

use pqkeygen_core::derive::{self, Mnemonic, MnemonicLanguage as L};
use pqkeygen_core::hex;
use unicode_normalization::UnicodeNormalization;

const TREZOR: &str = include_str!("vectors/trezor-python-mnemonic-vectors.json");
const BIP32JP: &str = include_str!("vectors/bip32jp-test_JP_BIP39.json");

/// Valid in both the English and the French list: the 100 words the two share, last word picked so both
/// checksums hold.
const EN_FR: &str = "crucial relief volume brave figure correct panda volume noble orange stable crucial";

fn seed_hex(m: &Mnemonic, passphrase: &str) -> String {
    hex::encode(&m.to_seed(passphrase)[..])
}

#[test]
fn trezor_vectors_every_language() {
    let all: serde_json::Value = serde_json::from_str(TREZOR).unwrap();
    for lang in L::ALL {
        let vectors = all[lang.name()].as_array().unwrap_or_else(|| panic!("{lang}: no vectors"));
        assert_eq!(vectors.len(), 24, "{lang}");
        let mut detected = 0;
        for v in vectors {
            let (phrase, seed) = (v[1].as_str().unwrap(), v[2].as_str().unwrap());
            // Chosen explicitly, every vector parses and gives the published seed.
            let m = Mnemonic::parse(phrase, Some(lang)).unwrap_or_else(|e| panic!("{lang} {phrase}: {e}"));
            assert_eq!(m.languages(), [lang]);
            assert_eq!(seed_hex(&m, "TREZOR"), seed, "{lang} {phrase}");
            // Detected: this language alone, or this language among several candidates, with the same seed.
            let m = Mnemonic::parse(phrase, None).unwrap_or_else(|e| panic!("{lang} {phrase}: {e}"));
            assert!(m.languages().contains(&lang), "{lang} {phrase}: {:?}", m.languages());
            assert_eq!(seed_hex(&m, "TREZOR"), seed, "{lang} {phrase}");
            if m.languages() == [lang] {
                detected += 1;
            }
        }
        assert!(detected > 0, "{lang}: no vector detected on its own");
        if !matches!(lang, L::ChineseSimplified | L::ChineseTraditional) {
            assert_eq!(detected, 24, "{lang}: only the Chinese lists share words at the same index");
        }
    }
}

#[test]
fn bip32jp_vectors_with_ideographic_spaces() {
    let vectors: serde_json::Value = serde_json::from_str(BIP32JP).unwrap();
    let vectors = vectors.as_array().unwrap();
    assert_eq!(vectors.len(), 24);
    for v in vectors {
        let (phrase, pass, seed) =
            (v["mnemonic"].as_str().unwrap(), v["passphrase"].as_str().unwrap(), v["seed"].as_str().unwrap());
        assert!(phrase.contains('\u{3000}') && !phrase.contains(' '), "joined with U+3000 only");
        let m = Mnemonic::parse(phrase, None).unwrap();
        assert_eq!(m.languages(), [L::Japanese]);
        assert_eq!(seed_hex(&m, pass), seed, "{phrase}");
        // NFKD maps U+3000 to U+0020: ASCII spaces, or a mix of both, give the same seed.
        let ascii = phrase.replace('\u{3000}', " ");
        assert_eq!(seed_hex(&Mnemonic::parse(&ascii, None).unwrap(), pass), seed);
        let mixed = phrase.replacen('\u{3000}', " ", 3);
        assert_eq!(seed_hex(&Mnemonic::parse(&mixed, None).unwrap(), pass), seed);
        // The words in NFKD form (the dakuten as combining marks) are the same words.
        let nfkd: String = phrase.nfkd().collect();
        assert_eq!(seed_hex(&Mnemonic::parse(&nfkd, None).unwrap(), pass), seed);
    }
}

#[test]
fn japanese_separators_must_be_single() {
    let vectors: serde_json::Value = serde_json::from_str(BIP32JP).unwrap();
    let phrase = vectors[0]["mnemonic"].as_str().unwrap();
    for bad in [
        phrase.replacen('\u{3000}', "\u{3000}\u{3000}", 1),
        phrase.replacen('\u{3000}', "\u{3000} ", 1),
        format!("\u{3000}{phrase}"),
        format!("{phrase}\u{3000}"),
    ] {
        let e = Mnemonic::parse(&bad, None).unwrap_err();
        assert!(e.to_string().contains("single spaces"), "{e}");
    }
}

#[test]
fn accented_words_in_composed_or_decomposed_form() {
    let all: serde_json::Value = serde_json::from_str(TREZOR).unwrap();
    for lang in [L::Spanish, L::French, L::Czech, L::Portuguese, L::Korean] {
        for v in all[lang.name()].as_array().unwrap() {
            let (phrase, seed) = (v[1].as_str().unwrap(), v[2].as_str().unwrap());
            for form in [phrase.nfc().collect::<String>(), phrase.nfkd().collect::<String>()] {
                let m = Mnemonic::parse(&form, None).unwrap();
                assert_eq!((m.languages(), seed_hex(&m, "TREZOR").as_str()), ([lang].as_slice(), seed));
            }
        }
    }
}

#[test]
fn ambiguous_mnemonics_keep_every_candidate() {
    // English and French: accepted, with both lists as candidates and the seed of either forced list.
    let both = Mnemonic::parse(EN_FR, None).unwrap();
    assert_eq!(both.languages(), [L::English, L::French]);
    let en = Mnemonic::parse(EN_FR, Some(L::English)).unwrap();
    let fr = Mnemonic::parse(EN_FR, Some(L::French)).unwrap();
    assert_eq!((en.languages(), fr.languages()), ([L::English].as_slice(), [L::French].as_slice()));
    // BIP-39 hashes the string, not the word indices: the seed is the same in both lists.
    assert_eq!(seed_hex(&en, ""), seed_hex(&fr, ""));
    assert_eq!(seed_hex(&both, ""), seed_hex(&en, ""));

    // Simplified and traditional Chinese share 1,275 characters at the same index.
    let all: serde_json::Value = serde_json::from_str(TREZOR).unwrap();
    let v = &all["chinese_simplified"][0];
    let (zh, seed) = (v[1].as_str().unwrap(), v[2].as_str().unwrap());
    assert_eq!(zh, "的 的 的 的 的 的 的 的 的 的 的 在");
    let both = Mnemonic::parse(zh, None).unwrap();
    assert_eq!(both.languages(), [L::ChineseSimplified, L::ChineseTraditional]);
    assert_eq!(seed_hex(&both, "TREZOR"), seed);
    for l in [L::ChineseSimplified, L::ChineseTraditional] {
        let m = Mnemonic::parse(zh, Some(l)).unwrap();
        assert_eq!((m.languages(), seed_hex(&m, "TREZOR").as_str()), ([l].as_slice(), seed));
    }
    // A forced list is still checked: these characters are not English words.
    assert!(Mnemonic::parse(zh, Some(L::English)).is_err());
}

#[test]
fn refuses_bad_checksums_and_words() {
    // trezor/python-mnemonic tests/test_mnemonic.py, test_failed_checksum.
    let bad = "bless cloud wheel regular tiny venue bird web grief security dignity zoo";
    let e = Mnemonic::parse(bad, None).unwrap_err().to_string();
    assert!(e.contains("checksum") && e.contains("english"), "{e}");
    assert!(!e.contains("bless") && !e.contains("zoo"), "no word in the message: {e}");
    assert!(Mnemonic::parse(bad, Some(L::English)).unwrap_err().to_string().contains("checksum"));

    // A Japanese vector with the last word changed.
    let vectors: serde_json::Value = serde_json::from_str(BIP32JP).unwrap();
    let jp = vectors[0]["mnemonic"].as_str().unwrap().replace("あおぞら", "あいこくしん");
    assert!(Mnemonic::parse(&jp, None).unwrap_err().to_string().contains("checksum"));

    // A word in no list.
    let e = Mnemonic::parse(&EN_FR.replace("panda", "pandaa"), None).unwrap_err().to_string();
    assert!(e.contains("word 7"), "{e}");
    // A word count BIP-39 does not have.
    let e = Mnemonic::parse("abandon abandon abandon", None).unwrap_err().to_string();
    assert!(e.contains("3 words"), "{e}");
    // The wrong list named: refused, not re-detected.
    let en = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let e = Mnemonic::parse(en, Some(L::French)).unwrap_err().to_string();
    assert!(e.contains("french"), "{e}");
    // Words from two lists.
    let mixed = en.replacen("abandon", "abaisser", 1);
    assert!(Mnemonic::parse(&mixed, None).is_err());
}

#[test]
fn language_names() {
    let names: Vec<&str> = L::ALL.iter().map(|l| l.name()).collect();
    assert_eq!(
        names,
        [
            "english",
            "chinese_simplified",
            "chinese_traditional",
            "czech",
            "french",
            "italian",
            "japanese",
            "korean",
            "portuguese",
            "spanish"
        ]
    );
    for l in L::ALL {
        assert_eq!(l.name().parse::<L>().unwrap(), l);
        assert_eq!(l.to_string(), l.name());
    }
    assert!("English".parse::<L>().is_err());
    assert!("russian".parse::<L>().is_err());
}

#[test]
fn mnemonic_to_seed_detects_the_language() {
    let all: serde_json::Value = serde_json::from_str(TREZOR).unwrap();
    let v = &all["korean"][3];
    let seed = derive::mnemonic_to_seed(v[1].as_str().unwrap(), "TREZOR").unwrap();
    assert_eq!(hex::encode(&seed[..]), v[2].as_str().unwrap());
    let en = Mnemonic::parse(EN_FR, Some(L::English)).unwrap();
    assert_eq!(derive::mnemonic_to_seed(EN_FR, "").unwrap()[..], en.to_seed("")[..]);
}

/// The new-mnemonic encoder against every 32-byte English vector of the Trezor file.
#[test]
fn english_mnemonic_from_entropy() {
    let all: serde_json::Value = serde_json::from_str(TREZOR).unwrap();
    let mut n = 0;
    for v in all["english"].as_array().unwrap() {
        let (entropy, phrase) = (v[0].as_str().unwrap(), v[1].as_str().unwrap());
        let Some(e) = hex::decode_array::<32>(entropy) else { continue };
        assert_eq!(&derive::english_mnemonic(&e)[..], phrase);
        n += 1;
    }
    assert!(n >= 4, "{n} vectors of 32 bytes");
    let zero = derive::english_mnemonic(&[0; 32]);
    assert_eq!(&zero[..], format!("{} art", ["abandon"; 23].join(" ")));
    assert_eq!(L::English.word_list()[2047], "zoo");
}
