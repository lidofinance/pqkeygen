//! ERC-8517 test cases 0 to 5, and the BIP-39 input rules.

use pqkeygen_core::derive::{self, Path, Role};
use pqkeygen_core::hex;

const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

struct Case {
    path: Path,
    account_seed: &'static str,
    xmss_seed: &'static str,
    vrf_seed: Option<&'static str>,
}

fn check(seed: &[u8], case: &Case) {
    let account = derive::account_seed(seed, &case.path).unwrap();
    assert_eq!(hex::encode(&account[..]), case.account_seed, "{}", case.path);
    let keys = derive::KeySeeds::from_account_seed(&account);
    assert_eq!(hex::encode(&keys.xmss[..]), case.xmss_seed, "{}", case.path);
    if let Some(vrf) = case.vrf_seed {
        assert_eq!(hex::encode(&keys.vrf[..]), vrf, "{}", case.path);
    }
}

#[test]
fn test_case_0_seed_master_and_keys() {
    let seed = derive::mnemonic_to_seed(MNEMONIC, "TREZOR").unwrap();
    assert_eq!(
        hex::encode(&seed[..]),
        "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
    );
    let (key, chain_code) = derive::master(&seed[..]).unwrap();
    assert_eq!(hex::encode(&key[..]), "677bd6e9a2326115c3ab6bba3b781135e055220703b4049b3a68f3b44e3bc6ce");
    assert_eq!(hex::encode(&chain_code[..]), "608452b43eb5cffb4c40cad053235bd7daae1dcab03c53ccdfea69a7e92982ce");
    let case = Case {
        path: Path::validator(1, 0).unwrap(),
        account_seed: "ee1d40066f53bd0d20a88ab57c1280de92664310e9d761cbbdaeca74a4f423ee",
        xmss_seed: "ba3b36677abd2e43ea745ce0e5edb213f30ed7d9e57d12af13108bfca66f4143",
        vrf_seed: Some("e1519a65ee50baa9d450c011348cc35676a172de941b5f38b627e104001ede12"),
    };
    assert_eq!(case.path.to_string(), "m/5326/3600/1/0/0/0");
    check(&seed[..], &case);
}

#[test]
fn test_cases_1_to_3_and_5() {
    let seed = derive::mnemonic_to_seed(MNEMONIC, "TREZOR").unwrap();
    let cases = [
        Case {
            path: Path::validator(1, 1).unwrap(),
            account_seed: "608358cb660b25413ae950b20d1b48a247e48b4639cb367d9d7e0864949217ac",
            xmss_seed: "c8d90e161986b65ba4006bde8028cdb6d6e4a48fa7d5deaea918a41024d93da4",
            vrf_seed: Some("0456e2076e24bd7881540204d23594b8531e75fdbcd63e03013b56b90efc3149"),
        },
        Case {
            path: Path::new(1, Role::Builder, 0, 0).unwrap(),
            account_seed: "470b58a1f4c83393bb23a1624580572e97498ee71db90638020242ba5e32dfb8",
            xmss_seed: "52789e0af71ff8a311bb238c676102c07041405c3459462593751183b1914791",
            vrf_seed: None,
        },
        Case {
            path: Path::validator(560048, 0).unwrap(),
            account_seed: "18a45e80de0890e3fd960d7c292d99d1f1e47c2f718ca3519a3882765a58374e",
            xmss_seed: "77b9c9d51131b2838a1925b1a96b13a8d4365ab2d7422d2ce09cad8b0164101a",
            vrf_seed: Some("895afc24e4eb57281c848149244f667446b10ad73f327e0eb5e60471563b4fed"),
        },
        // Only the generation differs from test case 0.
        Case {
            path: Path::new(1, Role::Validator, 0, 1).unwrap(),
            account_seed: "43068227ffb4a0eccf2aa741137bcfce1def34d269be0061751daabdf7e4572e",
            xmss_seed: "8d256532b45f1ce581becdb15f4f91c2044bc79d2414d8a0326bdc337c4c51cc",
            vrf_seed: Some("b233521492f5a56d01591f0b6ed089747049dd5eee459c581a55858051ee273d"),
        },
    ];
    assert_eq!(cases[1].path.to_string(), "m/5326/3600/1/1/0/0");
    for case in &cases {
        check(&seed[..], case);
    }
}

#[test]
fn test_case_4_raw_seed_and_largest_indices() {
    let seed = hex::decode("3141592653589793238462643383279502884197169399375105820974944592").unwrap();
    let (key, chain_code) = derive::master(&seed).unwrap();
    assert_eq!(hex::encode(&key[..]), "4c6871abf495324e1cc4cf7822d24dcfca7e268cd86fb81c79447a3bfe33d433");
    assert_eq!(hex::encode(&chain_code[..]), "3f1a9d39e9ecb890cc8f41786055e60eef457d02d00c3f330379057556eb5965");
    let case = Case {
        path: Path::new(2147483647, Role::Validator, 2147483647, 2147483647).unwrap(),
        account_seed: "ee80d82949019113c4bac1dc6179d02ab0dcf2c2a57cf22a7e34af531d97097e",
        xmss_seed: "a25e5720b4f13345f1dff03ef8ecb7498fe88160f0789260a253b24464345d24",
        vrf_seed: Some("835f93ded2fcbf3503f479e018dcaa9a0746e637696a2c2b9530131665701239"),
    };
    assert_eq!(case.path.to_string(), "m/5326/3600/2147483647/0/2147483647/2147483647");
    check(&seed, &case);
}

#[test]
fn refuses_out_of_range_inputs() {
    assert!(Path::validator(0, 0).is_err(), "chain id 0");
    assert!(Path::validator(1 << 31, 0).is_err(), "chain id 2^31");
    assert!(Path::validator(1, 1 << 31).is_err(), "account 2^31");
    assert!(Path::new(1, Role::Validator, 0, 1 << 31).is_err(), "generation 2^31");
    assert!(derive::master(&[0; 15]).is_err(), "15-byte seed");
    assert!(derive::master(&[0; 65]).is_err(), "65-byte seed");
    assert!(derive::master(&[0; 16]).is_ok());
    assert!(derive::master(&[0; 64]).is_ok());
}

#[test]
fn paths_are_read_as_they_are_written() {
    for p in [
        Path::validator(560048, 7).unwrap(),
        Path::new(1, Role::Builder, 0, 3).unwrap(),
        Path::new(Path::MAX_INDEX, Role::Validator, Path::MAX_INDEX, Path::MAX_INDEX).unwrap(),
    ] {
        assert_eq!(Path::parse(&p.to_string()), Some(p));
        assert!(!Path::is_old_form(&p.to_string()));
    }
    let bad = ["", "m", "m/5326/3600/1/0/0", "m/5326/3600/1/2/0/0", "m/5326/3600/0/0/0/0", "m/5326/3600/1/0/0/0/0"];
    let also = ["m/5326/3600/1/0/00/0", "m/5326/3600/1/0/+1/0", "5326/3600/1/0/0/0", "m/12381/3600/1/0/0/0"];
    for text in bad.iter().chain(&also) {
        assert_eq!(Path::parse(text), None, "{text}");
        assert_eq!(Path::is_old_form(text), *text == "m/5326/3600/1/0/0", "{text}");
    }
}

#[test]
fn passphrase_is_nfkd_normalized() {
    // "é" composed (U+00E9) and decomposed (e + U+0301) give one seed, as BIP-39 asks.
    let composed = derive::mnemonic_to_seed(MNEMONIC, "caf\u{e9}").unwrap();
    let decomposed = derive::mnemonic_to_seed(MNEMONIC, "cafe\u{301}").unwrap();
    assert_eq!(&composed[..], &decomposed[..]);
    // A compatibility character: the ligature "ﬁ" (U+FB01) normalizes to "fi".
    let ligature = derive::mnemonic_to_seed(MNEMONIC, "\u{fb01}").unwrap();
    let plain = derive::mnemonic_to_seed(MNEMONIC, "fi").unwrap();
    assert_eq!(&ligature[..], &plain[..]);
}

#[test]
fn refuses_bad_mnemonics() {
    // Bad checksum: the last word changed.
    let bad = MNEMONIC.replace("about", "abandon");
    assert!(derive::mnemonic_to_seed(&bad, "").is_err(), "checksum");
    // A word outside the English list.
    assert!(derive::mnemonic_to_seed(&MNEMONIC.replace("about", "aboutt"), "").is_err(), "unknown word");
    // Whitespace that BIP-39 would hash as is but a reader would not see: refused, not silently re-joined.
    let double = MNEMONIC.replacen(' ', "  ", 1);
    assert!(derive::mnemonic_to_seed(&double, "").is_err(), "double space");
    assert!(derive::mnemonic_to_seed(&format!(" {MNEMONIC}"), "").is_err(), "leading space");
    assert!(derive::mnemonic_to_seed(&MNEMONIC.replace(' ', "\t"), "").is_err(), "tabs");
    // Upper case is a different string to BIP-39: refused.
    assert!(derive::mnemonic_to_seed(&MNEMONIC.to_uppercase(), "").is_err(), "upper case");
}
