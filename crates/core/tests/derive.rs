//! ERC-8517 test cases 0 to 4, and the BIP-39 input rules.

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
        account_seed: "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1",
        xmss_seed: "aa81fb7ad2abaadad451a643181480e0c96b3edbfd71a09aea5fe5032072227e",
        vrf_seed: Some("e5048c4e07939596458c5b78ce63143c8ba44d228254ab5d8e8325349d740b42"),
    };
    assert_eq!(case.path.to_string(), "m/5326/3600/1/0/0");
    check(&seed[..], &case);
}

#[test]
fn test_cases_1_to_3() {
    let seed = derive::mnemonic_to_seed(MNEMONIC, "TREZOR").unwrap();
    let cases = [
        Case {
            path: Path::validator(1, 1).unwrap(),
            account_seed: "6f2f82f43e691d722ec3b2c3c6acd4e27e171089c32147e5b9287d18be9c34c1",
            xmss_seed: "635f163bd9e56ed4bfd6728a222848d9b165dc239f14addaa92f0831549555bb",
            vrf_seed: Some("8d3511f06d95a8e1a6ec04693bb5ad23c6315981472872529f70ef95795f528b"),
        },
        Case {
            path: Path::new(1, Role::Builder, 0).unwrap(),
            account_seed: "c7e588290de2bacb01c12a2fdab2e5cb7d92d3eaa0ca7dd4964cc5dadc0004c6",
            xmss_seed: "00d635c0a0c0ff0790158dde24c629ccfdf0e91ee5d3d871fc902a470b68c203",
            vrf_seed: None,
        },
        Case {
            path: Path::validator(560048, 0).unwrap(),
            account_seed: "0c605f1757ec93579bd21b36fc405485831805b12c83f7192a6d8e2e2288f029",
            xmss_seed: "0e3230b57757ab5f11b934431ddf1e487ef36d66bbd334b00aec0e70f95345ea",
            vrf_seed: Some("170aed89e7a5927d5d51f4879f26c35f20fc09fdc4d921bae4e9decd336b8e53"),
        },
    ];
    assert_eq!(cases[1].path.to_string(), "m/5326/3600/1/1/0");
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
        path: Path::validator(2147483647, 2147483647).unwrap(),
        account_seed: "467efb6bfc0ee03abf8895395464b3b44600de04dd19d1454ca105ddccc3d0c6",
        xmss_seed: "3379ba16de185155bdb07f291453a6bd7892c2ec2bd18ee4133d849a38b29ca6",
        vrf_seed: Some("44c79c2244df1d8e6b4b30393e223681ed1e6f60c8d74640a63dcd7841b49ca6"),
    };
    assert_eq!(case.path.to_string(), "m/5326/3600/2147483647/0/2147483647");
    check(&seed, &case);
}

#[test]
fn refuses_out_of_range_inputs() {
    assert!(Path::validator(0, 0).is_err(), "chain id 0");
    assert!(Path::validator(1 << 31, 0).is_err(), "chain id 2^31");
    assert!(Path::validator(1, 1 << 31).is_err(), "account 2^31");
    assert!(derive::master(&[0; 15]).is_err(), "15-byte seed");
    assert!(derive::master(&[0; 65]).is_err(), "65-byte seed");
    assert!(derive::master(&[0; 16]).is_ok());
    assert!(derive::master(&[0; 64]).is_ok());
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
