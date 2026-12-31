//! ERC-8519 keystore: the ERC's test vectors, both ways, with its table of changes, and round trips.

use pqkeygen_core::derive::{KeySeeds, Path, Role};
use pqkeygen_core::hex;
use pqkeygen_core::keystore::{self, Error, Kdf, Keystore, Public};
use serde_json::{Value, json};

const PASSWORD: &str = "\u{1d531}\u{1d522}\u{1d530}\u{1d531}\u{1d52d}\u{1d51e}\u{1d530}\u{1d530}\u{1d534}\u{1d52c}\u{1d52f}\u{1d521}\u{1f511}";
const SECRET: &str = "ee1d40066f53bd0d20a88ab57c1280de92664310e9d761cbbdaeca74a4f423ee";
const PUBKEY: &str = "a0269a5e0a6e89aa7d01e5b71fa2d2b1796734a007d57ef201f937965ddd48441e9ab761923d6b4f";
const SALT: &str = "cf891b609508bcbb105fd9147f881d9c9e195e1bbd5817b7185be614015de811";
const IV: &str = "757fb40f98a9654c92ac2497f32d3e46";

const SCRYPT_VECTOR: &str = include_str!("vectors/erc8519-scrypt.json");
const PBKDF2_VECTOR: &str = include_str!("vectors/erc8519-pbkdf2.json");
const BUILDER_VECTOR: &str = include_str!("vectors/erc8519-builder.json");
const BUILDER_SECRET: &str = "470b58a1f4c83393bb23a1624580572e97498ee71db90638020242ba5e32dfb8";
const VALIDATOR: Role = Role::Validator;

/// A test vector with some of its fields changed. A `null` removes the field.
fn changed(json: &str, fields: &[(&str, Value)]) -> String {
    let mut v: Value = serde_json::from_str(json).unwrap();
    for (pointer, new) in fields {
        let (parent, field) = pointer.rsplit_once('/').unwrap();
        let parent = v.pointer_mut(parent).unwrap().as_object_mut().unwrap();
        if new.is_null() {
            parent.remove(field).unwrap();
        } else {
            parent.insert(field.into(), new.clone());
        }
    }
    v.to_string()
}

/// A test vector with some fields added, each with this JSON text as it is.
fn with_numbers(json: &str, fields: &[&str], number: &str) -> Result<Keystore, Error> {
    let added: String = fields.iter().map(|f| format!("\"{}\": {number}, ", &f[1..])).collect();
    Keystore::from_json(&json.trim_start().replacen('{', &format!("{{{added}"), 1))
}

#[test]
fn password_encoding_matches_the_erc() {
    assert_eq!(hex::encode(&keystore::encode_password(PASSWORD)), "7465737470617373776f7264f09f9491");
    // C0, DEL and C1 control codes are stripped.
    assert_eq!(&keystore::encode_password("a\u{0}b\u{7f}c\u{85}d\n")[..], b"abcd");
}

#[test]
fn decrypts_the_vectors() {
    for (json, secret, role) in [
        (SCRYPT_VECTOR, SECRET, Role::Validator),
        (PBKDF2_VECTOR, SECRET, Role::Validator),
        (BUILDER_VECTOR, BUILDER_SECRET, Role::Builder),
    ] {
        let ks = Keystore::from_json(json).unwrap();
        assert_eq!(hex::encode(&ks.decrypt(PASSWORD, 1, role).unwrap()[..]), secret);
        assert!(ks.check_password(PASSWORD).is_ok());
        assert!(matches!(ks.check_password("wrong"), Err(Error::Checksum)));
        assert!(matches!(ks.decrypt("wrong", 1, role), Err(Error::Checksum)));
        // The public parameter is that of the seed.
        assert!(ks.seeds(PASSWORD, 1, role).is_ok());
    }
}

/// The seeds that the ERC gives for its secrets.
#[test]
fn seeds_of_the_vectors() {
    let seeds = |secret: &str| KeySeeds::from_account_seed(&hex::decode_array(secret).unwrap());
    let validator = seeds(SECRET);
    assert_eq!(hex::encode(&validator.xmss[..]), "ba3b36677abd2e43ea745ce0e5edb213f30ed7d9e57d12af13108bfca66f4143");
    assert_eq!(hex::encode(&validator.vrf[..]), "e1519a65ee50baa9d450c011348cc35676a172de941b5f38b627e104001ede12");
    let builder = seeds(BUILDER_SECRET);
    assert_eq!(hex::encode(&builder.xmss[..]), "52789e0af71ff8a311bb238c676102c07041405c3459462593751183b1914791");
}

#[test]
fn reproduces_the_vectors() {
    for (json, secret, role, kdf) in [
        (SCRYPT_VECTOR, SECRET, Role::Validator, Kdf::SCRYPT),
        (PBKDF2_VECTOR, SECRET, Role::Validator, Kdf::PBKDF2),
        (BUILDER_VECTOR, BUILDER_SECRET, Role::Builder, Kdf::PBKDF2),
    ] {
        let want = Keystore::from_json(json).unwrap();
        let param = |m: &keystore::Module, k: &str| m.params[k].as_str().unwrap().to_string();
        let root = want.vrf_root.as_ref().map(|r| hex::decode_array::<40>(r).unwrap());
        let got = keystore::encrypt_with(
            &hex::decode_array(secret).unwrap(),
            PASSWORD,
            &Public {
                pubkey: &hex::decode_array(&want.pubkey).unwrap(),
                xmss_b: 32,
                vrf: root.as_ref().map(|r| (r, 32)),
            },
            &Path::new(1, role, 0, 0).unwrap(),
            kdf,
            hex::decode_array(&param(&want.crypto.kdf, "salt")).unwrap(),
            hex::decode_array(&param(&want.crypto.cipher, "iv")).unwrap(),
            &want.uuid,
            &want.description,
        );
        assert_eq!(got, want);
        let reparsed: Value = serde_json::from_str(&got.to_json()).unwrap();
        assert_eq!(reparsed, serde_json::from_str::<Value>(json).unwrap());
    }
}

/// The ERC's table "Checksum and context checks", for both validator keystores.
#[test]
fn the_ercs_table_of_changes() {
    for json in [SCRYPT_VECTOR, PBKDF2_VECTOR] {
        let load = |fields: &[(&str, Value)]| {
            Keystore::from_json(&changed(json, fields)).and_then(|k| k.seeds(PASSWORD, 1, VALIDATOR))
        };
        let root = |start: &str| {
            json!(format!("{start}ab4f181f3a989d155dbe786814ad2be2f74e5321ce908cc2ab1c5df996f3f2dc01c333f8dffd3f"))
        };
        assert!(load(&[("/vrf_root", root("52"))]).is_ok());

        assert!(load(&[("/path", json!(""))]).is_ok());
        let fields = ["/xmss_log_lifetime", "/vrf_log_lifetime"];
        for b in ["32", "32.0", "3.2e1"] {
            for set in [&fields[..1], &fields[1..], &fields] {
                let ks = with_numbers(json, set, b).unwrap();
                assert!(ks.seeds(PASSWORD, 1, VALIDATOR).is_ok(), "{set:?} = {b}");
                assert_eq!(ks.heights(), (32, Some(32)));
            }
        }
        for b in ["31.9999999999999999", "true", "\"32\""] {
            for field in fields {
                assert!(matches!(with_numbers(json, &[field], b), Err(Error::Json(_))), "{field} = {b}");
            }
        }
        let iv = Keystore::from_json(json).unwrap().crypto.cipher.params["iv"].as_str().unwrap().to_string();
        let mut iv: [u8; 16] = hex::decode_array(&iv).unwrap();
        iv[15] ^= 1;
        let e = load(&[("/crypto/cipher/params/iv", json!(hex::encode(&iv)))]);
        assert!(matches!(e, Err(Error::Checksum)), "IV");
        assert!(matches!(load(&[("/vrf_root", root("53"))]), Err(Error::Checksum)), "VRF root");
        assert!(matches!(load(&[("/vrf_root", Value::Null)]), Err(Error::Json(_))), "no VRF root");
        let e = load(&[("/path", json!("")), ("/chain_id", json!(2))]);
        assert!(matches!(e, Err(Error::Checksum)), "chain id");
        let e = load(&[("/path", json!("")), ("/role", json!(1)), ("/vrf_root", Value::Null)]);
        assert!(matches!(e, Err(Error::Checksum)), "role");
        for path in ["m/5326/3600/2/0/0/0", "m/5326/3600/1/1/0/0"] {
            let ks = Keystore::from_json(&changed(json, &[("/path", json!(path))])).unwrap();
            assert!(ks.check_password(PASSWORD).is_ok(), "the checksum does not cover the path");
            assert!(matches!(ks.decrypt(PASSWORD, 1, VALIDATOR), Err(Error::OtherKey(_))), "{path}");
        }
        // The path from before the generation.
        let ks = Keystore::from_json(&changed(json, &[("/path", json!("m/5326/3600/1/0/0"))])).unwrap();
        assert!(ks.check_password(PASSWORD).is_ok());
        let e = ks.decrypt(PASSWORD, 1, VALIDATOR).unwrap_err();
        assert!(matches!(e, Error::OldPath(_)) && e.to_string().contains("old format"), "{e}");

        // Unmodified, in a tool for another network or for a builder.
        let ks = Keystore::from_json(json).unwrap();
        for (chain_id, role) in [(2, VALIDATOR), (560048, VALIDATOR), (1, Role::Builder)] {
            assert!(matches!(ks.decrypt(PASSWORD, chain_id, role), Err(Error::OtherKey(_))));
            // A wrong password comes first.
            assert!(matches!(ks.decrypt("wrong", chain_id, role), Err(Error::Checksum)));
        }
    }
    let ks = Keystore::from_json(BUILDER_VECTOR).unwrap();
    assert!(matches!(ks.decrypt(PASSWORD, 1, VALIDATOR), Err(Error::OtherKey(_))));
}

/// Every field that the checksum covers, one digit changed at a time.
#[test]
fn checksum_covers_every_field() {
    for json in [PBKDF2_VECTOR, BUILDER_VECTOR] {
        let v: Value = serde_json::from_str(json).unwrap();
        for field in
            ["/crypto/cipher/params/iv", "/crypto/cipher/message", "/crypto/checksum/message", "/pubkey", "/vrf_root"]
        {
            let Some(was) = v.pointer(field).and_then(Value::as_str) else { continue };
            for at in [0, was.len() - 1] {
                let mut new = was.to_string();
                new.replace_range(at..=at, if &was[at..=at] == "0" { "1" } else { "0" });
                let ks = Keystore::from_json(&changed(json, &[(field, json!(new))])).unwrap();
                assert!(matches!(ks.check_password(PASSWORD), Err(Error::Checksum)), "{field} at {at}");
            }
        }
        let ks = Keystore::from_json(&changed(json, &[("/chain_id", json!(0x7fff_ffff))])).unwrap();
        assert!(matches!(ks.check_password(PASSWORD), Err(Error::Checksum)), "chain id");
    }
}

/// ERC-8519's check of the public parameter: with the first byte of `pubkey` a1 instead of a0 and a new checksum the
/// password is right, but the key is not that of the seed.
#[test]
fn a_public_parameter_of_another_seed_is_refused() {
    let secret: [u8; 32] = hex::decode_array(SECRET).unwrap();
    let mut pubkey: [u8; 40] = hex::decode_array(PUBKEY).unwrap();
    pubkey[0] = 0xa1;
    let (salt, iv) = (hex::decode_array(SALT).unwrap(), hex::decode_array(IV).unwrap());
    let path = Path::validator(1, 0).unwrap();
    for (json, kdf) in [(SCRYPT_VECTOR, Kdf::SCRYPT), (PBKDF2_VECTOR, Kdf::PBKDF2)] {
        let good = Keystore::from_json(json).unwrap();
        let root = hex::decode_array(good.vrf_root.as_ref().unwrap()).unwrap();
        let public = Public { pubkey: &pubkey, xmss_b: 32, vrf: Some((&root, 32)) };
        let bad = keystore::encrypt_with(&secret, PASSWORD, &public, &path, kdf, salt, iv, &good.uuid, "");
        assert_eq!(bad.decrypt(PASSWORD, 1, VALIDATOR).unwrap()[..], secret);
        assert!(matches!(bad.seeds(PASSWORD, 1, VALIDATOR), Err(Error::PublicParam)));
    }
}

/// The fields that a keystore must have or must not have, before any password.
#[test]
fn chain_id_role_and_vrf_root_have_to_be_valid() {
    let root = json!("52ab4f181f3a989d155dbe786814ad2be2f74e5321ce908cc2ab1c5df996f3f2dc01c333f8dffd3f");
    for (json, fields, why) in [
        (PBKDF2_VECTOR, vec![("/chain_id", json!(0))], "chain_id"),
        (PBKDF2_VECTOR, vec![("/chain_id", json!(1u64 << 31))], "chain_id"),
        (PBKDF2_VECTOR, vec![("/chain_id", json!("1"))], "string"),
        (PBKDF2_VECTOR, vec![("/chain_id", Value::Null)], "chain_id"),
        (PBKDF2_VECTOR, vec![("/role", json!(2))], "role 2"),
        (PBKDF2_VECTOR, vec![("/role", json!(-1))], "-1"),
        (PBKDF2_VECTOR, vec![("/role", Value::Null)], "role"),
        (PBKDF2_VECTOR, vec![("/vrf_root", json!(""))], "vrf_root"),
        (PBKDF2_VECTOR, vec![("/vrf_root", json!(root.as_str().unwrap().to_uppercase()))], "vrf_root"),
        (BUILDER_VECTOR, vec![("/vrf_root", root)], "must not have"),
        (BUILDER_VECTOR, vec![("/vrf_root", json!(""))], "must not have"),
    ] {
        let e = Keystore::from_json(&changed(json, &fields)).unwrap_err().to_string();
        assert!(e.contains(why), "{fields:?}: {e}");
    }
    let null = BUILDER_VECTOR.replace("\"role\": 1,", "\"role\": 1, \"vrf_root\": null,");
    assert!(matches!(Keystore::from_json(&null), Err(Error::Json(_))));
    // Paths that are no ERC-8517 account path.
    for path in [
        "m",
        "m/5326/3600/1/0",
        "m/5326/3600/1/0/0/0/0",
        "m/5326/3600/1/0/2147483648/0",
        "m/5326/3600/1/0/0/2147483648",
        "m/5326/3600/1/0/0/00",
        "m/12381/3600/1/0/0/0",
        "x",
    ] {
        let ks = Keystore::from_json(&changed(PBKDF2_VECTOR, &[("/path", json!(path))])).unwrap();
        assert!(matches!(ks.decrypt(PASSWORD, 1, VALIDATOR), Err(Error::OtherKey(_))), "{path}");
    }
}

/// The first form of the ERC, which 0.1.0-alpha.5 wrote: version 5 too, so the message has to say what is wrong.
#[test]
fn a_keystore_of_the_old_format_is_refused_by_name() {
    let old = [
        ("/chain_id", Value::Null),
        ("/role", Value::Null),
        ("/vrf_root", Value::Null),
        ("/crypto/checksum/message", json!("3f25c8415d8756af1a0ee87d01b0b3adfb1b5df854dbc3b0115bc31e9024db7b")),
    ];
    let e = Keystore::from_json(&changed(PBKDF2_VECTOR, &old)).unwrap_err();
    assert!(matches!(e, Error::OldFormat));
    assert!(e.to_string().contains("old format"), "{e}");
}

/// The checksum from between ethereum/ERCs PRs 2446 and 2458, of ERC-8519 at `7bfb4399`: the same fields, without the log
/// lifetimes. The password is right, so "wrong password" would mislead.
#[test]
fn a_checksum_without_the_heights_is_an_older_format() {
    for (json, sum) in [
        (SCRYPT_VECTOR, "a9d6687bb0afb526c5f68ce24bdd7028f24e45bc7dbeb507be71df29cedcf1ef"),
        (PBKDF2_VECTOR, "6b948405a58d648f0a1d67884543fe41814c4711388d0edfa8746695b7f6986a"),
        (BUILDER_VECTOR, "f2b94da8a8e689f99c28d967738afe6793477ba631b441ccdb6ff92d1e3e81eb"),
    ] {
        let ks = Keystore::from_json(&changed(json, &[("/crypto/checksum/message", json!(sum))])).unwrap();
        let e = ks.check_password(PASSWORD).unwrap_err();
        assert!(matches!(e, Error::OldChecksum) && e.to_string().contains("older format"), "{e}");
        assert!(matches!(ks.check_password("wrong"), Err(Error::Checksum)));
    }
}

/// The exact value of a log lifetime counts, not its form.
#[test]
fn a_log_lifetime_is_an_exact_integer() {
    let b = |field: &str, number: &str| with_numbers(PBKDF2_VECTOR, &[field], number).map(|k| k.heights());
    for (number, want) in [
        ("0", 0),
        ("-0", 0),
        ("0.0", 0),
        ("0e999999999999999999999", 0),
        ("0.00e-7", 0),
        ("1", 1),
        ("10", 10),
        ("1E1", 10),
        ("0.2e+2", 20),
        ("300e-1", 30),
        ("3200000000000000000000000000000e-29", 32),
        ("0.000000000000000000000000000032e30", 32),
    ] {
        assert_eq!(b("/xmss_log_lifetime", number).unwrap(), (want, Some(32)), "{number}");
        assert_eq!(b("/vrf_log_lifetime", number).unwrap(), (32, Some(want)), "{number}");
    }
    for number in [
        "-1",
        "33",
        "32.0000000000000000000000001",
        "0.5",
        "3.25e1",
        "1e-400",
        "1e400",
        "1e2",
        "32e99999999999999999999",
        "32e-99999999999999999999",
        "-3.2e1",
        "null",
        "[]",
        "{}",
        "\"\"",
        "4294967328",
        "18446744073709551648",
    ] {
        for field in ["/xmss_log_lifetime", "/vrf_log_lifetime"] {
            let e = b(field, number).unwrap_err().to_string();
            assert!(e.contains("integer from 0 to 32"), "{number}: {e}");
        }
    }
    for number in ["032", "+32", "32.", ".32e2", "0x20", "NaN", "3 2"] {
        assert!(b("/xmss_log_lifetime", number).is_err(), "{number} is no JSON");
    }
    let twice = with_numbers(PBKDF2_VECTOR, &["/xmss_log_lifetime", "/xmss_log_lifetime"], "32");
    assert!(twice.is_err(), "the field is there twice");
    // A builder has the first field only.
    let ks = with_numbers(BUILDER_VECTOR, &["/xmss_log_lifetime"], "32").unwrap();
    assert!(ks.seeds(PASSWORD, 1, Role::Builder).is_ok() && ks.heights() == (32, None));
    let e = with_numbers(BUILDER_VECTOR, &["/vrf_log_lifetime"], "32").unwrap_err().to_string();
    assert!(e.contains("must not have a vrf_log_lifetime"), "{e}");
}

/// ERC-8519, "Pruned keys".
mod pruned {
    use lean_vrf::{VrfKey, internals as vrf, verify_vrf_proof};
    use lean_xmss::{LeanXmssExpandedSecretKey, LeanXmssPublicKey};
    use pqkeygen_backend::tree::VrfKeyContext;
    use pqkeygen_core::cache;
    use pqkeygen_core::signer::SigningKey;

    use super::*;

    const CHAIN: u32 = 12345;
    const VALIDATOR_PUBKEY: &str = "e286c0b665d14c236e86e5bb44eecb2d059c40fb31264802dba2ecbe51cb73385e36bc95a8d91b54";
    const VALIDATOR_ROOT: &str = "365fafdde7525be731d78ac0bfdafb8cb593515d31a6052319eda46c5613efdb41fd9cb5c8cf4654";
    const XMSS_CACHE: &str = "010d0000000003000000de475bc0e98c313618e30e17cb34f32e5701ae3e";
    const VRF_CACHE: &str = "010200000000070000001260209ae35a612583aae5a9c8e70c6b928980ccab93c138cc6250df03b00d54f36f5e877f89ddc69c022e58f5ea471f40b8419894546f44f43ff52a889a27db4ed738c88643c3ff125b3fbd5aa4bab5";

    /// The keystore of the ERC's table, as text.
    fn vector(role: Role) -> String {
        let (json, byte, message, checksum) = match role {
            Role::Validator => (
                PBKDF2_VECTOR,
                0x12,
                "07bd9f1d5e28ee0b3bc1ec6865b5ef2e6320361067cfdeab6e332c20cdf03ff2",
                "68769b65992a311387fa0bc46feba4349910523be351662223691c6e280974b1",
            ),
            Role::Builder => (
                BUILDER_VECTOR,
                0x23,
                "72010aeaf8bdf023d464fb08fe87db25225381b7ac198ce564b00f21bb3375dd",
                "61e58cf2fa46719562c9c353a4ce280d6ef065231f5683a29050d31bea1a7012",
            ),
        };
        let mut fields = vec![
            ("/chain_id", json!(CHAIN)),
            ("/path", json!("")),
            ("/crypto/kdf/params/salt", json!(hex::encode(&[byte; 32]))),
            ("/crypto/cipher/params/iv", json!(hex::encode(&[byte + 1; 16]))),
            ("/crypto/cipher/message", json!(message)),
            ("/crypto/checksum/message", json!(checksum)),
        ];
        match role {
            Role::Validator => fields.extend([
                ("/xmss_log_lifetime", json!(2)),
                ("/vrf_log_lifetime", json!(3)),
                ("/pubkey", json!(VALIDATOR_PUBKEY)),
                ("/vrf_root", json!(VALIDATOR_ROOT)),
            ]),
            Role::Builder => fields.extend([
                ("/xmss_log_lifetime", json!(0)),
                ("/pubkey", json!("d96d94d22b79eb7a912ac4a314495a0e1e27800e7d421b3b5c20c4cff0c6dbcdac4ecc0907c54180")),
            ]),
        }
        changed(json, &fields)
    }

    fn seeds() -> KeySeeds {
        KeySeeds::from_account_seed(&[0x11; 32])
    }

    fn vrf_key(b: u32) -> VrfKey {
        VrfKey::pruned(*seeds().vrf, 0..=((1u64 << b) - 1) as u32).unwrap()
    }

    #[test]
    fn the_keystores_of_the_table() {
        for (role, account_seed, heights) in
            [(Role::Validator, [0x11; 32], (2, Some(3))), (Role::Builder, [0x22; 32], (0, None))]
        {
            let json = vector(role);
            let ks = Keystore::from_json(&json).unwrap();
            assert_eq!(ks.heights(), heights);
            assert_eq!(*ks.decrypt(PASSWORD, CHAIN, role).unwrap(), account_seed);
            let seeds = ks.seeds(PASSWORD, CHAIN, role).unwrap();
            let sk = LeanXmssExpandedSecretKey::pruned(&seeds.xmss, heights.0).unwrap();
            assert_eq!(hex::encode(&sk.public_key().to_bytes()), ks.pubkey);
            assert_eq!(Keystore::from_json(&ks.to_json()).unwrap(), ks);
            // The same keystore, made here. The path is not covered.
            let path = Path::new(CHAIN, role, 0, 0).unwrap();
            let pubkey = hex::decode_array(&ks.pubkey).unwrap();
            let root = ks.vrf_root.as_ref().map(|r| hex::decode_array(r).unwrap());
            let public = Public { pubkey: &pubkey, xmss_b: heights.0, vrf: root.as_ref().zip(heights.1) };
            let byte = if role == Role::Validator { 0x12 } else { 0x23 };
            let (salt, iv) = ([byte; 32], [byte + 1; 16]);
            let made = keystore::encrypt_with(
                &account_seed,
                PASSWORD,
                &public,
                &path,
                Kdf::PBKDF2,
                salt,
                iv,
                &ks.uuid,
                &ks.description,
            );
            assert_eq!(Keystore { path: String::new(), ..made }, ks);

            let mut changes = vec![("/xmss_log_lifetime", vec![json!(1), json!(3), json!(32), Value::Null])];
            if role == Role::Validator {
                changes.push(("/vrf_log_lifetime", vec![json!(2), json!(4), json!(32), Value::Null]));
            }
            for (field, values) in changes {
                for v in values {
                    let ks = Keystore::from_json(&changed(&json, &[(field, v.clone())])).unwrap();
                    assert!(matches!(ks.check_password(PASSWORD), Err(Error::Checksum)), "{field} = {v}");
                }
                for v in [-1, 33] {
                    assert!(Keystore::from_json(&changed(&json, &[(field, json!(v))])).is_err(), "{field} = {v}");
                }
            }
        }
        let e = Keystore::from_json(&changed(&vector(Role::Builder), &[("/vrf_log_lifetime", json!(3))]));
        assert!(matches!(e, Err(Error::Json(_))));
    }

    #[test]
    fn a_keystore_with_a_pruned_vrf_tree_only() {
        let root = "382188edb4f959de81718ddfd64528126d5283799071f4ea6ed4f7bab0c5593969cc997906c03978";
        let fields = [
            ("/chain_id", json!(CHAIN)),
            ("/path", json!("")),
            ("/vrf_log_lifetime", json!(0)),
            ("/vrf_root", json!(root)),
            ("/crypto/checksum/message", json!("b861fe008358583660b41aea10c51285759e6b6149ff4a5a7cb7be8f8f61ab1e")),
        ];
        let json = changed(PBKDF2_VECTOR, &fields);
        for ks in [Keystore::from_json(&json).unwrap(), with_numbers(&json, &["/xmss_log_lifetime"], "32").unwrap()] {
            assert_eq!(ks.heights(), (32, Some(0)));
            let seeds = ks.seeds(PASSWORD, CHAIN, VALIDATOR).unwrap();
            assert_eq!(hex::encode(&VrfKey::pruned(*seeds.vrf, 0..=0).unwrap().root()), root);
        }
    }

    /// A new checksum over another height: a wrong height of the leanXMSS tree changes `P`. One of the VRF tree shows in the
    /// root only.
    #[test]
    fn a_wrong_height_under_a_right_checksum() {
        let (pubkey, root) = (hex::decode_array(VALIDATOR_PUBKEY).unwrap(), hex::decode_array(VALIDATOR_ROOT).unwrap());
        let make = |xmss_b, vrf_b| {
            let public = Public { pubkey: &pubkey, xmss_b, vrf: Some((&root, vrf_b)) };
            let path = Path::validator(CHAIN, 0).unwrap();
            keystore::encrypt_with(
                &[0x11; 32],
                PASSWORD,
                &public,
                &path,
                Kdf::Pbkdf2 { c: 1 },
                [0; 32],
                [0; 16],
                "",
                "",
            )
        };
        assert!(make(2, 3).seeds(PASSWORD, CHAIN, VALIDATOR).is_ok());
        assert!(matches!(make(3, 3).seeds(PASSWORD, CHAIN, VALIDATOR), Err(Error::PublicParam)));
        assert!(make(2, 4).seeds(PASSWORD, CHAIN, VALIDATOR).is_ok());
        assert_ne!(vrf_key(4).root(), root);
    }

    #[test]
    fn never_on_mainnet() {
        let (secret, root) = ([0x11; 32], hex::decode_array(VALIDATOR_ROOT).unwrap());
        let pubkey = hex::decode_array(VALIDATOR_PUBKEY).unwrap();
        for (xmss_b, vrf_b) in [(2, 3), (2, 32), (32, 3)] {
            let public = Public { pubkey: &pubkey, xmss_b, vrf: Some((&root, vrf_b)) };
            let kdf = Kdf::Pbkdf2 { c: 1 };
            let path = Path::validator(1, 0).unwrap();
            assert!(matches!(keystore::encrypt(&secret, "pw", &public, &path, kdf), Err(Error::Pruned(_))));
            let ks = keystore::encrypt_with(&secret, "pw", &public, &path, kdf, [0; 32], [0; 16], "", "");
            assert!(ks.check_password("pw").is_ok());
            assert!(matches!(ks.decrypt("pw", 1, VALIDATOR), Err(Error::Pruned(_))));
            let ks = keystore::encrypt(&secret, "pw", &public, &Path::validator(2, 0).unwrap(), kdf).unwrap();
            assert!(ks.decrypt("pw", 2, VALIDATOR).is_ok());
            assert!(ks.description.contains("for development networks only"), "{}", ks.description);
        }
    }

    #[test]
    fn the_cache_files() {
        let (xmss, vrf) = (hex::decode(XMSS_CACHE).unwrap(), hex::decode(VRF_CACHE).unwrap());
        assert_eq!((xmss.len(), vrf.len()), (30, 90));
        let sk = LeanXmssExpandedSecretKey::pruned(&seeds().xmss, 2).unwrap();
        let sk = SigningKey::from_leanvm_cache(&seeds().xmss, &sk.public_key(), &sk.cache_to_bytes()).unwrap();
        assert_eq!(sk.cache_file(), xmss);
        assert_eq!(cache::vrf_file(3, &vrf_key(3).cache_to_bytes()), vrf);
        // The file of one slot is of the keystore with a pruned VRF tree only.
        let one_slot =
            "010000000000000000002c1086c0db76d1011dab13c2c7a38ed009f15b53bc398e37152f7b2cb3dae5678bf85ba415ef3374";
        let one_seed = *KeySeeds::from_account_seed(&hex::decode_array(SECRET).unwrap()).vrf;
        let one_key = VrfKey::pruned(one_seed, 0..=0).unwrap();
        assert_eq!(hex::encode(&cache::vrf_file(0, &one_key.cache_to_bytes())), one_slot);

        // They load.
        let pubkey = LeanXmssPublicKey::from_bytes(&hex::decode_array(VALIDATOR_PUBKEY).unwrap());
        let root = hex::decode_array(VALIDATOR_ROOT).unwrap();
        assert!(SigningKey::load(&seeds().xmss, 2, &pubkey, cache::xmss_nodes(&xmss, 2).unwrap()).is_some());
        assert!(VrfKey::from_cache_bytes(*seeds().vrf, &root, cache::vrf_leanvm(&vrf, 3).unwrap()).is_some());
        let one = hex::decode(one_slot).unwrap();
        let one = cache::vrf_leanvm(&one, 0).unwrap();
        assert!(VrfKey::from_cache_bytes(one_seed, &one_key.root(), one).is_some());

        // The ERC's table of modifications: no node is read.
        let with = |file: &[u8], bytes: &[(usize, u8)]| {
            let mut f = file.to_vec();
            bytes.iter().for_each(|&(at, b)| f[at] = b);
            f
        };
        assert!(cache::xmss_nodes(&with(&xmss, &[(2, 1)]), 2).is_none());
        assert!(cache::vrf_leanvm(&with(&vrf, &[(2, 1)]), 3).is_none());
        let longer = with(&xmss, &[(6, 7)]);
        assert!(cache::xmss_nodes(&longer, 2).is_none() && cache::xmss_nodes(&longer, 3).is_some());
        assert!(cache::vrf_leanvm(&with(&vrf, &[(1, 1), (6, 3)]), 3).is_none());
    }

    /// A cache whose nodes give the root and whose range is too long: only the proof of the last slot shows it.
    #[test]
    fn the_proof_of_the_last_slot() {
        let (vrf_seed, root) = (*seeds().vrf, vrf_key(3).root());
        // The ERC's node of level 4 over the eight slots. pqkeygen reads level 2 only for a tree of height 4.
        let node = vrf::subtrees(&vrf_seed, &(0..8), 0..16, 4).1[4][0];
        assert_eq!(
            hex::encode(&node),
            "f76ed4d9658b0b2b6754beca9c7cd7bd9abf1a21a1743672a91e192631dc67dc784a8648280d9689"
        );
        let file = [&[1, 4, 0, 0, 0, 0, 15, 0, 0, 0][..], &node].concat();
        assert!(cache::vrf_leanvm(&file, 4).is_none());
        for slot in [0, 7] {
            assert!(verify_vrf_proof(&root, slot.into(), &vrf_key(3).proof(slot).unwrap()));
        }

        // The same at a level that pqkeygen reads: the tree of four slots, in a cache for eight.
        let root = vrf_key(2).root();
        let nodes = vrf::subtrees(&vrf_seed, &(0..4), 0..8, 2).1.pop().unwrap();
        assert_eq!(VrfKeyContext::pruned(vrf_seed, 0..=7).unwrap().assemble(&nodes), Some(root), "the root fits");
        let file = [&[1, 2, 0, 0, 0, 0, 7, 0, 0, 0][..], nodes.as_flattened()].concat();
        let bytes = cache::vrf_leanvm(&file, 3).expect("the header and the length fit");
        assert!(VrfKey::from_cache_bytes(vrf_seed, &root, bytes).is_none());
    }
}

/// ERC-8519 requires the three crypto modules.
#[test]
fn a_missing_crypto_module_is_refused() {
    for module in ["kdf", "checksum", "cipher"] {
        let mut v: serde_json::Value = serde_json::from_str(PBKDF2_VECTOR).unwrap();
        v["crypto"].as_object_mut().unwrap().remove(module).unwrap();
        let e = Keystore::from_json(&v.to_string()).unwrap_err().to_string();
        assert!(e.contains(module), "{module}: {e}");
    }
}

#[test]
fn round_trip_with_random_salt_and_iv() {
    let secret = [7u8; 32];
    let (pubkey, root) = ([9u8; 40], [8u8; 40]);
    let path = Path::validator(1, 5).unwrap();
    let public = Public { pubkey: &pubkey, xmss_b: 32, vrf: Some((&root, 32)) };
    let a = keystore::encrypt(&secret, "correct horse", &public, &path, Kdf::PBKDF2).unwrap();
    let b = keystore::encrypt(&secret, "correct horse", &public, &path, Kdf::PBKDF2).unwrap();
    assert_ne!(a.crypto.cipher.message, b.crypto.cipher.message, "fresh salt and IV each time");
    assert_ne!(a.uuid, b.uuid);
    for ks in [a, b] {
        let back = Keystore::from_json(&ks.to_json()).unwrap();
        assert_eq!(&back.decrypt("correct horse", 1, VALIDATOR).unwrap()[..], &secret);
        assert_eq!((back.version, back.chain_id, back.role), (5, 1, 0));
        assert_eq!((back.scheme.as_str(), back.path.as_str()), ("leanxmss", "m/5326/3600/1/0/5/0"));
        assert_eq!((back.pubkey, back.vrf_root), (hex::encode(&pubkey), Some(hex::encode(&root))));
        let uuid = back.uuid.as_bytes();
        assert_eq!((uuid.len(), uuid[14]), (36, b'4'), "uuid v4: {}", back.uuid);
    }
}

#[test]
fn refuses_kdf_costs_past_the_limits() {
    let with = |json: &str, params: &[(&str, u64)]| {
        let mut ks = Keystore::from_json(json).unwrap();
        for (k, v) in params {
            ks.crypto.kdf.params.insert((*k).into(), (*v).into());
        }
        ks.check_password(PASSWORD).unwrap_err().to_string()
    };
    for (n, r, p) in [
        (1 << 40, 8, 1),  // once aborted the process: 1 PiB of memory
        (1 << 21, 8, 1),  // 2 GiB
        (1 << 18, 8, 65), // one step past 64 times the default work
        (2, 8, 1 << 24),  // the memory goes to p, not n
        (1 << 63, u32::MAX.into(), u32::MAX.into()),
    ] {
        let e = with(SCRYPT_VECTOR, &[("n", n), ("r", r), ("p", p)]);
        assert!(e.contains("too much memory or time"), "n={n} r={r} p={p}: {e}");
    }
    for c in [10_000_001, u32::MAX.into()] {
        let e = with(PBKDF2_VECTOR, &[("c", c)]);
        assert!(e.contains("too many rounds"), "c={c}: {e}");
    }
    // Exactly 1 GiB is allowed: it gets as far as the password check.
    let e = with(SCRYPT_VECTOR, &[("n", 1 << 20)]);
    assert!(e.contains("wrong password"), "{e}");
}

#[test]
fn refuses_malformed_keystores() {
    let bad = [
        PBKDF2_VECTOR.replace("\"version\": 5", "\"version\": 4"),
        PBKDF2_VECTOR.replace("leanxmss", "bls"),
        PBKDF2_VECTOR.replace("\"dklen\": 64", "\"dklen\": 32"),
        PBKDF2_VECTOR.replace("aes-256-ctr", "aes-128-ctr"),
        PBKDF2_VECTOR.replace("hmac-sha256", "hmac-sha512"),
    ];
    for json in bad {
        let refused = Keystore::from_json(&json).and_then(|ks| ks.check_password(PASSWORD));
        assert!(refused.is_err(), "accepted: {json}");
    }
}

/// 80 characters that are not 80 lower-case hex digits, all of which once passed: a 0x prefix (39 bytes), and signs.
#[test]
fn refuses_a_pubkey_that_is_not_80_hex_digits() {
    for start in ["0x", "+a", "A9"] {
        let json = PBKDF2_VECTOR.replace("\"a026", &format!("\"{start}26"));
        assert!(Keystore::from_json(&json).is_err(), "accepted a public key that starts with {start}");
    }
}
