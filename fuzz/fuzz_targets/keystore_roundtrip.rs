//! A keystore made from any secret, password, path and description: it parses back equal and gives the secret back, and a
//! change of any field that the checksum covers is refused. The KDF runs at its lowest cost.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use pqkeygen_core::derive::{Path, Role};
use pqkeygen_core::keystore::{Error, Kdf, Keystore, Public, encrypt_with};

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    secret: [u8; 32],
    pubkey: [u8; 40],
    vrf_root: [u8; 40],
    xmss_b: u8,
    vrf_b: u8,
    chain_id: u32,
    builder: bool,
    account: u32,
    generation: u32,
    salt: [u8; 32],
    iv: [u8; 16],
    scrypt: bool,
    /// Which field to change, the hex digit in it, and by how much.
    change: (u8, u8, u8),
    password: &'a str,
    description: &'a str,
}

fuzz_target!(|i: Input| {
    let kdf = if i.scrypt { Kdf::Scrypt { log_n: 1, r: 1, p: 1 } } else { Kdf::Pbkdf2 { c: 1 } };
    let role = if i.builder { Role::Builder } else { Role::Validator };
    let Ok(path) = Path::new(i.chain_id, role, i.account, i.generation) else { return };
    let (xmss_b, vrf_b) = (u32::from(i.xmss_b % 33), u32::from(i.vrf_b % 33));
    let public = Public { pubkey: &i.pubkey, xmss_b, vrf: (!i.builder).then_some((&i.vrf_root, vrf_b)) };
    let ks = encrypt_with(&i.secret, i.password, &public, &path, kdf, i.salt, i.iv, "uuid", i.description);
    let mut back = Keystore::from_json(&ks.to_json()).expect("our own keystore parses");
    assert_eq!(back, ks);
    assert_eq!(back.heights(), (xmss_b, (!i.builder).then_some(vrf_b)));
    match back.decrypt(i.password, i.chain_id, role) {
        Err(Error::Pruned(b)) => assert!(i.chain_id == 1 && b < 32, "a pruned key of mainnet"),
        r => assert_eq!(*r.expect("the right password"), i.secret),
    }

    let mut iv = back.crypto.cipher.params["iv"].as_str().unwrap().to_string();
    let field = match i.change.0 % 7 {
        0 => &mut back.crypto.cipher.message,
        1 => &mut back.crypto.checksum.message,
        2 => &mut iv,
        3 if !i.builder => back.vrf_root.as_mut().unwrap(),
        4 => {
            back.chain_id ^= 1 << (i.change.1 % 32);
            assert!(back.check_password(i.password).is_err(), "a changed chain id passes");
            return;
        }
        5 => {
            back.xmss_log_lifetime = Some((xmss_b + 1 + u32::from(i.change.1 % 32)) % 33);
            assert!(back.check_password(i.password).is_err(), "a changed height passes");
            return;
        }
        _ => &mut back.pubkey,
    };
    let at = usize::from(i.change.1) % field.len();
    let digit = u8::from_str_radix(&field[at..=at], 16).unwrap() ^ (i.change.2 % 15 + 1);
    field.replace_range(at..=at, &format!("{digit:x}"));
    back.crypto.cipher.params.insert("iv".into(), iv.into());
    assert!(back.check_password(i.password).is_err(), "a changed keystore passes the password check");
});
