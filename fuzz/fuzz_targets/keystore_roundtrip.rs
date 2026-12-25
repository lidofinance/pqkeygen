//! A keystore made from any secret, password, path and description: it parses back equal and gives the secret back,
//! and a changed ciphertext, checksum or public key is refused. The KDF runs at its lowest cost.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use pqkeygen_core::keystore::{Kdf, Keystore, encrypt_with};

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    secret: [u8; 32],
    pubkey: [u8; 40],
    salt: [u8; 32],
    iv: [u8; 16],
    scrypt: bool,
    /// Which field to change, the hex digit in it, and by how much.
    change: (u8, u8, u8),
    password: &'a str,
    path: &'a str,
    description: &'a str,
}

fuzz_target!(|i: Input| {
    let kdf = if i.scrypt { Kdf::Scrypt { log_n: 1, r: 1, p: 1 } } else { Kdf::Pbkdf2 { c: 1 } };
    let ks = encrypt_with(&i.secret, i.password, &i.pubkey, i.path, kdf, i.salt, i.iv, "uuid", i.description);
    let mut back = Keystore::from_json(&ks.to_json()).expect("our own keystore parses");
    assert_eq!(back, ks);
    assert_eq!(*back.decrypt(i.password).expect("the right password"), i.secret);

    let field = match i.change.0 % 3 {
        0 => &mut back.crypto.cipher.message,
        1 => &mut back.crypto.checksum.message,
        _ => &mut back.pubkey,
    };
    let at = usize::from(i.change.1) % field.len();
    let digit = u8::from_str_radix(&field[at..=at], 16).unwrap() ^ (i.change.2 % 15 + 1);
    field.replace_range(at..=at, &format!("{digit:x}"));
    assert!(back.decrypt(i.password).is_err(), "a changed keystore decrypts");
});
