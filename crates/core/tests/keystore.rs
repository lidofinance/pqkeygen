//! ERC-8519 keystore: the ERC's two test vectors, both ways, and round trips.

use pqkeygen_core::hex;
use pqkeygen_core::keystore::{self, Kdf, Keystore};

const PASSWORD: &str = "\u{1d531}\u{1d522}\u{1d530}\u{1d531}\u{1d52d}\u{1d51e}\u{1d530}\u{1d530}\u{1d534}\u{1d52c}\u{1d52f}\u{1d521}\u{1f511}";
const SECRET: &str = "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1";
const PUBKEY: &str = "a981d7cfc5f9ca875237a6beb0db78ecc00eb892783b39ff49d3bd750b317fb11a4c1b5d14cf2666";
const SALT: &str = "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3";
const IV: &str = "264daa3f303d7259501c93d997d84fe6";

const SCRYPT_VECTOR: &str = r#"{
    "crypto": {
        "kdf": {
            "function": "scrypt",
            "params": {"dklen": 64, "n": 262144, "p": 1, "r": 8,
                       "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"},
            "message": ""
        },
        "checksum": {"function": "sha256", "params": {},
                     "message": "94729b1baa92f72f74cebcb4e1b1ee188a69bc1bcd889975a29a94242ef80b14"},
        "cipher": {"function": "aes-256-ctr", "params": {"iv": "264daa3f303d7259501c93d997d84fe6"},
                   "message": "418939abcc4966a0a8e8a9963704429ba647c66579fe594b08964fa5dbce5fb2"}
    },
    "description": "This is a test keystore that uses scrypt to secure the secret.",
    "scheme": "leanxmss",
    "pubkey": "a981d7cfc5f9ca875237a6beb0db78ecc00eb892783b39ff49d3bd750b317fb11a4c1b5d14cf2666",
    "path": "m/5326/3600/1/0/0",
    "uuid": "8c5b9f4a-2f0e-4b6d-9a3c-1e7d5f2b8a60",
    "version": 5
}"#;

const PBKDF2_VECTOR: &str = r#"{
    "crypto": {
        "kdf": {
            "function": "pbkdf2",
            "params": {"dklen": 64, "c": 262144, "prf": "hmac-sha256",
                       "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"},
            "message": ""
        },
        "checksum": {"function": "sha256", "params": {},
                     "message": "3f25c8415d8756af1a0ee87d01b0b3adfb1b5df854dbc3b0115bc31e9024db7b"},
        "cipher": {"function": "aes-256-ctr", "params": {"iv": "264daa3f303d7259501c93d997d84fe6"},
                   "message": "8e4864769eed6c16d233a8f0a3ae8b273d0369f9acc79a562d171ab1b132e1b8"}
    },
    "description": "This is a test keystore that uses PBKDF2 to secure the secret.",
    "scheme": "leanxmss",
    "pubkey": "a981d7cfc5f9ca875237a6beb0db78ecc00eb892783b39ff49d3bd750b317fb11a4c1b5d14cf2666",
    "path": "m/5326/3600/1/0/0",
    "uuid": "3e1f7a92-6c4d-4b8e-b5a1-9d2c0f6e7b34",
    "version": 5
}"#;

#[test]
fn password_encoding_matches_the_erc() {
    assert_eq!(hex::encode(&keystore::encode_password(PASSWORD)), "7465737470617373776f7264f09f9491");
    // C0, DEL and C1 control codes are stripped.
    assert_eq!(&keystore::encode_password("a\u{0}b\u{7f}c\u{85}d\n")[..], b"abcd");
}

#[test]
fn decrypts_both_vectors() {
    for json in [SCRYPT_VECTOR, PBKDF2_VECTOR] {
        let ks = Keystore::from_json(json).unwrap();
        assert_eq!(hex::encode(&ks.decrypt(PASSWORD).unwrap()[..]), SECRET);
        assert!(ks.decrypt("wrong").is_err());
    }
}

#[test]
fn reproduces_both_vectors() {
    let secret: [u8; 32] = hex::decode_array(SECRET).unwrap();
    let pubkey: [u8; 40] = hex::decode_array(PUBKEY).unwrap();
    for (json, kdf) in [(SCRYPT_VECTOR, Kdf::SCRYPT), (PBKDF2_VECTOR, Kdf::PBKDF2)] {
        let want = Keystore::from_json(json).unwrap();
        let got = keystore::encrypt_with(
            &secret,
            PASSWORD,
            &pubkey,
            "m/5326/3600/1/0/0",
            kdf,
            hex::decode_array(SALT).unwrap(),
            hex::decode_array(IV).unwrap(),
            &want.uuid,
            &want.description,
        );
        assert_eq!(got, want);
        let reparsed: serde_json::Value = serde_json::from_str(&got.to_json()).unwrap();
        assert_eq!(reparsed, serde_json::from_str::<serde_json::Value>(json).unwrap());
    }
}

#[test]
fn checksum_covers_the_pubkey() {
    let mut ks = Keystore::from_json(PBKDF2_VECTOR).unwrap();
    ks.pubkey = PUBKEY.replace("a981", "a982");
    assert!(ks.decrypt(PASSWORD).is_err(), "a changed pubkey must fail the password check");
}

#[test]
fn round_trip_with_random_salt_and_iv() {
    let secret = [7u8; 32];
    let pubkey = [9u8; 40];
    let a = keystore::encrypt(&secret, "correct horse", &pubkey, "m/5326/3600/1/0/5", Kdf::PBKDF2).unwrap();
    let b = keystore::encrypt(&secret, "correct horse", &pubkey, "m/5326/3600/1/0/5", Kdf::PBKDF2).unwrap();
    assert_ne!(a.crypto.cipher.message, b.crypto.cipher.message, "fresh salt and IV each time");
    assert_ne!(a.uuid, b.uuid);
    for ks in [a, b] {
        let back = Keystore::from_json(&ks.to_json()).unwrap();
        assert_eq!(&back.decrypt("correct horse").unwrap()[..], &secret);
        assert_eq!(back.version, 5);
        assert_eq!(back.scheme, "leanxmss");
        assert_eq!(back.pubkey, hex::encode(&pubkey));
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
        ks.decrypt(PASSWORD).unwrap_err().to_string()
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
        let refused = Keystore::from_json(&json).and_then(|ks| ks.decrypt(PASSWORD).map(|_| ()));
        assert!(refused.is_err(), "accepted: {json}");
    }
}

/// 80 characters that are not 80 lower-case hex digits, all of which once passed: a 0x prefix (39 bytes), and signs.
#[test]
fn refuses_a_pubkey_that_is_not_80_hex_digits() {
    for start in ["0x", "+a", "A9"] {
        let json = PBKDF2_VECTOR.replace("\"a981", &format!("\"{start}81"));
        assert!(Keystore::from_json(&json).is_err(), "accepted a public key that starts with {start}");
    }
}
