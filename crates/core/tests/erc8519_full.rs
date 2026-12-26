//! ERC-8519's full-key test vectors against a bundle the tool built for ERC-8517 test case 0 (mainnet, account 0,
//! the "abandon ... about" mnemonic, passphrase TREZOR). Building that key takes about 16 min on an RTX 5060 Ti, so
//! this test is ignored and reads the key from PQKEYGEN_TC0_OUT, the output directory:
//!
//!   pqkeygen generate --network mainnet --validators 0 --backend cuda --out OUT ...
//!   PQKEYGEN_TC0_OUT=OUT cargo test -p pqkeygen-core --test erc8519_full -- --ignored

use lean_xmss::internals::node;
use pqkeygen_core::derive::{KeySeeds, Path};
use pqkeygen_core::keystore::Keystore;
use pqkeygen_core::output;

const PUBKEY: &str = "a981d7cfc5f9ca875237a6beb0db78ecc00eb892783b39ff49d3bd750b317fb11a4c1b5d14cf2666";
const PASSWORD: &str = "\u{1d531}\u{1d522}\u{1d530}\u{1d531}\u{1d52d}\u{1d51e}\u{1d530}\u{1d530}\u{1d534}\u{1d52c}\u{1d52f}\u{1d521}\u{1f511}";
const SECRET: &str = "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1";

#[test]
#[ignore = "needs a full key for ERC-8517 test case 0 (PQKEYGEN_TC0_OUT)"]
fn full_key_matches_erc8519_vectors() {
    let dir = std::path::PathBuf::from(std::env::var("PQKEYGEN_TC0_OUT").expect("PQKEYGEN_TC0_OUT"));
    let m = output::done(&dir, &Path::validator(1, 0).unwrap()).unwrap().expect("the key is in the manifest");
    assert_eq!(m.path, "m/5326/3600/1/0/0");
    assert_eq!(m.pubkey, PUBKEY, "the ERC's test vector pubkey");
    output::check_caches(&dir, &m).unwrap();
    let keys = dir.join(output::KEYS_DIR);

    // The keystore, if written with the ERC's test password, decrypts to the ERC's secret.
    if let Some(name) = &m.keystore {
        let json = std::fs::read_to_string(keys.join(name)).unwrap();
        let ks = Keystore::from_json(&json).unwrap();
        assert_eq!(ks.pubkey, PUBKEY);
        let secret = ks.decrypt(PASSWORD).unwrap();
        assert_eq!(pqkeygen_core::hex::encode(&secret[..]), SECRET);
        // leanVM loads the key from the .treecache and the .vrfcache.
        let pk = pqkeygen_core::hex::decode_array(PUBKEY).unwrap();
        let (sk, _) = output::load_key(&dir, &m, &KeySeeds::from_account_seed(&secret), &pk).unwrap();
        assert_eq!(sk.public_key().to_bytes(), pk);
    }

    // The ERC's tree cache vector is at level 16: fold our level-10 nodes six levels up.
    let tc10 = std::fs::read(keys.join(&m.treecache.as_ref().expect("a .treecache").file)).unwrap();
    let cache = output::leanvm_cache(&tc10).unwrap();
    let pp: [u8; 20] = pqkeygen_core::hex::decode_array(&PUBKEY[..40]).unwrap();
    let mut level: Vec<[u8; 20]> = cache[8..].chunks(20).map(|c| c.try_into().unwrap()).collect();
    for l in 11..=16 {
        level = (0..level.len() / 2).map(|j| node(&pp, l, j as u32, &[level[2 * j], level[2 * j + 1]])).collect();
    }
    let tc16 = [&[1u8, 16][..], level.as_flattened()].concat();
    assert_eq!(tc16.len(), 1_310_722);
    assert_eq!(pqkeygen_core::hex::encode(&tc16[..8]), "01101d4c6def6454");
    assert_eq!(output::sha256_hex(&tc16), "5f05df9687a55a3415c5cf9c716babe4d2a5804f08958e5629c13b062d6db14d");
}
