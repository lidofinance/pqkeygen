//! ERC-8519's full-key test vectors against a bundle the tool built for ERC-8517 test case 0 (mainnet, account 0,
//! the "abandon ... about" mnemonic, passphrase TREZOR). Building that key takes about 16 min on an RTX 5060 Ti, so
//! this test is ignored and reads the bundle from PQKEYGEN_TC0_BUNDLE (the m_5326_3600_1_0_0 directory):
//!
//!   pqkeygen generate --chain-id 1 --validators 0 --backend cuda --out OUT ...
//!   PQKEYGEN_TC0_BUNDLE=OUT/m_5326_3600_1_0_0 cargo test -p pqkeygen-core --test erc8519_full -- --ignored

use lean_xmss::internals::node;
use pqkeygen_core::keystore::Keystore;
use pqkeygen_core::output::{self, Manifest};

const PUBKEY: &str = "a981d7cfc5f9ca875237a6beb0db78ecc00eb892783b39ff49d3bd750b317fb11a4c1b5d14cf2666";
const PASSWORD: &str = "\u{1d531}\u{1d522}\u{1d530}\u{1d531}\u{1d52d}\u{1d51e}\u{1d530}\u{1d530}\u{1d534}\u{1d52c}\u{1d52f}\u{1d521}\u{1f511}";
const SECRET: &str = "78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1";

#[test]
#[ignore = "needs a full key bundle for ERC-8517 test case 0 (PQKEYGEN_TC0_BUNDLE)"]
fn full_key_matches_erc8519_vectors() {
    let dir = std::path::PathBuf::from(std::env::var("PQKEYGEN_TC0_BUNDLE").expect("PQKEYGEN_TC0_BUNDLE"));
    let m: Manifest = serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(m.path, "m/5326/3600/1/0/0");
    assert_eq!(m.pubkey, PUBKEY, "the ERC's test vector pubkey");
    output::check_bundle(&dir, &m).unwrap();

    // The keystore, if written with the ERC's test password, decrypts to the ERC's secret.
    if let Ok(json) = std::fs::read_to_string(dir.join("keystore.json")) {
        let ks = Keystore::from_json(&json).unwrap();
        assert_eq!(ks.pubkey, PUBKEY);
        assert_eq!(pqkeygen_core::hex::encode(&ks.decrypt(PASSWORD).unwrap()[..]), SECRET);
    }

    // The ERC's tree cache vector is at level 16: fold our level-10 nodes six levels up.
    let cache = std::fs::read(dir.join("xmss.cache")).unwrap();
    let pp: [u8; 20] = pqkeygen_core::hex::decode_array(&PUBKEY[..40]).unwrap();
    let mut level: Vec<[u8; 20]> = cache[8..].chunks(20).map(|c| c.try_into().unwrap()).collect();
    for l in 11..=16 {
        level = (0..level.len() / 2).map(|j| node(&pp, l, j as u32, &[level[2 * j], level[2 * j + 1]])).collect();
    }
    let tc16 = [&[1u8, 16][..], level.as_flattened()].concat();
    assert_eq!(tc16.len(), 1_310_722);
    assert_eq!(pqkeygen_core::hex::encode(&tc16[..8]), "01101d4c6def6454");
    assert_eq!(output::sha256_hex(&tc16), "5f05df9687a55a3415c5cf9c716babe4d2a5804f08958e5629c13b062d6db14d");

    // Our level-10 ERC tree cache, if written, is the same nodes as the leanVM cache.
    if let Ok(tc10) = std::fs::read(dir.join("keystore.treecache")) {
        assert_eq!(tc10, output::erc8519_tree_cache(&cache).unwrap());
    }
}
