//! ERC-8519's full-key test vectors against a bundle the tool built for ERC-8517 test case 0 (mainnet, account 0,
//! the "abandon ... about" mnemonic, passphrase TREZOR). Building that key takes about 16 min on an RTX 5060 Ti, so
//! this test is ignored and reads the key from PQKEYGEN_TC0_OUT, the output directory:
//!
//!   pqkeygen generate --network mainnet --validators 0 --backend cuda --out OUT ...
//!   PQKEYGEN_TC0_OUT=OUT cargo test -p pqkeygen-core --test erc8519_full -- --ignored

use lean_xmss::internals::node;
use pqkeygen_core::derive::{KeySeeds, Path, Role};
use pqkeygen_core::keystore::Keystore;
use pqkeygen_core::output;

const PUBKEY: &str = "a0269a5e0a6e89aa7d01e5b71fa2d2b1796734a007d57ef201f937965ddd48441e9ab761923d6b4f";
const PASSWORD: &str = "\u{1d531}\u{1d522}\u{1d530}\u{1d531}\u{1d52d}\u{1d51e}\u{1d530}\u{1d530}\u{1d534}\u{1d52c}\u{1d52f}\u{1d521}\u{1f511}";
const SECRET: &str = "ee1d40066f53bd0d20a88ab57c1280de92664310e9d761cbbdaeca74a4f423ee";

const VRF_SEED: &str = "e1519a65ee50baa9d450c011348cc35676a172de941b5f38b627e104001ede12";
const VRF_ROOT: &str = "52ab4f181f3a989d155dbe786814ad2be2f74e5321ce908cc2ab1c5df996f3f2dc01c333f8dffd3f";

#[test]
#[ignore = "needs a full key for ERC-8517 test case 0 (PQKEYGEN_TC0_OUT)"]
fn full_key_matches_erc8519_vectors() {
    let dir = std::path::PathBuf::from(std::env::var("PQKEYGEN_TC0_OUT").expect("PQKEYGEN_TC0_OUT"));
    let m = output::done(&dir, &Path::validator(1, 0).unwrap()).unwrap().expect("the key is in the manifest");
    assert_eq!(m.path, "m/5326/3600/1/0/0/0");
    assert_eq!((m.pubkey.as_str(), m.vrf_root.as_str()), (PUBKEY, VRF_ROOT), "the ERC's test vector");
    output::check_caches(&dir, &m).unwrap();
    let keys = dir.join(output::KEYS_DIR);

    // The keystore, if written with the ERC's test password, decrypts to the ERC's secret.
    if let Some(name) = &m.keystore {
        let json = std::fs::read_to_string(keys.join(name)).unwrap();
        let ks = Keystore::from_json(&json).unwrap();
        assert_eq!((ks.pubkey.as_str(), ks.vrf_root.as_deref()), (PUBKEY, Some(VRF_ROOT)));
        let secret = ks.decrypt(PASSWORD, 1, Role::Validator).unwrap();
        assert_eq!(pqkeygen_core::hex::encode(&secret[..]), SECRET);
        // The key loads from the two caches.
        let [pk, root] = [PUBKEY, VRF_ROOT].map(|h| pqkeygen_core::hex::decode_array(h).unwrap());
        let (sk, _) = output::load_key(&dir, &m, &KeySeeds::from_account_seed(&secret), &pk, &root).unwrap();
        assert_eq!(sk.public_key().to_bytes(), pk);
    }

    // The ERC's XMSS cache of this key is of level 16: fold our level-13 nodes three levels up.
    let cache = std::fs::read(keys.join(&m.xmss_cache.file)).unwrap();
    let pp: [u8; 20] = pqkeygen_core::hex::decode_array(&PUBKEY[..40]).unwrap();
    let nodes = pqkeygen_core::cache::xmss_nodes(&cache, 32).unwrap();
    let mut level: Vec<[u8; 20]> = nodes.chunks(20).map(|c| c.try_into().unwrap()).collect();
    for l in 14..=16 {
        level = (0..level.len() / 2).map(|j| node(&pp, l, j as u32, &[level[2 * j], level[2 * j + 1]])).collect();
    }
    let level16 = [&[1u8, 16, 0, 0, 0, 0, 255, 255, 255, 255][..], level.as_flattened()].concat();
    let vector = |cache: &[u8], len, start: &str, sha256: &str| {
        assert_eq!((cache.len(), pqkeygen_core::hex::encode(&cache[..16]).as_str()), (len, start));
        assert_eq!(output::sha256_hex(cache), sha256);
    };
    let sha256 = "493d77594a2128c6df22a9203de4bc0e0575e2341351c53f4d58092d11ccfc4c";
    vector(&level16, 1_310_730, "011000000000ffffffffb11f3f75e278", sha256);

    // The VRF cache is the ERC's file.
    let cache = std::fs::read(keys.join(&m.vrf_cache.file)).unwrap();
    let sha256 = "240ee01a47cc696cee78fb03c58b9dbb009cfb6a282137fcfe490da69896eb9f";
    vector(&cache, 2_621_450, "011000000000ffffffffedc3f6c1553e", sha256);
    // The ERC's changed cache: ed to ec in node 0.
    let mut bad = pqkeygen_core::cache::vrf_leanvm(&cache, 32).unwrap().to_vec();
    bad[8] = 0xec;
    let seed = pqkeygen_core::hex::decode_array(VRF_SEED).unwrap();
    let root = pqkeygen_core::hex::decode_array(VRF_ROOT).unwrap();
    assert!(lean_vrf::VrfKey::from_cache_bytes(seed, &root, &bad).is_none());
}

/// The ERC's XMSS cache of level 13, which is of the builder key, from the leanXMSS seed in its text:
///
///   S=52789e0af71ff8a311bb238c676102c07041405c3459462593751183b1914791
///   PQKEYGEN_ALLOW_TEST_SEEDS=1 pqkeygen build-test-seed --xmss-seed-hex $S --vrf-seed-hex $S --backend cuda --out OUT ...
///   PQKEYGEN_BUILDER_OUT=OUT cargo test -p pqkeygen-core --test erc8519_full -- --ignored builder
#[test]
#[ignore = "needs a full key for the ERC's builder seed (PQKEYGEN_BUILDER_OUT)"]
fn builder_cache_matches_erc8519_vector() {
    let dir = std::path::PathBuf::from(std::env::var("PQKEYGEN_BUILDER_OUT").expect("PQKEYGEN_BUILDER_OUT"));
    let m = output::done(&dir, &Path::validator(1, 0).unwrap()).unwrap().expect("the key is in the manifest");
    assert_eq!(m.pubkey, "ab64f6242ab6f940b5aef800a76804a47858437b985486d0f4e0a1d95a0e2042faa5c5693cd3702c");
    let cache = std::fs::read(dir.join(output::KEYS_DIR).join(&m.xmss_cache.file)).unwrap();
    assert_eq!(
        (cache.len(), pqkeygen_core::hex::encode(&cache[..16]).as_str()),
        (10_485_770, "010d00000000ffffffff6a11ced2ab94")
    );
    let sha256 = "447556c98e19b4688da1828dee7175131cb2bba8b0e275d33b438f7c37d22ace";
    assert_eq!(output::sha256_hex(&cache), sha256);
}
