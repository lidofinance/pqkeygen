//! The manifest.json of an output directory, from disk. For every manifest `from_json` accepts:
//! - every file name it gives is one name inside `validator_keys`, with the path and time of its key;
//! - the public keys are hex and no path is there twice;
//! - writing and parsing gives the same manifest.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqkeygen_core::hex;
use pqkeygen_core::output::Manifest;
use pqkeygen_fuzz::same;

fuzz_target!(|data: &[u8]| {
    let Ok(m) = Manifest::from_json(data) else { return };
    let mut paths = Vec::new();
    for k in &m.keys {
        let path = k.key_path().expect("a path").to_string();
        assert_eq!(path, k.path);
        let end = format!("-{}-{}.", path.replace('/', "_"), k.time);
        let names = [&k.nodes().file, &k.vrf_cache.file].into_iter().chain(&k.keystore).chain(&k.signing_protection);
        for n in names {
            assert!(!n.contains('/'), "{n}");
            let rest = n.strip_prefix("keystore").or_else(|| n.strip_prefix("signing_protection")).expect("a key file");
            assert!(rest.starts_with(&end), "{n}");
        }
        assert!([&k.pubkey, &k.vrf_root].iter().all(|h| hex::decode_array::<40>(h).is_some()));
        assert!(!paths.contains(&path), "{path} twice");
        paths.push(path);
    }
    let back = Manifest::from_json(m.to_json().as_bytes()).expect("our own manifest parses");
    assert!(same(&serde_json::to_value(&back).unwrap(), &serde_json::to_value(&m).unwrap()));
});
