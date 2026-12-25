//! A validator's manifest.json from disk, in the current format or an older one. For every manifest `from_json`
//! accepts, the pass count is at least 1, and writing and parsing gives the same manifest.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pqkeygen_core::output::Manifest;
use pqkeygen_fuzz::same;

fuzz_target!(|data: &[u8]| {
    let Ok(m) = Manifest::from_json(data) else { return };
    assert!(m.passes.passes >= 1);
    let first = serde_json::to_vec_pretty(&m).unwrap();
    let back = Manifest::from_json(&first).expect("our own manifest parses");
    assert!(same(&serde_json::to_value(&back).unwrap(), &serde_json::to_value(&m).unwrap()));
});
