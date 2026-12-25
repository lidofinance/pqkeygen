//! The public bundle and manifest of one validator.

use std::os::unix::fs::PermissionsExt;

use pqkeygen_backend::cpu::Cpu;
use pqkeygen_core::ckpt::CkptKey;
use pqkeygen_core::derive::{KeySeeds, MnemonicLanguage, Path};
use pqkeygen_core::ecc::{Ecc, Status};
use pqkeygen_core::keygen::{self, KeySpec, Options};
use pqkeygen_core::output::{self, Manifest};
use pqkeygen_core::{hex, keystore};

#[test]
fn erc8519_tree_cache_layout() {
    let cache = [vec![0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff], vec![7u8; 20 << 22]].concat();
    let tc = output::erc8519_tree_cache(&cache).unwrap();
    assert_eq!(tc.len(), 2 + 20 * (1 << 22));
    assert_eq!((tc[0], tc[1]), (1, 10), "version 1, level 10");
    assert_eq!(&tc[2..], &cache[8..]);
    // A pruned key's cache is not the full tree's: no ERC tree cache for it.
    let pruned = [vec![0, 0, 0, 0, 0xff, 0xff, 0, 0], vec![7u8; 20 << 6]].concat();
    assert!(output::erc8519_tree_cache(&pruned).is_none());
}

#[test]
fn bundle_files_manifest_and_modes() {
    let root = std::env::temp_dir().join(format!("pqkeygen-output-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let seeds = KeySeeds::from_account_seed(&[3; 32]);
    let spec = KeySpec { path: Path::validator(1, 42).unwrap(), b: 12 };
    let mut cpu = Cpu::new(0);
    let key = keygen::build_key(
        &seeds,
        &spec,
        &mut cpu,
        &root.join("ckpt"),
        &CkptKey::random().unwrap(),
        &Options { edac_dir: root.join("no-edac"), ..Options::default() },
        &|_| {},
    )
    .unwrap();
    let ks = keystore::encrypt(&[3; 32], "pw", &key.pubkey, &spec.path.to_string(), keystore::Kdf::PBKDF2).unwrap();
    let out = root.join("out");
    assert!(output::done(&out, &spec.path).is_none());
    let ecc =
        Ecc { status: Status::Present, controllers: vec!["mc0".into()], corrected: Some(2), uncorrected: Some(0) };
    let run = output::RunNotes {
        ecc: ecc.clone(),
        single_pass_accepted_by: Some("flag".into()),
        mnemonic_languages: vec![MnemonicLanguage::Japanese],
    };
    let dir = output::write_bundle(&out, &spec, &key, Some(&ks), false, &cpu_info(), &run).unwrap();
    assert_eq!(dir, out.join("m_5326_3600_1_0_42"));
    for name in ["xmss.cache", "vrf.cache", "keystore.json", "manifest.json"] {
        let mode = std::fs::metadata(dir.join(name)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{name}");
    }
    assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o700);
    assert!(!dir.join("keystore.treecache").exists(), "not asked for, and b < 32");

    let m: Manifest = output::done(&out, &spec.path).expect("manifest marks the validator done");
    assert_eq!(m.path, "m/5326/3600/1/0/42");
    assert_eq!((m.chain_id, m.account, m.b, m.pruned), (1, 42, 12, true));
    assert_eq!(m.pubkey, hex::encode(&key.pubkey));
    assert_eq!(m.vrf_root, hex::encode(&key.vrf_root));
    assert_eq!(m.xmss_cache.bytes, key.xmss_cache.len() as u64);
    assert_eq!(m.xmss_cache.sha256, output::sha256_hex(&std::fs::read(dir.join("xmss.cache")).unwrap()));
    assert_eq!(m.vrf_cache.sha256, output::sha256_hex(&std::fs::read(dir.join("vrf.cache")).unwrap()));
    assert_eq!(m.keystore.as_deref(), Some("keystore.json"));
    assert_eq!(m.mnemonic_language, "japanese");
    assert_eq!(m.backend, "cpu: 8 threads [xmss+vrf]");
    assert_eq!((m.vrf_choice.as_str(), m.vrf_backend.as_str()), ("auto", "cpu"));
    assert!(m.leanvm_commit.len() == 40 || m.leanvm_commit == "unknown");
    assert!(m.verification.cache_loaded && m.verification.independent_root);
    // The cpu backend: one pass by default.
    let ps = &m.passes;
    assert_eq!((ps.passes, ps.chosen_by.as_str()), (1, "default"));
    assert_eq!((ps.xmss_nodes_compared, ps.vrf_nodes_compared, ps.mismatches.len(), ps.extra_builds), (0, 0, 0, 0));
    assert_eq!(ps.warning.as_deref(), Some(output::single_pass_warning(&ecc).as_str()), "one pass: the risk is kept");
    assert_eq!(ps.single_pass_accepted_by.as_deref(), Some("flag"));
    assert_eq!((m.ecc.as_str(), m.ecc_corrected, m.ecc_uncorrected), ("present", Some(2), Some(0)));
    assert!(!m.ecc_warning, "EDAC shows ECC memory");
    assert_eq!((m.ecc_corrected_during, m.ecc_uncorrected_during), (None, None), "no EDAC at the test's path");
    output::check_bundle(&dir, &m).unwrap();

    // Without ECC memory shown, the manifest says the ECC warning was given, and the non-ECC risk comes first.
    let unknown = Ecc { status: Status::Unknown, controllers: vec![], corrected: None, uncorrected: None };
    // No mnemonic (raw test seeds): "none".
    let run = output::RunNotes {
        ecc: unknown.clone(),
        single_pass_accepted_by: Some("prompt".into()),
        mnemonic_languages: vec![],
    };
    let out2 = root.join("out2");
    output::write_bundle(&out2, &spec, &key, None, false, &cpu_info(), &run).unwrap();
    let m2 = output::done(&out2, &spec.path).unwrap();
    assert!(m2.ecc_warning && m2.ecc == "unknown");
    assert_eq!(m2.mnemonic_language, "none");
    // A mnemonic valid in two lists: both, joined with "|".
    let run = output::RunNotes {
        ecc: unknown,
        single_pass_accepted_by: Some("prompt".into()),
        mnemonic_languages: vec![MnemonicLanguage::ChineseSimplified, MnemonicLanguage::ChineseTraditional],
    };
    let out3 = root.join("out3");
    output::write_bundle(&out3, &spec, &key, None, false, &cpu_info(), &run).unwrap();
    assert_eq!(output::done(&out3, &spec.path).unwrap().mnemonic_language, "chinese_simplified|chinese_traditional");
    let w = m2.passes.warning.as_deref().unwrap();
    assert!(w.starts_with("WARNING: NO ECC MEMORY"), "{w}");

    // Manifests from before --passes still parse. The second pass on reads as 2 passes, off as 1, and a manifest
    // from before the second pass as 1 pass chosen by nothing.
    let json = std::fs::read(dir.join("manifest.json")).unwrap();
    let legacy = |second_pass: Option<serde_json::Value>| -> Manifest {
        let v: serde_json::Value = serde_json::from_slice(&json).unwrap();
        let mut o = v.as_object().unwrap().clone();
        let mut skip =
            vec!["passes", "ecc_warning", "ecc_corrected_during", "ecc_uncorrected_during", "mnemonic_language"];
        match second_pass {
            Some(sp) => {
                o.insert("second_pass".into(), sp);
            }
            None => skip.extend(["ecc", "ecc_corrected", "ecc_uncorrected"]),
        }
        let o: serde_json::Map<String, serde_json::Value> =
            o.into_iter().filter(|(k, _)| !skip.contains(&k.as_str())).collect();
        Manifest::from_json(&serde_json::to_vec(&o).unwrap()).unwrap()
    };
    let on = legacy(Some(serde_json::json!({
        "on": true, "chosen_by": "default", "xmss_nodes_compared": 4, "vrf_nodes_compared": 64,
        "mismatches": [{"tree": "xmss", "unit": 0, "node": 5, "wrong": "first", "bits": 1}],
        "warning": null, "off_accepted_by": null
    })));
    assert_eq!((on.passes.passes, on.passes.chosen_by.as_str()), (2, "default"));
    assert_eq!((on.passes.xmss_nodes_compared, on.passes.vrf_nodes_compared), (4, 64));
    let mm = &on.passes.mismatches[0];
    assert_eq!((mm.tree.as_str(), mm.unit, mm.node, mm.builds), ("xmss", 0, 5, 3));
    assert_eq!((mm.outvoted[0].build, mm.outvoted[0].bits), (1, 1), "the first build was outvoted");
    assert!(!on.ecc_warning);
    let off = legacy(Some(serde_json::json!({
        "on": false, "chosen_by": "flag", "xmss_nodes_compared": 0, "vrf_nodes_compared": 0, "mismatches": [],
        "warning": "WARNING: SECOND PASS OFF.", "off_accepted_by": "prompt"
    })));
    assert_eq!((off.passes.passes, off.passes.chosen_by.as_str()), (1, "flag"));
    assert_eq!(off.passes.single_pass_accepted_by.as_deref(), Some("prompt"));
    assert_eq!(off.passes.warning.as_deref(), Some("WARNING: SECOND PASS OFF."));
    let older = legacy(None);
    assert_eq!((older.passes.passes, older.passes.chosen_by.as_str()), (1, ""));
    assert_eq!((older.ecc.as_str(), older.ecc_corrected), ("", None));
    // Before other word lists, every mnemonic was English.
    assert_eq!((on.mnemonic_language.as_str(), older.mnemonic_language.as_str()), ("english", "english"));

    // A changed cache byte fails the bundle check.
    let mut c = std::fs::read(dir.join("vrf.cache")).unwrap();
    c[9] ^= 1;
    std::fs::write(dir.join("vrf.cache"), &c).unwrap();
    assert!(output::check_bundle(&dir, &m).is_err());
    std::fs::remove_dir_all(&root).unwrap();
}

fn cpu_info() -> pqkeygen_backend::BackendInfo {
    pqkeygen_backend::BackendInfo {
        kind: "cpu",
        device: "8 threads".into(),
        device_kind: pqkeygen_backend::DeviceKind::Cpu,
        xmss: true,
        vrf: true,
        vrf_auto_on_device: false,
    }
}
