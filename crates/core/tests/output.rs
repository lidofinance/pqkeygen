//! The output directory: file names, the manifest and what `write_key` does with files that are there.

use std::os::unix::fs::PermissionsExt;

use pqkeygen_backend::cpu::Cpu;
use pqkeygen_core::ckpt::CkptKey;
use pqkeygen_core::derive::{KeySeeds, MnemonicLanguage, Path};
use pqkeygen_core::ecc::{Ecc, Status};
use pqkeygen_core::keygen::{self, KeyOutput, KeySpec, Options, Report, Verification};
use pqkeygen_core::output::{self, KEYS_DIR, KeyEntry, Manifest, Names, NewKey, OlderKey, RunNotes, Written};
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
    // Back to leanVM's cache; another version, level or length gives nothing.
    assert_eq!(output::leanvm_cache(&tc).unwrap(), cache);
    for at in [0, 1] {
        let mut bad = tc.clone();
        bad[at] ^= 1;
        assert!(output::leanvm_cache(&bad).is_none());
    }
    assert!(output::leanvm_cache(&tc[..tc.len() - 1]).is_none());
}

/// The names of EthStaker's `save_signing_keystore`, `cache_path` and `signing_protection_path` for the same path and
/// time. ci/ethstaker-layout.py compares with the functions themselves.
#[test]
fn names_as_ethstaker_writes_them() {
    let n = Names::new(&Path::validator(560048, 7).unwrap(), 1_798_300_000);
    assert_eq!(n.keystore(), "keystore-m_5326_3600_560048_0_7-1798300000.json");
    assert_eq!(n.treecache(), "keystore-m_5326_3600_560048_0_7-1798300000.treecache");
    assert_eq!(n.signing_protection(), "signing_protection-m_5326_3600_560048_0_7-1798300000.json");
    assert_eq!(n.vrfcache(), "keystore-m_5326_3600_560048_0_7-1798300000.vrfcache");
    assert_eq!(n.xmsscache(), "keystore-m_5326_3600_560048_0_7-1798300000.xmsscache");
}

fn no_step(_: &str) {}

fn write(
    out: &std::path::Path,
    spec: &KeySpec,
    key: &KeyOutput,
    ks: Option<&keystore::Keystore>,
    run: &RunNotes,
) -> KeyEntry {
    let new = NewKey {
        spec,
        key,
        keystore: ks,
        gvr: None,
        backend: &cpu_info(),
        run,
        force: false,
        seed: None,
        second_copy_of: None,
    };
    match output::write_key(out, &new, &no_step).unwrap() {
        Written::New(e) => e,
        Written::Already(_) => panic!("already there"),
    }
}

/// A full key with made-up nodes, which `write_key` does not look into: the nodes go to the .treecache alone.
#[test]
fn a_full_key_stores_its_nodes_once() {
    let root = std::env::temp_dir().join(format!("pqkeygen-nodes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let key = KeyOutput {
        pubkey: [5; 40],
        vrf_root: [6; 40],
        xmss_cache: [vec![0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff], vec![7u8; 20 << 22]].concat(),
        vrf_cache: vec![8; 100],
        verification: Verification::default(),
        report: Report { passes: 2, ..Report::default() },
    };
    let spec = KeySpec { path: Path::validator(560048, 0).unwrap(), b: 32 };
    let ecc = Ecc { status: Status::Unknown, controllers: vec![], corrected: None, uncorrected: None };
    let run = RunNotes { time: 100, ecc, single_pass_accepted_by: None, mnemonic_languages: vec![] };
    let later = RunNotes { time: 200, ..run.clone() };
    let store = |force, run| {
        let new = NewKey {
            spec: &spec,
            key: &key,
            keystore: None,
            gvr: None,
            backend: &cpu_info(),
            run,
            force,
            seed: None,
            second_copy_of: None,
        };
        output::write_key(&root, &new, &no_step).unwrap()
    };
    let caches = || {
        let mut v: Vec<String> = std::fs::read_dir(root.join(KEYS_DIR))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    };
    let n = Names::new(&spec.path, 100);
    assert!(matches!(store(false, &run), Written::New(e) if e.treecache.is_some() && e.xmss_cache.is_none()));
    assert_eq!(caches(), [n.treecache(), n.vrfcache()]);
    let tc = std::fs::read(root.join(KEYS_DIR).join(n.treecache())).unwrap();
    assert_eq!(output::leanvm_cache(&tc).unwrap(), key.xmss_cache);
    // A second run without --force writes nothing.
    assert!(matches!(store(false, &later), Written::Already(e) if e.time == 100));
    assert_eq!(caches(), [n.treecache(), n.vrfcache()]);
    // --force keeps the time.
    assert!(matches!(store(true, &later), Written::New(e) if e.time == 100 && e.treecache.is_some()));
    assert_eq!(caches(), [n.treecache(), n.vrfcache()]);
    // The note of a second copy goes into the entry, and --force keeps it. It is no other build.
    let entry = || output::done(&root, &spec.path).unwrap().unwrap();
    let plain = entry();
    let older = OlderKey { folder: "pqkeygen-hoodi-90 (1)".into(), time: 90 };
    output::note_second_copies(&root, &[(spec.path, older.clone())]).unwrap();
    assert_eq!(entry().second_copy_of, Some(older.clone()));
    assert!(entry().same_build(&plain));
    store(true, &later);
    assert_eq!(entry().second_copy_of, Some(older));
    let bad = std::fs::read_to_string(root.join("manifest.json")).unwrap().replace("hoodi-90 (1)", "\\u001b[2J");
    assert!(Manifest::from_json(bad.as_bytes()).unwrap_err().contains("second_copy_of has no folder name"));
    // --force with another key: nothing changes.
    let other = KeyOutput { pubkey: [9; 40], vrf_cache: vec![1; 100], ..key };
    let new = NewKey {
        spec: &spec,
        key: &other,
        keystore: None,
        gvr: None,
        backend: &cpu_info(),
        run: &later,
        force: true,
        seed: None,
        second_copy_of: None,
    };
    let Err(e) = output::write_key(&root, &new, &no_step) else { panic!("another key was written") };
    assert!(e.to_string().contains("gives another key"), "{e}");
    assert_eq!(caches(), [n.treecache(), n.vrfcache()]);
    output::check_caches(&root, &output::done(&root, &spec.path).unwrap().unwrap()).unwrap();
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn files_manifest_and_modes() {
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
    assert!(output::done(&out, &spec.path).unwrap().is_none());
    let ecc =
        Ecc { status: Status::Present, controllers: vec!["mc0".into()], corrected: Some(2), uncorrected: Some(0) };
    let run = output::RunNotes {
        time: 1_798_300_000,
        ecc: ecc.clone(),
        single_pass_accepted_by: Some("flag".into()),
        mnemonic_languages: vec![MnemonicLanguage::Japanese],
    };
    write(&out, &spec, &key, Some(&ks), &run);
    let dir = out.join("validator_keys");
    let n = Names::new(&spec.path, 1_798_300_000);
    for file in [dir.join(n.xmsscache()), dir.join(n.vrfcache()), dir.join(n.keystore()), out.join("manifest.json")] {
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{}", file.display());
    }
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 3, "no .treecache for b < 32");
    assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o700);

    let m: KeyEntry = output::done(&out, &spec.path).unwrap().expect("the manifest lists the key");
    assert_eq!(m.path, "m/5326/3600/1/0/42");
    assert_eq!((m.chain_id, m.account, m.b, m.pruned), (1, 42, 12, true));
    assert_eq!(m.pubkey, hex::encode(&key.pubkey));
    assert_eq!(m.vrf_root, hex::encode(&key.vrf_root));
    let nodes = m.xmss_cache.as_ref().unwrap();
    assert_eq!((nodes.file.clone(), nodes.bytes), (n.xmsscache(), key.xmss_cache.len() as u64));
    assert_eq!(nodes.sha256, output::sha256_hex(&key.xmss_cache));
    assert_eq!(std::fs::read(dir.join(n.xmsscache())).unwrap(), key.xmss_cache);
    assert_eq!(std::fs::read(dir.join(n.vrfcache())).unwrap(), key.vrf_cache);
    assert_eq!(m.vrf_cache.sha256, output::sha256_hex(&key.vrf_cache));
    assert_eq!((m.keystore, m.time), (Some(n.keystore()), 1_798_300_000));
    assert_eq!(m.signing_protection, None, "no genesis validators root, no file");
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
    let m = output::done(&out, &spec.path).unwrap().unwrap();
    output::check_caches(&out, &m).unwrap();
    output::load_key(&out, &m, &seeds, &key.pubkey).unwrap();

    // Without ECC memory shown, the manifest says the ECC warning was given, and the non-ECC risk comes first.
    let unknown = Ecc { status: Status::Unknown, controllers: vec![], corrected: None, uncorrected: None };
    // No mnemonic (raw test seeds): "none".
    let run = output::RunNotes {
        time: 1,
        ecc: unknown.clone(),
        single_pass_accepted_by: Some("prompt".into()),
        mnemonic_languages: vec![],
    };
    let out2 = root.join("out2");
    let m2 = write(&out2, &spec, &key, None, &run);
    assert!(m2.ecc_warning && m2.ecc == "unknown");
    assert_eq!(m2.mnemonic_language, "none");
    // A mnemonic valid in two lists: both, joined with "|".
    let run = output::RunNotes {
        time: 1,
        ecc: unknown,
        single_pass_accepted_by: Some("prompt".into()),
        mnemonic_languages: vec![MnemonicLanguage::ChineseSimplified, MnemonicLanguage::ChineseTraditional],
    };
    let out3 = root.join("out3");
    assert_eq!(write(&out3, &spec, &key, None, &run).mnemonic_language, "chinese_simplified|chinese_traditional");
    let w = m2.passes.warning.as_deref().unwrap();
    assert!(w.starts_with("WARNING: NO ECC MEMORY"), "{w}");

    // A manifest is read only if it is whole and every name is the one the path and time give.
    let good: serde_json::Value = serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap();
    let parse = |v: &serde_json::Value| Manifest::from_json(&serde_json::to_vec(v).unwrap());
    parse(&good).unwrap();
    let evil = "../../elsewhere/keystore.json";
    type Edit = fn(&mut serde_json::Value, &str);
    let edits: [(Edit, &str); 9] = [
        (|v, _| v["manifest_version"] = 1.into(), "manifest_version 1"),
        (|v, _| v["keys"] = serde_json::json!([v["keys"][0], v["keys"][0]]), "listed twice"),
        (|v, evil| v["keys"][0]["keystore"] = evil.into(), "file name"),
        (|v, evil| v["keys"][0]["signing_protection"] = evil.into(), "file name"),
        (|v, evil| v["keys"][0]["xmss_cache"]["file"] = evil.into(), "file name"),
        (|v, _| v["keys"][0]["time"] = 5.into(), "file name"),
        (|v, _| v["keys"][0]["account"] = 43.into(), "chain_id, role and account"),
        (|v, _| v["keys"][0]["xmss_cache"] = serde_json::Value::Null, "one of treecache and xmss_cache"),
        (|v, _| v["keys"][0]["pubkey"] = "12".into(), "40 bytes"),
    ];
    for (edit, why) in edits {
        let mut v = good.clone();
        edit(&mut v, evil);
        let e = parse(&v).unwrap_err();
        assert!(e.contains(why), "{why}: {e}");
    }

    // A changed cache byte fails the bundle check.
    let mut c = key.vrf_cache.clone();
    c[9] ^= 1;
    std::fs::write(dir.join(n.vrfcache()), &c).unwrap();
    assert!(output::check_caches(&out, &m).is_err());
    assert!(output::load_key(&out, &m, &seeds, &key.pubkey).is_err());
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
