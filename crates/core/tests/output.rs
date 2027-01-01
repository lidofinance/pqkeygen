//! The output directory: file names, the manifest and what `write_key` does with files that are there.

use std::os::unix::fs::PermissionsExt;

use pqkeygen_backend::cpu::Cpu;
use pqkeygen_core::ckpt::CkptKey;
use pqkeygen_core::derive::{KeySeeds, MnemonicLanguage, Path};
use pqkeygen_core::ecc::{Ecc, Status};
use pqkeygen_core::keygen::{self, KeyOutput, KeySpec, Options};
use pqkeygen_core::keystore::Public;
use pqkeygen_core::output::{self, KEYS_DIR, KeyEntry, Manifest, Names, NewKey, OlderKey, RunNotes, Written};
use pqkeygen_core::{cache, hex, keystore};

/// The header and the length of the two files at several heights, and what a reader refuses.
#[test]
fn erc8519_cache_layouts() {
    for (b, xmss_len, vrf_len, vrf_level) in [
        (32, 10_485_770, 2_621_450, 16),
        (17, 330, 10_250, 9),
        (16, 170, 10_250, 8),
        (13, 30, 2_570, 7),
        (0, 30, 50, 0),
    ] {
        let last = (((1u64 << b) - 1) as u32).to_le_bytes();
        let nodes: Vec<[u8; 20]> = (0..(xmss_len - 10) / 20).map(|j: usize| [j as u8; 20]).collect();
        let xmss = cache::xmss_file(b, &nodes);
        assert_eq!((xmss.len(), &xmss[..6], &xmss[6..10]), (xmss_len, &[1, 13, 0, 0, 0, 0][..], &last[..]));
        assert_eq!(cache::xmss_nodes(&xmss, b).unwrap(), nodes.as_flattened());
        let leanvm = [&[0; 4], &last[..], &vec![8; vrf_len - 10]].concat();
        let vrf = cache::vrf_file(b, &leanvm);
        assert_eq!((vrf.len(), &vrf[..6], &vrf[6..10]), (vrf_len, &[1, vrf_level, 0, 0, 0, 0][..], &last[..]));
        assert_eq!(cache::vrf_leanvm(&vrf, b).unwrap(), leanvm);

        type Read = fn(&[u8], u32) -> bool;
        let xmss_reads: Read = |c, b| cache::xmss_nodes(c, b).is_some();
        let vrf_reads: Read = |c, b| cache::vrf_leanvm(c, b).is_some();
        for (file, reads) in [(xmss, xmss_reads), (vrf, vrf_reads)] {
            assert!((0..=40).all(|other| reads(&file, other) == (other == b)), "another height than {b}");
            for at in 0..10 {
                let mut bad = file.clone();
                bad[at] ^= 1;
                assert!(!reads(&bad, b), "b = {b}, byte {at}");
            }
            // Too short, too long, the header from before ethereum/ERCs PR 2458, and leanVM's own file.
            assert!(!reads(&file[..file.len() - 1], b) && !reads(&[&file[..], &[0]].concat(), b));
            assert!(!reads(&[&file[..2], &file[10..]].concat(), b) && !reads(&file[2..], b) && !reads(&[], b));
        }
    }
}

/// The names of EthStaker's `save_signing_keystore`, `cache_path` and `signing_protection_path` for the same path and
/// time. ci/ethstaker-layout.py compares with the functions themselves.
#[test]
fn names_as_ethstaker_writes_them() {
    let n = Names::new(&Path::validator(560048, 7).unwrap(), 1_798_300_000);
    assert_eq!(n.keystore(), "keystore-m_5326_3600_560048_0_7_0-1798300000.json");
    assert_eq!(n.signing_protection(), "signing_protection-m_5326_3600_560048_0_7_0-1798300000.json");
    let named = |x: &str| format!("keystore-m_5326_3600_560048_0_7_0-1798300000.{x}");
    assert_eq!(n.caches(), [named("xmsscache"), named("vrfcache")]);
}

fn no_step(_: &str) {}

fn write(
    out: &std::path::Path,
    spec: &KeySpec,
    seeds: &KeySeeds,
    key: &KeyOutput,
    ks: Option<&keystore::Keystore>,
    run: &RunNotes,
) -> KeyEntry {
    let new = NewKey {
        spec,
        seeds,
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

/// A key without a keystore: the two caches and nothing else. Then runs over the finished key.
#[test]
fn a_finished_key_stays() {
    let root = std::env::temp_dir().join(format!("pqkeygen-nodes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let seeds = KeySeeds::from_account_seed(&[4; 32]);
    let spec = KeySpec { path: Path::validator(560048, 0).unwrap(), b: 12 };
    let key = build(&root.join("ckpt"), &seeds, &spec);
    let root = root.join("out");
    let ecc = Ecc { status: Status::Unknown, controllers: vec![], corrected: None, uncorrected: None };
    let run = RunNotes { time: 100, ecc, single_pass_accepted_by: None, mnemonic_languages: vec![] };
    let later = RunNotes { time: 200, ..run.clone() };
    let store = |force, run| {
        let new = NewKey {
            spec: &spec,
            seeds: &seeds,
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
    let mut files = Names::new(&spec.path, 100).caches();
    files.sort();
    let [vrf, xmss] = &files;
    assert!(matches!(store(false, &run), Written::New(e) if e.pruned && e.b == 12));
    assert_eq!(caches(), files);
    let read = |name: &String| std::fs::read(root.join(KEYS_DIR).join(name)).unwrap();
    assert_eq!(read(xmss), key.xmss_cache);
    assert_eq!(read(vrf), key.vrf_cache);
    // A second run without --force writes nothing.
    assert!(matches!(store(false, &later), Written::Already(e) if e.time == 100));
    assert_eq!(caches(), files);
    // --force keeps the time.
    assert!(matches!(store(true, &later), Written::New(e) if e.time == 100));
    assert_eq!(caches(), files);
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
    let seeds = KeySeeds::from_account_seed(&[5; 32]);
    let refuse = |seeds: &KeySeeds, key: &KeyOutput| {
        let new = NewKey {
            spec: &spec,
            seeds,
            key,
            keystore: None,
            gvr: None,
            backend: &cpu_info(),
            run: &later,
            force: true,
            seed: None,
            second_copy_of: None,
        };
        output::write_key(&root, &new, &no_step).map(|_| ()).unwrap_err().to_string()
    };
    let mut other = build(&root.join("ckpt"), &seeds, &spec);
    std::fs::remove_dir_all(root.join("ckpt")).unwrap();
    let e = refuse(&seeds, &other);
    assert!(e.contains("gives another key"), "{e}");
    // A cache that does not give the key is not stored.
    for (what, at) in [("XMSS cache", 10), ("VRF cache", 10), ("XMSS cache", 1), ("VRF cache", 6)] {
        let file = |k: &mut KeyOutput| {
            let f = if what == "XMSS cache" { &mut k.xmss_cache } else { &mut k.vrf_cache };
            f[at] ^= 1;
        };
        file(&mut other);
        let e = refuse(&seeds, &other);
        assert!(e.contains(&format!("the {what} does not fit the key")), "{e}");
        file(&mut other);
    }
    assert_eq!(caches(), files);
    output::check_caches(&root, &entry()).unwrap();
    std::fs::remove_dir_all(root.parent().unwrap()).unwrap();
}

fn build(ckpt: &std::path::Path, seeds: &KeySeeds, spec: &KeySpec) -> KeyOutput {
    let opts = Options { edac_dir: ckpt.join("no-edac"), ..Options::default() };
    keygen::build_key(seeds, spec, &mut Cpu::new(0), ckpt, &CkptKey::random().unwrap(), &opts, &|_| {}).unwrap()
}

#[test]
fn files_manifest_and_modes() {
    let root = std::env::temp_dir().join(format!("pqkeygen-output-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let seeds = KeySeeds::from_account_seed(&[3; 32]);
    let spec = KeySpec { path: Path::validator(560048, 42).unwrap(), b: 12 };
    let key = build(&root.join("ckpt"), &seeds, &spec);
    let public = Public { pubkey: &key.pubkey, xmss_b: 12, vrf: Some((&key.vrf_root, 12)) };
    let ks = keystore::encrypt(&[3; 32], "pw", &public, &spec.path, keystore::Kdf::PBKDF2).unwrap();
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
    write(&out, &spec, &seeds, &key, Some(&ks), &run);
    let dir = out.join("validator_keys");
    let n = Names::new(&spec.path, 1_798_300_000);
    for file in [dir.join(&n.caches()[0]), dir.join(&n.caches()[1]), dir.join(n.keystore()), out.join("manifest.json")]
    {
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{}", file.display());
    }
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 3);
    assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
    assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o700);

    let m: KeyEntry = output::done(&out, &spec.path).unwrap().expect("the manifest lists the key");
    assert_eq!(m.path, "m/5326/3600/560048/0/42/0");
    assert_eq!((m.chain_id, m.account, m.b, m.pruned), (560048, 42, 12, true));
    assert_eq!(m.pubkey, hex::encode(&key.pubkey));
    assert_eq!(m.vrf_root, hex::encode(&key.vrf_root));
    let nodes = &m.xmss_cache;
    assert_eq!((nodes.file.clone(), nodes.bytes), (n.caches()[0].clone(), key.xmss_cache.len() as u64));
    assert_eq!(nodes.sha256, output::sha256_hex(&key.xmss_cache));
    assert_eq!(std::fs::read(dir.join(&n.caches()[0])).unwrap(), key.xmss_cache);
    assert_eq!(std::fs::read(dir.join(&n.caches()[1])).unwrap(), key.vrf_cache);
    assert_eq!(m.vrf_cache.sha256, output::sha256_hex(&key.vrf_cache));
    assert_eq!((m.keystore, m.time), (Some(n.keystore()), 1_798_300_000));
    assert_eq!(m.signing_protection, None, "no genesis validators root, no file");
    assert_eq!(m.mnemonic_language, "japanese");
    // The number of threads is this computer's.
    assert_eq!(m.backend, key.report.builders.join(" + "));
    assert!(m.backend.starts_with("cpu: ") && m.backend.ends_with(" threads [xmss+vrf]"), "{}", m.backend);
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
    output::load_key(&out, &m, &seeds, &key.pubkey, &key.vrf_root).unwrap();
    let other_root = output::load_key(&out, &m, &seeds, &key.pubkey, &[1; 40]).map(|_| ()).unwrap_err();
    assert!(other_root.to_string().contains("is not the VRF cache of this key"), "{other_root}");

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
    let m2 = write(&out2, &spec, &seeds, &key, None, &run);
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
    assert_eq!(
        write(&out3, &spec, &seeds, &key, None, &run).mnemonic_language,
        "chinese_simplified|chinese_traditional"
    );
    let w = m2.passes.warning.as_deref().unwrap();
    assert!(w.starts_with("WARNING: NO ECC MEMORY"), "{w}");

    // A manifest is read only if it is whole and every name is the one the path and time give.
    let good: serde_json::Value = serde_json::from_slice(&std::fs::read(out.join("manifest.json")).unwrap()).unwrap();
    let parse = |v: &serde_json::Value| Manifest::from_json(&serde_json::to_vec(v).unwrap());
    parse(&good).unwrap();
    let evil = "../../elsewhere/keystore.json";
    type Edit = fn(&mut serde_json::Value, &str);
    let edits: [(Edit, &str); 14] = [
        (|v, _| v["manifest_version"] = 3.into(), "manifest_version 3, and this pqkeygen reads only 4"),
        (|v, _| v["keys"] = serde_json::json!([v["keys"][0], v["keys"][0]]), "listed twice"),
        (|v, evil| v["keys"][0]["keystore"] = evil.into(), "file name"),
        (|v, evil| v["keys"][0]["signing_protection"] = evil.into(), "file name"),
        (|v, evil| v["keys"][0]["xmss_cache"]["file"] = evil.into(), "file name"),
        (|v, _| v["keys"][0]["time"] = 5.into(), "file name"),
        (|v, _| v["keys"][0]["account"] = 43.into(), "chain_id, role, account and generation"),
        (|v, _| v["keys"][0]["pruned"] = false.into(), "pruned does not fit"),
        (|v, _| v["keys"][0]["b"] = 64.into(), "not from 0 to 32"),
        (|v, _| v["keys"][0]["b"] = 32.into(), "pruned does not fit"),
        (|v, _| v["keys"][0]["xmss_cache"] = serde_json::Value::Null, "null"),
        (|v, _| v["keys"][0]["pubkey"] = "12".into(), "40 bytes"),
        (|v, _| v["keys"][0]["path"] = "m/5326/3600/560048/0/42".into(), "chain_id, role, account and generation"),
        (
            |v, _| {
                v["keys"][0]["generation"] = 1.into();
                v["keys"][0]["path"] = "m/5326/3600/560048/0/42/1".into();
            },
            "generation 0 only",
        ),
    ];
    for (edit, why) in edits {
        let mut v = good.clone();
        edit(&mut v, evil);
        let e = parse(&v).unwrap_err();
        assert!(e.contains(why), "{why}: {e}");
    }

    // A changed cache byte fails the bundle check.
    let mut c = key.vrf_cache.clone();
    c[11] ^= 1;
    std::fs::write(dir.join(&n.caches()[1]), &c).unwrap();
    assert!(output::check_caches(&out, &m).is_err());
    assert!(output::load_key(&out, &m, &seeds, &key.pubkey, &key.vrf_root).is_err());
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
