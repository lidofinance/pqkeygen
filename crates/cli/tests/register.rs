//! `pqkeygen register` through the binary. TEST MNEMONIC AND TEST SEEDS ONLY.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use pqkeygen_core::derive::{self, KeySeeds, Path as KeyPath};
use pqkeygen_core::keystore::{self, Kdf};
use pqkeygen_core::protection::{self, Interchange, occasional_leaf};
use pqkeygen_core::register::{self, Eip8483};
use pqkeygen_core::{hex, output};
use serde_json::Value;

const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const CHAIN: u32 = 560048;
const PASSWORD: &str = "test password, not a real one";
/// Two BLS public keys in compressed form. Not real keys.
const BLS: [&str; 2] = [
    "0x8a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
    "0xa1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
];

fn bin() -> String {
    std::env::var("PQKEYGEN_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_pqkeygen").into())
}

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqkeygen-register-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn private(path: &Path, text: &str) -> PathBuf {
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path.to_path_buf()
}

fn run(mut c: impl std::borrow::BorrowMut<Command>) -> Output {
    let c = c.borrow_mut();
    let out = c.stdin(Stdio::null()).output().unwrap();
    eprintln!("{}", String::from_utf8_lossy(&out.stderr));
    out
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// `generate` of a pruned b = 12 bundle for accounts 0 and 1 of `chain` in `dir/out`, with no keystore.
fn generate_on(dir: &Path, chain: u32, extra: &[&str]) -> Output {
    let m = private(&dir.join("mnemonic.txt"), &format!("{MNEMONIC}\n"));
    let mut c = Command::new(bin());
    c.args(["generate", "--chain-id", &chain.to_string(), "--validators", "0..2", "--b", "12", "--pruned"])
        .args(["--no-keystore", "--allow-network", "--no-passphrase", "--i-accept-single-pass", "--mnemonic-file"])
        .arg(m)
        .arg("--out")
        .arg(dir.join("out"))
        .arg("--checkpoint-dir")
        .arg(dir.join("ckpt"))
        .args(extra);
    let o = run(c);
    assert!(o.status.success(), "{}", stderr(&o));
    o
}

/// The bundle of [`generate_on`] on hoodi, without the EIP-8559 files generate writes, so the tests start from keys
/// with no file.
fn generate(dir: &Path) {
    generate_on(dir, CHAIN, &[]);
    for a in 0..2 {
        std::fs::remove_file(output::validator_dir(&dir.join("out"), &path(a)).join("signing_protection.json"))
            .unwrap();
    }
}

fn bls_file(dir: &Path, keys: &[&str]) -> PathBuf {
    let text = format!("# validator BLS keys, account order\n\n{}\n", keys.join("\n"));
    private(&dir.join("bls.txt"), &text)
}

/// `register` for accounts 0..2 into `out`, with `extra` options.
fn register_cmd(dir: &Path, out: &Path, extra: &[&str]) -> Command {
    register_with(dir, out, "hegota-devnet-1", CHAIN, &BLS, extra)
}

fn register_with(dir: &Path, out: &Path, eip8483: &str, chain: u32, bls: &[&str], extra: &[&str]) -> Command {
    let mut c = Command::new(bin());
    c.args(["register", "--eip8483", eip8483, "--chain-id", &chain.to_string(), "--validators", "0..2"])
        .arg("--bls-pubkeys-file")
        .arg(bls_file(dir, bls))
        .arg("--out")
        .arg(out)
        .arg("--allow-network")
        .args(extra);
    c
}

fn from_mnemonic(dir: &Path) -> Vec<String> {
    let m = private(&dir.join("mnemonic.txt"), &format!("{MNEMONIC}\n"));
    vec![
        "--from-mnemonic".into(),
        "--b".into(),
        "12".into(),
        "--pruned".into(),
        "--no-passphrase".into(),
        "--i-accept-single-pass".into(),
        "--mnemonic-file".into(),
        m.to_str().unwrap().into(),
        "--checkpoint-dir".into(),
        dir.join("ckpt").to_str().unwrap().into(),
    ]
}

/// The only registration file in `out`, parsed.
fn registrations(out: &Path) -> Vec<Value> {
    let files: Vec<PathBuf> =
        std::fs::read_dir(out.join("pq_registrations")).unwrap().map(|e| e.unwrap().path()).collect();
    assert_eq!(files.len(), 1, "{files:?}");
    let name = files[0].file_name().unwrap().to_str().unwrap().to_string();
    assert!(name.starts_with("pq_registration_data-") && name.ends_with(".json"), "{name}");
    serde_json::from_slice::<Value>(&std::fs::read(&files[0]).unwrap()).unwrap().as_array().unwrap().clone()
}

fn path(account: u32) -> KeyPath {
    KeyPath::validator(CHAIN, account).unwrap()
}

fn gvr() -> [u8; 32] {
    protection::known_genesis_validators_root(CHAIN).unwrap()
}

/// Checks one entry as the contract would, and against the key's EIP-8559 file in `out`.
fn check_entry(e: &Value, out: &Path, account: u32, bls: &str) -> (u32, Vec<u8>) {
    let calldata = hex::decode(e["calldata"].as_str().unwrap()).unwrap();
    let leaf = register::check_validator_calldata(Eip8483::HegotaDevnet1, CHAIN.into(), &calldata).unwrap();
    assert_eq!(e["leaf_index"], leaf);
    let m = output::done(out, &path(account)).unwrap();
    let pk = hex::decode_array::<40>(&m.pubkey).unwrap();
    assert_eq!(e["xmss_pubkey"], format!("0x{}", m.pubkey));
    assert_eq!(e["vrf_root"], format!("0x{}", m.vrf_root));
    assert_eq!(e["bls_pubkey"], bls);
    assert_eq!(e["chain_id"], CHAIN);
    assert_eq!(e["network_name"], "hoodi");
    assert_eq!(calldata.len(), 2394);
    assert_eq!(&calldata[..48], &hex::decode(bls).unwrap()[..]);
    assert_eq!(&calldata[48..88], &pk);
    // The leaf is ERC-8570's for this message, on a key with no history.
    let bls48: [u8; 48] = hex::decode_array(bls).unwrap();
    let msg = register::pop_message(Eip8483::HegotaDevnet1, CHAIN.into(), &bls48, &pk);
    assert_eq!(Some(leaf), occasional_leaf(&msg, &[], 1 << 12));
    // The signature is leanVM's `sign` of that message at that leaf.
    let seeds = KeySeeds::from_account_seed(
        &derive::account_seed(&derive::mnemonic_to_seed(MNEMONIC, "").unwrap()[..], &path(account)).unwrap(),
    );
    let sk = lean_xmss::LeanXmssExpandedSecretKey::pruned(&seeds.xmss, 12).unwrap();
    assert_eq!(calldata[130..], lean_xmss::sign(&sk, &msg, leaf).to_bytes());
    (leaf, calldata)
}

fn history(file: &Path, account_pk: &str) -> Vec<(u32, u32)> {
    let f = protection::read(file, &gvr()).unwrap().expect("an EIP-8559 file");
    f.history(&hex::decode_array(account_pk).unwrap())
}

/// Writes an ERC-8519 keystore for a pruned test bundle, which generate never does, so keystore mode can be run on
/// a key that builds in a second. Cheap PBKDF2: test only.
fn add_keystore(out: &Path, account: u32) {
    let seed = derive::mnemonic_to_seed(MNEMONIC, "").unwrap();
    let account_seed = derive::account_seed(&seed[..], &path(account)).unwrap();
    let m = output::done(out, &path(account)).unwrap();
    let pk = hex::decode_array::<40>(&m.pubkey).unwrap();
    let ks =
        keystore::encrypt(&account_seed, PASSWORD, &pk, &path(account).to_string(), Kdf::Pbkdf2 { c: 16 }).unwrap();
    let dir = output::validator_dir(out, &path(account));
    std::fs::write(dir.join("keystore.json"), ks.to_json()).unwrap();
}

fn copy_bundle(from: &Path, to: &Path) {
    for a in 0..2 {
        let (src, dst) = (output::validator_dir(from, &path(a)), output::validator_dir(to, &path(a)));
        std::fs::create_dir_all(&dst).unwrap();
        for f in ["xmss.cache", "vrf.cache", "manifest.json", "keystore.json"] {
            std::fs::copy(src.join(f), dst.join(f)).unwrap();
        }
    }
}

#[test]
fn mnemonic_and_keystore_give_the_same_registration() {
    let dir = tmp("agree");
    generate(&dir);
    let out = dir.join("out");

    // From the mnemonic: the key is rebuilt and must match the bundle.
    let o = run(register_cmd(&dir, &out, &["--no-history"]).args(from_mnemonic(&dir)));
    assert!(o.status.success(), "{}", stderr(&o));
    let first = registrations(&out);
    assert_eq!(first.len(), 2);
    let mut calls = Vec::new();
    for a in 0..2u32 {
        let (leaf, calldata) = check_entry(&first[a as usize], &out, a, BLS[a as usize]);
        let file = output::validator_dir(&out, &path(a)).join("signing_protection.json");
        let pk = output::done(&out, &path(a)).unwrap().pubkey;
        assert_eq!(history(&file, &pk), vec![(leaf, leaf)], "the leaf is recorded");
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        let raw: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert_eq!(raw["metadata"]["interchange_format_version"], "6");
        assert_eq!(raw["metadata"]["genesis_validators_root"], format!("0x{}", hex::encode(&gvr())));
        assert_eq!(raw["data"][0]["pubkey"], format!("0x{pk}"));
        assert_eq!(raw["data"][0]["signed_blocks"], serde_json::json!([]));
        calls.push((leaf, calldata));
    }

    // From a keystore, in a copy of the bundle without the EIP-8559 files: the same leaves and the same bytes.
    for a in 0..2 {
        add_keystore(&out, a);
    }
    let out2 = dir.join("out2");
    copy_bundle(&out, &out2);
    let pw = private(&dir.join("pw.txt"), &format!("{PASSWORD}\n"));
    let ks_args = ["--no-history", "--keystore-password-file", pw.to_str().unwrap()];
    let o = run(register_cmd(&dir, &out2, &ks_args));
    assert!(o.status.success(), "{}", stderr(&o));
    let second = registrations(&out2);
    for a in 0..2usize {
        assert_eq!(hex::decode(second[a]["calldata"].as_str().unwrap()).unwrap(), calls[a].1, "account {a}");
    }

    // Again with the updated EIP-8559 files: the leaf is used, so the next one up is taken (ERC-8570).
    std::fs::remove_dir_all(out2.join("pq_registrations")).unwrap();
    let o = run(register_cmd(&dir, &out2, &ks_args[1..]));
    assert!(o.status.success(), "{}", stderr(&o));
    let third = registrations(&out2);
    for a in 0..2usize {
        let leaf = calls[a].0;
        assert_eq!(third[a]["leaf_index"], (leaf + 1) % (1 << 12));
        let file = output::validator_dir(&out2, &path(a as u32)).join("signing_protection.json");
        let pk = output::done(&out2, &path(a as u32)).unwrap().pubkey;
        assert_eq!(history(&file, &pk), vec![(leaf, leaf), ((leaf + 1) % 4096, (leaf + 1) % 4096)]);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn one_shared_signing_protection_file() {
    let dir = tmp("shared");
    generate(&dir);
    let out = dir.join("out");
    let file = dir.join("all-keys.json");
    let o = run(register_cmd(&dir, &out, &["--no-history", "--signing-protection", file.to_str().unwrap()])
        .args(from_mnemonic(&dir)));
    assert!(o.status.success(), "{}", stderr(&o));
    let regs = registrations(&out);
    for a in 0..2u32 {
        let pk = output::done(&out, &path(a)).unwrap().pubkey;
        let leaf = regs[a as usize]["leaf_index"].as_u64().unwrap() as u32;
        assert_eq!(history(&file, &pk), vec![(leaf, leaf)]);
        assert!(!output::validator_dir(&out, &path(a)).join("signing_protection.json").exists());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `generate` writes each new key's EIP-8559 file with the key and no used leaves, keeps a file that is there, and
/// writes none on a chain without a known genesis validators root unless given one.
#[test]
fn generate_writes_the_empty_signing_protection_file() {
    let dir = tmp("gen-sp");
    generate_on(&dir, CHAIN, &[]);
    let out = dir.join("out");
    for a in 0..2 {
        let pk = hex::decode_array::<40>(&output::done(&out, &path(a)).unwrap().pubkey).unwrap();
        let file = output::validator_dir(&out, &path(a)).join("signing_protection.json");
        let f = protection::read(&file, &gvr()).unwrap().unwrap();
        assert!(f.history(&pk).is_empty());
        assert!(f.to_json().contains(&format!("0x{}", hex::encode(&pk))));
    }
    // A rebuild keeps the file and the leaves it records.
    let f0 = output::validator_dir(&out, &path(0)).join("signing_protection.json");
    let pk0 = hex::decode_array::<40>(&output::done(&out, &path(0)).unwrap().pubkey).unwrap();
    let mut used = Interchange::new(gvr());
    used.record(&pk0, 7);
    protection::write(&f0, &used).unwrap();
    generate_on(&dir, CHAIN, &["--force"]);
    assert_eq!(protection::read(&f0, &gvr()).unwrap().unwrap().history(&pk0), vec![(7, 7)]);
    let _ = std::fs::remove_dir_all(&dir);

    let other = 32382;
    let dir = tmp("gen-sp-other");
    let o = generate_on(&dir, other, &[]);
    assert!(stderr(&o).contains("no EIP-8559 file is written"), "{}", stderr(&o));
    let p0 = KeyPath::validator(other, 0).unwrap();
    assert!(!output::validator_dir(&dir.join("out"), &p0).join("signing_protection.json").exists());
    let root = [0x42; 32];
    generate_on(&dir, other, &["--force", "--genesis-validators-root", &hex::encode(&root)]);
    let file = output::validator_dir(&dir.join("out"), &p0).join("signing_protection.json");
    assert!(protection::read(&file, &root).unwrap().is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn refusals() {
    let dir = tmp("refuse");
    generate(&dir);
    let out = dir.join("out");
    let mn = from_mnemonic(&dir);
    let fails = |c: &mut Command, why: &str| {
        let o = run(c);
        assert!(!o.status.success(), "should fail: {why}");
        assert!(stderr(&o).contains(why), "want {why:?} in {}", stderr(&o));
    };
    let no_file = |a: u32| !output::validator_dir(&out, &path(a)).join("signing_protection.json").exists();

    // No EIP-8559 file, nobody to confirm: nothing signed or written.
    fails(register_cmd(&dir, &out, &[]).args(&mn), "--no-history");
    assert!(no_file(0) && no_file(1) && !out.join("pq_registrations").exists());

    // Mainnet, until EIP-8483 is final.
    let mut mn_hist = vec!["--no-history"];
    mn_hist.extend(mn.iter().map(String::as_str));
    fails(&mut register_with(&dir, &out, "hegota-devnet-1", 1, &BLS, &mn_hist), "chain id 1 (mainnet): refused");

    // Wrong number of BLS keys, a bad key, a bad sweep threshold, an unknown version.
    fails(&mut register_with(&dir, &out, "hegota-devnet-1", CHAIN, &BLS[..1], &mn_hist), "1 BLS public keys for 2");
    let mut infinity = BLS[0].to_string();
    infinity.replace_range(2..4, "c0");
    fails(
        &mut register_with(&dir, &out, "hegota-devnet-1", CHAIN, &[&infinity, BLS[1]], &mn_hist),
        "point at infinity",
    );
    fails(&mut register_cmd(&dir, &out, &["--sweep-threshold", "20"]), "sweep threshold 20");
    fails(&mut register_with(&dir, &out, "mainnet", CHAIN, &BLS, &mn_hist), "unknown EIP-8483 version");
    assert!(no_file(0) && no_file(1) && !out.join("pq_registrations").exists());

    // An EIP-8559 file of another chain.
    let other = Interchange::new([0x99; 32]);
    let f0 = output::validator_dir(&out, &path(0)).join("signing_protection.json");
    protection::write(&f0, &other).unwrap();
    fails(&mut register_cmd(&dir, &out, &mn_hist), "another chain");

    // A key whose leaves are all used: refused, and its file is unchanged.
    let pk0 = hex::decode_array::<40>(&output::done(&out, &path(0)).unwrap().pubkey).unwrap();
    let mut used = Interchange::new(gvr());
    for leaf in 0..4096 {
        used.record(&pk0, leaf);
    }
    protection::write(&f0, &used).unwrap();
    let before = std::fs::read(&f0).unwrap();
    fails(&mut register_cmd(&dir, &out, &mn_hist), "used up");
    assert_eq!(std::fs::read(&f0).unwrap(), before);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The full 2^32-leaf test key (test-seed mode, `build-test-seed` output; skipped when missing): the history goes
/// to a file of the test, never into the shared bundle.
#[test]
fn full_test_key_from_its_bundle() {
    let Ok(bundle) = std::env::var("PQKEYGEN_FULL32_BUNDLE") else {
        eprintln!("skipped: PQKEYGEN_FULL32_BUNDLE is not set");
        return;
    };
    if !Path::new(&bundle).join("xmss.cache").exists() {
        eprintln!("skipped: no full32 bundle at {bundle}");
        return;
    }
    let dir = tmp("full32");
    let seed = hex::encode(b"full32-TEST-seed-NOT-A-REAL-KEY!");
    let file = dir.join("sp.json");
    let mut c = Command::new(bin());
    c.env("PQKEYGEN_ALLOW_TEST_SEEDS", "1")
        .args(["register", "--eip8483", "eip8483-pr12998", "--chain-id", "560048", "--validators", "0"])
        .args(["--xmss-seed-hex", &seed, "--vrf-seed-hex", &seed, "--bundle", &bundle])
        .arg("--bls-pubkeys-file")
        .arg(bls_file(&dir, &BLS[..1]))
        .arg("--signing-protection")
        .arg(&file)
        .arg("--out")
        .arg(&dir)
        .args(["--allow-network", "--no-history", "--sweep-threshold", "2048"]);
    let o = run(c);
    assert!(o.status.success(), "{}", stderr(&o));
    let regs = registrations(&dir);
    let calldata = hex::decode(regs[0]["calldata"].as_str().unwrap()).unwrap();
    let leaf = register::check_validator_calldata(Eip8483::Pr12998, 560048, &calldata).unwrap();
    assert!(leaf < 1 << 20);
    assert_eq!(calldata[128..130], [0x08, 0x00], "big-endian sweep threshold");
    let hoodi = protection::known_genesis_validators_root(560048).unwrap();
    let f = protection::read(&file, &hoodi).unwrap().unwrap();
    assert_eq!(f.history(&calldata[48..88].try_into().unwrap()), vec![(leaf, leaf)]);
    let _ = std::fs::remove_dir_all(&dir);
}
