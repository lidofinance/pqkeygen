//! `pqkeygen register` through the binary. TEST MNEMONIC AND TEST SEEDS ONLY.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use lean_xmss::LeanXmssPublicKey;
use pqkeygen_core::cache;
use pqkeygen_core::derive::{self, KeySeeds, Path as KeyPath};
use pqkeygen_core::hex;
use pqkeygen_core::keystore::{self, Kdf, Public};
use pqkeygen_core::output::{self, KEYS_DIR, KeyEntry, Names};
use pqkeygen_core::protection::{self, Interchange, OCCASIONAL_COUNT, occasional_leaf};
use pqkeygen_core::register::{self, Eip8483};
use pqkeygen_core::signer::SigningKey;
use serde_json::Value;

const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
/// A network from a file, with a made-up genesis validators root: no built-in network has a known contract.
const CHAIN: u32 = 31337;
const ROOT: [u8; 32] = [0x21; 32];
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

/// The network file of [`CHAIN`], in EthStaker's format.
fn network_file(dir: &Path) -> PathBuf {
    let f = dir.join("network.json");
    let setting = serde_json::json!({
        "network_name": "pqkeygen-test", "genesis_fork_version": "20000910", "exit_fork_version": "40000910",
        "chain_id": CHAIN, "genesis_validator_root": hex::encode(&ROOT),
    });
    std::fs::write(&f, setting.to_string()).unwrap();
    f
}

/// A list of validators in EthStaker's --from_json format.
fn list_file(dir: &Path, data: Value) -> PathBuf {
    let f = dir.join("validators.json");
    std::fs::write(&f, serde_json::json!({ "role": "validator", "chain_id": CHAIN, "data": data }).to_string())
        .unwrap();
    f
}

/// `generate` of a pruned b = 16 bundle for accounts 0 and 1 in `dir/out`, with no keystore.
fn generate_with(dir: &Path, extra: &[&str]) -> Output {
    let file = network_file(dir);
    let o = run(generate_cmd(dir, &["--network-file", file.to_str().unwrap()], extra));
    assert!(o.status.success(), "{}", stderr(&o));
    o
}

fn generate_cmd(dir: &Path, network: &[&str], extra: &[&str]) -> Command {
    let m = private(&dir.join("mnemonic.txt"), &format!("{MNEMONIC}\n"));
    let mut c = Command::new(bin());
    c.arg("generate")
        .args(network)
        .args(["--validators", "0..2", "--b", "16", "--pruned"])
        .args(["--no-keystore", "--allow-network", "--no-passphrase", "--i-accept-single-pass", "--mnemonic-file"])
        .arg(m)
        .arg("--out")
        .arg(dir.join("out"))
        .arg("--checkpoint-dir")
        .arg(dir.join("ckpt"))
        .args(extra);
    c
}

/// The entry of a finished key.
fn entry(out: &Path, account: u32) -> KeyEntry {
    output::done(out, &path(account)).unwrap().expect("in the manifest")
}

/// The EIP-8559 file of a finished key.
fn sp(out: &Path, account: u32) -> PathBuf {
    out.join(KEYS_DIR).join(entry(out, account).names().signing_protection())
}

/// Takes the EIP-8559 files away and out of the manifest, as in a directory where nobody has them any more.
fn forget_histories(out: &Path) {
    let mut m = output::read_manifest(out).unwrap();
    for e in &mut m.keys {
        std::fs::remove_file(out.join(KEYS_DIR).join(e.signing_protection.take().unwrap())).unwrap();
    }
    std::fs::write(out.join("manifest.json"), m.to_json()).unwrap();
}

/// The bundle of [`generate_with`], without the EIP-8559 files generate writes, so the tests start from keys
/// with no file.
fn generate(dir: &Path) {
    generate_with(dir, &[]);
    forget_histories(&dir.join("out"));
}

/// `register` for accounts 0..2 into `out`, with `extra` options.
fn register_cmd(dir: &Path, out: &Path, extra: &[&str]) -> Command {
    let data = serde_json::json!([{ "pubkey": BLS[0], "index": 0 }, { "pubkey": BLS[1], "index": 1 }]);
    register_list(dir, out, data, extra)
}

/// `register` for a list of validators.
fn register_list(dir: &Path, out: &Path, data: Value, extra: &[&str]) -> Command {
    let mut c = register_bare(dir, out, data, extra);
    c.args(["--yes", "--not-in-signer"]);
    c
}

/// [`register_list`] with no question answered.
fn register_bare(dir: &Path, out: &Path, data: Value, extra: &[&str]) -> Command {
    let mut c = Command::new(bin());
    c.args(["register", "--registration-contract", "hegota-devnet-1", "--network-file"])
        .arg(network_file(dir))
        .arg("--from-json")
        .arg(list_file(dir, data))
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
        "16".into(),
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
    ROOT
}

/// Checks one entry as the contract would, and against the key's EIP-8559 file in `out`.
fn check_entry(e: &Value, out: &Path, account: u32, bls: &str) -> (u32, Vec<u8>) {
    let calldata = hex::decode(e["calldata"].as_str().unwrap()).unwrap();
    let leaf = register::check_validator_calldata(Eip8483::HegotaDevnet1, CHAIN.into(), &calldata).unwrap();
    assert_eq!(e["leaf_index"], leaf);
    let m = entry(out, account);
    let pk = hex::decode_array::<40>(&m.pubkey).unwrap();
    assert_eq!(e["xmss_pubkey"], format!("0x{}", m.pubkey));
    assert_eq!(e["vrf_root"], format!("0x{}", m.vrf_root));
    assert_eq!(e["bls_pubkey"], bls);
    assert_eq!(e["chain_id"], CHAIN);
    assert_eq!(e["network_name"], "pqkeygen-test");
    assert_eq!(calldata.len(), 2394);
    assert_eq!(&calldata[..48], &hex::decode(bls).unwrap()[..]);
    assert_eq!(&calldata[48..88], &pk);
    // The leaf is ERC-8570's for this message, on a key with no history.
    let bls48: [u8; 48] = hex::decode_array(bls).unwrap();
    let msg = register::pop_message(Eip8483::HegotaDevnet1, CHAIN.into(), &bls48, &pk);
    assert_eq!(Some(leaf), occasional_leaf(&msg, &[]));
    // The signature is leanVM's `sign` of that message at that leaf.
    let seeds = KeySeeds::from_account_seed(
        &derive::account_seed(&derive::mnemonic_to_seed(MNEMONIC, "").unwrap()[..], &path(account)).unwrap(),
    );
    let sk = lean_xmss::LeanXmssExpandedSecretKey::pruned(&seeds.xmss, 16).unwrap();
    assert_eq!(calldata[130..], lean_xmss::sign(&sk, &msg, leaf).to_bytes());
    (leaf, calldata)
}

/// ERC-8570's leaf for the proof of a key whose history has `used`.
fn next_leaf(pubkey: &str, bls: &str, used: u32) -> u32 {
    let (pk, bls) = (hex::decode_array(pubkey).unwrap(), hex::decode_array(bls).unwrap());
    let message = register::pop_message(Eip8483::HegotaDevnet1, CHAIN.into(), &bls, &pk);
    occasional_leaf(&message, &[(used, used)]).unwrap()
}

fn history(file: &Path, account_pk: &str) -> Vec<(u32, u32)> {
    let f = protection::read(file, &gvr()).unwrap().expect("an EIP-8559 file");
    f.history(&hex::decode_array(account_pk).unwrap())
}

/// Adds an ERC-8519 keystore to a key that [`generate_with`] made. `generate` has no KDF costs as low as the tests use.
fn add_keystore(out: &Path, path: &KeyPath, kdf: Kdf) {
    let seed = derive::mnemonic_to_seed(MNEMONIC, "").unwrap();
    let account_seed = derive::account_seed(&seed[..], path).unwrap();
    let mut all = output::read_manifest(out).unwrap();
    let m = all.get(path).unwrap().clone();
    let [pk, root] = [&m.pubkey, &m.vrf_root].map(|h| hex::decode_array::<40>(h).unwrap());
    let ks = keystore::encrypt(&account_seed, PASSWORD, &public(&pk, &root), path, kdf).unwrap();
    std::fs::write(out.join(KEYS_DIR).join(m.names().keystore()), ks.to_json()).unwrap();
    all.put(KeyEntry { keystore: Some(m.names().keystore()), ..m });
    std::fs::write(out.join("manifest.json"), all.to_json()).unwrap();
}

/// The public part of a trial key of height 16.
fn public<'a>(pubkey: &'a [u8; 40], vrf_root: &'a [u8; 40]) -> Public<'a> {
    Public { pubkey, xmss_b: 16, vrf: Some((vrf_root, 16)) }
}

/// Copies `out` without the EIP-8559 files and registrations.
fn copy_without_history(from: &Path, to: &Path) {
    std::fs::create_dir_all(to.join(KEYS_DIR)).unwrap();
    std::fs::copy(from.join("manifest.json"), to.join("manifest.json")).unwrap();
    for f in std::fs::read_dir(from.join(KEYS_DIR)).unwrap().map(|e| e.unwrap().path()) {
        if !f.to_str().unwrap().ends_with(".lock") {
            std::fs::copy(&f, to.join(KEYS_DIR).join(f.file_name().unwrap())).unwrap();
        }
    }
    forget_histories(to);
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
        let file = sp(&out, a);
        let pk = entry(&out, a).pubkey;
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
        add_keystore(&out, &path(a), Kdf::Pbkdf2 { c: 16 });
    }
    let out2 = dir.join("out2");
    copy_without_history(&out, &out2);
    let pw = private(&dir.join("pw.txt"), &format!("{PASSWORD}\n"));
    let ks_args = ["--no-history", "--keystore-password-file", pw.to_str().unwrap()];
    let o = run(register_cmd(&dir, &out2, &ks_args));
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(stderr(&o).contains("WARNING: TRIAL KEYS of height 16, for development networks only"), "{}", stderr(&o));
    let second = registrations(&out2);
    for a in 0..2usize {
        assert_eq!(hex::decode(second[a]["calldata"].as_str().unwrap()).unwrap(), calls[a].1, "account {a}");
    }

    // With the updated EIP-8559 files and the registration lost, the leaf is used, and ERC-8570 gives another one.
    std::fs::remove_dir_all(out2.join("pq_registrations")).unwrap();
    let o = run(register_cmd(&dir, &out2, &ks_args[1..]));
    assert!(o.status.success(), "{}", stderr(&o));
    let third = registrations(&out2);
    for a in 0..2usize {
        let leaf = calls[a].0;
        let next = next_leaf(&entry(&out2, a as u32).pubkey, BLS[a], leaf);
        assert_eq!(third[a]["leaf_index"], next);
        let file = sp(&out2, a as u32);
        let pk = entry(&out2, a as u32).pubkey;
        assert_eq!(history(&file, &pk), vec![(leaf, leaf), (next, next)]);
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
        let pk = entry(&out, a).pubkey;
        let leaf = regs[a as usize]["leaf_index"].as_u64().unwrap() as u32;
        assert_eq!(history(&file, &pk), vec![(leaf, leaf)]);
        assert!(!sp(&out, a).exists());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `generate` writes each new key's EIP-8559 file with the key and no used leaves, and keeps a file that is there.
#[test]
fn generate_writes_the_empty_signing_protection_file() {
    let dir = tmp("gen-sp");
    generate_with(&dir, &[]);
    let out = dir.join("out");
    for a in 0..2 {
        let pk = hex::decode_array::<40>(&entry(&out, a).pubkey).unwrap();
        let file = sp(&out, a);
        let f = protection::read(&file, &gvr()).unwrap().unwrap();
        assert!(f.history(&pk).is_empty());
        assert!(f.to_json().contains(&format!("0x{}", hex::encode(&pk))));
    }
    // A rebuild keeps the file and the leaves it records.
    let f0 = sp(&out, 0);
    let pk0 = hex::decode_array::<40>(&entry(&out, 0).pubkey).unwrap();
    let mut used = Interchange::new(gvr());
    used.record(&pk0, 7);
    protection::write(&f0, &used).unwrap();
    generate_with(&dir, &["--force"]);
    assert_eq!(protection::read(&f0, &gvr()).unwrap().unwrap().history(&pk0), vec![(7, 7)]);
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
    let no_file = |a: u32| !sp(&out, a).exists();

    // No EIP-8559 file, nobody to confirm: nothing signed or written.
    fails(register_cmd(&dir, &out, &[]).args(&mn), "--no-history");
    assert!(no_file(0) && no_file(1) && !out.join("pq_registrations").exists());

    let mut mn_hist = vec!["--no-history"];
    mn_hist.extend(mn.iter().map(String::as_str));
    // An EIP-8559 file of another chain.
    let mut other = Interchange::new([0x99; 32]);
    let f0 = sp(&out, 0);
    other.add_key(&hex::decode_array(&entry(&out, 0).pubkey).unwrap());
    protection::write(&f0, &other).unwrap();
    fails(&mut register_cmd(&dir, &out, &mn_hist), "another chain");

    // A key whose leaves are all used: refused, and its file is unchanged.
    let pk0 = hex::decode_array::<40>(&entry(&out, 0).pubkey).unwrap();
    let mut used = Interchange::new(gvr());
    for leaf in 0..OCCASIONAL_COUNT {
        used.record(&pk0, leaf);
    }
    protection::write(&f0, &used).unwrap();
    let before = std::fs::read(&f0).unwrap();
    fails(&mut register_cmd(&dir, &out, &mn_hist), "used up");
    assert_eq!(std::fs::read(&f0).unwrap(), before);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Keys 0 and 1 with keystores, and the file with their password.
fn with_keystores(dir: &Path) -> (PathBuf, String) {
    generate_with(dir, &[]);
    let out = dir.join("out");
    for a in 0..2 {
        add_keystore(&out, &path(a), Kdf::Pbkdf2 { c: 16 });
    }
    let pw = private(&dir.join("pw.txt"), &format!("{PASSWORD}\n"));
    (out, pw.to_str().unwrap().to_string())
}

/// Every registration file of `out`, oldest first.
fn files(out: &Path) -> Vec<PathBuf> {
    let Ok(d) = std::fs::read_dir(out.join("pq_registrations")) else { return vec![] };
    let mut v: Vec<PathBuf> = d.map(|e| e.unwrap().path()).collect();
    v.sort();
    v
}

fn newest(out: &Path) -> Vec<register::Entry> {
    register::read_entries(&std::fs::read(files(out).last().unwrap()).unwrap()).unwrap()
}

/// The command fails, says `why` and signs nothing: no file of `out` changes.
fn refused(c: &mut Command, out: &Path, why: &str) {
    let used = [0, 1].map(|a| std::fs::read(sp(out, a)).ok());
    let before = files(out);
    let o = run(c);
    let log = stderr(&o);
    assert!(!o.status.success() && log.contains(why), "want {why:?} in {log}");
    assert_eq!([0, 1].map(|a| std::fs::read(sp(out, a)).ok()), used, "{why}");
    assert_eq!(files(out), before, "{why}");
}

/// A key signs once for a validator and a contract. A changed sweep threshold gives a new call with the old proof.
#[test]
fn a_registered_key_does_not_sign_again() {
    let dir = tmp("once");
    let (out, pw) = with_keystores(&dir);
    let extra = ["--keystore-password-file", &pw];
    let one = |sweep: Option<u16>| {
        let mut e = serde_json::json!({ "pubkey": BLS[0], "index": 0 });
        if let Some(s) = sweep {
            e["sweep_threshold"] = s.into();
        }
        serde_json::json!([e])
    };
    let used = |a| history(&sp(&out, a), &entry(&out, a).pubkey);
    assert!(run(register_list(&dir, &out, one(None), &extra)).status.success());
    let first = newest(&out)[0].clone();
    let leaf = used(0);

    // Again: no new file is written. The password is needed, because the keystore says which VRF root is right.
    refused(&mut register_list(&dir, &out, one(None), &[]), &out, "pass --keystore-password-file");
    let o = run(register_list(&dir, &out, one(None), &extra));
    assert!(o.status.success() && stderr(&o).contains("0 signed, 1 signed before"), "{}", stderr(&o));
    assert_eq!((files(&out).len(), used(0)), (1, leaf.clone()));

    // Another sweep threshold needs --accept-changes, and then the old signature is in a new call.
    refused(&mut register_list(&dir, &out, one(Some(64)), &extra), &out, "Pass --accept-changes");
    let o = run(register_list(&dir, &out, one(Some(64)), &extra).arg("--accept-changes"));
    assert!(stderr(&o).contains("CHANGED: the sweep threshold was 0 ETH, now 64 ETH"), "{}", stderr(&o));
    assert!(o.status.success());
    let second = newest(&out)[0].clone();
    assert_eq!(files(&out).len(), 2, "the old file stays");
    assert_eq!(second.registration.request.sweep_threshold, 64);
    assert_eq!(second.registration.signature, first.registration.signature);
    let (a, b) = (&first.registration.calldata, &second.registration.calldata);
    assert_eq!((&a[..128], &a[130..], &b[128..130]), (&b[..128], &b[130..], &[64, 0][..]));
    assert_eq!(used(0), leaf);

    // The other validator joins: the new file has both.
    let o = run(register_list(&dir, &out, serde_json::json!([{ "pubkey": BLS[1], "index": 1 }]), &extra));
    assert!(o.status.success(), "{}", stderr(&o));
    let both = newest(&out);
    assert_eq!(both.iter().map(|e| e.index).collect::<Vec<_>>(), [0, 1]);
    assert_eq!(both[0].registration.request.sweep_threshold, 64);
    assert_eq!((used(0), used(1).len()), (leaf, 1));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A key index stays with its validator. A validator may get another key, which the operator has to accept.
#[test]
fn links_between_keys_and_validators() {
    let dir = tmp("links");
    let (out, pw) = with_keystores(&dir);
    let extra = ["--keystore-password-file", &pw, "--accept-changes"];
    let list = |bls: &str, index: u32| serde_json::json!([{ "pubkey": bls, "index": index }]);
    assert!(run(register_list(&dir, &out, list(BLS[0], 0), &extra)).status.success());
    refused(&mut register_list(&dir, &out, list(BLS[1], 0), &extra), &out, "this key has signed for the validator");
    // Also for another contract version.
    let mut other = register_list(&dir, &out, list(BLS[1], 0), &extra);
    let args: Vec<_> = other
        .get_args()
        .map(|a| if a == "hegota-devnet-1" { "hegota-devnet-2".into() } else { a.to_owned() })
        .collect();
    other = Command::new(bin());
    refused(other.args(args), &out, "this key has signed for the validator");

    refused(&mut register_list(&dir, &out, list(BLS[0], 1), &extra[..2]), &out, "Pass --accept-changes");
    let o = run(register_list(&dir, &out, list(BLS[0], 1), &extra));
    assert!(stderr(&o).contains("CHANGED: the key of this validator was index 0, now 1"), "{}", stderr(&o));
    assert_eq!(newest(&out).iter().map(|e| e.index).collect::<Vec<_>>(), [1], "one key for one validator");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn nothing_is_signed_without_an_answer() {
    let dir = tmp("answers");
    let (out, pw) = with_keystores(&dir);
    let data = serde_json::json!([{ "pubkey": BLS[0], "index": 0 }]);
    let extra = ["--keystore-password-file", &pw];
    let bare = |more: &[&str]| register_bare(&dir, &out, data.clone(), &[&extra[..], more].concat());
    refused(&mut bare(&[]), &out, "Pass --yes");
    refused(&mut bare(&["--yes"]), &out, "Pass --not-in-signer");
    // The key is in a signer: its export has the leaves, and both files get all of them.
    let k = entry(&out, 0);
    let pk = hex::decode_array::<40>(&k.pubkey).unwrap();
    let export = dir.join("export.json");
    protection::write(&export, &Interchange::new(gvr())).unwrap();
    let given = ["--yes", "--signing-protection", export.to_str().unwrap()];
    refused(&mut bare(&given), &out, "Pass --no-history");
    let mut h = Interchange::new(gvr());
    h.record(&pk, 1 << 21);
    protection::write(&export, &h).unwrap();
    let o = run(bare(&given));
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(history(&sp(&out, 0), &k.pubkey).contains(&(1 << 21, 1 << 21)));
    assert_eq!(history(&export, &k.pubkey).len(), 2);
    let log = stderr(&o);
    for want in ["pqkeygen-test (chain id 31337)", "0x8874C93c00294137fc7f76089058d1cdf40A8483", "0.0005 ETH"] {
        assert!(log.contains(want), "{log}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lists_that_are_refused() {
    let dir = tmp("lists");
    let (out, pw) = with_keystores(&dir);
    let extra = ["--keystore-password-file", pw.as_str()];
    let two = |b: Value| serde_json::json!([{ "pubkey": BLS[0], "index": 0 }, b]);
    for (second, why) in [
        (serde_json::json!({ "pubkey": BLS[1] }), "data[1]: no index"),
        (serde_json::json!({ "pubkey": BLS[1], "index": 0 }), "data[1]: the same index 0 as data[0]"),
        (serde_json::json!({ "pubkey": BLS[0], "index": 1 }), "data[1]: the same pubkey as data[0]"),
        (serde_json::json!({ "pubkey": BLS[1], "consolidation_target": BLS[0] }), "data[1]: consolidation_target"),
        (serde_json::json!({ "pubkey": BLS[1], "index": 7 }), "has no key for index 7"),
    ] {
        refused(&mut register_list(&dir, &out, two(second), &extra), &out, why);
    }
    let good = serde_json::json!([{ "pubkey": BLS[0], "index": 0 }]);
    refused(
        &mut register_list(&dir, &out, good.clone(), &[&extra[..], &["--start-index", "0"]].concat()),
        &out,
        "--start-index does not go with this file",
    );
    // Another chain, and a builder.
    for (doc, why) in [
        (serde_json::json!({ "role": "validator", "chain_id": 560048, "data": good }), "for chain id 560048"),
        (serde_json::json!({ "role": "builder", "chain_id": CHAIN, "data": good }), "no builder keys"),
    ] {
        let mut c = register_list(&dir, &out, good.clone(), &extra);
        std::fs::write(dir.join("validators.json"), doc.to_string()).unwrap();
        refused(&mut c, &out, why);
    }
    // A registration file that pqkeygen did not write could hold leaves of these keys.
    std::fs::create_dir_all(out.join("pq_registrations")).unwrap();
    std::fs::write(out.join("pq_registrations/pq_registration_data-5.json"), "[{\"role\":\"validator\"}]").unwrap();
    refused(&mut register_list(&dir, &out, good, &extra), &out, "pqkeygen did not make this file");
    let _ = std::fs::remove_dir_all(&dir);
}

fn deposit_file(dir: &Path, keys: &[&str]) -> PathBuf {
    let one = |k: &&str| {
        serde_json::json!({
            "pubkey": k[2..], "withdrawal_credentials": format!("02{}", "11".repeat(31)), "amount": 32000000000u64,
            "signature": "00", "fork_version": "20000910", "network_name": "pqkeygen-test",
        })
    };
    let f = dir.join("deposit_data-1.json");
    std::fs::write(&f, serde_json::to_string(&keys.iter().map(one).collect::<Vec<_>>()).unwrap()).unwrap();
    f
}

/// A deposit file as it is: the order gives the index, from --start-index. The same list from `validators-file` gives the
/// same registrations, and `check-registration` accepts them.
#[test]
fn deposit_file_validators_file_and_check() {
    let dir = tmp("deposit");
    let (out, pw) = with_keystores(&dir);
    let deposits = deposit_file(&dir, &[BLS[1], BLS[0]]);
    let mut c = register_list(&dir, &out, serde_json::json!([]), &["--keystore-password-file", &pw]);
    std::fs::copy(&deposits, dir.join("validators.json")).unwrap();
    let o = run(&mut c);
    assert!(o.status.success() && stderr(&o).contains("WARNING: this is a deposit file"), "{}", stderr(&o));
    let regs = newest(&out);
    let bls: Vec<String> =
        regs.iter().map(|e| format!("0x{}", hex::encode(&e.registration.request.bls_pubkey))).collect();
    assert_eq!(bls, [BLS[1], BLS[0]]);

    let net = network_file(&dir);
    let list = dir.join("made.json");
    let make = |from: &[&str]| {
        let _ = std::fs::remove_file(&list);
        let o = run(Command::new(bin())
            .args(["validators-file", "--network-file"])
            .arg(&net)
            .args(from)
            .arg("--out")
            .arg(&list));
        (o.status.success(), String::from_utf8_lossy(&o.stdout).into_owned() + &stderr(&o))
    };
    let (ok, text) = make(&["--deposit-data", deposits.to_str().unwrap()]);
    assert!(ok, "{text}");
    let code = text.lines().find(|l| l.starts_with("List code")).unwrap().to_string();
    assert!(
        run(register_list(&dir, &out, serde_json::json!([]), &[]).arg("--start-index").arg("0")).status.code()
            == Some(1)
    );
    std::fs::copy(&list, dir.join("validators.json")).unwrap();
    let mut c = Command::new(bin());
    c.args(["register", "--yes", "--allow-network", "--registration-contract", "hegota-devnet-1", "--network-file"]);
    c.arg(&net).arg("--from-json").arg(&list).arg("--out").arg(&out);
    let o = run(c.args(["--keystore-password-file", &pw]));
    assert!(o.status.success() && stderr(&o).contains("0 signed, 2 signed before"), "{}", stderr(&o));
    assert!(stderr(&o).contains(&code), "the same code on both screens");

    // The same list from public keys, as a text and as a JSON list.
    std::fs::write(dir.join("keys.txt"), format!("# signer\n{}\n{}\n", BLS[1], BLS[0])).unwrap();
    std::fs::write(dir.join("keys.json"), serde_json::json!([BLS[1], BLS[0]]).to_string()).unwrap();
    for f in ["keys.txt", "keys.json"] {
        let (ok, text) = make(&["--pubkeys", dir.join(f).to_str().unwrap()]);
        assert!(ok && text.contains(&code), "{text}");
    }
    // Refused: a key twice, no overwrite, the wrong network.
    let twice = deposit_file(&dir, &[BLS[0], BLS[0]]);
    let (ok, text) = make(&["--deposit-data", twice.to_str().unwrap()]);
    assert!(!ok && text.contains("[1]: the same pubkey as [0]"), "{text}");
    std::fs::write(&list, "mine").unwrap();
    let o = run(Command::new(bin())
        .args(["validators-file", "--network-file"])
        .arg(&net)
        .arg("--pubkeys")
        .arg(dir.join("keys.txt"))
        .arg("--out")
        .arg(&list));
    assert!(!o.status.success() && std::fs::read(&list).unwrap() == b"mine");
    let o = run(Command::new(bin()).args(["validators-file", "--network", "hoodi", "--deposit-data"]).arg(&twice));
    assert!(!o.status.success());

    // check-registration: good, another hash, another contract, a changed byte or address.
    let file = files(&out).pop().unwrap();
    let hash = output::sha256_hex(&std::fs::read(&file).unwrap());
    let check = |file: &Path, like: &str, extra: &[&str]| {
        let mut c = Command::new(bin());
        c.args(["check-registration", "--registration-contract", like, "--network-file"]).arg(&net);
        let o = run(c.arg("--file").arg(file).args(extra));
        (o.status.success(), String::from_utf8_lossy(&o.stdout).into_owned() + &stderr(&o))
    };
    let (ok, text) = check(&file, "hegota-devnet-1", &["--sha256", &hash.to_uppercase()]);
    assert!(ok && text.contains("GOOD") && text.contains(&code) && text.contains(&hash), "{text}");
    let (ok, text) = check(&file, "hegota-devnet-1", &["--sha256", &"00".repeat(32)]);
    assert!(!ok && text.contains("this is not the file"), "{text}");
    let (ok, text) = check(&file, "hegota-devnet-2", &[]);
    assert!(!ok && text.contains("is for the contract 0x8874C93c00294137fc7f76089058d1cdf40A8483"), "{text}");
    let good: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let bad = dir.join("bad.json");
    for (key, value, why) in [
        ("contract", Value::from("0x0000000000000000000000000000000000000001"), "[1]: contract is not what"),
        ("value_wei", "5000000000000000000".into(), "[1]: value_wei is not what"),
        ("bls_pubkey", BLS[1].into(), "[1]: bls_pubkey is not what"),
        ("chain_id", 1.into(), "[1]: VERIFICATION FAILED"),
        ("calldata", good[0]["calldata"].clone(), "[1]: "),
        ("note", "x".into(), "[1]: unknown key"),
    ] {
        let mut d = good.clone();
        d[1][key] = value;
        std::fs::write(&bad, d.to_string()).unwrap();
        let (ok, text) = check(&bad, "hegota-devnet-1", &[]);
        assert!(!ok && text.contains(why), "want {why:?}: {text}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Without a known contract nothing is signed, and the keys are fine. No version is ever picked for the operator.
#[test]
fn networks_without_a_known_contract() {
    let dir = tmp("no-contract");
    let (out, _) = with_keystores(&dir);
    let list = list_file(&dir, serde_json::json!([{ "pubkey": BLS[0], "index": 0 }]));
    let net = network_file(&dir);
    let net = net.to_str().unwrap();
    for (args, why) in [
        (&["--network", "hoodi"][..], "Your keys are fine. Register later. Nothing was signed"),
        (&["--network", "sepolia"], "Your keys are fine. Register later."),
        (&["--network", "mainnet"], "chain id 1 (mainnet): refused"),
        (&["--network", "hegota-devnet-1"], "use --network-file"),
        (&["--network", "latest"], "unknown network \"latest\""),
        (
            &["--network", "hoodi", "--registration-contract", "hegota-devnet-1"],
            "does not go with hoodi, which is built in",
        ),
        (&["--network-file", net], "name its contract with --registration-contract"),
        (
            &["--network-file", net, "--registration-contract", "latest"],
            "hegota-devnet-1 or hegota-devnet-2 or hegota-devnet-2-old",
        ),
        (&["--network-file", net, "--network", "hoodi"], "not both"),
        (&[], "--network NAME or --network-file FILE is required"),
        (&["--chain-id", "31337", "--eip8483", "hegota-devnet-1"], "--network NAME or --network-file FILE is required"),
    ] {
        let mut c = Command::new(bin());
        c.arg("register").args(args).arg("--from-json").arg(&list).arg("--out").arg(&out);
        refused(c.args(["--allow-network", "--yes", "--not-in-signer"]), &out, why);
    }
    // generate takes the same names, and hegota-devnet-1 only from a file.
    let o =
        run(Command::new(bin()).args(["generate", "--network", "hegota-devnet-1", "--validators", "0", "--out", "x"]));
    assert!(!o.status.success() && stderr(&o).contains("use --network-file"));
    let _ = std::fs::remove_dir_all(&dir);
}

const FULL32_SEED: &[u8; 32] = b"full32-TEST-seed-NOT-A-REAL-KEY!";

/// The output directory of the full test key, for `--bundle`: `dir` as it is, or a copy in `to` of a key folder from
/// before `validator_keys`, which had leanVM's caches.
fn full32_out(dir: &Path, to: &Path) -> PathBuf {
    if dir.join(KEYS_DIR).exists() {
        return dir.to_path_buf();
    }
    let mut m: Value = serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).unwrap()).unwrap();
    let n = Names::new(&KeyPath::validator(1, 0).unwrap(), m["created_unix"].as_u64().unwrap());
    std::fs::create_dir_all(to.join(KEYS_DIR)).unwrap();
    let pubkey = hex::decode_array(m["pubkey"].as_str().unwrap()).unwrap();
    let [xmss, vrf] = ["xmss.cache", "vrf.cache"].map(|f| std::fs::read(dir.join(f)).unwrap());
    let key = SigningKey::from_leanvm_cache(FULL32_SEED, &LeanXmssPublicKey::from_bytes(&pubkey), &xmss).unwrap();
    let erc = [key.cache_file(), cache::vrf_file(32, &vrf)];
    for ((bytes, field), new) in erc.iter().zip(["xmss_cache", "vrf_cache"]).zip(n.caches()) {
        std::fs::write(to.join(KEYS_DIR).join(&new), bytes).unwrap();
        m[field] =
            serde_json::json!({ "file": new, "format": "", "bytes": bytes.len(), "sha256": output::sha256_hex(bytes) });
    }
    m["time"] = m["created_unix"].clone();
    // Today's path, and the fields that the oldest manifests do not have.
    m["path"] = KeyPath::validator(1, 0).unwrap().to_string().into();
    m["generation"] = 0.into();
    for (field, value) in [
        ("mnemonic_language", "none".into()),
        ("vrf_choice", "auto".into()),
        ("passes", serde_json::to_value(output::PassesRecord::default()).unwrap()),
        ("ecc", "unknown".into()),
        ("ecc_warning", true.into()),
    ] {
        if m[field].is_null() {
            m[field] = value;
        }
    }
    let doc = serde_json::json!({ "manifest_version": output::MANIFEST_VERSION, "tool": "pqkeygen", "keys": [m] });
    std::fs::write(to.join("manifest.json"), doc.to_string()).unwrap();
    to.to_path_buf()
}

/// The full 2^32-leaf test key (test-seed mode, PQKEYGEN_FULL32_DIR; skipped when missing) signs from its
/// ERC-8519 caches. The history goes to a file of the test, never into the shared directory.
#[test]
fn full_test_key_from_its_caches() {
    if pqkeygen_backend::conformance::full32().is_none() {
        return;
    }
    let dir = tmp("full32");
    let bundle = full32_out(Path::new(&std::env::var("PQKEYGEN_FULL32_DIR").unwrap()), &dir.join("key"));
    let [e] = &output::read_manifest(&bundle).unwrap().keys[..] else { panic!("one key") };
    assert!(!e.pruned && e.xmss_cache.bytes == 10_485_770);
    let seed = hex::encode(FULL32_SEED);
    let list = list_file(&dir, serde_json::json!([{ "pubkey": BLS[0], "sweep_threshold": 2048 }]));
    let file = dir.join("sp.json");
    let mut c = Command::new(bin());
    c.env("PQKEYGEN_ALLOW_TEST_SEEDS", "1")
        .args(["register", "--registration-contract", "hegota-devnet-2", "--network-file"])
        .arg(network_file(&dir))
        .args(["--xmss-seed-hex", &seed, "--vrf-seed-hex", &seed, "--bundle"])
        .arg(&bundle)
        .arg("--from-json")
        .arg(list)
        .arg("--signing-protection")
        .arg(&file)
        .arg("--out")
        .arg(&dir)
        .args(["--allow-network", "--no-history", "--yes"]);
    let o = run(c);
    assert!(o.status.success(), "{}", stderr(&o));
    let regs = registrations(&dir);
    let calldata = hex::decode(regs[0]["calldata"].as_str().unwrap()).unwrap();
    let leaf = register::check_validator_calldata(Eip8483::Pr13058, CHAIN.into(), &calldata).unwrap();
    assert!(leaf < OCCASIONAL_COUNT);
    assert_eq!(calldata[128..130], [0x08, 0x00], "big-endian sweep threshold");
    let f = protection::read(&file, &gvr()).unwrap().unwrap();
    assert_eq!(f.history(&calldata[48..88].try_into().unwrap()), vec![(leaf, leaf)]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// EthStaker's own code on our files, both ways: its names, its keystore class and its `pq-registration` in reuse mode,
/// which records its leaves in our files; then `register`, which must skip those leaves. Needs a checkout of the EthStaker
/// deposit CLI and a Python with its requirements: PQKEYGEN_ETHSTAKER and PQKEYGEN_ETHSTAKER_PYTHON.
#[test]
fn ethstaker_uses_the_same_folder() {
    let (Ok(checkout), Ok(python)) = (std::env::var("PQKEYGEN_ETHSTAKER"), std::env::var("PQKEYGEN_ETHSTAKER_PYTHON"))
    else {
        eprintln!("skipped: PQKEYGEN_ETHSTAKER and PQKEYGEN_ETHSTAKER_PYTHON are not set");
        return;
    };
    let dir = tmp("ethstaker");
    let out = dir.join("out");
    let paths = [0, 1].map(path);
    generate_with(&dir, &[]);
    for p in &paths {
        add_keystore(&out, p, Kdf::SCRYPT);
    }
    let pw = private(&dir.join("pw.txt"), &format!("{PASSWORD}\n"));
    let setting = std::fs::read_to_string(network_file(&dir)).unwrap();
    let mut c = Command::new(python);
    c.arg("-I").arg(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/ethstaker-layout.py")).arg(checkout);
    c.arg(&out).arg(dir.join("mnemonic.txt")).arg(&pw).arg(setting).arg(BLS.join(","));
    let o = run(c);
    eprintln!("{}", String::from_utf8_lossy(&o.stdout));
    assert!(o.status.success());

    let used = |p: &KeyPath| {
        let e = output::done(&out, p).unwrap().unwrap();
        let file = out.join(KEYS_DIR).join(e.signing_protection.unwrap());
        protection::read(&file, &gvr()).unwrap().unwrap().history(&hex::decode_array(&e.pubkey).unwrap())
    };
    let theirs: Vec<_> = paths.iter().map(used).collect();
    let o = run(register_cmd(&dir, &out, &["--keystore-password-file", pw.to_str().unwrap()]));
    assert!(o.status.success(), "{}", stderr(&o));
    for (p, theirs) in paths.iter().zip(theirs) {
        let e = output::done(&out, p).unwrap().unwrap();
        let next = next_leaf(&e.pubkey, BLS[p.account as usize], theirs[0].0);
        assert_eq!(used(p), [theirs[0], (next, next)], "the same message at another leaf");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The same validators.json and network.json through EthStaker's CLI and through ours: the same key index for every BLS
/// public key and the same calldata. Needs what [`ethstaker_uses_the_same_folder`] needs.
#[test]
fn ethstaker_reads_the_same_list() {
    let (Ok(checkout), Ok(python)) = (std::env::var("PQKEYGEN_ETHSTAKER"), std::env::var("PQKEYGEN_ETHSTAKER_PYTHON"))
    else {
        eprintln!("skipped: PQKEYGEN_ETHSTAKER and PQKEYGEN_ETHSTAKER_PYTHON are not set");
        return;
    };
    for (name, data, start) in [
        (
            "with-index",
            serde_json::json!([{ "pubkey": BLS[1], "index": 7, "sweep_threshold": 64 }, { "pubkey": BLS[0], "index": 2 }]),
            None,
        ),
        (
            "no-index",
            serde_json::json!([{ "pubkey": BLS[1] }, { "pubkey": BLS[0], "sweep_threshold": 2048 }]),
            Some("5"),
        ),
    ] {
        let dir = tmp(&format!("ethstaker-{name}"));
        let out = dir.join("out");
        let mut c = register_list(&dir, &out, data, &["--no-history"]);
        c.args(from_mnemonic(&dir));
        if let Some(s) = start {
            c.args(["--start-index", s]);
        }
        let o = run(&mut c);
        assert!(o.status.success(), "{}", stderr(&o));
        let mut c = Command::new(&python);
        c.arg("-I").arg(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/ethstaker-from-json.py")).arg(&checkout);
        c.arg(dir.join("validators.json")).arg(network_file(&dir)).arg(dir.join("mnemonic.txt"));
        c.arg("65536").arg(start.unwrap_or("-")).arg(files(&out).pop().unwrap());
        let o = run(c);
        eprintln!("{}", String::from_utf8_lossy(&o.stdout));
        assert!(o.status.success(), "{name}: {}", String::from_utf8_lossy(&o.stdout));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The note of a second copy is in the manifest, so the command line refuses the key in a directory that no station has
/// seen, from a keystore and from the mnemonic.
#[test]
fn a_second_copy_is_refused() {
    let dir = tmp("second-copy");
    generate_with(&dir, &[]);
    let out = dir.join("out");
    let older = output::OlderKey { folder: "pqkeygen-older-1798300000".into(), time: 1798300000 };
    output::note_second_copies(&out, &[(path(1), older)]).unwrap();
    // The key with the same index on another chain is another key.
    let o = run(generate_cmd(&dir, &["--network", "hoodi"], &[]));
    assert!(o.status.success(), "{}", stderr(&o));
    let other = KeyPath::validator(560048, 0).unwrap();
    let older = output::OlderKey { folder: "pqkeygen-hoodi-7".into(), time: 7 };
    output::note_second_copies(&out, &[(other, older)]).unwrap();
    assert!(!out.join("run-record.json").exists());
    let before = history(&sp(&out, 1), &entry(&out, 1).pubkey);
    let mnemonic = from_mnemonic(&dir);
    for extra in [mnemonic.iter().map(String::as_str).collect(), vec![]] {
        let o = run(register_cmd(&dir, &out, &extra));
        assert!(!o.status.success());
        assert!(
            stderr(&o).contains("index 1: this key is a second copy of the one in pqkeygen-older"),
            "{}",
            stderr(&o)
        );
        assert!(stderr(&o).contains("Nothing was signed"), "{}", stderr(&o));
    }
    assert_eq!(history(&sp(&out, 1), &entry(&out, 1).pubkey), before);
    // generate names it too, and the other key registers.
    assert!(
        stderr(&generate_with(&dir, &[]))
            .contains("WARNING: m/5326/3600/31337/0/1/0 is a second copy of the key in pqkeygen-older")
    );
    let list = serde_json::json!([{ "pubkey": BLS[0], "index": 0 }]);
    let o = run(register_list(&dir, &out, list, &mnemonic.iter().map(String::as_str).collect::<Vec<_>>()));
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(registrations(&out).len(), 1);
}

/// A registration that verifies, for a key that somebody else made with the public parameter `pp` of ours.
fn planted(pp: [u8; 20], bls: &str, index: u32) -> register::Entry {
    use lean_xmss::internals as x;
    let leaf = 5;
    let secrets: [[u8; 20]; x::V] = std::array::from_fn(|i| [i as u8; 20]);
    let at = |i: usize, steps: usize| x::chain(&pp, leaf, i, 0, steps, secrets[i]);
    let path = [[0x55; 20]; 32];
    let mut root = x::wots_pk(&pp, leaf, &std::array::from_fn(|i| at(i, x::CHAIN_LEN - 1)));
    for (level, sibling) in path.iter().enumerate() {
        let j = leaf >> level;
        let children = if j % 2 == 0 { [root, *sibling] } else { [*sibling, root] };
        root = x::node(&pp, level + 1, j >> 1, &children);
    }
    let xmss_pubkey: [u8; 40] = [pp, root].concat().try_into().unwrap();
    let bls_pubkey = hex::decode_array(bls).unwrap();
    let message = register::pop_message(Eip8483::HegotaDevnet1, CHAIN.into(), &bls_pubkey, &xmss_pubkey);
    let codeword = |c: u64| {
        let mut r = [0; 20];
        r[..8].copy_from_slice(&c.to_be_bytes());
        x::codeword(&x::message_digest(&r, &pp, &root, leaf, &message)).map(|d| (r, d))
    };
    let (r, digits) = (0..).find_map(codeword).unwrap();
    let values: Vec<[u8; 20]> = digits.iter().enumerate().map(|(i, d)| at(i, usize::from(*d))).collect();
    let signature = [&leaf.to_be_bytes()[..], &r, values.as_flattened(), path.as_flattened()].concat();
    let signature: [u8; lean_xmss::SIG_SIZE] = signature.try_into().unwrap();
    let vrf_root = [0x99; 40];
    let pq_data = [xmss_pubkey, vrf_root].concat().try_into().unwrap();
    let calldata = register::validator_calldata(Eip8483::HegotaDevnet1, &bls_pubkey, &pq_data, 0, &signature);
    let request =
        register::Request { eip8483: Eip8483::HegotaDevnet1, chain_id: CHAIN, bls_pubkey, sweep_threshold: 0 };
    let registration = register::Registration { request, xmss_pubkey, vrf_root, leaf, signature, calldata };
    register::Entry { index, network_name: "pqkeygen-test".into(), registration }
}

fn plant(out: &Path, e: register::Entry) {
    let dir = out.join("pq_registrations");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("pq_registration_data-1700000000.json"), register::write_entries(&[e])).unwrap();
}

/// Anybody can make a registration that verifies for a validator. One that is not of the folder's key never gets into the
/// new file, whatever the list has and wherever the keys come from.
#[test]
fn a_registration_of_a_foreign_key_is_refused() {
    let dir = tmp("foreign");
    let (out, pw) = with_keystores(&dir);
    let mnemonic = from_mnemonic(&dir);
    let mnemonic: Vec<&str> = mnemonic.iter().map(String::as_str).collect();
    let keystore = ["--keystore-password-file", pw.as_str()];
    let own = hex::decode_array::<40>(&entry(&out, 0).pubkey).unwrap();
    let ours: [u8; 20] = own[..20].try_into().unwrap();
    let list = |a: usize| serde_json::json!([{ "pubkey": BLS[a], "index": a }]);
    for pp in [ours, [7; 20]] {
        plant(&out, planted(pp, BLS[0], 0));
        for listed in [0, 1] {
            for extra in [&keystore[..], &mnemonic] {
                refused(&mut register_list(&dir, &out, list(listed), extra), &out, "another key for this index");
            }
        }
    }
    // Without a manifest only a rebuild can tell.
    let new = dir.join("new");
    plant(&new, planted(ours, BLS[0], 0));
    let before = files(&new);
    for (listed, why) in [(0, "Move that file away"), (1, "manifest.json does not list the key")] {
        let o = run(register_list(&dir, &new, list(listed), &mnemonic).arg("--no-history"));
        assert!(!o.status.success() && stderr(&o).contains(why), "want {why:?} in {}", stderr(&o));
        assert_eq!(files(&new), before, "{why}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A key that pqkeygen up to 0.1.0-alpha.5 registered has a used leaf outside today's range. Its proof is used again, the
/// leaf stays in the used-leaf file, and a registration for another contract is at a new leaf.
#[test]
fn a_registration_at_a_leaf_of_the_old_range() {
    let dir = tmp("old-range");
    let (out, pw) = with_keystores(&dir);
    let keystore = ["--keystore-password-file", pw.as_str()];
    let list = serde_json::json!([{ "pubkey": BLS[0], "index": 0 }]);
    let k = entry(&out, 0);
    let seed = derive::mnemonic_to_seed(MNEMONIC, "").unwrap();
    let seeds = KeySeeds::from_account_seed(&derive::account_seed(&seed[..], &path(0)).unwrap());
    let sk = lean_xmss::LeanXmssExpandedSecretKey::pruned(&seeds.xmss, 16).unwrap();
    let (leaf, xmss_pubkey) = (54_321, sk.public_key().to_bytes());
    let vrf_root = hex::decode_array(&k.vrf_root).unwrap();
    let bls_pubkey = hex::decode_array(BLS[0]).unwrap();
    let eip8483 = Eip8483::HegotaDevnet1;
    let message = register::pop_message(eip8483, CHAIN.into(), &bls_pubkey, &xmss_pubkey);
    let signature = lean_xmss::sign(&sk, &message, leaf).to_bytes();
    let pq_data = [xmss_pubkey, vrf_root].concat().try_into().unwrap();
    let calldata = register::validator_calldata(eip8483, &bls_pubkey, &pq_data, 0, &signature);
    let request = register::Request { eip8483, chain_id: CHAIN, bls_pubkey, sweep_threshold: 0 };
    let registration = register::Registration { request, xmss_pubkey, vrf_root, leaf, signature, calldata };
    plant(&out, register::Entry { index: 0, network_name: "pqkeygen-test".into(), registration });

    let o = run(&mut register_list(&dir, &out, list.clone(), &keystore));
    assert!(o.status.success() && stderr(&o).contains("signed before at leaf 54321"), "{}", stderr(&o));
    assert_eq!(newest(&out)[0].registration.leaf, leaf);
    assert_eq!(history(&sp(&out, 0), &k.pubkey), [(leaf, leaf)]);

    let c = register_list(&dir, &out, list, &keystore);
    let args = c.get_args().map(|a| if a == "hegota-devnet-1" { "hegota-devnet-2".into() } else { a.to_owned() });
    let o = run(Command::new(bin()).args(args));
    assert!(o.status.success(), "{}", stderr(&o));
    let used = history(&sp(&out, 0), &k.pubkey);
    assert!(used.len() == 2 && used[0] == (leaf, leaf) && used[1].1 < OCCASIONAL_COUNT, "{used:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A keystore whose public parameter is not of its seed is refused before the caches are read.
#[test]
fn a_keystore_with_another_public_parameter() {
    let dir = tmp("public-param");
    let (out, pw) = with_keystores(&dir);
    let mut all = output::read_manifest(&out).unwrap();
    let mut k = all.get(&path(0)).unwrap().clone();
    let mut pubkey = hex::decode_array::<40>(&k.pubkey).unwrap();
    pubkey[0] ^= 1;
    let root = hex::decode_array(&k.vrf_root).unwrap();
    let seed = derive::account_seed(&derive::mnemonic_to_seed(MNEMONIC, "").unwrap()[..], &path(0)).unwrap();
    let ks = keystore::encrypt(&seed, PASSWORD, &public(&pubkey, &root), &path(0), Kdf::Pbkdf2 { c: 16 }).unwrap();
    std::fs::write(out.join(KEYS_DIR).join(k.names().keystore()), ks.to_json()).unwrap();
    std::fs::write(out.join(KEYS_DIR).join(&k.names().caches()[0]), "damaged").unwrap();
    std::fs::remove_file(sp(&out, 0)).unwrap();
    let mut file = Interchange::new(gvr());
    file.add_key(&pubkey);
    protection::write(&out.join(KEYS_DIR).join(k.names().signing_protection()), &file).unwrap();
    k.pubkey = hex::encode(&pubkey);
    all.put(k);
    std::fs::write(out.join("manifest.json"), all.to_json()).unwrap();
    let list = serde_json::json!([{ "pubkey": BLS[0], "index": 0 }]);
    let extra = ["--keystore-password-file", pw.as_str()];
    refused(&mut register_list(&dir, &out, list, &extra), &out, "the public parameter P differs");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The public key and the VRF root of a registration are the keystore's. With another root in the manifest, or the keystore
/// of another key, nothing is signed, and no older registration goes into a new file.
#[test]
fn the_registration_has_to_fit_the_keystore() {
    let dir = tmp("keystore-root");
    let (out, pw) = with_keystores(&dir);
    let keystore = ["--keystore-password-file", pw.as_str()];
    let manifest = out.join("manifest.json");
    let good = std::fs::read_to_string(&manifest).unwrap();
    let bad = good.replace(&entry(&out, 0).vrf_root, &"ee".repeat(40));
    assert_ne!(good, bad);
    let why = "the manifest's VRF root is not the keystore's";
    let list = |a: usize| serde_json::json!([{ "pubkey": BLS[a], "index": a }]);

    std::fs::write(&manifest, &bad).unwrap();
    refused(&mut register_list(&dir, &out, list(0), &keystore), &out, why);
    std::fs::write(&manifest, &good).unwrap();
    let o = run(&mut register_list(&dir, &out, list(0), &keystore));
    assert!(o.status.success(), "{}", stderr(&o));

    // Signed before: in the list, and beside another key of the list, which must not sign either.
    std::fs::write(&manifest, &bad).unwrap();
    refused(register_list(&dir, &out, list(0), &keystore).arg("--accept-changes"), &out, why);
    refused(&mut register_list(&dir, &out, list(1), &keystore), &out, why);
    std::fs::write(&manifest, &good).unwrap();

    // The keystore of key 1 under the name and path of key 0. The checksum does not cover the path.
    let file = |a| out.join(KEYS_DIR).join(entry(&out, a).names().keystore());
    let own = std::fs::read(file(0)).unwrap();
    let other = std::fs::read_to_string(file(1)).unwrap();
    std::fs::write(file(0), other.replace(&path(1).to_string(), &path(0).to_string())).unwrap();
    let why = "the manifest's public key is not the keystore's";
    refused(&mut register_list(&dir, &out, list(0), &keystore), &out, why);
    refused(&mut register_list(&dir, &out, list(1), &keystore), &out, why);
    std::fs::write(file(0), own).unwrap();
    let o = run(&mut register_list(&dir, &out, list(1), &keystore));
    assert!(o.status.success(), "{}", stderr(&o));
    let _ = std::fs::remove_dir_all(&dir);
}

/// `--from-mnemonic` takes the VRF root of a key that has signed before from its keystore, after the password check. Here
/// somebody changed the root in the manifest and in the clear field of the keystore.
#[test]
fn from_mnemonic_checks_the_keystore_of_a_registered_key() {
    let dir = tmp("mnemonic-root");
    let (out, pw) = with_keystores(&dir);
    let password = ["--keystore-password-file", pw.as_str()];
    let list = |a: usize| serde_json::json!([{ "pubkey": BLS[a], "index": a }]);
    assert!(run(&mut register_list(&dir, &out, list(0), &password)).status.success());
    let mnemonic = from_mnemonic(&dir);
    let mnemonic: Vec<&str> = mnemonic.iter().map(String::as_str).collect();
    let both = [&mnemonic[..], &password].concat();

    let k = entry(&out, 0);
    let (manifest, file) = (out.join("manifest.json"), out.join(KEYS_DIR).join(k.names().keystore()));
    let good = [&manifest, &file].map(|f| std::fs::read_to_string(f).unwrap());
    let bad = "ee".repeat(40);
    for (f, text) in [&manifest, &file].iter().zip(&good) {
        std::fs::write(f, text.replace(&k.vrf_root, &bad)).unwrap();
    }
    // Key 1 signs, and key 0 would go along with the changed root. Then key 0 in the list.
    refused(&mut register_list(&dir, &out, list(1), &both), &out, "wrong password, or the keystore was modified");
    let mut c = register_list(&dir, &out, list(0), &both);
    refused(c.arg("--accept-changes"), &out, "wrong password, or the keystore was modified");
    for (f, text) in [&manifest, &file].iter().zip(&good) {
        std::fs::write(f, text).unwrap();
    }

    refused(&mut register_list(&dir, &out, list(1), &mnemonic), &out, "pass --keystore-password-file");
    // Only the manifest changed: the mnemonic check compares it with the keystore before anything else.
    std::fs::write(&manifest, good[0].replace(&k.vrf_root, &bad)).unwrap();
    refused(&mut register_list(&dir, &out, list(1), &both), &out, "has another VRF root than manifest.json");
    std::fs::write(&manifest, &good[0]).unwrap();
    let away = dir.join("away.json");
    std::fs::rename(&file, &away).unwrap();
    refused(
        &mut register_list(&dir, &out, list(1), &both),
        &out,
        "is missing. Put it back, or make it again with generate --force. Nothing was signed",
    );
    std::fs::rename(&away, &file).unwrap();
    let o = run(&mut register_list(&dir, &out, list(1), &both));
    assert!(o.status.success() && stderr(&o).contains("1 signed, 0 signed before"), "{}", stderr(&o));
    let now = newest(&out);
    assert_eq!(now.len(), 2);
    assert!(now.iter().all(|e| hex::encode(&e.registration.vrf_root) != bad));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The way out if the keystore of a registered key is gone: `generate --force` writes it again and keeps the used leaves.
/// The key does not sign again, and the other key of the folder can register.
#[test]
fn a_lost_keystore_of_a_registered_key_is_made_again() {
    let dir = tmp("lost-keystore");
    let (out, pw) = with_keystores(&dir);
    let password = ["--keystore-password-file", pw.as_str()];
    let list = |a: usize| serde_json::json!([{ "pubkey": BLS[a], "index": a }]);
    assert!(run(&mut register_list(&dir, &out, list(0), &password)).status.success());
    let mnemonic = from_mnemonic(&dir);
    let both = [&mnemonic.iter().map(String::as_str).collect::<Vec<_>>()[..], &password].concat();
    let (first, used, key) = (newest(&out).remove(0), std::fs::read(sp(&out, 0)).unwrap(), entry(&out, 0));
    assert_eq!(history(&sp(&out, 0), &key.pubkey), [(first.registration.leaf, first.registration.leaf)]);

    std::fs::remove_file(out.join(KEYS_DIR).join(key.names().keystore())).unwrap();
    let why = "is missing. Put it back, or make it again with generate --force. Nothing was signed";
    refused(&mut register_list(&dir, &out, list(1), &both), &out, why);
    refused(&mut register_list(&dir, &out, list(0), &password), &out, why);

    generate_with(&dir, &["--force"]);
    // The run had --no-keystore.
    add_keystore(&out, &path(0), Kdf::Pbkdf2 { c: 16 });
    assert_eq!(std::fs::read(sp(&out, 0)).unwrap(), used, "the used leaves stay");
    assert_eq!((entry(&out, 0).pubkey, entry(&out, 0).time), (key.pubkey, key.time));

    let o = run(&mut register_list(&dir, &out, list(1), &both));
    assert!(o.status.success() && stderr(&o).contains("1 signed, 0 signed before"), "{}", stderr(&o));
    let now = newest(&out);
    assert_eq!(now.len(), 2);
    assert_eq!(now[0].registration.calldata, first.registration.calldata);
    assert_eq!(std::fs::read(sp(&out, 0)).unwrap(), used);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A key made with --no-keystore: the build says which VRF root is right. It has to be in the list for that.
#[test]
fn a_registered_key_without_a_keystore_is_built_again() {
    let dir = tmp("no-keystore-root");
    generate_with(&dir, &[]);
    let out = dir.join("out");
    let mnemonic = from_mnemonic(&dir);
    let mnemonic: Vec<&str> = mnemonic.iter().map(String::as_str).collect();
    let one = |a: usize| serde_json::json!([{ "pubkey": BLS[a], "index": a }]);
    let both = serde_json::json!([{ "pubkey": BLS[0], "index": 0 }, { "pubkey": BLS[1], "index": 1 }]);
    assert!(run(&mut register_list(&dir, &out, one(0), &mnemonic)).status.success());

    refused(&mut register_list(&dir, &out, one(1), &mnemonic), &out, "has no keystore that proves its VRF root");
    refused(&mut register_list(&dir, &out, one(0), &[]), &out, "the key has no keystore. Use --from-mnemonic");
    let manifest = out.join("manifest.json");
    let good = std::fs::read_to_string(&manifest).unwrap();
    std::fs::write(&manifest, good.replace(&entry(&out, 0).vrf_root, &"ee".repeat(40))).unwrap();
    let mut c = register_list(&dir, &out, both.clone(), &mnemonic);
    refused(c.arg("--accept-changes"), &out, "the key rebuilt from the mnemonic");
    std::fs::write(&manifest, good).unwrap();
    let o = run(&mut register_list(&dir, &out, both, &mnemonic));
    let text = stderr(&o);
    assert!(o.status.success() && text.contains("1 signed, 1 signed before"), "{text}");
    assert!(
        text.contains("Keys to build  2, about ") && text.contains("signed before, built again to check it"),
        "{text}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The keystore of a key in the old format, and one of another network under the right name.
#[test]
fn a_keystore_that_does_not_fit_is_named() {
    let dir = tmp("old-format");
    let (out, pw) = with_keystores(&dir);
    let k = entry(&out, 0);
    let file = out.join(KEYS_DIR).join(k.names().keystore());
    let list = serde_json::json!([{ "pubkey": BLS[0], "index": 0 }]);
    let extra = ["--keystore-password-file", pw.as_str()];
    let mut old: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    for field in ["chain_id", "role", "vrf_root"] {
        old.as_object_mut().unwrap().remove(field).unwrap();
    }
    std::fs::write(&file, old.to_string()).unwrap();
    refused(&mut register_list(&dir, &out, list.clone(), &extra), &out, "this keystore has the old format");

    let seed = derive::account_seed(&derive::mnemonic_to_seed(MNEMONIC, "").unwrap()[..], &path(0)).unwrap();
    let [pk, root] = [&k.pubkey, &k.vrf_root].map(|h| hex::decode_array::<40>(h).unwrap());
    let other = KeyPath::validator(2, 0).unwrap();
    let mut ks = keystore::encrypt(&seed, PASSWORD, &public(&pk, &root), &other, Kdf::Pbkdf2 { c: 16 }).unwrap();
    ks.path = path(0).to_string();
    std::fs::write(&file, ks.to_json()).unwrap();
    refused(&mut register_list(&dir, &out, list.clone(), &extra), &out, "this keystore is for chain id 2 and role 0");

    // Another VRF height under a right checksum: the manifest shows it before a cache is read.
    let heights = Public { pubkey: &pk, xmss_b: 16, vrf: Some((&root, 17)) };
    let ks = keystore::encrypt(&seed, PASSWORD, &heights, &path(0), Kdf::Pbkdf2 { c: 16 }).unwrap();
    std::fs::write(&file, ks.to_json()).unwrap();
    let why = "the manifest's key height is not the keystore's";
    refused(&mut register_list(&dir, &out, list.clone(), &extra), &out, why);
    let mnemonic = from_mnemonic(&dir);
    let mnemonic: Vec<&str> = mnemonic.iter().map(String::as_str).collect();
    refused(&mut register_list(&dir, &out, list, &mnemonic), &out, "has another key height than manifest.json");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The end of a run names the registrations that the file has and the list does not.
#[test]
fn registrations_outside_the_list_are_named() {
    let dir = tmp("outside");
    let (out, pw) = with_keystores(&dir);
    let keystore = ["--keystore-password-file", pw.as_str()];
    let o = run(&mut register_cmd(&dir, &out, &keystore));
    assert!(o.status.success() && !stderr(&o).contains("from before"), "{}", stderr(&o));
    let list = serde_json::json!([{ "pubkey": BLS[1], "index": 1 }]);
    let o = run(&mut register_list(&dir, &out, list, &keystore));
    let end = stderr(&o).split(" done: ").nth(1).unwrap().to_string();
    assert!(end.contains("The file also has 1 registration from before, not in your list: index 0."), "{end}");
    assert_eq!(newest(&out).len(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The proof does not sign the VRF root. Without a manifest the rebuilt key says what it is.
#[test]
fn a_changed_vrf_root_without_a_manifest() {
    let dir = tmp("root-no-manifest");
    let out = dir.join("new");
    let list = serde_json::json!([{ "pubkey": BLS[0], "index": 0 }]);
    let mnemonic = from_mnemonic(&dir);
    let mnemonic: Vec<&str> = mnemonic.iter().map(String::as_str).collect();
    let o = run(register_list(&dir, &out, list.clone(), &mnemonic).arg("--no-history"));
    assert!(o.status.success(), "{}", stderr(&o));
    // One key to sign with, and nothing to check.
    assert!(
        stderr(&o).contains("Keys to build  1, about ") && !stderr(&o).contains("signed before."),
        "{}",
        stderr(&o)
    );
    let right = newest(&out).remove(0);
    // Before the question, a second batch says that the first key is built again.
    let both = serde_json::json!([{ "pubkey": BLS[0], "index": 0 }, { "pubkey": BLS[1], "index": 1 }]);
    let o = run(register_bare(&dir, &out, both, &mnemonic));
    let text = stderr(&o);
    assert!(!o.status.success() && text.contains("Pass --yes to confirm that"), "{text}");
    assert!(text.contains("signed before, built again to check it") && !text.contains("not again"), "{text}");
    assert!(
        text.contains("Keys to build  2, about ") && text.contains("1 of them signed before and have no keystore"),
        "{text}"
    );
    assert!(!text.contains("rebuilding b="), "{text}");
    plant(&out, right.with_vrf_root([0xee; 40]).unwrap());
    let o = run(&mut register_list(&dir, &out, list, &mnemonic));
    assert!(o.status.success() && stderr(&o).contains("a VRF root that is not of this key"), "{}", stderr(&o));
    assert!(stderr(&o).contains("0 signed, 1 signed before"), "{}", stderr(&o));
    assert_eq!(newest(&out)[0].registration.calldata, right.registration.calldata);
    let _ = std::fs::remove_dir_all(&dir);
}
