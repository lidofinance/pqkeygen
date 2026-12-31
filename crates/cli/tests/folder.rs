//! What `generate` and `register` do with an output directory that is not as they left it: a cut run, a second process,
//! a damaged manifest, two used-leaf files. TEST MNEMONIC ONLY.

use std::collections::BTreeMap;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use pqkeygen_core::derive::Path as KeyPath;
use pqkeygen_core::hex;
use pqkeygen_core::output::{self, KEYS_DIR, KeyEntry, Names};
use pqkeygen_core::protection::{self, Interchange};
use pqkeygen_core::register;
use serde_json::Value;

const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const OTHER: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
/// A network from a file, with a made-up genesis validators root: no built-in network has a known contract.
const CHAIN: u32 = 31337;
const ROOT: [u8; 32] = [0x21; 32];
/// A BLS public key in compressed form, one for each index. Not a real key.
fn bls(account: u32) -> String {
    format!("0x8a{}{account:08x}", "5a".repeat(43))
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

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("pqkeygen-folder-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn out(&self) -> PathBuf {
        self.0.join("out")
    }

    fn keys(&self) -> PathBuf {
        self.out().join(KEYS_DIR)
    }

    fn secret(&self, name: &str, text: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let f = self.0.join(name);
        std::fs::write(&f, format!("{text}\n")).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        f
    }

    /// The options `generate` and `register --from-mnemonic` share. Each command has its own checkpoints.
    fn command(&self, cmd: &str, mnemonic: &str) -> Command {
        static RUN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let run = RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut c =
            Command::new(std::env::var("PQKEYGEN_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_pqkeygen").into()));
        c.args([cmd, "--network-file"])
            .arg(network_file(&self.0))
            .args(["--b", "16", "--pruned"])
            .args(["--no-passphrase", "--allow-network", "--i-accept-single-pass", "--mnemonic-file"])
            .arg(self.secret(&format!("mnemonic-{run}.txt"), mnemonic))
            .arg("--out")
            .arg(self.out())
            .arg("--checkpoint-dir")
            .arg(self.0.join(format!("ckpt-{run}")))
            .env_remove("PQKEYGEN_KILL_AT")
            .stdin(Stdio::null());
        c
    }

    fn generate(&self, accounts: &str) -> Command {
        self.generate_from(accounts, MNEMONIC)
    }

    fn generate_from(&self, accounts: &str, mnemonic: &str) -> Command {
        let mut c = self.command("generate", mnemonic);
        c.args(["--validators", accounts, "--no-keystore"]);
        c
    }

    /// `generate` with keystores.
    fn generate_all(&self, accounts: &str) -> Command {
        let mut c = self.command("generate", MNEMONIC);
        c.args(["--validators", accounts, "--kdf", "pbkdf2", "--keystore-password-file"]);
        c.arg(self.secret("password.txt", "a public test password"));
        c
    }

    /// `register --from-mnemonic` for one account.
    fn register(&self, account: u32) -> Command {
        self.register_from(account, MNEMONIC)
    }

    fn register_from(&self, account: u32, mnemonic: &str) -> Command {
        let list = list_file(&self.0, serde_json::json!([{ "pubkey": bls(account), "index": account }]));
        let mut c = self.command("register", mnemonic);
        c.args(["--from-mnemonic", "--registration-contract", "hegota-devnet-1", "--yes", "--not-in-signer"]);
        c.arg("--from-json").arg(list);
        c
    }

    fn registrations(&self) -> Vec<register::Entry> {
        let mut files: Vec<PathBuf> =
            std::fs::read_dir(self.out().join("pq_registrations")).unwrap().map(|e| e.unwrap().path()).collect();
        files.sort();
        register::read_entries(&std::fs::read(files.last().unwrap()).unwrap()).unwrap()
    }

    fn entry(&self, account: u32) -> Option<KeyEntry> {
        output::done(&self.out(), &path(account)).unwrap()
    }

    /// The used-leaf file of a finished key.
    fn history_file(&self, account: u32) -> PathBuf {
        self.keys().join(self.entry(account).unwrap().names().signing_protection())
    }

    fn history(&self, account: u32) -> Vec<(u32, u32)> {
        let e = self.entry(account).unwrap();
        let h = protection::read(&self.history_file(account), &gvr()).unwrap().unwrap();
        h.history(&pubkey(&e))
    }

    /// Writes used leaves into the file of a finished key.
    fn use_leaf(&self, account: u32, leaf: u32) {
        let mut h = protection::read(&self.history_file(account), &gvr()).unwrap().unwrap();
        h.record(&pubkey(&self.entry(account).unwrap()), leaf);
        protection::write(&self.history_file(account), &h).unwrap();
    }

    /// Every file under `out` but the lock files, with its content.
    fn snapshot(&self) -> BTreeMap<String, Vec<u8>> {
        let mut v = BTreeMap::new();
        for dir in [self.out(), self.keys()] {
            for p in std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()) {
                if p.is_file() && p.extension().is_none_or(|x| x != "lock") {
                    let name = p.strip_prefix(self.out()).unwrap().to_str().unwrap().to_string();
                    v.insert(name, std::fs::read(&p).unwrap());
                }
            }
        }
        v
    }

    /// Checks that `out` holds exactly the finished keys `accounts`, each with one set of files, and nothing else.
    fn check(&self, accounts: &[u32]) {
        let m = output::read_manifest(&self.out()).unwrap();
        assert_eq!(m.keys.iter().map(|k| k.account).collect::<Vec<_>>(), accounts);
        let mut want = vec!["manifest.json".to_string()];
        for k in &m.keys {
            output::check_caches(&self.out(), k).unwrap();
            let n = k.names();
            let [xmss, vrf] = n.caches();
            let keystore = k.keystore.clone().into_iter();
            want.extend(keystore.chain([xmss, vrf, n.signing_protection()]).map(|f| format!("{KEYS_DIR}/{f}")));
            assert_eq!(k.signing_protection, Some(n.signing_protection()));
            let h = protection::read(&self.keys().join(n.signing_protection()), &gvr()).unwrap().unwrap();
            assert_eq!(h.pubkeys(), [pubkey(k)]);
        }
        want.sort();
        assert_eq!(self.snapshot().into_keys().collect::<Vec<_>>(), want);
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

fn path(account: u32) -> KeyPath {
    KeyPath::validator(CHAIN, account).unwrap()
}

fn gvr() -> [u8; 32] {
    ROOT
}

fn pubkey(e: &KeyEntry) -> [u8; 40] {
    hex::decode_array(&e.pubkey).unwrap()
}

fn run(c: &mut Command) -> Output {
    let o = c.output().unwrap();
    eprintln!("{}", String::from_utf8_lossy(&o.stderr));
    o
}

fn ok(c: &mut Command) -> String {
    let o = run(c);
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// The command fails and says `why`, and leaves every file of `d` as it was.
fn refused(d: &Dir, c: &mut Command, why: &str) -> String {
    let before = d.snapshot();
    let o = run(c);
    let log = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success(), "should fail: {why}");
    assert!(log.contains(why), "want {why:?} in {log}");
    assert!(d.snapshot() == before, "a file changed");
    assert!(!d.out().join("pq_registrations").exists() || c.get_args().next().unwrap() != "register", "signed");
    log.into_owned()
}

/// Unix time moves on, so that a new run takes another `<time>`.
fn next_second() {
    let t = output::unix_now();
    while output::unix_now() == t {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Every step of `output::write_key` that comes before the key is in the manifest, and the one after.
const STEPS: [&str; 8] = [
    "note",
    "signing_protection",
    "vrfcache",
    "nodes",
    "keystore",
    "read back",
    "manifest written",
    "manifest renamed",
];

#[test]
fn a_kill_at_any_step_then_resume() {
    for step in STEPS {
        for second in [false, true] {
            let what = format!("killed at {step:?}, key {}", u32::from(second));
            let d = Dir::new(&format!("kill-{}-{second}", step.replace(' ', "-")));
            if second {
                ok(&mut d.generate_all("0"));
                d.use_leaf(0, 7);
                next_second();
            }
            let first = second.then(|| (d.entry(0).unwrap(), std::fs::read(d.history_file(0)).unwrap()));
            let o = run(d.generate_all("0..2").env("PQKEYGEN_ALLOW_TEST_SEEDS", "1").env("PQKEYGEN_KILL_AT", step));
            assert_eq!(o.status.signal(), Some(libc::SIGKILL), "{what}");
            let cut = u32::from(second);
            let time = std::fs::read(d.out().join("manifest.json.writing")).unwrap();
            let time = serde_json::from_slice::<serde_json::Value>(&time).unwrap()[0]["time"].as_u64().unwrap();
            let listed = step == "manifest renamed";
            assert_eq!(d.entry(cut).is_some(), listed, "{what}");
            if !listed {
                refused(&d, d.register(cut).arg("--no-history"), "a run was cut while it wrote this key");
            }

            next_second();
            ok(&mut d.generate_all("0..2"));
            d.check(&[0, 1]);
            assert!([0, 1].iter().all(|&a| d.entry(a).unwrap().keystore.is_some()), "{what}");
            assert_eq!(d.entry(cut).unwrap().time, time, "{what}: the cut key keeps its names");
            assert!(second || d.entry(1).unwrap().time > time, "{what}: a new key gets the time of the new run");
            if let Some((entry, history)) = first {
                assert_eq!(d.entry(0).unwrap().names(), entry.names(), "{what}");
                assert_eq!(std::fs::read(d.history_file(0)).unwrap(), history, "{what}");
            }
        }
    }
}

#[test]
fn a_kill_while_force_rewrites_a_key() {
    for step in &STEPS[1..] {
        let d = Dir::new(&format!("force-kill-{}", step.replace(' ', "-")));
        ok(&mut d.generate("0"));
        d.use_leaf(0, 7);
        let names = d.entry(0).unwrap().names();
        next_second();
        let mut c = d.generate("0");
        let o = run(c.arg("--force").env("PQKEYGEN_ALLOW_TEST_SEEDS", "1").env("PQKEYGEN_KILL_AT", step));
        assert_eq!(o.status.signal(), Some(libc::SIGKILL), "{step}");
        // The key was finished and still is: its files are whole and fit the manifest.
        output::check_caches(&d.out(), &d.entry(0).unwrap()).unwrap();
        assert_eq!(d.history(0), [(7, 7)], "{step}");
        ok(d.generate("0").arg("--force"));
        d.check(&[0]);
        assert_eq!((d.entry(0).unwrap().names(), d.history(0)), (names, vec![(7, 7)]), "{step}");
    }
}

/// A kill during `register`, for the first and for the second key of a list. The leaf of the cut signature is in the
/// history before the key signs, so the next run takes another leaf, unless the registration was written: then its proof
/// is used again.
#[test]
fn a_kill_at_any_step_of_register() {
    for step in ["leaf recorded", "signed", "registration written"] {
        for second in [false, true] {
            let what = format!("killed at {step:?}, second {second}");
            let d = Dir::new(&format!("reg-kill-{}-{second}", step.replace(' ', "-")));
            ok(&mut d.generate("0..2"));
            if second {
                ok(&mut d.register(0));
                next_second();
            }
            let cut = u32::from(second);
            let both = || {
                let mut c = d.register(0);
                let data = serde_json::json!([{ "pubkey": bls(0), "index": 0 }, { "pubkey": bls(1), "index": 1 }]);
                list_file(&d.0, data);
                c.env("PQKEYGEN_ALLOW_TEST_SEEDS", "1");
                c
            };
            let first = second.then(|| d.registrations()[0].to_json());
            let o = run(both().env("PQKEYGEN_KILL_AT", step));
            assert_eq!(o.status.signal(), Some(libc::SIGKILL), "{what}");
            let used = d.history(cut);
            assert_eq!(used.len(), 1, "{what}: the leaf is on the disk");
            assert_eq!(d.history(1 - cut).len(), usize::from(second), "{what}");

            next_second();
            ok(&mut both());
            let entries = d.registrations();
            assert_eq!(entries.iter().map(|e| e.index).collect::<Vec<_>>(), [0, 1], "{what}: the file is complete");
            let leaf = entries[cut as usize].registration.leaf;
            if step == "registration written" {
                assert_eq!((used[0].0, d.history(cut)), (leaf, used), "{what}: not signed again");
            } else {
                assert_ne!(used[0].0, leaf, "{what}: another leaf");
                assert_eq!(d.history(cut), [used[0], (leaf, leaf)], "{what}");
            }
            if let Some(first) = first {
                assert_eq!(entries[0].to_json(), first, "{what}: the finished registration stays");
            }
            // Nothing is left to do.
            let before = d.snapshot();
            assert!(ok(&mut both()).contains("0 signed, 2 signed before"), "{what}");
            assert!(d.snapshot() == before && d.registrations().len() == 2, "{what}");
        }
    }
}

/// An older copy of the used-leaf file lacks the leaf of a registration. The registration file still has it.
#[test]
fn the_leaves_of_old_registrations_come_back() {
    let d = Dir::new("old-leaves");
    ok(&mut d.generate("0"));
    let old_copy = std::fs::read(d.history_file(0)).unwrap();
    ok(&mut d.register(0));
    let used = d.history(0);
    std::fs::write(d.history_file(0), &old_copy).unwrap();
    ok(&mut d.register(0));
    assert_eq!(d.history(0), used, "after a run that signed nothing");
    // The other contract version is another message, so the key signs: not at the leaf that the old copy lacks.
    std::fs::write(d.history_file(0), &old_copy).unwrap();
    let c = d.register(0);
    let args = c.get_args().map(|a| if a == "hegota-devnet-1" { "hegota-devnet-2".into() } else { a.to_owned() });
    ok(Command::new(c.get_program()).args(args).stdin(Stdio::null()));
    let now = d.history(0);
    assert!(now.len() == 2 && now[0] == used[0] && now[1] != used[0], "{now:?}");
}

/// Two `register` runs at once: the second waits and uses the proofs of the first.
#[test]
fn two_registers_at_once_sign_once() {
    let d = Dir::new("two-registers");
    ok(&mut d.generate("0"));
    let children = [d.register(0), d.register(0)].map(|mut c| c.stderr(Stdio::piped()).spawn().unwrap());
    for c in children {
        let o = c.wait_with_output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    assert_eq!(d.history(0).len(), 1);
}

/// A folder on a full disk: nothing is signed, and the leaf is not lost. /dev/full cannot stand in for a directory, so the
/// folder of the used-leaf file is made read-only.
#[test]
fn nothing_is_signed_when_the_leaf_cannot_be_written() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } == 0 {
        return; // root writes anyway
    }
    let d = Dir::new("no-write");
    ok(&mut d.generate("0"));
    let lock = d.history_file(0).with_extension("json.lock");
    std::fs::write(lock, "").unwrap();
    let mode = |m| std::fs::set_permissions(d.keys(), std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o500);
    let o = run(&mut d.register(0));
    mode(0o700);
    let log = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success() && log.contains("Nothing was signed"), "{log}");
    assert_eq!(std::fs::read_dir(d.out().join("pq_registrations")).unwrap().count(), 0);
    assert!(d.history(0).is_empty());
}

#[test]
fn a_cut_run_of_another_mnemonic_does_not_stay() {
    let d = Dir::new("cut-other");
    let mut c = d.generate_from("0", OTHER);
    run(c.env("PQKEYGEN_ALLOW_TEST_SEEDS", "1").env("PQKEYGEN_KILL_AT", "read back"));
    ok(&mut d.generate("0"));
    d.check(&[0]);
}

#[test]
fn two_processes_at_once() {
    for (a, b) in [("0..4", "4..8"), ("0..8", "0..8"), ("0..6", "2..8")] {
        let d = Dir::new(&format!("two-{a}-{b}"));
        let children: Vec<_> = [a, b].map(|r| d.generate(r).stderr(Stdio::piped()).spawn().unwrap()).into();
        for c in children {
            let o = c.wait_with_output().unwrap();
            assert!(o.status.success(), "{a} {b}: {}", String::from_utf8_lossy(&o.stderr));
        }
        d.check(&[0, 1, 2, 3, 4, 5, 6, 7]);
    }
}

/// Two processes that also share the checkpoint directory, as with the default options.
#[test]
fn two_processes_with_the_same_checkpoints() {
    let d = Dir::new("two-ckpt");
    let mut commands = [d.generate("0..8"), d.generate("0..8")];
    for c in &mut commands {
        let args: Vec<_> = c.get_args().map(|a| a.to_owned()).collect();
        let at = args.iter().position(|a| a == "--checkpoint-dir").unwrap();
        let mut new = Command::new(c.get_program());
        new.args(&args[..at]).args(&args[at + 2..]).stdin(Stdio::null()).stderr(Stdio::piped());
        *c = new;
    }
    // Neither has the other's MAC key, so a process can lose its units to the other and stop. What it leaves must
    // be right, and a rerun finishes.
    for c in commands.map(|mut c| c.spawn().unwrap()) {
        let o = c.wait_with_output().unwrap();
        eprintln!("exit {:?}\n{}", o.status.code(), String::from_utf8_lossy(&o.stderr));
    }
    ok(&mut d.generate("0..8"));
    d.check(&[0, 1, 2, 3, 4, 5, 6, 7]);
}

#[test]
fn a_damaged_or_lost_manifest_stops_everything() {
    let d = Dir::new("damaged");
    ok(&mut d.generate("0..2"));
    d.use_leaf(0, 7);
    let file = d.out().join("manifest.json");
    let good = std::fs::read_to_string(&file).unwrap();
    let refuse_all = |why: &str| {
        refused(&d, &mut d.generate("0"), why);
        refused(&d, d.generate("0").arg("--force"), why);
        refused(&d, &mut d.generate("5"), why);
        refused(&d, d.register(0).arg("--no-history"), why);
    };
    for bad in ["", "{}", &good[..good.len() / 2]] {
        std::fs::write(&file, bad).unwrap();
        refuse_all("manifest.json is damaged");
    }
    // Of an older and of a newer version, whatever else is in it.
    for (v, age) in [(3, "an old"), (5, "a newer")] {
        let other = good.replacen("\"manifest_version\": 4", &format!("\"manifest_version\": {v}"), 1);
        assert_ne!(other, good);
        for text in [other.as_str(), &format!("{{\"manifest_version\": {v}, \"keys\": {{}}}}")] {
            std::fs::write(&file, text).unwrap();
            refuse_all(&format!(
                "manifest_version {v}, and this pqkeygen reads only 4. These key files have {age} format"
            ));
        }
    }
    std::fs::remove_file(&file).unwrap();
    refuse_all("manifest.json is missing, but validator_keys has key files");
    // A note of a cut run explains the files of its key only.
    let time = serde_json::from_str::<serde_json::Value>(&good).unwrap()["keys"][0]["time"].clone();
    let note = serde_json::json!([{ "path": path(0).to_string(), "time": time }]).to_string();
    std::fs::write(d.out().join("manifest.json.writing"), &note).unwrap();
    refuse_all("manifest.json is missing");
    // Alone, the key is built again, and it keeps its used leaves.
    for f in std::fs::read_dir(d.keys()).unwrap().map(|e| e.unwrap().path()) {
        if f.to_str().unwrap().contains("_0_1_0-") {
            std::fs::remove_file(f).unwrap();
        }
    }
    ok(&mut d.generate("0"));
    assert_eq!(d.history(0), [(7, 7)]);
    // With the manifest back, all is well, and the stale note goes.
    let mut m = output::Manifest::from_json(good.as_bytes()).unwrap();
    m.keys.truncate(1);
    std::fs::write(&file, m.to_json()).unwrap();
    assert!(ok(&mut d.generate("0")).contains("done already"));
    d.check(&[0]);
    assert_eq!(d.history(0), [(7, 7)]);

    // The manifest does not list a key whose files are there.
    ok(&mut d.generate("1"));
    std::fs::write(&file, m.to_json()).unwrap();
    refused(&d, &mut d.generate("1"), "manifest.json does not list this key");
    refused(&d, d.register(1).arg("--no-history"), "manifest.json does not list this key");
    // A file the manifest lists is gone.
    let vrf = d.keys().join(d.entry(0).unwrap().names().caches()[1].clone());
    std::fs::remove_file(&vrf).unwrap();
    refused(&d, &mut d.generate("0"), "but the file is missing");
    ok(d.generate("0").arg("--force"));
    assert!(vrf.exists());
}

#[test]
fn exactly_one_signing_protection_file() {
    let d = Dir::new("two-sp");
    ok(&mut d.generate("0..2"));
    d.use_leaf(0, 7);
    let e = d.entry(0).unwrap();
    let own = d.history_file(0);
    let refuse_all = |why: &str| {
        refused(&d, &mut d.generate("0"), why);
        refused(&d, d.generate("0").arg("--force"), why);
        refused(&d, d.register(0).arg("--no-history"), why);
    };
    // A second one, older, newer or a copy with another name.
    let names = [
        Names::new(&path(0), e.time - 9).signing_protection(),
        Names::new(&path(0), e.time + 9).signing_protection(),
        e.names().signing_protection().replace(".json", " (1).json"),
    ];
    for n in names {
        let second = d.keys().join(n);
        std::fs::write(&second, Interchange::new(gvr()).to_json()).unwrap();
        refuse_all("exactly one signing_protection file");
        // The other key is not concerned.
        assert!(ok(&mut d.generate("1")).contains("done already"));
        std::fs::remove_file(&second).unwrap();
    }
    // One, but with another time in its name: EthStaker would not find it and would make an empty one.
    let moved = d.keys().join(Names::new(&path(0), e.time + 9).signing_protection());
    std::fs::rename(&own, &moved).unwrap();
    refuse_all("exactly one signing_protection file");
    // None. generate wrote one, so leaves may be lost: --no-history is not enough.
    std::fs::rename(&moved, d.0.join("backup.json")).unwrap();
    refuse_all("It lists the leaves this key has used");
    // The operator names a file, and the leaves in it count.
    let backup = d.0.join("backup.json");
    ok(d.register(0).arg("--signing-protection").arg(&backup));
    let h = protection::read(&backup, &gvr()).unwrap().unwrap().history(&pubkey(&e));
    assert!(h.len() == 2 && h[0] == (7, 7), "{h:?}");
    assert!(!own.exists());
}

/// `--signing-protection` with another file: both files get every leaf of the key, so neither can be used by mistake.
#[test]
fn a_given_file_and_the_keys_own_file_agree() {
    let d = Dir::new("given-sp");
    ok(&mut d.generate("0"));
    d.use_leaf(0, 7);
    let pk = pubkey(&d.entry(0).unwrap());
    let given = d.0.join("signer.json");
    let mut h = Interchange::new(gvr());
    h.record(&pk, 9);
    protection::write(&given, &h).unwrap();
    ok(d.register(0).arg("--signing-protection").arg(&given));
    let mut own = d.history(0);
    let mut other = protection::read(&given, &gvr()).unwrap().unwrap().history(&pk);
    own.sort();
    other.sort();
    assert_eq!(own, other);
    assert!(own.len() == 3 && own.contains(&(7, 7)) && own.contains(&(9, 9)), "{own:?}");
}

/// Adds a used leaf, a block and an attestation to every key of a file, as a signer's export has them.
fn as_signer(file: &Path, leaf: u32) {
    let mut v: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    for item in v["data"].as_array_mut().unwrap() {
        let mut add = |k: &str, r: Value| item[k].as_array_mut().unwrap().push(r);
        add("used_leaf_ranges", serde_json::json!({ "first": leaf.to_string(), "last": leaf.to_string() }));
        add("signed_blocks", serde_json::json!({ "slot": "64" }));
        add("signed_attestations", serde_json::json!({ "source_epoch": "1", "target_epoch": "2" }));
    }
    std::fs::write(file, v.to_string()).unwrap();
}

/// The numbers of blocks and attestations in a file.
fn records(file: &Path) -> (usize, usize) {
    let v: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    let n = |k: &str| v["data"][0][k].as_array().unwrap().len();
    (n("signed_blocks"), n("signed_attestations"))
}

/// The operator imports the key's own file, so it gets everything that a signer's export says, also when the key does
/// not sign again.
#[test]
fn the_keys_own_file_gets_all_of_an_export() {
    let d = Dir::new("export");
    ok(&mut d.generate("0"));
    let export = d.0.join("signer.json");
    std::fs::copy(d.history_file(0), &export).unwrap();
    as_signer(&export, 5 << 20);
    ok(d.register(0).arg("--signing-protection").arg(&export));
    assert!(d.history(0).len() == 2 && d.history(0).contains(&(5 << 20, 5 << 20)), "{:?}", d.history(0));
    assert_eq!(records(&d.history_file(0)), (1, 1));
    // The signer went on. Every file has the leaf of the registration already.
    as_signer(&export, 6 << 20);
    let text = ok(d.register(0).arg("--signing-protection").arg(&export));
    assert!(text.contains("the proof is used again"), "{text}");
    assert!(d.history(0).len() == 3 && d.history(0).contains(&(6 << 20, 6 << 20)), "{:?}", d.history(0));
    // Nothing new: nothing is written.
    let before = std::fs::metadata(d.history_file(0)).unwrap().modified().unwrap();
    ok(d.register(0).arg("--signing-protection").arg(&export));
    assert_eq!(std::fs::metadata(d.history_file(0)).unwrap().modified().unwrap(), before);
}

/// A used-leaf file that waits for its key, and a run that is cut while it writes that key.
#[test]
fn a_cut_key_keeps_the_history_that_waited() {
    let d = Dir::new("cut-history");
    ok(&mut d.generate("0"));
    d.use_leaf(0, 7);
    let (file, k) = (d.history_file(0), d.entry(0).unwrap());
    let history = std::fs::read(&file).unwrap();
    std::fs::remove_dir_all(d.out()).unwrap();
    std::fs::create_dir_all(d.keys()).unwrap();
    std::fs::write(&file, &history).unwrap();
    let o = run(d.generate("0").env("PQKEYGEN_ALLOW_TEST_SEEDS", "1").env("PQKEYGEN_KILL_AT", "nodes"));
    assert_eq!(o.status.signal(), Some(9));
    // Another mnemonic finds out before it builds.
    refused(&d, &mut d.generate_from("0", OTHER), "is not the used-leaf file of the key this run builds");
    ok(&mut d.generate("0"));
    d.check(&[0]);
    assert_eq!((d.entry(0).unwrap().pubkey, d.history(0)), (k.pubkey, vec![(7, 7)]));
}

/// Two keys that were cut, one after the other: both can be finished.
#[test]
fn a_cut_key_resumes_after_another_key() {
    let d = Dir::new("two-cut");
    for (n, step) in [("0", "vrfcache"), ("1", "nodes")] {
        let o = run(d.generate(n).env("PQKEYGEN_ALLOW_TEST_SEEDS", "1").env("PQKEYGEN_KILL_AT", step));
        assert_eq!(o.status.signal(), Some(libc::SIGKILL));
        next_second();
    }
    ok(&mut d.generate("2"));
    ok(&mut d.generate("0"));
    ok(&mut d.generate("1"));
    d.check(&[0, 1, 2]);
    assert!(!d.out().join("manifest.json.writing").exists());
}

/// A key of another size is another key, so it is not "done already". Neither do two passphrase options go together.
#[test]
fn options_that_ask_for_another_key() {
    let empty = Dir::new("empty-passphrase");
    let file = empty.secret("passphrase.txt", "");
    for c in [empty.generate("0"), empty.register(0)] {
        let args: Vec<_> = c.get_args().filter(|a| *a != "--no-passphrase").map(|a| a.to_owned()).collect();
        let mut c = Command::new(c.get_program());
        let o = run(c.args(args).arg("--passphrase-file").arg(&file).stdin(Stdio::null()));
        assert!(!o.status.success() && !empty.out().join("manifest.json").exists());
        assert!(String::from_utf8_lossy(&o.stderr).contains("--passphrase-file is empty"));
    }
    let d = Dir::new("other-size");
    ok(&mut d.generate("0"));
    let with = |change: &dyn Fn(&mut Vec<std::ffi::OsString>)| {
        let c = d.generate("0");
        let mut args: Vec<_> = c.get_args().map(|a| a.to_owned()).collect();
        change(&mut args);
        let mut n = Command::new(c.get_program());
        n.args(args).stdin(Stdio::null());
        n
    };
    let mut larger = with(&|a| {
        let i = a.iter().position(|a| a == "--b").unwrap();
        a[i + 1] = "17".into();
    });
    refused(&d, &mut larger, "already has a key of height 16 for this index, and this run is for height 17");
    let file = d.secret("passphrase.txt", "TREZOR");
    let mut both = with(&|a| a.extend(["--passphrase-file".into(), file.clone().into()]));
    refused(&d, &mut both, "--passphrase-file and --no-passphrase contradict each other");
}

/// ERC-8519 forbids one leanXMSS seed for two heights. The folder knows the height from the manifest, from a used-leaf file
/// that waits for its key, and from a registration. Nothing is built, signed or written.
#[test]
fn one_index_has_one_height() {
    let at_17 = |c: Command| {
        let args: Vec<_> = c.get_args().map(|a| if a == "16" { "17".into() } else { a.to_owned() }).collect();
        let mut new = Command::new(c.get_program());
        new.args(args).stdin(Stdio::null());
        new
    };
    let why = "already has a key of height 16 for this index, and this run is for height 17";
    let refuse_all = |d: &Dir| {
        let before = files_under(&d.out());
        for c in [
            at_17(d.generate("0")),
            at_17(d.generate("0..2")),
            {
                let mut c = at_17(d.generate("0"));
                c.arg("--force");
                c
            },
            {
                let mut c = at_17(d.register(0));
                c.args(["--no-history", "--accept-changes"]);
                c
            },
        ] {
            let mut c = c;
            let o = run(&mut c);
            let log = String::from_utf8_lossy(&o.stderr);
            assert!(!o.status.success() && log.contains(why), "{log}");
            assert!(!log.contains("building b=") && !log.contains("rebuilding b="), "{log}");
            assert_eq!(files_under(&d.out()), before);
        }
    };
    let d = Dir::new("height-manifest");
    ok(&mut d.generate("0"));
    refuse_all(&d);
    // The manifest alone, without the used-leaf file.
    let file = d.out().join("manifest.json");
    let (good, history) = (std::fs::read(&file).unwrap(), d.history_file(0));
    let mut m = output::Manifest::from_json(&good).unwrap();
    m.keys[0].signing_protection = None;
    std::fs::write(&file, m.to_json()).unwrap();
    let bytes = std::fs::read(&history).unwrap();
    std::fs::remove_file(&history).unwrap();
    refuse_all(&d);
    std::fs::write(&history, bytes).unwrap();
    std::fs::write(&file, good).unwrap();
    // Another index is free.
    ok(&mut at_17(d.generate("1")));
    d.check(&[0, 1]);
    // A used-leaf file and a registration, and no key.
    let d = Dir::new("height-registered");
    ok(d.register(0).arg("--no-history"));
    refuse_all(&d);
    // The used-leaf file alone.
    let registrations = d.out().join("pq_registrations");
    let away = d.0.join("away");
    std::fs::rename(&registrations, &away).unwrap();
    refuse_all(&d);
    // The registration alone.
    std::fs::rename(&away, &registrations).unwrap();
    std::fs::remove_dir_all(d.keys()).unwrap();
    refuse_all(&d);
}

/// The file of `--signing-protection` lists the key of this index with height 17. Nothing is built, signed or written, from
/// the mnemonic and from the keystore.
#[test]
fn a_given_file_with_another_height() {
    let d = Dir::new("height-given");
    ok(&mut d.generate_all("0..2"));
    let seed = pqkeygen_core::derive::mnemonic_to_seed(MNEMONIC, "").unwrap();
    let p = output::public_param(&seed[..], &path(1), 17).unwrap();
    let mut export = Interchange::new(gvr());
    export.record(&[&p[..], &[7; 20]].concat().try_into().unwrap(), 5);
    let file = d.0.join("signer.json");
    protection::write(&file, &export).unwrap();
    let has = format!("{}: {} already has a key of height 17 for this index, and", path(1), file.display());
    let given = |mut c: Command| {
        c.arg("--no-history").arg("--signing-protection").arg(&file);
        c
    };
    let before = std::fs::read(&file).unwrap();

    let why = format!(
        "{has} this run is for height 16. One index must not have keys of two heights. Use --b 17, or another index. \
         Nothing was changed or signed"
    );
    let log = refused(&d, &mut given(d.register(1)), &why);
    assert!(!log.contains("rebuilding b="), "{log}");

    // Both keys sign, and the second one is the one of the file. The first one does not sign either.
    let list = serde_json::json!([{ "pubkey": bls(0), "index": 0 }, { "pubkey": bls(1), "index": 1 }]);
    let mut c = Command::new(std::env::var("PQKEYGEN_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_pqkeygen").into()));
    c.args(["register", "--allow-network", "--yes", "--not-in-signer", "--registration-contract", "hegota-devnet-1"]);
    c.arg("--network-file").arg(network_file(&d.0)).arg("--from-json").arg(list_file(&d.0, list));
    c.arg("--out").arg(d.out()).arg("--keystore-password-file").arg(d.0.join("password.txt")).stdin(Stdio::null());
    let why = format!(
        "{has} the key here has height 16. One index must not have keys of two heights. Make a key with another index for \
         this validator. Nothing was signed"
    );
    refused(&d, &mut given(c), &why);
    assert_eq!(std::fs::read(&file).unwrap(), before);

    // Another index is free.
    ok(&mut given(d.register(0)));
}

/// Every file under `dir` but the lock files, with its content.
fn files_under(dir: &std::path::Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut v = BTreeMap::new();
    for p in std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()) {
        if p.is_dir() {
            v.extend(files_under(&p));
        } else if p.extension().is_none_or(|x| x != "lock") {
            v.insert(p.clone(), std::fs::read(&p).unwrap());
        }
    }
    v
}

/// The limits that hold before a key signs.
#[test]
fn too_many_validators_and_an_absurd_file_name() {
    let d = Dir::new("limits");
    ok(&mut d.generate("0"));
    let mut c = d.register(0);
    // In place of the list that `register` has just written.
    let long: Vec<Value> = (0..5001).map(|i| serde_json::json!({ "pubkey": bls(i), "index": i })).collect();
    list_file(&d.0, Value::Array(long));
    refused(&d, &mut c, "would have 5001 validators, and 5000 are the most");
    assert!(d.history(0).is_empty());
    ok(&mut d.register(0));
    let dir = d.out().join("pq_registrations");
    let real = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).find(|p| p.extension().is_some()).unwrap();
    std::fs::copy(&real, dir.join(format!("pq_registration_data-{}.json", u64::MAX))).unwrap();
    let o = run(&mut d.register(0));
    assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains("the name has no unix time"));
}

/// A write replaces a file, so it must go to the file that a link names.
#[test]
fn a_link_as_the_given_file() {
    let d = Dir::new("link");
    ok(&mut d.generate("0..2"));
    let link = d.0.join("link.json");
    std::os::unix::fs::symlink(d.history_file(0), &link).unwrap();
    ok(d.register(0).arg("--signing-protection").arg(&link));
    assert_eq!(d.history(0).len(), 1, "the key's own file has the leaf");
    // To a file elsewhere.
    let export = d.0.join("signer.json");
    std::fs::copy(d.history_file(1), &export).unwrap();
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&export, &link).unwrap();
    // Key 0 has no keystore. Its registration would have to be checked with a build, and is not the point here.
    std::fs::remove_dir_all(d.out().join("pq_registrations")).unwrap();
    ok(d.register(1).arg("--signing-protection").arg(&link));
    let pk = pubkey(&d.entry(1).unwrap());
    assert_eq!(protection::read(&export, &gvr()).unwrap().unwrap().history(&pk), d.history(1));
    assert_eq!(d.history(1).len(), 1);
    assert!(link.is_symlink());
}

#[test]
fn force_after_a_registration_keeps_the_leaf() {
    let d = Dir::new("force");
    ok(&mut d.generate("0"));
    ok(&mut d.register(0));
    let (names, used, file) = (d.entry(0).unwrap().names(), d.history(0), std::fs::read(d.history_file(0)).unwrap());
    assert_eq!(used.len(), 1);
    next_second();
    ok(d.generate("0").arg("--force"));
    assert_eq!(d.entry(0).unwrap().names(), names, "--force keeps the names");
    d.check(&[0]);
    assert_eq!(std::fs::read(d.history_file(0)).unwrap(), file, "the used-leaf file is not touched");
    // The key does not sign again: the old proof is used again.
    let before = d.registrations();
    assert!(ok(&mut d.register(0)).contains("the proof is used again"));
    assert_eq!(d.history(0), used);
    assert_eq!(d.registrations()[0].to_json(), before[0].to_json());
    // Another height gives another key: refused before it is built.
    let c = d.generate("0");
    let args: Vec<_> = c.get_args().map(|a| if a == "16" { "17".into() } else { a.to_owned() }).collect();
    let mut higher = Command::new(c.get_program());
    let log = refused(
        &d,
        higher.args(args).arg("--force").stdin(Stdio::null()),
        "already has a key of height 16 for this index",
    );
    assert!(!log.contains("building b="), "{log}");
}

#[test]
fn adding_validators_keeps_the_finished_ones() {
    let d = Dir::new("add");
    ok(&mut d.generate("0..2"));
    ok(&mut d.register(1));
    let before = d.snapshot();
    let first = d.entry(0).unwrap().time;
    assert_eq!(d.entry(1).unwrap().time, first, "one time per run");
    next_second();
    ok(&mut d.generate("0..4"));
    d.check(&[0, 1, 2, 3]);
    let after = d.snapshot();
    for (name, bytes) in before.iter().filter(|(n, _)| *n != "manifest.json") {
        assert!(after[name] == *bytes, "{name} changed");
    }
    assert!(d.entry(2).unwrap().time > first && d.entry(2).unwrap().time == d.entry(3).unwrap().time);
    // The registration file of `register` is where it was.
    assert_eq!(std::fs::read_dir(d.out().join("pq_registrations")).unwrap().count(), 1);
}

/// A folder holds the keys of one mnemonic with one passphrase. Everything else stops before it builds or writes, the
/// checkpoint key file included, with and without --force.
#[test]
fn a_folder_belongs_to_one_mnemonic() {
    let d = Dir::new("one-mnemonic");
    ok(&mut d.generate("0..2"));
    let ckpt_key = d.0.join("ckpt.key");
    let passphrase = d.secret("passphrase.txt", "TREZOR");
    let refuse = |cmd: &str, accounts: &str, mnemonic: &str, with_passphrase: bool, extra: &[&str]| {
        let mut c = match cmd {
            "register" => d.register_from(accounts.parse().unwrap(), mnemonic),
            _ => d.generate_from(accounts, mnemonic),
        };
        if with_passphrase {
            let args: Vec<_> = c.get_args().filter(|a| *a != "--no-passphrase").map(|a| a.to_owned()).collect();
            let mut new = Command::new(c.get_program());
            new.args(args).arg("--passphrase-file").arg(&passphrase).stdin(Stdio::null());
            c = new;
        }
        c.args(extra).arg("--checkpoint-key-file").arg(&ckpt_key);
        let before = d.snapshot();
        let log = run(&mut c);
        let text = String::from_utf8_lossy(&log.stderr).into_owned();
        assert!(!log.status.success(), "{cmd} {accounts} {extra:?}");
        for want in ["has keys of another mnemonic", "Use another --out folder", "check the BIP-39 passphrase"] {
            assert!(text.contains(want), "{want}: {text}");
        }
        assert!(!text.contains("building b=") && !text.contains("done already"), "{text}");
        assert!(d.snapshot() == before && !ckpt_key.exists(), "something was written");
    };
    for extra in [&[][..], &["--force"]] {
        refuse("generate", "0", OTHER, false, extra); // the same index
        refuse("generate", "1..4", OTHER, false, extra); // one finished index and new ones
        refuse("generate", "5..7", OTHER, false, extra); // only new indices
        refuse("generate", "0", MNEMONIC, true, extra); // another passphrase
        refuse("generate", "5", MNEMONIC, true, extra);
    }
    // register --from-mnemonic would leave a used-leaf file of another mnemonic's key.
    refuse("register", "5", OTHER, false, &["--no-history"]);
    refuse("register", "0", MNEMONIC, true, &["--no-history"]);
    assert!(!d.out().join("pq_registrations").exists());

    // The right mnemonic adds indices.
    ok(&mut d.generate("1..4"));
    d.check(&[0, 1, 2, 3]);
    // The manifest has nothing of the mnemonic but its language and the public keys.
    let m = std::fs::read_to_string(d.out().join("manifest.json")).unwrap();
    assert!(!m.contains("fingerprint") && !m.contains("abandon"));
}

/// Two processes with two mnemonics start on an empty folder. Neither sees a key of the other at its start, so the
/// check when a key is written has to stop one of them.
#[test]
fn two_mnemonics_at_once_do_not_mix() {
    let d = Dir::new("two-mnemonics");
    let mut commands = [d.generate("0..6"), d.generate_from("6..12", OTHER)];
    let children = commands.each_mut().map(|c| c.stderr(Stdio::piped()).spawn().unwrap());
    let done: Vec<bool> = children
        .into_iter()
        .map(|c| {
            let o = c.wait_with_output().unwrap();
            let log = String::from_utf8_lossy(&o.stderr).into_owned();
            assert!(o.status.success() || log.contains("has keys of another mnemonic"), "{log}");
            o.status.success()
        })
        .collect();
    assert!(done[0] != done[1], "{done:?}");
    d.check(if done[0] { &[0, 1, 2, 3, 4, 5] } else { &[6, 7, 8, 9, 10, 11] });
}

/// The used-leaf file can be there before its key: from `register --from-mnemonic`, or put there before a rebuild.
#[test]
fn a_key_takes_over_the_history_that_waits_for_it() {
    let d = Dir::new("history-first");
    ok(d.register(0).arg("--no-history"));
    let files: Vec<String> = d.snapshot().into_keys().collect();
    let [file] = &files[..] else { panic!("{files:?}") };
    let bytes = std::fs::read(d.out().join(file)).unwrap();
    next_second();
    let log = refused(&d, &mut d.generate_from("0", OTHER), "is not the used-leaf file of the key this run builds");
    assert!(!log.contains("building b="), "{log}");
    ok(&mut d.generate("0"));
    d.check(&[0]);
    assert_eq!(d.history_file(0), d.out().join(file));
    assert_eq!(std::fs::read(d.history_file(0)).unwrap(), bytes);
    assert_eq!(d.history(0).len(), 1);
}

/// The used-leaf file of one key under the name of another one. Neither command takes it for a key without used leaves.
#[test]
fn a_used_leaf_file_of_another_key() {
    let d = Dir::new("wrong-sp");
    ok(&mut d.generate("0..2"));
    let own = std::fs::read(d.history_file(0)).unwrap();
    std::fs::copy(d.history_file(1), d.history_file(0)).unwrap();
    let export = d.0.join("signer.json");
    std::fs::write(&export, &own).unwrap();
    let why = "is of another key";
    refused(&d, d.register(0).arg("--no-history"), why);
    refused(&d, d.register(0).arg("--signing-protection").arg(&export), why);
    refused(&d, &mut d.generate("0"), why);
    refused(&d, d.generate("0").arg("--force"), why);
    std::fs::write(d.history_file(0), &own).unwrap();
    ok(&mut d.register(0));
    // Also when the proof is used again.
    std::fs::copy(d.history_file(1), d.history_file(0)).unwrap();
    let before = (d.snapshot(), d.registrations().len());
    let o = run(&mut d.register(0));
    assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains(why));
    assert_eq!((d.snapshot(), d.registrations().len()), before);

    // Without a manifest, the mnemonic says which key it is.
    let d = Dir::new("wrong-sp-new");
    std::fs::create_dir_all(d.keys()).unwrap();
    let mut other = Interchange::new(gvr());
    other.record(&[3; 40], 9);
    let file = d.keys().join(Names::new(&path(0), 1_700_000_000).signing_protection());
    protection::write(&file, &other).unwrap();
    refused(&d, d.register(0).arg("--no-history"), why);
    std::fs::remove_file(&file).unwrap();
    let export = d.0.join("signer.json");
    protection::write(&export, &other).unwrap();
    refused(&d, d.register(0).arg("--signing-protection").arg(&export), "Pass --no-history");
    // The operator says that this key has never signed, and the file gets it.
    ok(d.register(0).arg("--signing-protection").arg(&export).arg("--no-history"));
    ok(d.register(0).arg("--signing-protection").arg(&export));
}

/// The registration of a key is there, and its used-leaf file is gone. A new, empty file would forget the leaf.
#[test]
fn a_registered_key_without_its_used_leaf_file() {
    let d = Dir::new("lost-sp");
    ok(d.register(0).arg("--no-history"));
    let name = std::fs::read_dir(d.keys()).unwrap().map(|e| e.unwrap().path());
    let file = name.into_iter().find(|p| p.extension().is_some_and(|x| x == "json")).unwrap();
    let away = d.0.join("away.json");
    std::fs::rename(&file, &away).unwrap();
    refused(&d, &mut d.generate("0..2"), "has no signing_protection file in validator_keys");
    std::fs::rename(&away, &file).unwrap();
    ok(&mut d.generate("0..2"));
    assert_eq!((d.history(0).len(), d.history(1).len()), (1, 0));
}
