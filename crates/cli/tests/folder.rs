//! What `generate` and `register` do with an output directory that is not as they left it: a cut run, a second process,
//! a damaged manifest, two used-leaf files. TEST MNEMONIC ONLY.

use std::collections::BTreeMap;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use pqkeygen_core::derive::Path as KeyPath;
use pqkeygen_core::hex;
use pqkeygen_core::output::{self, KEYS_DIR, KeyEntry, Names};
use pqkeygen_core::protection::{self, Interchange};

const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const OTHER: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const CHAIN: u32 = 560048;
/// A BLS public key in compressed form. Not a real key.
const BLS: &str = "0x8a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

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
    fn command(&self, cmd: &str, accounts: &str, mnemonic: &str) -> Command {
        static RUN: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let run = RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut c =
            Command::new(std::env::var("PQKEYGEN_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_pqkeygen").into()));
        c.args([cmd, "--chain-id", &CHAIN.to_string(), "--validators", accounts, "--b", "10", "--pruned"])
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
        self.command("generate", accounts, MNEMONIC)
    }

    /// `register --from-mnemonic` for one account.
    fn register(&self, account: u32) -> Command {
        let bls = self.secret("bls.txt", BLS);
        let mut c = self.command("register", &account.to_string(), MNEMONIC);
        c.args(["--from-mnemonic", "--eip8483", "hegota-devnet-1", "--bls-pubkeys-file"]).arg(bls);
        c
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
            want.extend([n.vrfcache(), n.xmsscache(), n.signing_protection()].map(|f| format!("{KEYS_DIR}/{f}")));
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
    protection::known_genesis_validators_root(CHAIN).unwrap()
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
                ok(&mut d.generate("0"));
                d.use_leaf(0, 7);
                next_second();
            }
            let first = second.then(|| (d.entry(0).unwrap(), std::fs::read(d.history_file(0)).unwrap()));
            let o = run(d.generate("0..2").env("PQKEYGEN_ALLOW_TEST_SEEDS", "1").env("PQKEYGEN_KILL_AT", step));
            assert_eq!(o.status.signal(), Some(libc::SIGKILL), "{what}");
            let cut = u32::from(second);
            let time = std::fs::read(d.out().join("manifest.json.writing")).unwrap();
            let time = serde_json::from_slice::<serde_json::Value>(&time).unwrap()["time"].as_u64().unwrap();
            let listed = step == "manifest renamed";
            assert_eq!(d.entry(cut).is_some(), listed, "{what}");
            if !listed {
                refused(&d, d.register(cut).arg("--no-history"), "a run was cut while it wrote this key");
            }

            next_second();
            ok(&mut d.generate("0..2"));
            d.check(&[0, 1]);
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

#[test]
fn a_cut_run_of_another_mnemonic_does_not_stay() {
    let d = Dir::new("cut-other");
    let mut c = d.command("generate", "0", OTHER);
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
    let wrong_version = good.replacen("\"manifest_version\": 2", "\"manifest_version\": 3", 1);
    for bad in ["", "{}", &good[..good.len() / 2], &wrong_version] {
        std::fs::write(&file, bad).unwrap();
        refuse_all("manifest.json is damaged");
    }
    std::fs::remove_file(&file).unwrap();
    refuse_all("manifest.json is missing, but validator_keys has key files");
    // A note of a cut run explains the files of its key only.
    let time = serde_json::from_str::<serde_json::Value>(&good).unwrap()["keys"][0]["time"].clone();
    let note = serde_json::json!({ "path": path(0).to_string(), "time": time }).to_string();
    std::fs::write(d.out().join("manifest.json.writing"), &note).unwrap();
    refuse_all("manifest.json is missing");
    // Even alone, a key with used leaves was no cut key.
    for f in std::fs::read_dir(d.keys()).unwrap().map(|e| e.unwrap().path()) {
        if f.to_str().unwrap().contains("_0_1-") {
            std::fs::remove_file(f).unwrap();
        }
    }
    refused(&d, &mut d.generate("0"), "was never finished, but");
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
    let vrf = d.keys().join(d.entry(0).unwrap().names().vrfcache());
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
    // The next registration goes to the next leaf.
    ok(&mut d.register(0));
    let next = (used[0].0 + 1) % (1 << 10);
    assert_eq!(d.history(0), [used[0], (next, next)]);
    // Another height gives another key: refused before it is built.
    let c = d.generate("0");
    let args: Vec<_> = c.get_args().map(|a| if a == "10" { "11".into() } else { a.to_owned() }).collect();
    let mut higher = Command::new(c.get_program());
    let log =
        refused(&d, higher.args(args).arg("--force").stdin(Stdio::null()), "this run gives another key than the one");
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
        let mut c = d.command(cmd, accounts, mnemonic);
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
    let bls = d.secret("bls.txt", BLS);
    let register = ["--from-mnemonic", "--no-history", "--eip8483", "hegota-devnet-1", "--bls-pubkeys-file"];
    let register = [&register[..], &[bls.to_str().unwrap()]].concat();
    refuse("register", "5", OTHER, false, &register);
    refuse("register", "0", MNEMONIC, true, &register);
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
    let mut commands = [d.generate("0..6"), d.command("generate", "6..12", OTHER)];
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
    let log =
        refused(&d, &mut d.command("generate", "0", OTHER), "is not the used-leaf file of the key this run builds");
    assert!(!log.contains("building b="), "{log}");
    ok(&mut d.generate("0"));
    d.check(&[0]);
    assert_eq!(d.history_file(0), d.out().join(file));
    assert_eq!(std::fs::read(d.history_file(0)).unwrap(), bytes);
    assert_eq!(d.history(0).len(), 1);
}

#[test]
fn the_old_structure_is_refused() {
    for keys in ["", "keys"] {
        let d = Dir::new(&format!("old{keys}"));
        let old = d.out().join(keys).join("m_5326_3600_560048_0_0");
        std::fs::create_dir_all(&old).unwrap();
        for f in ["keystore.json", "signing_protection.json", "manifest.json", "xmss.cache"] {
            std::fs::write(old.join(f), "old").unwrap();
        }
        std::fs::create_dir_all(d.keys()).unwrap(); // for the snapshot
        refused(&d, &mut d.generate("0"), "is a key folder of an older pqkeygen");
        refused(&d, d.generate("3").arg("--force"), "is a key folder of an older pqkeygen");
        refused(&d, d.register(0).arg("--no-history"), "is a key folder of an older pqkeygen");
        assert_eq!(std::fs::read(old.join("signing_protection.json")).unwrap(), b"old");
        assert_eq!(std::fs::read_dir(&old).unwrap().count(), 4);
    }
}
