//! The station flow end to end on a fake machine: scripted input, two directories as the USB disks, the cpu backend
//! with trial keys. TEST MNEMONIC ONLY.

use std::path::PathBuf;
use std::sync::Mutex;

use super::bootsector::{FileSystem, Kind as Fs};
use super::host::{Checks, Disk, Host};
use super::registration::NOT_COPIED;
use super::term::Script;
use super::*;
use pqkeygen_backend::cpu::Cpu;

#[cfg(debug_assertions)]
mod tee;

const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PW: &str = "correct horse battery";
const LUKS: &str = "luks passphrase";

/// sdx is for the KEYSTORE USB, sdy for the PUBLIC USB. sdz is there when its directory is: another FAT32 stick. sdb and
/// sdc are there when their directory is: sticks for a backup and a second KEYSTORE USB, with the LUKS label and passphrase
/// in a file beside the directory.
struct Fake {
    root: PathBuf,
    /// The LUKS passphrase of sdx once formatted.
    luks: Mutex<Option<String>>,
    /// The file system of sdy.
    public: Mutex<Option<Fs>>,
    /// Free bytes on every stick.
    free: Mutex<u64>,
    powered_off: Mutex<bool>,
    /// The sticks that are mounted.
    open: Mutex<std::collections::BTreeSet<String>>,
}

impl Fake {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("pqkeygen-station-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        Self::at(root)
    }
    /// The machine again, with what is in `root`.
    fn at(root: PathBuf) -> Self {
        let there = |d: &str| root.join(d).exists();
        Self {
            luks: Mutex::new(there("sdx").then(|| LUKS.to_string())),
            public: Mutex::new(there("sdy").then_some(Fs::Fat32)),
            free: Mutex::new(8 << 30),
            powered_off: Mutex::new(false),
            open: Mutex::default(),
            root,
        }
    }
    /// Plugs in an empty stick, sdb or sdc.
    fn spare(&self, name: &str) -> PathBuf {
        let d = self.root.join(name);
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    /// Pulls the KEYSTORE USB out, for good as far as the station knows.
    fn lose_ks(&self) {
        std::fs::write(self.root.join("sdx.out"), "").unwrap();
    }
    /// The label and the passphrase of sdb or sdc.
    fn spare_luks(&self, name: &str) -> Option<(String, String)> {
        let t = std::fs::read_to_string(self.root.join(format!("{name}.luks"))).ok()?;
        t.split_once('\n').map(|(l, p)| (l.into(), p.into()))
    }
    fn is_luks(&self, name: &str) -> bool {
        name == "sdx" || self.spare_luks(name).is_some()
    }
    fn opened(&self, name: &str) -> PathBuf {
        self.open.lock().unwrap().insert(name.into());
        self.root.join(name)
    }
    /// sdy with a file system and other people's files.
    fn used_public(&self, fs: Fs) {
        std::fs::create_dir_all(self.public_dir().join("photos")).unwrap();
        std::fs::write(self.public_dir().join("photos/cat.jpg"), "cat").unwrap();
        *self.public.lock().unwrap() = Some(fs);
    }
    /// The files for sdz.
    fn stick(&self) -> PathBuf {
        let d = self.root.join("sdz");
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    /// The run's folder on the PUBLIC USB.
    fn folder(&self) -> PathBuf {
        self.public_dir().join(State::load(&self.ks()).unwrap().unwrap().folder())
    }
    fn ks(&self) -> PathBuf {
        self.root.join("sdx")
    }
    fn public_dir(&self) -> PathBuf {
        self.root.join("sdy")
    }
}

impl Host for Fake {
    fn checks(&self) -> Checks {
        Checks {
            iso: match *self.free.lock().unwrap() {
                0 => Err("gone".into()),
                _ => Ok(("ab".repeat(32), 1 << 20, "sr0".into())),
            },
            nics: Ok(vec![]),
            swaps: 0,
            root_fs: "rootfs".into(),
            secure_boot: Some(true),
            lockdown: "confidentiality".into(),
            sig_enforce: true,
            ram_bytes: if self.root.join("small-ram").exists() { 2 << 30 } else { 8 << 30 },
            ecc: ecc::read_in(std::path::Path::new("/nonexistent")),
            commit: "test".into(),
        }
    }
    fn disks(&self) -> Vec<Disk> {
        let luks = self.luks.lock().unwrap().as_ref().map(|_| "PQKEYSTORE".to_string());
        let fs = |kind, serial| FileSystem { kind, label: "STICK".into(), serial };
        let public = self.public.lock().unwrap().map(|k| fs(k, 2));
        let disk = |name: &str, luks: Option<String>, fs| Disk {
            name: name.into(),
            seq: 1,
            bytes: 16 << 30,
            model: format!("Fake {name}"),
            usb: true,
            uuid: luks.as_ref().map(|_| format!("uuid-{name}")),
            luks,
            fs,
        };
        let mut v = vec![disk("sdx", luks, None), disk("sdy", None, public)];
        // sdx is the disk of the computer itself, or too small.
        v[0].usb = !self.root.join("sdx.internal").exists();
        if self.root.join("sdx.small").exists() {
            v[0].bytes = 1 << 20;
        }
        if self.root.join("sdy.out").exists() {
            v.remove(1);
        }
        if self.root.join("sdx.out").exists() {
            v.remove(0);
        }
        if self.root.join("sdz").exists() {
            v.push(disk("sdz", None, Some(fs(Fs::Fat32, 3))));
        }
        for n in ["sdb", "sdc"].iter().filter(|n| self.root.join(n).exists()) {
            v.push(disk(n, self.spare_luks(n).map(|l| l.0), None));
        }
        v
    }
    fn is_same(&self, d: &Disk) -> bool {
        d.seq == 1 && !self.root.join("swapped").exists()
    }
    fn format_keystore(&self, d: &Disk, label: &str, passphrase: &str) -> Result<PathBuf, String> {
        let open = self.open.lock().unwrap().clone();
        if ["sdb", "sdc"].contains(&d.name.as_str()) {
            assert!(label != BACKUP_LABEL || open.is_empty(), "one port is enough for a backup: {open:?}");
            assert_eq!(self.spare_luks(&d.name), None, "a KEYSTORE stick or a backup is never erased");
            let _ = std::fs::remove_dir_all(self.root.join(&d.name));
            self.spare(&d.name);
            std::fs::write(self.root.join(format!("{}.luks", d.name)), format!("{label}\n{passphrase}")).unwrap();
            return Ok(self.opened(&d.name));
        }
        assert_eq!((d.name.as_str(), label), ("sdx", KEYSTORE_LABEL));
        let _ = std::fs::remove_dir_all(self.ks());
        std::fs::create_dir_all(self.ks()).unwrap();
        *self.luks.lock().unwrap() = Some(passphrase.into());
        Ok(self.opened("sdx"))
    }
    fn open_keystore(&self, d: &Disk, passphrase: &str, _ro: bool) -> Result<PathBuf, String> {
        let luks = match d.name.as_str() {
            "sdx" => self.luks.lock().unwrap().clone(),
            n => self.spare_luks(n).map(|l| l.1),
        };
        match luks.as_deref() {
            Some(p) if p == passphrase => Ok(self.opened(&d.name)),
            _ => Err("wrong USB stick password".into()),
        }
    }
    fn format_public(&self, d: &Disk) -> Result<PathBuf, String> {
        assert_eq!(d.name, "sdy");
        let _ = std::fs::remove_dir_all(self.public_dir());
        std::fs::create_dir_all(self.public_dir()).unwrap();
        *self.public.lock().unwrap() = Some(Fs::Fat32);
        Ok(self.opened("sdy"))
    }
    fn open_public(&self, d: &Disk, _ro: bool) -> Result<PathBuf, String> {
        assert_ne!(d.name, "sdx");
        Ok(self.opened(&d.name))
    }
    fn close_public(&self) -> Result<(), String> {
        self.open.lock().unwrap().retain(|d| ["sdx", "sdb", "sdc"].contains(&d.as_str()) && self.is_luks(d));
        Ok(())
    }
    fn free_bytes(&self, _dir: &std::path::Path) -> Result<u64, String> {
        Ok(*self.free.lock().unwrap())
    }
    /// As a real unmount, this fails while a file on a stick is open.
    fn close_all(&self) -> Result<(), String> {
        let open =
            std::fs::read_dir("/proc/self/fd").unwrap().filter_map(|e| std::fs::read_link(e.unwrap().path()).ok());
        let sticks = ["sdx", "sdy", "sdz", "sdb", "sdc"].map(|d| self.root.join(d));
        match open.into_iter().find(|f| sticks.iter().any(|s| f.starts_with(s))) {
            Some(f) => Err(format!("busy: {} is open", f.display())),
            None => {
                self.open.lock().unwrap().clear();
                Ok(())
            }
        }
    }
    fn is_mounted(&self, dir: &std::path::Path) -> bool {
        // The stick in the file "pulled" goes when the first key is stored.
        let out = std::fs::read_to_string(self.root.join("pulled")).ok().filter(|_| self.ks().join(MANIFEST).exists());
        out.is_none_or(|name| !dir.ends_with(name))
    }
    fn power_off(&self) {
        *self.powered_off.lock().unwrap() = true;
    }
    fn gpu_temp(&self) -> Option<String> {
        None
    }
}

/// The check of the fake cloud. A release build has no test root.
#[cfg(debug_assertions)]
use tee::checker;
#[cfg(not(debug_assertions))]
fn checker() -> &'static dyn Attestation {
    Box::leak(Box::new(ConfidentialSpace::new()))
}

fn zero_entropy() -> Result<[u8; 32], String> {
    Ok([0; 32])
}

fn station<'a>(term: &'a Script, host: &'a Fake) -> Station<'a> {
    Station {
        term,
        host,
        entropy: zero_entropy,
        spec: Spec { kind: Kind::Cpu, device: None },
        gpus: vec![],
        find_gpus: || (Spec { kind: Kind::Cpu, device: None }, vec![]),
        lock_path: host.root.join("lock"),
        lock: None,
        checks: None,
        speed: None,
        rival: || None,
        try_backend: |_| unreachable!(),
        trials: vec![],
        found: Spec { kind: Kind::Cpu, device: None },
        other: None,
        left_out: vec![],
        wrong: false,
        settled: vec![],
        open: |spec| pqkeygen_backend::open(spec, 0).map_err(|e| e.to_string()),
        export_room: std::cell::Cell::new(stick::MAX_EXPORTS),
        note: Default::default(),
        has_image: true,
        attestation: checker(),
        rented: Default::default(),
        clock_shift: Default::default(),
        on_stop: Default::default(),
    }
}

fn run(term: &Script, host: &Fake) -> Result<(), String> {
    let r = station(term, host).main();
    if r.is_err() {
        eprintln!("{}", term.text());
    }
    r
}

/// Self-check, menu 2, no stick to read, a mnemonic without earlier keys, details for 2 hoodi trial keys of height 16.
fn details_input() -> Vec<&'static str> {
    vec!["", "2", "", "n", "2", "0", "2", "", "16", ""]
}

#[test]
fn enter_alone_picks_hoodi() {
    let host = Fake::new("network");
    let mut input = details_input();
    input[4] = "";
    input.extend([PW, PW, "12", MNEMONIC, "", ""]);
    input.extend(usb_input());
    input.extend(["", ""]);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    assert!(term.text().contains("Network          hoodi (chain id 560048)"), "{}", term.text());
    let _ = std::fs::remove_dir_all(&host.root);
}

/// The look at the PUBLIC USB before the KEYSTORE USB is erased, with an own mnemonic: it is in, and it is sdy. sdx has no
/// label yet, so it is disk 1.
const LOOK: [&str; 2] = ["", "2"];
/// The same with sdz as the PUBLIC USB.
const LOOK_SDZ: [&str; 2] = ["", "3"];

/// After a mnemonic that the operator typed.
fn usb_input() -> Vec<&'static str> {
    [&LOOK[..], &new_usb_input()].concat()
}

/// After a new mnemonic.
fn new_usb_input() -> Vec<&'static str> {
    // KEYSTORE: inserted, disk 1, ERASE, passphrase twice; PUBLIC: inserted, the only other disk, which has no file system:
    // format it, ERASE. Then start the build.
    vec!["", "1", "ERASE", LUKS, LUKS, "", "", "f", "ERASE", ""]
}

fn create_from_mnemonic(host: &Fake) -> Script {
    let mut input = details_input();
    input.extend([PW, PW, "12", MNEMONIC, "", ""]);
    input.extend(usb_input());
    input.extend(["", ""]); // eject, power off
    let term = Script::new(&input);
    run(&term, host).unwrap();
    term
}

fn files(dir: &std::path::Path) -> Vec<String> {
    let mut v: Vec<String> =
        std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    v.sort();
    v
}

#[test]
fn both_passwords_have_a_minimum_and_differ() {
    let host = Fake::new("passwords");
    let short = "elevenchars";
    assert_eq!(short.chars().count(), MIN_PASSWORD - 1);
    let mut input = details_input();
    let tabs = "\t".repeat(MIN_PASSWORD);
    input.extend([short, &tabs, PW, PW, "12", MNEMONIC, "", ""]);
    input.extend(LOOK);
    input.extend(["", "1", "ERASE", short, &tabs, PW, LUKS, LUKS, "", "", "f", "ERASE", ""]);
    input.extend(["", ""]); // eject, power off
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert_eq!(text.matches("Too short: at least 12 characters.").count(), 4, "{text}");
    assert_eq!(text.matches("This is the keystore password. Choose another one.").count(), 1, "{text}");
    assert_eq!(host.luks.lock().unwrap().as_deref(), Some(LUKS));

    // A run cut before its first key asks for a new keystore password: not the USB stick password just typed.
    let mut state = State::load(&host.ks()).unwrap().unwrap();
    state.finished = false;
    state.save(&host.ks()).unwrap();
    std::fs::remove_dir_all(host.ks().join(KEYS_DIR)).unwrap();
    std::fs::remove_file(host.ks().join(MANIFEST)).unwrap();
    let term = Script::new(&["", "5", "", "1", LUKS, "12", MNEMONIC, "", LUKS, PW, PW, "", "", "", "", "", ""]);
    run(&term, &host).unwrap();
    let text = term.text();
    assert_eq!(text.matches("This is the USB stick password. Choose another one.").count(), 1, "{text}");
    assert!(text.contains("DONE: 2 validator keys on hoodi (2 built in this run"), "{text}");
    let _ = std::fs::remove_dir_all(&host.root);
}

#[test]
fn create_check_and_resume() {
    let host = Fake::new("create");
    let term = create_from_mnemonic(&host);
    let text = term.text();
    assert!(text.contains("Mnemonic accepted: language english"), "{text}");
    assert!(text.contains("DONE: 2 validator keys on hoodi (2 built in this run"), "{text}");
    assert!(*host.powered_off.lock().unwrap());

    let ks = host.ks();
    assert_eq!(
        files(&ks),
        ["checkpoint.key", "checkpoints", "manifest.json", "manifest.json.lock", state::RUN_RECORD, "validator_keys"]
    );
    // The empty EIP-8559 file (hoodi's root is built in) stays with the keystore. All names have the run's time.
    let time = State::load(&ks).unwrap().unwrap().started_unix;
    let names = [0, 1].map(|a| output::Names::new(&Path::validator(560048, a).unwrap(), time));
    let sorted = |mut v: Vec<String>| {
        v.sort();
        v
    };
    let all = names.iter().flat_map(|n| [vec![n.keystore(), n.signing_protection()], n.caches().to_vec()].concat());
    assert_eq!(files(&ks.join(KEYS_DIR)), sorted(all.collect()));
    let pubd = host.folder();
    assert_eq!(files(&host.public_dir()), [format!("pqkeygen-hoodi-{time}")]);
    assert_eq!(files(&pubd), ["SHA256SUMS", "manifest.json", "station-summary.txt", "validator_keys"]);
    let caches = names.iter().flat_map(|n| n.caches());
    assert_eq!(files(&pubd.join(KEYS_DIR)), sorted(caches.collect()), "no keystore and no signing_protection file");
    assert_eq!(std::fs::read(pubd.join(MANIFEST)).unwrap(), std::fs::read(ks.join(MANIFEST)).unwrap());
    let sums = std::fs::read_to_string(pubd.join("SHA256SUMS")).unwrap();
    assert_eq!(sums.lines().count(), 6, "{sums}");
    assert!(
        sums.contains("  manifest.json\n") && sums.contains(&format!("  validator_keys/{}\n", names[0].caches()[1]))
    );
    let state = State::load(&ks).unwrap().unwrap();
    assert!(state.finished && state.accounts == [0, 1] && state.b == 16 && state.passes == 2);
    let hash = output::sha256_hex(&std::fs::read(pubd.join("SHA256SUMS")).unwrap());
    assert!(text.contains(&grouped(&hash)), "the done screen shows the bundle hash");
    // Same key as generate would give: the keystore opens under the password and names the manifest's key.
    let m = output::done(&ks, &Path::validator(560048, 0).unwrap()).unwrap().unwrap();
    let ksj =
        Keystore::from_json(&std::fs::read_to_string(ks.join(KEYS_DIR).join(names[0].keystore())).unwrap()).unwrap();
    assert_eq!(ksj.pubkey, m.pubkey);
    assert!(ksj.check_password(PW).is_ok());
    for secret in [MNEMONIC, PW, LUKS] {
        for dir in [&ks, &pubd] {
            assert!(!grep(dir, secret.as_bytes()), "{secret:?} written under {}", dir.display());
        }
    }

    // Check the USB: everything passes.
    let term = Script::new(&["", "4", "", "1", LUKS, PW, "", "", "", "", "p"]);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("KEYSTORE stick: 2 keys, 0 with problems") && text.contains("Check PASSED"), "{text}");
    assert!(text.contains(&grouped(&hash)));

    // A power cut while key 2 was written: some of its files are there, the manifest does not have it, the PUBLIC USB
    // has no manifest yet. Resume, first with a wrong mnemonic.
    let mut state = state;
    state.finished = false;
    state.save(&ks).unwrap();
    let mut m = read_manifest(&ks).unwrap();
    m.keys.truncate(1);
    std::fs::write(ks.join(MANIFEST), m.to_json()).unwrap();
    let note = serde_json::json!([{ "path": "m/5326/3600/560048/0/1/0", "time": time }]).to_string();
    std::fs::write(ks.join("manifest.json.writing"), note).unwrap();
    std::fs::remove_file(ks.join(KEYS_DIR).join(&names[1].caches()[0])).unwrap();
    for f in ["SHA256SUMS", MANIFEST, "station-summary.txt"] {
        std::fs::remove_file(pubd.join(f)).unwrap();
    }
    // A damaged checkpoint of key 2: the warning is on the last screen too.
    let units = ks.join("checkpoints/560048-0-1/xmss-0-65535");
    std::fs::create_dir_all(&units).unwrap();
    std::fs::write(units.join("u-0000000000000000.ckpt"), "damaged").unwrap();
    let wrong = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let term = Script::new(&["", "5", "", "1", LUKS, "12", wrong, "", "12", MNEMONIC, "", PW, "", "", "", "", "", ""]);
    run(&term, &host).unwrap();
    let text = term.text();
    let last = text.split("==== done").last().unwrap();
    assert!(last.contains("WARNINGS during this run: 1") && last.contains("rejected checkpoint: unit 0"), "{text}");
    assert!(text.contains("1 of 2 validators done"), "{text}");
    assert!(text.contains("not the one this run started with"), "{text}");
    assert!(text.contains("key 2 of 2") && !text.contains("key 1 of 2"), "{text}");
    assert!(text.contains("index 1   OK   finished less than a minute ago"), "{text}");
    assert!(text.contains("It has the folder of this run") && !text.contains("ERASED"), "{text}");
    assert!(text.contains("DONE: 2 validator keys on hoodi (1 built in this run"), "{text}");
    let hash2 = output::sha256_hex(&std::fs::read(pubd.join("SHA256SUMS")).unwrap());
    assert!(text.contains(&grouped(&hash2)));
    assert!(State::load(&ks).unwrap().unwrap().finished);
    let keys = read_manifest(&ks).unwrap().keys;
    assert_eq!(keys.iter().map(|k| k.names()).collect::<Vec<_>>(), names, "the same names after the cut");
    assert_eq!(files(&ks.join(KEYS_DIR)).len(), 8);
    assert!(!ks.join("manifest.json.writing").exists());
    let _ = std::fs::remove_dir_all(&host.root);
}

/// Menu 4 without the PUBLIC USB.
fn check_screen(host: &Fake) -> String {
    let term = Script::new(&["", "4", "", "1", LUKS, PW, "s", "", "p"]);
    run(&term, host).unwrap();
    term.text()
}

#[test]
fn check_finds_what_is_wrong() {
    let host = Fake::new("check");
    create_from_mnemonic(&host);
    let keys = host.ks().join(KEYS_DIR);
    let e = read_manifest(&host.ks()).unwrap().keys[0].clone();
    let n = e.names();
    assert!(check_screen(&host).contains("Check PASSED"));
    let sp = keys.join(n.signing_protection());
    let wrong = |file: &std::path::Path, bytes: Option<&[u8]>, why: &str| {
        let before = std::fs::read(file).ok();
        match bytes {
            Some(b) => std::fs::write(file, b).unwrap(),
            None => std::fs::remove_file(file).unwrap(),
        }
        let text = check_screen(&host);
        assert!(text.contains(why) && text.contains("Check FAILED"), "{why}: {text}");
        match before {
            Some(b) => std::fs::write(file, b).unwrap(),
            None => std::fs::remove_file(file).unwrap(),
        }
    };
    let empty = std::fs::read(&sp).unwrap();
    wrong(&sp, None, "It lists the leaves this key has used");
    wrong(&sp, Some(b"{}"), "not a valid EIP-8559 file");
    let other = std::fs::read(keys.join(read_manifest(&host.ks()).unwrap().keys[1].names().signing_protection()));
    wrong(&sp, Some(&other.unwrap()), "is of another key");
    let second = keys.join(sp.file_name().unwrap().to_str().unwrap().replace(".json", "9.json"));
    wrong(&second, Some(&empty), "exactly one signing_protection file");
    wrong(&keys.join(&n.caches()[0]), Some(b"x"), "does not match the manifest");
    wrong(&keys.join(&n.caches()[1]), None, "No such file");
    wrong(&keys.join(n.keystore()), None, "No such file");
    let stray = keys.join("keystore-m_5326_3600_560048_0_9_0-5.json");
    wrong(&stray, Some(b"{}"), "keystore-m_5326_3600_560048_0_9_0-5.json: not in the manifest");
    assert!(check_screen(&host).contains("Check PASSED"));

    // Another VRF root in the manifest than in the keystore.
    let manifest = host.ks().join(MANIFEST);
    let good = std::fs::read_to_string(&manifest).unwrap();
    let root = good.replace(&e.vrf_root, &"ee".repeat(40));
    wrong(&manifest, Some(root.as_bytes()), "keystore VRF root differs from the manifest");
    let height = good.replace("\"b\": 16", "\"b\": 17");
    wrong(&manifest, Some(height.as_bytes()), "keystore key height differs from the manifest");
    // A cache with a wrong node whose hash is right in the manifest: only loading the key shows it.
    let cache = keys.join(&n.caches()[0]);
    let was = std::fs::read(&cache).unwrap();
    let mut bad = was.clone();
    bad[12] ^= 1;
    std::fs::write(&cache, &bad).unwrap();
    let hash = good.replace(&output::sha256_hex(&was), &output::sha256_hex(&bad));
    wrong(&manifest, Some(hash.as_bytes()), "is not the XMSS cache of this key");
    std::fs::write(&cache, was).unwrap();
    // The password is right and the keystore is wrong: the text says how, and does not blame the password.
    let file = keys.join(n.keystore());
    let ks = std::fs::read_to_string(&file).unwrap();
    let other = ks.replace(&e.path, "m/5326/3600/1/0/0/0");
    let text = "is not an ERC-8517 path for its chain id 560048";
    wrong(&file, Some(other.as_bytes()), text);
    std::fs::write(&file, &other).unwrap();
    assert!(!check_screen(&host).contains("the password does not open the keystore"));
    // Where a password has to open the first keystore, one with a KDF that nobody knows stops the task at once.
    std::fs::write(&file, ks.replace("\"scrypt\"", "\"argon2\"")).unwrap();
    let mut state = State::load(&host.ks()).unwrap().unwrap();
    state.finished = false;
    state.save(&host.ks()).unwrap();
    let text = go(&host, &["", "5", "", "1", LUKS, "12", MNEMONIC, "", PW, "", "p"]);
    assert!(text.contains("STOPPED: ") && text.contains("kdf argon2"), "{text}");
    assert!(!text.contains("That password does not open"), "{text}");
    state.finished = true;
    state.save(&host.ks()).unwrap();
    std::fs::write(&file, ks).unwrap();
    assert!(check_screen(&host).contains("Check PASSED"));

    // A damaged manifest stops check and resume, and nothing is written.
    std::fs::write(host.ks().join(MANIFEST), "{").unwrap();
    for (menu, more) in [("4", "p"), ("5", "p")] {
        let term = Script::new(&["", menu, "", "1", LUKS, "", more]);
        run(&term, &host).unwrap();
        assert!(term.text().contains("STOPPED") && term.text().contains("manifest.json is damaged"), "{}", term.text());
    }
    assert_eq!(std::fs::read(host.ks().join(MANIFEST)).unwrap(), b"{");
    let _ = std::fs::remove_dir_all(&host.root);
}

/// A PUBLIC stick that says it has trial keys of mainnet: recover makes none and erases nothing.
#[test]
fn recover_makes_no_trial_key_for_mainnet() {
    let host = Fake::new("recover-mainnet");
    create_from_mnemonic(&host);
    let folder = std::fs::read_dir(host.public_dir()).unwrap().map(|e| e.unwrap().path());
    let manifest = folder.into_iter().find(|p| p.join(MANIFEST).exists()).unwrap().join(MANIFEST);
    let text = std::fs::read_to_string(&manifest).unwrap();
    std::fs::write(&manifest, text.replace("560048", "1")).unwrap();
    *host.luks.lock().unwrap() = None;
    let text = go(&host, &["", "3", "", "2", "", "p"]);
    assert!(text.contains("STOPPED: ") && text.contains("never for mainnet (chain id 1)"), "{text}");
    assert!(!text.contains("ALL DATA ON"), "{text}");
    done_with(host);
}

/// Finished keys of another mnemonic in the folder of a stopped run: resume must not call the run done with them.
#[test]
fn resume_refuses_finished_keys_of_another_mnemonic() {
    let host = Fake::new("resume-other");
    create_from_mnemonic(&host);
    let ks = host.ks();
    // The run record of a stopped run with another mnemonic, beside the finished keys.
    let other = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let mut state = State::load(&ks).unwrap().unwrap();
    state.finished = false;
    state.fingerprint = state::fingerprint(&derive::Mnemonic::parse(other, None).unwrap().to_seed("")[..]);
    state.save(&ks).unwrap();
    let term = Script::new(&["", "5", "", "1", LUKS, "12", other, "", PW, "", "", "", "", "", ""]);
    let _ = run(&term, &host);
    let text = term.text();
    assert!(text.replace('\n', " ").contains("is of another mnemonic"), "{text}");
    assert!(!text.contains("DONE:") && !text.contains("ready to build"), "{text}");
    assert!(!State::load(&ks).unwrap().unwrap().finished);
    let _ = std::fs::remove_dir_all(&host.root);
}

/// A run's folder with files of something else is not completed: resume says so and offers to format the stick.
#[test]
fn resume_does_not_mix_two_runs_in_a_folder() {
    let host = Fake::new("mix");
    create_from_mnemonic(&host);
    let mut state = State::load(&host.ks()).unwrap().unwrap();
    state.finished = false;
    state.save(&host.ks()).unwrap();
    let foreign = "keystore-m_5326_3600_560048_0_0_0-5.vrfcache";
    std::fs::write(host.folder().join(KEYS_DIR).join(foreign), "x").unwrap();
    let term = Script::new(&["", "5", "", "1", LUKS, "12", MNEMONIC, "", PW, "", "", "f", "ERASE", "", "", ""]);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains(&format!("is not of this run: it has {foreign}")), "{text}");
    assert!(text.contains("DONE: 2 validator keys on hoodi (0 built in this run"), "{text}");
    assert_eq!(files(&host.folder().join(KEYS_DIR)).len(), 4);
    let _ = std::fs::remove_dir_all(&host.root);
}

/// `needle` in any file under `dir`.
fn grep(dir: &std::path::Path, needle: &[u8]) -> bool {
    std::fs::read_dir(dir).unwrap().any(|e| {
        let p = e.unwrap().path();
        if p.is_dir() {
            grep(&p, needle)
        } else {
            std::fs::read(&p).unwrap().windows(needle.len()).any(|w| w == needle)
        }
    })
}

#[test]
fn a_real_gpu_comes_first() {
    let d = |kind: &str| format!("Some GPU | driver | {kind} | shaderInt64 true | max storage buffer 4095 MiB");
    let devs = [d("CPU"), d("INTEGRATED_GPU"), d("DISCRETE_GPU")];
    assert_eq!(best_device(Kind::Vulkan, &devs), Some(2));
    assert_eq!(best_device(Kind::Vulkan, &devs[..2]), Some(1));
    assert_eq!(best_device(Kind::Vulkan, &devs[..1]), None, "Mesa's CPU driver is no GPU");
    let old = d("DISCRETE_GPU").replace("shaderInt64 true", "shaderInt64 false");
    assert_eq!(
        best_device(Kind::Vulkan, &[old.clone(), devs[1].clone()]),
        Some(1),
        "without 64-bit integers it cannot build"
    );
    assert_eq!(best_device(Kind::Vulkan, &[old]), None);
    // The other backends list only GPUs, in words of their own.
    assert_eq!(best_device(Kind::Cuda, &["NVIDIA GeForce RTX 5060 Ti sm_120".into()]), Some(0));
}

/// While words are typed or compared, a screen has one of them.
fn one_word_a_screen(text: &str) {
    for screen in text.split("[clear]") {
        let prompts = (1..=24).filter(|i| screen.contains(&format!("Word {i:>2} of "))).count();
        assert!(prompts <= 1, "{screen}");
    }
}

#[test]
fn new_mnemonic_shown_then_retyped() {
    let host = Fake::new("new");
    let zero = format!("{} art", ["abandon"; 23].join(" "));
    let mut input = vec!["", "1", "", "2", "0", "1", "", "16", "", PW, PW];
    // 24 times Enter, all words for 5 seconds, twice. Word 1: a wrong word, a word in no list, then right by four letters. Then the words are asked for,
    // shown a second time and typed.
    input.extend([""; 24]);
    input.extend(["a", "a", "", "ability", "abandn", "aban", "aban", "s"]);
    // Three words that do not match show them a third time. Then all in one line.
    input.extend([""; 25]);
    input.extend(["zoo", "zoo", "zoo", ""]);
    input.extend([""; 25]);
    input.push(zero.as_str());
    input.extend(new_usb_input());
    input.extend(["", ""]);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("Word  1 of 24: abandon") && text.contains("Word 24 of 24: art"), "{text}");
    assert!(text.contains("Word 1 does not match."), "{text}");
    assert!(text.contains("abandn is not in the word list,"), "{text}");
    assert_eq!(text.matches("Word 24 of 24: art").count(), 3, "{text}");
    assert_eq!(text.matches("Word  2 of 24: <").count(), 1, "{text}");
    let all: Vec<&str> = text.split("[clear]").filter(|s| s.contains("24. art")).collect();
    assert_eq!(all.len(), 2, "{text}");
    assert!(
        all.iter().all(|s| s.trim_end().ends_with("[5 s]")),
        "nothing comes between the words and the clearing: {text}"
    );
    one_word_a_screen(&text);
    assert!(text.contains("The mnemonic matches"), "{text}");
    let state = State::load(&host.ks()).unwrap().unwrap();
    assert_eq!(state.mode, Mode::New);
    assert_eq!(state.languages, ["english"]);
    // The key of the shown words, as `generate` would derive it.
    let seed = Mnemonic::parse(&zero, None).unwrap().to_seed("");
    assert_eq!(state.fingerprint, state::fingerprint(&seed[..]));
}

#[test]
fn a_mnemonic_passphrase_changes_the_key() {
    let key = |name: &str, passphrase: &[&'static str]| {
        let host = Fake::new(name);
        let mut input = details_input();
        input.extend([PW, PW, "12", MNEMONIC, ""]);
        input.extend(passphrase);
        input.extend(usb_input());
        input.extend(["", ""]);
        let term = Script::new(&input);
        run(&term, &host).unwrap();
        let state = State::load(&host.ks()).unwrap().unwrap();
        let p = Path::validator(560048, 0).unwrap();
        let m = output::done(&host.ks(), &p).unwrap().unwrap();
        let _ = std::fs::remove_dir_all(&host.root);
        (state.passphrase, state.fingerprint, m.pubkey)
    };
    let with = key("passphrase", &["TREZOR", "TREZOR"]);
    let without = key("no-passphrase", &[""]);
    assert!(with.0 && !without.0);
    let seed = Mnemonic::parse(MNEMONIC, None).unwrap().to_seed("TREZOR");
    assert_eq!(with.1, state::fingerprint(&seed[..]));
    assert_ne!(with.2, without.2, "another passphrase, another key");
}

#[test]
fn existing_mnemonic_word_by_word() {
    let host = Fake::new("words");
    let mut input = details_input();
    input.extend([PW, PW, "13", "12"]);
    // Eleven words, one a line, some by four letters; a word of another list is refused. The last is wrong, so the
    // checksum is; the words come one by one, and word 12 is corrected, first by four letters that also begin a French
    // word. The answer n compares them once more.
    input.extend(["abandon", "aban", "abaco", "ABANDON", "abandon", "abandon", "abandon"]);
    input.extend(["abandon", "abandon", "abandon", "abandon", "abandon", "zoo"]);
    input.extend([""; 12]);
    input.extend(["abou", "about", "n"]);
    input.extend([""; 12]);
    input.extend(["", ""]);
    input.extend(usb_input());
    input.extend(["", ""]);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("abaco is not in the english or french word list,"), "{text}");
    assert!(text.contains("One word is wrong, or two are swapped"), "{text}");
    assert!(text.contains("Word 12 of 12: zoo"), "{text}");
    assert_eq!(text.matches("Word 12 of 12: about").count(), 1, "the second comparison: {text}");
    one_word_a_screen(&text);
    assert!(text.contains("Mnemonic accepted: language english"), "{text}");
    let state = State::load(&host.ks()).unwrap().unwrap();
    let seed = Mnemonic::parse(MNEMONIC, None).unwrap().to_seed("");
    assert_eq!(state.fingerprint, state::fingerprint(&seed[..]), "the same seed as from the whole phrase");
    // The words leave the screen before the next question.
    let after = &text[text.rfind("Word 12 of 12: ").unwrap()..];
    assert!(after.find("[clear]").unwrap() < after.find("Mnemonic accepted").unwrap(), "{text}");
    let _ = std::fs::remove_dir_all(&host.root);
}

#[test]
fn blocks_with_a_network_interface() {
    struct Online(Fake);
    impl Host for Online {
        fn checks(&self) -> Checks {
            Checks { nics: Ok(vec!["eth0".into()]), ..self.0.checks() }
        }
        fn disks(&self) -> Vec<Disk> {
            self.0.disks()
        }
        fn is_same(&self, _: &Disk) -> bool {
            unreachable!()
        }
        fn format_keystore(&self, d: &Disk, l: &str, p: &str) -> Result<PathBuf, String> {
            self.0.format_keystore(d, l, p)
        }
        fn open_keystore(&self, d: &Disk, p: &str, ro: bool) -> Result<PathBuf, String> {
            self.0.open_keystore(d, p, ro)
        }
        fn format_public(&self, d: &Disk) -> Result<PathBuf, String> {
            self.0.format_public(d)
        }
        fn open_public(&self, d: &Disk, ro: bool) -> Result<PathBuf, String> {
            self.0.open_public(d, ro)
        }
        fn close_public(&self) -> Result<(), String> {
            self.0.close_public()
        }
        fn free_bytes(&self, dir: &std::path::Path) -> Result<u64, String> {
            self.0.free_bytes(dir)
        }
        fn close_all(&self) -> Result<(), String> {
            Ok(())
        }
        fn is_mounted(&self, _dir: &std::path::Path) -> bool {
            true
        }
        fn power_off(&self) {
            self.0.power_off()
        }
        fn gpu_temp(&self) -> Option<String> {
            None
        }
    }
    let host = Online(Fake::new("online"));
    let term = Script::new(&["r", ""]);
    let mut st = Station {
        term: &term,
        host: &host,
        entropy: zero_entropy,
        spec: Spec { kind: Kind::Cpu, device: None },
        gpus: vec![],
        find_gpus: || (Spec { kind: Kind::Cpu, device: None }, vec![]),
        lock_path: host.0.root.join("lock"),
        lock: None,
        checks: None,
        speed: None,
        rival: || None,
        try_backend: |_| unreachable!(),
        trials: vec![],
        found: Spec { kind: Kind::Cpu, device: None },
        other: None,
        left_out: vec![],
        wrong: false,
        settled: vec![],
        open: |spec| pqkeygen_backend::open(spec, 0).map_err(|e| e.to_string()),
        export_room: std::cell::Cell::new(stick::MAX_EXPORTS),
        note: Default::default(),
        has_image: true,
        attestation: checker(),
        rented: Default::default(),
        clock_shift: Default::default(),
        on_stop: Default::default(),
    };
    st.main().unwrap();
    let text = term.text();
    assert!(text.contains("FAIL: network interfaces present: eth0") && text.contains("cannot build keys"), "{text}");
    assert_eq!(text.matches("Pull out USB network adapters").count(), 2, "r checks again: {text}");
    assert!(*host.0.powered_off.lock().unwrap());
}

/// After a power cut the PUBLIC stick can be read-only: the operator has to hear that another one helps.
#[test]
fn a_public_stick_that_takes_no_files() {
    let host = Fake::new("readonly");
    create_from_mnemonic(&host);
    let mut state = State::load(&host.ks()).unwrap().unwrap();
    state.finished = false;
    state.save(&host.ks()).unwrap();
    // Mode bits do not stop root. A folder under the name of the file does.
    std::fs::create_dir(host.folder().join("manifest.json.tmp")).unwrap();
    let text = go(&host, &["", "5", "", "1", LUKS, "12", MNEMONIC, "", PW, "", "", "", "", "", "p"]);
    assert!(text.contains("STOPPED: writing to the PUBLIC stick failed: "), "{text}");
    assert!(text.contains("Take another PUBLIC stick") && text.contains("pick 5 in the menu"), "{text}");
    let _ = std::fs::remove_dir_all(&host.root);
}

#[test]
fn compact_ranges() {
    assert_eq!(output::ranges(&[0, 1, 2, 4, 7, 8]), "0-2, 4, 7-8");
    assert_eq!(grouped(&"0123456789abcdef".repeat(4)).lines().count(), 2);
}

#[test]
fn partition_layout() {
    use super::host::{PUBLIC_TABLE, first_partition, luks_table};
    assert_eq!(first_partition("sdb"), "sdb1");
    assert_eq!(first_partition("vdc"), "vdc1");
    assert_eq!(first_partition("nvme0n1"), "nvme0n1p1");
    assert_eq!(first_partition("mmcblk0"), "mmcblk0p1");
    // GPT, Linux LUKS type, the label as partition name, hidden and no drive letter for Windows.
    for label in [KEYSTORE_LABEL, BACKUP_LABEL] {
        let table = luks_table(label);
        assert!(table.starts_with("label: gpt\n") && table.contains("attrs=\"GUID:62,63\""));
        assert!(table.contains(&format!("type=CA7D7CCB-63ED-4C53-861C-1742536059CC, name={label},")));
    }
    assert_eq!(PUBLIC_TABLE, "label: dos\ntype=c\n");
}

// Registration and the sticks. The network is made up, because no built-in one has a known contract.

const CHAIN: u32 = 31337;

fn network_json() -> String {
    serde_json::json!({
        "network_name": "Test Net", "genesis_fork_version": "20000910", "exit_fork_version": "40000910",
        "chain_id": CHAIN, "genesis_validator_root": "21".repeat(32),
    })
    .to_string()
}

fn bls(n: u8) -> String {
    format!("0x8a{}", pqkeygen_core::hex::encode(&[n; 47]))
}

fn list_json(entries: &[(u8, Option<u32>, u16)]) -> String {
    let data: Vec<serde_json::Value> = entries
        .iter()
        .map(|&(k, index, sweep)| {
            let mut e = serde_json::json!({ "pubkey": bls(k) });
            if let Some(i) = index {
                e["index"] = i.into();
            }
            if sweep != 0 {
                e["sweep_threshold"] = sweep.into();
            }
            e
        })
        .collect();
    serde_json::json!({ "role": "validator", "chain_id": CHAIN, "data": data }).to_string()
}

/// sdz with network.json and these validators.
fn bring(host: &Fake, entries: &[(u8, Option<u32>, u16)]) {
    std::fs::write(host.stick().join("network.json"), network_json()).unwrap();
    std::fs::write(host.stick().join("validators.json"), list_json(entries)).unwrap();
}

/// Self-check and menu 2 with sdz read, then Enter on every value of the file: trial keys of height 16.
fn brought_details() -> Vec<&'static str> {
    vec!["", "2", "y", "3", "", "n", "", "", "", "", "16", "", PW, PW, "12", MNEMONIC, "", ""]
}

/// After a mnemonic that the operator typed: KEYSTORE USB sdx, and sdy used as it is. sdz is not offered for the KEYSTORE
/// USB.
fn sticks_as_they_are() -> Vec<&'static str> {
    [&LOOK[..], &new_sticks()].concat()
}

/// The same after a new mnemonic.
fn new_sticks() -> Vec<&'static str> {
    vec!["", "1", "ERASE", LUKS, LUKS, "", "1", "", ""]
}

/// Two keys with sdz's list and a used FAT32 stick, and no registration.
fn with_list(name: &str, entries: &[(u8, Option<u32>, u16)]) -> Fake {
    let host = Fake::new(name);
    host.used_public(Fs::Fat32);
    bring(&host, entries);
    let mut input = brought_details();
    input.extend(sticks_as_they_are());
    input.extend(["", ""]); // eject, power off
    run(&Script::new(&input), &host).unwrap();
    host
}

/// Menu 6 with sdz read, contract 1 and the PUBLIC USB sdy, up to the list. `more` follows.
fn register_input(more: &[&'static str]) -> Vec<&'static str> {
    let mut v = vec!["", "6", "y", "3", "", "n", "", "1", LUKS, "1", PW, "", "1", ""];
    v.extend(more);
    v
}

fn register_run(host: &Fake, more: &[&'static str]) -> String {
    let term = Script::new(&register_input(more));
    run(&term, host).unwrap();
    term.text()
}

/// The page, yes, eject, power off.
const SIGN: [&str; 4] = ["", "yes", "", ""];
/// The error screen, then power off.
const STOPPED: [&str; 2] = ["", "p"];

fn leaves(host: &Fake, index: u32) -> Vec<(u32, u32)> {
    let k = read_manifest(&host.ks()).unwrap().keys.into_iter().find(|k| k.account == index).unwrap();
    let file = host.ks().join(KEYS_DIR).join(k.names().signing_protection());
    let h = protection::read(&file, &[0x21; 32]).unwrap().unwrap();
    h.history(&pqkeygen_core::hex::decode_array(&k.pubkey).unwrap())
}

/// The text of an EIP-8559 file with a block and an attestation for each key.
fn with_records(e: &protection::Interchange) -> String {
    let mut v: serde_json::Value = serde_json::from_str(&e.to_json()).unwrap();
    for item in v["data"].as_array_mut().unwrap() {
        item["signed_blocks"] = serde_json::json!([{ "slot": "64" }]);
        item["signed_attestations"] = serde_json::json!([{ "source_epoch": "1", "target_epoch": "2" }]);
    }
    v.to_string()
}

/// The numbers of blocks and attestations in a key's file.
fn records_in(dir: &std::path::Path, index: u32) -> (usize, usize) {
    let k = read_manifest(dir).unwrap().keys.into_iter().find(|k| k.account == index).unwrap();
    let bytes = std::fs::read(dir.join(KEYS_DIR).join(k.names().signing_protection())).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let n = |k: &str| v["data"][0][k].as_array().unwrap().len();
    (n("signed_blocks"), n("signed_attestations"))
}

/// The newest registration file of a folder.
fn registered(dir: &std::path::Path) -> (String, Vec<u8>, Vec<pqkeygen_core::register::Entry>) {
    let dir = dir.join("pq_registrations");
    let name = files(&dir).pop().unwrap();
    let bytes = std::fs::read(dir.join(&name)).unwrap();
    let entries = pqkeygen_core::register::read_entries(&bytes).unwrap();
    (name, bytes, entries)
}

fn done_with(host: Fake) {
    let _ = std::fs::remove_dir_all(&host.root);
}

#[test]
fn keys_and_registration_in_one_visit() {
    for fs in [Fs::Fat32, Fs::ExFat] {
        let host = Fake::new(&format!("visit-{}", fs.name()));
        host.used_public(fs);
        // Gaps in the indices, not in order.
        bring(&host, &[(2, Some(9), 64), (1, Some(3), 0)]);
        let mut input = brought_details();
        input.extend(sticks_as_they_are());
        input.extend(["r", "n", "1"]);
        input.extend(SIGN);
        let term = Script::new(&input);
        run(&term, &host).unwrap();
        let text = term.text();
        assert!(!text.contains("ALL DATA ON sdy") && !text.contains("ALL DATA ON sdz"), "{text}");
        assert!(
            text.contains("Network [4] ([m] menu): <>") && text.contains("Number of validators [2] ([m] menu): <>"),
            "{text}"
        );
        assert!(text.contains("Validators       2 (index 3, 9)"), "{text}");
        assert!(text.contains("Keys             2 to build on Test Net"), "{text}");
        assert!(
            text.contains("contract 0x8874C93c00294137fc7f76089058d1cdf40A8483")
                || text.contains("as hegota-devnet-1: 0x8874C93c00294137fc7f76089058d1cdf40A8483, 0.0005 ETH")
        );
        assert!(text.contains("index 9: sweep threshold 64 ETH"), "{text}");
        assert!(text.contains("REGISTERED: 2 validators on Test Net (2 signed now, 0 signed before)."), "{text}");
        let folder = host.folder();
        assert!(folder.file_name().unwrap().to_str().unwrap().starts_with("pqkeygen-test-net-"));
        assert_eq!(files(&host.public_dir()).len(), 2, "photos and the folder");
        assert_eq!(std::fs::read(host.public_dir().join("photos/cat.jpg")).unwrap(), b"cat");
        let (name, bytes, entries) = registered(&host.ks());
        assert_eq!(registered(&folder).1, bytes, "the same file on both sticks");
        assert!(text.contains(&name) && text.contains(&grouped(&output::sha256_hex(&bytes))), "{text}");
        let links: Vec<_> = entries.iter().map(|e| (e.index, e.registration.request.bls_pubkey[1])).collect();
        assert_eq!(links, [(3, 1), (9, 2)]);
        for e in &entries {
            assert_eq!(leaves(&host, e.index), [(e.registration.leaf, e.registration.leaf)]);
        }
        // The bundle hash is still that of the paper, and both sticks pass the check.
        let term = Script::new(&["", "4", "", "1", LUKS, PW, "", "", "1", "", "p"]);
        run(&term, &host).unwrap();
        assert!(term.text().contains("Check PASSED"), "{}", term.text());
        // A registration that is damaged on the PUBLIC USB, and a leaf that is gone from the used-leaf file.
        std::fs::write(folder.join("pq_registrations").join(&name), "[]").unwrap();
        let k = read_manifest(&host.ks()).unwrap().keys[0].clone();
        let sp = host.ks().join(KEYS_DIR).join(k.names().signing_protection());
        protection::write(&sp, &protection::Interchange::new([0x21; 32])).unwrap();
        let term = Script::new(&["", "4", "", "1", LUKS, PW, "", "", "1", "", "p"]);
        run(&term, &host).unwrap();
        let text = term.text();
        assert!(text.contains("does not have leaf") && text.contains("is missing or differs"), "{text}");
        done_with(host);
    }
}

#[test]
fn register_later_and_again() {
    let host = with_list("later", &[(1, Some(0), 0), (2, Some(1), 0)]);
    assert!(!host.ks().join("pq_registrations").exists());
    let text = register_run(&host, &SIGN);
    assert!(text.contains("(2 signed now, 0 signed before)"), "{text}");
    let first = registered(&host.folder());
    let used = [leaves(&host, 0), leaves(&host, 1)];

    // Again, onto a PUBLIC USB that lost the file: copied, not signed.
    std::fs::remove_dir_all(host.folder()).unwrap();
    let text = register_run(&host, &SIGN);
    assert!(text.contains("All keys have signed before") && text.contains("(0 signed now, 2 signed before)"), "{text}");
    assert_eq!((registered(&host.folder()).1, [leaves(&host, 0), leaves(&host, 1)]), (first.1.clone(), used.clone()));

    // A changed sweep threshold: a typed word, then a new file with the old proof. The old file stays.
    bring(&host, &[(1, Some(0), 64), (2, Some(1), 0)]);
    let text = register_run(&host, &["", "yes", "", "p"]);
    assert!(text.contains("CHANGED: the sweep threshold was 0 ETH, now 64 ETH"), "{text}");
    assert_eq!(registered(&host.ks()).1, first.1, "yes is not the word");
    let text = register_run(&host, &["", "CHANGE", "yes", "", ""]);
    assert!(text.contains("REGISTERED"), "{text}");
    let second = registered(&host.folder());
    assert_eq!(files(&host.folder().join("pq_registrations")).len(), 2);
    assert_eq!(second.2[0].registration.request.sweep_threshold, 64);
    assert_eq!(second.2[0].registration.signature, first.2[0].registration.signature);
    assert_eq!([leaves(&host, 0), leaves(&host, 1)], used);

    // A key that has signed stays with its validator.
    bring(&host, &[(7, Some(0), 0)]);
    let text = register_run(&host, &STOPPED);
    assert!(text.contains("STOPPED: index 0: this key has signed for the validator"), "{text}");
    // An index without a key, and another chain.
    bring(&host, &[(1, Some(0), 64), (7, Some(5), 0)]);
    let text = register_run(&host, &STOPPED);
    assert!(text.contains("no finished key for index 5"), "{text}");
    assert_eq!([leaves(&host, 0), leaves(&host, 1)], used);
    done_with(host);
}

/// The list from the start of the run is in the run record. Another one shows what changed before anything signs.
#[test]
fn a_changed_list_needs_a_typed_word() {
    let host = with_list("changed", &[(1, Some(0), 0), (2, Some(1), 0)]);
    bring(&host, &[(1, Some(1), 0), (2, Some(0), 0)]);
    let text = register_run(&host, &["", "", "", "p"]);
    assert_eq!(text.matches("CHANGED: the validator of index").count(), 2, "{text}");
    assert!(leaves(&host, 0).is_empty() && !host.folder().join("pq_registrations").exists());
    let text = register_run(&host, &["", "CHANGE", "yes", "", ""]);
    assert!(text.contains("(2 signed now"), "{text}");
    let list = State::load(&host.ks()).unwrap().unwrap().list().unwrap().unwrap();
    assert_eq!(list.links()[0].bls_pubkey[1], 2, "the run record has the new list");
    // Without a stick, the list of the run record is used.
    let mut input = vec!["", "6", "", "n", "", "1", LUKS, "", PW, "", "1", ""];
    input.extend(SIGN);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    assert!(term.text().contains("(0 signed now, 2 signed before)"), "{}", term.text());
    done_with(host);
}

#[test]
fn a_key_that_is_in_a_signer_needs_its_export() {
    let host = with_list("signer", &[(1, Some(0), 0), (2, Some(1), 0)]);
    let term = Script::new(&["", "6", "y", "3", "", "y", "", "p"]);
    run(&term, &host).unwrap();
    assert!(term.text().contains("STOPPED: export the used leaves"), "{}", term.text());
    let pk = |i: usize| -> [u8; 40] {
        pqkeygen_core::hex::decode_array(&read_manifest(&host.ks()).unwrap().keys[i].pubkey).unwrap()
    };
    let mut export = protection::Interchange::new([0x21; 32]);
    export.record(&pk(0), 5 << 20);
    std::fs::write(host.stick().join("export.json"), export.to_json()).unwrap();
    let with_export = |more: &[&'static str]| {
        let mut input = register_input(more);
        input[5] = "y";
        let term = Script::new(&input);
        run(&term, &host).unwrap();
        term.text()
    };
    let text = with_export(&STOPPED);
    assert!(text.contains("does not have the key with index 1. Nothing was signed"), "{text}");
    assert!(leaves(&host, 0).is_empty());
    export.record(&pk(1), 6 << 20);
    std::fs::write(host.stick().join("export.json"), export.to_json()).unwrap();
    let text = with_export(&SIGN);
    assert!(text.contains("(2 signed now"), "{text}");
    assert!(leaves(&host, 0).contains(&(5 << 20, 5 << 20)) && leaves(&host, 0).len() == 2);
    assert!(leaves(&host, 1).contains(&(6 << 20, 6 << 20)));
    assert_eq!(records_in(&host.ks(), 0), (0, 0));
    // The signer went on. The keys do not sign again, and their files get what the new export has.
    export.record(&pk(0), 7 << 20);
    std::fs::write(host.stick().join("export.json"), with_records(&export)).unwrap();
    let text = with_export(&SIGN);
    assert!(text.contains("(0 signed now, 2 signed before)"), "{text}");
    assert!(leaves(&host, 0).contains(&(7 << 20, 7 << 20)) && leaves(&host, 0).len() == 3);
    assert_eq!([records_in(&host.ks(), 0), records_in(&host.ks(), 1)], [(1, 1); 2]);
    // An export of another chain.
    std::fs::write(host.stick().join("export.json"), protection::Interchange::new([1; 32]).to_json()).unwrap();
    assert!(with_export(&STOPPED).contains("is for another chain"));
    done_with(host);
}

#[test]
fn no_known_contract_means_later() {
    let host = Fake::new("no-contract");
    let term = create_from_mnemonic(&host);
    let text = term.text();
    assert!(text.contains("Your keys are fine. Register later."), "{text}");
    assert!(!text.contains("[r] register"), "{text}");
    let term = Script::new(&["", "6", "", "n", "", "1", LUKS, "", "p"]);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("STOPPED: pqkeygen knows no EIP-8483 registration contract for hoodi"), "{text}");
    done_with(host);
}

/// A number that differs from the file's needs a yes. Deposit files have no indices, and the station picks none for a
/// mnemonic of the operator.
#[test]
fn values_of_the_file_and_typed_ones() {
    let host = Fake::new("typed");
    std::fs::write(host.stick().join("network.json"), network_json()).unwrap();
    let deposit = |k: u8| {
        serde_json::json!({
            "pubkey": bls(k)[2..], "withdrawal_credentials": format!("01{}", "00".repeat(31)),
            "fork_version": "20000910", "network_name": "Test Net",
        })
    };
    let deposits = serde_json::json!([deposit(1), deposit(2)]).to_string();
    std::fs::write(host.stick().join("deposit_data-5.json"), deposits).unwrap();
    std::fs::write(host.stick().join("notes.json"), "{}").unwrap();
    host.used_public(Fs::Fat32);
    // File 1 of the listed ones. Enter is no answer for the first index. Then 3 instead of 2 validators: not yes, so
    // again; 2 from index 4.
    let mut input = vec!["", "2", "y", "3", "1", "", "y", "", "", "", "4", "3", "no", "", "4", "", "", "16", ""];
    input.extend([PW, PW, "12", MNEMONIC, "", ""]);
    input.extend(sticks_as_they_are());
    input.extend(["", ""]);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(
        text.contains("1  deposit_data-5.json  (deposit file, 2 entries)") && !text.contains("  notes.json  ("),
        "{text}"
    );
    assert!(text.contains("WARNING: this is a deposit file"), "{text}");
    assert!(text.contains("Type a first index above every index that you have used"), "{text}");
    assert_eq!(text.matches("First validator index ([m] menu): ").count(), 3, "{text}");
    assert!(text.contains("WARNING: deposit_data-5.json has 2 validators, but you typed 3 from index 4."), "{text}");
    let state = State::load(&host.ks()).unwrap().unwrap();
    assert_eq!(state.accounts, [4, 5]);
    assert_eq!(state.list().unwrap().unwrap().indices(), [4, 5]);
    done_with(host);
}

/// `r` without a list: the sticks are closed, and the list comes from a stick first.
#[test]
fn the_list_can_come_after_the_keys() {
    let host = Fake::new("list-after");
    bring(&host, &[(1, None, 0)]);
    std::fs::rename(host.stick().join("validators.json"), host.stick().join("list.json")).unwrap();
    host.used_public(Fs::ExFat);
    let mut input = vec!["", "2", "y", "3", "", "", "n", "", "6", "1", "", "16", "", PW, PW, "12", MNEMONIC, "", ""];
    input.extend(sticks_as_they_are());
    input.extend(["r", "y", "3", "1", "", "n", "", "1", LUKS, "1", "", PW, "", "1", ""]);
    input.extend(SIGN);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(
        text.contains("list.json has no key indices.") && text.contains("First validator index [6] ([m] menu): <>"),
        "{text}"
    );
    assert!(text.contains("REGISTERED: 1 validators on Test Net (1 signed now"), "{text}");
    assert_eq!(registered(&host.folder()).2[0].index, 6);
    done_with(host);
}

#[test]
fn bad_files_from_the_online_computer() {
    let host = Fake::new("bad-files");
    let stick = host.stick();
    let try_it = || {
        let term = Script::new(&["", "2", "y", "3", "", "", "m", "", "p"]);
        run(&term, &host).unwrap();
        term.text()
    };
    // As JSON escapes, so that the parser lets them through.
    let hostile = "\\u001b[2J\\u202e";
    for (network, list, why) in [
        (None, None, "neither"),
        (None, Some(list_json(&[(1, Some(0), 0)])), "is for a network that is not built in"),
        (Some(network_json().replace("31337", "31338")), Some(list_json(&[(1, Some(0), 0)])), "is for chain id 31337"),
        (Some(network_json().replace("31337", "560048")), None, "mixes values of hoodi"),
        (Some(network_json().replace("Test Net", hostile)), None, "network_name is not a text"),
        (Some(network_json()), Some(list_json(&[(1, Some(0), 0), (2, None, 0)])), "data[1]: no index"),
        (Some(network_json()), Some(list_json(&[(1, Some(0), 0), (1, Some(1), 0)])), "data[1]: the same pubkey"),
        (Some(network_json()), Some(format!("{{\"{hostile}\":1}}")), "unknown key"),
        (Some(network_json()), Some(" ".repeat((4 << 20) + 1)), "has more than 4194304 bytes"),
    ] {
        for (name, text) in [("network.json", &network), ("validators.json", &list)] {
            let _ = std::fs::remove_file(stick.join(name));
            if let Some(t) = text {
                std::fs::write(stick.join(name), t).unwrap();
            }
        }
        let text = try_it();
        assert!(text.contains("The station cannot use these files: ") && text.contains(why), "want {why:?}: {text}");
        assert!(!text.contains('\u{1b}') && !text.contains('\u{202e}'), "{text:?}");
    }
    // A link and a pipe are not read.
    std::fs::remove_file(stick.join("validators.json")).unwrap();
    std::fs::write(host.root.join("target.json"), list_json(&[(1, Some(0), 0)])).unwrap();
    std::os::unix::fs::symlink(host.root.join("target.json"), stick.join("validators.json")).unwrap();
    assert!(try_it().contains("The station cannot use these files"));
    std::fs::remove_file(stick.join("validators.json")).unwrap();
    let pipe = std::ffi::CString::new(stick.join("validators.json").to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(pipe.as_ptr(), 0o600) }, 0);
    assert!(try_it().contains("is not a regular file"));
    done_with(host);
}

/// The KEYSTORE USB of an earlier run and the stick with the validators are never erased.
#[test]
fn sticks_that_are_never_erased() {
    let host = with_list("never", &[(1, Some(0), 0)]);
    // A new run: sdx is a KEYSTORE USB, sdz has the list. Only sdy is left for the new KEYSTORE USB.
    let mut input = brought_details();
    input[6] = "4";
    input[7] = "7"; // another index, so that the first list does not fit
    input.insert(9, "yes");
    input.extend(["", "2", "", "m", "", "p"]); // sdx has a label, so sdz is disk 2
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    let offer = &text[text.rfind("==== KEYSTORE stick").unwrap()..];
    assert!(offer.contains("Not offered: sdx") && offer.contains("The station never erases it"), "{offer}");
    assert!(offer.contains("Not offered: sdz") && offer.contains("the files from your online computer"), "{offer}");
    assert!(offer.contains("  1  sdy") && !offer.contains("  2  "), "{offer}");
    // The guard holds without the menu too.
    let term = Script::new(&["ERASE"]);
    let e = station(&term, &host).confirm_erase(&host.disks()[0]).unwrap_err();
    assert!(e.contains("never erases it"), "{e}");
    done_with(host);

    // The stick with the validators as the PUBLIC USB: used as it is, and "f" is refused.
    let host = Fake::new("never-list");
    bring(&host, &[(1, Some(0), 0)]);
    let mut input = brought_details();
    input.extend(LOOK_SDZ);
    input.extend(["", "1", "ERASE", LUKS, LUKS, "", "2", "f", "2", "", "", "", ""]);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("The station does not erase the stick with your validators."), "{text}");
    assert_eq!(files(&host.stick()).len(), 3, "the two files and the folder");
    // After a power cut too.
    let mut state = State::load(&host.ks()).unwrap().unwrap();
    state.finished = false;
    state.save(&host.ks()).unwrap();
    let term = Script::new(&["", "5", "", "1", LUKS, "12", MNEMONIC, "", PW, "", "2", "f", "2", "m", "", "p"]);
    run(&term, &host).unwrap();
    assert!(term.text().contains("The station does not erase the stick with your validators."), "{}", term.text());
    done_with(host);
}

#[test]
fn a_public_stick_without_room() {
    let host = Fake::new("full");
    host.used_public(Fs::Fat32);
    // The KEYSTORE USB is checked against the size of the disk; the PUBLIC USB has no room.
    *host.free.lock().unwrap() = 1000;
    let mut input = details_input();
    input.extend([PW, PW, "12", MNEMONIC, "", ""]);
    input.extend(LOOK);
    input.extend(["", "1", "ERASE", LUKS, LUKS, "", "", "m", "", "p"]);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("sdy cannot be used as it is: it has 0.0 MiB free, but 1.1 MiB are needed"), "{text}");
    assert_eq!(files(&host.public_dir()), ["photos"]);
    // The run is on the KEYSTORE USB, so it can go on with room on the sticks.
    *host.free.lock().unwrap() = 1 << 30;
    let term = Script::new(&["", "5", "", "1", LUKS, "12", MNEMONIC, "", PW, PW, "", "", "", "", "", ""]);
    run(&term, &host).unwrap();
    assert!(term.text().contains("DONE: 2 validator keys on hoodi (2 built"), "{}", term.text());
    // FAT16 is not used as it is.
    *host.public.lock().unwrap() = Some(Fs::SmallFat);
    let mut st = State::load(&host.ks()).unwrap().unwrap();
    st.finished = false;
    st.save(&host.ks()).unwrap();
    let term = Script::new(&["", "5", "", "1", LUKS, "12", MNEMONIC, "", PW, "", "", "m", "", "p"]);
    run(&term, &host).unwrap();
    assert!(term.text().contains("cannot be used as it is: it has FAT16"), "{}", term.text());
    assert_eq!(key_bytes(32, 1), (10 << 20) + (5 << 19) + (64 << 10));
    done_with(host);
}

/// An index that the mnemonic has used, as the folders on the stick say, is refused before anything is erased.
#[test]
fn an_index_that_was_used_is_refused() {
    let host = with_list("older", &[(1, Some(0), 0), (2, Some(1), 0)]);
    // sdz is now the old PUBLIC USB as well.
    let from = host.folder();
    let to = host.stick().join(from.file_name().unwrap());
    std::fs::create_dir_all(&to).unwrap();
    std::fs::copy(from.join(MANIFEST), to.join(MANIFEST)).unwrap();
    *host.luks.lock().unwrap() = None;
    bring(&host, &[(3, Some(1), 0), (4, Some(2), 0)]);
    let mut input = brought_details();
    input.extend(["", "p"]);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(
        text.contains("STOPPED: this mnemonic has already made the keys with index 1 (folder pqkeygen-test"),
        "{text}"
    );
    assert!(!text.contains("ALL DATA ON"), "{text}");
    // A key of another height is another key from the same seed, so the index is used all the same.
    let mut input = brought_details();
    *input.iter_mut().find(|l| **l == "16").unwrap() = "17";
    input.extend(["", "p"]);
    let text = go(&host, &input);
    assert!(text.contains("has already made the keys with index 1") && !text.contains("ALL DATA ON"), "{text}");
    assert!(text.contains("Key height       17 (TRIAL KEY, for development networks only)"), "{text}");
    // On the PUBLIC USB too, which the station reads before it erases the other one.
    std::fs::remove_dir_all(&to).unwrap();
    let mut input = brought_details();
    input.extend(LOOK);
    input.extend(["", "p"]);
    let text = go(&host, &input);
    assert!(text.contains("has already made the keys with index 1") && !text.contains("ALL DATA ON"), "{text}");
    assert!(host.luks.lock().unwrap().is_none(), "nothing was erased");
    // And on one that comes only after that.
    let mut input = brought_details();
    input.extend(LOOK_SDZ);
    input.extend(["", "1", "ERASE", LUKS, LUKS, "", "1", "", "p"]);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    assert!(term.text().contains("has already made the keys with index 1"), "{}", term.text());
    // Another mnemonic has its own indices.
    *host.luks.lock().unwrap() = None;
    let wrong = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let mut input = brought_details();
    *input.iter_mut().find(|l| **l == MNEMONIC).unwrap() = wrong;
    input.extend(sticks_as_they_are());
    input.extend(["", ""]);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    assert!(term.text().contains("DONE: 2 validator keys"), "{}", term.text());
    done_with(host);
}

/// The rows of an 80-column screen from the last "STOPPED" to the question below it. A screen has 25.
fn rows_of_the_stop(text: &str) -> usize {
    let end = &text[text.rfind("STOPPED: ").unwrap()..];
    let screen = end.split("[clear]").next().unwrap();
    assert!(screen.contains("[Enter] back to the menu"), "{end}");
    screen.lines().map(|l| l.len().div_ceil(80).max(1)).sum()
}

/// An export that has a key of this seed and index `index` with height 17, and no key of height 16.
fn export_of_height_17(index: u32) -> protection::Interchange {
    let seed = pqkeygen_core::derive::mnemonic_to_seed(MNEMONIC, "").unwrap();
    let p = output::public_param(&seed[..], &Path::validator(CHAIN, index).unwrap(), 17).unwrap();
    let mut e = protection::Interchange::new([0x21; 32]);
    e.record(&[&p[..], &[7; 20]].concat().try_into().unwrap(), 5);
    e.record(&[9; 40], 5);
    e
}

/// A signer's export shows that an index has a key of another height. A new run stops before anything is erased, and a
/// registration before the first key signs.
#[test]
fn an_export_with_another_height_stops_the_run() {
    let host = Fake::new("export-height");
    host.used_public(Fs::Fat32);
    bring(&host, &[(1, Some(0), 0), (2, Some(1), 0)]);
    let file = host.stick().join("signer.json");
    std::fs::write(&file, export_of_height_17(1).to_json()).unwrap();
    let mut input = brought_details();
    input.extend(["", "p"]);
    let text = go(&host, &input);
    let stopped = "STOPPED: m/5326/3600/31337/0/1/0: signer.json already has a key of height 17 for this index, and this \
                   run is for height 16. One index must not have keys of two heights. Start again with height 17, or \
                   with another index. Nothing was erased\n";
    assert!(text.contains(stopped) && !text.contains("ALL DATA ON"), "{text}");
    assert!(host.luks.lock().unwrap().is_none());
    // Other indices are free.
    std::fs::write(&file, export_of_height_17(2).to_json()).unwrap();
    let mut input = brought_details();
    input.extend(sticks_as_they_are());
    input.extend(["", ""]);
    assert!(go(&host, &input).contains("DONE: 2 validator keys"));

    // Registration, whatever the answer about a signer is.
    std::fs::write(&file, export_of_height_17(1).to_json()).unwrap();
    let stopped = "STOPPED: m/5326/3600/31337/0/1/0: signer.json already has a key of height 17 for this index, and the \
                   key here has height 16. One index must not have keys of two heights. Make a key with another index \
                   for this validator. Nothing was signed\n";
    let said_yes = ["", "6", "y", "3", "", "y", "", "1", LUKS, "1", PW, "", "1", "", "", "p"];
    let said_no = ["", "6", "y", "3", "", "n", "", "1", LUKS, "1", PW, "", "1", "", "", "p"];
    for input in [said_yes, said_no] {
        let text = go(&host, &input);
        assert!(text.contains(stopped) && rows_of_the_stop(&text) < 25, "{text}");
        assert!(leaves(&host, 0).is_empty() && leaves(&host, 1).is_empty(), "no key signed");
    }
    done_with(host);
}

/// Register right after the build: the stick with the list also had a used-leaf file, which only menu 6 reads.
#[test]
fn registering_after_the_build_does_not_forget_an_export() {
    let host = Fake::new("export-at-start");
    host.used_public(Fs::Fat32);
    bring(&host, &[(1, Some(0), 0), (2, Some(1), 0)]);
    let mut other = protection::Interchange::new([0x21; 32]);
    other.record(&[9; 40], 5);
    let file = host.stick().join("other-tool.json");
    std::fs::write(&file, other.to_json()).unwrap();
    let mut input = brought_details();
    input.extend(sticks_as_they_are());
    input.extend(["r", "n", "", "p"]);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    assert!(term.text().contains("STOPPED: your stick had used-leaf files"), "{}", term.text());
    assert!(leaves(&host, 0).is_empty());
    // Menu 6 without that stick asks.
    let term = Script::new(&["", "6", "", "n", "", "1", LUKS, "1", PW, "", "1", "", "n", "", "p"]);
    run(&term, &host).unwrap();
    assert!(
        term.text().contains("There is none now for the keys with index 0-1")
            && term.text().contains("STOPPED: put that stick in")
    );
    assert!(leaves(&host, 0).is_empty());
    // One of another chain is none, and neither is one without these keys.
    for text in [protection::Interchange::new([1; 32]).to_json(), other.to_json()] {
        std::fs::write(&file, text).unwrap();
        let text = register_run(&host, &["n", "", "p"]);
        assert!(text.contains("STOPPED: put that stick in"), "{text}");
    }
    assert!(State::load(&host.ks()).unwrap().unwrap().had_exports);
    // With the leaves of one key only, the other one is asked about.
    let keys = read_manifest(&host.ks()).unwrap().keys;
    let mut one = other.clone();
    one.record(&pqkeygen_core::hex::decode_array(&keys[0].pubkey).unwrap(), 5);
    std::fs::write(&file, one.to_json()).unwrap();
    let text = register_run(&host, &["n", "", "p"]);
    assert!(text.contains("There is none now for the keys with index 1."), "{text}");
    // A key that does not sign now is asked about later.
    bring(&host, &[(1, Some(0), 0)]);
    let text = register_run(&host, &["", "m", "", "p"]);
    assert!(!text.contains("There is none now") && text.contains("Type yes to sign for 1 validators"), "{text}");
    // With it, one key signs, and both have its records.
    for k in &keys {
        other.record(&pqkeygen_core::hex::decode_array(&k.pubkey).unwrap(), 5);
    }
    std::fs::write(&file, with_records(&other)).unwrap();
    bring(&host, &[(1, Some(0), 0)]);
    assert!(register_run(&host, &SIGN).contains("(1 signed now"));
    assert!(!State::load(&host.ks()).unwrap().unwrap().had_exports);
    assert_eq!((leaves(&host, 0).len(), leaves(&host, 1)), (2, vec![(5, 5)]));
    assert_eq!([records_in(&host.ks(), 0), records_in(&host.ks(), 1)], [(1, 1); 2]);
    // The other key signs later, without that file.
    std::fs::remove_file(&file).unwrap();
    bring(&host, &[(2, Some(1), 0)]);
    assert!(register_run(&host, &["", "", "yes", "", ""]).contains("(1 signed now"));
    assert_eq!(leaves(&host, 1).len(), 2);
    done_with(host);
}

/// The other name of a disk between the question and the erasing.
#[test]
fn a_disk_that_was_swapped_is_not_erased() {
    let host = Fake::new("swapped");
    host.used_public(Fs::Fat32);
    std::fs::write(host.root.join("swapped"), "").unwrap();
    let mut input = details_input();
    input.extend([PW, PW, "12", MNEMONIC, "", ""]);
    input.extend(LOOK);
    input.extend(["", "1", "ERASE", LUKS, LUKS, "", "p"]);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    assert!(term.text().contains("STOPPED: sdx is not the disk any more that you confirmed"), "{}", term.text());
    assert!(host.luks.lock().unwrap().is_none() && !host.ks().exists());
    // The PUBLIC USB, erased on request.
    std::fs::remove_file(host.root.join("swapped")).unwrap();
    let host = Fake::at(host.root.clone());
    let mut input = details_input();
    input.extend([PW, PW, "12", MNEMONIC, "", ""]);
    input.extend(LOOK);
    input.extend(["", "1", "ERASE", LUKS, LUKS, "", "", "f", "no", "m", "", "p"]);
    run(&Script::new(&input), &host).unwrap();
    assert_eq!(files(&host.public_dir()), ["photos"]);
    done_with(host);
}

/// A label on a stick cannot send control codes to the terminal.
#[test]
fn labels_are_printable() {
    let host = Fake::new("label");
    let mut d = host.disks().remove(0);
    d.luks = Some("A\x1b[2JB".into());
    d.model = "M\x1b]0;x\x07".into();
    assert!(d.describe().contains("LUKS A?[2JB") && !d.describe().contains('\x1b'), "{}", d.describe());
    done_with(host);
}

fn check_run(host: &Fake, more: &[&'static str]) -> String {
    let mut input = vec!["", "4", "", "1", LUKS, PW];
    input.extend(more);
    let term = Script::new(&input);
    run(&term, host).unwrap();
    term.text()
}

/// "Check a key USB" and the PUBLIC USB: files of a desktop do no harm, a changed cache is found, and so is a run that is
/// not finished.
#[test]
fn check_compares_with_the_keystore_usb() {
    let host = with_list("check-public", &[(1, Some(0), 0), (2, Some(1), 0)]);
    let with_public = ["", "", "1", "", "p"];
    for n in [".DS_Store", "._x", "Thumbs.db", "desktop.ini"] {
        std::fs::write(host.folder().join(KEYS_DIR).join(n), "x").unwrap();
    }
    let text = check_run(&host, &with_public);
    assert!(text.contains("Check PASSED"), "{text}");
    // The stick is still the one of this run.
    let term = Script::new(&register_input(&SIGN));
    run(&term, &host).unwrap();
    assert!(term.text().contains("(2 signed now"), "{}", term.text());
    // A changed cache, with a SHA256SUMS that fits it.
    let k = read_manifest(&host.ks()).unwrap().keys[1].clone();
    let cache = host.folder().join(KEYS_DIR).join(&k.xmss_cache.file);
    let bytes = std::fs::read(&cache).unwrap();
    std::fs::write(&cache, vec![7; bytes.len()]).unwrap();
    std::fs::write(host.folder().join(SUMS_FILE), sums_lines(&host.folder()).unwrap()).unwrap();
    let text = check_run(&host, &with_public);
    assert!(text.contains("a cache on the PUBLIC stick differs") && text.contains("Check FAILED"), "{text}");
    std::fs::write(&cache, &bytes).unwrap();
    std::fs::write(host.folder().join(SUMS_FILE), sums_lines(&host.folder()).unwrap()).unwrap();
    let mut st = State::load(&host.ks()).unwrap().unwrap();
    st.finished = false;
    st.save(&host.ks()).unwrap();
    let text = check_run(&host, &with_public);
    assert!(text.contains("the run is NOT FINISHED") && !text.contains("PASSED"), "{text}");
    done_with(host);
}

/// The proof does not sign the VRF root, so a changed registration file still verifies.
#[test]
fn a_changed_vrf_root_is_put_right() {
    let host = with_list("vrf-root", &[(1, Some(0), 0), (2, Some(1), 0)]);
    assert!(register_run(&host, &SIGN).contains("(2 signed now"));
    let (name, _, entries) = registered(&host.ks());
    let bad: Vec<_> = entries.iter().map(|e| e.with_vrf_root([0xee; 40]).unwrap()).collect();
    let time: u64 = name.trim_start_matches("pq_registration_data-").trim_end_matches(".json").parse().unwrap();
    let later = host.ks().join("pq_registrations").join(crate::register::file_name(time + 1));
    std::fs::write(&later, pqkeygen_core::register::write_entries(&bad)).unwrap();
    let text = check_run(&host, &["s", "", "p"]);
    assert!(text.contains("index 0 has a VRF root that is not of its key") && text.contains("Check FAILED"), "{text}");
    // Index 1 is not in the list this time. It shows, and it is right in the new file too.
    bring(&host, &[(1, Some(0), 0)]);
    let text = register_run(&host, &["", "", "CHANGE", "yes", "", ""]);
    assert!(text.contains("CHANGED: the registration file has the VRF root eeeeeeeeeeeeeeee..."), "{text}");
    assert!(
        text.contains("from before, not in the list") && text.contains("(0 signed now, 1 signed before)"),
        "{text}"
    );
    // The last screen says it again.
    let last = &text[text.find("==== registered").unwrap()..text.find("[b] ").unwrap()];
    assert!(last.contains("The file also has 1 registration from before, not in your list: index 1."), "{last}");
    let now = registered(&host.ks()).2;
    assert_eq!(now.len(), 2);
    for (a, b) in now.iter().zip(&entries) {
        assert_eq!(a.registration.calldata, b.registration.calldata);
    }
    assert!(check_run(&host, &["s", "", "p"]).contains("Check PASSED"));
    done_with(host);
}

/// A used-leaf file on the stick counts, whatever the operator says about signers, and one that cannot be read is named.
#[test]
fn every_used_leaf_file_on_the_stick_counts() {
    let host = with_list("other-tool", &[(1, Some(0), 0)]);
    let pk = pqkeygen_core::hex::decode_array(&read_manifest(&host.ks()).unwrap().keys[0].pubkey).unwrap();
    let mut other = protection::Interchange::new([0x21; 32]);
    other.record(&pk, 5);
    std::fs::write(host.stick().join("other-tool.json"), other.to_json()).unwrap();
    // One of another chain does not stop a key that is in no signer.
    std::fs::write(host.stick().join("chain.json"), protection::Interchange::new([1; 32]).to_json()).unwrap();
    assert!(register_run(&host, &SIGN).contains("(1 signed now"));
    assert!(leaves(&host, 0).contains(&(5, 5)) && leaves(&host, 0).len() == 2, "{:?}", leaves(&host, 0));
    std::fs::remove_file(host.stick().join("chain.json")).unwrap();
    // A newer export that was cut.
    other.record(&pk, 7);
    let cut = other.to_json();
    std::fs::write(host.stick().join("newer.json"), &cut[..cut.len() - 5]).unwrap();
    let mut input = register_input(&[]);
    input.truncate(6);
    input[5] = "y";
    input.extend(["", "p"]);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("NOT READ     newer.json: it is not complete JSON"), "{text}");
    assert!(text.contains("STOPPED: newer.json on the stick cannot be read"), "{text}");
    done_with(host);
}

/// The registrations could not be written to the PUBLIC USB: they are on the KEYSTORE USB, and another stick gets them.
#[test]
fn another_public_stick_when_writing_fails() {
    let host = with_list("copy-fails", &[(1, Some(0), 0)]);
    std::fs::write(host.folder().join("pq_registrations"), "in the way").unwrap();
    // [Enter] take another, it is in, disk 2 (sdz), use it.
    // The stick with the list is not erased, not even here.
    let mut st = State::load(&host.ks()).unwrap().unwrap();
    st.list_stick = None;
    st.save(&host.ks()).unwrap();
    let text = register_run(&host, &["", "yes", "", "", "2", "f", "2", "", "", ""]);
    assert!(text.contains("The registrations are safe on the KEYSTORE stick"), "{text}");
    assert!(text.contains("The station does not erase the stick with your validators"), "{text}");
    let folder = host.stick().join(host.folder().file_name().unwrap());
    assert_eq!(registered(&folder).1, registered(&host.ks()).1);
    assert_eq!(leaves(&host, 0).len(), 1);
    done_with(host);
}

#[test]
fn recover_keeps_the_leaves_of_registrations() {
    let host = with_list("recover", &[(1, Some(0), 0), (2, Some(1), 0)]);
    std::fs::write(host.public_dir().join("network.json"), network_json()).unwrap();
    bring(&host, &[(1, Some(0), 0)]);
    assert!(register_run(&host, &SIGN).contains("(1 signed now"));
    let (used, first) = (leaves(&host, 0), registered(&host.ks()));

    // Another mnemonic is found out before anything is erased.
    *host.luks.lock().unwrap() = None; // the old KEYSTORE stick is lost, sdx is a new stick
    let wrong = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let term = Script::new(&["", "3", "", "2", "n", "n", "", "", "", PW, PW, "12", wrong, "", "", "", "p"]);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("do not give the key of the earlier PUBLIC stick") && !text.contains("ALL DATA"), "{text}");

    // The earlier PUBLIC USB is disk 2; it is not offered as the new KEYSTORE USB.
    let input = [
        "", "3", "", "2", "n", "n", "", "", "", PW, PW, "12", MNEMONIC, "", "", "", "1", "ERASE", LUKS, LUKS, "", "",
        "",
    ];
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("2 validators on Test Net (chain id 31337), height 16, indices 0-1"), "{text}");
    assert!(text.contains("1 registrations of these keys. Their leaves are kept as used."), "{text}");
    assert!(text.contains("Not offered: sdy"), "{text}");
    assert!(text.contains("index 1   OK, same as before"), "{text}");
    assert!(text.contains("Every rebuilt key matches the earlier one."), "{text}");
    assert_eq!(text.matches(RECOVER_WARNING).count(), 2, "at the start and at the end: {text}");
    assert_eq!(leaves(&host, 0), used);
    assert!(leaves(&host, 1).is_empty());
    // The caches are in the folder of the earlier run, before and after the registration has made one for this run.
    let with_public = ["", "", "1", "", "p"];
    assert!(check_run(&host, &["s", "", "p"]).contains("Check PASSED"));
    // The recovered key does not sign again for the same validator.
    let text = register_run(&host, &SIGN);
    assert!(!text.contains("not the caches"), "they are in the folder of the earlier run: {text}");
    assert!(text.contains("(0 signed now, 1 signed before)"), "{text}");
    let text = check_run(&host, &with_public);
    assert!(text.contains("the folder of an earlier run") && text.contains("Check PASSED"), "{text}");
    let again = registered(&host.folder());
    assert_eq!(again.2[0].registration.calldata, first.2[0].registration.calldata);
    assert_eq!(leaves(&host, 0), used);
    done_with(host);
}

/// Runs only inside [`a_kill_while_registering`]: the station on the machine in PQKEYGEN_STATION_ROOT.
#[test]
#[ignore = "needs the directories of a_kill_while_registering"]
fn station_child() {
    let host = Fake::at(PathBuf::from(std::env::var("PQKEYGEN_STATION_ROOT").unwrap()));
    let _ = run(&Script::new(&register_input(&SIGN)), &host);
}

/// A kill at every step from the leaf to the copy on the PUBLIC USB. Then menu 6 again: no leaf signs twice, and both
/// sticks have the same complete file.
#[test]
fn a_kill_while_registering() {
    use std::os::unix::process::ExitStatusExt;
    for step in ["leaf recorded", "signed", "registration written", "registration half copied", "registration copied"] {
        let host = with_list(&format!("kill-{}", step.replace(' ', "-")), &[(1, Some(0), 0), (2, Some(1), 0)]);
        let o = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "station::tests::station_child"])
            .env("PQKEYGEN_STATION_ROOT", &host.root)
            .env("PQKEYGEN_ALLOW_TEST_SEEDS", "1")
            .env("PQKEYGEN_KILL_AT", step)
            .output()
            .unwrap();
        assert_eq!(o.status.signal(), Some(libc::SIGKILL), "{step}: {}", String::from_utf8_lossy(&o.stdout));
        let before = [leaves(&host, 0), leaves(&host, 1)];
        assert_eq!(before[0].len(), 1, "{step}: the leaf is on the KEYSTORE stick");
        let text = register_run(&host, &SIGN);
        assert!(text.contains("REGISTERED: 2 validators"), "{step}: {text}");
        let (_, bytes, entries) = registered(&host.ks());
        assert_eq!(registered(&host.folder()).1, bytes, "{step}");
        for (i, was) in before.iter().enumerate() {
            let now = leaves(&host, i as u32);
            let leaf = entries[i].registration.leaf;
            assert!(now.starts_with(was) && now.contains(&(leaf, leaf)), "{step}: {was:?} {now:?}");
            // Signed before the kill and not written: another leaf. Written: no new leaf.
            let lost = i == 0 && ["leaf recorded", "signed"].contains(&step);
            assert_eq!(now.len(), if lost { 2 } else { 1 }, "{step}, key {i}");
        }
        done_with(host);
    }
}

// Backups. sdb is the backup stick, sdc the new KEYSTORE USB of a restore. The numbers in the input count the disks that
// a question offers.

const OTHER: &str = "another passphrase";

/// The name and bytes of every file under `dir`, without locks.
fn tree(dir: &std::path::Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(top: &std::path::Path, dir: &std::path::Path, v: &mut BTreeMap<String, Vec<u8>>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(top, &p, v);
            } else if !p.to_str().unwrap().ends_with(".lock") {
                v.insert(p.strip_prefix(top).unwrap().to_str().unwrap().into(), std::fs::read(&p).unwrap());
            }
        }
    }
    let mut v = BTreeMap::new();
    walk(dir, dir, &mut v);
    v
}

/// Gives `dir` the content that [`tree`] read.
fn put_tree(dir: &std::path::Path, files: &BTreeMap<String, Vec<u8>>) {
    std::fs::remove_dir_all(dir).unwrap();
    for (n, b) in files {
        let p = dir.join(n);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b).unwrap();
    }
}

fn go(host: &Fake, input: &[&str]) -> String {
    let term = Script::new(input);
    if let Err(e) = run(&term, host) {
        panic!("{e}\n{}", term.text());
    }
    term.text()
}

/// Two keys, with the list, and an empty sdb. sdz is out.
fn keys_and_sdb(name: &str) -> Fake {
    let host = with_list(name, &[(1, Some(0), 0), (2, Some(1), 0)]);
    std::fs::write(host.public_dir().join("network.json"), network_json()).unwrap();
    std::fs::remove_dir_all(host.stick()).unwrap();
    host.spare("sdb");
    host
}

/// Menu 7 for the KEYSTORE USB, up to the backup stick.
const MENU7: [&str; 5] = ["", "7", "", "1", LUKS];
/// Menu 7, a first backup on sdb with the same passphrase.
fn first_backup(host: &Fake) -> String {
    let mut input = MENU7.to_vec();
    input.extend(["", "", "2", "ERASE", "", "", "p"]);
    go(host, &input)
}

/// Menu 6 without a stick, both validators, as far as the last screen.
const MENU6: [&str; 14] = ["", "6", "", "n", "", "1", LUKS, "1", PW, "", "1", "", "", "yes"];
fn sign(host: &Fake, more: &[&'static str]) -> String {
    let mut input = MENU6.to_vec();
    input.extend(more);
    go(host, &input)
}

/// Menu 8 with sdb and sdy, as far as the new KEYSTORE USB, whose answers follow. `signed` is y or n.
fn restore_input(signed: &'static str, more: &[&'static str]) -> Vec<&'static str> {
    let mut v = vec!["", "8", "", "2", LUKS, PW, signed, "n", "", "1", ""];
    v.extend(more);
    v
}

/// sdc for the new KEYSTORE USB, with the old one lost.
const NEW_SDC: [&str; 7] = ["1", "ERASE", OTHER, OTHER, "", "m", "p"];

fn leaves_in(dir: &std::path::Path, index: u32) -> Vec<(u32, u32)> {
    let k = read_manifest(dir).unwrap().keys.into_iter().find(|k| k.account == index).unwrap();
    let h = protection::read(&dir.join(KEYS_DIR).join(k.names().signing_protection()), &[0x21; 32]).unwrap().unwrap();
    h.history(&pqkeygen_core::hex::decode_array(&k.pubkey).unwrap())
}

#[test]
fn a_backup_has_the_private_files_only() {
    let host = keys_and_sdb("backup");
    let ks = tree(&host.ks());
    let text = first_backup(&host);
    assert!(text.contains("BACKUP WRITTEN: backup 1 of its run, made 20"), "{text}");
    assert_eq!(host.spare_luks("sdb"), Some((BACKUP_LABEL.into(), LUKS.into())));
    let sdb = host.root.join("sdb");
    assert_eq!(files(&sdb), ["backup"]);
    let mut got = tree(&sdb.join("backup"));
    let state = State::load(&sdb.join("backup")).unwrap().unwrap();
    let mark = state.backup.unwrap();
    assert!(mark.number == 1 && mark.made_unix > 0 && !mark.old);
    // The KEYSTORE USB notes it.
    let now = State::load(&host.ks()).unwrap().unwrap();
    assert_eq!((now.backups.as_slice(), now.backup), ([mark].as_slice(), None));
    got.remove(state::RUN_RECORD);
    let secret = |n: &String| {
        ![".xmsscache", ".vrfcache", "checkpoint.key", state::RUN_RECORD].iter().any(|x| n.ends_with(x))
            && !n.starts_with("checkpoints")
    };
    let want: BTreeMap<_, _> = ks.into_iter().filter(|(n, _)| secret(n)).collect();
    assert_eq!(got.keys().collect::<Vec<_>>(), want.keys().collect::<Vec<_>>());
    assert!(got == want && got.len() == 5, "manifest, two keystores and two used-leaf files, byte for byte");
    for s in [MNEMONIC, PW, LUKS] {
        assert!(!grep(&sdb, s.as_bytes()));
    }

    // Check a key USB takes it.
    let text = go(&host, &["", "4", "", "3", LUKS, PW, "", "p"]);
    assert!(text.contains("This is backup 1 of its run") && text.contains("Backup stick: 2 keys, 0 with"), "{text}");
    assert!(text.contains("Check PASSED") && !text.contains("Compare with the PUBLIC stick"), "{text}");
    let k = read_manifest(&sdb.join("backup")).unwrap().keys;
    let file = |i: usize| sdb.join("backup").join(KEYS_DIR).join(k[i].keystore.as_ref().unwrap());
    let good = std::fs::read(file(0)).unwrap();
    std::fs::copy(file(1), file(0)).unwrap();
    let text = go(&host, &["", "4", "", "3", LUKS, PW, "", "p"]);
    assert!(text.contains("keystore pubkey differs") && text.contains("Check FAILED"), "{text}");
    std::fs::write(file(0), good).unwrap();
    done_with(host);
}

/// The backup stick is asked for with every other stick closed (the fake checks that), and what is no spare stick is not
/// erased.
#[test]
fn sticks_that_never_become_a_backup() {
    let host = keys_and_sdb("backup-refused");
    bring(&host, &[(1, Some(0), 0)]); // sdz: disk 2 of sdy, sdz, sdb
    let mut input = MENU7.to_vec();
    input.extend(["10", "2", "", "1", "", "", "r", "2", "ERASE", PW, "elevenchars", OTHER, LUKS, OTHER, OTHER]);
    input.extend(["", "", "m", "", "p"]);
    let text = go(&host, &input);
    assert!(text.contains("NO BACKUP: sdy has network.json"), "{text}");
    assert!(text.contains("Not offered: sdx") && !text.contains("ALL DATA ON sdy"), "{text}");
    assert!(text.contains("Not offered: sdz") && text.contains("it is the stick with the validators"), "{text}");
    assert!(text.contains("This is the keystore password.") && text.contains("Too short"), "{text}");
    assert!(text.contains("The two entries differ."), "{text}");
    assert_eq!(host.spare_luks("sdb").unwrap().1, OTHER);
    // The KEYSTORE USB has both backups noted, although the second was not made. sdb is not offered to erase again.
    assert!(text.contains("1 more to make."), "{text}");
    assert!(text.contains("Not offered: sdb") && text.contains("a backup stick already"), "{text}");
    let numbers: Vec<_> = State::load(&host.ks()).unwrap().unwrap().backups.iter().map(|b| b.number).collect();
    assert_eq!(numbers, [1, 2]);
    let disk = host.disks().into_iter().find(|d| d.name == "sdb").unwrap();
    let term = Script::new(&["ERASE"]);
    assert!(station(&term, &host).confirm_erase(&disk).unwrap_err().contains("never erases it"));

    // A run that has not finished, and files with problems.
    let state = State::load(&host.ks()).unwrap().unwrap();
    State { finished: false, ..state.clone() }.save(&host.ks()).unwrap();
    let mut input = MENU7.to_vec();
    input.extend(["", "p"]);
    assert!(go(&host, &input).contains("STOPPED: the run on this stick has not finished"));
    state.save(&host.ks()).unwrap();
    let k = read_manifest(&host.ks()).unwrap().keys[1].clone();
    std::fs::remove_file(host.ks().join(KEYS_DIR).join(k.signing_protection.unwrap())).unwrap();
    assert!(go(&host, &input).contains("It lists the leaves this key has used"));
    done_with(host);
}

#[test]
fn a_backup_never_signs() {
    let host = keys_and_sdb("backup-signs");
    first_backup(&host);
    let before = tree(&host.root.join("sdb"));
    // Not offered for register, resume and backup.
    for start in [vec!["", "6", "", "n"], vec!["", "5"], vec!["", "7"]] {
        let mut input = start;
        input.extend(["", "m", "", "p"]);
        let text = go(&host, &input);
        assert!(text.contains("Not offered: sdb") && text.contains("It never signs"), "{text}");
        assert!(!text.contains("  3  sdb"), "{text}");
    }
    // Its content on a stick with the other label is refused too, also by the command line.
    let ks = host.ks();
    std::fs::remove_dir_all(&ks).unwrap();
    std::fs::rename(host.root.join("sdb/backup"), &ks).unwrap();
    for start in [vec!["", "6", "", "n"], vec!["", "5"], vec!["", "7"]] {
        let mut input = start;
        input.extend(["", "1", LUKS, "", "p"]);
        let text = go(&host, &input);
        assert!(text.contains("STOPPED: this is a backup.") && text.contains("Nothing was signed"), "{text}");
    }
    assert!(crate::register::lock(&ks).err().unwrap().contains("this is a backup"));
    assert_eq!(tree(&ks).len(), before.len());
    done_with(host);
}

#[test]
fn new_leaves_make_a_backup_old_until_its_update() {
    let host = keys_and_sdb("backup-update");
    first_backup(&host);
    let dir = host.root.join("sdb/backup");
    let old = tree(&dir);
    // Register, and update from the last screen: b, u, the stick is in, disk 1 is the only backup.
    let text = sign(&host, &["b", "u", "", "", "", "m", "p"]);
    assert!(
        text.contains("(2 signed now") && text.contains("WARNING: 1 backup of these keys is now out of date."),
        "{text}"
    );
    assert!(text.contains("made before the last signatures"), "{text}");
    assert!(text.contains("BACKUP UPDATED: backup 1 of its run"), "{text}");
    assert_ne!(tree(&dir), old);
    for i in [0, 1] {
        assert!(leaves(&host, i).len() == 1 && leaves_in(&dir, i) == leaves(&host, i));
    }
    assert_eq!(registered(&dir).1, registered(&host.ks()).1);
    assert_eq!(files(&host.root.join("sdb")), ["backup"]);
    // Nothing signs again, but the KEYSTORE USB cannot know about the update.
    let text = sign(&host, &["", "m", "p"]);
    assert!(text.contains("is now out of date, unless you have updated them since."), "{text}");

    // A KEYSTORE USB that is an old copy does not overwrite the leaves of a newer backup.
    let newer = tree(&dir);
    let k = read_manifest(&host.ks()).unwrap().keys[0].clone();
    let sp = host.ks().join(KEYS_DIR).join(k.names().signing_protection());
    let regs = host.ks().join("pq_registrations");
    let (sp_now, away) = (std::fs::read(&sp).unwrap(), host.root.join("regs-away"));
    std::fs::rename(&regs, &away).unwrap();
    let update = || {
        let mut input = MENU7.to_vec();
        input.extend(["u", "", "", "m", "", "p"]);
        go(&host, &input)
    };
    let text = update();
    assert!(text.contains("NO BACKUP: the backup has pq_registrations/pq_reg"), "{text}");
    let mut forgot = protection::Interchange::new([0x21; 32]);
    forgot.add_key(&pqkeygen_core::hex::decode_array(&k.pubkey).unwrap());
    protection::write(&sp, &forgot).unwrap();
    let text = update();
    assert!(text.contains("NO BACKUP: the backup knows leaves of the key with index 0"), "{text}");
    std::fs::rename(&away, &regs).unwrap();
    std::fs::write(&sp, sp_now).unwrap();
    // A backup of another run, and of another mnemonic with the same time.
    let state = State::load(&dir).unwrap().unwrap();
    for other in [
        State { started_unix: state.started_unix + 1, ..state.clone() },
        State { fingerprint: "00".repeat(32), ..state.clone() },
    ] {
        other.save(&dir).unwrap();
        let text = update();
        assert!(text.contains("NO BACKUP: this is a backup of another run"), "{text}");
        assert_eq!(State::load(&dir).unwrap().unwrap(), other);
    }
    state.save(&dir).unwrap();
    assert_eq!(tree(&dir), newer);
    done_with(host);
}

#[test]
fn a_backup_from_the_last_screen_of_a_run() {
    let host = Fake::new("backup-done");
    host.spare("sdb");
    let mut input = details_input();
    input.extend([PW, PW, "12", MNEMONIC, "", ""]);
    input.extend(LOOK);
    // sdb is in from the start, so the PUBLIC USB is disk 1 of two.
    input.extend(["", "1", "ERASE", LUKS, LUKS, "", "1", "f", "ERASE", ""]);
    // The PUBLIC USB of this run is not taken, although it has no files of the operator.
    input.extend(["b", "", "", "1", "", "", "2", "ERASE", "", "", ""]);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("NO BACKUP: sdy has pqkeygen-hoodi-"), "{text}");
    assert!(text.contains("BACKUP WRITTEN: backup 1"), "{text}");
    done_with(host);
}

/// The KEYSTORE USB is asked for once. The second backup has its own number and the same content.
#[test]
fn two_backups_in_a_row() {
    let host = keys_and_sdb("backup-two");
    host.spare("sdc");
    let mut input = MENU7.to_vec();
    input.extend(["2", "", "2", "ERASE", "", "", "", "2", "ERASE", "", "", "p"]);
    let text = go(&host, &input);
    assert_eq!(text.matches("Insert the KEYSTORE stick.").count(), 1, "{text}");
    assert!(text.contains("BACKUP WRITTEN: backup 1") && text.contains("BACKUP WRITTEN: backup 2"), "{text}");
    let [mut a, mut b] = ["sdb", "sdc"].map(|d| tree(&host.root.join(d).join("backup")));
    assert_ne!(a.remove(state::RUN_RECORD), b.remove(state::RUN_RECORD));
    assert_eq!(a, b);
    let noted: Vec<_> = State::load(&host.ks()).unwrap().unwrap().backups.iter().map(|b| b.number).collect();
    assert_eq!(noted, [1, 2]);
    done_with(host);
}

#[test]
fn restore_gives_the_keystore_usb_back() {
    let host = keys_and_sdb("restore");
    first_backup(&host);
    // Signed after the backup, which is not updated.
    sign(&host, &["", "m", "p"]);
    let (want, used) = (tree(&host.ks()), [leaves(&host, 0), leaves(&host, 1)]);
    assert!(leaves_in(&host.root.join("sdb/backup"), 0).is_empty());
    let sdc = host.spare("sdc");
    host.lose_ks();
    let text = go(&host, &restore_input("n", &NEW_SDC));
    assert!(text.contains("All caches are there. 1 registration files are newer than the backup."), "{text}");
    assert!(text.contains("RESTORED: 2 keys on a new KEYSTORE stick"), "{text}");
    assert_eq!(host.spare_luks("sdc"), Some((KEYSTORE_LABEL.into(), OTHER.into())));
    let got = tree(&sdc);
    for (n, b) in &want {
        if !n.starts_with("checkpoint") && n != state::RUN_RECORD {
            assert_eq!(got.get(n), Some(b), "{n}");
        }
    }
    assert_eq!([leaves_in(&sdc, 0), leaves_in(&sdc, 1)], used, "a registration after the backup is not forgotten");
    let state = State::load(&sdc).unwrap().unwrap();
    assert!(state.finished && !state.restoring && state.backup.is_none());
    assert!(state.backups.len() == 1 && state.backups[0].old, "the backup does not know the new leaves");

    // The restored stick in the place of the old one passes the check, and nothing signs again.
    std::fs::remove_dir_all(host.ks()).unwrap();
    std::fs::rename(&sdc, host.ks()).unwrap();
    std::fs::remove_file(host.root.join("sdc.luks")).unwrap();
    std::fs::remove_file(host.root.join("sdx.out")).unwrap();
    let text = go(&host, &["", "4", "", "1", LUKS, PW, "", "", "1", "", "p"]);
    assert!(text.contains("Check PASSED"), "{text}");
    let text = sign(&host, &["", "m", "p"]);
    assert!(text.contains("(0 signed now, 2 signed before)"), "{text}");
    assert_eq!([leaves(&host, 0), leaves(&host, 1)], used);
    done_with(host);
}

#[test]
fn restore_needs_the_export_of_a_signer() {
    let host = keys_and_sdb("restore-export");
    first_backup(&host);
    host.lose_ks();
    let sdc = host.spare("sdc");
    let stop = restore_input("y", &["p"]);
    let text = go(&host, &stop);
    assert!(text.contains("STOPPED: the top folder of the PUBLIC stick has no EIP-8559 export"), "{text}");
    let keys = read_manifest(&host.ks()).unwrap().keys;
    let pk = |i: usize| -> [u8; 40] { pqkeygen_core::hex::decode_array(&keys[i].pubkey).unwrap() };
    // One of another chain does not count.
    let export = |root: [u8; 32]| {
        let mut e = protection::Interchange::new(root);
        e.record(&pk(0), 5 << 20);
        std::fs::write(host.public_dir().join("export.json"), with_records(&e)).unwrap();
    };
    export([1; 32]);
    let text = go(&host, &stop);
    assert!(text.contains("has no EIP-8559 export with these keys"), "{text}");
    // One key is missing in it: the operator has to say that it signed nothing.
    export([0x21; 32]);
    let mut input = restore_input("y", &[]);
    input.pop();
    let mut no = input.clone();
    no.extend(["n", "", "p"]);
    let text = go(&host, &no);
    assert!(text.contains("The export does not have the keys with index 1."), "{text}");
    assert!(
        text.contains("STOPPED: export the used leaves of every signer") && host.spare_luks("sdc").is_none(),
        "{text}"
    );
    input.extend(["y", ""]);
    input.extend(NEW_SDC);
    let text = go(&host, &input);
    assert!(text.contains("RESTORED"), "{text}");
    assert_eq!((leaves_in(&sdc, 0), leaves_in(&sdc, 1)), (vec![(5 << 20, 5 << 20)], vec![]));
    assert_eq!([records_in(&sdc, 0), records_in(&sdc, 1)], [(1, 1), (0, 0)]);
    done_with(host);
}

/// A registration file that somebody changed on the PUBLIC USB: its leaves count, the restore goes on and says so.
#[test]
fn restore_with_a_changed_registration() {
    let host = keys_and_sdb("restore-root");
    first_backup(&host);
    sign(&host, &["", "m", "p"]);
    let used = [leaves(&host, 0), leaves(&host, 1)];
    let (name, bytes, entries) = registered(&host.folder());
    let bad: Vec<_> = entries.iter().map(|e| e.with_vrf_root([0xee; 40]).unwrap()).collect();
    let dir = host.folder().join("pq_registrations");
    std::fs::write(dir.join(&name), pqkeygen_core::register::write_entries(&bad)).unwrap();
    // A name with an absurd time would use up the times for new files. It is found before anything is erased.
    let absurd = dir.join(crate::register::file_name(crate::register::MAX_TIME_BROUGHT));
    std::fs::write(&absurd, &bytes).unwrap();
    host.lose_ks();
    let sdc = host.spare("sdc");
    let text = go(&host, &restore_input("n", &["p"]));
    assert!(text.contains("the time in the name cannot be right") && host.spare_luks("sdc").is_none(), "{text}");
    std::fs::remove_file(&absurd).unwrap();
    std::fs::write(host.public_dir().join("cut.json"), "{").unwrap();
    let text = go(&host, &restore_input("n", &NEW_SDC));
    assert!(text.contains("WARNING: the registration of index 0 has a VRF root that is not of its key"), "{text}");
    // On the last screen, where the operator can read it.
    let last = text.split("==== restored").last().unwrap();
    assert!(last.contains("RESTORED: 2 keys") && last.contains("index 1 has a VRF root"), "{text}");
    assert!(last.contains("WARNING: cut.json was not read: it is not complete JSON"), "{text}");
    assert_eq!([leaves_in(&sdc, 0), leaves_in(&sdc, 1)], used);
    assert!(crate::register::lock(&sdc).is_ok(), "menu 6 can write it again");
    done_with(host);
}

#[test]
fn restore_refuses_other_sticks_and_damaged_files() {
    let host = keys_and_sdb("restore-refused");
    first_backup(&host);
    sign(&host, &["", "m", "p"]);
    host.spare("sdc");
    // The old KEYSTORE USB is in: disk 1. It is a stick in use.
    let old = tree(&host.ks());
    let text = go(&host, &restore_input("n", &["1", "", "p"]));
    assert!(text.contains("STOPPED: sdx is a KEYSTORE stick in use. The station never erases it"), "{text}");
    assert_eq!(tree(&host.ks()), old);
    host.lose_ks();
    // No PUBLIC USB.
    let text = go(&host, &["", "8", "", "2", LUKS, PW, "n", "n", "n", "", "p"]);
    assert!(text.contains("use 3 (recover) with your mnemonic"), "{text}");
    // Damaged on the PUBLIC USB: the caches, the registration, the manifest.
    let k = read_manifest(&host.ks()).unwrap().keys[1].clone();
    let reg = registered(&host.folder()).0;
    let cache = host.folder().join(KEYS_DIR).join(&k.xmss_cache.file);
    let bytes = std::fs::read(&cache).unwrap();
    std::fs::write(&cache, vec![7; bytes.len()]).unwrap();
    let mut input = restore_input("n", &NEW_SDC[..4]);
    input.extend(["", "p"]);
    let text = go(&host, &input);
    assert!(text.contains("does not match the manifest") && text.contains("The restore is not complete"), "{text}");
    // That stick signs nothing.
    let sdc = host.root.join("sdc");
    assert!(crate::register::lock(&sdc).err().unwrap().contains("the restore of this stick was cut"));
    let text = go(&host, &["", "6", "", "n", "", "2", OTHER, "", "p"]);
    assert!(text.contains("the restore of this stick was cut") && text.contains("Nothing was signed"), "{text}");
    assert!(go(&host, &["", "4", "", "3", OTHER, "", "p"]).contains("the restore of this stick was cut. Use 8"));
    std::fs::write(&cache, bytes).unwrap();
    // The same stick again, with its own passphrase: no ERASE.
    let text = go(&host, &restore_input("n", &["1", OTHER, "", "m", "p"]));
    assert!(text.contains("RESTORED") && !text.contains("ALL DATA"), "{text}");

    let file = host.folder().join("pq_registrations").join(&reg);
    let whole = std::fs::read(&file).unwrap();
    std::fs::write(&file, &whole[..whole.len() / 2]).unwrap();
    let text = go(&host, &restore_input("n", &["p"]));
    assert!(text.contains("STOPPED: ") && text.contains("has to read every registration"), "{text}");
    // Another file under the name of one that the backup has.
    std::fs::write(&file, &whole).unwrap();
    std::fs::remove_file(host.root.join("sdx.out")).unwrap();
    let mut update = MENU7.to_vec();
    update.extend(["u", "", "", "", "p"]);
    assert!(go(&host, &update).contains("BACKUP UPDATED"));
    host.lose_ks();
    let dir = host.root.join("sdb/backup/pq_registrations");
    std::fs::write(dir.join(&reg), [whole.as_slice(), b" "].concat()).unwrap();
    let text = go(&host, &restore_input("n", &["p"]));
    assert!(text.contains("differs from the file of that name in the backup"), "{text}");
    std::fs::remove_file(host.folder().join(MANIFEST)).unwrap();
    let text = go(&host, &restore_input("n", &["p"]));
    assert!(text.contains("STOPPED: this PUBLIC stick has no caches for index 0-1"), "{text}");
    done_with(host);
}

/// Without the PUBLIC USB: recover takes the keys and the used leaves from the backup.
#[test]
fn recover_from_a_backup_keeps_its_leaves() {
    let host = keys_and_sdb("recover-backup");
    sign(&host, &["", "m", "p"]);
    // A leaf that no registration shows.
    let k = read_manifest(&host.ks()).unwrap().keys[1].clone();
    let sp = host.ks().join(KEYS_DIR).join(k.names().signing_protection());
    let mut h = protection::read(&sp, &[0x21; 32]).unwrap().unwrap();
    h.record(&pqkeygen_core::hex::decode_array(&k.pubkey).unwrap(), 77);
    protection::write(&sp, &h).unwrap();
    first_backup(&host);
    let used = [leaves(&host, 0), leaves(&host, 1)];
    let reg = registered(&host.ks());
    *host.luks.lock().unwrap() = None; // lost
    let input = [
        "", "3", "", "3", LUKS, "n", "n", "", "", "", PW, PW, "12", MNEMONIC, "", "", "", "1", "ERASE", LUKS, LUKS, "",
        "", "",
    ];
    let text = go(&host, &input);
    assert!(text.contains("The used leaves that the backup knows are kept too."), "{text}");
    assert!(text.contains("Every rebuilt key matches the earlier one."), "{text}");
    let sorted = |mut v: Vec<(u32, u32)>| {
        v.sort();
        v
    };
    assert_eq!([leaves(&host, 0), leaves(&host, 1)].map(sorted), used.map(sorted));
    assert_eq!(registered(&host.ks()).2.len(), reg.2.len());
    done_with(host);
}

/// Registered with another PUBLIC stick, sdz, after the backup: restore and recover know it if the operator gives them that
/// stick. Then no leaf is lost, and the key is not linked to a second validator.
#[test]
fn registrations_on_another_public_stick() {
    let host = keys_and_sdb("two-public");
    first_backup(&host);
    host.stick(); // an empty one
    let mut input = MENU6.to_vec();
    input[10] = "2";
    input.extend(["", "m", "p"]);
    let text = go(&host, &input);
    assert!(text.contains("(2 signed now") && text.contains("The caches of these keys are on another one"), "{text}");
    let (used, reg) = ([leaves(&host, 0), leaves(&host, 1)], registered(&host.ks()).1);
    assert!(!host.folder().join("pq_registrations").exists());
    host.lose_ks();
    let sdc = host.spare("sdc");
    // Disks: sdy, sdz, sdb (backup), sdc.
    let mut input = vec!["", "8", "", "3", LUKS, PW, "n", "y", "", "2", "y", "", "2", "n", "", "1", ""];
    input.extend(NEW_SDC);
    let text = go(&host, &input);
    assert!(text.contains("1 new registration files of these keys"), "{text}");
    assert!(text.contains("0 new registration files of these keys"), "the same stick again: {text}");
    assert!(text.contains("1 registration files are newer than the backup") && text.contains("RESTORED"), "{text}");
    assert_eq!([leaves_in(&sdc, 0), leaves_in(&sdc, 1)], used);
    assert_eq!(registered(&sdc).1, reg);

    // Recover from the backup, which has no registration either.
    std::fs::remove_file(host.root.join("sdx.out")).unwrap();
    std::fs::remove_file(host.root.join("sdc.luks")).unwrap();
    std::fs::remove_dir_all(&sdc).unwrap();
    *host.luks.lock().unwrap() = None;
    let mut input =
        vec!["", "3", "", "4", LUKS, "y", "", "3", "n", "n", "", "", "", PW, PW, "12", MNEMONIC, "", "", ""];
    input.extend(["1", "ERASE", LUKS, LUKS, "", "", ""]);
    let text = go(&host, &input);
    assert!(text.contains("2 registrations of these keys. Their leaves are kept as used."), "{text}");
    assert_eq!([leaves(&host, 0), leaves(&host, 1)], used);
    // The key of index 0 belongs to the first validator.
    bring(&host, &[(9, Some(0), 0)]);
    let term = Script::new(&["", "6", "y", "3", "", "n", "", "1", LUKS, "1", PW, "", "1", "", "", "p"]);
    run(&term, &host).unwrap();
    assert!(term.text().contains("this key has signed for the validator"), "{}", term.text());
    done_with(host);
}

/// The station erases no stick that has registrations, and takes no PUBLIC stick for the KEYSTORE stick.
#[test]
fn a_stick_with_registrations_is_not_erased() {
    let host = with_list("no-erase", &[(1, Some(0), 0)]);
    let text = register_run(&host, &SIGN);
    assert!(text.contains("(1 signed now") && !text.contains("not the caches"), "{text}");
    // More files than the station looks at: it cannot know, so it does not erase that one either.
    let crowd = host.root.join("crowd");
    std::fs::create_dir_all(&crowd).unwrap();
    (0..1002).for_each(|i| std::fs::write(crowd.join(i.to_string()), "").unwrap());
    assert!(stick::in_use(&crowd).unwrap_err().contains("more than 1000 files"));
    let before = tree(&host.public_dir());
    *host.luks.lock().unwrap() = None; // sdx is a new stick
    std::fs::remove_dir_all(host.stick()).unwrap();
    let wrong = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    host.spare("sdb");
    let mut input = details_input();
    // sdb is the PUBLIC USB at first, so sdy is offered for the KEYSTORE USB.
    input.extend([PW, PW, "12", wrong, "", "", "", "3"]);
    input.extend(["", "2", "1", "ERASE", LUKS, LUKS, "", "1", "f", "1", "m", "", "p"]);
    let text = go(&host, &input);
    assert!(
        text.contains("sdy has pqkeygen-test-net")
            && text.contains("The station does not erase it. Take another stick"),
        "{text}"
    );
    assert!(text.contains("The station does not erase sdy: it has registrations of earlier keys"), "{text}");
    assert!(!text.contains("ALL DATA ON sdy"), "{text}");
    assert_eq!(tree(&host.public_dir()), before);
    done_with(host);
}

#[test]
fn mainnet_needs_a_typed_yes() {
    let host = Fake::new("mainnet");
    let text = go(&host, &["", "2", "", "n", "1", "0", "1", "2", "no", "m", "", "p"]);
    assert!(text.contains("not for mainnet") && text.contains("Make mainnet keys all the same?"), "{text}");
    assert!(!text.contains("Time estimate"), "{text}");
    done_with(host);
}

/// Runs only inside [`kills_while_a_backup_is_written_or_restored`]: the input is in PQKEYGEN_STATION_INPUT, by lines.
#[test]
#[ignore = "needs the directories of kills_while_a_backup_is_written_or_restored"]
fn backup_child() {
    let host = Fake::at(PathBuf::from(std::env::var("PQKEYGEN_STATION_ROOT").unwrap()));
    let input = std::env::var("PQKEYGEN_STATION_INPUT").unwrap();
    let _ = run(&Script::new(&input.split('\n').collect::<Vec<_>>()), &host);
}

fn killed_at(host: &Fake, step: &str, input: &[&str]) {
    use std::os::unix::process::ExitStatusExt;
    let o = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "station::tests::backup_child"])
        .env("PQKEYGEN_STATION_ROOT", &host.root)
        .env("PQKEYGEN_STATION_INPUT", input.join("\n"))
        .env("PQKEYGEN_ALLOW_TEST_SEEDS", "1")
        .env("PQKEYGEN_KILL_AT", step)
        .output()
        .unwrap();
    assert_eq!(o.status.signal(), Some(libc::SIGKILL), "{step}: {}", String::from_utf8_lossy(&o.stdout));
}

#[test]
fn kills_while_a_backup_is_written_or_restored() {
    let host = keys_and_sdb("backup-kill");
    let (sdb, dir) = (host.root.join("sdb"), host.root.join("sdb/backup"));
    let mut new = MENU7.to_vec();
    new.extend(["", "", "2", "ERASE", "", "", "p"]);
    let mut update = MENU7.to_vec();
    update.extend(["u", "", "", "", "p"]);
    let steps = ["backup file written", "backup complete", "backup swapped"];
    for (i, step) in steps.iter().enumerate() {
        let _ = std::fs::remove_dir_all(&sdb);
        let _ = std::fs::remove_file(host.root.join("sdb.luks"));
        host.spare("sdb");
        // The backups of the rounds before are noted, so there is a question more.
        let mut input = new.clone();
        if i > 0 {
            input.insert(5, "n");
        }
        killed_at(&host, step, &input);
        assert_eq!(dir.exists(), i == 2, "{step}: nothing half written under the real name");
        assert_eq!(State::load(&host.ks()).unwrap().unwrap().backups.len(), i + 1, "{step}: noted before");
        if i < 2 {
            assert!(go(&host, &["", "4", "", "3", LUKS, "", "p"]).contains("was cut before it was complete"));
        }
        // It is never erased, so the update completes it.
        assert!(go(&host, &update).contains("BACKUP UPDATED"), "{step}");
        assert_eq!(files(&sdb), ["backup"], "{step}");
        assert!(go(&host, &["", "4", "", "3", LUKS, PW, "", "p"]).contains("Check PASSED"), "{step}");
    }

    // An update that is cut has the old content or the new one, also in the used leaves.
    let old = tree(&dir);
    let ks = tree(&host.ks());
    killed_at(&host, "leaf recorded", &MENU6);
    let all_old = State::load(&host.ks()).unwrap().unwrap().backups.iter().all(|b| b.old);
    assert!(all_old, "a leaf is used, so the KEYSTORE stick says that the backups are old");
    put_tree(&host.ks(), &ks);
    sign(&host, &["", "m", "p"]);
    let used = [leaves(&host, 0), leaves(&host, 1)];
    for (i, step) in steps.iter().enumerate() {
        killed_at(&host, step, &update);
        if i < 2 {
            assert_eq!(tree(&dir), old, "{step}");
        } else {
            assert_eq!([leaves_in(&dir, 0), leaves_in(&dir, 1)], used, "{step}");
            assert_eq!(registered(&dir).1, registered(&host.ks()).1, "{step}");
        }
        assert!(go(&host, &["", "4", "", "3", LUKS, PW, "", "p"]).contains("Check PASSED"), "{step}");
    }

    // A restore from the old content, so that the leaves come from the PUBLIC USB.
    put_tree(&dir, &old);
    assert!(leaves_in(&dir, 0).is_empty());
    let ks = tree(&host.ks());
    host.lose_ks();
    for step in ["restore started", "restore leaves", "restore caches", "restore checked"] {
        let _ = std::fs::remove_dir_all(host.root.join("sdc"));
        let _ = std::fs::remove_file(host.root.join("sdc.luks"));
        let sdc = host.spare("sdc");
        killed_at(&host, step, &restore_input("n", &NEW_SDC));
        assert!(State::load(&sdc).unwrap().unwrap().restoring, "{step}");
        assert!(crate::register::lock(&sdc).is_err(), "{step}: it does not sign");
        let text = go(&host, &restore_input("n", &["1", OTHER, "", "m", "p"]));
        assert!(text.contains("RESTORED") && !text.contains("ALL DATA"), "{step}: {text}");
        assert_eq!([leaves_in(&sdc, 0), leaves_in(&sdc, 1)], used, "{step}");
        let same = |t: BTreeMap<String, Vec<u8>>| -> BTreeMap<_, _> {
            t.into_iter().filter(|(n, _)| !n.starts_with("checkpoint") && n != state::RUN_RECORD).collect()
        };
        assert_eq!(same(tree(&sdc)), same(ks.clone()), "{step}");
    }
    done_with(host);
}

/// The ISO stick is out when the operator checks again: the station says so and keeps the hash.
#[test]
fn check_again_without_the_iso_stick() {
    let host = Fake::new("iso-out");
    let term = Script::new(&["r", "p"]);
    let mut st = station(&term, &host);
    st.self_check().unwrap();
    assert!(term.text().contains("you can remove the ISO stick now"), "{}", term.text());
    *host.free.lock().unwrap() = 0; // the fake's sign for a boot medium that is out
    let term = Script::new(&["p"]);
    st.term = &term;
    st.self_check().unwrap();
    let text = term.text();
    assert!(text.contains("not computed: gone") && text.contains("The ISO stick is out"), "{text}");
    assert!(!text.contains("you can remove") && text.contains(&grouped(&"ab".repeat(32))), "{text}");
    assert_eq!(st.iso_hash(), Some("ab".repeat(32)));
    done_with(host);
}

#[test]
fn boot_sectors() {
    use super::bootsector::identify;
    let sector = |at: usize, magic: &[u8], serial: usize| {
        let mut s = vec![0u8; 512];
        s[510..].copy_from_slice(&[0x55, 0xaa]);
        s[at..at + magic.len()].copy_from_slice(magic);
        s[serial..serial + 4].copy_from_slice(&7u32.to_le_bytes());
        s
    };
    assert_eq!(identify(&sector(3, b"EXFAT   ", 100)).unwrap().kind, Fs::ExFat);
    let mut fat32 = sector(82, b"FAT32", 67);
    fat32[71..82].copy_from_slice(b"MY\x1bSTICK   ");
    assert_eq!(identify(&fat32), Some(FileSystem { kind: Fs::Fat32, label: "MY?STICK".into(), serial: 7 }));
    assert_eq!(identify(&sector(54, b"FAT16", 39)).unwrap().kind, Fs::SmallFat);
    fat32[510] = 0;
    assert_eq!(identify(&fat32), None);
    assert_eq!(identify(&sector(3, b"NTFS    ", 72)), None);
    assert_eq!(identify(&[0; 100]), None);
}

fn only_the_run_record_changed(a: &BTreeMap<String, Vec<u8>>, b: &BTreeMap<String, Vec<u8>>) {
    let mut changed = a.keys().chain(b.keys()).filter(|k| a.get(*k) != b.get(*k));
    assert!(changed.all(|k| k == "lock" || k.ends_with(state::RUN_RECORD)));
}

/// Answers `m` at every question of `input` from `from` on, other than those in `not`: back in the menu each time.
/// Answers that ask for more than `m` are in `more`.
fn menu_at_every_question(host: impl Fn(usize) -> Fake, input: &[&str], from: usize, not: &[usize], more: &[&str]) {
    for at in (from..input.len()).filter(|at| !not.contains(at)) {
        let mut with_m = input[..at].to_vec();
        with_m.push("m");
        with_m.extend(more);
        with_m.extend(["", "p"]);
        let host = host(at);
        let before = tree(&host.root);
        let text = go(&host, &with_m);
        let asked = text.rsplit_once("The USB disks are closed.").unwrap_or_else(|| panic!("answer {at}: {text}")).0;
        assert!(asked.contains("[m] menu"), "answer {at}: {text}");
        assert!(!text.contains("STOPPED"), "answer {at}: {text}");
        only_the_run_record_changed(&before, &tree(&host.root));
        let _ = std::fs::remove_dir_all(&host.root);
    }
}

#[test]
fn m_goes_to_the_menu_until_the_build() {
    let fresh = |at: usize| Fake::new(&format!("menu-new-keys-{at}"));
    let mut input = details_input();
    input.extend([PW, PW, "12", MNEMONIC, "", ""]);
    let passphrase = input.len() - 1;
    input.extend(usb_input());
    menu_at_every_question(fresh, &input, 2, &[passphrase], &[]);
    // A new mnemonic: at its first and last word, before the words are typed, and at the first typed one.
    let mut new = vec!["", "1", "", "2", "", "2", "", "16", "", PW, PW];
    let first = new.len();
    new.extend([""; 26]);
    let words: Vec<usize> = (first + 1..first + 23).collect();
    // The station asks before it throws the mnemonic away.
    menu_at_every_question(fresh, &new, first, &words, &["y"]);
    // `m` can be a mnemonic passphrase, so there it is one: the station asks for it again.
    let mut m = input[..passphrase].to_vec();
    m.extend(["m", "m", "m", "", "p"]);
    let host = fresh(0);
    let text = go(&host, &m);
    assert!(text.contains("==== PUBLIC stick"), "{text}");
    let _ = std::fs::remove_dir_all(&host.root);
}

#[test]
fn m_goes_to_the_menu_until_a_leaf_is_used() {
    let host = keys_and_sdb("menu-sticks");
    let check = |input: &[&str]| {
        for at in 2..input.len() {
            let mut with_m = input[..at].to_vec();
            with_m.extend(["m", "", "p"]);
            let before = tree(&host.root);
            let text = go(&host, &with_m);
            assert!(text.contains("The USB disks are closed.") && !text.contains("STOPPED"), "answer {at}: {text}");
            only_the_run_record_changed(&before, &tree(&host.root));
        }
    };
    check(&MENU6);
    check(&["", "4", "", "1", LUKS, PW, ""]);
    first_backup(&host);
    host.spare("sdc");
    check(&restore_input("n", &["1"]));
    done_with(host);
}

#[test]
fn the_keys_of_a_question() {
    assert_eq!(keys("[b] make a backup   [Enter] eject the USB disks"), ["b", ""]);
    assert_eq!(keys("Right? [Y/n]   [m] menu"), ["", "y", "n", "m"]);
    assert_eq!(keys("Is it? [y/n]"), ["y", "n"], "Enter is no answer");
    assert_eq!(keys("Disk number [1], a word"), [""; 0]);
}

/// Capital letters are the same keys, and an answer that is none of the keys is asked again: it is never Enter.
#[test]
fn a_wrong_key_is_not_enter() {
    let host = Fake::new("wrong-key");
    bring(&host, &[(1, Some(0), 0)]);
    // At each question first a key that it does not have.
    let mut input = vec!["x", "", "2", "x", "Y", "3", "x", "", "maybe", "N"];
    // E: edit, once more through the numbers.
    input.extend(["", "", "", "", "16", "x", "E", "", "", "", "", "16", ""]);
    input.extend([PW, PW, "12", MNEMONIC, "x", "", ""]);
    input.extend(LOOK_SDZ);
    input.extend(["x", "", "1", "ERASE", LUKS, LUKS, "", "2", "x", ""]);
    // M at the last question before the build, then the same with menu 5.
    input.extend(["x", "M", "", "5", "", "1", LUKS, "12", MNEMONIC, "", PW, PW, "", "2", "", ""]);
    // R at the end needs the letter too.
    input.extend(["eject", "R", "N", "M", "", "P"]);
    let text = go(&host, &input);
    assert_eq!(text.matches("That is not one of the keys in brackets.").count(), 10, "{text}");
    let first = text.split("==== resume").next().unwrap();
    assert!(first.contains("==== ready") && !first.contains("==== building"), "M starts no build: {text}");
    assert!(text.contains("Validators   1, indices 0"), "Y reads the stick: {text}");
    assert_eq!(text.matches("Network [4]").count(), 2, "E goes back to the numbers: {text}");
    assert!(text.contains("Which EIP-8483 contract"), "R registers: {text}");
    done_with(host);
}

#[test]
fn only_the_whole_word_confirms() {
    let host = with_list("words", &[(1, Some(0), 0)]);
    for no in ["y", "ye", "yes!", ""] {
        let text = register_run(&host, &["", no, "", "p"]);
        assert!(!text.contains("REGISTERED"), "{no:?}: {text}");
    }
    assert!(leaves(&host, 0).is_empty());
    assert!(register_run(&host, &["", "YES", "", ""]).contains("(1 signed now"));
    done_with(host);
}

/// A stick is erased after the word in any case. Another answer or a stick that is too small asks again, and the
/// mnemonic that was typed is still there.
#[test]
fn a_wrong_word_at_erase_asks_again() {
    let host = Fake::new("erase-word");
    let small = host.root.join("sdx.small");
    std::fs::write(&small, "").unwrap();
    let mut input = details_input();
    input.extend([PW, PW, "12", MNEMONIC, "", ""]);
    input.extend(LOOK);
    input.extend(["", "1", "m", "", "p"]);
    let text = go(&host, &input);
    assert!(text.contains("sdx has 1.0 MiB, but this run needs") && !text.contains("STOPPED"), "{text}");
    assert_eq!(text.matches("Disks for the KEYSTORE stick:").count(), 2, "{text}");
    std::fs::remove_file(&small).unwrap();
    let mut input = details_input();
    input.extend([PW, PW, "12", MNEMONIC, "", ""]);
    input.extend(LOOK);
    input.extend(["", "1", "", "ERAS", "yes", "erase", LUKS, LUKS]);
    input.extend(["", "", "f", "Erase", "", "", ""]);
    let text = go(&host, &input);
    assert_eq!(text.matches("Nothing is erased so far.").count(), 3, "{text}");
    assert!(text.contains("DONE: 2 validator keys on hoodi"), "{text}");
    done_with(host);
}

/// The disk of the computer itself is never what Enter takes, and ERASE does not erase it.
#[test]
fn a_disk_inside_the_computer_needs_its_name() {
    let host = Fake::new("internal");
    std::fs::write(host.root.join("sdx.internal"), "").unwrap();
    std::fs::write(host.root.join("sdy.out"), "").unwrap();
    host.spare("sdb");
    let mut input = details_input();
    input.extend([PW, PW, "12", MNEMONIC, "", ""]);
    input.extend(LOOK); // sdb is the PUBLIC USB
    input.extend(["", "", "1", "ERASE", "", "m", "", "p"]);
    let text = go(&host, &input);
    assert!(text.contains("There is no USB stick.") && !text.contains("Disk number [1]"), "{text}");
    assert!(text.contains("WARNING: this is not a USB stick."), "{text}");
    assert_eq!(text.matches("Type its name, sdx, to erase it").count(), 3, "{text}");
    assert!(host.luks.lock().unwrap().is_none() && !host.ks().exists(), "nothing was erased");
    // A disk that is new in the list, but no USB stick, is no default either.
    let term = Script::new(&["", "m"]);
    let e = station(&term, &host).pick_disk("KEYSTORE", &|_| None, &[]).unwrap_err();
    assert!(e == CANCEL && !term.text().contains("Disk number [1]"), "{}", term.text());
    // Its name does it.
    let disk = host.disks().remove(0);
    let term = Script::new(&["SDX"]);
    station(&term, &host).confirm_erase(&disk).unwrap();
    done_with(host);
}

fn art() -> String {
    format!("{} art", ["abandon"; 23].join(" "))
}

/// Menu 1 for one trial key, up to the first word.
const NEW_ONE: [&str; 11] = ["", "1", "", "2", "0", "1", "", "16", "", PW, PW];

/// `m` while the words of a new mnemonic are on the screen or typed back: only a yes throws it away.
#[test]
fn a_new_mnemonic_is_thrown_away_only_with_a_yes() {
    let art = art();
    let host = Fake::new("throw-away");
    let mut input = NEW_ONE.to_vec();
    // At the words 1 and 24, before they are typed back, and at the first typed one. The word that was on the screen
    // shows again, and so does the question.
    input.extend(["m", "n"]);
    input.extend([""; 23]);
    input.extend(["m", "m", "N", "", "M", "n", "", "M", "n", art.as_str(), "m", "", "p"]);
    let text = go(&host, &input);
    assert_eq!(text.matches("Throw this mnemonic away? [y/n]").count(), 5, "m is no yes: {text}");
    assert_eq!(text.matches("Then destroy the\npaper with its words").count(), 4, "{text}");
    for word in ["Word  1 of 24: abandon", "Word 24 of 24: art"] {
        assert_eq!(text.matches(word).count(), 2, "{word}: {text}");
    }
    assert!(text.contains("The mnemonic matches."), "{text}");
    done_with(host);
}

/// What the operator has to read is on a screen that waits, and a task that stops says how to go on.
#[test]
fn a_stop_says_how_to_go_on() {
    let art = art();
    let host = Fake::new("go-on");
    let typed = |more: &[&'static str]| {
        let mut input = NEW_ONE.to_vec();
        input.extend([""; 25]);
        input.push(art.as_str());
        input.extend(more);
        go(&host, &input)
    };
    // The words are good, and there is no run.
    let text = typed(&["", "1", "m", "", "p"]);
    let screen = text.split("[clear]").find(|s| s.contains("The mnemonic matches.")).unwrap();
    assert!(screen.contains("[Enter] when it is in"), "nothing clears it before a question: {text}");
    assert!(text.contains(WORDS_GOOD) && !text.contains(RESUME), "{text}");
    // The run record is on the KEYSTORE USB.
    let text = typed(&["", "1", "ERASE", LUKS, LUKS, "m", "", "p"]);
    let screen = text.split("[clear]").find(|s| s.contains("KEYSTORE stick ready: sdx.")).unwrap();
    assert!(screen.contains("==== PUBLIC stick") && screen.contains("[Enter] when it is in"), "{text}");
    assert!(text.contains(RESUME) && !text.contains(WORDS_GOOD), "{text}");
    done_with(host);

    // A stick is pulled out after the first of two keys. 5 goes on.
    for (stick, name) in [("sdx", "KEYSTORE"), ("sdy", "PUBLIC")] {
        let host = Fake::new(&format!("pulled-{stick}"));
        std::fs::write(host.root.join("pulled"), stick).unwrap();
        let mut input = details_input();
        input.extend([PW, PW, "12", MNEMONIC, "", ""]);
        input.extend(usb_input());
        input.extend(["", "p"]);
        let text = go(&host, &input);
        assert!(text.contains(&format!("STOPPED: the {name} stick is gone. Was it pulled out?")), "{text}");
        assert!(text.contains(RESUME), "{text}");
        std::fs::remove_file(host.root.join("pulled")).unwrap();
        let text = go(&host, &["", "5", "", "1", LUKS, "12", MNEMONIC, "", PW, "", "", "", "", "", ""]);
        assert!(text.contains("DONE: 2 validator keys on hoodi (1 built in this run"), "{text}");
        assert!(!text.contains(RESUME), "{text}");
        done_with(host);
    }
}

/// The keys have signed and the PUBLIC USB does not take the file: there is no `m` at that question, and leaving later
/// says that the registration is on one stick only.
#[test]
fn leaving_after_the_signature_says_what_is_missing() {
    let host = with_list("not-copied", &[(1, Some(0), 0)]);
    std::fs::write(host.folder().join("pq_registrations"), "in the way").unwrap();
    let text = register_run(&host, &["", "yes", "m", "", "m", "", "p"]);
    assert!(text.contains("[Enter] take another PUBLIC stick: <m>\nThat is not one of the keys"), "{text}");
    assert!(text.contains(NOT_COPIED), "{text}");
    assert_eq!(leaves(&host, 0).len(), 1);
    std::fs::remove_file(host.folder().join("pq_registrations")).unwrap();
    let text = register_run(&host, &SIGN);
    assert!(text.contains("(0 signed now, 1 signed before)") && !text.contains(NOT_COPIED), "{text}");
    done_with(host);
}

/// Menu 3 as far as the end, from the answer to the question about signers. `more` are its answers after that.
fn recover_input(start: &[&'static str], more: &[&'static str]) -> Vec<&'static str> {
    let mut v = start.to_vec();
    v.extend(more);
    v.extend(["", "", "", PW, PW, "12", MNEMONIC, "", "", "", "1", "ERASE", LUKS, LUKS, "", "", ""]);
    v
}

/// Recover takes the leaves of a signer's export over, as a restore does. A file that it cannot use stops it or is named.
#[test]
fn recover_takes_the_export_of_a_signer() {
    let host = with_list("recover-export", &[(1, Some(0), 0), (2, Some(1), 0)]);
    std::fs::write(host.public_dir().join("network.json"), network_json()).unwrap();
    std::fs::remove_dir_all(host.stick()).unwrap();
    let keys = read_manifest(&host.ks()).unwrap().keys;
    let pk = |i: usize| -> [u8; 40] { pqkeygen_core::hex::decode_array(&keys[i].pubkey).unwrap() };
    let file = host.public_dir().join("export.json");
    let export = |root: [u8; 32], who: &[usize]| {
        let mut e = protection::Interchange::new(root);
        who.iter().for_each(|&i| e.record(&pk(i), (5 + i as u32) << 20));
        std::fs::write(&file, with_records(&e)).unwrap();
    };
    *host.luks.lock().unwrap() = None; // lost
    let start = ["", "3", "", "2", "n"];
    let stopped = |answers: &[&'static str], why: &str| {
        let mut input = start.to_vec();
        input.extend(answers);
        input.extend(["", "p"]);
        let text = go(&host, &input);
        assert!(text.contains("STOPPED: ") && text.contains(why), "want {why:?}: {text}");
        assert!(host.luks.lock().unwrap().is_none(), "nothing was erased: {text}");
        text
    };
    // A key was in a signer: no export, one of another chain, and one that was cut.
    stopped(&["y"], "the top folder of the PUBLIC stick has no EIP-8559 export");
    export([1; 32], &[0, 1]);
    stopped(&["y"], "has no EIP-8559 export with these keys");
    export([0x21; 32], &[0, 1]);
    let whole = std::fs::read(&file).unwrap();
    std::fs::write(&file, &whole[..whole.len() - 5]).unwrap();
    stopped(&["y"], "export.json on the stick cannot be read: it is not complete JSON");
    // One key is missing in it.
    export([0x21; 32], &[0]);
    let text = stopped(&["y", "n"], "export the used leaves of every signer");
    assert!(text.contains("The export does not have the keys with index 1."), "{text}");

    // In no signer: files that are not used are named before anything is built.
    export([1; 32], &[0, 1]);
    std::fs::write(host.public_dir().join("cut.json"), "{").unwrap();
    let mut input = start.to_vec();
    input.extend(["n", "m", "", "p"]);
    let text = go(&host, &input);
    assert!(text.contains("WARNING: export.json was not used: it is for another chain than Test Net"), "{text}");
    assert!(text.contains("WARNING: cut.json was not read: it is not complete JSON"), "{text}");
    std::fs::remove_file(host.public_dir().join("cut.json")).unwrap();

    // An export of these keys counts, whatever the operator says.
    for answer in ["y", "n"] {
        *host.luks.lock().unwrap() = None;
        export([0x21; 32], &[0, 1]);
        let text = go(&host, &recover_input(&start, &[answer]));
        assert!(text.contains("The used leaves in export.json (EIP-8559) are taken over."), "{text}");
        assert!(text.contains("Every rebuilt key matches the earlier one."), "{text}");
        for i in [0, 1] {
            let leaf = (5 + i) << 20;
            assert_eq!(leaves(&host, i), [(leaf, leaf)], "index {i}");
            assert_eq!(records_in(&host.ks(), i), (1, 1), "the blocks and attestations too");
        }
    }
    done_with(host);
}

/// A backup stick has no place for an export, so recover asks for the stick that has it.
#[test]
fn recover_from_a_backup_takes_the_export_of_a_signer() {
    let host = keys_and_sdb("recover-backup-export");
    sign(&host, &["", "m", "p"]);
    first_backup(&host);
    let used = [leaves(&host, 0), leaves(&host, 1)];
    let keys = read_manifest(&host.ks()).unwrap().keys;
    let mut e = protection::Interchange::new([0x21; 32]);
    for k in &keys {
        e.record(&pqkeygen_core::hex::decode_array(&k.pubkey).unwrap(), 9 << 20);
    }
    let file = host.stick().join("export.json");
    *host.luks.lock().unwrap() = None; // lost
    // Disks: sdx, sdy, sdz with the export, sdb the backup, which is not offered for the export.
    let start = ["", "3", "", "4", LUKS, "n"];
    let mut stop = start.to_vec();
    stop.extend(["y", "", "3", "", "p"]);
    let text = go(&host, &stop);
    assert!(text.contains("STOPPED: the top folder of the stick has no EIP-8559 export"), "{text}");
    std::fs::write(&file, "{").unwrap();
    assert!(go(&host, &stop).contains("STOPPED: export.json on the stick cannot be read"));
    std::fs::write(&file, with_records(&e)).unwrap();
    let text = go(&host, &recover_input(&start, &["y", "", "3"]));
    assert!(text.contains("The used leaves in export.json (EIP-8559) are taken over."), "{text}");
    for i in [0, 1] {
        let mut got = leaves(&host, i);
        got.sort_unstable();
        let mut want = used[i as usize].clone();
        want.push((9 << 20, 9 << 20));
        assert_eq!(got, want, "index {i}: the registration and the export");
    }
    done_with(host);
}

/// A restore names an export that it does not use.
#[test]
fn restore_names_an_export_of_another_chain() {
    let host = keys_and_sdb("restore-chain");
    first_backup(&host);
    host.lose_ks();
    host.spare("sdc");
    let mut e = protection::Interchange::new([1; 32]);
    e.record(&[9; 40], 5);
    std::fs::write(host.public_dir().join("export.json"), e.to_json()).unwrap();
    let text = go(&host, &restore_input("n", &NEW_SDC));
    let last = text.split("==== restored").last().unwrap();
    assert!(last.contains("WARNING: export.json was not used: it is for another chain"), "{text}");
    done_with(host);
}

/// The keys of a mnemonic that this run made are in no signer, so the last screen does not ask.
#[test]
fn new_keys_are_in_no_signer() {
    let art = art();
    let host = Fake::new("no-signer");
    host.used_public(Fs::Fat32);
    bring(&host, &[(1, Some(0), 0)]);
    let mut input = vec!["", "1", "y", "3", "", "", "", "", "", "16", "", PW, PW];
    input.extend([""; 25]);
    input.push(art.as_str());
    input.extend(new_sticks());
    input.extend(["r", "1"]);
    input.extend(SIGN);
    let text = go(&host, &input);
    assert!(text.contains("REGISTERED: 1 validators") && !text.contains(IN_SIGNER), "{text}");
    done_with(host);
}

/// [Enter] alone at "Again" shows a password on a screen of its own, and nothing else can be asked for by a letter.
#[test]
fn a_typed_password_can_be_looked_at() {
    let host = Fake::new("look");
    let mut input = details_input();
    // Each of the three: typed, looked at twice or once, typed again. The passphrase is `s`, a letter like another one.
    input.extend([PW, "", "", "", "", PW, "12", MNEMONIC, "", "s", "", "", "s"]);
    input.extend(LOOK);
    input.extend(["", "1", "ERASE", "luks\tpassphrase", "", "", "luks\tpassphrase", "m", "", "p"]);
    let text = go(&host, &input);
    let shown: Vec<&str> = text.split("[clear]").filter(|s| s.contains("==== what you typed")).collect();
    assert_eq!(shown.len(), 4, "{text}");
    for (screen, want) in shown.iter().zip([
        "Length 21, without the empty lines around it:\n\ncorrect horse battery\n\n[Enter] hide it: <>\n",
        "Length 21, without the empty lines around it:\n\ncorrect horse battery\n\n[Enter] hide it: <>\n",
        "Length 1, without the empty lines around it:\n\ns\n\n[Enter] hide it: <>\n",
        "Length 15, without the empty lines around it:\n\nluks?passphrase\n\n[Enter] hide it: <>\n",
    ]) {
        assert!(screen.trim_end().ends_with(want.trim_end()), "Enter clears it at once: {screen}");
    }
    // The station prints a password nowhere else. What the script typed is in <>.
    let printed: String = text.split("[clear]").filter(|s| !s.contains("==== what you typed")).collect();
    assert!(!printed.replace(&format!("<{PW}>"), "").contains(PW), "{text}");
    assert!(State::load(&host.ks()).unwrap().unwrap().passphrase, "s was the passphrase: {text}");
    done_with(host);

    // A serial line can have a log, so it shows no password: an empty line is a wrong entry there.
    let host = Fake::new("look-serial");
    let mut input = details_input();
    input.extend([PW, "", "m", "", "p"]);
    let mut term = Script::new(&input);
    term.own_screen = false;
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("Again ([m] menu): <>\nThe two entries differ."), "{text}");
    assert!(!text.contains("what you typed") && !text.contains("to see it"), "{text}");
    done_with(host);
}

/// Every question for a password says which keyboard it is.
#[test]
fn passwords_name_the_keyboard() {
    let host = keys_and_sdb("keyboard");
    first_backup(&host);
    host.spare("sdc");
    let mut texts = vec![go(&host, &restore_input("n", &["1", "ERASE", "m", "", "p"]))];
    texts.push(go(&host, &["", "4", "", "1", LUKS, PW, "s", "", "p"]));
    texts.push(create_from_mnemonic(&Fake::new("keyboard-new")).text());
    for text in texts {
        for screen in text.split("[clear]").filter(|s| s.contains("assword ([m]") || s.contains("assphrase, [Enter]")) {
            let first = ["assword ([m]", "assphrase, [Enter]"].iter().filter_map(|p| screen.find(p)).min().unwrap();
            assert!(screen[..first].contains(KEYBOARD), "above the first question: {screen}");
        }
    }
    done_with(host);
}

/// Menu 4: a typing error in the password is no damaged key.
#[test]
fn check_asks_for_a_wrong_password_again() {
    let host = Fake::new("check-typo");
    create_from_mnemonic(&host);
    let text = go(&host, &["", "4", "", "1", LUKS, "correct horse batterz", "", PW, "s", "", "p"]);
    assert_eq!(text.matches("does not open the first keystore").count(), 1, "{text}");
    assert!(text.contains("Check PASSED") && !text.contains("FAIL"), "{text}");
    let text = go(&host, &["", "4", "", "1", LUKS, "correct horse batterz", "c", "s", "", "p"]);
    assert_eq!(text.matches("the password does not open the keystore").count(), 2, "{text}");
    assert!(text.contains("Check FAILED"), "{text}");
    done_with(host);
}

/// Every entry that changed can be read on a screen of 25 rows before the word is typed, and the question says how many.
#[test]
fn changed_validators_stay_on_the_screen() {
    let list = |swap: u32| -> Vec<_> { (0..8u8).map(|n| (n + 1, Some(u32::from(n) ^ swap), 0)).collect() };
    let host = with_list("changed-rows", &list(0));
    bring(&host, &list(1));
    let text = register_run(&host, &["", "", "m", "", "p"]);
    assert!(text.contains("8 of 8 validators CHANGED since the list or the registration before."), "{text}");
    assert!(text.contains("8 of 8 validators CHANGED. Type CHANGE if that is right ([m] menu): <m>"), "{text}");
    let shown = text.split("[Enter] show the validators, page ").skip(1).collect::<Vec<_>>();
    assert_eq!(shown.len(), 2, "{text}");
    for page in &shown {
        // From the header to the next question.
        let page = page.split_once("<>\n").unwrap().1;
        let page = page.split("Type CHANGE").next().unwrap();
        let rows: usize = page.lines().map(|l| l.len().div_ceil(80).max(1)).sum();
        assert!(rows < 25, "{rows} rows: {page}");
    }
    assert_eq!(text.matches("CHANGED: the validator of index").count(), 8, "{text}");
    done_with(host);
}

/// The first screen of a run says what to have at hand, and the last one what to keep and what comes next.
#[test]
fn the_first_and_the_last_screen_of_a_run() {
    let host = Fake::new("ends");
    host.spare("sdb");
    for menu in ["1", "2"] {
        let text = go(&host, &["", menu, "m", "", "p"]);
        assert!(text.contains(NEEDS), "before the first question: {text}");
    }
    assert!(!go(&host, &["", "6", "m", "", "p"]).contains(NEEDS));
    let mut input = details_input();
    input.extend([PW, PW, "12", MNEMONIC, "", ""]);
    input.extend(LOOK);
    input.extend(["", "1", "ERASE", LUKS, LUKS, "", "1", "f", "ERASE", "", "", ""]);
    let text = go(&host, &input);
    let last = text.rsplit("[Enter] eject the USB disks").next().unwrap();
    assert!(last.contains("It has NO BACKUP. To make one, pick 7 in the menu."), "{text}");
    assert!(last.contains("Next: when your network has a registration contract, pick 6"), "{text}");
    // With a backup, made now or earlier, there is no such line.
    let host = keys_and_sdb("ends-backup");
    first_backup(&host);
    let text = sign(&host, &["", "m", "p"]);
    let last = text.rsplit("[Enter] eject the USB disks").next().unwrap();
    assert!(!last.contains("NO BACKUP") && last.contains("Backup stick    secret."), "{text}");
    assert!(last.contains("Next: check the registration file on your online computer"), "{text}");
    done_with(host);
}

/// An export that is only on one of the other sticks counts in a restore and in a recover, also without a registration
/// beside it. One that cannot be read stops both, or is named.
#[test]
fn an_export_on_another_stick_counts() {
    let host = keys_and_sdb("extra-export");
    first_backup(&host);
    let keys = read_manifest(&host.ks()).unwrap().keys;
    let mut e = protection::Interchange::new([0x21; 32]);
    for k in &keys {
        e.record(&pqkeygen_core::hex::decode_array(&k.pubkey).unwrap(), 9 << 20);
    }
    let whole = with_records(&e);
    let file = host.stick().join("export.json");
    // The network and the list of such a stick are not used, so a bad one does no harm.
    std::fs::write(host.stick().join("validators.json"), "{}").unwrap();
    host.lose_ks();
    let sdc = host.spare("sdc");
    // Disks: sdy, sdz with the export, sdb the backup, sdc.
    let restore = |signed: &'static str, more: &[&'static str]| {
        let mut v = vec!["", "8", "", "3", LUKS, PW, signed, "y", "", "2", "n", "", "1"];
        v.extend(more);
        v
    };
    std::fs::write(&file, &whole[..whole.len() - 5]).unwrap();
    let text = go(&host, &restore("y", &["", "p"]));
    assert!(text.contains("NOT READ     export.json: it is not complete JSON"), "{text}");
    assert!(text.contains("STOPPED: export.json (extra stick 1) on the stick cannot be read"), "{text}");
    let text = go(&host, &restore("n", &["", "m", "", "p"]));
    assert!(text.contains("WARNING: export.json (extra stick 1) was not read: it is not complete JSON"), "{text}");
    assert!(host.spare_luks("sdc").is_none(), "nothing was erased");
    std::fs::write(&file, &whole).unwrap();
    let mut input = restore("y", &[""]);
    input.extend(NEW_SDC);
    let text = go(&host, &input);
    assert!(text.contains("0 new registration files of these keys.\nUsed leaves  export.json (EIP-8559)"), "{text}");
    assert!(text.contains("The used leaves in export.json (extra stick 1) (EIP-8559) are taken over."), "{text}");
    for i in [0, 1] {
        assert_eq!((leaves_in(&sdc, i), records_in(&sdc, i)), (vec![(9 << 20, 9 << 20)], (1, 1)), "restore, {i}");
    }

    // Recover, from the PUBLIC USB (disk 2) and from the backup (disk 4). The stick with the export is disk 3.
    std::fs::remove_file(host.root.join("sdx.out")).unwrap();
    for (from, start) in [("PUBLIC", vec!["", "3", "", "2"]), ("backup", vec!["", "3", "", "4", LUKS])] {
        *host.luks.lock().unwrap() = None; // lost
        let start = [start, vec!["y", "", "3", "n"]].concat();
        std::fs::write(&file, "{").unwrap();
        let stop = [start.clone(), vec!["y", "", "p"]].concat();
        let text = go(&host, &stop);
        assert!(text.contains("STOPPED: export.json (extra stick 1) on the stick cannot be read"), "{from}: {text}");
        let named = [start.clone(), vec!["n", "m", "", "p"]].concat();
        let text = go(&host, &named);
        assert!(text.contains("WARNING: export.json (extra stick 1) was not read"), "{from}: {text}");
        std::fs::write(&file, &whole).unwrap();
        let text = go(&host, &recover_input(&start, &["y"]));
        assert!(text.contains("Every rebuilt key matches the earlier one."), "{from}: {text}");
        for i in [0, 1] {
            let got = (leaves(&host, i), records_in(&host.ks(), i));
            assert_eq!(got, (vec![(9 << 20, 9 << 20)], (1, 1)), "{from}, {i}");
        }
    }
    done_with(host);
}

/// The graphics chip of the processor is ready first, the card two rounds later.
#[test]
fn the_search_waits_for_every_gpu() {
    let search = |adapters: &dyn Fn(usize) -> Vec<&'static str>, gpus: &dyn Fn(usize) -> usize| {
        let round = Cell::new(0);
        let found = settled(
            &|| adapters(round.get()).into_iter().map(String::from).collect(),
            &|| (CPU, vec!["a GPU".to_string(); gpus(round.get())]),
            &|| round.set(round.get() + 1),
        );
        (found.1.len(), round.get())
    };
    let (chip, card, no_driver) = ("8086:46d1 (driver i915)", "1002:7480 (driver amdgpu)", "1002:7480 (driver none)");
    let late = |n: usize| if n < 2 { vec![no_driver, chip] } else { vec![card, chip] };
    assert_eq!(search(&late, &|n| if n < 3 { 1 } else { 2 }), (2, 3));
    assert_eq!(search(&|_| vec![], &|_| 0), (0, 0), "nothing to wait for");
    assert_eq!(search(&|_| vec![card, chip], &|_| 1), (1, 3), "one of them cannot build keys");
    assert_eq!(search(&|_| vec![no_driver], &|_| 0), (0, 15), "the driver never comes");
}

#[test]
fn check_again_looks_for_gpus_again_and_a_bad_gpu_leaves_the_cpu() {
    static ROUND: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    fn find() -> (Spec, Vec<String>) {
        let n = ROUND.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // The tests have no such backend, so it does not open.
        (Spec { kind: Kind::Metal, device: Some(n) }, vec!["a GPU".into(); n + 1])
    }
    let host = Fake::new("gpus");
    let term = Script::new(&["r", ""]);
    let mut st = station(&term, &host);
    st.find_gpus = find;
    st.self_check().unwrap();
    let text = term.text();
    assert!(text.contains("a GPU (keys are built on metal:0)"), "{text}");
    assert!(text.contains("a GPU; a GPU (keys are built on metal:1)"), "{text}");
    st.speed().unwrap();
    assert_eq!(st.spec_name(), "cpu");
    let note = st.note.take();
    assert!(note.contains("metal:1 cannot build keys: ") && note.contains("The CPU builds them."), "{note}");
    let _ = std::fs::remove_dir_all(&host.root);
}

const VULKAN: Spec = Spec { kind: Kind::Vulkan, device: Some(1) };

fn trial(line: &str) -> Result<Trial, String> {
    Ok(Trial::parse(line).unwrap())
}

fn hip_wins(s: Spec) -> Result<Trial, String> {
    trial(if s.kind == Kind::Hip {
        "speed hip:0 1e-4 1e-9 false Card H"
    } else {
        "speed vulkan:1 2e-4 1e-9 false Card V"
    })
}

/// A station with an AMD GPU, where HIP is the faster one.
fn amd_station<'a>(term: &'a Script, host: &'a Fake) -> Station<'a> {
    let mut st = station(term, host);
    st.find_gpus = || (VULKAN, vec!["vulkan:1 a GPU | driver | DISCRETE_GPU".into()]);
    st.rival = || Some(Spec { kind: Kind::Hip, device: None });
    st.try_backend = hip_wins;
    st.open = |_| Ok(Box::new(Cpu::new(0)));
    st
}

/// With HIP and Vulkan the faster one builds, and the screen shows both. One that does not run is named, and the other
/// one builds. If neither runs, the CPU does.
#[test]
fn the_faster_backend_builds() {
    fn vulkan_wins(s: Spec) -> Result<Trial, String> {
        if s.kind == Kind::Hip { trial("speed hip:0 3e-4 1e-9 false Card H") } else { hip_wins(s) }
    }
    fn no_hip(s: Spec) -> Result<Trial, String> {
        if s.kind == Kind::Hip { Err("no GPU found".into()) } else { hip_wins(s) }
    }
    fn none(_: Spec) -> Result<Trial, String> {
        Err("no answer in 120 s".into())
    }
    const OFF: &str = "does not run on this GPU: ";
    type Case = (fn(Spec) -> Result<Trial, String>, &'static str, String);
    let hip =
        |time: &str| format!("ROCm (hip:0)       {time} for one pass of a full key\n                   on Card H");
    let vulkan = "Vulkan (vulkan:1)  0:15:27 for one pass of a full key\n                   on Card V";
    let gap = "\n                 ";
    let cases: [Case; 4] = [
        (hip_wins, "ROCm (hip:0)", format!("{}{gap}{vulkan}", hip("0:07:46"))),
        (vulkan_wins, "Vulkan (vulkan:1)", format!("{}{gap}{vulkan}", hip("0:23:08"))),
        (no_hip, "Vulkan (vulkan:1)", format!("ROCm (hip)         {OFF}no GPU found{gap}{vulkan}")),
        (
            none,
            "cpu",
            format!("ROCm (hip)         {OFF}no answer in 120 s{gap}Vulkan (vulkan:1)  {OFF}no answer in 120 s"),
        ),
    ];
    let host = Fake::new("rivals");
    for (try_backend, want, lines) in cases {
        let term = Script::new(&[""]);
        let mut st = amd_station(&term, &host);
        st.try_backend = try_backend;
        st.self_check().unwrap();
        let text = term.text();
        assert!(text.contains("GPU            vulkan:1 a GPU\n"), "{text}");
        assert!(text.contains("The speed test picks ROCm (hip) or Vulkan (vulkan:1)."), "{text}");
        st.speed().unwrap();
        st.say_backend();
        let text = term.text();
        assert!(text.contains(&format!("Backend          {want}\nSpeed test       {lines}\n")), "{text}");
        // As after a build in which every backend failed.
        st.try_backend = |_| panic!("measured once");
        st.speed().unwrap();
    }
    let term = Script::new(&[""]);
    let mut st = amd_station(&term, &host);
    st.find_gpus = || (CPU, vec![]);
    st.self_check().unwrap();
    let text = term.text();
    assert!(text.contains("The speed test tries ROCm (hip). If it fails, the CPU builds the keys."), "{text}");
    let _ = std::fs::remove_dir_all(&host.root);
}

/// The CPU's work under the name of another backend, with a fault.
struct Faulty {
    cpu: Cpu,
    kind: Kind,
    fault: Bad,
}

#[derive(Clone, Copy, PartialEq)]
enum Bad {
    No,
    /// An error after some calls.
    Error(usize),
    /// Every call has a wrong node.
    Nodes,
    /// The first key of the process has one wrong node, number 700, which the sample can miss. The others have number 5
    /// wrong, which it cannot miss. An error after some calls.
    Rare(usize),
    /// leanVRF is wrong, and by then nobody can delete the leanXMSS checkpoints in [`LOCKED`].
    Vrf,
}

static FIRST: Mutex<Option<[u8; 20]>> = Mutex::new(None);
static LOCKED: Mutex<Option<PathBuf>> = Mutex::new(None);

fn mode(dir: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
}

impl SubtreeBackend for Faulty {
    fn info(&self) -> pqkeygen_backend::BackendInfo {
        let vrf = self.fault == Bad::Vrf;
        let device_kind = pqkeygen_backend::DeviceKind::DiscreteGpu;
        pqkeygen_backend::BackendInfo {
            kind: self.kind.name(),
            device_kind,
            vrf_auto_on_device: vrf,
            ..self.cpu.info()
        }
    }
    fn xmss_subtree_roots(
        &mut self,
        job: &pqkeygen_backend::XmssJob,
        js: std::ops::Range<u32>,
        out: &mut [[u8; 20]],
    ) -> pqkeygen_backend::Result<()> {
        if let Bad::Error(left) | Bad::Rare(left) = &mut self.fault {
            if *left == 0 {
                return Err(pqkeygen_backend::Error::Device("the card is gone".into()));
            }
            *left -= 1;
        }
        self.cpu.xmss_subtree_roots(job, js.clone(), out)?;
        match self.fault {
            Bad::Rare(_) => {
                let first = *FIRST.lock().unwrap().get_or_insert(*job.public_param()) == *job.public_param();
                let bad = if first { 700 } else { 5 };
                if js.contains(&bad) {
                    out[(bad - js.start) as usize][5] ^= 1;
                }
            }
            Bad::Nodes => out[0][0] ^= 1,
            _ => {}
        }
        Ok(())
    }
    fn vrf_subtree_roots(
        &mut self,
        job: &VrfJob,
        js: std::ops::Range<u64>,
        out: &mut [[u8; 40]],
    ) -> pqkeygen_backend::Result<()> {
        self.cpu.vrf_subtree_roots(job, js, out)?;
        if self.fault == Bad::Vrf {
            out[0][0] ^= 1;
            let root = LOCKED.lock().unwrap().clone().unwrap();
            for key in std::fs::read_dir(&root).unwrap().flatten() {
                for d in std::fs::read_dir(key.path()).unwrap().flatten() {
                    if d.file_name().to_string_lossy().starts_with("xmss") {
                        mode(&d.path(), 0o500);
                    }
                }
            }
        }
        Ok(())
    }
    fn wipe(&mut self) -> pqkeygen_backend::Result<()> {
        Ok(())
    }
}

type OpenResult = Result<Box<dyn SubtreeBackend>, String>;

fn faulty(kind: Kind, fault: Bad) -> OpenResult {
    Ok(Box::new(Faulty { cpu: Cpu::new(0), kind, fault }))
}

/// HIP with this fault, and every other backend without one.
macro_rules! hip_is {
    ($fault:expr) => {
        |s: Spec| faulty(s.kind, if s.kind == Kind::Hip { $fault } else { Bad::No })
    };
}

fn pubkeys(host: &Fake) -> Vec<String> {
    read_manifest(&host.ks()).unwrap().keys.iter().map(|k| k.pubkey.clone()).collect()
}

/// Up to the start of the build.
fn two_keys_input(b: &'static str) -> Vec<&'static str> {
    let mut input = details_input();
    input[8] = b;
    input.extend([PW, PW, "12", MNEMONIC, "", ""]);
    input.extend(usb_input());
    input
}

/// 5 in the menu, up to the start of the build. With `keys`, a finished key checks the password.
fn resume_input(keys: bool) -> Vec<&'static str> {
    let mut input = vec!["5", "", "1", LUKS, "12", MNEMONIC, "", PW];
    if !keys {
        input.push(PW);
    }
    input.extend(["", "", "", ""]);
    input
}

/// Runs an AMD station, and returns its text.
fn amd_run(host: &Fake, open: fn(Spec) -> OpenResult, input: &[&str]) -> String {
    let term = Script::new(input);
    let mut st = amd_station(&term, host);
    st.open = open;
    if let Err(e) = st.main() {
        panic!("{e}\n{}", term.text());
    }
    term.text()
}

/// The screen with the last STOPPED. It fits on 25 rows of 80 columns.
fn stopped(text: &str) -> &str {
    let at = text.rfind("STOPPED: ").unwrap_or_else(|| panic!("{text}"));
    let start = text[..at].rfind("[clear]").unwrap();
    let end = text[at..].find("back to the menu: ").unwrap() + at;
    let screen = &text[start + 7..end];
    let rows: usize = screen.lines().map(|l| l.chars().count().div_ceil(80).max(1)).sum();
    assert!(rows <= 25, "{rows} rows: {screen}");
    screen
}

fn record_version(host: &Fake) -> serde_json::Value {
    let text = std::fs::read(host.ks().join(state::RUN_RECORD)).unwrap();
    serde_json::from_slice::<serde_json::Value>(&text).unwrap()["version"].clone()
}

/// The run of `host` has ended for good: it is refused in a new session too, and nothing signs with its keys.
fn refused(host: &Fake) {
    assert_eq!(record_version(host), "failed");
    assert!(crate::register::may_sign(&host.ks()).unwrap_err().contains("this run had a wrong node"));
    for choice in ["5", "4"] {
        let input = ["", choice, "", "1", LUKS, "", "p"];
        let text = amd_run(&Fake::at(host.root.clone()), |_| panic!("no build"), &input);
        assert!(stopped(&text).contains("this run had a wrong node"), "{text}");
    }
}

fn right_keys(b: &'static str) -> Vec<String> {
    let host = Fake::new(&format!("right-{b}-{:?}", std::thread::current().id()));
    let mut input = two_keys_input(b);
    input.extend(["", ""]);
    run(&Script::new(&input), &host).unwrap();
    let keys = pubkeys(&host);
    std::fs::remove_dir_all(&host.root).unwrap();
    assert_eq!(keys.len(), 2);
    keys
}

/// A backend that does not open, or gives an error in a build: the run stops. Resume goes on with the other one from the
/// same checkpoints, and the manifest names both.
#[test]
fn after_a_backend_error_resume_uses_the_other_one() {
    let want = right_keys("16");
    let closed: fn(Spec) -> OpenResult =
        |s| if s.kind == Kind::Hip { Err("it does not open".into()) } else { faulty(s.kind, Bad::No) };
    for (open, why, both) in [(closed, "it does not open", false), (hip_is!(Bad::Error(1)), "the card is gone", true)] {
        let host = Fake::new("backend-error");
        let mut input = two_keys_input("16");
        input.push("");
        input.extend(resume_input(false));
        input.extend(["", ""]);
        let text = amd_run(&host, open, &input);
        let screen = stopped(&text);
        assert!(screen.contains("ROCm (hip:0) failed while it built ") && screen.contains(why), "{screen}");
        assert!(screen.contains("Resume goes on with Vulkan (vulkan:1) and keeps what is built."), "{screen}");
        assert!(text.contains("DONE: 2 validator keys"), "{text}");
        assert_eq!(pubkeys(&host), want);
        let keys = read_manifest(&host.ks()).unwrap().keys;
        assert_eq!(keys.iter().map(|k| k.backend.contains("hip: ")).collect::<Vec<_>>(), [both, false]);
        assert!(keys.iter().all(|k| k.backend.contains("vulkan: ") && !k.cpu_only()));
        let _ = std::fs::remove_dir_all(&host.root);
    }
}

/// A run of two keys of height 20 on [`Bad::Rare`] HIP, until the sample of the first key misses its wrong node. The HIP
/// of the test holds [`FIRST`], so only one test at a time can do this.
fn rare_run(open: fn(Spec) -> OpenResult) -> (Fake, String) {
    static ONE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    for _ in 0..40 {
        *FIRST.lock().unwrap() = None;
        let n = ONE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let host = Fake::new(&format!("rare-{n}"));
        let mut input = two_keys_input("20");
        input.extend(["", "p"]);
        let text = amd_run(&host, open, &input);
        assert!(!text.contains("DONE:"), "{text}");
        if pubkeys(&host).len() == 1 {
            return (host, text);
        }
        // The sample had it. Nothing else is from HIP.
        assert!(stopped(&text).contains("a node of index 0 is wrong") && record_version(&host) == 3, "{text}");
        std::fs::remove_dir_all(&host.root).unwrap();
    }
    panic!("the sample always had node 700");
}

/// A new session on `host` that resumes the run. `keys`: it has a finished key.
fn resume_again(host: &Fake, keys: bool, open: fn(Spec) -> OpenResult, end: &[&'static str]) -> String {
    let mut input = vec![""];
    input.extend(resume_input(keys));
    input.extend(end);
    amd_run(&Fake::at(host.root.clone()), open, &input)
}

/// As [`resume_again`], for a run that is refused before the last question.
fn resume_refused(host: &Fake) {
    let mut input = vec![""];
    let r = resume_input(true);
    input.extend(&r[..r.len() - 1]);
    input.extend(["", "p"]);
    let text = amd_run(&Fake::at(host.root.clone()), |_| panic!("no build"), &input);
    assert!(!text.contains("DONE:"), "{text}");
    let screen = stopped(&text);
    assert!(screen.contains("THE KEYS OF THIS RUN CAN BE WRONG") && screen.contains("index 0\n"), "{screen}");
    refused(host);
}

fn set_version(host: &Fake, version: serde_json::Value) {
    let file = host.ks().join(state::RUN_RECORD);
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    v["version"] = version;
    std::fs::write(file, v.to_string()).unwrap();
}

/// HIP gives a wrong node that the sample of the first key misses. The second key fails its check: the run ends for good,
/// and the first key is named. It holds after a restart, also if the power went before the mark was written.
///
/// Then the same with an error of HIP near the end of the second key, which Vulkan finishes: a good backend finds the
/// wrong node of the bad one.
#[test]
fn a_wrong_node_ends_a_run_with_finished_gpu_keys() {
    let want = right_keys("20");
    let (host, text) = rare_run(hip_is!(Bad::Rare(9999)));
    assert_ne!(pubkeys(&host)[0], want[0], "the key is wrong, and only the check of the other one says so");
    let screen = stopped(&text);
    assert!(screen.contains("a node of index 1 is wrong.") && screen.contains("Finished keys: index 0\n"), "{screen}");
    assert!(screen.contains("Keys that this GPU built in other runs can be wrong too."), "{screen}");
    refused(&host);
    set_version(&host, 3.into());
    resume_refused(&host);
    std::fs::remove_dir_all(&host.root).unwrap();

    // 4 calls in pass 1 and 5 in pass 2 for each key: all but the last call of key 1.
    let (host, text) = rare_run(hip_is!(Bad::Rare(17)));
    assert!(stopped(&text).contains("ROCm (hip:0) failed") && record_version(&host) == 3, "{text}");
    let text = resume_again(&host, true, |s| faulty(s.kind, Bad::No), &["", "p"]);
    assert!(!text.contains("DONE:"), "{text}");
    assert!(stopped(&text).contains("THE KEYS OF THIS RUN CAN BE WRONG"), "{text}");
    refused(&host);
    std::fs::remove_dir_all(&host.root).unwrap();
}

/// A wrong node in the first key: no finished key is in doubt. Resume builds the key again from zero, without the backends
/// that had a part in it. The power can go at any step before that.
#[test]
fn the_units_of_a_failed_key_are_never_used() {
    let want = right_keys("16");
    for step in ["none", "before the rename", "after the rename", "half deleted", "units deleted"] {
        let host = Fake::new("cut-steps");
        let mut input = two_keys_input("16");
        input.push("");
        if step == "none" {
            input.extend(resume_input(false));
            input.extend(["", ""]);
            let text = amd_run(&host, hip_is!(Bad::Nodes), &input);
            let screen = stopped(&text);
            assert!(screen.contains("a node of index 0 is wrong. What was built of this key is deleted."), "{screen}");
            assert!(screen.contains("Resume builds it again with Vulkan (vulkan:1)."), "{screen}");
            assert_eq!(pubkeys(&host), want);
            assert!(!read_manifest(&host.ks()).unwrap().keys.iter().any(|k| k.backend.contains("hip")));
            std::fs::remove_dir_all(&host.root).unwrap();
            continue;
        }
        // The core stops with its note beside the units, and the station does nothing.
        input.push("p");
        let text = amd_run(&host, hip_is!(Bad::Error(1)), &input);
        assert!(stopped(&text).contains("failed while it built"), "{text}");
        let root = host.ks().join(CKPT_DIR);
        let path = Path::validator(560048, 0).unwrap();
        let dir = root.join("560048-0-0");
        std::fs::write(dir.join("failed"), "wrong node\n").unwrap();
        assert!(keygen::had_wrong_node(&root, &path).unwrap());
        if step != "before the rename" {
            keygen::set_aside(&root, &path).unwrap();
            assert!(!dir.exists());
        }
        let aside = root.join("560048-0-0.failed-0");
        if step.ends_with("deleted") {
            for d in std::fs::read_dir(&aside).unwrap().flatten().filter(|d| d.path().is_dir()) {
                std::fs::remove_dir_all(d.path()).unwrap();
                if step == "half deleted" {
                    break;
                }
            }
        }
        // Vulkan is the one to build. HIP may not open: it had a part in the key.
        let open: fn(Spec) -> OpenResult =
            |s| if s.kind == Kind::Hip { panic!("HIP is out") } else { faulty(s.kind, Bad::No) };
        let text = resume_again(&host, false, open, &["", ""]);
        assert!(text.contains("DONE: 2 validator keys"), "{step}: {text}");
        assert_eq!(pubkeys(&host), want, "{step}");
        assert!(!read_manifest(&host.ks()).unwrap().keys.iter().any(|k| k.backend.contains("hip")), "{step}");
        assert!(!aside.exists(), "{step}");
        std::fs::remove_dir_all(&host.root).unwrap();
    }
}

/// Checkpoints that cannot be deleted end the run: nothing is certain then.
#[test]
fn a_failed_key_that_cannot_be_deleted_ends_the_run() {
    let host = Fake::new("no-delete");
    *LOCKED.lock().unwrap() = Some(host.ks().join(CKPT_DIR));
    let mut input = two_keys_input("16");
    input.extend(["", "p"]);
    let text = amd_run(&host, hip_is!(Bad::Vrf), &input);
    let screen = stopped(&text);
    assert!(
        screen.contains("its checkpoints could not be deleted") && screen.contains("Finished keys: none"),
        "{screen}"
    );
    refused(&host);
    std::process::Command::new("chmod").args(["-R", "u+rwX"]).arg(&host.root).status().unwrap();
    std::fs::remove_dir_all(&host.root).unwrap();
}

/// Finished keys that the CPU alone built are not in doubt. A key that a GPU can have had a part in is.
#[test]
fn keys_of_the_cpu_alone_do_not_end_a_run() {
    let want = right_keys("16");
    for certain in [true, false] {
        let host = Fake::new("cpu-keys");
        let mut input = two_keys_input("16");
        input.extend(["", "p"]);
        // A machine without a GPU. Each key takes two calls.
        let term = Script::new(&input);
        let mut st = station(&term, &host);
        st.open = |_| faulty(Kind::Cpu, Bad::Error(3));
        st.main().unwrap();
        drop(st);
        assert_eq!(pubkeys(&host), want[..1]);
        if !certain {
            let file = host.ks().join(MANIFEST);
            let text = std::fs::read_to_string(&file).unwrap();
            let m = text.replacen("\"backend\": \"cpu: ", "\"backend\": \"unknown + cpu: ", 1);
            assert_ne!(m, text);
            std::fs::write(&file, m).unwrap();
        }
        let mut input = vec![""];
        input.extend(resume_input(true));
        input.push("");
        if certain {
            input.extend(resume_input(true));
            input.extend(["", ""]);
        } else {
            input.push("p");
        }
        let text = amd_run(&Fake::at(host.root.clone()), hip_is!(Bad::Nodes), &input);
        let screen = stopped(&text);
        if certain {
            assert!(screen.contains("a node of index 1 is wrong. What was built of this key is deleted."), "{screen}");
            assert!(text.contains("DONE: 2 validator keys"), "{text}");
            assert_eq!(pubkeys(&host), want);
        } else {
            assert!(screen.contains("THE KEYS OF THIS RUN CAN BE WRONG"), "{screen}");
            refused(&host);
        }
        std::fs::remove_dir_all(&host.root).unwrap();
    }
}

/// The speed test before a resume finds a wrong node. A run with a finished GPU key ends. One without goes on, and stays
/// good for the rest of the session. A glitch of the CPU in the speed test ends nothing.
#[test]
fn a_wrong_node_in_the_speed_test_counts_for_earlier_sessions() {
    fn bad_hip(s: Spec) -> Result<Trial, String> {
        if s.kind == Kind::Hip { Err(format!("{WRONG_NODES}, leanXMSS node 0")) } else { hip_wins(s) }
    }
    fn glitch(s: Spec) -> Result<Trial, String> {
        let why = "the CPU of this computer gives different values for one node, leanVRF";
        if s.kind == Kind::Hip { Err(why.into()) } else { hip_wins(s) }
    }
    // Two passes of one call each make a key. (calls of HIP, the speed test, whether the run goes on)
    type Case = (fn(Spec) -> OpenResult, fn(Spec) -> Result<Trial, String>, bool);
    let cases: [Case; 3] = [
        (hip_is!(Bad::Error(3)), bad_hip, false),
        (hip_is!(Bad::Error(1)), bad_hip, true),
        (hip_is!(Bad::Error(3)), glitch, true),
    ];
    for (n, (open, speed_test, goes_on)) in cases.into_iter().enumerate() {
        let host = Fake::new("speed-test");
        let mut input = two_keys_input("16");
        input.extend(["", "p"]);
        stopped(&amd_run(&host, open, &input));
        let finished = pubkeys(&host).len();
        assert_eq!(finished, usize::from(n != 1));

        let mut input = vec![""];
        input.extend(resume_input(finished > 0));
        if goes_on {
            // Case 1 stops once more with a finished key of Vulkan, and the same session goes on after that.
            if n == 1 {
                input.push("");
                input.extend(resume_input(true));
            }
            input.extend(["", ""]);
        } else {
            input.pop();
            input.extend(["", "p"]);
        }
        let again = Fake::at(host.root.clone());
        let term = Script::new(&input);
        let mut st = amd_station(&term, &again);
        st.try_backend = speed_test;
        static OPENED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        OPENED.store(if n == 1 { 0 } else { 1 }, std::sync::atomic::Ordering::SeqCst);
        st.open = |s| {
            let first = OPENED.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
            faulty(s.kind, if first { Bad::Error(3) } else { Bad::No })
        };
        if let Err(e) = st.main() {
            panic!("case {n}: {e}\n{}", term.text());
        }
        drop(st);
        let text = term.text();
        assert_eq!(text.contains("DONE: 2 validator keys"), goes_on, "case {n}: {text}");
        if !goes_on {
            assert!(stopped(&text).contains("the speed test found a wrong node."), "{text}");
            refused(&host);
        }
        std::fs::remove_dir_all(&host.root).unwrap();
    }
}

/// SYCL and Vulkan on an Intel card, as HIP and Vulkan on an AMD card: both times on the screen, the faster one builds,
/// the other one takes over after an error, and a wrong node leaves SYCL out.
#[test]
fn sycl_has_the_same_rules_as_hip() {
    fn sycl_wins(s: Spec) -> Result<Trial, String> {
        trial(if s.kind == Kind::Sycl {
            "speed sycl:0 1e-4 1e-9 false Card S"
        } else {
            "speed vulkan:1 2e-4 1e-9 false Card V"
        })
    }
    fn bad_sycl(s: Spec) -> Result<Trial, String> {
        if s.kind == Kind::Sycl { Err(format!("{WRONG_NODES}, leanVRF")) } else { sycl_wins(s) }
    }
    fn intel_station<'a>(term: &'a Script, host: &'a Fake) -> Station<'a> {
        let mut st = amd_station(term, host);
        st.rival = || Some(Spec { kind: Kind::Sycl, device: None });
        st.try_backend = sycl_wins;
        st
    }
    let host = Fake::new("sycl");
    let term = Script::new(&[""]);
    let mut st = intel_station(&term, &host);
    st.self_check().unwrap();
    assert!(term.text().contains("The speed test picks SYCL (sycl) or Vulkan (vulkan:1)."), "{}", term.text());
    st.speed().unwrap();
    st.say_backend();
    let lines = "Backend          SYCL (sycl:0)\nSpeed test       SYCL (sycl:0)      0:07:46 for one pass of a full key\n                   \
                 on Card S\n                 Vulkan (vulkan:1)  0:15:27 for one pass of a full key\n";
    assert!(term.text().contains(lines), "{}", term.text());
    st.swap_backend();
    assert_eq!(st.spec, VULKAN);
    st.swap_backend();
    assert_eq!(st.spec, Spec { kind: Kind::Sycl, device: Some(0) });
    drop(st);

    let term = Script::new(&[]);
    let mut st = intel_station(&term, &host);
    (st.found, st.spec) = (VULKAN, VULKAN);
    st.try_backend = bad_sycl;
    st.speed().unwrap();
    assert!(st.wrong && st.spec == VULKAN && st.left_out == [Kind::Sycl]);
    drop(st);

    let mut input = two_keys_input("16");
    input.push("");
    input.extend(resume_input(false));
    input.extend(["", ""]);
    let term = Script::new(&input);
    let mut st = intel_station(&term, &host);
    st.open = |s| faulty(s.kind, if s.kind == Kind::Sycl { Bad::Error(0) } else { Bad::No });
    if let Err(e) = st.main() {
        panic!("{e}\n{}", term.text());
    }
    drop(st);
    let text = term.text();
    let screen = stopped(&text);
    assert!(screen.contains("SYCL (sycl:0) failed") && screen.contains("goes on with Vulkan (vulkan:1)"), "{screen}");
    assert_eq!(pubkeys(&host).len(), 2);
    let _ = std::fs::remove_dir_all(&host.root);
}

/// If both fail, resume goes on with the CPU. After a new start the station tries them again, and the operator can take the
/// slower one.
#[test]
fn both_backends_fail_and_the_operator_picks_one() {
    let host = Fake::new("both-fail");
    let mut input = two_keys_input("16");
    input.push("");
    input.extend(resume_input(false));
    input.extend(["", "p"]);
    let term = Script::new(&input);
    let mut st = amd_station(&term, &host);
    st.open = |s| faulty(s.kind, if s.kind == Kind::Cpu { Bad::No } else { Bad::Error(0) });
    st.main().unwrap();
    let text = term.text();
    assert!(
        stopped(&text).contains("Vulkan (vulkan:1) failed") && text.contains("Resume goes on with the CPU"),
        "{text}"
    );
    assert_eq!(st.left_out, [Kind::Hip, Kind::Vulkan]);
    st.try_backend = |_| panic!("both are out");
    st.speed().unwrap();
    assert_eq!(st.spec, CPU);
    st.say_backend();
    assert!(term.text().contains("ROCm               left out until the computer starts again"), "{}", term.text());
    drop(st);

    let mut input = vec![""];
    input.extend(resume_input(false));
    let start = input.pop().unwrap();
    input.extend(["o", start, "", ""]);
    let open: fn(Spec) -> OpenResult =
        |s| if s.kind == Kind::Vulkan { faulty(s.kind, Bad::No) } else { panic!("the operator picked Vulkan") };
    let text = amd_run(&host, open, &input);
    assert!(text.contains("[Enter] start   [o] use Vulkan (vulkan:1)   [m] menu"), "{text}");
    assert!(text.contains("[Enter] start   [o] use ROCm (hip:0)   [m] menu"), "{text}");
    assert_eq!(pubkeys(&host).len(), 2);
    let _ = std::fs::remove_dir_all(&host.root);
}

/// Without a second GPU backend the CPU goes on after resume. A memory fault leaves no backend out.
#[test]
fn a_failed_gpu_stays_out_but_not_for_a_memory_fault() {
    let host = Fake::new("stays-out");
    create_from_mnemonic(&host);
    let state = State::load(&host.ks()).unwrap().unwrap();
    let term = Script::new(&[]);
    let mut st = station(&term, &host);
    st.spec = VULKAN;
    st.open = |s| faulty(s.kind, Bad::No);
    let error = |fault| BuildError { why: "x".repeat(900), fault };
    let e = st.build_failed(&state, &host.ks(), Some(1), &error(Fault::Memory));
    assert!(e.contains("a memory fault of this computer, or a bad KEYSTORE stick, while it built index 1."), "{e}");
    assert!(e.contains("or a bad KEYSTORE stick") && !e.contains("GPU stays"), "{e}");
    assert!(st.left_out.is_empty() && !st.wrong && record_version(&host) == 3);
    let e = st.build_failed(&state, &host.ks(), Some(1), &error(Fault::Backend));
    assert!(e.contains("Resume goes on with the CPU"), "{e}");
    st.speed().unwrap();
    assert_eq!(st.spec, CPU);
    let note = st.note.take();
    assert!(note.contains("vulkan:1 failed in a build. The CPU builds the keys."), "{note}");
    // The command line names the finished keys that a GPU can have built.
    assert_eq!(crate::also_suspect(&host.ks()), "");
    let mut k = read_manifest(&host.ks()).unwrap().keys.remove(0);
    k.tool_version = "0.1.0-alpha.6".into();
    assert!(k.cpu_only());
    k.report.xmss_units_reused = 1;
    assert!(!k.cpu_only(), "an older version did not name every backend");
    let file = host.ks().join(MANIFEST);
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, text.replacen("\"backend\": \"cpu: ", "\"backend\": \"cuda: a card + cpu: ", 1)).unwrap();
    let e = crate::also_suspect(&host.ks());
    assert!(e.contains("Do not register or import them") && e.matches("m/5326/3600/560048/0/").count() == 1, "{e}");
    let _ = std::fs::remove_dir_all(&host.root);
}

#[test]
fn a_pc_with_little_memory_gets_a_warning() {
    let host = Fake::new("little");
    for (small, want) in [(false, "RAM            8.0 GiB\n"), (true, "TOO LITTLE: the station needs 4 GB\n")] {
        if small {
            std::fs::write(host.root.join("small-ram"), "").unwrap();
        }
        let term = Script::new(&[""]);
        station(&term, &host).self_check().unwrap();
        assert!(term.text().contains(want), "{}", term.text());
    }
    let _ = std::fs::remove_dir_all(&host.root);
}

/// An export with one of two keys: the other one is still asked about when it signs, and the one that has signed is not.
#[test]
fn a_key_without_its_export_is_asked_about_later() {
    let both = [(1, Some(0), 0), (2, Some(1), 0)];
    let host = with_list("half-export", &both);
    let mut state = State::load(&host.ks()).unwrap().unwrap();
    state.had_exports = true;
    state.save(&host.ks()).unwrap();
    let keys = read_manifest(&host.ks()).unwrap().keys;
    let mut one = protection::Interchange::new([0x21; 32]);
    one.record(&pqkeygen_core::hex::decode_array(&keys[0].pubkey).unwrap(), 5);
    let file = host.stick().join("signer.json");
    std::fs::write(&file, one.to_json()).unwrap();
    bring(&host, &both[..1]);
    let text = register_run(&host, &SIGN);
    assert!(text.contains("(1 signed now"), "{text}");
    assert!(State::load(&host.ks()).unwrap().unwrap().had_exports);
    std::fs::remove_file(&file).unwrap();
    bring(&host, &both);
    let text = register_run(&host, &["n", "", "p"]);
    assert!(text.contains("There is none now for the keys with index 1."), "{text}");
    assert!(leaves(&host, 1).is_empty());
    done_with(host);
}

/// An index that the folder on the PUBLIC USB has used: 5 must not build that key with another stick. With no finished key
/// there is nothing to resume. A finished key stays, and 5 goes on without the used index.
#[test]
fn a_refused_index_is_not_resumed() {
    // The first run made the key 3. Its folder is on sdy.
    let host = with_list("refused", &[(1, Some(3), 0)]);
    let old = std::fs::read(host.folder().join(MANIFEST)).unwrap();
    *host.luks.lock().unwrap() = None; // sdx is a new stick
    bring(&host, &[(1, Some(3), 0)]);
    let run_on = |public: &'static str, more: &[&'static str]| {
        let mut input = brought_details();
        input.extend(LOOK_SDZ);
        input.extend(["", "1", "ERASE", LUKS, LUKS, "", public]);
        input.extend(more);
        go(&host, &input)
    };
    let resume = |more: &[&'static str]| {
        let mut input = vec!["", "5", "", "1", LUKS];
        input.extend(more);
        go(&host, &input)
    };
    let text = run_on("1", &["", "p"]);
    assert!(text.contains("STOPPED: this mnemonic has already made the keys with index 3"), "{text}");
    assert!(text.contains(NOTHING_LEFT) && !text.contains(RESUME), "{text}");
    assert!(rows_of_the_stop(&text) <= 25, "{text}");
    assert!(resume(&["", "p"]).contains("STOPPED: no station run on this stick"));

    // The run starts with sdz as the PUBLIC USB, which cannot know, and stops after the key 2.
    *host.luks.lock().unwrap() = None;
    bring(&host, &[(2, Some(2), 0), (1, Some(3), 0)]);
    std::fs::write(host.root.join("pulled"), "sdx").unwrap();
    assert!(run_on("2", &["", "", "", "p"]).contains(RESUME));
    std::fs::remove_file(host.root.join("pulled")).unwrap();
    let keys = tree(&host.ks().join(KEYS_DIR));
    let words = ["12", MNEMONIC, "", PW, "", "1"];
    let text = resume(&[&words[..], &["", "p"]].concat());
    assert!(text.contains("already made the keys with index 3") && text.contains(WITHOUT_USED), "{text}");
    assert!(!text.contains(RESUME), "{text}");
    let state = State::load(&host.ks()).unwrap().unwrap();
    assert_eq!((state.accounts.as_slice(), state.list().unwrap().unwrap().indices()), (&[2][..], vec![2]));
    assert_eq!(tree(&host.ks().join(KEYS_DIR)), keys, "the finished key is as it was");
    let text = resume(&[&words[..], &["", "", "", ""]].concat());
    assert!(text.contains("DONE: 1 validator keys on Test Net (0 built in this run"), "{text}");
    assert!(read_manifest(&host.ks()).unwrap().keys.iter().all(|k| k.account == 2));
    let folders = files(&host.public_dir());
    assert!(folders.iter().any(|f| std::fs::read(host.public_dir().join(f).join(MANIFEST)).is_ok_and(|m| m == old)));
    done_with(host);
}

/// A restore was cut, and the second try gets fewer sticks and another answer. What the first one wrote stays, also if the
/// second try is cut. A damaged file stops it.
#[test]
fn a_second_try_of_a_restore_keeps_the_leaves() {
    let host = keys_and_sdb("second-try");
    first_backup(&host);
    // Registered with sdz as the PUBLIC USB, which has the export of a signer as well.
    host.stick();
    let mut input = MENU6.to_vec();
    input[10] = "2";
    input.extend(["", "m", "p"]);
    go(&host, &input);
    let reg = registered(&host.ks());
    let mut e = protection::Interchange::new([0x21; 32]);
    for k in &read_manifest(&host.ks()).unwrap().keys {
        e.record(&pqkeygen_core::hex::decode_array(&k.pubkey).unwrap(), 9 << 20);
    }
    std::fs::write(host.stick().join("export.json"), with_records(&e)).unwrap();
    let want = [0, 1].map(|i| [leaves(&host, i), vec![(9 << 20, 9 << 20)]].concat());
    host.lose_ks();
    let mut first = vec!["", "8", "", "3", LUKS, PW, "y", "y", "", "2", "n", "", "1", ""];
    first.extend(NEW_SDC);
    let away = host.root.join("sdz-away");
    let again = restore_input("n", &["1", OTHER, "", "m", "p"]);
    for (step, keys) in [("restore leaves", 1), ("restore checked", 2)] {
        let _ = std::fs::remove_dir_all(host.root.join("sdc"));
        let _ = std::fs::remove_file(host.root.join("sdc.luks"));
        let sdc = host.spare("sdc");
        killed_at(&host, step, &first);
        std::fs::rename(host.stick(), &away).unwrap();
        for cut in ["restore started", "restore leaves"] {
            killed_at(&host, cut, &again);
        }
        // A damaged used-leaf file is no reason to forget it.
        let k = read_manifest(&host.root.join("sdb/backup")).unwrap().keys.remove(0);
        let sp = sdc.join(KEYS_DIR).join(k.names().signing_protection());
        let good = std::fs::read(&sp).unwrap();
        std::fs::write(&sp, &good[..good.len() / 2]).unwrap();
        let before = tree(&sdc);
        let text = go(&host, &restore_input("n", &["1", OTHER, "", "p"]));
        assert!(text.contains("STOPPED: a file from the restore that was cut is damaged"), "{step}: {text}");
        assert_eq!(tree(&sdc), before, "{step}");
        std::fs::write(&sp, good).unwrap();

        let text = go(&host, &again);
        assert!(text.contains("RESTORED") && text.contains("used leaves from the restore that was cut"), "{text}");
        for (i, want) in (0..keys).zip(&want) {
            let mut got = leaves_in(&sdc, i);
            got.sort_unstable();
            assert_eq!(got, *want, "{step}, index {i}");
            assert_eq!(records_in(&sdc, i), (1, 1), "{step}, index {i}");
        }
        if keys == 2 {
            assert_eq!(registered(&sdc).1, reg.1, "{step}");
        }
        assert!(go(&host, &["", "4", "", "3", OTHER, PW, "s", "", "p"]).contains("Check PASSED"), "{step}");
        std::fs::rename(&away, host.stick()).unwrap();
    }
    done_with(host);
}

/// A run that 5 goes on with asks about signers, also if the station made its mnemonic: the words were on paper meanwhile.
#[test]
fn a_resumed_run_asks_about_signers() {
    let art = art();
    let host = Fake::new("resumed-signer");
    host.used_public(Fs::Fat32);
    bring(&host, &[(1, Some(0), 0)]);
    let mut input = vec!["", "1", "y", "3", "", "", "", "", "", "16", "", PW, PW];
    input.extend([""; 25]);
    input.push(art.as_str());
    input.extend(["", "1", "ERASE", LUKS, LUKS, "", "1", "", "m", ""]);
    input.extend(["5", "", "1", LUKS, "24", art.as_str(), "", PW, PW, "", "1", "", "", "r", "n", "1"]);
    input.extend(SIGN);
    let text = go(&host, &input);
    assert!(text.contains(IN_SIGNER) && text.contains("REGISTERED: 1 validators"), "{text}");
    assert_eq!(State::load(&host.ks()).unwrap().unwrap().mode, Mode::New);
    done_with(host);
}

/// After two entries of a mnemonic passphrase that differ, Enter alone is not "none" without a question. The last screen
/// before the build says whether there is one.
#[test]
fn a_missing_mnemonic_passphrase_is_confirmed() {
    for (answers, with) in [(vec!["", "n", "secret", "secret"], true), (vec!["", "y"], false)] {
        let host = Fake::new(&format!("no-25th-{with}"));
        let mut input = details_input();
        input.extend([PW, PW, "12", MNEMONIC, "", "secret", "secrte"]);
        input.extend(answers);
        input.extend(usb_input());
        input.extend(["", ""]);
        let text = go(&host, &input);
        assert_eq!(text.matches("Go on WITHOUT a mnemonic passphrase? [y/n]").count(), 1, "{text}");
        let ready = text.split("==== ready to build").nth(1).unwrap().split("[clear]").next().unwrap();
        assert!(ready.contains(if with { "Passphrase       yes" } else { "Passphrase       no " }), "{ready}");
        assert!(!ready.contains("secret"), "{ready}");
        assert_eq!(State::load(&host.ks()).unwrap().unwrap().passphrase, with);
        done_with(host);
    }
}

/// An export counts under any name, and a file that is not used is named.
#[test]
fn no_file_is_left_out_without_a_word() {
    let host = with_list("names", &[(1, Some(0), 0)]);
    std::fs::write(host.public_dir().join("network.json"), network_json()).unwrap();
    let k = read_manifest(&host.ks()).unwrap().keys.remove(0);
    let mut e = protection::Interchange::new([0x21; 32]);
    e.record(&pqkeygen_core::hex::decode_array(&k.pubkey).unwrap(), 9 << 20);
    let export = with_records(&e);
    let extra = host.stick();
    let clean = || files(&extra).iter().for_each(|f| std::fs::remove_file(extra.join(f)).unwrap());
    *host.luks.lock().unwrap() = None; // lost
    // Recover with the PUBLIC USB and sdz, and the answer that no signer had the key.
    let start = ["", "3", "", "2", "y", "", "3", "n"];
    for name in ["validators.json", "network.json", "export.json.txt", "export", "EXPORT.JSON"] {
        clean();
        *host.luks.lock().unwrap() = None;
        std::fs::write(extra.join(name), &export).unwrap();
        let text = go(&host, &recover_input(&start, &["n"]));
        assert!(text.contains(&format!("The used leaves in {name} (extra stick 1) (EIP-8559)")), "{text}");
        assert_eq!(leaves(&host, 0), [(9 << 20, 9 << 20)], "{name}");
    }
    // What is no export, and what could be one.
    clean();
    *host.luks.lock().unwrap() = None;
    let utf16: Vec<u8> = "\u{feff}{ \"metadata\": {} }".encode_utf16().flat_map(u16::to_le_bytes).collect();
    std::fs::write(extra.join("powershell"), utf16).unwrap();
    std::fs::write(extra.join("cut.txt"), &export[..export.len() / 2]).unwrap();
    std::fs::write(extra.join("photo.jpg"), [0xff, 0xd8, 0xff]).unwrap();
    std::fs::write(extra.join("validators.json"), list_json(&[(1, Some(0), 0)])).unwrap();
    std::fs::write(extra.join("notes.json"), "{}").unwrap();
    std::fs::write(extra.join(".DS_Store"), "x").unwrap();
    // The same on the PUBLIC USB itself.
    std::fs::write(host.public_dir().join("mine.txt"), &export).unwrap();
    std::fs::write(host.public_dir().join("letter.doc"), "x").unwrap();
    let mut input = start.to_vec();
    input.extend(["n", "m", "", "p"]);
    let text = go(&host, &input);
    assert!(text.contains("Not used     notes.json, photo.jpg, validators.json\n"), "{text}");
    assert!(text.contains("Not used     letter.doc\n"), "{text}");
    assert!(text.contains("The used leaves in mine.txt (EIP-8559) are taken over."), "{text}");
    for name in ["powershell", "cut.txt"] {
        assert!(text.contains(&format!("WARNING: {name} (extra stick 1) was not read")), "{name}: {text}");
    }
    // The first question of a run names them too, and the list is still the list.
    let text = go(&host, &["", "2", "y", "2", "", "m", "", "p"]);
    assert!(text.contains("Not used     letter.doc\n") && text.contains("Used leaves  mine.txt"), "{text}");
    done_with(host);

    // Menu 6 says so if it leaves out an export.
    let host = with_list("names-6", &[(1, Some(0), 0)]);
    let mut other = protection::Interchange::new([1; 32]);
    other.record(&[9; 40], 5);
    std::fs::write(host.stick().join("chain.json"), other.to_json()).unwrap();
    let mut other = protection::Interchange::new([0x21; 32]);
    other.record(&[9; 40], 5);
    std::fs::write(host.stick().join("keys.json"), other.to_json()).unwrap();
    let text = register_run(&host, &SIGN);
    assert!(text.contains("WARNING: chain.json was not used: it is for another chain"), "{text}");
    assert!(text.contains("WARNING: keys.json was not used: it has none of these keys"), "{text}");
    done_with(host);
}

#[test]
fn many_other_files_fit_on_the_screen() {
    let c = stick::Contents { others: (0..40).map(|i| format!("holiday-{i:02}.jpg")).collect(), ..Default::default() };
    let lines = c.not_used();
    assert!(lines.len() == 4 && lines.iter().all(|l| l.len() <= 80), "{lines:?}");
    assert!(lines[0].starts_with("Not used     holiday-00.jpg,") && lines[3].ends_with("and 28 more"), "{lines:?}");
    assert!(stick::Contents::default().not_used().is_empty());
}

/// Menu 2 for the keys of sdz's list, on a new KEYSTORE USB. The operator shows sdz as the PUBLIC USB before the station
/// erases, and gives disk `public` after that.
fn second_run(host: &Fake, public: &'static str, more: &[&'static str]) -> String {
    *host.luks.lock().unwrap() = None;
    let mut input = brought_details();
    input.extend(LOOK_SDZ);
    input.extend(["", "1", "ERASE", LUKS, LUKS, "", public]);
    input.extend(more);
    go(host, &input)
}

/// Menu 5 for a run whose first key is finished, or not (`new`), with disk `public` for the PUBLIC USB.
fn resume_with(host: &Fake, new: bool, public: &'static str, more: &[&str]) -> String {
    let mut input: Vec<&str> = vec!["", "5", "", "1", LUKS, "12", MNEMONIC, ""];
    input.extend(if new { vec![PW, PW] } else { vec![PW] });
    input.extend(["", public]);
    input.extend(more);
    go(host, &input)
}

/// A finished key that an older run made too is a second copy. The note is in the manifest of every stick, through a backup,
/// a restore and a recover. The station names the key wherever it shows, keeps its files and never signs with it.
#[test]
fn a_second_copy_of_a_key_never_signs() {
    let host = with_list("copy", &[(1, Some(3), 0)]);
    let folder = host.folder().file_name().unwrap().to_str().unwrap().to_string();
    let time = State::load(&host.ks()).unwrap().unwrap().started_unix;
    bring(&host, &[(1, Some(3), 0), (2, Some(4), 0)]);
    std::fs::write(host.root.join("pulled"), "sdx").unwrap();
    assert!(second_run(&host, "2", &["", "", "", "p"]).contains(RESUME));
    std::fs::remove_file(host.root.join("pulled")).unwrap();
    let keys = tree(&host.ks().join(KEYS_DIR));
    let named = format!("  index 3, of the one in\n    {folder}\n");
    let noted = |dir: &std::path::Path| {
        let keys = read_manifest(dir).unwrap().keys;
        let note = |a: u32| keys.iter().find(|k| k.account == a).unwrap().second_copy_of.clone();
        assert_eq!((note(3), note(4)), (Some(OlderKey { folder: folder.clone(), time }), None), "{}", dir.display());
    };
    let text = resume_with(&host, false, "1", &["no", "copy", "", "p"]);
    assert!(text.contains("STOPPED: this mnemonic has already made the keys with index 3"), "{text}");
    assert!(text.contains("made a key twice") && text.contains(WITHOUT_USED), "{text}");
    assert!(text.contains("Its PUBLIC stick gets the note when 5 has finished."), "{text}");
    let public = files(&host.stick()).into_iter().find(|f| f.starts_with(stick::FOLDER)).unwrap();
    let public = host.stick().join(public);
    assert_eq!(read_manifest(&public).unwrap().second_copies().count(), 0, "as the screen says");
    assert!(read_manifest(&host.ks()).unwrap().keys[0].second_copy_of.is_some());
    assert_eq!(tree(&host.ks().join(KEYS_DIR)), keys, "nothing goes without a word");
    // The other stick has files of the key 3 already, without the note. It gets the note.
    let text = resume_with(&host, false, "2", &["", "", "", ""]);
    assert!(text.contains("DONE: 2 validator keys on Test Net (1 built in this run"), "{text}");
    assert!(text.split("==== done").last().unwrap().contains(&named), "{text}");
    noted(&host.ks());
    noted(&public);
    let summary = std::fs::read_to_string(public.join(SUMMARY_FILE)).unwrap();
    assert!(summary.contains(&format!("m/5326/3600/31337/0/3/0 is a second copy of the key in {folder}")), "{summary}");
    let text = go(&host, &["", "4", "", "1", LUKS, PW, "", "", "2", "", "p"]);
    assert!(text.contains(&named) && text.contains("Check PASSED"), "{text}");
    // Menu 6 with both keys. It does not need the run record for that.
    let register = |more: &[&'static str]| {
        let mut input = vec!["", "6", "y", "3", "", "n", "", "1", LUKS, "1", PW, "", "2", ""];
        input.extend(more);
        go(&host, &input)
    };
    let refused = || {
        let text = register(&STOPPED);
        let why = format!("STOPPED: index 3: this key is a second copy of the one in {folder}");
        assert!(text.contains(&why), "{text}");
        assert!(leaves(&host, 3).is_empty() && leaves(&host, 4).is_empty());
    };
    refused();

    // Backup and restore.
    host.spare("sdb");
    assert!(first_backup(&host).contains(&named));
    noted(&host.root.join("sdb/backup"));
    host.lose_ks();
    let sdc = host.spare("sdc");
    let mut input = vec!["", "8", "", "3", LUKS, PW, "n", "n", "", "2", "", "2", "ERASE", OTHER, OTHER];
    input.extend(["", "m", "p"]);
    let text = go(&host, &input);
    assert!(text.contains("RESTORED") && text.split("==== restored").last().unwrap().contains(&named), "{text}");
    noted(&sdc);
    // Recover from the PUBLIC USB of the second run, and from the backup.
    std::fs::remove_file(host.root.join("sdx.out")).unwrap();
    for start in [vec!["", "3", "", "3", "n"], vec!["", "3", "", "4", LUKS, "n"]] {
        *host.luks.lock().unwrap() = None;
        let text = go(&host, &recover_input(&start, &["n"]));
        assert!(text.contains("Every rebuilt key matches the earlier one."), "{text}");
        assert_eq!(text.matches(&named).count(), 2, "before the build and after it: {text}");
        noted(&host.ks());
        refused();
    }
    // The good key signs.
    bring(&host, &[(2, Some(4), 0)]);
    assert!(register(&SIGN).contains("(1 signed now"));
    // The way back from a wrong note, as docs/station.md has it: the field goes out of the manifest on the PUBLIC USB.
    let file = public.join(MANIFEST);
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    v["keys"][0].as_object_mut().unwrap().remove("second_copy_of").unwrap();
    std::fs::write(&file, v.to_string()).unwrap();
    *host.luks.lock().unwrap() = None;
    go(&host, &recover_input(&["", "3", "", "3", "n"], &["n"]));
    assert_eq!(read_manifest(&host.ks()).unwrap().second_copies().count(), 0);
    bring(&host, &[(1, Some(3), 0)]);
    assert!(register(&["", "", "yes", "", ""]).contains("signed now"));
    assert_eq!(leaves(&host, 3).len(), 1);
    done_with(host);
}

/// A folder on the PUBLIC USB that cannot be read could show that an index is used, so the way out is not another stick.
#[test]
fn a_folder_that_cannot_be_read_comes_first() {
    let host = with_list("unreadable", &[(1, Some(3), 0)]);
    let manifest = host.folder().join(MANIFEST);
    let whole = std::fs::read(&manifest).unwrap();
    std::fs::write(&manifest, &whole[..whole.len() / 2]).unwrap();
    let text = second_run(&host, "1", &["", "p"]);
    assert!(text.contains("on the stick cannot be read") && text.contains(NOT_READABLE), "{text}");
    assert!(text.contains("manifest.json is damaged. Copy it from") && rows_of_the_stop(&text) < 25, "{text}");
    assert!(!text.contains(RESUME) && !text.contains("another stick\nThe"), "{text}");
    assert!(!text.contains("or use another stick"), "{text}");
    // Repaired, it shows the index.
    std::fs::write(&manifest, whole).unwrap();
    assert!(resume_with(&host, true, "1", &["", "p"]).contains("already made the keys with index 3"));
    done_with(host);
}

/// Makes the folder of a run what an older pqkeygen wrote: manifest version 3, and paths without a generation.
fn make_older(folder: &std::path::Path) {
    let edit = |f: &std::path::Path, old: &str, new: &str| {
        let text = std::fs::read_to_string(f).unwrap();
        assert!(text.contains(old), "{old}");
        std::fs::write(f, text.replace(old, new)).unwrap();
    };
    edit(&folder.join(MANIFEST), "\"manifest_version\": 4", "\"manifest_version\": 3");
    let regs = folder.join("pq_registrations");
    if regs.exists() {
        let index = |n: u32, end: &str| format!("\"m/5326/3600/{CHAIN}/0/{n}{end}\"");
        files(&regs).iter().for_each(|f| edit(&regs.join(f), &index(3, "/0"), &index(3, "")));
    }
}

/// The keys of an older pqkeygen come from other paths, so an index of its folder is free here. The folder stays as it is,
/// also one that has registrations and no manifest. Recover cannot use it and says so.
#[test]
fn a_folder_of_an_older_version_stops_nothing() {
    let host = with_list("older-version", &[(1, Some(3), 0)]);
    assert!(register_run(&host, &SIGN).contains("(1 signed now"));
    let folder = host.folder();
    let name = folder.file_name().unwrap().to_str().unwrap().to_string();
    make_older(&folder);
    let copy = host.public_dir().join("pqkeygen-test-net-7");
    std::fs::create_dir_all(copy.join("pq_registrations")).unwrap();
    put_tree(&copy.join("pq_registrations"), &tree(&folder.join("pq_registrations")));
    std::fs::write(host.public_dir().join("network.json"), network_json()).unwrap(); // for recover
    let before = tree(&folder);

    // The same mnemonic and index, with the PUBLIC USB that has both folders.
    *host.luks.lock().unwrap() = None;
    let mut input = brought_details();
    input.extend(sticks_as_they_are());
    input.extend(["", ""]);
    let text = go(&host, &input);
    assert!(text.contains("DONE: 1 validator keys") && !text.contains("cannot be read"), "{text}");
    assert_eq!(tree(&folder), before);
    // Its registrations do not count for the new key, and recover takes the new folder.
    *host.luks.lock().unwrap() = None;
    let text = go(&host, &recover_input(&["", "3", "", "2", "n"], &["n"]));
    assert!(text.contains("Every rebuilt key matches the earlier one.") && text.contains("0 registrations"), "{text}");
    // Alone on the stick, it is nothing to recover from.
    for f in files(&host.public_dir()).iter().filter(|f| f.starts_with(stick::FOLDER) && **f != name) {
        std::fs::remove_dir_all(host.public_dir().join(f)).unwrap();
    }
    *host.luks.lock().unwrap() = None;
    let text = go(&host, &["", "3", "", "2", "", "p"]);
    assert!(
        text.contains(&format!("STOPPED: {name} is of an older pqkeygen version. Recover its keys with")),
        "{text}"
    );
    done_with(host);
}

/// The registration file of `folder` as an older pqkeygen wrote it, for index 3.
fn older_registration(folder: &std::path::Path) -> String {
    let text = String::from_utf8(registered(folder).1).unwrap();
    let old = text.replace(&format!("\"m/5326/3600/{CHAIN}/0/3/0\""), &format!("\"m/5326/3600/{CHAIN}/0/3\""));
    assert_ne!(old, text);
    old
}

const MIXED: &str = "is of an older pqkeygen version, and";

/// One registration file of an older version in a folder of this version. The folder must not count as older: recover
/// would give the key an empty used-leaf file, and the key could sign twice at one leaf.
#[test]
fn an_older_registration_in_a_folder_of_now_stops_everything() {
    let host = with_list("mixed", &[(1, Some(3), 0)]);
    assert!(register_run(&host, &SIGN).contains("(1 signed now"));
    std::fs::write(host.public_dir().join("network.json"), network_json()).unwrap(); // for recover
    let folder = host.folder();
    let regs = folder.join("pq_registrations");
    let of_now = regs.join(registered(&folder).0);
    let old = regs.join("pq_registration_data-5.json");
    std::fs::write(&old, older_registration(&folder)).unwrap();
    let says = format!("pq_registration_data-5.json {MIXED} pq_registration_data-");

    // Check names it.
    let text = check_run(&host, &["", "", "1", "", "p"]);
    assert!(text.contains(&says) && !text.contains("Check PASSED"), "{text}");

    // Resume with that stick. The first run was on sdy, so this one has it as an older folder.
    bring(&host, &[(2, Some(7), 0)]);
    let text = second_run(&host, "1", &["", "p"]);
    assert!(text.contains(&says) && text.contains(NOT_READABLE), "{text}");

    let stops = |says: &str| {
        let before = tree(&host.public_dir());
        *host.luks.lock().unwrap() = None;
        let mut build = brought_details();
        build.extend(LOOK);
        build.extend(["", "p"]);
        for input in [vec!["", "3", "", "2", "", "p"], build] {
            let text = go(&host, &input);
            assert!(text.contains("STOPPED: ") && text.contains(says), "{text}");
            assert!(!text.contains("ALL DATA ON"), "{text}");
            assert!(host.luks.lock().unwrap().is_none());
        }
        assert_eq!(tree(&host.public_dir()), before);
        let runs = stick::read_runs(&host.public_dir()).unwrap();
        assert!(stick::registrations(&host.public_dir(), &runs, &[]).err().unwrap().contains(says));
    };
    stops(&says);
    // Without a manifest.
    std::fs::remove_file(folder.join(MANIFEST)).unwrap();
    std::fs::remove_dir_all(folder.join(KEYS_DIR)).unwrap();
    stops(MIXED);
    // Without the older file, the leaf counts again.
    std::fs::remove_file(&old).unwrap();
    assert!(of_now.exists());
    let runs = stick::read_runs(&host.public_dir()).unwrap();
    assert_eq!(runs.iter().flat_map(|r| r.registered.iter().flatten()).filter(|r| r.index == 3).count(), 1);
    done_with(host);
}

/// A folder is older only if everything that shows its version is older.
#[test]
fn which_folders_are_older() {
    let host = with_list("which-older", &[(1, Some(3), 0)]);
    assert!(register_run(&host, &SIGN).contains("(1 signed now"));
    let from = host.folder();
    let (name, now, _) = registered(&from);
    let old = older_registration(&from);
    let both = {
        let list = |b: &[u8]| serde_json::from_slice::<Vec<serde_json::Value>>(b).unwrap();
        serde_json::to_string(&[list(old.as_bytes()), list(&now)].concat()).unwrap()
    };
    let manifest = std::fs::read_to_string(from.join(MANIFEST)).unwrap();
    let old_manifest = manifest.replace("\"manifest_version\": 4", "\"manifest_version\": 3");
    let half = &manifest[..manifest.len() / 2];
    let now = String::from_utf8(now).unwrap();
    let root = host.root.join("which");
    let folder = root.join("pqkeygen-test-net-7");
    let cache = "validator_keys/keystore-m_5326_3600_31337_0_3_0-7.xmsscache";
    let old_cache = "validator_keys/keystore-m_5326_3600_31337_0_3-7.xmsscache";
    let (a, b) = (format!("pq_registrations/{name}"), "pq_registrations/pq_registration_data-5.json".to_string());
    let run = |files: &[(&str, &str)]| {
        let _ = std::fs::remove_dir_all(&root);
        for (n, text) in files {
            let f = folder.join(n);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, text).unwrap();
        }
        stick::read_runs(&root).unwrap().remove(0)
    };
    for files in [
        vec![(MANIFEST, old_manifest.as_str())],
        vec![(MANIFEST, &old_manifest), (&a, &old), (&b, &old)],
        vec![(&a, &old), (&b, &old)],
        vec![(&a, &old), (old_cache, "x")],
        // A copy that was cut before the manifest.
        vec![(old_cache, "x")],
    ] {
        let r = run(&files);
        assert!(r.older && r.registered.is_ok_and(|v| v.is_empty()), "{files:?}");
    }
    for files in [vec![(MANIFEST, manifest.as_str()), (&a, &now)], vec![(&a, &now)], vec![(MANIFEST, half), (&a, &now)]]
    {
        let r = run(&files);
        assert!(!r.older && r.registered.is_ok_and(|v| v.len() == 1), "{files:?}");
    }
    let r = run(&[("pq_registrations/notes.txt", "x")]);
    assert!(!r.older && r.registered.is_ok_and(|v| v.is_empty()));
    for files in [
        vec![(MANIFEST, manifest.as_str()), (&a, &old)],
        vec![(MANIFEST, half), (&a, &old), (&b, &now)],
        vec![(cache, "x"), (old_cache, "x")],
        vec![(MANIFEST, &old_manifest), (&a, &now)],
        vec![(MANIFEST, &old_manifest), (&a, "{")],
        vec![(&a, &now), (&b, &old)],
        vec![(&a, "{"), (&b, &old)],
        vec![(&a, &old), (cache, "x")],
    ] {
        let r = run(&files);
        assert!(!r.older && r.registered.as_ref().is_err_and(|e| e.contains(MIXED)), "{files:?}");
        assert!(registration::readable(&r).unwrap_err().contains(MIXED));
    }
    // Nobody knows the version of these. The text says what to do, and does not name a version of the manifest.
    let half_old = &old_manifest[..old_manifest.len() / 2];
    for (files, what) in [
        (vec![(MANIFEST, half), (&a, &old)], "damaged"),
        (vec![(MANIFEST, half_old), (&a, &old)], "damaged"),
        (vec![(MANIFEST, half_old), (old_cache, "x")], "damaged"),
        (vec![(cache, "x")], "missing"),
    ] {
        let r = run(&files);
        let text = registration::readable(&r).unwrap_err();
        assert!(!r.older && !text.contains(MIXED), "{text}");
        let want = "pqkeygen-test-net-7 on the stick cannot be read: manifest.json is WHAT. Copy it from the KEYSTORE stick \
                    of that run. If an older pqkeygen made this folder, move the folder to another computer. The folder \
                    may say which indices this mnemonic has used";
        assert_eq!(text, want.replace("WHAT", what));
    }
    // One file with both is of no version.
    let r = run(&[(&a, &both)]);
    assert!(!r.older && r.registered.is_err());
    done_with(host);
}

/// The kernel gives the name of a pulled stick to the next one. The KEYSTORE stick is then offered, and the PUBLIC stick is
/// not, whatever its name is now.
#[test]
fn the_keystore_stick_can_get_the_name_of_the_public_one() {
    let host = Fake::new("same-name");
    host.used_public(Fs::Fat32);
    let sdy = host.disks().remove(1);
    // The PUBLIC stick was sdx. It is out, the KEYSTORE stick is sdx now, and the PUBLIC stick is back as sdy.
    let public = Disk { name: "sdx".into(), seq: 7, ..sdy.clone() };
    let term = Script::new(&["", "", "ERASE", LUKS, LUKS]);
    let ks = station(&term, &host).new_keystore_usb(PW, 1, &Brought::default(), Some(&public)).unwrap();
    let text = term.text();
    assert_eq!(ks.disk.name, "sdx");
    assert!(text.contains("Leave the PUBLIC stick in."), "{text}");
    assert!(text.contains("Not offered: sdy") && !text.contains("Not offered: sdx"), "{text}");

    let why = |d: &Disk, still_in| registration::is_public(d, &public, still_in);
    assert_eq!(why(&public, true), Some("the PUBLIC stick"));
    let other = Disk { fs: None, ..public.clone() };
    assert!(why(&Disk { seq: 8, ..other.clone() }, false).is_none(), "another stick with its name");
    assert!(why(&Disk { seq: 0, ..other.clone() }, false).is_some(), "no number to tell them apart");
    // Back under another number. Two sticks can look the same, which counts only if the PUBLIC stick was pulled.
    for d in [Disk { seq: 8, ..public.clone() }, Disk { seq: 8, name: "sdq".into(), ..public.clone() }] {
        assert!(why(&d, false).is_some() && why(&d, true).is_none());
    }
    // Without a file system, the size and the model have to do.
    let why = |d: &Disk| registration::is_public(d, &other, false);
    let alike = why(&Disk { seq: 8, name: "sdq".into(), ..other.clone() }).unwrap();
    assert!(alike.ends_with("one that looks the same. Take another stick, or type m and start again"), "{alike}");
    assert!(why(&Disk { seq: 8, model: "another".into(), ..other.clone() }).is_none());
    done_with(host);
}

/// A used index takes only itself out of a run with no finished key. What is half built of the others stays.
#[test]
fn a_used_index_leaves_the_other_ones() {
    let host = with_list("others-stay", &[(1, Some(3), 0)]);
    bring(&host, &[(2, Some(2), 0), (1, Some(3), 0)]);
    assert!(second_run(&host, "2", &["", "m", "", "p"]).contains(RESUME));
    let half = host.ks().join("checkpoints").join("half-built");
    std::fs::create_dir_all(half.parent().unwrap()).unwrap();
    std::fs::write(&half, "x").unwrap();
    let text = resume_with(&host, true, "1", &["", "p"]);
    assert!(text.contains(WITHOUT_USED) && !text.contains(NOTHING_LEFT), "{text}");
    assert!(rows_of_the_stop(&text) <= 25, "{text}");
    assert!(half.exists());
    assert_eq!(State::load(&host.ks()).unwrap().unwrap().accounts, [2]);
    let text = resume_with(&host, true, "1", &["", "", "", ""]);
    assert!(text.contains("DONE: 1 validator keys on Test Net (1 built in this run"), "{text}");
    done_with(host);
}

/// All exports of a task share one limit, from every stick. The file that does not fit is named, and stops the task if a
/// key was in a signer.
#[test]
fn exports_share_one_limit() {
    let host = with_list("export-limit", &[(1, Some(0), 0)]);
    std::fs::write(host.public_dir().join("network.json"), network_json()).unwrap();
    let k = read_manifest(&host.ks()).unwrap().keys.remove(0);
    let mut e = protection::Interchange::new([0x21; 32]);
    e.record(&pqkeygen_core::hex::decode_array(&k.pubkey).unwrap(), 5);
    // Spaces at the end are JSON too.
    let large = format!("{}{}", e.to_json(), " ".repeat(stick::MAX_EXPORTS as usize / 2));
    std::fs::write(host.public_dir().join("first.json"), &large).unwrap();
    std::fs::write(host.stick().join("second"), &large).unwrap();
    *host.luks.lock().unwrap() = None;
    let recover = |signed: &'static str, more: &[&'static str]| {
        let mut input = vec!["", "3", "", "2", "y", "", "3", "n", signed];
        input.extend(more);
        go(&host, &input)
    };
    let text = recover("n", &["m", "", "p"]);
    assert!(text.contains("The used leaves in first.json (EIP-8559) are taken over."), "{text}");
    let why = "it is too large. The station reads at most 16 MiB of such files in all";
    assert!(text.contains(&format!("WARNING: second (extra stick 1) was not read: {why}")), "{text}");
    let text = recover("y", &["", "p"]);
    assert!(text.contains("STOPPED: second (extra stick 1) on the stick cannot be read"), "{text}");
    // The next task has the whole limit again.
    let text = go(&host, &["", "3", "", "2", "m", "", "3", "", "2", "n", "n", "m", "", "p"]);
    assert_eq!(text.matches("The used leaves in first.json").count(), 1, "{text}");
    assert!(!text.contains("too large"), "{text}");
    done_with(host);
}

/// The folder of this run under another name, as a copy on a desktop makes it, is no other run.
#[test]
fn a_copy_of_the_run_folder_is_no_other_run() {
    let host = Fake::new("folder-copy");
    host.used_public(Fs::Fat32);
    bring(&host, &[(1, Some(3), 0), (2, Some(4), 0)]);
    std::fs::write(host.root.join("pulled"), "sdx").unwrap();
    second_run(&host, "1", &["", "", "", "p"]);
    std::fs::remove_file(host.root.join("pulled")).unwrap();
    let name = host.folder().file_name().unwrap().to_str().unwrap().to_string();
    let copy = host.public_dir().join(format!("{name} (1)"));
    std::fs::create_dir(&copy).unwrap();
    put_tree(&copy, &tree(&host.folder()));
    let text = resume_with(&host, false, "1", &["", "", "", ""]);
    assert!(text.contains("DONE: 2 validator keys on Test Net (1 built in this run"), "{text}");
    assert!(!text.contains("twice") && !text.contains("second copy"), "{text}");
    assert_eq!(State::load(&host.ks()).unwrap().unwrap().accounts, [3, 4]);
    done_with(host);
}

/// The run A has the list `a` and its PUBLIC USB is sdz. It stops after its first key, or with all of them `finished` but
/// not marked so. The later run B has the list `b` and other sticks: its folder is on sdy. Returns the machine with A's
/// KEYSTORE USB, and B's manifest.
fn two_runs(name: &str, a: &[(u8, Option<u32>, u16)], finished: bool, b: &[(u8, Option<u32>, u16)]) -> (Fake, PathBuf) {
    let host = with_list(name, &[(99, Some(99), 0)]);
    bring(&host, a);
    if finished {
        second_run(&host, "2", &["", "", "", ""]);
        let mut state = State::load(&host.ks()).unwrap().unwrap();
        state.finished = false;
        state.save(&host.ks()).unwrap();
    } else {
        std::fs::write(host.root.join("pulled"), "sdx").unwrap();
        second_run(&host, "2", &["", "", "", "p"]);
        std::fs::remove_file(host.root.join("pulled")).unwrap();
    }
    let first = tree(&host.ks());
    let folder = files(&host.stick()).into_iter().find(|f| f.starts_with(stick::FOLDER)).unwrap();
    let away = host.root.join("away");
    std::fs::rename(host.stick().join(&folder), &away).unwrap();
    bring(&host, b);
    assert!(second_run(&host, "1", &["", "", "", ""]).contains("DONE: "));
    let later = host.folder().join(MANIFEST);
    put_tree(&host.ks(), &first);
    std::fs::rename(&away, host.stick().join(&folder)).unwrap();
    bring(&host, a);
    (host, later)
}

/// Gives the run of a manifest another date, in the names of the files too.
fn redate(manifest: &std::path::Path, time: u64) {
    let text = std::fs::read_to_string(manifest).unwrap();
    let old = Manifest::from_json(text.as_bytes()).unwrap().keys[0].time;
    std::fs::write(manifest, text.replace(&old.to_string(), &time.to_string())).unwrap();
}

fn accounts(host: &Fake) -> (Vec<u32>, Vec<u32>) {
    let state = State::load(&host.ks()).unwrap().unwrap();
    let list = state.list().unwrap().unwrap().indices();
    (state.accounts, list)
}

/// A later run made a finished key again. The station cannot know which copy is the first, also because a date can be
/// wrong, so without the typed word nothing changes on any stick and the key stays good.
#[test]
fn the_first_copy_is_not_marked_by_a_date() {
    let (host, later) = two_runs("first-copy", &[(1, Some(3), 0), (2, Some(4), 0)], false, &[(1, Some(3), 0)]);
    let before = |host: &Fake| (tree(&host.ks()), tree(&host.public_dir()));
    // The date of the later run as it is, then the same one as here, and after the clock jumped back to a likely day and to
    // 1970. Only an earlier date brings the question.
    let same = State::load(&host.ks()).unwrap().unwrap().started_unix;
    for (date, asks) in [(None, false), (Some(same), false), (Some(1_790_000_000), true), (Some(1_000_000_005), true)] {
        date.iter().for_each(|t| redate(&later, *t));
        let was = before(&host);
        for answer in ["m", "n"] {
            let more: &[&str] = if asks { &[answer, "", "p"] } else { &["", "", "p"] };
            let text = resume_with(&host, false, "1", more);
            assert!(text.contains("This mnemonic has made a key twice."), "{date:?}: {text}");
            assert_eq!(text.contains("second copy, type COPY"), asks, "{date:?}: {text}");
            assert_eq!(text.contains("The dates do not show that the other one is older."), !asks, "{date:?}: {text}");
            assert!(text.contains(MADE_TWICE), "{date:?}: {text}");
            assert!(before(&host) == was, "{date:?}: nothing changes");
        }
    }
    // The way that the screen names: 5 with another PUBLIC USB. The first copy signs.
    let text = resume_with(&host, false, "2", &["", "", "", ""]);
    assert!(text.contains("DONE: 2 validator keys on Test Net (1 built in this run"), "{text}");
    let mut input = vec!["", "6", "y", "3", "", "n", "", "1", LUKS, "1", PW, "", "2", ""];
    input.extend(SIGN);
    assert!(go(&host, &input).contains("(2 signed now"));
    assert_eq!(leaves(&host, 3).len(), 1);
    done_with(host);
}

/// Of the run A, 3 is finished, 4 and 5 are not. The run B used 3 and 4. Whatever stops the question about 3, and whatever
/// the answer, 4 is out of A for good: 5 with A's own PUBLIC USB, which knows nothing of B, builds only 5.
#[test]
fn a_finished_key_does_not_keep_a_used_index_in_the_run() {
    let (a, b) = ([(1, Some(3), 0), (2, Some(4), 0), (3, Some(5), 0)], [(1, Some(3), 0), (2, Some(4), 0)]);
    let (host, later) = two_runs("used-unbuilt", &a, false, &b);
    let (ks, stick) = (tree(&host.ks()), tree(&host.stick()));
    let b_manifest = std::fs::read_to_string(&later).unwrap();
    let damaged = later.parent().unwrap().with_file_name("pqkeygen-damaged-1");
    std::fs::create_dir(&damaged).unwrap();
    let cases: [(&str, bool, bool, &[&str], &str); 6] = [
        ("the date is later", false, false, &[""], MADE_TWICE),
        ("m", true, false, &["m"], MADE_TWICE),
        ("n", true, false, &["N"], MADE_TWICE),
        ("another word, then m", true, false, &["yes", "", "m"], MADE_TWICE),
        ("COPY", true, false, &["COPY"], WITHOUT_USED),
        ("a folder that cannot be read", true, true, &[], NOT_READABLE),
    ];
    for (what, older, unreadable, answers, says) in cases {
        put_tree(&host.ks(), &ks);
        put_tree(&host.stick(), &stick);
        std::fs::write(&later, &b_manifest).unwrap();
        if older {
            redate(&later, 1_790_000_000);
        }
        let bad = damaged.join(MANIFEST);
        if unreadable {
            std::fs::write(&bad, "{").unwrap()
        } else {
            _ = std::fs::remove_file(&bad)
        }
        let text = resume_with(&host, false, "1", &[answers, &["", "p"]].concat());
        assert!(text.contains(says) && !text.contains(RESUME), "{what}: {text}");
        // After m there is no error above the text.
        assert!(!text.contains("STOPPED: ") || rows_of_the_stop(&text) <= 25, "{text}");
        assert_eq!(accounts(&host), (vec![3, 5], vec![3, 5]), "{what}");
        let noted = read_manifest(&host.ks()).unwrap().second_copies().count();
        assert_eq!(noted, usize::from(what == "COPY"), "{what}");
        let text = resume_with(&host, false, "2", &["", "", "", ""]);
        assert!(text.contains("DONE: 2 validator keys on Test Net (1 built in this run"), "{what}: {text}");
        let keys: Vec<u32> = read_manifest(&host.ks()).unwrap().keys.iter().map(|k| k.account).collect();
        assert_eq!(keys, [3, 5], "{what}");
    }
    done_with(host);
}

/// Each finished key has its own question, and one that stays open does not keep the note from the others. A key with
/// another public key is no older copy.
#[test]
fn every_finished_key_has_its_own_question() {
    let both = [(1, Some(3), 0), (2, Some(4), 0)];
    let (host, later) = two_runs("own-question", &both, true, &both);
    redate(&later, 1_790_000_000);
    let text = resume_with(&host, false, "1", &["n", "COPY", "", "p"]);
    assert!(text.contains("STOPPED: it is not known which copy of index 3 is the first"), "{text}");
    assert!(text.contains("Noted on the KEYSTORE stick.") && text.contains(MADE_TWICE), "{text}");
    let noted = |host: &Fake| -> Vec<u32> {
        read_manifest(&host.ks()).unwrap().second_copies().map(|(k, _)| k.account).collect()
    };
    assert_eq!(noted(&host), [4]);
    // Only 3 is asked about again. Its other copy now has a root of its own, as after a memory error.
    let mut m = Manifest::from_json(&std::fs::read(&later).unwrap()).unwrap();
    let end = m.keys[0].pubkey.len() - 4;
    m.keys[0].pubkey.replace_range(end.., "0000");
    std::fs::write(&later, m.to_json()).unwrap();
    let text = resume_with(&host, false, "1", &["", "", "p"]);
    assert!(text.contains("with another public key: one of the two was not built right"), "{text}");
    assert!(text.contains("STOPPED: it is not known which copy of index 3 is") && !text.contains("Index 4,"), "{text}");
    // Its other copy has another height.
    let seed = pqkeygen_core::derive::mnemonic_to_seed(MNEMONIC, "").unwrap();
    let p = output::public_param(&seed[..], &m.keys[0].key_path().unwrap(), 17).unwrap();
    m.keys[0].b = 17;
    m.keys[0].pubkey.replace_range(..40, &pqkeygen_core::hex::encode(&p));
    std::fs::write(&later, m.to_json()).unwrap();
    let text = resume_with(&host, false, "1", &["", "", "p"]);
    assert!(text.contains("with height 17 in place of 16: one index must not have keys of two heights"), "{text}");
    assert!(text.contains("STOPPED: it is not known which copy of index 3 is") && !text.contains("Index 4,"), "{text}");
    assert_eq!(noted(&host), [4]);
    done_with(host);
}

/// B's copy of a key is noted as the second one, of the key in A. Then A has the first copy, and nothing is left to ask.
#[test]
fn a_note_on_the_other_stick_answers_the_question() {
    let one = [(1, Some(3), 0)];
    let (host, later) = two_runs("other-noted", &[(1, Some(3), 0), (2, Some(4), 0)], false, &one);
    let time = State::load(&host.ks()).unwrap().unwrap().started_unix;
    let mut m = Manifest::from_json(&std::fs::read(&later).unwrap()).unwrap();
    // Of a third run: that says nothing about this one.
    m.keys[0].second_copy_of = Some(OlderKey { folder: "pqkeygen-third-7".into(), time: 7 });
    std::fs::write(&later, m.to_json()).unwrap();
    assert!(resume_with(&host, false, "1", &["", "", "p"]).contains(MADE_TWICE));
    m.keys[0].second_copy_of = Some(OlderKey { folder: "a copy of the folder".into(), time });
    std::fs::write(&later, m.to_json()).unwrap();
    let text = resume_with(&host, false, "1", &["", "", "", ""]);
    assert!(text.contains("DONE: 2 validator keys on Test Net (1 built in this run"), "{text}");
    assert_eq!(read_manifest(&host.ks()).unwrap().second_copies().count(), 0);
    done_with(host);
}

/// What an older folder shows counts also if the stick has no room for the run.
#[test]
fn a_full_stick_shows_its_used_indices() {
    let host = with_list("full-used", &[(1, Some(3), 0)]);
    bring(&host, &[(1, Some(3), 0), (2, Some(4), 0)]);
    *host.free.lock().unwrap() = 1000;
    let text = second_run(&host, "1", &["", "p"]);
    assert!(text.contains("STOPPED: this mnemonic has already made the keys with index 3"), "{text}");
    assert_eq!(accounts(&host), (vec![4], vec![4]));
    // More files than the station looks at: it cannot know.
    let crowd: Vec<PathBuf> = (0..1002).map(|i| host.public_dir().join(i.to_string())).collect();
    crowd.iter().for_each(|f| std::fs::write(f, "").unwrap());
    let text = resume_with(&host, true, "1", &["", "p"]);
    assert!(text.contains("more than 1000 files") && text.contains(NOT_READABLE), "{text}");
    done_with(host);
}

/// A cut after the note and before anything else: the run goes on, and its list has no validator of the second copy.
#[test]
fn a_cut_after_the_note_leaves_a_list_that_registers() {
    let both = [(1, Some(3), 0), (2, Some(4), 0)];
    let (host, _) = two_runs("cut-note", &both, false, &[(1, Some(3), 0)]);
    let path = Path::validator(CHAIN, 3).unwrap();
    let older = OlderKey { folder: "pqkeygen-test-net-7".into(), time: 7 };
    output::note_second_copies(&host.ks(), &[(path, older)]).unwrap();
    let mut more = vec!["", "", "r", "n", "1"];
    more.extend(SIGN);
    let text = resume_with(&host, false, "1", &more);
    assert!(text.contains("REGISTERED: 1 validators on Test Net (1 signed now"), "{text}");
    assert!(leaves(&host, 3).is_empty() && leaves(&host, 4).len() == 1);
    // Menu 6 without a stick takes the same list.
    let mut input = vec!["", "6", "", "n", "", "1", LUKS, "", PW, "", "1", ""];
    input.extend(SIGN);
    assert!(go(&host, &input).contains("(0 signed now, 1 signed before)"));
    done_with(host);
}

/// A run record of another version stops every task of the menu before anything is read from it.
#[test]
fn a_run_record_of_another_version_is_refused() {
    let host = with_list("old-record", &[(1, Some(0), 0)]);
    let file = host.ks().join(state::RUN_RECORD);
    let good = std::fs::read_to_string(&file).unwrap();
    for version in [2, 4] {
        let other = good.replacen("\"version\": 3", &format!("\"version\": {version}"), 1);
        std::fs::write(&file, &other).unwrap();
        let before = tree(&host.ks());
        for start in [vec!["4", "", "1", LUKS], vec!["5", "", "1", LUKS], vec!["6", "", "n", "", "1", LUKS]] {
            let input = [vec![""], start, vec!["", "p"]].concat();
            let text = go(&host, &input);
            let why = format!("run-record.json has version {version}, and this pqkeygen reads only 3");
            assert!(text.contains("STOPPED: ") && text.contains(&why), "{input:?}: {text}");
        }
        assert_eq!(tree(&host.ks()), before);
    }
    done_with(host);
}

/// A PUBLIC USB from after a recover has the registrations of a key and not its manifest. They show that the index is used,
/// for a new run and for one that is resumed.
#[test]
fn a_registration_alone_shows_a_used_index() {
    let host = with_list("only-registered", &[(1, Some(3), 0)]);
    assert!(register_run(&host, &SIGN).contains("(1 signed now"));
    let old = host.folder();
    for f in files(&old).iter().filter(|f| *f != "pq_registrations") {
        let f = old.join(f);
        if f.is_dir() { std::fs::remove_dir_all(f).unwrap() } else { std::fs::remove_file(f).unwrap() }
    }
    let used = "STOPPED: this mnemonic has already made the keys with index 3 (folder pqkeygen-test";
    bring(&host, &[(9, Some(3), 0), (2, Some(4), 0)]);
    let text = second_run(&host, "1", &["", "p"]);
    assert!(text.contains(used), "{text}");
    assert_eq!(accounts(&host), (vec![4], vec![4]));
    // The key was finished with another PUBLIC USB, and its file does not have that leaf.
    let text = second_run(&host, "2", &["", "", "", ""]);
    assert!(text.contains("DONE: 2 validator keys"), "{text}");
    let mut state = State::load(&host.ks()).unwrap().unwrap();
    state.finished = false;
    state.save(&host.ks()).unwrap();
    let text = resume_with(&host, false, "1", &["", "", "p"]);
    assert!(text.contains("made a key twice") && text.contains("only a registration, without a date"), "{text}");
    assert!(text.contains("STOPPED: it is not known which copy of index 3 is the first"), "{text}");
    // Another mnemonic has its own indices.
    let wrong = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    *host.luks.lock().unwrap() = None;
    let mut input = brought_details();
    *input.iter_mut().find(|l| **l == MNEMONIC).unwrap() = wrong;
    input.extend(LOOK);
    input.extend(["", "1", "ERASE", LUKS, LUKS, "", "1", "", "", "", ""]);
    let text = go(&host, &input);
    assert!(text.contains("DONE: 2 validator keys"), "{text}");
    // A registration file that is damaged could show a used index. sdz is no PUBLIC USB any more.
    let sdz = files(&host.stick()).into_iter().find(|f| f.starts_with(stick::FOLDER)).unwrap();
    std::fs::remove_dir_all(host.stick().join(sdz)).unwrap();
    let file = old.join("pq_registrations").join(files(&old.join("pq_registrations")).pop().unwrap());
    std::fs::write(&file, "{").unwrap();
    let text = second_run(&host, "1", &["", "p"]);
    assert!(text.contains("on the stick cannot be read") && text.contains(NOT_READABLE), "{text}");
    done_with(host);
}

/// A screen of 80 x 25. The answers and the error above a stop text can be longer than a row.
fn fits(screen: &str) {
    let lines: Vec<&str> = screen.trim_end().lines().map(|l| l.split(": <").next().unwrap()).collect();
    let rows: usize = lines.iter().map(|l| l.len().div_ceil(80).max(1)).sum();
    assert!(rows <= 25, "{rows} rows:\n{screen}");
    let long = lines.iter().find(|l| l.len() > 80 && !l.starts_with("STOPPED: "));
    assert!(long.is_none(), "{long:?}");
}

/// Many other copies of a finished key: those with a registration come first, since its leaf may be known only there. One that
/// has no row is counted.
#[test]
fn copies_with_used_leaves_are_shown_first() {
    let host = with_list("many-copies", &[(1, Some(3), 0)]);
    assert!(register_run(&host, &SIGN).contains("(1 signed now"));
    let old = host.folder();
    bring(&host, &[(9, Some(3), 0), (2, Some(4), 0)]);
    std::fs::rename(&old, host.root.join("old")).unwrap();
    assert!(second_run(&host, "2", &["", "", "", ""]).contains("DONE: 2 validator keys"));
    let mut state = State::load(&host.ks()).unwrap().unwrap();
    state.finished = false;
    state.save(&host.ks()).unwrap();
    let manifest = std::fs::read(host.root.join("old").join(MANIFEST)).unwrap();
    let registration = registered(&host.root.join("old"));
    // The folder n has the date `time`, or no key, and a registration or not.
    let copy = |n: u32, time: Option<u64>, with: bool| {
        let d = host.public_dir().join(format!("pqkeygen-copy-{n}"));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("pq_registrations")).unwrap();
        if let Some(t) = time {
            std::fs::write(d.join(MANIFEST), &manifest).unwrap();
            redate(&d.join(MANIFEST), t);
        }
        if with {
            std::fs::write(d.join("pq_registrations").join(&registration.0), &registration.1).unwrap();
        }
    };
    let ask = || {
        let text = resume_with(&host, false, "1", &["n", "", "p"]);
        let title = "a key that was made twice";
        let screens: Vec<&str> =
            text.split("\n[clear]\n").filter(|s| s.lines().next().is_some_and(|l| l.ends_with(title))).collect();
        assert_eq!(screens.len(), 2, "{text}");
        screens.iter().for_each(|s| fits(s));
        assert!(screens[1].contains(MADE_TWICE), "{text}");
        screens[0].to_string()
    };
    for n in 10..20 {
        copy(n, Some(1_790_000_000 + u64::from(n)), false);
    }
    copy(20, Some(4_000_000_000), true);
    copy(21, None, true);
    let text = ask();
    let at = |s: &str| text.find(s).unwrap_or_else(|| panic!("{s}: {text}"));
    // The oldest one, which the question is about, then the two with a leaf, then the rest by date.
    assert!(at("in pqkeygen-copy-10: 2026") < at("in pqkeygen-copy-20: 2096-10-02 07:06 UTC, has a registration"));
    assert!(at("copy-20") < at("in pqkeygen-copy-21: only a registration") && at("copy-21") < at("copy-11"));
    assert!(text.contains("  and 5 more, 0 with a registration"), "{text}");
    (11..20).for_each(|n| copy(n, Some(1_790_000_000 + u64::from(n)), true));
    let text = ask();
    assert!(text.contains("copy-10: ") && text.contains("  and 5 more, 5 with a registration"), "{text}");
    done_with(host);
}

/// What the stop texts must say so that no second stick signs and no used leaf is lost.
#[test]
fn the_texts_about_two_copies_name_the_safe_way() {
    let flat = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ");
    for (t, entry) in [(MADE_TWICE, "5"), (MADE_TWICE_9, "9")] {
        // The screen has up to 10 rows around it.
        assert!(t.lines().count() <= 15, "{t}");
        let t = flat(t);
        assert!(
            t.contains("Only if the other copy never registered or signed: take the other KEYSTORE stick. First check"),
            "{t}"
        );
        assert!(t.contains("If the copy did, or you do not know, pick 3 (recover)."), "{t}");
        assert_eq!(t.matches("First check that it has no other keys. Then destroy it").count(), 2, "{t}");
        assert_eq!(t.matches("destroy").count(), 2, "{t}");
        assert!(t.contains(&format!("Pick {entry} again and type COPY.")), "{t}");
        assert!(t.contains("If this copy has registered or signed, pick 3 (recover)."), "{t}");
    }
    for t in [WITHOUT_USED, WITHOUT_USED_9] {
        let t = flat(t);
        let first = "Use the KEYSTORE stick that had them first. If it is lost, or if this copy has registered or signed, \
                     pick 3 (recover).";
        assert!(t.contains(first), "{t}");
        let bring = "For recover, bring every PUBLIC stick and the export of every signer that had the keys.";
        assert!(t.contains(bring), "{t}");
        assert!(t.contains("First check that it has no other keys. Then destroy it."), "{t}");
    }
    assert!(flat(NOTHING_LEFT).contains("take the KEYSTORE stick that had them first. Only if it is lost, pick 3"));
    let screens = include_str!("../../../../docs/tee-screens.txt");
    for t in [WITHOUT_USED_9, MADE_TWICE_9, super::tee::NOT_SETTLED] {
        assert!(screens.contains(t), "docs/tee-screens.txt has another text than:\n{t}");
    }
}

/// The registrations in a copy of this run's folder are its own.
#[test]
fn a_copy_of_the_folder_with_registrations_is_no_other_run() {
    let host = with_list("copy-registered", &[(1, Some(3), 0)]);
    assert!(register_run(&host, &SIGN).contains("(1 signed now"));
    let copy = host.public_dir().join(format!("{} (1)", host.folder().file_name().unwrap().to_str().unwrap()));
    std::fs::create_dir(&copy).unwrap();
    put_tree(&copy, &tree(&host.folder()));
    let mut state = State::load(&host.ks()).unwrap().unwrap();
    state.finished = false;
    state.save(&host.ks()).unwrap();
    let text = resume_with(&host, false, "1", &["", "", "", ""]);
    assert!(text.contains("DONE: 1 validator keys") && !text.contains("twice"), "{text}");
    done_with(host);
}

/// A signer's export on the first stick is in the used-leaf file of a new key from the start.
#[test]
fn a_new_key_has_the_leaves_of_an_export() {
    let host = with_list("export-first", &[(1, Some(0), 0), (2, Some(1), 0)]);
    let keys = read_manifest(&host.ks()).unwrap().keys;
    let mut export = protection::Interchange::new([0x21; 32]);
    export.record(&pqkeygen_core::hex::decode_array(&keys[0].pubkey).unwrap(), 5);
    std::fs::write(host.stick().join("signer.json"), with_records(&export)).unwrap();
    std::fs::remove_dir_all(host.folder()).unwrap();
    let text = second_run(&host, "1", &["", "", "", ""]);
    assert!(text.contains("DONE: 2 validator keys"), "{text}");
    assert_eq!((leaves(&host, 0), leaves(&host, 1)), (vec![(5, 5)], vec![]));
    assert_eq!(records_in(&host.ks(), 0), (1, 1));
    // Also after a stop at the PUBLIC USB and a resume, which reads no export.
    std::fs::remove_dir_all(host.folder()).unwrap();
    let mut input = brought_details();
    *host.luks.lock().unwrap() = None;
    input.extend(LOOK);
    input.extend(["", "1", "ERASE", LUKS, LUKS, "m", "", "p"]);
    assert!(go(&host, &input).contains(RESUME));
    assert!(resume_with(&host, true, "1", &["", "", "", ""]).contains("DONE: 2 validator keys"));
    assert_eq!((leaves(&host, 0), leaves(&host, 1)), (vec![(5, 5)], vec![]));
    // The PUBLIC USB shows that index 0 is used. No file of it stays, and the rest of the run is good.
    let old = host.folder();
    let manifest = std::fs::read(old.join(MANIFEST)).unwrap();
    let mut m = Manifest::from_json(&manifest).unwrap();
    m.keys.truncate(1);
    std::fs::write(old.join(MANIFEST), m.to_json()).unwrap();
    assert!(second_run(&host, "1", &["", "p"]).contains("already made the keys with index 0"));
    assert!(resume_with(&host, true, "1", &["", "", "", ""]).contains("DONE: 1 validator keys"));
    assert!(check_run(&host, &["s", "", "p"]).contains("Check PASSED"));
    done_with(host);
}

/// The used-leaf file of one key under the name of another one: no key of the list signs, and the file stays wrong.
#[test]
fn a_used_leaf_file_of_another_key_stops_the_registration() {
    let host = with_list("wrong-history", &[(1, Some(0), 0), (2, Some(1), 0)]);
    let m = read_manifest(&host.ks()).unwrap();
    let file = |i: usize| host.ks().join(KEYS_DIR).join(m.keys[i].names().signing_protection());
    let right = std::fs::read(file(1)).unwrap();
    std::fs::copy(file(0), file(1)).unwrap();
    let text = register_run(&host, &STOPPED);
    assert!(text.contains("STOPPED: m/5326/3600/31337/0/1/0") && text.contains("is of another key"), "{text}");
    assert!(leaves(&host, 0).is_empty() && !host.ks().join("pq_registrations").exists());
    let text = check_run(&host, &["s", "", "p"]);
    assert_eq!(text.matches("is of another key").count(), 1, "{text}");
    assert!(text.contains("Check FAILED"), "{text}");
    std::fs::write(file(1), right).unwrap();
    assert!(register_run(&host, &SIGN).contains("(2 signed now"));
    done_with(host);
}
