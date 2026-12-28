//! The station flow end to end on a fake machine: scripted input, two directories as the USB disks, the cpu backend
//! with trial keys. TEST MNEMONIC ONLY.

use std::path::PathBuf;
use std::sync::Mutex;

use super::bootsector::{FileSystem, Kind as Fs};
use super::host::{Checks, Disk, Host};
use super::term::Script;
use super::*;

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
            ram_bytes: 8 << 30,
            ecc: ecc::read_in(std::path::Path::new("/nonexistent")),
            commit: "test".into(),
        }
    }
    fn disks(&self) -> Vec<Disk> {
        let luks = self.luks.lock().unwrap().as_ref().map(|_| "PQKEYSTORE".to_string());
        let fs = |kind, serial| FileSystem { kind, label: "STICK".into(), serial };
        let public = self.public.lock().unwrap().map(|k| fs(k, 2));
        let disk = |name: &str, luks, fs| Disk {
            name: name.into(),
            seq: 1,
            bytes: 16 << 30,
            model: format!("Fake {name}"),
            usb: true,
            luks,
            fs,
        };
        let mut v = vec![disk("sdx", luks, None), disk("sdy", None, public)];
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
            assert_eq!(self.spare_luks(&d.name), None, "a KEYSTORE USB or a backup is never erased");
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
            _ => Err("wrong passphrase".into()),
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
    fn is_mounted(&self, _dir: &std::path::Path) -> bool {
        true
    }
    fn power_off(&self) {
        *self.powered_off.lock().unwrap() = true;
    }
    fn gpu_temp(&self) -> Option<String> {
        None
    }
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
        lock_path: host.root.join("lock"),
        lock: None,
        checks: None,
        speed: None,
    }
}

fn run(term: &Script, host: &Fake) -> Result<(), String> {
    let r = station(term, host).main();
    if r.is_err() {
        eprintln!("{}", term.text());
    }
    r
}

/// Self-check, menu 2, no stick to read, a mnemonic without earlier keys, details for 2 hoodi trial keys of height 10.
fn details_input() -> Vec<&'static str> {
    vec!["", "2", "", "n", "2", "0", "2", "", "10", ""]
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

fn usb_input() -> Vec<&'static str> {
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
        [
            "checkpoint.key",
            "checkpoints",
            "manifest.json",
            "manifest.json.lock",
            "station-state.json",
            "validator_keys"
        ]
    );
    // The empty EIP-8559 file (hoodi's root is built in) stays with the keystore. All names have the run's time.
    let time = State::load(&ks).unwrap().unwrap().started_unix;
    let names = [0, 1].map(|a| output::Names::new(&Path::validator(560048, a).unwrap(), time));
    let sorted = |mut v: Vec<String>| {
        v.sort();
        v
    };
    let all = names.iter().flat_map(|n| [n.keystore(), n.vrfcache(), n.xmsscache(), n.signing_protection()]);
    assert_eq!(files(&ks.join(KEYS_DIR)), sorted(all.collect()));
    let pubd = host.folder();
    assert_eq!(files(&host.public_dir()), [format!("pqkeygen-hoodi-{time}")]);
    assert_eq!(files(&pubd), ["SHA256SUMS", "manifest.json", "station-summary.txt", "validator_keys"]);
    let caches = names.iter().flat_map(|n| [n.vrfcache(), n.xmsscache()]);
    assert_eq!(files(&pubd.join(KEYS_DIR)), sorted(caches.collect()), "no keystore and no signing_protection file");
    assert_eq!(std::fs::read(pubd.join(MANIFEST)).unwrap(), std::fs::read(ks.join(MANIFEST)).unwrap());
    let sums = std::fs::read_to_string(pubd.join("SHA256SUMS")).unwrap();
    assert_eq!(sums.lines().count(), 6, "{sums}");
    assert!(
        sums.contains("  manifest.json\n") && sums.contains(&format!("  validator_keys/{}\n", names[0].vrfcache()))
    );
    let state = State::load(&ks).unwrap().unwrap();
    assert!(state.finished && state.accounts == [0, 1] && state.b == 10 && state.passes == 2);
    let hash = output::sha256_hex(&std::fs::read(pubd.join("SHA256SUMS")).unwrap());
    assert!(text.contains(&grouped(&hash)), "the done screen shows the bundle hash");
    // Same key as generate would give: the keystore opens under the password and names the manifest's key.
    let m = output::done(&ks, &Path::validator(560048, 0).unwrap()).unwrap().unwrap();
    let ksj =
        Keystore::from_json(&std::fs::read_to_string(ks.join(KEYS_DIR).join(names[0].keystore())).unwrap()).unwrap();
    assert_eq!(ksj.pubkey, m.pubkey);
    assert!(ksj.decrypt(PW).is_ok());
    for secret in [MNEMONIC, PW, LUKS] {
        for dir in [&ks, &pubd] {
            assert!(!grep(dir, secret.as_bytes()), "{secret:?} written under {}", dir.display());
        }
    }

    // Check the USB: everything passes.
    let term = Script::new(&["", "4", "", "1", LUKS, PW, "", "", "", "", "p"]);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("KEYSTORE USB: 2 keys, 0 with problems") && text.contains("Check PASSED"), "{text}");
    assert!(text.contains(&grouped(&hash)));

    // A power cut while key 2 was written: some of its files are there, the manifest does not have it, the PUBLIC USB
    // has no manifest yet. Resume, first with a wrong mnemonic.
    let mut state = state;
    state.finished = false;
    state.save(&ks).unwrap();
    let mut m = read_manifest(&ks).unwrap();
    m.keys.truncate(1);
    std::fs::write(ks.join(MANIFEST), m.to_json()).unwrap();
    let note = serde_json::json!({ "path": "m/5326/3600/560048/0/1", "time": time }).to_string();
    std::fs::write(ks.join("manifest.json.writing"), note).unwrap();
    std::fs::remove_file(ks.join(KEYS_DIR).join(names[1].xmsscache())).unwrap();
    for f in ["SHA256SUMS", MANIFEST, "station-summary.txt"] {
        std::fs::remove_file(pubd.join(f)).unwrap();
    }
    let wrong = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let term = Script::new(&["", "5", "", "1", LUKS, "12", wrong, "", "12", MNEMONIC, "", PW, "", "", "", "", "", ""]);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("1 of 2 validators done"), "{text}");
    assert!(text.contains("not the one this run started with"), "{text}");
    assert!(text.contains("done in an earlier run, skipped"), "{text}");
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
    wrong(&keys.join(n.xmsscache()), Some(b"x"), "does not match the manifest");
    wrong(&keys.join(n.vrfcache()), None, "No such file");
    wrong(&keys.join(n.keystore()), None, "No such file");
    let stray = keys.join("keystore-m_5326_3600_560048_0_9-5.json");
    wrong(&stray, Some(b"{}"), "keystore-m_5326_3600_560048_0_9-5.json: not in the manifest");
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

/// A run's folder with files of something else is not completed: resume says so and offers to format the stick.
#[test]
fn resume_does_not_mix_two_runs_in_a_folder() {
    let host = Fake::new("mix");
    create_from_mnemonic(&host);
    let mut state = State::load(&host.ks()).unwrap().unwrap();
    state.finished = false;
    state.save(&host.ks()).unwrap();
    let foreign = "keystore-m_5326_3600_560048_0_0-5.vrfcache";
    std::fs::write(host.folder().join(KEYS_DIR).join(foreign), "x").unwrap();
    let term = Script::new(&["", "5", "", "1", LUKS, "12", MNEMONIC, "", PW, "", "", "f", "ERASE", "", "", ""]);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains(&format!("is not of this run: it has {foreign}")), "{text}");
    assert!(text.contains("DONE: 2 validator keys on hoodi (0 built in this run"), "{text}");
    assert_eq!(files(&host.folder().join(KEYS_DIR)).len(), 4);
    let _ = std::fs::remove_dir_all(&host.root);
}

/// USB sticks with the structure from before validator_keys: check, resume and recover say so and write nothing.
#[test]
fn old_sticks_are_refused() {
    let host = Fake::new("old");
    create_from_mnemonic(&host);
    for root in [host.ks(), host.public_dir()] {
        let _ = std::fs::remove_file(root.join(MANIFEST));
        let _ = std::fs::remove_dir_all(root.join(KEYS_DIR));
        std::fs::create_dir_all(root.join("keys").join("m_5326_3600_560048_0_0")).unwrap();
    }
    let before = (files(&host.ks()), files(&host.public_dir()));
    for input in
        [vec!["", "4", "", "1", LUKS, "", "p"], vec!["", "5", "", "1", LUKS, "", "p"], vec!["", "3", "", "2", "", "p"]]
    {
        let term = Script::new(&input);
        run(&term, &host).unwrap();
        assert!(term.text().contains("is a key folder of an older pqkeygen"), "{}", term.text());
    }
    assert_eq!((files(&host.ks()), files(&host.public_dir())), before);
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
    let mut input = vec!["", "1", "", "2", "0", "1", "", "10", "", PW, PW];
    // 24 times Enter, all words for 5 seconds, twice. Word 1: a wrong word, a word in no list, then right by four letters. Then the words are asked for,
    // shown a second time and typed.
    input.extend([""; 24]);
    input.extend(["a", "a", "", "ability", "abandn", "aban", "aban", "s"]);
    // Three words that do not match show them a third time. Then all in one line.
    input.extend([""; 25]);
    input.extend(["zoo", "zoo", "zoo", ""]);
    input.extend([""; 25]);
    input.push(zero.as_str());
    input.extend(usb_input());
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
    assert!(text.contains("one is wrong or two are swapped"), "{text}");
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
    let term = Script::new(&[""]);
    let mut st = Station {
        term: &term,
        host: &host,
        entropy: zero_entropy,
        spec: Spec { kind: Kind::Cpu, device: None },
        gpus: vec![],
        lock_path: host.0.root.join("lock"),
        lock: None,
        checks: None,
        speed: None,
    };
    st.main().unwrap();
    let text = term.text();
    assert!(text.contains("FAIL: network interfaces present: eth0") && text.contains("cannot build keys"), "{text}");
    assert!(*host.0.powered_off.lock().unwrap());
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

/// Self-check and menu 2 with sdz read, then Enter on every value of the file: trial keys of height 10.
fn brought_details() -> Vec<&'static str> {
    vec!["", "2", "y", "3", "", "n", "", "", "", "", "10", "", PW, PW, "12", MNEMONIC, "", ""]
}

/// KEYSTORE USB sdx, and sdy used as it is, if that is `public`. sdz is not offered for the KEYSTORE USB.
fn sticks_as_they_are() -> Vec<&'static str> {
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
        assert!(text.contains("Network [4]: <>") && text.contains("Number of validators [2]: <>"), "{text}");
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
    let mut input = vec!["", "2", "y", "3", "1", "", "y", "", "", "", "4", "3", "no", "", "4", "", "", "10", ""];
    input.extend([PW, PW, "12", MNEMONIC, "", ""]);
    input.extend(sticks_as_they_are());
    input.extend(["", ""]);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(
        text.contains("1  deposit_data-5.json  (deposit file, 2 entries)") && !text.contains("notes.json"),
        "{text}"
    );
    assert!(text.contains("WARNING: this is a deposit file"), "{text}");
    assert!(text.contains("Type a first index above every index you have used"), "{text}");
    assert_eq!(text.matches("First validator index: ").count(), 3, "{text}");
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
    let mut input = vec!["", "2", "y", "3", "", "", "n", "", "6", "1", "", "10", "", PW, PW, "12", MNEMONIC, "", ""];
    input.extend(sticks_as_they_are());
    input.extend(["r", "y", "3", "1", "", "n", "", "1", LUKS, "1", "", PW, "", "1", ""]);
    input.extend(SIGN);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("list.json has no key indices.") && text.contains("First validator index [6]: <>"), "{text}");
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
    input.extend(["", "m", "", "p"]);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    let offer = &text[text.rfind("==== KEYSTORE USB").unwrap()..];
    assert!(offer.contains("Not offered: sdx") && offer.contains("the station never erases it"), "{offer}");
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
    input.extend(["", "1", "ERASE", LUKS, LUKS, "", "2", "f", "2", "", "", "", ""]);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("The validators came from this stick, so the station does not erase it."), "{text}");
    assert_eq!(files(&host.stick()).len(), 3, "the two files and the folder");
    // After a power cut too.
    let mut state = State::load(&host.ks()).unwrap().unwrap();
    state.finished = false;
    state.save(&host.ks()).unwrap();
    let term = Script::new(&["", "5", "", "1", LUKS, "12", MNEMONIC, "", PW, "", "2", "f", "2", "m", "", "p"]);
    run(&term, &host).unwrap();
    assert!(term.text().contains("so the station does not erase it."), "{}", term.text());
    done_with(host);
}

#[test]
fn a_public_stick_without_room() {
    let host = Fake::new("full");
    host.used_public(Fs::Fat32);
    // The KEYSTORE USB is checked against the size of the disk; the PUBLIC USB has no room.
    *host.free.lock().unwrap() = 1000;
    let mut input = details_input();
    input.extend([PW, PW, "12", MNEMONIC, "", "", "", "1", "ERASE", LUKS, LUKS, "", "", "m", "", "p"]);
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
    assert_eq!(key_bytes(32, 1), (80 << 20) + (5 << 19) + (64 << 10));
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
    // On the PUBLIC USB that comes later too.
    std::fs::remove_dir_all(&to).unwrap();
    let mut input = brought_details();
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
    let term = Script::new(&["", "6", "", "n", "", "1", LUKS, "1", "n", "", "p"]);
    run(&term, &host).unwrap();
    assert!(term.text().contains("There is none now") && term.text().contains("STOPPED: put that stick in"));
    assert!(leaves(&host, 0).is_empty());
    // One of another chain is none.
    std::fs::write(&file, protection::Interchange::new([1; 32]).to_json()).unwrap();
    let term = Script::new(&["", "6", "y", "3", "", "n", "", "1", LUKS, "1", "n", "", "p"]);
    run(&term, &host).unwrap();
    assert!(term.text().contains("STOPPED: put that stick in"), "{}", term.text());
    assert!(State::load(&host.ks()).unwrap().unwrap().had_exports);
    // With it, one key signs, and both have its records.
    for k in &read_manifest(&host.ks()).unwrap().keys {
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
    input.extend([PW, PW, "12", MNEMONIC, "", "", "", "1", "ERASE", LUKS, LUKS, "", "p"]);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    assert!(term.text().contains("STOPPED: sdx is not the disk any more that you confirmed"), "{}", term.text());
    assert!(host.luks.lock().unwrap().is_none() && !host.ks().exists());
    // The PUBLIC USB, erased on request.
    std::fs::remove_file(host.root.join("swapped")).unwrap();
    let host = Fake::at(host.root.clone());
    let mut input = details_input();
    input.extend([PW, PW, "12", MNEMONIC, "", "", "", "1", "ERASE", LUKS, LUKS, "", "", "f", "no", "", "p"]);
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
    let cache = host.folder().join(KEYS_DIR).join(&k.nodes().file);
    let bytes = std::fs::read(&cache).unwrap();
    std::fs::write(&cache, vec![7; bytes.len()]).unwrap();
    std::fs::write(host.folder().join(SUMS_FILE), sums_lines(&host.folder()).unwrap()).unwrap();
    let text = check_run(&host, &with_public);
    assert!(text.contains("a cache on the PUBLIC USB differs") && text.contains("Check FAILED"), "{text}");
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
    assert!(text.contains("The registrations are safe on the KEYSTORE USB"), "{text}");
    assert!(text.contains("so the station does not erase it"), "{text}");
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
    *host.luks.lock().unwrap() = None; // the old KEYSTORE USB is lost, sdx is a new stick
    let wrong = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let term = Script::new(&["", "3", "", "2", "", "", "", PW, PW, "12", wrong, "", "", "", "p"]);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("do not give the key of the earlier PUBLIC USB") && !text.contains("ALL DATA"), "{text}");

    // The earlier PUBLIC USB is disk 2; it is not offered as the new KEYSTORE USB.
    let input =
        ["", "3", "", "2", "", "", "", PW, PW, "12", MNEMONIC, "", "", "", "1", "ERASE", LUKS, LUKS, "", "", ""];
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("2 validators on Test Net (chain id 31337), height 10, indices 0-1"), "{text}");
    assert!(text.contains("1 registrations of these keys. Their leaves are kept as used."), "{text}");
    assert!(text.contains("Not offered: sdy"), "{text}");
    assert_eq!(text.matches("   matches the earlier public key").count(), 2, "{text}");
    assert_eq!(text.matches(RECOVER_WARNING).count(), 2, "at the start and at the end: {text}");
    assert_eq!(leaves(&host, 0), used);
    assert!(leaves(&host, 1).is_empty());
    // The caches are in the folder of the earlier run, before and after the registration has made one for this run.
    let with_public = ["", "", "1", "", "p"];
    assert!(check_run(&host, &["s", "", "p"]).contains("Check PASSED"));
    // The recovered key does not sign again for the same validator.
    let text = register_run(&host, &SIGN);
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
        assert_eq!(before[0].len(), 1, "{step}: the leaf is on the KEYSTORE USB");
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
    run(&term, host).unwrap();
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
    let mut v = vec!["", "8", "", "2", LUKS, PW, signed, "", "1", ""];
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
    got.remove("station-state.json");
    let secret = |n: &String| {
        !["cache", "checkpoint.key", "station-state.json"].iter().any(|x| n.ends_with(x))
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
    assert!(text.contains("Check PASSED") && !text.contains("Compare with the PUBLIC USB"), "{text}");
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
    assert!(go(&host, &input).contains("STOPPED: the run on this USB has not finished"));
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
    assert_eq!(text.matches("Insert the KEYSTORE USB stick.").count(), 1, "{text}");
    assert!(text.contains("BACKUP WRITTEN: backup 1") && text.contains("BACKUP WRITTEN: backup 2"), "{text}");
    let [mut a, mut b] = ["sdb", "sdc"].map(|d| tree(&host.root.join(d).join("backup")));
    assert_ne!(a.remove(state::STATE_FILE), b.remove(state::STATE_FILE));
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
        if !n.starts_with("checkpoint") && n != "station-state.json" {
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
    let text = go(&host, &["", "8", "", "2", LUKS, PW, "n", "n", "", "p"]);
    assert!(text.contains("use 3 (recover) with your mnemonic"), "{text}");
    // Damaged on the PUBLIC USB: the caches, the registration, the manifest.
    let k = read_manifest(&host.ks()).unwrap().keys[1].clone();
    let reg = registered(&host.folder()).0;
    let cache = host.folder().join(KEYS_DIR).join(&k.nodes().file);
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
    assert!(text.contains("STOPPED: ") && text.contains("has to know every registration"), "{text}");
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
    let input =
        ["", "3", "", "3", LUKS, "", "", "", PW, PW, "12", MNEMONIC, "", "", "", "1", "ERASE", LUKS, LUKS, "", "", ""];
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
    assert!(all_old, "a leaf is used, so the KEYSTORE USB says that the backups are old");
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
            t.into_iter().filter(|(n, _)| !n.starts_with("checkpoint") && n != "station-state.json").collect()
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
