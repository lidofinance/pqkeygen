//! The station flow end to end on a fake machine: scripted input, two directories as the USB disks, the cpu backend
//! with trial keys. TEST MNEMONIC ONLY.

use std::path::PathBuf;
use std::sync::Mutex;

use super::host::{Checks, Disk, Host};
use super::term::Script;
use super::*;

const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PW: &str = "correct horse battery";
const LUKS: &str = "luks passphrase";

struct Fake {
    root: PathBuf,
    /// The LUKS passphrase of sdx once formatted; sdy formatted as PUBLIC.
    luks: Mutex<Option<String>>,
    public: Mutex<bool>,
    powered_off: Mutex<bool>,
}

impl Fake {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("pqkeygen-station-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        Self { root, luks: Mutex::new(None), public: Mutex::new(false), powered_off: Mutex::new(false) }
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
            iso: Ok(("ab".repeat(32), 1 << 20, "sr0".into())),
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
        let fat = self.public.lock().unwrap().then(|| "PQPUBLIC".to_string());
        vec![
            Disk { name: "sdx".into(), bytes: 16 << 30, model: "Fake A".into(), usb: true, luks, fat: None },
            Disk { name: "sdy".into(), bytes: 8 << 30, model: "Fake B".into(), usb: true, luks: None, fat },
        ]
    }
    fn format_keystore(&self, d: &Disk, passphrase: &str) -> Result<PathBuf, String> {
        assert_eq!(d.name, "sdx");
        let _ = std::fs::remove_dir_all(self.ks());
        std::fs::create_dir_all(self.ks()).unwrap();
        *self.luks.lock().unwrap() = Some(passphrase.into());
        Ok(self.ks())
    }
    fn open_keystore(&self, d: &Disk, passphrase: &str, _ro: bool) -> Result<PathBuf, String> {
        assert_eq!(d.name, "sdx");
        match self.luks.lock().unwrap().as_deref() {
            Some(p) if p == passphrase => Ok(self.ks()),
            _ => Err("wrong passphrase".into()),
        }
    }
    fn format_public(&self, d: &Disk) -> Result<PathBuf, String> {
        assert_eq!(d.name, "sdy");
        let _ = std::fs::remove_dir_all(self.public_dir());
        std::fs::create_dir_all(self.public_dir()).unwrap();
        *self.public.lock().unwrap() = true;
        Ok(self.public_dir())
    }
    fn open_public(&self, d: &Disk, _ro: bool) -> Result<PathBuf, String> {
        assert_eq!(d.name, "sdy");
        Ok(self.public_dir())
    }
    fn close_all(&self) -> Result<(), String> {
        Ok(())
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

/// Self-check, menu 2, details for 2 hoodi trial keys of height 10.
fn details_input() -> Vec<&'static str> {
    vec!["", "2", "2", "0", "2", "", "10", ""]
}

#[test]
fn enter_alone_picks_hoodi() {
    let host = Fake::new("network");
    let mut input = details_input();
    input[2] = "";
    input.extend([PW, PW, "12", MNEMONIC, "", ""]);
    input.extend(usb_input());
    input.extend(["", ""]);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    assert!(term.text().contains("Network          hoodi (chain id 560048)"), "{}", term.text());
    let _ = std::fs::remove_dir_all(&host.root);
}

fn usb_input() -> Vec<&'static str> {
    // KEYSTORE: inserted, disk 1, ERASE, passphrase twice; PUBLIC: inserted, the only other disk, ERASE.
    vec!["", "1", "ERASE", LUKS, LUKS, "", "", "ERASE"]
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
    input.extend(["", "1", "ERASE", short, &tabs, PW, LUKS, LUKS, "", "", "ERASE"]);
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
    let term = Script::new(&["", "5", "", "1", LUKS, "12", MNEMONIC, "", LUKS, PW, PW, "", "", "", ""]);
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
    let pubd = host.public_dir();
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
    let term = Script::new(&["", "5", "", "1", LUKS, "12", wrong, "", "12", MNEMONIC, "", PW, "", "", "", ""]);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("1 of 2 validators done"), "{text}");
    assert!(text.contains("not the one this run started with"), "{text}");
    assert!(text.contains("done in an earlier run, skipped"), "{text}");
    assert!(text.contains("is the PUBLIC USB of this run; it is kept"), "{text}");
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

/// A PUBLIC USB of another run is not completed: resume says so and asks for ERASE.
#[test]
fn resume_does_not_mix_two_runs_on_a_public_usb() {
    let host = Fake::new("mix");
    create_from_mnemonic(&host);
    let mut state = State::load(&host.ks()).unwrap().unwrap();
    state.finished = false;
    state.save(&host.ks()).unwrap();
    let foreign = "keystore-m_5326_3600_560048_0_0-5.vrfcache";
    std::fs::write(host.public_dir().join(KEYS_DIR).join(foreign), "x").unwrap();
    let term = Script::new(&["", "5", "", "1", LUKS, "12", MNEMONIC, "", PW, "", "", "ERASE", "", ""]);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains(&format!("is a PUBLIC USB, but not of this run: it has {foreign}")), "{text}");
    assert!(text.contains("DONE: 2 validator keys on hoodi (0 built in this run"), "{text}");
    assert_eq!(files(&host.public_dir().join(KEYS_DIR)).len(), 4);
    let _ = std::fs::remove_dir_all(&host.root);
}

/// USB sticks with the structure from before validator_keys: check, resume and recover say so and write nothing.
#[test]
fn old_sticks_are_refused() {
    let host = Fake::new("old");
    create_from_mnemonic(&host);
    for root in [host.ks(), host.public_dir()] {
        std::fs::remove_file(root.join(MANIFEST)).unwrap();
        std::fs::remove_dir_all(root.join(KEYS_DIR)).unwrap();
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

#[test]
fn new_mnemonic_shown_then_retyped() {
    let host = Fake::new("new");
    let zero = format!("{} art", ["abandon"; 23].join(" "));
    let mut input = vec!["", "1", "2", "0", "1", "", "10", "", PW, PW];
    // Shown, Enter. Word 1: a wrong word, a word in no list, then right by four letters. One word too far back and
    // again. Then the words are asked for, shown a second time and typed.
    input.extend(["", "ability", "abandn", "aban", "aban", "<", "s"]);
    // Three words that do not match show them a third time. Then all in one line.
    input.extend(["", "zoo", "zoo", "zoo", "", "", zero.as_str()]);
    input.extend(usb_input());
    input.extend(["", ""]);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains(" 1. abandon") && text.contains("24. art"), "{text}");
    assert!(text.contains("Word 1 does not match."), "{text}");
    assert!(text.contains("Word 1 is not in the word list,"), "{text}");
    assert_eq!(text.matches("Your new mnemonic. Write the 24 words").count(), 3, "{text}");
    assert_eq!(text.matches("Word  2 of 24: ").count(), 2, "after one word, and again after going back: {text}");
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
    // checksum is; word 12 is corrected, first by four letters that also begin a French word.
    input.extend(["abandon", "aban", "abaco", "ABANDON", "abandon", "abandon", "abandon"]);
    input.extend(["abandon", "abandon", "abandon", "abandon", "abandon", "zoo"]);
    input.extend(["12", "abou", "", "12", "about", "", ""]);
    input.extend(usb_input());
    input.extend(["", ""]);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("Word 3 is not in the english or french word list,"), "{text}");
    assert!(text.contains("one is wrong or two are swapped"), "{text}");
    assert!(text.contains("12. zoo"), "{text}");
    assert!(text.contains("Mnemonic accepted: language english"), "{text}");
    let state = State::load(&host.ks()).unwrap().unwrap();
    let seed = Mnemonic::parse(MNEMONIC, None).unwrap().to_seed("");
    assert_eq!(state.fingerprint, state::fingerprint(&seed[..]), "the same seed as from the whole phrase");
    // The words leave the screen before the next question.
    let after = &text[text.rfind("Word 12: ").unwrap()..];
    assert!(after.find("[clear]").unwrap() < after.find("Mnemonic accepted").unwrap(), "{text}");
    let _ = std::fs::remove_dir_all(&host.root);
}

#[test]
fn recover_compares_with_the_public_usb() {
    let host = Fake::new("recover");
    create_from_mnemonic(&host);
    // Recover: earlier PUBLIC USB is disk 2; details: passes default; password; mnemonic; new KEYSTORE USB.
    let input =
        vec!["", "3", "", "2", "", "", "", PW, PW, "12", MNEMONIC, "", "", "", "1", "ERASE", LUKS, LUKS, "", ""];
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("2 validators on hoodi (chain id 560048), height 10, indices 0-1"), "{text}");
    assert_eq!(text.matches("   matches the earlier PUBLIC USB").count(), 2, "{text}");
    assert!(text.contains("Every rebuilt key matches"), "{text}");
    assert_eq!(text.matches(RECOVER_WARNING).count(), 2, "at the start and at the end: {text}");

    // Another mnemonic: the first key already differs and the run stops.
    let wrong = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let input = vec!["", "3", "", "2", "", "", "", PW, PW, "12", wrong, "", "", "", "1", "ERASE", LUKS, LUKS, "", "p"];
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("STOPPED: m/5326/3600/560048/0/0: the rebuilt public key"), "{text}");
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
        fn format_keystore(&self, d: &Disk, p: &str) -> Result<PathBuf, String> {
            self.0.format_keystore(d, p)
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
    assert_eq!(compact(&[0, 1, 2, 4, 7, 8]), "0-2, 4, 7-8");
    assert_eq!(grouped(&"0123456789abcdef".repeat(4)).lines().count(), 2);
}

#[test]
fn partition_layout() {
    use super::host::{KEYSTORE_TABLE, PUBLIC_TABLE, first_partition};
    assert_eq!(first_partition("sdb"), "sdb1");
    assert_eq!(first_partition("vdc"), "vdc1");
    assert_eq!(first_partition("nvme0n1"), "nvme0n1p1");
    assert_eq!(first_partition("mmcblk0"), "mmcblk0p1");
    // GPT, Linux LUKS type, the label as partition name, hidden and no drive letter for Windows.
    assert!(KEYSTORE_TABLE.starts_with("label: gpt\n"));
    assert!(KEYSTORE_TABLE.contains("type=CA7D7CCB-63ED-4C53-861C-1742536059CC"));
    assert!(KEYSTORE_TABLE.contains(&format!("name={KEYSTORE_LABEL},")));
    assert!(KEYSTORE_TABLE.contains("attrs=\"GUID:62,63\""));
    assert_eq!(PUBLIC_TABLE, "label: dos\ntype=c\n");
}
