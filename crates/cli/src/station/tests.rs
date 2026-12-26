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
    input.extend([PW, PW, MNEMONIC, "", ""]);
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
    input.extend([PW, PW, MNEMONIC, "", ""]);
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
    input.extend([short, &tabs, PW, PW, MNEMONIC, "", ""]);
    input.extend(["", "1", "ERASE", short, &tabs, PW, LUKS, LUKS, "", "", "ERASE"]);
    input.extend(["", ""]); // eject, power off
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert_eq!(text.matches("Too short: at least 12 characters.").count(), 4, "{text}");
    assert_eq!(text.matches("This is the keystore password. Choose another one.").count(), 1, "{text}");
    assert_eq!(host.luks.lock().unwrap().as_deref(), Some(LUKS));

    // A run cut before its first key asks for a new keystore password: not the LUKS passphrase just typed.
    let mut state = State::load(&host.ks()).unwrap().unwrap();
    state.finished = false;
    state.save(&host.ks()).unwrap();
    std::fs::remove_dir_all(host.ks().join("keys")).unwrap();
    let term = Script::new(&["", "5", "", "1", LUKS, MNEMONIC, "", LUKS, PW, PW, "", "", "", ""]);
    run(&term, &host).unwrap();
    let text = term.text();
    assert_eq!(text.matches("This is the LUKS passphrase. Choose another one.").count(), 1, "{text}");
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

    let v0 = "m_5326_3600_560048_0_0";
    let ks = host.ks();
    assert_eq!(files(&ks), ["checkpoint.key", "checkpoints", "keys", "station-state.json"]);
    // The empty EIP-8559 file (hoodi's root is built in) stays with the keystore; its lock file is left as register
    // leaves it.
    assert_eq!(
        files(&ks.join("keys").join(v0)),
        [
            "keystore.json",
            "manifest.json",
            "signing_protection.json",
            "signing_protection.json.lock",
            "vrf.cache",
            "xmss.cache"
        ]
    );
    let pubd = host.public_dir();
    assert_eq!(files(&pubd), ["SHA256SUMS", "keys", "station-summary.txt"]);
    assert_eq!(files(&pubd.join("keys").join(v0)), ["manifest.json", "vrf.cache", "xmss.cache"]);
    let state = State::load(&ks).unwrap().unwrap();
    assert!(state.finished && state.accounts == [0, 1] && state.b == 10 && state.passes == 2);
    let hash = output::sha256_hex(&std::fs::read(pubd.join("SHA256SUMS")).unwrap());
    assert!(text.contains(&grouped(&hash)), "the done screen shows the bundle hash");
    // Same key as generate would give: the keystore opens under the password and names the manifest's key.
    let m = output::done(&ks.join("keys"), &Path::validator(560048, 0).unwrap()).unwrap();
    let ksj =
        Keystore::from_json(&std::fs::read_to_string(ks.join("keys").join(v0).join("keystore.json")).unwrap()).unwrap();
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

    // A power cut during key 2: its output gone, the run not finished. Resume, first with a wrong mnemonic.
    let mut state = state;
    state.finished = false;
    state.save(&ks).unwrap();
    std::fs::remove_dir_all(ks.join("keys").join("m_5326_3600_560048_0_1")).unwrap();
    let wrong = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let term = Script::new(&["", "5", "", "1", LUKS, wrong, "", MNEMONIC, "", PW, "", "", "", ""]);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("1 of 2 validators done"), "{text}");
    assert!(text.contains("not the one this run started with"), "{text}");
    assert!(text.contains("done in an earlier run, skipped"), "{text}");
    assert!(text.contains("is a PUBLIC USB of the station; it is kept"), "{text}");
    assert!(text.contains("DONE: 2 validator keys on hoodi (1 built in this run"), "{text}");
    let hash2 = output::sha256_hex(&std::fs::read(pubd.join("SHA256SUMS")).unwrap());
    assert!(text.contains(&grouped(&hash2)));
    assert!(State::load(&ks).unwrap().unwrap().finished);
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
    let typo = zero.replacen("abandon", "ability", 1);
    let mut input = vec!["", "1", "2", "0", "1", "", "10", "", PW, PW];
    // Shown, Enter; a typo in word 1, type again; then right.
    input.extend(["", typo.as_str(), "", zero.as_str()]);
    input.extend(usb_input());
    input.extend(["", ""]);
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains(" 1. abandon") && text.contains("24. art"), "{text}");
    assert!(text.contains("Words 1 do not match"), "{text}");
    assert!(text.contains("The mnemonic matches"), "{text}");
    let state = State::load(&host.ks()).unwrap().unwrap();
    assert_eq!(state.mode, Mode::New);
    assert_eq!(state.languages, ["english"]);
    // The key of the shown words, as `generate` would derive it.
    let seed = Mnemonic::parse(&zero, None).unwrap().to_seed("");
    assert_eq!(state.fingerprint, state::fingerprint(&seed[..]));
}

#[test]
fn recover_compares_with_the_public_usb() {
    let host = Fake::new("recover");
    create_from_mnemonic(&host);
    // Recover: earlier PUBLIC USB is disk 2; details: passes default; password; mnemonic; new KEYSTORE USB.
    let input = vec!["", "3", "", "2", "", "", "", PW, PW, MNEMONIC, "", "", "", "1", "ERASE", LUKS, LUKS, "", ""];
    let term = Script::new(&input);
    run(&term, &host).unwrap();
    let text = term.text();
    assert!(text.contains("2 validators on hoodi (chain id 560048), height 10, indices 0-1"), "{text}");
    assert_eq!(text.matches("   matches the earlier PUBLIC USB").count(), 2, "{text}");
    assert!(text.contains("Every rebuilt key matches"), "{text}");
    assert_eq!(text.matches(RECOVER_WARNING).count(), 2, "at the start and at the end: {text}");

    // Another mnemonic: the first key already differs and the run stops.
    let wrong = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let input = vec!["", "3", "", "2", "", "", "", PW, PW, wrong, "", "", "", "1", "ERASE", LUKS, LUKS, "", "p"];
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
