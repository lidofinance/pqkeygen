//! `pqkeygen station`: the guided keygen of the offline station ISO. systemd starts it on the console after boot;
//! the operator types no commands.
//!
//! 1. Self-check: ISO hash, offline, no swap, Secure Boot, lockdown, GPU, ECC, RAM.
//! 2. Menu: new keys (new mnemonic), keys from my mnemonic, recover, check a key USB, resume a cut run, register keys,
//!    make or update a backup stick, restore one (backup.rs), keys from a rented machine (tee.rs).
//! 3. The stick from the online computer, read-only: the validators and a network (stick.rs).
//! 4. Details: network, first validator index, count, passes, keystore password; a time estimate.
//! 5. Mnemonic: typed word by word. A new one is shown and retyped in full; an existing one is in any BIP-39 list.
//! 6. USB disks: the KEYSTORE USB (erased, GPT, LUKS2 in its one partition) holds what `generate` writes, checkpoints
//!    and the run record. The PUBLIC USB (FAT32 or exFAT, used as it is) gets the public bundle in a folder of its own:
//!    the manifest and the caches.
//! 7. Progress, then the public bundle's sha256 to write down, registration (registration.rs), eject, power off.
//!
//! Secrets stay in memory: the mnemonic, the BIP-39 passphrase, the LUKS passphrase and the keystore password are
//! never written anywhere. Only the encrypted keystore USB holds key material (the ERC-8519 keystores).

mod backup;
mod bootsector;
mod host;
mod registration;
mod state;
mod stick;
mod tee;
mod term;
pub(crate) mod words;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::path::{Path as FsPath, PathBuf};

use pqkeygen_backend::{Kind, Spec, SubtreeBackend, VrfJob, XMSS_CACHED_LEVEL};
use pqkeygen_core::cache::XMSS_LEVEL;
use pqkeygen_core::ckpt::CkptKey;
use pqkeygen_core::derive::{self, KeySeeds, Mnemonic, MnemonicLanguage, Path};
use pqkeygen_core::keygen::{self, KeyOutput, KeySpec, Options, VrfChoice};
use pqkeygen_core::keystore::{self, Kdf, Keystore, encode_password};
use pqkeygen_core::network::{self, Network};
use pqkeygen_core::output::{self, KEYS_DIR, KeyEntry, MANIFEST, Manifest, OlderKey};
use pqkeygen_core::validators::List;
use pqkeygen_core::{ecc, protection};
use pqkeygen_tee::attest::{Attestation, ConfidentialSpace, Release};
use zeroize::Zeroizing;

use crate::MAINNET_WARNING;
use crate::progress::{self, View, hms};
use crate::speed::{Speed, Trial, WRONG_NODES, best_device, card_name, kind_label, label, software, spec_name};
use crate::{BuildError, Fault};
use host::{BACKUP_LABEL, Checks, Disk, Host, KEYSTORE_LABEL, PUBLIC_LABEL, human_bytes};
use registration::{
    Brought, IN_SIGNER, Public, SeedsOf, check_exports, check_older, forget_waiting, is_public, leaves_first, made_in,
    never_erased, readable, registration_problems, root_problems, used_before,
};
use state::{CKPT_DIR, CKPT_KEY, Expected, Mode, NetworkRecord, RUN_RECORD_VERSION, SUMMARY_FILE, SUMS_FILE, State};
use term::Term;

pub fn run(args: crate::Args) -> Result<(), String> {
    args.done()?;
    if unsafe { libc::geteuid() } != 0 {
        return Err("the station runs as root: it formats and mounts USB disks".into());
    }
    progress::quiet_on_panic();
    let mut st = Station {
        term: &term::Tty,
        host: &host::Linux,
        entropy: random_entropy,
        find_gpus: wait_for_gpus,
        spec: CPU,
        gpus: Vec::new(),
        lock_path: PathBuf::from("/run/pqkeygen-station.lock"),
        lock: None,
        checks: None,
        speed: None,
        rival: vendor_rival,
        try_backend: Trial::run,
        trials: Vec::new(),
        found: CPU,
        other: None,
        left_out: Vec::new(),
        wrong: false,
        settled: Vec::new(),
        open: |spec| pqkeygen_backend::open(spec, 0).map_err(|e| e.to_string()),
        export_room: Cell::new(stick::MAX_EXPORTS),
        note: Cell::default(),
        has_image: !Release::this().image_digests.is_empty(),
        attestation: &ConfidentialSpace::new(),
        rented: Cell::default(),
        clock_shift: Cell::default(),
        on_stop: Cell::default(),
    };
    st.main()
}

fn random_entropy() -> Result<[u8; 32], String> {
    let mut e = [0u8; 32];
    getrandom::fill(&mut e).map_err(|e| format!("random: {e}"))?;
    Ok(e)
}

const MIN_RAM: u64 = 3500 << 20;

const CPU: Spec = Spec { kind: Kind::Cpu, device: None };

/// [`pick_backend`], again for some seconds while the kernel's drivers get ready: the station can start before them.
fn wait_for_gpus() -> (Spec, Vec<String>) {
    // The PCI vendors of the GPUs that this image has drivers for.
    let vendors: &[&str] = match Kind::Cuda.built() {
        true => &["10de:"],
        false if Kind::ALL.iter().any(|k| *k != Kind::Cpu && k.built()) => &["1002:", "8086:"],
        false => &[],
    };
    let adapters = || {
        let mut all = display_adapters();
        all.retain(|a| vendors.iter().any(|v| a.starts_with(v)));
        all
    };
    settled(&adapters, &pick_backend, &|| std::thread::sleep(std::time::Duration::from_secs(1)))
}

/// What `find` gives when there is a GPU for every one of the `adapters`. A card can come later than the graphics chip in
/// the processor. It waits 15 rounds at most, and 3 when every adapter has its driver: not every one can build keys.
fn settled(
    adapters: &dyn Fn() -> Vec<String>,
    find: &dyn Fn() -> (Spec, Vec<String>),
    pause: &dyn Fn(),
) -> (Spec, Vec<String>) {
    let mut with_drivers = 0;
    for _ in 0..15 {
        let there = adapters();
        let found = find();
        with_drivers = if there.iter().any(|a| a.ends_with("(driver none)")) { 0 } else { with_drivers + 1 };
        if found.1.len() >= there.len() || with_drivers > 3 {
            return found;
        }
        pause();
    }
    find()
}

/// The first GPU backend this binary has and that sees a GPU, else the CPU. Also every GPU found. HIP and SYCL are left to
/// [`Station::fastest`]: their runtimes look for cards only once in a process, and they can crash.
fn pick_backend() -> (Spec, Vec<String>) {
    let mut gpus = Vec::new();
    let mut spec = None;
    for kind in Kind::ALL {
        if matches!(kind, Kind::Cpu | Kind::Hip | Kind::Sycl) || !kind.built() {
            continue;
        }
        let Ok(devs) = pqkeygen_backend::devices(kind) else { continue };
        for (i, d) in devs.iter().enumerate().filter(|(_, d)| !software(d)) {
            gpus.push(format!("{}:{i} {d}", kind.name()));
        }
        if spec.is_none() {
            spec = best_device(kind, &devs).map(|i| Spec { kind, device: Some(i) });
        }
    }
    (spec.unwrap_or(CPU), gpus)
}

/// The backend that a GPU maker has besides Vulkan, if this binary has it and there is a GPU of that maker: HIP for AMD,
/// SYCL for Intel.
fn vendor_rival() -> Option<Spec> {
    let there = |vendor: &str| display_adapters().iter().any(|a| a.starts_with(vendor));
    let (kind, _) =
        [(Kind::Hip, "1002:"), (Kind::Sycl, "8086:")].into_iter().find(|(k, vendor)| k.built() && there(vendor))?;
    Some(Spec { kind, device: None })
}

/// The display adapters on the PCI bus with their kernel drivers, for a machine whose GPU no backend finds.
fn display_adapters() -> Vec<String> {
    let read = |p: PathBuf| std::fs::read_to_string(p).unwrap_or_default().trim().trim_start_matches("0x").to_string();
    let mut found = Vec::new();
    for e in std::fs::read_dir("/sys/bus/pci/devices").into_iter().flatten().flatten() {
        let d = e.path();
        if read(d.join("class")).starts_with("03") {
            let driver = std::fs::read_link(d.join("driver")).ok();
            let driver = driver.as_ref().and_then(|l| l.file_name()).map_or("none".into(), |n| n.to_string_lossy());
            found.push(format!("{}:{} (driver {driver})", read(d.join("vendor")), read(d.join("device"))));
        }
    }
    found.sort();
    found
}

/// What the details screen settles.
#[derive(Clone, Debug)]
struct Params {
    network: Network,
    accounts: Vec<u32>,
    b: u32,
    passes: u32,
    /// The validators of the keys, if a file brought them.
    list: Option<List>,
}

/// Bytes of the nodes of a key of height `b`, with its leanXMSS nodes at `level`, and room for the small files.
fn node_bytes(b: u32, level: u32) -> u64 {
    let vrf = VrfJob::new(&[0; 32], 0..=((1u64 << b) - 1) as u32).expect("non-empty");
    (1u64 << (b - level)) * 20 + (vrf.nodes().end() - vrf.nodes().start() + 1) * 40 + (64 << 10)
}

/// Bytes that the public files of `n` keys of height `b` take on a stick.
fn key_bytes(b: u32, n: usize) -> u64 {
    node_bytes(b, XMSS_LEVEL) * n as u64
}

/// What the KEYSTORE USB needs: the keys, and twice the nodes of the one in work for its checkpoints.
fn keystore_need(b: u32, n: usize) -> u64 {
    key_bytes(b, n) + 2 * node_bytes(b, XMSS_CACHED_LEVEL) + (4 << 20)
}

fn public_need(b: u32, n: usize) -> u64 {
    key_bytes(b, n) + (1 << 20)
}

/// The seed and what the manifest records about the mnemonic.
struct Secret {
    seed: Zeroizing<[u8; 64]>,
    languages: Vec<MnemonicLanguage>,
    passphrase: bool,
    /// The station made this mnemonic since the last menu, so nothing else can have used it.
    made_here: bool,
}

enum Next {
    Menu,
    PowerOff,
}

/// An open KEYSTORE USB or backup stick.
struct Opened {
    disk: Disk,
    root: PathBuf,
    /// The USB stick password.
    luks: Zeroizing<String>,
}

/// The stick that [`Station::open_luks`] asks for.
#[derive(Clone, Copy, PartialEq)]
enum Want {
    Keystore,
    Backup,
    Either,
}

pub struct Station<'a> {
    term: &'a dyn Term,
    host: &'a dyn Host,
    entropy: fn() -> Result<[u8; 32], String>,
    spec: Spec,
    gpus: Vec<String>,
    /// Looks for them, with the backend to use.
    find_gpus: fn() -> (Spec, Vec<String>),
    lock_path: PathBuf,
    lock: Option<ConsoleLock>,
    checks: Option<Checks>,
    speed: Option<Speed>,
    /// The backend to compare with `spec` in the speed test.
    rival: fn() -> Option<Spec>,
    try_backend: fn(Spec) -> Result<Trial, String>,
    /// The lines of that comparison.
    trials: Vec<String>,
    /// The backend that the search found. `spec` can be the rival.
    found: Spec,
    /// The slower one of the two. It takes over if the other one fails.
    other: Option<Trial>,
    /// Backends that failed in a build. They stay out until the station starts again.
    left_out: Vec<Kind>,
    /// This computer gave a wrong node since the station started, in the speed test or in a build.
    wrong: bool,
    /// The folders of the runs that [`Station::settle`] let go on after that.
    settled: Vec<String>,
    open: fn(Spec) -> Result<Box<dyn SubtreeBackend>, String>,
    /// How many bytes of exports the task can still read, from all sticks together.
    export_room: Cell<u64>,
    /// Text for the top of the next screen: what the operator has to read although the screen is cleared.
    note: Cell<String>,
    /// release.json names an image for a rented machine. Without one no machine can be genuine, and the menu has no entry 9.
    has_image: bool,
    /// Says whether a rented machine is genuine.
    attestation: &'a dyn Attestation,
    /// The task is about keys from a rented machine: 9 goes on with it, not 5.
    rented: Cell<bool>,
    /// Seconds between the clock of this computer and the time that the operator typed.
    clock_shift: Cell<i64>,
    /// What the operator has to know if the task stops here, by an error or with `m`.
    on_stop: Cell<Option<&'static str>>,
}

const OTHER_RUNS: &str = "Keys that this GPU built in other runs can be wrong too.";
/// The run record is written and the run is not finished.
const RESUME: &str = "\
The run is on the KEYSTORE stick, with every key that is finished.
To go on, pick 5 in the menu and type the mnemonic again.";
/// A folder on the PUBLIC stick has every key of this run. None was finished here, so the run record is gone.
const NOTHING_LEFT: &str = "\
No key was built, and there is nothing to go on with. Start again with indices
above the used ones. For the used keys, take the KEYSTORE stick that had them
first. Only if it is lost, pick 3 (recover). The station does not erase this
KEYSTORE stick: take another one, or format it on another computer.";
/// The same, but the run has other indices, or finished keys that turned out to be second copies.
const WITHOUT_USED: &str = "\
This run does not build or use the keys that the other run has.

  For the rest    Pick 5 again with the PUBLIC stick of this run. It gets the
                  notes about second copies only then. What is half built is
                  kept.
  For those keys  Use the KEYSTORE stick that had them first. If it is lost, or
                  if this copy has registered or signed, pick 3 (recover).

For recover, bring every PUBLIC stick and the export of every signer that had
the keys. After it, take each other KEYSTORE stick. First check that it has no
other keys. Then destroy it.";
/// The same for a run of menu 9. Its PUBLIC stick is the one that is in.
const WITHOUT_USED_9: &str = "\
This run does not make or use the keys that the other run has.

  For the rest    Leave both sticks in and pick 9 again.
  For those keys  Use the KEYSTORE stick that had them first. If it is lost, or
                  if this copy has registered or signed, pick 3 (recover).

For recover, bring every PUBLIC stick and the export of every signer that had
the keys. After it, take each other KEYSTORE stick. First check that it has no
other keys. Then destroy it.";
/// A finished key of this KEYSTORE stick is in the folder of another run too, and it is not noted as the second copy. A leaf
/// that the other copy used may be known only there, so the first copy may go on without that folder only if there is none.
const MADE_TWICE: &str = "\
The finished keys stay as they are. Find out which KEYSTORE stick had the key
first. Only that one may sign.

  This one    Only if the other copy never registered or signed: take the
              other KEYSTORE stick. First check that it has no other keys.
              Then destroy it, and pick 5 again with another PUBLIC stick.
              If the copy did, or you do not know, pick 3 (recover).
  The other   Pick 5 again and type COPY. If 5 does not ask for that, do not
              sign with this stick and do not import it. If this copy has
              registered or signed, pick 3 (recover).
  Not known   Pick 3 (recover).

For recover, bring every PUBLIC stick and the export of every signer that had
the key. After it, take each other KEYSTORE stick. First check that it has no
other keys. Then destroy it.";
/// The same for a run of menu 9.
const MADE_TWICE_9: &str = "\
Find out which KEYSTORE stick had the key first. Only that one may sign.

  This one    Only if the other copy never registered or signed: take the
              other KEYSTORE stick. First check that it has no other keys.
              Then destroy it. On another computer, move the folder of each
              other run from the PUBLIC stick to another stick. Then pick 9
              again. If the copy did, or you do not know, pick 3 (recover).
  The other   Pick 9 again and type COPY. If 9 does not ask for that, do not
              sign with this stick and do not import it. If this copy has
              registered or signed, pick 3 (recover).
  Not known   Pick 3 (recover).

For recover, bring every PUBLIC stick and the export of every signer that had
the key. After it, take each other KEYSTORE stick. First check that it has no
other keys. Then destroy it.";
/// The run record is written, and the PUBLIC stick has a folder that could show used indices, but cannot be read.
const NOT_READABLE: &str = "\
The run is on the KEYSTORE stick. Look at that folder first and repair it. Pick
5 only after that, or if you know that this mnemonic has not used these indices.";
/// A new mnemonic was typed back from the paper, and there is no run record.
const WORDS_GOOD: &str = "\
Your 24 words are good, but no key was built. To use them, pick 2 in the menu
and type them from your paper.";

/// Above the first question of a run, before a mnemonic is made or typed.
const NEEDS: &str = "\
You need for the whole run:
  2 USB sticks    KEYSTORE, which the station erases, and PUBLIC
  2 USB ports     that stay free for them. The ISO stick can come out now.
  2 passwords     new ones, of 12 characters or more
  Paper and pen   for a new mnemonic of 24 words, or the paper with yours
Better: a third stick for a backup.";

/// What comes after a run.
const NEXT_REGISTER: &str = "Next: register the keys, 6 in the menu. Then import them into your signer.";
const LATER: &str = "\
Next: when your network has a registration contract, pick 6 in the menu. After
that, import the keys into your signer.";

const CANCEL: &str = "cancelled";
/// The most rows for keys on the last screen of a run.
const MOST_KEYS: usize = 8;

/// The answer, or a cancel if it is `m`.
fn not_menu<T: AsRef<str>>(answer: T) -> Result<T, String> {
    if answer.as_ref().trim().eq_ignore_ascii_case("m") { Err(CANCEL.into()) } else { Ok(answer) }
}

/// The answers to a question with keys: "[b] make a backup   [Enter] go on" takes `b` and an empty line, [y/n] takes `y`
/// and `n`, and [Y/n] an empty line too.
fn keys(prompt: &str) -> Vec<&'static str> {
    const LETTERS: &str = "abcdefghijklmnopqrstuvwxyz";
    let mut v = Vec::new();
    for key in prompt.split('[').skip(1).filter_map(|s| s.split_once(']')).map(|s| s.0) {
        if ["Enter", "Y/n"].contains(&key) {
            v.push("");
        }
        let letters = if key == "Enter" { "" } else { key };
        for one in letters.split('/').filter(|l| l.len() == 1) {
            v.extend(LETTERS.find(&one.to_ascii_lowercase()).map(|i| &LETTERS[i..=i]));
        }
    }
    v
}
/// The fewest characters of a new keystore password or LUKS passphrase, control codes not counted: the keystore
/// drops them.
const MIN_PASSWORD: usize = 12;

/// The ISO has no other keyboard layout. A password typed with another one in mind opens nothing on another computer.
const KEYBOARD: &str = "\
This keyboard has the US English layout: y, z and signs can be on other keys.
Look at Caps Lock too.";

/// How long all words of a new mnemonic show.
const ALL_WORDS: std::time::Duration = std::time::Duration::from_secs(5);
/// Recover cannot know which leaves the keys used: that is only in the old KEYSTORE USB's files, their backup and the
/// signer that had the keys.
const RECOVER_WARNING: &str = "\
WARNING: the mnemonic does not know which leaves a key has used. The new
signing_protection file in validator_keys lists only what the station is given
here: the registrations on your PUBLIC sticks, the leaves on a backup stick and
the export (EIP-8559) of a signer. If a key signed anything else, copy your
latest old file over the new one before the key signs again. Keep the name of
the new file: its number is that of the new keystore. Never leave two files for
one key. Signing two messages at one leaf can let others forge signatures.";

/// Names the second copies of `manifest`, if there are any.
fn copies_text(manifest: &Manifest) -> Option<String> {
    let keys: String = manifest
        .second_copies()
        .map(|(k, o)| format!("  index {}, of the one in\n    {}\n", k.account, o.folder))
        .collect();
    (!keys.is_empty()).then(|| {
        format!(
            "WARNING: these keys are second copies of older ones:\n{keys}\
             They do not know the used leaves and never sign. Do not import them into a\n\
             signer. If that is wrong, docs/station.md says how to get the key back."
        )
    })
}

/// Hex in groups of four, eight groups a line: easier to copy onto paper.
fn grouped(h: &str) -> String {
    let groups: Vec<&str> = h.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).expect("hex")).collect();
    groups.chunks(8).map(|l| format!("   {}", l.join(" "))).collect::<Vec<_>>().join("\n")
}

/// The lock of the console that runs the station. A tool that starts at the same moment has the file open for a moment too,
/// so closing it alone does not always release the lock.
struct ConsoleLock(File);

impl Drop for ConsoleLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn header(title: &str) -> String {
    format!("==== pqkeygen offline keygen station ==== {title}")
}

/// The temperature of the first GPU that tells it.
pub fn gpu_temp() -> Option<String> {
    host::Linux.gpu_temp()
}

impl<'a> Station<'a> {
    fn say(&self, text: &str) {
        self.term.out(text);
        self.term.out("\n");
    }

    fn ask(&self, prompt: &str) -> Result<String, String> {
        self.term.line(prompt).map(|s| s.trim().to_string()).map_err(|e| format!("terminal: {e}"))
    }

    fn hidden(&self, prompt: &str) -> Result<Zeroizing<String>, String> {
        self.term.hidden(prompt).map_err(|e| format!("terminal: {e}"))
    }

    /// A question with keys to choose from, see [`keys`]. Returns the key as a small letter, `""` for Enter. It asks again
    /// after any other answer, so a typing error is never taken for Enter.
    fn choose(&self, prompt: &str) -> Result<&'static str, String> {
        let keys = keys(prompt);
        loop {
            let a = self.ask(&format!("{prompt}: "))?.to_lowercase();
            let a = match a.as_str() {
                "yes" => "y",
                "no" => "n",
                a => a,
            };
            if let Some(key) = keys.iter().find(|k| **k == a) {
                return Ok(key);
            }
            self.say("That is not one of the keys in brackets.");
        }
    }

    /// The same, and `m` goes back to the menu: for every question before the station writes.
    fn ask_or_menu(&self, prompt: &str) -> Result<&'static str, String> {
        not_menu(self.choose(&format!("{prompt}   [m] menu"))?)
    }

    /// Whether the operator types the whole `word`, in any case.
    fn confirmed(&self, prompt: &str, word: &str) -> Result<bool, String> {
        Ok(self.value_or_menu(prompt)?.eq_ignore_ascii_case(word))
    }

    /// The same for a question that takes a value.
    fn value_or_menu(&self, prompt: &str) -> Result<String, String> {
        not_menu(self.ask(&format!("{prompt} ([m] menu): "))?)
    }

    /// The same for a password. No password of the station is as short as `m`; a mnemonic passphrase can be.
    fn password_or_menu(&self, prompt: &str) -> Result<Zeroizing<String>, String> {
        not_menu(self.hidden(&format!("{prompt} ([m] menu): "))?)
    }

    /// The password `first` once more. An empty line shows on the computer's own screen what was typed: no password is
    /// empty, so it can be nothing else. `menu`: `m` goes back to the menu. False if the two differ.
    fn again(&self, first: &Zeroizing<String>, menu: bool) -> Result<bool, String> {
        let prompt = if self.term.is_own_screen() { "Again, or [Enter] alone to see it" } else { "Again" };
        loop {
            let b = if menu { self.password_or_menu(prompt)? } else { self.hidden(&format!("{prompt}: "))? };
            if b.is_empty() && self.term.is_own_screen() {
                self.show_password(first)?;
                continue;
            }
            if b == *first {
                return Ok(true);
            }
            self.say("The two entries differ.");
            return Ok(false);
        }
    }

    /// Shows a password on a screen of its own, which Enter clears with the scrollback.
    fn show_password(&self, password: &str) -> Result<(), String> {
        self.screen("what you typed");
        let mut text = Zeroizing::new(String::with_capacity(4 * password.len() + 200));
        text.push_str(&format!("Length {}, without the empty lines around it:\n\n", password.chars().count()));
        // A control code must not reach the terminal.
        text.extend(password.chars().map(|c| if c.is_control() { '?' } else { c }));
        text.push_str("\n\n[Enter] hide it: ");
        let r = self.shown(&text);
        self.screen("password");
        r.map(|_| ())
    }

    /// A mnemonic word. The rest of a word of `lists` shows as soon as the letters typed name it.
    fn word(&self, prompt: &str, lists: &[MnemonicLanguage]) -> Result<Zeroizing<String>, String> {
        let rest = |typed: &str| {
            // Looking through all word lists takes too long for every key of a pasted line.
            if typed.contains(' ') {
                return None;
            }
            let word = words::resolve(typed, lists)?;
            word.strip_prefix(typed).map(|r| Zeroizing::new(r.to_string()))
        };
        self.term.word(prompt, &rest).map_err(|e| format!("terminal: {e}"))
    }

    fn shown(&self, prompt: &str) -> Result<Zeroizing<String>, String> {
        self.term.shown(prompt).map_err(|e| format!("terminal: {e}"))
    }

    fn screen(&self, title: &str) {
        self.term.clear();
        self.say(&format!("{}\n", header(title)));
        let note = self.note.take();
        if !note.is_empty() {
            self.say(&format!("{note}\n"));
        }
    }

    fn main(&mut self) -> Result<(), String> {
        if let Next::PowerOff = self.self_check()? {
            self.host.power_off();
            return Ok(());
        }
        loop {
            match self.menu() {
                Ok(Next::Menu) => {}
                Ok(Next::PowerOff) => {
                    self.host.power_off();
                    return Ok(());
                }
                Err(e) if e.starts_with("terminal:") => {
                    let _ = self.host.close_all();
                    return Err(e);
                }
                Err(e) => {
                    let closed = match self.host.close_all() {
                        Ok(()) => "The USB disks are closed.".to_string(),
                        Err(c) => format!("Closing the USB disks failed: {c}"),
                    };
                    if e != CANCEL {
                        self.say(&format!("\nSTOPPED: {e}"));
                    }
                    if let Some(text) = self.on_stop.take() {
                        // The older texts name the entries that began a run.
                        let text = match self.rented.get() {
                            true => text
                                .replace("ick 5", "ick 9")
                                .replace("ick\n5", "ick\n9")
                                .replace("ick 2 in", "ick 9 in"),
                            false => text.into(),
                        };
                        self.say(&format!("\n{text}\n"));
                    }
                    self.say(closed.as_str());
                    // Keys that were pressed during a build must not clear this screen.
                    self.term.pause(std::time::Duration::ZERO);
                    self.ask("[Enter] back to the menu: ")?;
                }
            }
        }
    }

    /// Screen 1. Blocks on a network interface or swap: then only power off is offered.
    fn self_check(&mut self) -> Result<Next, String> {
        loop {
            self.screen("self-check");
            self.say("Checking. This reads the whole ISO stick...");
            let mut c = self.host.checks();
            let before = self.spec_name();
            (self.spec, self.gpus) = (self.find_gpus)();
            self.found = self.spec;
            if self.spec_name() != before {
                self.speed = None;
            }
            let rival = (self.rival)();
            self.screen("self-check");
            let mut blocked = Vec::new();
            self.say(&format!(
                "pqkeygen {} (commit {}), leanVM {}",
                env!("CARGO_PKG_VERSION"),
                c.commit,
                output::LEANVM_DESCRIBE
            ));
            self.say("");
            match &c.iso {
                Ok((h, len, dev)) => {
                    self.say(&format!(
                        "ISO sha256     (boot medium {dev}, {len} bytes). Compare with the published hash:"
                    ));
                    self.say(&grouped(h));
                    self.say(
                        "               A changed ISO could show any hash here. The check that counts is the one on",
                    );
                    self.say("               another computer, before you write the stick.");
                }
                Err(e) => self.say(&format!("ISO sha256     not computed: {e}")),
            }
            if let (Err(_), Some(h)) = (&c.iso, self.iso_hash()) {
                self.say("               The ISO stick is out. This is the hash of the first check:");
                self.say(&grouped(&h));
                c.iso = self.checks.take().expect("it has the hash").iso;
            } else if c.iso.is_ok() {
                self.say("               The system runs from RAM: you can remove the ISO stick now.");
            }
            match &c.nics {
                Ok(n) if n.is_empty() => self.say("Network        OK: no network interfaces, loopback only"),
                Ok(n) => {
                    self.say(&format!("Network        FAIL: network interfaces present: {}", n.join(", ")));
                    blocked.push("a network interface is present");
                }
                Err(e) => {
                    self.say(&format!("Network        FAIL: {e}"));
                    blocked.push("the network interfaces cannot be listed");
                }
            }
            if c.swaps == 0 {
                self.say(&format!("Memory         OK: no swap, the system runs from RAM ({})", c.root_fs));
            } else {
                self.say(&format!("Memory         FAIL: {} swap areas active", c.swaps));
                blocked.push("swap is active");
            }
            self.say(&format!(
                "Secure Boot    {}",
                match c.secure_boot {
                    Some(true) => "on",
                    Some(false) => "OFF: turn it on in the firmware settings for real keys",
                    None => "not available (BIOS boot)",
                }
            ));
            self.say(&format!(
                "Kernel         lockdown {}, module signatures {}",
                c.lockdown,
                if c.sig_enforce { "enforced" } else { "NOT enforced" }
            ));
            if self.gpus.is_empty() && rival.is_none() {
                self.say(match Kind::ALL.iter().any(|k| *k != Kind::Cpu && k.built()) {
                    true => "GPU            none found. The CPU builds the keys: many hours for a full key.",
                    false => "GPU            not used by this ISO. ISOs for GPUs: nvidia, rocm, sycl, vulkan.",
                });
                for a in display_adapters() {
                    self.say(&format!("               display adapter {a}"));
                }
            } else if let Some(r) = rival {
                // Only the names: with the line below, the whole text would not fit on 25 rows.
                let names = self.gpus.iter().map(|g| card_name(g).to_string());
                let there = if self.gpus.is_empty() { display_adapters() } else { names.collect() };
                self.say(&format!("GPU            {}", there.join("; ")));
                let (r, found) = (label(r), label(self.spec));
                self.say(&match self.spec.kind {
                    Kind::Cpu => {
                        format!("               The speed test tries {r}. If it fails, the CPU builds the keys.")
                    }
                    _ => format!("               The speed test picks {r} or {found}."),
                });
            } else {
                self.say(&format!("GPU            {} (keys are built on {})", self.gpus.join("; "), self.spec_name()));
            }
            self.say(&format!(
                "ECC memory     {}",
                match c.ecc.status {
                    ecc::Status::Present | ecc::Status::InBand => format!(
                        "{} ({} corrected, {} uncorrected errors since boot)",
                        if c.ecc.status == ecc::Status::InBand {
                            "in-band: the firmware may protect only a part of the memory"
                        } else {
                            "present"
                        },
                        c.ecc.corrected.map_or("?".into(), |n| n.to_string()),
                        c.ecc.uncorrected.map_or("?".into(), |n| n.to_string())
                    ),
                    ecc::Status::Unknown => "not shown (EDAC). Take 3 passes for important keys".into(),
                }
            ));
            // A PC with 4 GB shows a little less.
            let little = if c.ram_bytes < MIN_RAM { ". TOO LITTLE: the station needs 4 GB" } else { "" };
            self.say(&format!("RAM            {}{little}", human_bytes(c.ram_bytes)));
            self.say("");
            self.checks = Some(c);
            if !blocked.is_empty() {
                self.say(&format!("This machine cannot build keys: {}.", blocked.join(", ")));
                if !matches!(&self.checks, Some(Checks { nics: Ok(n), .. }) if n.is_empty()) {
                    self.say("Pull out USB network adapters and phones.");
                    self.say("Turn off the network card and Wi-Fi in the firmware settings.");
                }
                match self.choose("[r] check again   [Enter] power off")? {
                    "r" => continue,
                    _ => return Ok(Next::PowerOff),
                }
            }
            match self.choose("[Enter] continue   [p] power off   [r] check again")? {
                "p" => return Ok(Next::PowerOff),
                "r" => continue,
                _ => {}
            }
            if self.take_lock()? {
                return Ok(Next::Menu);
            }
            self.ask("The station is in use on another console. [Enter] try again: ")?;
        }
    }

    /// One console runs the station at a time (it starts on the screen and on the serial line).
    fn take_lock(&mut self) -> Result<bool, String> {
        if self.lock.is_some() {
            return Ok(true);
        }
        let f = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&self.lock_path)
            .map_err(|e| format!("{}: {e}", self.lock_path.display()))?;
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Ok(false);
        }
        self.lock = Some(ConsoleLock(f));
        Ok(true)
    }

    fn spec_name(&self) -> String {
        spec_name(self.spec)
    }

    fn menu(&mut self) -> Result<Next, String> {
        self.note.take();
        self.on_stop.set(None);
        self.rented.set(false);
        self.export_room.set(stick::MAX_EXPORTS);
        self.screen("menu");
        self.say("1  create new keys (new mnemonic)");
        self.say("2  create keys from my mnemonic");
        self.say("3  recover: build the keys again from my mnemonic");
        self.say("4  check a KEYSTORE stick or a backup stick");
        self.say("5  resume a run that was cut (power loss)");
        self.say("6  register keys (EIP-8483)");
        self.say("7  make a backup of a KEYSTORE stick, or update one");
        self.say("8  restore a lost KEYSTORE stick from a backup stick");
        if self.has_image {
            self.say("9  keys from a rented machine (pqkeygen-tee): start or finish");
        }
        self.say("p  power off\n");
        match self.ask("Choice: ")?.to_lowercase().as_str() {
            "1" => self.create(Mode::New),
            "2" => self.create(Mode::Mnemonic),
            "3" => self.recover(),
            "4" => self.check_usb(),
            "5" => self.resume(),
            "6" => self.register_menu(),
            "7" => self.backup_menu(),
            "8" => self.restore(),
            "9" if self.has_image => self.tee(),
            "p" => Ok(Next::PowerOff),
            _ => Ok(Next::Menu),
        }
    }

    fn ecc_present(&self) -> bool {
        self.checks.as_ref().is_some_and(|c| c.ecc.status == ecc::Status::Present)
    }

    fn number<T: std::str::FromStr + Copy + std::fmt::Display>(&self, prompt: &str, default: T) -> Result<T, String> {
        self.number_or(prompt, Some(default))
    }

    /// Without a default a number has to be typed.
    fn number_or<T: std::str::FromStr + Copy + std::fmt::Display>(
        &self,
        prompt: &str,
        default: Option<T>,
    ) -> Result<T, String> {
        let shown = default.map_or(String::new(), |d| format!(" [{d}]"));
        loop {
            let a = self.value_or_menu(&format!("{prompt}{shown}"))?;
            if a.is_empty()
                && let Some(d) = default
            {
                return Ok(d);
            }
            match a.parse() {
                Ok(v) => return Ok(v),
                Err(_) => self.say("Not a number."),
            }
        }
    }

    fn speed(&mut self) -> Result<Speed, String> {
        if let Some(s) = self.speed {
            return Ok(s);
        }
        self.say("Estimating the build speed of this machine...");
        if let Some(rival) = (self.rival)() {
            if let Some(s) = self.fastest(rival) {
                self.speed = Some(s);
                return Ok(s);
            }
        } else if self.left_out.contains(&self.spec.kind) {
            self.note.set(format!(
                "{} failed in a build. The CPU builds the keys. To try the GPU again, start the\ncomputer again.",
                self.spec_name()
            ));
            self.spec = CPU;
        }
        let s = match self.measure() {
            Err(e) if self.spec.kind != Kind::Cpu => {
                if e.contains(WRONG_NODES) {
                    self.wrong = true;
                }
                let e = pqkeygen_core::json::printable(&e, 300);
                self.note.set(format!("{} cannot build keys: {e}\nThe CPU builds them.", self.spec_name()));
                self.spec = CPU;
                self.measure()?
            }
            s => s?,
        };
        self.speed = Some(s);
        Ok(s)
    }

    /// Measures `rival` and the backend that the search found, and takes the faster one for a full key. `None`: no GPU
    /// can build keys, and the CPU does.
    fn fastest(&mut self, rival: Spec) -> Option<Speed> {
        self.trials.clear();
        let mut ran = Vec::new();
        for spec in [rival, self.found].into_iter().filter(|s| s.kind != Kind::Cpu) {
            if self.left_out.contains(&spec.kind) {
                self.trials.push(format!("{:<18} left out until the computer starts again", label(spec)));
                continue;
            }
            match (self.try_backend)(spec) {
                Ok(t) => {
                    let secs = hms(t.speed.key_secs(32, 1));
                    self.trials.push(format!("{:<18} {secs} for one pass of a full key", label(t.spec)));
                    if !t.name.is_empty() {
                        self.trials.push(format!("  on {}", t.name));
                    }
                    ran.push(t);
                }
                Err(e) if e.contains(WRONG_NODES) => {
                    self.wrong = true;
                    self.left_out.push(spec.kind);
                    self.trials.push(format!("{:<18} left out: {e}", label(spec)));
                }
                Err(e) => self.trials.push(format!("{:<18} does not run on this GPU: {e}", label(spec))),
            }
        }
        ran.sort_by(|a, b| a.speed.key_secs(32, 1).total_cmp(&b.speed.key_secs(32, 1)));
        let mut ran = ran.into_iter();
        let best = ran.next();
        self.other = ran.next();
        self.spec = best.as_ref().map_or(CPU, |t| t.spec);
        best.map(|t| t.speed)
    }

    /// Leaves backends out for this session. If the one in use is among them, the other one of the speed test takes its
    /// place, or [`Station::speed`] looks for the next one.
    fn drop_backends(&mut self, kinds: &[Kind]) {
        for &k in kinds.iter().filter(|k| **k != Kind::Cpu) {
            if !self.left_out.contains(&k) {
                self.left_out.push(k);
                if !self.trials.is_empty() {
                    self.trials.push(format!("{:<18} left out until the computer starts again", kind_label(k)));
                }
            }
        }
        self.other.take_if(|t| self.left_out.contains(&t.spec.kind));
        if self.left_out.contains(&self.spec.kind) {
            self.speed = None;
            if let Some(t) = self.other.take() {
                (self.spec, self.speed) = (t.spec, Some(t.speed));
            }
        }
    }

    /// What builds after [`Station::drop_backends`], for a text.
    fn next_backend(&self) -> String {
        if self.left_out.contains(&self.spec.kind) { "the CPU".into() } else { label(self.spec) }
    }

    /// Why the build stopped, for the operator. A backend that failed stays out for this session.
    fn build_failed(&mut self, state: &State, ks_root: &FsPath, index: Option<u32>, e: &BuildError) -> String {
        self.screen("stopped");
        let name = label(self.spec);
        let key = index.map_or("this run".to_string(), |i| format!("index {i}"));
        let detail = format!("\nDetail: {}", pqkeygen_core::json::printable(&e.why, 300));
        match e.fault {
            Fault::WrongNode => {
                self.wrong = true;
                let what = format!("a node of {key} is wrong");
                match self.settle(state, ks_root, index, &what, &detail) {
                    Err(end) => end,
                    Ok(()) => format!(
                        "{what}. What was built of this key is deleted.\n\
                         Resume builds it again with {}.\n\
                         {OTHER_RUNS}{detail}",
                        self.next_backend()
                    ),
                }
            }
            Fault::Memory => format!(
                "a memory fault of this computer, or a bad KEYSTORE stick, while it built {key}.\n\
                 It is not the GPU. Test the memory. If it is good, start a new run with another\n\
                 KEYSTORE stick.{detail}"
            ),
            Fault::Backend | Fault::Other => {
                self.drop_backends(&[self.spec.kind]);
                format!(
                    "{name} failed while it built {key}.\n\
                     Resume goes on with {} and keeps what is built.\n\
                     {name} stays out until the computer starts again.{detail}",
                    self.next_backend()
                )
            }
        }
    }

    /// After a wrong node, in the key `index`, in one that an earlier session left behind, or in the speed test. Nobody can
    /// tell for sure which backend gave it, and a check samples the nodes of a key. So a finished key of the run that a GPU
    /// built, or can have, ends the run for good. `Err` is the text for that. Without such a key the run can go on, and
    /// what is built of the other keys is deleted.
    fn settle(
        &mut self,
        state: &State,
        ks_root: &FsPath,
        index: Option<u32>,
        what: &str,
        detail: &str,
    ) -> Result<(), String> {
        let keys = read_manifest(ks_root).map(|m| m.keys);
        let mine = |k: &KeyEntry| k.chain_id == state.chain_id && state.accounts.contains(&k.account);
        // The mark comes first. The checkpoints stay: nothing goes on with this run.
        if !keys.is_ok_and(|keys| keys.iter().filter(|k| mine(k)).all(KeyEntry::cpu_only)) {
            return Err(self.fail_run(state, ks_root, what, detail, &[]));
        }
        let mut out = Vec::new();
        let mut delete = || -> Result<(), String> {
            let root = ks_root.join(CKPT_DIR);
            for &a in &state.accounts {
                let path = Path::validator(state.chain_id, a).map_err(|e| e.to_string())?;
                let builders = keygen::builders(&root, &path).map_err(|e| e.to_string())?;
                let bad = index == Some(a) || keygen::had_wrong_node(&root, &path).map_err(|e| e.to_string())?;
                if bad {
                    let unknown = builders.iter().any(|b| b == keygen::UNKNOWN_BUILDER);
                    let has = |k: &Kind| unknown || builders.iter().any(|b| b.split(':').next() == Some(k.name()));
                    out.extend(Kind::ALL.into_iter().filter(has));
                }
                if bad || builders.iter().any(|b| !b.starts_with("cpu:")) {
                    keygen::set_aside(&root, &path).map_err(|e| e.to_string())?;
                }
                keygen::clear_failed(&root, &path).map_err(|e| e.to_string())?;
            }
            Ok(())
        };
        if let Err(e) = delete() {
            let what = format!("{what}, and its checkpoints could not be deleted");
            return Err(self.fail_run(state, ks_root, &what, &format!("\nDetail: {e}{detail}"), &[]));
        }
        self.drop_backends(&out);
        self.settled.push(state.folder());
        Ok(())
    }

    /// The speed for the build of a run. First it settles a wrong node that an earlier session or the speed test found.
    fn speed_for(&mut self, state: &State, ks_root: &FsPath) -> Result<Speed, String> {
        let root = ks_root.join(CKPT_DIR);
        let mut found = false;
        for &a in &state.accounts {
            let path = Path::validator(state.chain_id, a).map_err(|e| e.to_string())?;
            found |= keygen::had_wrong_node(&root, &path).map_err(|e| e.to_string())?;
        }
        loop {
            if found || self.wrong && !self.settled.contains(&state.folder()) {
                let what =
                    if found { "an earlier session found a wrong node" } else { "the speed test found a wrong node" };
                if let Err(end) = self.settle(state, ks_root, None, what, "") {
                    self.screen("stopped");
                    return Err(end);
                }
                found = false;
            }
            let speed = self.speed()?;
            if !self.wrong || self.settled.contains(&state.folder()) {
                return Ok(speed);
            }
        }
    }

    /// Ends the run for good: resume, registration and backup refuse it from now on, on every computer. `made` are keys
    /// that a rented machine made and that are not on the KEYSTORE stick.
    fn fail_run(&self, state: &State, ks_root: &FsPath, what: &str, detail: &str, made: &[u32]) -> String {
        self.on_stop.set(None);
        let marked = match state.fail(ks_root) {
            Ok(()) => "The station refuses this run from now on.".to_string(),
            Err(e) => format!(
                "The station could NOT write this on the KEYSTORE stick: {}.\n\
                 Never resume this run. Format the stick on another computer.",
                pqkeygen_core::json::printable(&e, 100)
            ),
        };
        let keys = read_manifest(ks_root).map(|m| m.keys).unwrap_or_default();
        let is_made = |a: &u32| made.contains(a) || keys.iter().any(|k| k.account == *a);
        let done: Vec<u32> = state.accounts.iter().copied().filter(is_made).collect();
        // Every run rents a machine of its own.
        let others = if self.rented.get() { String::new() } else { format!("\n{OTHER_RUNS}") };
        let done = if done.is_empty() { "none".into() } else { format!("index {}", output::ranges(&done)) };
        format!(
            "{what}.\n\
             THE KEYS OF THIS RUN CAN BE WRONG. Do not register or import any of them.\n\
             Finished keys: {}\n\
             {marked}{others}\n\n\
             Start a new run with another KEYSTORE stick and another PUBLIC stick, or format\n\
             both on another computer first. The mnemonic is still good.{detail}",
            pqkeygen_core::json::printable(&done, 200)
        )
    }

    /// Changes to the other backend of the speed test, and back.
    fn swap_backend(&mut self) {
        if let (Some(t), Some(speed)) = (self.other.take(), self.speed) {
            self.other = Some(Trial { spec: self.spec, speed, name: String::new() });
            (self.spec, self.speed) = (t.spec, Some(t.speed));
        }
    }

    fn say_backend(&self) {
        self.say(&format!("Backend          {}", label(self.spec)));
        for (i, t) in self.trials.iter().enumerate() {
            self.say(&format!("{:<17}{t}", if i == 0 { "Speed test" } else { "" }));
        }
    }

    fn measure(&self) -> Result<Speed, String> {
        let mut backend = (self.open)(self.spec)?;
        Speed::measure(backend.as_mut(), VrfChoice::Auto, 0)
    }

    /// Network, first index and count, with the values of the stick as suggestions. `None`: ask again.
    fn network_and_indices(&self, mode: Mode, brought: &Brought) -> Result<Option<Params>, String> {
        let other = "For another network, put its network.json on a stick. Then type m and start again.";
        self.network_of(network::built_in(), other, mode, brought)
    }

    /// The same for the networks `nets`. `other` says how to get another one.
    fn network_of(
        &self,
        mut nets: Vec<Network>,
        other: &str,
        mode: Mode,
        brought: &Brought,
    ) -> Result<Option<Params>, String> {
        if let Some(n) = &brought.network
            && !n.is_built_in()
        {
            nets.push(n.clone());
        }
        let names: Vec<String> = nets.iter().enumerate().map(|(i, n)| format!("{} {}", i + 1, n.name)).collect();
        let suggested = brought.network.as_ref().map_or(560048, |n| n.chain_id);
        let default = nets.iter().position(|n| n.chain_id == suggested).expect("in the list") + 1;
        self.say(&format!("Network: {}", names.join(", ")));
        self.say(other);
        let Some(network) = self.number("Network", default)?.checked_sub(1).and_then(|i| nets.get(i)).cloned() else {
            return Ok(None);
        };
        let refuse = |why: String| {
            self.say(&why);
            self.ask_or_menu("[Enter] enter the values again").map(|_| None)
        };
        let file = match &brought.file {
            Some((name, f)) => {
                if let Err(e) = f.check_network(&network) {
                    return refuse(format!("{name}: {e}."));
                }
                Some((name, f))
            }
            None => None,
        };
        let own = file.filter(|(_, f)| f.has_index()).map(|(_, f)| f.list(&network, None)).transpose()?;
        let first_default = match (&own, mode) {
            (Some(l), _) => Some(l.indices()[0]),
            // A default would point at the keys the mnemonic may already have made.
            (None, Mode::Mnemonic) => None,
            _ => Some(0),
        };
        if let Some(l) = &own {
            self.say(&format!("The file has the key indices {}.", output::ranges(&l.indices())));
        }
        let first: u32 = self.number_or("First validator index", first_default)?;
        let count: u32 = self.number("Number of validators", file.map_or(1, |(_, f)| f.count() as u32))?;
        if count == 0 || first.checked_add(count).is_none_or(|e| e > 1 << 31) {
            return refuse("The indices must be below 2^31.".into());
        }
        let mut accounts: Vec<u32> = (first..first + count).collect();
        let mut list = None;
        if let Some((name, f)) = file {
            let same_first = own.as_ref().is_none_or(|l| l.indices()[0] == first);
            if count as usize != f.count() || !same_first {
                let has = own.as_ref().map_or(String::new(), |l| format!(" from index {}", l.indices()[0]));
                self.say(&format!(
                    "WARNING: {name} has {} validators{has}, but you typed {count} from index {first}.",
                    f.count()
                ));
                if !self.confirmed("Type yes to go on with your numbers", "yes")? {
                    return Ok(None);
                }
            } else if let Some(l) = &own {
                accounts = l.indices();
            }
            list = match own {
                Some(l) => Some(l),
                None => match f.list(&network, Some(first)) {
                    Ok(l) => Some(l),
                    Err(e) => return refuse(format!("{name}: {e}.")),
                },
            };
        }
        Ok(Some(Params { network, accounts, b: 32, passes: 2, list }))
    }

    /// Screen 4. `fixed` (recover) brings network, accounts and height from the earlier PUBLIC USB.
    fn details(&mut self, fixed: Option<Params>, mode: Mode, brought: &Brought) -> Result<Params, String> {
        loop {
            self.screen("details");
            let mut p = match &fixed {
                Some(p) => p.clone(),
                None => match self.network_and_indices(mode, brought)? {
                    Some(p) => p,
                    None => continue,
                },
            };
            self.say("The station builds each key as many times as you say here, and compares the results.");
            let suggest = if self.ecc_present() { "" } else { " (no ECC memory shown: take 3 for important keys)" };
            p.passes = self.number(&format!("Passes, 1 to {}{suggest}", keygen::MAX_PASSES), p.passes.max(2))?;
            if !(1..=keygen::MAX_PASSES).contains(&p.passes) {
                continue;
            }
            if fixed.is_none() && p.network.chain_id != 1 {
                let Some(b) = self.key_height()? else { continue };
                p.b = b;
            }
            if p.network.chain_id == 1 {
                self.say(&format!("\n{MAINNET_WARNING}"));
                if !self.confirmed("Make mainnet keys all the same? Type yes to go on", "yes")? {
                    if fixed.is_some() {
                        return Err(CANCEL.into());
                    }
                    continue;
                }
            }
            if p.passes == 1 {
                let e = self.checks.as_ref().map(|c| c.ecc.clone()).unwrap_or_else(ecc::read);
                self.say(&format!("\n{}\n", output::single_pass_warning(&e)));
                if !self.confirmed("Build with a single pass? Type yes to go on", "yes")? {
                    continue;
                }
            }
            let secs = self.speed()?.key_secs(p.b, p.passes);
            self.screen("details");
            self.say(&format!("Network          {} (chain id {})", p.network.name, p.network.chain_id));
            self.say(&format!("Validators       {} (index {})", p.accounts.len(), output::ranges(&p.accounts)));
            if let Some(l) = &p.list {
                self.say(&format!("List code        {}", l.code()));
            }
            self.say(&format!(
                "Key height       {}{}",
                p.b,
                if p.b < 32 { " (TRIAL KEY, for development networks only)" } else { " (full key)" }
            ));
            self.say(&format!("Passes           {}", p.passes));
            self.say_backend();
            self.say(&format!(
                "Time estimate    {} a key, {} in all (rough)",
                hms(secs),
                hms(secs * p.accounts.len() as f64)
            ));
            match self.ask_or_menu("\n[Enter] go on   [e] edit")? {
                "e" => continue,
                _ => return Ok(p),
            }
        }
    }

    /// `None`: ask again.
    fn key_height(&self) -> Result<Option<u32>, String> {
        self.say("Key height 32 makes a full key. A height from 16 to 31 makes a small trial key for a");
        self.say("rehearsal. Trial keys are for development networks only, never for mainnet.");
        let b = self.number("Key height", 32u32)?;
        Ok(Some(b).filter(|b| (protection::MIN_B..=32).contains(b)))
    }

    /// The keystore password, twice; not `luks`, the passphrase of a KEYSTORE USB opened before. With `check`, once,
    /// and it must open that keystore.
    fn keystore_password(&self, check: Option<&FsPath>, luks: Option<&str>) -> Result<Zeroizing<String>, String> {
        if check.is_some() {
            self.say(&format!("\n{KEYBOARD}"));
        }
        loop {
            if let Some(ks) = check {
                let pw = self.password_or_menu("Keystore password of these keys")?;
                let json = std::fs::read_to_string(ks).map_err(|e| format!("{}: {e}", ks.display()))?;
                match Keystore::from_json(&json).and_then(|k| k.check_password(&pw)) {
                    Ok(()) => return Ok(pw),
                    Err(keystore::Error::Checksum) => {
                        self.say("That password does not open the keystores.");
                        continue;
                    }
                    // Another password does not help.
                    Err(e) => return Err(format!("{}: {e}", ks.display())),
                }
            }
            self.say("\nThe keystore password opens the key files. Your signer asks for it. It does");
            self.say(&format!("not change the keys.\n{KEYBOARD}"));
            let a = self.password_or_menu("Keystore password")?;
            if a.chars().filter(|c| !c.is_control()).count() < MIN_PASSWORD {
                self.say(&format!("Too short: at least {MIN_PASSWORD} characters."));
                continue;
            }
            if luks.is_some_and(|l| encode_password(l) == encode_password(&a)) {
                self.say("This is the USB stick password. Choose another one.");
                continue;
            }
            if self.again(&a, true)? {
                return Ok(a);
            }
        }
    }

    /// Screen 5, new mnemonic: 24 English words shown one at a time, then all of them typed back. On request all words show
    /// for [`ALL_WORDS`].
    fn mnemonic_new(&self) -> Result<Secret, String> {
        let mut entropy = Zeroizing::new((self.entropy)()?);
        let phrase = derive::english_mnemonic(&entropy);
        *entropy = [0; 32];
        loop {
            let mut words = phrase.split(' ').enumerate().peekable();
            while let Some(&(i, word)) = words.peek() {
                self.screen("new mnemonic");
                self.say("Your new mnemonic, one word at a time. Write the 24 words on paper, in order.");
                self.say("Anyone who has them can rebuild your keys. Nobody else may see this screen.\n");
                let prompt = format!("Word {:>2} of 24: {word}   [Enter] it is written down   [m] menu: ", i + 1);
                match self.shown(&Zeroizing::new(prompt))?.trim() {
                    "" => _ = words.next(),
                    "m" | "M" => self.throw_away()?,
                    // The same word again.
                    _ => {}
                }
            }
            loop {
                self.screen("new mnemonic");
                self.say("All 24 words are written down.");
                let prompt = "[a] show all words for 5 seconds   [Enter] go on and type them from your paper";
                match self.choose(&format!("{prompt}   [m] menu"))? {
                    "" => break,
                    "m" => {
                        self.throw_away()?;
                        continue;
                    }
                    _ => {}
                }
                self.screen("new mnemonic");
                self.say(&words::grid(&phrase));
                self.term.pause(ALL_WORDS);
            }
            let help = "Type the words from your paper, one at a time. The first four letters are enough.\n\
                        [s] show the words again   [m] menu\n";
            if self.enter_words("new mnemonic", help, 24, Some(&phrase))?.is_some() {
                break;
            }
        }
        self.note.set(
            "The mnemonic matches. It has no mnemonic passphrase (BIP-39): leave that empty\nin other tools.".into(),
        );
        self.on_stop.set(Some(WORDS_GOOD));
        let m = Mnemonic::parse(&phrase, Some(MnemonicLanguage::English)).map_err(|e| e.to_string())?;
        let languages = vec![MnemonicLanguage::English];
        Ok(Secret { seed: m.to_seed(""), languages, passphrase: false, made_here: true })
    }

    /// `m` while a new mnemonic is shown or typed back: only a yes goes to the menu.
    fn throw_away(&self) -> Result<(), String> {
        self.screen("new mnemonic");
        self.say("The station forgets this mnemonic if you go to the menu now. Then destroy the");
        self.say("paper with its words: no key comes from them.");
        match self.choose("Throw this mnemonic away? [y/n]")? {
            "y" => Err(CANCEL.into()),
            _ => Ok(()),
        }
    }

    /// Reads `n` words, one a line, and checks each at once; a line may also hold several words. Every word is asked on a
    /// cleared screen, so only the one being typed shows. With `want`, each must be the word of that mnemonic, and `None`
    /// asks to show it again: the operator typed `s`, or three words did not match.
    fn enter_words(
        &self,
        title: &str,
        help: &str,
        n: usize,
        want: Option<&str>,
    ) -> Result<Option<Vec<Zeroizing<String>>>, String> {
        let want: Option<Vec<&str>> = want.map(|w| w.split(' ').collect());
        let mut words: Vec<Zeroizing<String>> = Vec::new();
        let mut misses = 0;
        let mut note = Zeroizing::new(String::new());
        while words.len() < n {
            self.screen(title);
            self.say(help);
            self.say(&note);
            note.clear();
            let lists = words::lists_with(&words);
            let line = self.word(&format!("Word {:>2} of {n}: ", words.len() + 1), &lists)?;
            let line = match not_menu(line) {
                Ok(l) => l,
                Err(_) if want.is_some() => {
                    self.throw_away()?;
                    continue;
                }
                Err(e) => return Err(e),
            };
            for typed in line.split_whitespace() {
                let at = words.len();
                if typed.eq_ignore_ascii_case("s") && want.is_some() {
                    self.term.clear();
                    return Ok(None);
                }
                if at == n {
                    note = Zeroizing::new(format!("More than {n} words. Start again."));
                    words.clear();
                    break;
                }
                let lists = words::lists_with(&words);
                let Some(word) = words::resolve(typed, &lists) else {
                    let names: Vec<&str> = lists.iter().map(|l| l.name()).collect();
                    let which = if names.len() > 3 { String::new() } else { format!(" {}", names.join(" or ")) };
                    note = Zeroizing::new(format!(
                        "{typed} is not in the{which} word list, or it begins several words. Type word {} in full.",
                        at + 1
                    ));
                    break;
                };
                if want.as_ref().is_some_and(|w| w[at] != word.as_str()) {
                    misses += 1;
                    if misses == 3 {
                        self.say("Three words did not match: the words are shown again.");
                        self.choose("[Enter] go on")?;
                        self.term.clear();
                        return Ok(None);
                    }
                    note = Zeroizing::new(format!(
                        "Word {} does not match. Look at your paper and type it again.",
                        at + 1
                    ));
                    break;
                }
                words.push(word);
            }
        }
        self.term.clear();
        Ok(Some(words))
    }

    /// The mnemonic of `words`. If the checksum is wrong, the operator compares the words with the paper. `None`: start
    /// again.
    fn checked_mnemonic(&self, words: &mut [Zeroizing<String>]) -> Result<Option<Mnemonic>, String> {
        loop {
            let phrase = Zeroizing::new(words.iter().map(|w| w.as_str()).collect::<Vec<_>>().join(" "));
            let e = match words::parse_typed(&phrase) {
                Ok(m) => return Ok(Some(m)),
                Err(e) => e,
            };
            self.screen("mnemonic");
            self.say(&format!("Not a valid mnemonic: {e}"));
            self.say("One word is wrong, or two are swapped.");
            if self.ask_or_menu("[Enter] compare them with your paper, one by one   [a] type all words again")? == "a" {
                self.term.clear();
                return Ok(None);
            }
            self.compare_words(words)?;
        }
    }

    /// Shows the words one at a time. Enter keeps a word, another word replaces it.
    fn compare_words(&self, words: &mut [Zeroizing<String>]) -> Result<(), String> {
        let (mut i, mut note) = (0, "");
        while i < words.len() {
            self.screen("mnemonic");
            self.say("Compare with your paper. [Enter] the word is right, or type the right word.   [m] menu\n");
            self.say(note);
            note = "";
            let prompt = Zeroizing::new(format!("Word {:>2} of {}: {}   ", i + 1, words.len(), words[i].as_str()));
            let others: Vec<_> = words.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, w)| w.clone()).collect();
            let lists = words::lists_with(&others);
            let typed = not_menu(self.word(&prompt, &lists)?)?;
            if !typed.trim().is_empty() {
                let Some(w) = words::resolve(typed.trim(), &lists) else {
                    note = "Not in the word list of the other words, or it begins several words.";
                    continue;
                };
                words[i] = w;
            }
            i += 1;
        }
        self.term.clear();
        Ok(())
    }

    /// Screen 5, existing mnemonic: any BIP-39 word list, language detected and confirmed; then the passphrase.
    fn mnemonic_existing(&self, ask_passphrase: bool) -> Result<Secret, String> {
        let m = loop {
            let n: usize = self.number("\nHow many words has your mnemonic (12, 15, 18, 21 or 24)", 24)?;
            if ![12, 15, 18, 21, 24].contains(&n) {
                continue;
            }
            let help = "Type the words, one at a time. Any of the 10 BIP-39 word lists; accents may be left out, and the\n\
                        first four letters are enough.\n[m] menu\n";
            let mut words = self.enter_words("mnemonic", help, n, None)?.ok_or("no words")?;
            let m = loop {
                let Some(m) = self.checked_mnemonic(&mut words)? else { break None };
                let names: Vec<&str> = m.languages().iter().map(|l| l.name()).collect();
                let what = if names.len() == 1 {
                    format!("language {}", names[0])
                } else {
                    format!("valid in {} (the key is the same)", names.join(" and "))
                };
                self.screen("mnemonic");
                self.say(&format!("Mnemonic accepted: {what}. The checksum does not find every wrong word."));
                self.say("If you are not sure, answer n: it shows the words again, one by one.");
                if self.ask_or_menu("Right? [Y/n]")? != "n" {
                    break Some(m);
                }
                self.compare_words(&mut words)?;
            };
            if let Some(m) = m {
                break m;
            }
        };
        let passphrase = if ask_passphrase {
            let mut differed = false;
            loop {
                self.say("\nMnemonic passphrase (BIP-39, the \"25th word\"): only if you made this mnemonic with one.");
                self.say("It changes the keys. The station cannot see that a passphrase is wrong.");
                self.say("It is not the keystore password or the USB stick password.");
                self.say(KEYBOARD);
                let a = self.hidden("Mnemonic passphrase, [Enter] for none: ")?;
                if a.is_empty() {
                    // At "Again" Enter alone shows what was typed. Who presses it once too late wants no empty one.
                    if differed && self.choose("Go on WITHOUT a mnemonic passphrase? [y/n]")? == "n" {
                        continue;
                    }
                    break a;
                }
                // Every letter can be the passphrase, `m` too.
                if self.again(&a, false)? {
                    break a;
                }
                differed = true;
            }
        } else {
            Zeroizing::new(String::new())
        };
        Ok(Secret {
            seed: m.to_seed(&passphrase),
            languages: m.languages().to_vec(),
            passphrase: !passphrase.is_empty(),
            made_here: false,
        })
    }

    /// Picks a disk; disks that appeared after `before` are marked new. A disk for which `hide` gives a reason is not
    /// offered, and the reason is shown unless it is empty.
    fn pick_disk(
        &self,
        what: &str,
        hide: &dyn Fn(&Disk) -> Option<&'static str>,
        before: &[String],
    ) -> Result<Disk, String> {
        let usb = match what {
            "" => "USB stick".to_string(),
            "backup" => "backup stick".to_string(),
            _ => format!("{what} stick"),
        };
        loop {
            let (hidden, disks): (Vec<Disk>, Vec<Disk>) =
                self.host.disks().into_iter().partition(|d| hide(d).is_some());
            for d in &hidden {
                if let Some(why) = hide(d).filter(|w| !w.is_empty()) {
                    self.say(&format!(
                        "\nNot offered: {} ({}, {}): it is {why}.",
                        d.name,
                        human_bytes(d.bytes),
                        d.model
                    ));
                }
            }
            if disks.is_empty() {
                self.ask_or_menu(&format!("No disk found. Insert the {usb}, wait a moment, then [Enter]"))?;
                continue;
            }
            let new: Vec<usize> =
                disks.iter().enumerate().filter(|(_, d)| !before.contains(&d.name)).map(|(i, _)| i).collect();
            self.say(&format!("\nDisks for the {usb}:"));
            for (i, d) in disks.iter().enumerate() {
                self.say(&format!("  {}  {}{}", i + 1, d.describe(), if new.contains(&i) { "  NEW" } else { "" }));
            }
            let default = match (new.as_slice(), disks.len()) {
                ([i], _) => Some(*i),
                (_, 1) => Some(0),
                _ => None,
            };
            // Never a disk of the computer itself.
            let default = default.filter(|&i| disks[i].usb);
            if !disks.iter().any(|d| d.usb) {
                self.say(&format!("There is no USB stick. Insert the {usb}, wait a moment, then type r."));
            }
            let prompt = match default {
                Some(i) => format!("Disk number [{}]   [r] list again", i + 1),
                None => "Disk number   [r] list again".into(),
            };
            let a = not_menu(self.ask(&format!("{prompt}   [m] menu: "))?)?.to_lowercase();
            let pick = match a.as_str() {
                "r" => continue,
                "" => default,
                n => n.parse::<usize>().ok().and_then(|n| n.checked_sub(1)).filter(|&i| i < disks.len()),
            };
            if let Some(i) = pick {
                return Ok(disks[i].clone());
            }
        }
    }

    fn disk_names(&self) -> Vec<String> {
        self.host.disks().into_iter().map(|d| d.name).collect()
    }

    /// The first file on `d` that an operator or an earlier run put there. It mounts the stick and closes it again, with
    /// every other stick.
    fn in_use(&self, d: &Disk) -> Option<String> {
        d.fs.as_ref().filter(|f| f.kind.usable())?;
        // A stick that does not mount has nothing that the station could know.
        let used = match self.host.open_public(d, true).map(|root| stick::in_use(&root)) {
            Ok(Ok(used)) => used,
            Ok(Err(why)) => Some(format!("files that the station cannot check ({why})")),
            Err(_) => None,
        };
        // If it does not close, formatting it fails too.
        let _ = self.host.close_all();
        used
    }

    /// Just before `d` is erased: sticks can be swapped while a question is open, and the kernel uses the names again.
    fn still_there(&self, d: &Disk) -> Result<(), String> {
        if self.host.is_same(d) {
            return Ok(());
        }
        Err(format!("{} is not the disk any more that you confirmed; was a stick pulled? Nothing was erased", d.name))
    }

    fn confirm_erase(&self, d: &Disk) -> Result<(), String> {
        if let Some(why) = never_erased(d) {
            return Err(format!("{} is {why}", d.name));
        }
        self.say(&format!("\nALL DATA ON {} ({}, {}) WILL BE ERASED.", d.name, human_bytes(d.bytes), d.model));
        let (prompt, word) = if d.usb {
            ("Type ERASE to go on".to_string(), "ERASE")
        } else {
            self.say("WARNING: this is not a USB stick. It can be the disk INSIDE this computer.");
            (format!("Type its name, {}, to erase it", d.name), d.name.as_str())
        };
        while !self.confirmed(&prompt, word)? {
            self.say("Nothing is erased so far.");
        }
        Ok(())
    }

    /// Screen 6, keystore USB: picked, erased, LUKS2 with a new passphrase other than the keystore password, mounted.
    /// `need` is the room for the run.
    /// `public` is the PUBLIC USB, if the station knows it by now.
    fn new_keystore_usb(
        &self,
        keystore_password: &str,
        need: u64,
        brought: &Brought,
        public: Option<&Disk>,
    ) -> Result<Opened, String> {
        self.screen("KEYSTORE stick");
        let before = self.disk_names();
        self.say("Insert the KEYSTORE stick. The station erases and encrypts it (LUKS2).");
        self.say("It gets the keystores, the checkpoints and the run record.");
        if public.is_some() {
            self.say("Leave the PUBLIC stick in.");
        }
        self.ask_or_menu("[Enter] when it is in")?;
        let hide = |d: &Disk| {
            let list = brought.is_stick(d).then_some("the stick with the files from your online computer");
            let public = public.and_then(|p| is_public(d, p, self.host.is_same(p)));
            never_erased(d).or(list).or(public)
        };
        self.format_new_keystore(keystore_password, need, &mut || self.pick_disk("KEYSTORE", &hide, &before))
    }

    /// The same for the first disk of `pick` that can be a KEYSTORE USB.
    fn format_new_keystore(
        &self,
        keystore_password: &str,
        need: u64,
        pick: &mut dyn FnMut() -> Result<Disk, String>,
    ) -> Result<Opened, String> {
        let d = loop {
            let d = pick()?;
            if let Some(n) = self.in_use(&d) {
                self.say(&format!("\n{} has {n}: it is a PUBLIC stick or the one with your files.", d.name));
                self.say("The station does not erase it. Take another stick.");
                self.say("To use this one all the same, format it on another computer.");
            } else if d.bytes < need {
                self.say(&format!(
                    "\n{} has {}, but this run needs {}. Take a larger stick.",
                    d.name,
                    human_bytes(d.bytes),
                    human_bytes(need)
                ));
            } else {
                break d;
            }
        };
        let is_keystore_password = |p: &str| encode_password(p) == encode_password(keystore_password);
        let ks = self.format_luks(d, KEYSTORE_LABEL, &is_keystore_password, None)?;
        self.note.set(format!("KEYSTORE stick ready: {}.", ks.disk.name));
        Ok(ks)
    }

    /// Erases `d` and makes a KEYSTORE USB or a backup stick of it, as `label` says. Enter alone takes the password of
    /// `other`, a stick by name.
    fn format_luks(
        &self,
        d: Disk,
        label: &str,
        is_keystore_password: &dyn Fn(&str) -> bool,
        other: Option<(&str, &str)>,
    ) -> Result<Opened, String> {
        self.confirm_erase(&d)?;
        let luks = loop {
            self.say("\nThe USB stick password (LUKS) opens this stick. Keep it apart from the stick.");
            self.say("It must differ from the keystore password. It does not change the keys.");
            self.say(KEYBOARD);
            let same = other.map_or(String::new(), |o| format!(", [Enter] for that of the {}", o.0));
            let a = self.password_or_menu(&format!("USB stick password{same}"))?;
            if a.is_empty()
                && let Some((_, p)) = other
            {
                break Zeroizing::new(p.to_string());
            }
            if a.chars().filter(|c| !c.is_control()).count() < MIN_PASSWORD {
                self.say(&format!("Too short: at least {MIN_PASSWORD} characters."));
                continue;
            }
            if is_keystore_password(&a) {
                self.say("This is the keystore password. Choose another one.");
                continue;
            }
            if self.again(&a, true)? {
                break a;
            }
        };
        self.still_there(&d)?;
        self.say("Erasing and encrypting (the key derivation takes a few seconds)...");
        let root = self.host.format_keystore(&d, label, &luks)?;
        let what = if label == BACKUP_LABEL { "Backup stick" } else { "KEYSTORE stick" };
        self.say(&format!("{what} ready: {} (LUKS2, label {label}).", d.name));
        Ok(Opened { disk: d, root, luks })
    }

    /// Asks for a KEYSTORE USB or a backup stick and opens it. `known` is a password to try before asking.
    fn open_luks(&self, want: Want, read_only: bool, known: Option<&str>) -> Result<Opened, String> {
        self.screen(if want == Want::Backup { "backup stick" } else { "KEYSTORE stick" });
        let before = self.disk_names();
        self.say(match want {
            Want::Keystore => "Insert the KEYSTORE stick.",
            Want::Backup => "Insert the backup stick.",
            Want::Either => "Insert the KEYSTORE stick, or a backup stick.",
        });
        self.ask_or_menu("[Enter] when it is in")?;
        let hide = |d: &Disk| match (want, d.luks.as_deref()) {
            (Want::Keystore, Some(BACKUP_LABEL)) => Some("a backup stick. It never signs. Use 8 to restore it"),
            (Want::Backup, Some(KEYSTORE_LABEL)) => Some("a KEYSTORE stick, not a backup"),
            _ => None,
        };
        let d = self.pick_disk(if want == Want::Backup { "backup" } else { "KEYSTORE" }, &hide, &before)?;
        self.unlock(d, read_only, known)
    }

    fn unlock(&self, d: Disk, read_only: bool, known: Option<&str>) -> Result<Opened, String> {
        if d.luks.is_none() {
            return Err(format!("{} has no LUKS header: not a KEYSTORE stick or backup stick", d.name));
        }
        if let Some(p) = known
            && let Ok(root) = self.host.open_keystore(&d, p, read_only)
        {
            return Ok(Opened { disk: d, root, luks: Zeroizing::new(p.to_string()) });
        }
        self.say(&format!("\n{KEYBOARD}"));
        for _ in 0..3 {
            let pass = self.password_or_menu("USB stick password")?;
            match self.host.open_keystore(&d, &pass, read_only) {
                Ok(root) => return Ok(Opened { disk: d, root, luks: pass }),
                Err(e) => self.say(&format!("Cannot open it: {e}")),
            }
        }
        Err("three wrong passwords".into())
    }

    /// Unix time, from the clock or from what the operator typed.
    fn now(&self) -> u64 {
        now().saturating_add_signed(self.clock_shift.get())
    }

    fn iso_hash(&self) -> Option<String> {
        self.checks.as_ref().and_then(|c| c.iso.as_ref().ok()).map(|i| i.0.clone())
    }

    fn state(&self, mode: Mode, p: &Params, secret: &Secret, brought: &Brought) -> State {
        State {
            version: RUN_RECORD_VERSION,
            mode,
            network: p.network.name.clone(),
            chain_id: p.network.chain_id,
            accounts: p.accounts.clone(),
            b: p.b,
            passes: p.passes,
            passphrase: secret.passphrase,
            fingerprint: state::fingerprint(&secret.seed[..]),
            languages: secret.languages.iter().map(|l| l.name().to_string()).collect(),
            expected: Vec::new(),
            iso_sha256: self.iso_hash(),
            started_unix: self.now(),
            finished: false,
            network_file: NetworkRecord::of(&p.network),
            registration_contract: None,
            list_stick: brought.stick,
            had_exports: !(brought.exports.is_empty() && brought.unread.is_empty()),
            validators: p.list.as_ref().map(List::to_json),
            backups: Vec::new(),
            backup: None,
            restoring: false,
        }
    }

    /// Whether the operator's mnemonic has made keys before, and what to do then.
    fn made_before(&self) -> Result<(), String> {
        self.screen("your mnemonic");
        if self.yes_or_no("Has this mnemonic made post-quantum keys before?")? {
            self.say("\nDo not make a key again that you have.");
            self.say("Type a first index above every index that you have used.");
            self.say("Use the PUBLIC stick of those runs. The station compares its folders.");
            self.ask_or_menu("[Enter] go on")?;
        }
        Ok(())
    }

    fn create(&mut self, mode: Mode) -> Result<Next, String> {
        let brought = self.bring(NEEDS)?;
        if mode == Mode::Mnemonic {
            self.made_before()?;
        }
        let p = self.details(None, mode, &brought)?;
        let password = self.keystore_password(None, None)?;
        let secret = match mode {
            Mode::New => self.mnemonic_new()?,
            _ => {
                self.screen("mnemonic");
                self.mnemonic_existing(true)?
            }
        };
        if !secret.made_here {
            check_older(brought.runs.iter(), p.network.chain_id, &p.accounts, &of_seed(&secret.seed[..]))?;
            check_exports(&brought.exports, p.network.chain_id, &p.accounts, p.b, &secret.seed[..])?;
        }
        let public = match secret.made_here {
            true => None,
            false => Some(self.look_at_public(p.network.chain_id, &p.accounts, &of_seed(&secret.seed[..]))?),
        };
        let n = p.accounts.len();
        let ks = self.new_keystore_usb(&password, keystore_need(p.b, n), &brought, public.as_ref())?;
        let state = self.state(mode, &p, &secret, &brought);
        // Before the PUBLIC USB: a run that stops there can be resumed. The leaves come first, so that it has them.
        if !secret.made_here {
            leaves_first(&ks.root, &state, &secret.seed[..], &brought.exports)?;
        }
        state.save(&ks.root)?;
        self.on_stop.set(Some(RESUME));
        let public = self.public_for_build(&ks, &state, &secret, &brought)?;
        self.build(state, ks, Some(&public), &secret, &password)
    }

    /// The PUBLIC USB of a run, whose older folders have no key of this mnemonic at an index of this run.
    fn public_for_build(
        &self,
        ks: &Opened,
        state: &State,
        secret: &Secret,
        brought: &Brought,
    ) -> Result<Public, String> {
        let older = |root: &FsPath| {
            if secret.made_here {
                return Ok(());
            }
            self.check_other_runs(&ks.root, state, root, &of_seed(&secret.seed[..]))
        };
        self.public_usb(&ks.disk, state, public_need(state.b, state.accounts.len()), brought, &older)
    }

    /// Looks in the other runs on the PUBLIC stick at `root` for keys from `seeds` with an index of the run `state`. Those
    /// that are not built leave the run. For a finished one the operator says which copy is the first.
    fn check_other_runs(&self, ks_root: &FsPath, state: &State, root: &FsPath, seeds: &SeedsOf) -> Result<(), String> {
        let runs = stick::read_runs(root).inspect_err(|_| self.on_stop.set(Some(NOT_READABLE)))?;
        let manifest = read_manifest(ks_root)?;
        let here =
            |a: u32| manifest.keys.iter().find(move |k| (k.chain_id, k.role, k.account) == (state.chain_id, 0, a));
        // These are no other keys: a copy of this run's folder has the very builds of this KEYSTORE stick, and a key
        // that is noted as the second copy of the one here says that the one here is the first.
        let another = |k: &KeyEntry, h: &KeyEntry| {
            !h.same_build(k) && k.second_copy_of.as_ref().is_none_or(|o| (o.time, &k.pubkey) != (h.time, &h.pubkey))
        };
        let other_keys =
            |keys: Vec<KeyEntry>| keys.into_iter().filter(|k| here(k.account).is_none_or(|h| another(k, h))).collect();
        // A leaf that the used-leaf file here has is no news, as in a copy of this run's folder.
        let gvr = state.net()?.genesis_validators_root;
        let known = |r: &stick::Registered, h: &KeyEntry| {
            let file = ks_root.join(KEYS_DIR).join(h.names().signing_protection());
            let used = protection::read(&file, &gvr).ok().flatten().map(|i| i.history(&r.pubkey));
            used.is_some_and(|u| u.iter().any(|l| l.0 <= r.leaf && r.leaf <= l.1))
        };
        let other_registered =
            |v: Vec<stick::Registered>| v.into_iter().filter(|r| here(r.index).is_none_or(|h| !known(r, h))).collect();
        let others: Vec<stick::Run> = runs
            .into_iter()
            .filter(|r| r.folder != state.folder())
            .map(|r| stick::Run {
                folder: r.folder,
                keys: r.keys.map(other_keys),
                older: r.older,
                registered: r.registered.map(other_registered),
            })
            .collect();
        // What is known to be a second copy is settled.
        let mut accounts = state.accounts.clone();
        accounts.retain(|&a| here(a).is_none_or(|k| k.second_copy_of.is_none()));
        let used = used_before(others.iter(), state.chain_id, &accounts, seeds)?;
        // First of all, and whatever else is wrong: no way through 5 may build these.
        let unbuilt: Vec<u32> = used.iter().copied().filter(|&a| here(a).is_none()).collect();
        if unbuilt.is_empty() || self.leave_out(ks_root, state, &unbuilt)? {
            if let Some(r) = others.iter().find(|r| readable(r).is_err()) {
                self.on_stop.set(Some(NOT_READABLE));
                return readable(r);
            }
            let finished: Vec<&KeyEntry> = used.iter().filter_map(|&a| here(a)).collect();
            self.ask_which_is_first(ks_root, &finished, &others)?;
        }
        // The text behind the error says what to do.
        for run in &others {
            made_in(run, state.chain_id, &accounts, seeds)?.map_or(Ok(()), Err)?;
            readable(run)?;
        }
        Ok(())
    }

    /// The keys `finished` on the KEYSTORE USB are in `others` too. Notes in the manifest which of them are second copies.
    /// That is certain only if the public key is the same, the other date is earlier, and the operator says so by a typed
    /// word, because the clock of a computer can be wrong. Fails if a key is left without a note.
    fn ask_which_is_first(&self, root: &FsPath, finished: &[&KeyEntry], others: &[stick::Run]) -> Result<(), String> {
        if finished.is_empty() {
            return Ok(());
        }
        const TITLE: &str = "a key that was made twice";
        /// The most rows about the copies in other runs, so that the question fits below them.
        const MOST: usize = 8;
        self.on_stop.set(Some(self.of_entry(MADE_TWICE, MADE_TWICE_9)));
        let mut open = Vec::new();
        for h in finished {
            self.screen(TITLE);
            self.say("This mnemonic has made a key twice. Only the first copy may sign.\n");
            self.say(&format!("Index {}, on this KEYSTORE stick: {}", h.account, backup::date(h.time)));
            let mut older: Option<OlderKey> = None;
            // Whether the folder has a registration, its date, and its text.
            let mut copies = Vec::new();
            for r in others {
                let of_key = |e: &stick::Registered| (e.chain_id, e.index) == (h.chain_id, h.account);
                let registered = r.registered.iter().flatten().any(of_key);
                let key = r.keys.iter().flatten().find(|k| k.path == h.path);
                let Some(k) = key else {
                    if registered {
                        copies.push((
                            true,
                            u64::MAX,
                            format!("  in {}: only a registration, without a date", r.folder),
                        ));
                    }
                    continue;
                };
                let mark = if registered { ", has a registration" } else { "" };
                let mut text = format!("  in {}: {}{mark}", r.folder, backup::date(k.time));
                if k.b != h.b {
                    text += &format!(
                        "\n  with height {} in place of {}: one index must not have keys of two heights",
                        k.b, h.b
                    );
                } else if k.pubkey != h.pubkey {
                    text += "\n  with another public key: one of the two was not built right";
                } else if k.time < older.as_ref().map_or(h.time, |o| o.time) {
                    older = Some(OlderKey { folder: r.folder.clone(), time: k.time });
                }
                copies.push((registered, k.time, text));
            }
            // First those that have used leaves, and the oldest one, which the question is about.
            let first = copies.iter().map(|c| c.1).min();
            copies.sort_by_key(|c| (!c.0 && Some(c.1) != first, c.1));
            let rows = |c: &[(bool, u64, String)]| c.iter().map(|c| c.2.lines().count()).sum::<usize>();
            let mut shown = copies.len();
            while rows(&copies[..shown]) + usize::from(shown < copies.len()) > MOST {
                shown -= 1;
            }
            let (shown, more) = copies.split_at(shown);
            shown.iter().for_each(|c| self.say(&c.2));
            if !more.is_empty() {
                let registered = more.iter().filter(|c| c.0).count();
                self.say(&format!("  and {} more, {registered} with a registration", more.len()));
            }
            let Some(older) = older else {
                self.say("\nThe dates do not show that the other one is older.\n");
                open.push(h.account);
                let answer = self.ask_or_menu("[Enter] go on");
                self.own_screen(TITLE, &answer);
                answer?;
                continue;
            };
            self.say("\nA date is wrong if the clock of the computer was wrong.\n");
            self.say("If this KEYSTORE stick has the second copy, type COPY. It then never signs with");
            self.say("that key. If it has the first one, or you do not know, type n.\n");
            let answer = loop {
                match self.value_or_menu("COPY or n").map(|a| a.to_lowercase()) {
                    Ok(a) if a == "copy" => break Ok(true),
                    Ok(a) if a == "n" => break Ok(false),
                    Ok(_) => {}
                    Err(e) => break Err(e),
                }
            };
            self.own_screen(TITLE, &answer);
            let copy = answer?;
            if copy {
                let path = h.key_path().map_err(|e| e.to_string())?;
                output::note_second_copies(root, &[(path, older)]).map_err(|e| e.to_string())?;
                let entry = self.of_entry("5", "9");
                self.say(&format!(
                    "Noted on the KEYSTORE stick. Its PUBLIC stick gets the note when {entry} has finished."
                ));
            } else {
                open.push(h.account);
            }
        }
        if !open.is_empty() {
            return Err(format!("it is not known which copy of index {} is the first", output::ranges(&open)));
        }
        self.on_stop.set(Some(self.of_entry(WITHOUT_USED, WITHOUT_USED_9)));
        Ok(())
    }

    /// After an answer: what comes next, a text about a stop too, gets a screen of its own.
    fn own_screen<T>(&self, title: &str, answer: &Result<T, String>) {
        if !answer.as_ref().is_err_and(|e| e != CANCEL) {
            self.screen(title);
        }
    }

    /// What fits the menu entry of this task: `resume` for 5, `rented` for 9.
    fn of_entry(&self, resume: &'static str, rented: &'static str) -> &'static str {
        if self.rented.get() { rented } else { resume }
    }

    /// Takes the indices `unbuilt` out of the run record. This mnemonic has used them in another run, and 5 would build
    /// those keys again as soon as another PUBLIC stick is in. If nothing is left the record goes, and it returns false.
    fn leave_out(&self, ks_root: &FsPath, state: &State, unbuilt: &[u32]) -> Result<bool, String> {
        self.on_stop.set(None);
        let mut state = state.clone();
        state.accounts.retain(|a| !unbuilt.contains(a));
        if state.accounts.is_empty() {
            let file = state::path(ks_root);
            std::fs::remove_file(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            output::sync_dir(ks_root).map_err(|e| e.to_string())?;
            forget_waiting(ks_root, state.chain_id, unbuilt)?;
            self.on_stop.set(Some(NOTHING_LEFT));
            return Ok(false);
        }
        if let Some(list) = state.list()? {
            let mut links = list.links().to_vec();
            links.retain(|l| !unbuilt.contains(&l.index));
            state.validators = if links.is_empty() { None } else { Some(List::new(state.chain_id, links)?.to_json()) };
        }
        state.save(ks_root)?;
        forget_waiting(ks_root, state.chain_id, unbuilt)?;
        self.on_stop.set(Some(self.of_entry(WITHOUT_USED, WITHOUT_USED_9)));
        Ok(true)
    }

    fn recover(&mut self) -> Result<Next, String> {
        self.screen("recover");
        self.say(&format!("{RECOVER_WARNING}\n"));
        let before = self.disk_names();
        self.say("Insert the earlier PUBLIC stick, or a backup stick of the keys. The station only reads it.");
        self.ask_or_menu("[Enter] when it is in")?;
        let d = self.pick_disk("earlier PUBLIC", &|_| None, &before)?;
        let from_backup = d.luks.as_deref() == Some(BACKUP_LABEL);
        let mut earlier = if from_backup {
            backup::earlier(&self.unlock(d.clone(), true, None)?.root)?
        } else {
            self.earlier(&self.host.open_public(&d, true)?)?
        };
        self.host.close_all()?;
        let first = &earlier.keys[0];
        let (chain_id, b) = (first.chain_id, first.b);
        if earlier.keys.iter().any(|m| m.chain_id != chain_id || m.b != b || m.role != 0) {
            return Err("the keys differ in chain id, height or role; recover one kind at a time".into());
        }
        keystore::check_height(chain_id, b).map_err(|e| e.to_string())?;
        let expected = earlier.keys.iter().map(|m| Expected {
            account: m.account,
            pubkey: m.pubkey.clone(),
            second_copy_of: m.second_copy_of.clone(),
        });
        let expected: Vec<Expected> = expected.collect();
        let accounts: Vec<u32> = expected.iter().map(|e| e.account).collect();
        self.say(&format!(
            "{} validators on {} (chain id {chain_id}), height {b}, indices {}",
            expected.len(),
            earlier.network.name,
            output::ranges(&accounts)
        ));
        let copies = Manifest { keys: earlier.keys.clone(), ..Manifest::default() };
        copies_text(&copies).iter().for_each(|t| self.say(&format!("\n{t}")));
        let known = std::mem::take(&mut earlier.registrations);
        let others = self.other_sticks(&earlier.keys, known)?;
        earlier.registrations = others.registrations;
        earlier.exports.extend(others.exports);
        earlier.unread.extend(others.unread);
        let registrations: usize = earlier.registrations.iter().map(|f| f.entries.len()).sum();
        self.say(&format!("{registrations} registrations of these keys. Their leaves are kept as used."));
        if !earlier.histories.is_empty() {
            self.say("The used leaves that the backup knows are kept too.");
        }
        self.say("");
        let in_signer = self.yes_or_no(IN_SIGNER)?;
        let mut stick = "PUBLIC stick";
        let mut not_used = std::mem::take(&mut earlier.not_used);
        // A backup stick has no export. One of the other sticks can have had it already.
        let root = &earlier.network.genesis_validators_root;
        let of_a_key = |e: &protection::Interchange| {
            let names: Vec<String> = e.pubkeys().iter().map(|p| pqkeygen_core::hex::encode(p)).collect();
            e.check_chain(root).is_ok() && earlier.keys.iter().any(|k| names.contains(&k.pubkey))
        };
        let had_it = earlier.exports.iter().any(|(_, e)| of_a_key(e)) || !earlier.unread.is_empty();
        if in_signer && from_backup && !had_it {
            let c = self.export_stick()?;
            stick = "stick";
            not_used.extend(c.not_used());
            earlier.exports.extend(c.exports);
            earlier.unread.extend(c.unread);
        }
        let exports = std::mem::take(&mut earlier.exports);
        let used = self.used_leaves(stick, exports, &earlier.unread, &earlier.keys, &earlier.network, in_signer)?;
        used.notes.iter().chain(&not_used).for_each(|n| self.say(n));
        earlier.histories.extend(used.exports);
        self.ask_or_menu("[Enter] go on")?;
        let fixed = Params { network: earlier.network.clone(), accounts, b, passes: 2, list: None };
        let p = self.details(Some(fixed), Mode::Recover, &Brought::default())?;
        let password = self.keystore_password(None, None)?;
        self.screen("mnemonic");
        let secret = self.mnemonic_existing(true)?;
        for k in &earlier.keys {
            let path = k.key_path().map_err(|e| e.to_string())?;
            let p = output::public_param(&secret.seed[..], &path, b).map_err(|e| e.to_string())?;
            if !k.pubkey.starts_with(&pqkeygen_core::hex::encode(&p)) {
                return Err(format!(
                    "{path}: this mnemonic and passphrase do not give the key of the earlier PUBLIC stick ({}). Nothing \
                     was erased",
                    k.pubkey
                ));
            }
        }
        // The PUBLIC USB can still be in: it has a registration that the new stick needs, and is never erased here.
        let source = Brought::from_stick(&d);
        let need = keystore_need(b, p.accounts.len());
        let ks = self.new_keystore_usb(&password, need, &source, None)?;
        let state = State { expected, ..self.state(Mode::Recover, &p, &secret, &source) };
        // The leaves first: a resumed run has them.
        earlier.store(&ks.root, state.started_unix)?;
        state.save(&ks.root)?;
        self.on_stop.set(Some(RESUME));
        self.build(state, ks, None, &secret, &password)
    }

    fn resume(&mut self) -> Result<Next, String> {
        let ks = self.open_luks(Want::Keystore, false, None)?;
        crate::register::may_sign(&ks.root)?;
        let manifest = read_manifest(&ks.root)?;
        let state = State::load(&ks.root)?.ok_or("no station run on this stick")?;
        if state.finished {
            return Err(
                "all keys of this run are finished. Use 4 to check them, 6 to register them, 7 to make a backup".into(),
            );
        }
        if tee::kept_job(&ks.root)?.is_some() {
            return Err("a rented machine makes the keys of this run. Use 9 to go on with it".into());
        }
        self.on_stop.set(Some(RESUME));
        let entries: Vec<&KeyEntry> = state
            .accounts
            .iter()
            .filter_map(|&a| Path::validator(state.chain_id, a).ok().and_then(|p| manifest.get(&p)))
            .collect();
        let done = entries.len();
        self.screen("resume");
        self.say(&format!(
            "Run found: {} on {} (chain id {}), height {}, {} passes, {} of {} validators done.",
            match state.mode {
                Mode::New => "new mnemonic",
                Mode::Mnemonic => "operator mnemonic",
                Mode::Recover => "recover",
            },
            state.network,
            state.chain_id,
            state.b,
            state.passes,
            done,
            state.accounts.len()
        ));
        self.say("Type the mnemonic of this run (from the paper, for a new mnemonic too).");
        let secret = loop {
            let s = self.mnemonic_existing(state.passphrase)?;
            if state::fingerprint(&s.seed[..]) == state.fingerprint {
                break s;
            }
            self.say("This mnemonic, or its passphrase, is not the one this run started with.");
        };
        // The command line can have put keys into the folder of a stopped run. A finished key is not built again.
        for e in &manifest.keys {
            let path = e.key_path().map_err(|e| e.to_string())?;
            let p = output::public_param(&secret.seed[..], &path, e.b).map_err(|e| e.to_string())?;
            if !e.pubkey.starts_with(&pqkeygen_core::hex::encode(&p)) {
                self.on_stop.set(None);
                return Err(format!(
                    "the finished key {path} on this KEYSTORE stick is of another mnemonic. The mnemonic of this run \
                     cannot rebuild it. Start again with another KEYSTORE stick. Keep this stick if you need its keys"
                ));
            }
        }
        let existing = entries.iter().find_map(|e| e.keystore.as_ref()).map(|n| ks.root.join(KEYS_DIR).join(n));
        let password = self.keystore_password(existing.as_deref(), Some(&ks.luks))?;
        let pub_root = match state.mode {
            Mode::Recover => None,
            _ => Some(self.public_for_build(&ks, &state, &secret, &Brought::default())?),
        };
        self.build(state, ks, pub_root.as_ref(), &secret, &password)
    }

    /// The last screen before the build: time, room on the sticks, and what the operator should have by now.
    /// `true`: the operator wants the other backend.
    fn ready(&self, state: &State, ks_root: &FsPath, public: Option<&Public>, secs: f64) -> Result<bool, String> {
        let manifest = read_manifest(ks_root)?;
        let done = |&&a: &&u32| manifest.keys.iter().any(|k| k.chain_id == state.chain_id && k.account == a);
        let left = state.accounts.len() - state.accounts.iter().filter(done).count();
        self.screen("ready to build");
        self.say(&format!("Keys             {left} to build on {}", state.network));
        let used = if state.passphrase { "yes, it is part of the keys" } else { "no" };
        self.say(&format!("Passphrase       {used} (the mnemonic passphrase, BIP-39)"));
        self.say(&format!("Time             about {} in all (rough)", hms(secs * left as f64)));
        if !self.trials.is_empty() {
            self.say_backend();
        }
        let (free, need) = (self.host.free_bytes(ks_root)?, if left == 0 { 0 } else { keystore_need(state.b, left) });
        self.say(&format!("KEYSTORE stick   {} free, {} needed", human_bytes(free), human_bytes(need)));
        if free < need {
            self.on_stop.set(None);
            return Err("the KEYSTORE stick has too little room for this run".into());
        }
        if let Some(p) = public {
            let need = public_need(state.b, state.accounts.len());
            let free = self.host.free_bytes(&p.root)?;
            self.say(&format!("PUBLIC stick     {} free, at most {} needed", human_bytes(free), human_bytes(need)));
        }
        self.say("\nStore the keystore password and the USB stick password now, apart from the sticks.");
        self.say("Nobody can open the keys without them.");
        let other = self.other.as_ref().map_or(String::new(), |t| format!("   [o] use {}", label(t.spec)));
        Ok(not_menu(self.choose(&format!("[Enter] start{other}   [m] menu (5 goes on later)"))?)? == "o")
    }

    /// The screen for a [`View`] below the lines `head`.
    fn live(&self, head: Vec<String>) -> progress::Screen<'a> {
        let (term, host) = (self.term, self.host);
        progress::Screen {
            out: Box::new(|s| term.out(s)),
            size: Box::new(|| term.size()),
            gpu_temp: Box::new(|| host.gpu_temp()),
            head,
        }
    }

    /// Screen 7: every key of the run, then the summary.
    fn build(
        &mut self,
        mut state: State,
        ks: Opened,
        public: Option<&Public>,
        secret: &Secret,
        password: &str,
    ) -> Result<Next, String> {
        let ks_root = ks.root.as_path();
        let pub_root = public.map(|p| p.dir.as_path());
        let mut speed = self.speed_for(&state, ks_root)?;
        while self.ready(&state, ks_root, public, speed.key_secs(state.b, state.passes))? {
            self.swap_backend();
            speed = self.speed()?;
        }
        let mounted = || both_mounted(self.host, ks_root, public);
        mounted()?;
        self.screen("building");
        let out = ks_root.to_path_buf();
        let ckpt_dir = ks_root.join(CKPT_DIR);
        let key_file = ks_root.join(CKPT_KEY);
        let ckpt_key = if key_file.exists() { CkptKey::from_file(&key_file) } else { CkptKey::create_file(&key_file) }
            .map_err(|e| e.to_string())?;
        let backend = match (self.open)(self.spec) {
            Ok(b) => b,
            Err(why) => {
                return Err(self.build_failed(&state, ks_root, None, &BuildError { why, fault: Fault::Backend }));
            }
        };
        let ecc_now = ecc::read();
        let mut c = crate::Common {
            backend,
            opts: Options { passes: Some(state.passes), ..Options::default() },
            out: out.clone(),
            ckpt_dir,
            ckpt_key,
            ckpt_key_file: None,
            run: output::RunNotes {
                time: state.started_unix,
                ecc: ecc_now,
                single_pass_accepted_by: (state.passes == 1).then(|| "prompt".to_string()),
                mnemonic_languages: secret.languages.clone(),
            },
            warning: None,
        };
        let expected: BTreeMap<u32, Expected> = state.expected.iter().map(|e| (e.account, e.clone())).collect();
        let manifest = read_manifest(&out)?;
        let finished = state
            .accounts
            .iter()
            .map(|a| Path::validator(state.chain_id, *a).is_ok_and(|p| manifest.get(&p).is_some()));
        let view = View::new(
            self.live(vec![header("building"), String::new()]),
            c.opts.progress.clone(),
            state.passes,
            Some(speed.key_secs(state.b, state.passes)),
            finished.collect(),
        );
        let mut built = 0;
        let mut pubkeys = Vec::new();
        let mut copied = Manifest::default();
        // Each key's empty EIP-8559 file goes next to its keystore.
        let gvr = state.net()?.genesis_validators_root;
        let mut index = None;
        let r = view.watch(|| -> Result<(), BuildError> {
            for (i, &a) in state.accounts.iter().enumerate() {
                let path = Path::validator(state.chain_id, a).map_err(|e| e.to_string())?;
                mounted()?;
                index = Some(a);
                let done = output::before_build(&out, &path, false, Some(&gvr), None).map_err(|e| e.to_string())?;
                if done.is_some() {
                    view.key_skipped(i);
                } else {
                    view.start_key(i);
                    let account_seed = derive::account_seed(&secret.seed[..], &path).map_err(|e| e.to_string())?;
                    let seeds = KeySeeds::from_account_seed(&account_seed);
                    let spec = KeySpec { path, b: state.b };
                    let ks = |key: &KeyOutput| {
                        crate::make_keystore(&account_seed, password, key, spec, Kdf::SCRYPT).map(Some)
                    };
                    let say = |line: &str| view.line(line, line);
                    let store = crate::Store {
                        keystore: &ks,
                        gvr: Some(&gvr),
                        force: false,
                        seed: Some(&secret.seed[..]),
                        second_copy_of: expected.get(&a).and_then(|e| e.second_copy_of.clone()),
                    };
                    crate::build_one(&mut c, &seeds, &spec, &store, &say)?;
                    built += 1;
                }
                let m = read_manifest(&out)?.get(&path).cloned().ok_or("the new key is not in the manifest")?;
                let mut result = "OK";
                if let Some(want) = expected.get(&a) {
                    let want = &want.pubkey;
                    if *want != m.pubkey {
                        // Going on would give the same key again.
                        self.on_stop.set(None);
                        return Err(format!(
                            "{path}: the rebuilt public key {} differs from the earlier one, {want}. Check the mnemonic \
                             and passphrase; the earlier keys do not come from them",
                            m.pubkey
                        )
                        .into());
                    }
                    result = "OK, same as before";
                }
                if let Some(pr) = pub_root {
                    copied.put(m.clone());
                    copy_public(&out, pr, &m, &copied)?;
                }
                if done.is_none() {
                    view.key_done(a, result);
                }
                pubkeys.push((path, m.pubkey));
            }
            index = None;
            c.backend.wipe().map_err(|e| BuildError { why: e.to_string(), fault: Fault::Backend })
        });
        match r {
            Ok(()) => {}
            Err(BuildError { why, fault: Fault::Other }) => return Err(why),
            Err(e) => {
                drop(c);
                return Err(self.build_failed(&state, ks_root, index, &e));
            }
        }
        let bundle = match pub_root {
            Some(pr) => {
                let summary = self.summary_text(&state, &pubkeys, &copied);
                Some(write_sums(pr, &summary).map_err(public_failed)?)
            }
            None => None,
        };
        state.finished = true;
        state.save(ks_root)?;
        self.on_stop.set(None);
        self.note.set(copies_text(&read_manifest(ks_root)?).unwrap_or_default());
        let (mismatches, warnings) = (view.mismatches(), view.warnings());
        let elapsed = view.elapsed();
        let can_register = public.map(|_| self.can_register(&state));
        let result = format!("{built} built in this run, {mismatches} mismatches fixed, {}", hms(elapsed));
        let (text, question) = match &can_register {
            Some(Ok(())) => (
                "\nRegister first, then make the backup. A registration uses a leaf of each key, and\n\
                 an older backup does not know that leaf."
                    .into(),
                "[r] register these keys now   [b] make a backup   [Enter] eject the USB disks",
            ),
            Some(Err(why)) => (format!("\nRegistration: {why}."), "\n[b] make a backup   [Enter] eject the USB disks"),
            None => (String::new(), "\n[b] make a backup   [Enter] eject the USB disks"),
        };
        self.done(&state, &pubkeys, &result, &warnings, bundle.as_deref());
        if !text.is_empty() {
            self.say(&text);
        }
        let answer = self.choose(question)?;
        if answer == "r"
            && let (Some(public), Some(Ok(()))) = (public, &can_register)
        {
            if state.validators.is_some() {
                return self.register_after_build(ks, public, &mut state, password, secret.made_here);
            }
            // The list comes from another stick, which the station reads with the KEYSTORE USB closed.
            self.host.close_all()?;
            return self.register_menu();
        }
        let next = match can_register {
            Some(Ok(())) => NEXT_REGISTER,
            Some(Err(_)) => LATER,
            None => "Next: see to the signing_protection files, as the warning says, before a key\nsigns.",
        };
        self.end(ks, answer == "b", &state, next)
    }

    /// After the last screen: a backup if the operator wants one, then the sticks are closed. Says what to keep where.
    fn end(&self, ks: Opened, backup: bool, state: &State, next: &str) -> Result<Next, String> {
        if backup {
            self.back_up(ks)?;
        } else {
            self.host.close_all()?;
        }
        self.say("\nAll USB disks are closed. Remove them, write their names on them, and store");
        self.say("them apart:");
        self.say("  KEYSTORE stick  secret. The keys, and the list of the leaves that they used.");
        if backup || !state.backups.is_empty() {
            self.say("  Backup stick    secret. In another place than the KEYSTORE stick.");
        } else {
            self.say("                  It has NO BACKUP. To make one, pick 7 in the menu.");
        }
        self.say("  PUBLIC stick    no secrets. For your online computer, and for a restore.");
        self.say("  Paper           the mnemonic. Without it nobody can build the keys again.");
        self.say(next);
        self.say("docs/station.md of pqkeygen says how to open the KEYSTORE stick on Linux.\n");
        match self.choose("[Enter] power off   [m] menu")? {
            "m" => Ok(Next::Menu),
            _ => Ok(Next::PowerOff),
        }
    }

    fn summary_text(&self, state: &State, pubkeys: &[(Path, String)], manifest: &Manifest) -> String {
        let mut s = String::new();
        s.push_str("pqkeygen offline keygen station: public bundle\n");
        s.push_str(&format!("tool          pqkeygen {}\n", env!("CARGO_PKG_VERSION")));
        let commit = self.checks.as_ref().map_or("unknown", |c| c.commit.as_str());
        s.push_str(&format!("commit        {commit}\n"));
        s.push_str(&format!("leanvm        {}\n", output::LEANVM_DESCRIBE));
        s.push_str(&format!("iso sha256    {}\n", state.iso_sha256.as_deref().unwrap_or("unknown")));
        s.push_str(&format!("network       {} (chain id {})\n", state.network, state.chain_id));
        s.push_str(&format!(
            "key height    {}{}\n",
            state.b,
            if state.b < 32 { " (trial key, for development networks only)" } else { "" }
        ));
        s.push_str(&format!("passes        {}\n", state.passes));
        s.push_str(&format!("mnemonic      {}\n", state.languages.join("|")));
        s.push_str("validators\n");
        for (p, k) in pubkeys {
            s.push_str(&format!("  {p}  {k}\n"));
        }
        for (k, o) in manifest.second_copies() {
            s.push_str(&format!(
                "WARNING: {} is a second copy of the key in {}. Do not sign with it.\n",
                k.path, o.folder
            ));
        }
        s
    }

    /// Screen 7, the end. A question follows.
    fn done(
        &self,
        state: &State,
        pubkeys: &[(Path, String)],
        result: &str,
        warnings: &(usize, Vec<String>),
        bundle: Option<&str>,
    ) {
        self.screen("done");
        self.say(&format!("DONE: {} validator keys on {} ({result}).", pubkeys.len(), state.network));
        // The console cannot scroll back.
        let shown = if pubkeys.len() > MOST_KEYS { MOST_KEYS - 1 } else { pubkeys.len() };
        for (p, k) in &pubkeys[..shown] {
            self.say(&format!("  {p}  {}...{}", &k[..16], &k[k.len() - 8..]));
        }
        if shown < pubkeys.len() {
            self.say(&format!("  and {} more, in {SUMMARY_FILE} on the PUBLIC stick", pubkeys.len() - shown));
        }
        match bundle {
            Some(h) => {
                self.say(&format!("\nPublic bundle: the folder {} on the PUBLIC stick. The sha256 of", state.folder()));
                self.say("its SHA256SUMS, write it down:");
                self.say(&grouped(h));
            }
            None => {
                self.say("\nEvery rebuilt key matches the earlier one.");
                self.say(&format!("\n{RECOVER_WARNING}"));
            }
        }
        if warnings.0 > 0 {
            self.say(&format!("\nWARNINGS during this run: {}. The last ones:", warnings.0));
            warnings.1.iter().for_each(|w| self.say(&format!("  {}", pqkeygen_core::json::printable(w, 140))));
        }
        // Keys that were pressed during the build must not answer this question.
        self.term.pause(std::time::Duration::ZERO);
    }

    /// The keystore password for menu 4. One that does not open the first keystore is more likely a typing error than a
    /// damaged key, so the operator can type it again.
    fn password_to_check(&self, out: &FsPath, manifest: &Manifest) -> Result<Option<Zeroizing<String>>, String> {
        let names = manifest.keys.iter().filter_map(|m| m.keystore.as_ref());
        let first = names
            .filter_map(|n| std::fs::read_to_string(out.join(KEYS_DIR).join(n)).ok())
            .find_map(|json| Keystore::from_json(&json).ok());
        self.say(&format!("\n{KEYBOARD}"));
        loop {
            let password = self.password_or_menu("Keystore password")?;
            let wrong = |k: &Keystore| matches!(k.check_password(&password), Err(keystore::Error::Checksum));
            if !first.as_ref().is_some_and(wrong) {
                return Ok(Some(password));
            }
            self.say("That password does not open the first keystore on this stick.");
            if self.ask_or_menu("[Enter] type it again   [c] check the stick with it all the same")? == "c" {
                return Ok(Some(password));
            }
        }
    }

    /// Menu 4: opens the KEYSTORE USB or a backup stick read-only and checks every key; then, if given, the PUBLIC USB.
    fn check_usb(&mut self) -> Result<Next, String> {
        let Opened { disk: ks_disk, root, .. } = self.open_luks(Want::Either, true, None)?;
        let is_backup = ks_disk.luks.as_deref() == Some(BACKUP_LABEL);
        let out = if is_backup { backup::folder(&root)? } else { root };
        let state = State::load(&out)?;
        if state.as_ref().is_some_and(|s| s.restoring) {
            return Err("the restore of this stick was cut. Use 8 to do it again".into());
        }
        let manifest = read_manifest(&out)?;
        if manifest.keys.is_empty() {
            return Err("no keys on this stick".into());
        }
        let (mut unfinished, mut resume) = (false, "5 to resume");
        if let Some(s) = &state {
            unfinished = !s.finished;
            if tee::kept_job(&out)?.is_some() {
                resume = "9 to go on";
            }
            self.say(&format!(
                "Run record: {} validators on {}, {}.",
                s.accounts.len(),
                s.network,
                if s.finished { "finished".into() } else { format!("NOT finished (use {resume})") }
            ));
            if let Some(b) = &s.backup {
                self.say(&format!("This is {}. A backup has no caches.", backup::describe(b)));
            }
        }
        copies_text(&manifest).iter().for_each(|t| self.say(t));
        let with_keystore = manifest.keys.iter().any(|m| m.keystore.is_some());
        let password = if with_keystore { self.password_to_check(&out, &manifest)? } else { None };
        let gvr = state.as_ref().and_then(|s| s.net().ok()).map(|n| n.genesis_validators_root);
        let mut bad = 0;
        for m in &manifest.keys {
            let problems =
                key_problems(&out, &manifest, m, password.as_ref().map(|p| p.as_str()), gvr.as_ref(), !is_backup);
            if problems.is_empty() {
                self.say(&format!("  OK    {}  {}...", m.path, &m.pubkey[..16]));
            } else {
                bad += 1;
                self.say(&format!("  FAIL  {}: {}", m.path, problems.join("; ")));
            }
        }
        for n in output::unlisted(&out, &manifest).map_err(|e| e.to_string())? {
            bad += 1;
            self.say(&format!("  FAIL  {n}: not in the manifest"));
        }
        for why in registration_problems(&out, &manifest, None).into_iter().chain(root_problems(&out, &manifest)) {
            bad += 1;
            self.say(&format!("  FAIL  {why}"));
        }
        let what = if is_backup { "Backup stick" } else { "KEYSTORE stick" };
        self.say(&format!("\n{what}: {} keys, {} with problems.", manifest.keys.len(), bad));
        if !is_backup && self.ask_or_menu("\nCompare with the PUBLIC stick too? [Enter] yes   [s] skip")? != "s" {
            let before = self.disk_names();
            self.say("Insert the PUBLIC stick. The station only reads it. Leave the KEYSTORE stick in.");
            self.ask_or_menu("[Enter] when it is in")?;
            let hide = |d: &Disk| (d.name == ks_disk.name).then_some("");
            let d = self.pick_disk("PUBLIC", &hide, &before)?;
            let root = self.host.open_public(&d, true)?;
            let own = state.as_ref().map(State::folder).ok_or("no run record on the KEYSTORE stick")?;
            // Recovered keys are in the folder of the run before, with other times in the file names.
            let has_all = |r: &stick::Run| {
                let keys = r.keys.as_deref().unwrap_or_default();
                manifest.keys.iter().all(|m| keys.iter().any(|k| k.pubkey == m.pubkey))
            };
            let runs = stick::read_runs(&root)?;
            // That folder has the registrations only, if there are any.
            let run = runs.iter().find(|r| r.folder == own && has_all(r)).or_else(|| runs.iter().rfind(|r| has_all(r)));
            let run = run.or_else(|| runs.iter().find(|r| r.folder == own));
            let run =
                run.ok_or_else(|| format!("the PUBLIC stick has no folder {own}, and none with all these keys"))?;
            let pr = root.join(&run.folder);
            if run.folder != own {
                self.say(&format!("The keys are in {}, the folder of an earlier run.", run.folder));
            }
            match verify_sums(&pr) {
                Ok(h) => {
                    self.say("SHA256SUMS: every file matches. Public bundle sha256:");
                    self.say(&grouped(&h));
                }
                Err(e) => {
                    bad += 1;
                    self.say(&format!("SHA256SUMS: FAIL: {e}"));
                }
            }
            // Without the folder of this run, the registrations are those of an earlier run, under other names.
            let there = root.join(&own);
            let there = there.is_dir().then_some(there.as_path());
            let mut problems = registration_problems(&out, &manifest, there);
            problems.retain(|w| w.starts_with("PUBLIC"));
            // A file that differs is named already. This is one that only the PUBLIC stick has.
            if problems.is_empty() {
                let of_run = runs.iter().filter(|r| r.folder == own || r.folder == run.folder);
                problems.extend(of_run.filter_map(|r| {
                    let why = r.registered.as_ref().err()?;
                    Some(format!("PUBLIC stick: {} cannot be read: {why}", r.folder))
                }));
            }
            for why in problems {
                bad += 1;
                self.say(&format!("  FAIL  {why}"));
            }
            let public = run.keys.clone()?;
            for m in &manifest.keys {
                match public.iter().find(|p| p.path == m.path) {
                    Some(p) if p.pubkey == m.pubkey => {
                        // SHA256SUMS and the manifest are on the stick themselves. The hashes on the KEYSTORE USB count.
                        let same = p.caches().iter().zip(m.caches()).all(|(a, b)| a.sha256 == b.sha256);
                        if !same || output::check_caches(&pr, p).is_err() {
                            bad += 1;
                            self.say(&format!("  FAIL  {}: a cache on the PUBLIC stick differs", m.path));
                        }
                    }
                    Some(_) => {
                        bad += 1;
                        self.say(&format!("  FAIL  {}: the public key differs", m.path));
                    }
                    None => {
                        bad += 1;
                        self.say(&format!("  FAIL  {}: missing on the PUBLIC stick", m.path));
                    }
                }
            }
        }
        self.host.close_all()?;
        let result = match (bad, unfinished) {
            (0, false) => "Check PASSED".to_string(),
            (0, true) => format!(
                "The {} keys that are there are right, but the run is NOT FINISHED (use {resume})",
                manifest.keys.len()
            ),
            _ => "Check FAILED".to_string(),
        };
        self.say(&format!("\n{result}. The USB disks are closed."));
        self.ask("[Enter] back to the menu: ")?;
        Ok(Next::Menu)
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn read_manifest(root: &FsPath) -> Result<Manifest, String> {
    output::read_manifest(root).map_err(|e| e.to_string())
}

/// The keys of a BIP-39 seed.
fn of_seed(seed: &[u8]) -> impl Fn(&Path) -> Result<KeySeeds, String> + '_ {
    |path| output::key_seeds(seed, path).map_err(|e| e.to_string())
}

/// Fails if a stick of a run was pulled out.
fn both_mounted(host: &dyn Host, ks_root: &FsPath, public: Option<&Public>) -> Result<(), String> {
    for (dir, name) in std::iter::once((ks_root, "KEYSTORE")).chain(public.map(|p| (p.root.as_path(), "PUBLIC"))) {
        if !host.is_mounted(dir) {
            return Err(format!("the {name} stick is gone. Was it pulled out?"));
        }
    }
    Ok(())
}

/// What is wrong with one key of the KEYSTORE USB: its files against the manifest, the keystore under `password` if given,
/// the caches under the keystore's seed, and the used-leaf file. Without `caches` (a backup), the seed is checked against
/// the first half of the public key.
fn key_problems(
    out: &FsPath,
    manifest: &Manifest,
    m: &KeyEntry,
    password: Option<&str>,
    gvr: Option<&[u8; 32]>,
    caches: bool,
) -> Vec<String> {
    let mut problems = Vec::new();
    let mut check = |r: Result<(), String>| problems.extend(r.err());
    let text = |e: output::Error| e.to_string();
    check(m.key_path().and_then(|p| output::find(out, manifest, &p)).map(|_| ()).map_err(text));
    check(output::check_history(out, m).map_err(text));
    if let (Some(name), Some(gvr)) = (&m.signing_protection, gvr) {
        // The rest is checked above.
        let other =
            std::fs::read(out.join(KEYS_DIR).join(name)).ok().and_then(|b| protection::Interchange::parse_any(&b).ok());
        check(other.map_or(Ok(()), |h| h.check_chain(gvr)).map_err(|e| format!("{name}: {e}")));
    }
    if caches {
        check(output::check_caches(out, m).map_err(text));
    }
    let Some(name) = &m.keystore else {
        check(Err("no keystore".into()));
        return problems;
    };
    let ks = std::fs::read_to_string(out.join(KEYS_DIR).join(name))
        .map_err(|e| e.to_string())
        .and_then(|j| Keystore::from_json(&j).map_err(|e| e.to_string()));
    match ks {
        Ok(ks) if ks.pubkey != m.pubkey => check(Err("keystore pubkey differs from the manifest".into())),
        Ok(ks) if ks.vrf_root.as_ref() != Some(&m.vrf_root) => {
            check(Err("keystore VRF root differs from the manifest".into()))
        }
        Ok(ks) if !m.has_heights_of(&ks) => check(Err("keystore key height differs from the manifest".into())),
        Ok(ks) => {
            let path = m.key_path().map_err(text);
            let decode = pqkeygen_core::hex::decode_array::<40>;
            match password.zip(path.ok()).map(|(pw, p)| ks.seeds(pw, p.chain_id, p.role)) {
                None => {}
                Some(Ok(seeds)) if caches => {
                    let (pubkey, root) = (decode(&m.pubkey).expect("checked"), decode(&m.vrf_root).expect("checked"));
                    check(output::load_key(out, m, &seeds, &pubkey, &root).map(|_| ()).map_err(text));
                }
                Some(Ok(_)) => {}
                Some(Err(keystore::Error::Checksum)) => check(Err("the password does not open the keystore".into())),
                Some(Err(e)) => check(Err(e.to_string())),
            }
        }
        Err(e) => check(Err(format!("keystore: {e}"))),
    }
    problems
}

/// Whether a PUBLIC USB can be completed by the run `state`: all its key files, if any, are the run's caches. The
/// manifest does not matter, since the run writes it again.
fn of_this_run(root: &FsPath, state: &State) -> Result<(), String> {
    let mut known = std::collections::BTreeSet::new();
    for &a in &state.accounts {
        let n = output::Names::new(&Path::validator(state.chain_id, a).map_err(|e| e.to_string())?, state.started_unix);
        known.extend(n.caches());
    }
    let dir = root.join(KEYS_DIR);
    let entries = match std::fs::read_dir(&dir) {
        Ok(d) => d,
        // An earlier run's manifest without its folder is of no use, but it is not ours either.
        Err(_) if root.join(MANIFEST).exists() => return Err(format!("it has a {MANIFEST} without {KEYS_DIR}")),
        Err(_) => return Ok(()),
    };
    for e in entries {
        let n = e.map_err(|e| e.to_string())?.file_name().to_string_lossy().into_owned();
        if !known.contains(&n) && !of_a_desktop(&n) {
            return Err(format!("it has {n}"));
        }
    }
    Ok(())
}

/// A file that macOS, Windows or a Linux desktop leaves in a folder that somebody opens.
fn of_a_desktop(name: &str) -> bool {
    name.starts_with('.') || ["Thumbs.db", "desktop.ini"].iter().any(|n| n.eq_ignore_ascii_case(name))
}

/// A PUBLIC stick that does not take the files. After a power cut its file system can be damaged, and Linux then makes it
/// read-only.
fn public_failed(e: String) -> String {
    format!(
        "writing to the PUBLIC stick failed: {e}. Take another PUBLIC stick, or repair this one on another computer"
    )
}

/// Writes `bytes` and syncs, and the next read is from the stick. No chmod: the PUBLIC USB is FAT.
fn write_synced(path: &FsPath, bytes: &[u8]) -> Result<(), String> {
    let mut f = File::create(path).map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(|e| format!("{}: {e}", path.display()))?;
    output::drop_from_memory(path);
    Ok(())
}

/// The caches of one key to the PUBLIC USB, checked there against the manifest; then `manifest`, the keys copied so far.
fn copy_public(out: &FsPath, pub_root: &FsPath, m: &KeyEntry, manifest: &Manifest) -> Result<(), String> {
    let (src, dst) = (out.join(KEYS_DIR), pub_root.join(KEYS_DIR));
    std::fs::create_dir_all(&dst).map_err(|e| public_failed(format!("{}: {e}", dst.display())))?;
    for f in m.caches() {
        let s = src.join(&f.file);
        let bytes = std::fs::read(&s).map_err(|e| format!("{}: {e}", s.display()))?;
        write_synced(&dst.join(&f.file), &bytes).map_err(public_failed)?;
    }
    output::check_caches(pub_root, m).map_err(|e| public_failed(e.to_string()))?;
    public_manifest(pub_root, manifest)
}

/// Replaces the manifest on the PUBLIC stick.
fn public_manifest(pub_root: &FsPath, manifest: &Manifest) -> Result<(), String> {
    let (tmp, file) = (pub_root.join(format!("{MANIFEST}.tmp")), pub_root.join(MANIFEST));
    write_synced(&tmp, manifest.to_json().as_bytes()).map_err(public_failed)?;
    std::fs::rename(&tmp, &file).map_err(|e| public_failed(format!("{}: {e}", file.display())))?;
    let synced = File::open(pub_root).and_then(|d| d.sync_all());
    synced.map_err(|e| public_failed(format!("{}: {e}", pub_root.display())))
}

/// An XMSS cache of a full key has 10 MiB.
const MAX_PUBLIC_FILE: u64 = 256 << 20;

/// Every file under `root/validator_keys`, the manifest and the summary, as `sha256  relative/path` lines, sorted.
fn sums_lines(root: &FsPath) -> Result<String, String> {
    fn walk(root: &FsPath, dir: &FsPath, v: &mut Vec<String>) -> Result<(), String> {
        for e in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let e = e.map_err(|e| e.to_string())?;
            let p = e.path();
            if of_a_desktop(&e.file_name().to_string_lossy()) {
                continue;
            }
            if p.is_dir() {
                walk(root, &p, v)?;
            } else {
                let bytes = output::read_untrusted(&p, MAX_PUBLIC_FILE).map_err(|e| e.to_string())?;
                let rel = p.strip_prefix(root).expect("under root").to_string_lossy().into_owned();
                v.push(format!("{}  {rel}", output::sha256_hex(&bytes)));
            }
        }
        Ok(())
    }
    let mut v = Vec::new();
    walk(root, &root.join(KEYS_DIR), &mut v)?;
    for name in [MANIFEST, SUMMARY_FILE] {
        let bytes = std::fs::read(root.join(name)).map_err(|e| format!("{name}: {e}"))?;
        v.push(format!("{}  {name}", output::sha256_hex(&bytes)));
    }
    v.sort_by(|a, b| a[66..].cmp(&b[66..]));
    Ok(v.iter().map(|l| format!("{l}\n")).collect())
}

/// Writes the summary and SHA256SUMS; returns sha256 of SHA256SUMS, the hash the operator writes down.
fn write_sums(root: &FsPath, summary: &str) -> Result<String, String> {
    write_synced(&root.join(SUMMARY_FILE), summary.as_bytes())?;
    let sums = sums_lines(root)?;
    write_synced(&root.join(SUMS_FILE), sums.as_bytes())?;
    if verify_sums(root)? != output::sha256_hex(sums.as_bytes()) {
        return Err(format!("{SUMS_FILE} reads back with other bytes"));
    }
    Ok(output::sha256_hex(sums.as_bytes()))
}

/// Checks SHA256SUMS against the files; returns its sha256.
fn verify_sums(root: &FsPath) -> Result<String, String> {
    let have = std::fs::read_to_string(root.join(SUMS_FILE)).map_err(|e| format!("{SUMS_FILE}: {e}"))?;
    let now = sums_lines(root)?;
    if have != now {
        return Err("the files differ from SHA256SUMS".into());
    }
    Ok(output::sha256_hex(have.as_bytes()))
}

#[cfg(test)]
mod tests;
