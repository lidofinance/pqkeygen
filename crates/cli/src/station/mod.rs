//! `pqkeygen station`: the guided keygen of the offline station ISO. systemd starts it on the console after boot;
//! the operator types no commands.
//!
//! 1. Self-check: ISO hash, offline, no swap, Secure Boot, lockdown, GPU, ECC, RAM.
//! 2. Menu: new keys (new mnemonic), keys from my mnemonic, recover, check a key USB, resume a cut run, register keys,
//!    make or update a backup stick, restore one (backup.rs).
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
mod progress;
mod registration;
mod state;
mod stick;
mod term;
pub(crate) mod words;

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::path::{Path as FsPath, PathBuf};
use std::time::Instant;

use pqkeygen_backend::cpu::Cpu;
use pqkeygen_backend::{DeviceKind, Kind, Spec, SubtreeBackend, VrfJob, XmssJob};
use pqkeygen_core::ckpt::CkptKey;
use pqkeygen_core::derive::{self, KeySeeds, Mnemonic, MnemonicLanguage, Path};
use pqkeygen_core::keygen::{self, KeySpec, Options, VrfChoice};
use pqkeygen_core::keystore::{Kdf, Keystore, encode_password};
use pqkeygen_core::network::{self, Network};
use pqkeygen_core::output::{self, KEYS_DIR, KeyEntry, MANIFEST, Manifest};
use pqkeygen_core::validators::List;
use pqkeygen_core::{ecc, protection};
use zeroize::Zeroizing;

use host::{BACKUP_LABEL, Checks, Disk, Host, KEYSTORE_LABEL, PUBLIC_LABEL, human_bytes};
use progress::{Progress, hms};
use registration::{Brought, Public, check_older, never_erased, registration_problems, root_problems};
use state::{CKPT_DIR, CKPT_KEY, Mode, NetworkRecord, SUMMARY_FILE, SUMS_FILE, State};
use term::Term;

pub fn run(args: crate::Args) -> Result<(), String> {
    args.done()?;
    if unsafe { libc::geteuid() } != 0 {
        return Err("the station runs as root: it formats and mounts USB disks".into());
    }
    let (spec, gpus) = pick_backend();
    let mut st = Station {
        term: &term::Tty,
        host: &host::Linux,
        entropy: random_entropy,
        spec,
        gpus,
        lock_path: PathBuf::from("/run/pqkeygen-station.lock"),
        lock: None,
        checks: None,
        speed: None,
    };
    st.main()
}

fn random_entropy() -> Result<[u8; 32], String> {
    let mut e = [0u8; 32];
    getrandom::fill(&mut e).map_err(|e| format!("random: {e}"))?;
    Ok(e)
}

/// The first GPU backend this binary has and that sees a device, else the CPU. Also every GPU device found.
fn pick_backend() -> (Spec, Vec<String>) {
    let mut gpus = Vec::new();
    let mut spec = None;
    for l in pqkeygen_backend::list() {
        if l.kind == Kind::Cpu || !l.kind.built() {
            continue;
        }
        if let Ok(devs) = &l.devices {
            for (i, d) in devs.iter().enumerate() {
                gpus.push(format!("{}:{i} {d}", l.kind.name()));
            }
            if !devs.is_empty() && spec.is_none() {
                spec = Some(Spec { kind: l.kind, device: Some(0) });
            }
        }
    }
    (spec.unwrap_or(Spec { kind: Kind::Cpu, device: None }), gpus)
}

/// Seconds per node, from a short build on this machine.
#[derive(Clone, Copy, Debug)]
struct Speed {
    xmss: f64,
    vrf: f64,
    /// The VRF runs on its own CPU threads while the GPU builds leanXMSS.
    vrf_parallel: bool,
}

impl Speed {
    /// Seconds for one key of height `b` with `passes` passes, checks included (a rough 10%).
    fn key_secs(&self, b: u32, passes: u32) -> f64 {
        let x = (1u64 << (b - 10)) as f64 * self.xmss;
        let job = VrfJob::new(&[0; 32], 0..=((1u64 << b) - 1) as u32).expect("non-empty");
        let v = (job.nodes().end() - job.nodes().start() + 1) as f64 * self.vrf;
        let pass = if self.vrf_parallel { x.max(v) } else { x + v };
        pass * f64::from(passes) * 1.1
    }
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

/// Bytes that the public files of `n` keys of height `b` take on a stick, with room for the small files.
fn key_bytes(b: u32, n: usize) -> u64 {
    let vrf = VrfJob::new(&[0; 32], 0..=((1u64 << b) - 1) as u32).expect("non-empty");
    let nodes = (1u64 << (b - 10)) * 20 + (vrf.nodes().end() - vrf.nodes().start() + 1) * 40;
    (nodes + (64 << 10)) * n as u64
}

/// What the KEYSTORE USB needs: the keys and the checkpoints of the one in work.
fn keystore_need(b: u32, n: usize) -> u64 {
    key_bytes(b, n + 2) + (4 << 20)
}

fn public_need(b: u32, n: usize) -> u64 {
    key_bytes(b, n) + (1 << 20)
}

/// The seed and what the manifest records about the mnemonic.
struct Secret {
    seed: Zeroizing<[u8; 64]>,
    languages: Vec<MnemonicLanguage>,
    passphrase: bool,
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
    lock_path: PathBuf,
    lock: Option<ConsoleLock>,
    checks: Option<Checks>,
    speed: Option<Speed>,
}

const CANCEL: &str = "cancelled";
/// The fewest characters of a new keystore password or LUKS passphrase, control codes not counted: the keystore
/// drops them.
const MIN_PASSWORD: usize = 12;

/// How long all words of a new mnemonic show.
const ALL_WORDS: std::time::Duration = std::time::Duration::from_secs(5);
/// Recover cannot know which leaves the keys used: that is only in the old KEYSTORE USB's files or their backup.
const RECOVER_WARNING: &str = "\
WARNING: a recovered key does not know which leaves it has used. Its new
signing_protection file in validator_keys lists only the registrations that
are on the earlier PUBLIC USB, or the leaves that a backup stick has. If a key
signed anything else, copy your latest
old file over the new one before the key signs again. Keep the name of the new
file: its number is that of the new keystore. Never leave two files for one
key. Signing two messages at one leaf can let others forge signatures.";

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
        self.say(&format!("==== pqkeygen offline keygen station ==== {title}\n"));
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
                    self.say(closed.as_str());
                    self.ask("[Enter] back to the menu: ")?;
                }
            }
        }
    }

    /// Screen 1. Blocks on a network interface or swap: then only power off is offered.
    fn self_check(&mut self) -> Result<Next, String> {
        loop {
            self.screen("self-check");
            self.say("Checking (the ISO hash reads the whole boot medium)...");
            let mut c = self.host.checks();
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
                }
                Err(e) => self.say(&format!("ISO sha256     not computed: {e}")),
            }
            if let (Err(_), Some(h)) = (&c.iso, self.iso_hash()) {
                self.say("               The ISO stick is out, so this check could not read it again. Earlier it had:");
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
            if self.gpus.is_empty() {
                self.say("GPU            none found: keys are built on the CPU (full keys take days)");
            } else {
                self.say(&format!("GPU            {} (keys are built on {})", self.gpus.join("; "), self.spec_name()));
            }
            self.say(&format!(
                "ECC memory     {}",
                match c.ecc.status {
                    ecc::Status::Present => format!(
                        "present ({} corrected, {} uncorrected errors since boot)",
                        c.ecc.corrected.map_or("?".into(), |n| n.to_string()),
                        c.ecc.uncorrected.map_or("?".into(), |n| n.to_string())
                    ),
                    ecc::Status::Unknown => "not shown (EDAC). Passes default to 2; 3 are suggested".into(),
                }
            ));
            self.say(&format!("RAM            {}", human_bytes(c.ram_bytes)));
            self.say("");
            self.checks = Some(c);
            if !blocked.is_empty() {
                self.say(&format!("This machine cannot build keys: {}.", blocked.join(", ")));
                self.ask("[Enter] power off: ")?;
                return Ok(Next::PowerOff);
            }
            match self.ask("[Enter] continue   [p] power off   [r] check again: ")?.as_str() {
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
        match self.spec.device {
            Some(d) => format!("{}:{d}", self.spec.kind.name()),
            None => self.spec.kind.name().into(),
        }
    }

    fn menu(&mut self) -> Result<Next, String> {
        self.screen("menu");
        self.say("1  create new keys (new mnemonic)");
        self.say("2  create keys from my mnemonic");
        self.say("3  recover: rebuild keys from my mnemonic and compare them with an earlier PUBLIC USB");
        self.say("4  check a key USB");
        self.say("5  resume a run that was cut off (power loss)");
        self.say("6  register keys (EIP-8483)");
        self.say("7  make a backup of a KEYSTORE USB, or update one");
        self.say("8  restore a KEYSTORE USB from a backup stick");
        self.say("p  power off\n");
        match self.ask("Choice: ")?.as_str() {
            "1" => self.create(Mode::New),
            "2" => self.create(Mode::Mnemonic),
            "3" => self.recover(),
            "4" => self.check_usb(),
            "5" => self.resume(),
            "6" => self.register_menu(),
            "7" => self.backup_menu(),
            "8" => self.restore(),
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
            let a = self.ask(&format!("{prompt}{shown}: "))?;
            if a.is_empty()
                && let Some(d) = default
            {
                return Ok(d);
            }
            if a == "m" {
                return Err(CANCEL.into());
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
        self.say("Measuring the build speed of this machine...");
        let mut backend = pqkeygen_backend::open(self.spec, 0).map_err(|e| e.to_string())?;
        let info = backend.info();
        let gpu = info.device_kind != DeviceKind::Cpu;
        let vrf_on_device = keygen::vrf_on_backend(VrfChoice::Auto, &info).map_err(|e| e.to_string())?;
        let time = |f: &mut dyn FnMut() -> Result<(), String>| -> Result<f64, String> {
            f()?; // the first call loads kernels and buffers
            let t = Instant::now();
            f()?;
            Ok(t.elapsed().as_secs_f64())
        };
        let xjob = XmssJob::new(&[7; 32], if gpu { 22 } else { 16 }).expect("b in range");
        let xn = if gpu { backend.preferred_xmss_nodes().min(xjob.nodes()) } else { 8 };
        let mut xout = vec![[0u8; 20]; xn as usize];
        let tx = time(&mut || backend.xmss_subtree_roots(&xjob, 0..xn, &mut xout).map_err(|e| e.to_string()))?;
        let vjob = VrfJob::new(&[7; 32], 0..=(1 << 20) - 1).expect("non-empty");
        let v0 = *vjob.nodes().start();
        let vn = 8u64;
        let mut vout = vec![[0u8; 40]; vn as usize];
        let tv = if vrf_on_device {
            time(&mut || backend.vrf_subtree_roots(&vjob, v0..v0 + vn, &mut vout).map_err(|e| e.to_string()))?
        } else {
            let mut cpu = Cpu::new(0);
            time(&mut || cpu.vrf_subtree_roots(&vjob, v0..v0 + vn, &mut vout).map_err(|e| e.to_string()))?
        };
        backend.wipe().map_err(|e| e.to_string())?;
        let s = Speed { xmss: tx / f64::from(xn), vrf: tv / vn as f64, vrf_parallel: gpu && !vrf_on_device };
        self.speed = Some(s);
        Ok(s)
    }

    /// Network, first index and count, with the values of the stick as suggestions. `None`: ask again.
    fn network_and_indices(&self, mode: Mode, brought: &Brought) -> Result<Option<Params>, String> {
        let mut nets = network::built_in();
        if let Some(n) = &brought.network
            && !n.is_built_in()
        {
            nets.push(n.clone());
        }
        let names: Vec<String> = nets.iter().enumerate().map(|(i, n)| format!("{} {}", i + 1, n.name)).collect();
        let suggested = brought.network.as_ref().map_or(560048, |n| n.chain_id);
        let default = nets.iter().position(|n| n.chain_id == suggested).expect("in the list") + 1;
        self.say(&format!("Network: {}", names.join(", ")));
        self.say("For another network, go back with m and bring its network.json on a stick.");
        let Some(network) = self.number("Network", default)?.checked_sub(1).and_then(|i| nets.get(i)).cloned() else {
            return Ok(None);
        };
        let refuse = |why: String| {
            self.say(&why);
            self.ask("[Enter] enter the values again: ").map(|_| None)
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
                if self.ask("Type yes to go on with your numbers: ")? != "yes" {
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
            let suggest = if self.ecc_present() { "" } else { " (no ECC memory shown: 3 suggested)" };
            p.passes = self.number(&format!("Passes, 1 to {}{suggest}", keygen::MAX_PASSES), p.passes.max(2))?;
            if !(1..=keygen::MAX_PASSES).contains(&p.passes) {
                continue;
            }
            if fixed.is_none() && p.network.chain_id != 1 {
                self.say("Key height: 32 is the full key. A smaller height (10 to 31) builds a pruned trial key to");
                self.say("rehearse the process on a testnet; trial keys may not be valid on mainnet.");
                p.b = self.number("Key height", 32u32)?;
                if !(pqkeygen_backend::MIN_B..=32).contains(&p.b) {
                    continue;
                }
            }
            if p.passes == 1 {
                let e = self.checks.as_ref().map(|c| c.ecc.clone()).unwrap_or_else(ecc::read);
                self.say(&format!("\n{}\n", output::single_pass_warning(&e)));
                if self.ask("Build with a single pass? Type yes to go on: ")? != "yes" {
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
                if p.b < 32 { " (TRIAL KEY, pruned)" } else { " (full key)" }
            ));
            self.say(&format!("Passes           {}", p.passes));
            self.say(&format!("Backend          {}", self.spec_name()));
            self.say(&format!(
                "Time estimate    {} a key, {} in all (rough)",
                hms(secs),
                hms(secs * p.accounts.len() as f64)
            ));
            match self.ask("\n[Enter] go on   [e] edit   [m] menu: ")?.as_str() {
                "e" => continue,
                "m" => return Err(CANCEL.into()),
                _ => return Ok(p),
            }
        }
    }

    /// The keystore password, twice; not `luks`, the passphrase of a KEYSTORE USB opened before. With `check`, once,
    /// and it must open that keystore.
    fn keystore_password(&self, check: Option<&FsPath>, luks: Option<&str>) -> Result<Zeroizing<String>, String> {
        loop {
            if let Some(ks) = check {
                let pw = self.hidden("Keystore password of this run: ")?;
                let json = std::fs::read_to_string(ks).map_err(|e| format!("{}: {e}", ks.display()))?;
                match Keystore::from_json(&json).and_then(|k| k.decrypt(&pw)) {
                    Ok(_) => return Ok(pw),
                    Err(_) => {
                        self.say("That password does not open the keystores of this run.");
                        continue;
                    }
                }
            }
            self.say(
                "\nThe keystore password opens the key files. Your signer asks for it. It does not change the keys.",
            );
            let a = self.hidden("Keystore password: ")?;
            if a.chars().filter(|c| !c.is_control()).count() < MIN_PASSWORD {
                self.say(&format!("Too short: at least {MIN_PASSWORD} characters."));
                continue;
            }
            if luks.is_some_and(|l| encode_password(l) == encode_password(&a)) {
                self.say("This is the USB stick password. Choose another one.");
                continue;
            }
            let b = self.hidden("Again: ")?;
            if a != b {
                self.say("The two entries differ.");
                continue;
            }
            return Ok(a);
        }
    }

    /// Screen 5, new mnemonic: 24 English words shown one at a time, then all of them typed back. On request all words show
    /// for [`ALL_WORDS`].
    fn mnemonic_new(&self) -> Result<Secret, String> {
        let mut entropy = Zeroizing::new((self.entropy)()?);
        let phrase = derive::english_mnemonic(&entropy);
        *entropy = [0; 32];
        loop {
            for (i, word) in phrase.split(' ').enumerate() {
                self.screen("new mnemonic");
                self.say("Your new mnemonic, one word at a time. Write the 24 words on paper, in order.");
                self.say("Anyone who has them can rebuild your keys. Nobody else may see this screen.\n");
                self.shown(&Zeroizing::new(format!("Word {:>2} of 24: {word}   [Enter] it is written down: ", i + 1)))?;
            }
            loop {
                self.screen("new mnemonic");
                self.say("All 24 words are written down.");
                let a = self.ask("[a] show all words for 5 seconds   [Enter] go on and type them from your paper: ")?;
                if a != "a" {
                    break;
                }
                self.screen("new mnemonic");
                self.say(&words::grid(&phrase));
                self.term.pause(ALL_WORDS);
            }
            let help = "Type the words from your paper, one at a time. The first four letters are enough.\n\
                        [s] show the words again\n";
            if self.enter_words("new mnemonic", help, 24, Some(&phrase))?.is_some() {
                break;
            }
        }
        self.say("The mnemonic matches. It has no mnemonic passphrase (BIP-39): leave that empty in other tools.");
        let m = Mnemonic::parse(&phrase, Some(MnemonicLanguage::English)).map_err(|e| e.to_string())?;
        Ok(Secret { seed: m.to_seed(""), languages: vec![MnemonicLanguage::English], passphrase: false })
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
            for typed in line.split_whitespace() {
                let at = words.len();
                if typed == "s" && want.is_some() {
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
                        self.ask("[Enter]: ")?;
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
            self.say("Every word is in a word list, but one is wrong or two are swapped.");
            if self.ask("[Enter] compare them with your paper, one by one   [a] type all words again: ")? == "a" {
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
            self.say("Compare with your paper. [Enter] the word is right, or type the right word.\n");
            self.say(note);
            note = "";
            let prompt = Zeroizing::new(format!("Word {:>2} of {}: {}   ", i + 1, words.len(), words[i].as_str()));
            let others: Vec<_> = words.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, w)| w.clone()).collect();
            let lists = words::lists_with(&others);
            let typed = self.word(&prompt, &lists)?;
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
                        first four letters are enough.\n";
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
                if !self.ask("Right? [Y/n]: ")?.to_lowercase().starts_with('n') {
                    break Some(m);
                }
                self.compare_words(&mut words)?;
            };
            if let Some(m) = m {
                break m;
            }
        };
        let passphrase = if ask_passphrase {
            loop {
                self.say("\nMnemonic passphrase (BIP-39, the \"25th word\"): only if this mnemonic was made with one. It changes");
                self.say("the keys, and a wrong one gives no error. It is not the keystore or the USB stick password.");
                let a = self.hidden("Mnemonic passphrase, [Enter] for none: ")?;
                if a.is_empty() {
                    break a;
                }
                if self.hidden("Again: ")? == a {
                    break a;
                }
                self.say("The two entries differ.");
            }
        } else {
            Zeroizing::new(String::new())
        };
        Ok(Secret {
            seed: m.to_seed(&passphrase),
            languages: m.languages().to_vec(),
            passphrase: !passphrase.is_empty(),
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
            _ => format!("{what} USB"),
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
                if self.ask(&format!("No disk found. Insert the {usb}, wait a moment, then [Enter] ([m] menu): "))?
                    == "m"
                {
                    return Err(CANCEL.into());
                }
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
            let prompt = match default {
                Some(i) => format!("Disk number [{}] ([r] list again, [m] menu): ", i + 1),
                None => "Disk number ([r] list again, [m] menu): ".into(),
            };
            let a = self.ask(&prompt)?;
            let pick = match a.as_str() {
                "m" => return Err(CANCEL.into()),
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
        if !d.usb {
            self.say(&format!("WARNING: {} is not a USB disk. It may be a disk inside this computer.", d.name));
        }
        if self.ask("Type ERASE to go on: ")? != "ERASE" {
            return Err(CANCEL.into());
        }
        Ok(())
    }

    /// Screen 6, keystore USB: picked, erased, LUKS2 with a new passphrase other than the keystore password, mounted.
    /// `need` is the room for the run.
    fn new_keystore_usb(&self, keystore_password: &str, need: u64, brought: &Brought) -> Result<Opened, String> {
        self.screen("KEYSTORE USB");
        let before = self.disk_names();
        self.say("Insert the KEYSTORE USB stick. It will be erased and encrypted (LUKS2). It holds the keystores,");
        self.say("the checkpoints and the run record, so a run cut by a power loss can go on.");
        self.ask("[Enter] when it is in: ")?;
        let hide = |d: &Disk| {
            let list = brought.is_stick(d).then_some("the stick with the files from your online computer");
            never_erased(d).or(list)
        };
        let d = self.pick_disk("KEYSTORE", &hide, &before)?;
        if d.bytes < need {
            return Err(format!("{} has {}, but this run needs {}", d.name, human_bytes(d.bytes), human_bytes(need)));
        }
        let is_keystore_password = |p: &str| encode_password(p) == encode_password(keystore_password);
        self.format_luks(d, KEYSTORE_LABEL, &is_keystore_password, None)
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
            self.say("\nThe USB stick password (LUKS) opens this stick. Keep it apart from the stick. It must differ from the");
            self.say("keystore password. It does not change the keys.");
            let same = other.map_or(String::new(), |o| format!(", [Enter] for that of the {}", o.0));
            let a = self.hidden(&format!("USB stick password{same}: "))?;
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
            if self.hidden("Again: ")? == a {
                break a;
            }
            self.say("The two entries differ.");
        };
        self.still_there(&d)?;
        self.say("Erasing and encrypting (the key derivation takes a few seconds)...");
        let root = self.host.format_keystore(&d, label, &luks)?;
        let what = if label == BACKUP_LABEL { "Backup stick" } else { "KEYSTORE USB" };
        self.say(&format!("{what} ready: {} (LUKS2, label {label}).", d.name));
        Ok(Opened { disk: d, root, luks })
    }

    /// Asks for a KEYSTORE USB or a backup stick and opens it. `known` is a password to try before asking.
    fn open_luks(&self, want: Want, read_only: bool, known: Option<&str>) -> Result<Opened, String> {
        self.screen(if want == Want::Backup { "backup stick" } else { "KEYSTORE USB" });
        let before = self.disk_names();
        self.say(match want {
            Want::Keystore => "Insert the KEYSTORE USB stick.",
            Want::Backup => "Insert the backup stick.",
            Want::Either => "Insert the KEYSTORE USB stick, or a backup stick.",
        });
        self.ask("[Enter] when it is in: ")?;
        let hide = |d: &Disk| match (want, d.luks.as_deref()) {
            (Want::Keystore, Some(BACKUP_LABEL)) => Some("a backup stick. It never signs. Use 8 to restore it"),
            (Want::Backup, Some(KEYSTORE_LABEL)) => Some("a KEYSTORE USB, not a backup"),
            _ => None,
        };
        let d = self.pick_disk(if want == Want::Backup { "backup" } else { "KEYSTORE" }, &hide, &before)?;
        self.unlock(d, read_only, known)
    }

    fn unlock(&self, d: Disk, read_only: bool, known: Option<&str>) -> Result<Opened, String> {
        if d.luks.is_none() {
            return Err(format!("{} has no LUKS header: not a KEYSTORE USB or backup stick", d.name));
        }
        if let Some(p) = known
            && let Ok(root) = self.host.open_keystore(&d, p, read_only)
        {
            return Ok(Opened { disk: d, root, luks: Zeroizing::new(p.to_string()) });
        }
        for _ in 0..3 {
            let pass = self.hidden("USB stick password: ")?;
            match self.host.open_keystore(&d, &pass, read_only) {
                Ok(root) => return Ok(Opened { disk: d, root, luks: pass }),
                Err(e) => self.say(&format!("Cannot open it: {e}")),
            }
        }
        Err("three wrong passwords".into())
    }

    fn iso_hash(&self) -> Option<String> {
        self.checks.as_ref().and_then(|c| c.iso.as_ref().ok()).map(|i| i.0.clone())
    }

    fn state(&self, mode: Mode, p: &Params, secret: &Secret, brought: &Brought) -> State {
        State {
            version: 1,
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
            started_unix: now(),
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

    fn create(&mut self, mode: Mode) -> Result<Next, String> {
        let brought = self.bring()?;
        if mode == Mode::Mnemonic {
            self.screen("your mnemonic");
            if self.yes_or_no("Has this mnemonic made post-quantum keys before?")? {
                self.say("\nDo not make a key again that you have. Type a first index above every index you have used. If the");
                self.say("PUBLIC stick has the folders of those runs, the station compares them.");
                self.ask("[Enter] go on: ")?;
            }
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
        check_older(&brought.runs, p.network.chain_id, &p.accounts, &secret.seed[..])?;
        let n = p.accounts.len();
        let ks = self.new_keystore_usb(&password, keystore_need(p.b, n), &brought)?;
        let state = self.state(mode, &p, &secret, &brought);
        // Before the PUBLIC USB: a run that stops there can be resumed.
        state.save(&ks.root)?;
        let public = self.public_for_build(&ks.disk, &state, &secret, &brought)?;
        self.build(state, ks, Some(&public), &secret, &password)
    }

    /// The PUBLIC USB of a run, whose older folders have no key of this mnemonic at an index of this run.
    fn public_for_build(
        &self,
        ks_disk: &Disk,
        state: &State,
        secret: &Secret,
        brought: &Brought,
    ) -> Result<Public, String> {
        let older = |runs: &[stick::Run]| {
            let others = runs.iter().filter(|r| r.folder != state.folder());
            others.into_iter().try_for_each(|r| {
                check_older(std::slice::from_ref(r), state.chain_id, &state.accounts, &secret.seed[..])
            })
        };
        self.public_usb(ks_disk, state, public_need(state.b, state.accounts.len()), brought, &older)
    }

    fn recover(&mut self) -> Result<Next, String> {
        self.screen("recover");
        self.say(&format!("{RECOVER_WARNING}\n"));
        let before = self.disk_names();
        self.say("Insert the earlier PUBLIC USB, or a backup stick of the keys (it is only read).");
        self.ask("[Enter] when it is in: ")?;
        let d = self.pick_disk("earlier PUBLIC", &|_| None, &before)?;
        let earlier = if d.luks.as_deref() == Some(BACKUP_LABEL) {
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
        let expected: Vec<(u32, String)> = earlier.keys.iter().map(|m| (m.account, m.pubkey.clone())).collect();
        let accounts: Vec<u32> = expected.iter().map(|e| e.0).collect();
        self.say(&format!(
            "{} validators on {} (chain id {chain_id}), height {b}, indices {}",
            expected.len(),
            earlier.network.name,
            output::ranges(&accounts)
        ));
        let registrations: usize = earlier.registrations.iter().map(Vec::len).sum();
        self.say(&format!("{registrations} registrations of these keys. Their leaves are kept as used."));
        if !earlier.histories.is_empty() {
            self.say("The used leaves that the backup knows are kept too.");
        }
        self.ask("[Enter] go on: ")?;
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
                    "{path}: this mnemonic and passphrase do not give the key of the earlier PUBLIC USB ({}). Nothing \
                     was erased",
                    k.pubkey
                ));
            }
        }
        // The PUBLIC USB can still be in: it has a registration that the new stick needs, and is never erased here.
        let source = Brought::from_stick(&d);
        let need = keystore_need(b, p.accounts.len());
        let ks = self.new_keystore_usb(&password, need, &source)?;
        let state = State { expected, ..self.state(Mode::Recover, &p, &secret, &source) };
        // The leaves first: a resumed run has them.
        earlier.store(&ks.root, state.started_unix)?;
        state.save(&ks.root)?;
        self.build(state, ks, None, &secret, &password)
    }

    fn resume(&mut self) -> Result<Next, String> {
        let ks = self.open_luks(Want::Keystore, false, None)?;
        crate::register::may_sign(&ks.root)?;
        let manifest = read_manifest(&ks.root)?;
        let state = State::load(&ks.root)?.ok_or("no station run on this USB")?;
        if state.finished {
            return Err("the run on this USB has finished; use 4 (check a key USB)".into());
        }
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
        let existing = entries.iter().find_map(|e| e.keystore.as_ref()).map(|n| ks.root.join(KEYS_DIR).join(n));
        let password = self.keystore_password(existing.as_deref(), Some(&ks.luks))?;
        let pub_root = match state.mode {
            Mode::Recover => None,
            _ => Some(self.public_for_build(&ks.disk, &state, &secret, &Brought::default())?),
        };
        self.build(state, ks, pub_root.as_ref(), &secret, &password)
    }

    /// The last screen before the build: time, room on the sticks, and what the operator should have by now.
    fn ready(&self, state: &State, ks_root: &FsPath, public: Option<&Public>, secs: f64) -> Result<(), String> {
        let manifest = read_manifest(ks_root)?;
        let done = |&&a: &&u32| manifest.keys.iter().any(|k| k.chain_id == state.chain_id && k.account == a);
        let left = state.accounts.len() - state.accounts.iter().filter(done).count();
        self.screen("ready to build");
        self.say(&format!("Keys             {left} to build on {}", state.network));
        self.say(&format!("Time             about {} in all (rough)", hms(secs * left as f64)));
        let (free, need) = (self.host.free_bytes(ks_root)?, if left == 0 { 0 } else { keystore_need(state.b, left) });
        self.say(&format!("KEYSTORE USB     {} free, {} needed", human_bytes(free), human_bytes(need)));
        if free < need {
            return Err("the KEYSTORE USB has too little room for this run".into());
        }
        if let Some(p) = public {
            let need = public_need(state.b, state.accounts.len());
            let free = self.host.free_bytes(&p.root)?;
            self.say(&format!("PUBLIC USB       {} free, at most {} needed", human_bytes(free), human_bytes(need)));
        }
        self.say(
            "\nStore both passwords now, apart from the sticks: the keystore password and the USB stick password.",
        );
        self.say("Nobody can open the keys without them.");
        if self.ask("[Enter] start   [m] menu (5 goes on later): ")? == "m" {
            return Err(CANCEL.into());
        }
        Ok(())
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
        let speed = self.speed()?;
        self.ready(&state, ks_root, public, speed.key_secs(state.b, state.passes))?;
        let mounted = |host: &dyn Host| -> Result<(), String> {
            for dir in std::iter::once(ks_root).chain(public.map(|p| p.root.as_path())) {
                if !host.is_mounted(dir) {
                    return Err(format!("{} is not mounted any more; was a USB disk pulled?", dir.display()));
                }
            }
            Ok(())
        };
        mounted(self.host)?;
        self.screen("building");
        let out = ks_root.to_path_buf();
        let ckpt_dir = ks_root.join(CKPT_DIR);
        let key_file = ks_root.join(CKPT_KEY);
        let ckpt_key = if key_file.exists() { CkptKey::from_file(&key_file) } else { CkptKey::create_file(&key_file) }
            .map_err(|e| e.to_string())?;
        let backend: Box<dyn SubtreeBackend> = pqkeygen_backend::open(self.spec, 0).map_err(|e| e.to_string())?;
        self.say(&format!("Backend {}", backend.info()));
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
        let expected: BTreeMap<u32, String> = state.expected.iter().cloned().collect();
        let n = state.accounts.len();
        let progress = Progress::new(self.term, self.host, state.passes, speed.key_secs(state.b, state.passes), n);
        let mut built = 0;
        let mut pubkeys = Vec::new();
        let mut copied = Manifest::default();
        // Each key's empty EIP-8559 file goes next to its keystore. A run record of an older station on a chain that is
        // not built in has no genesis validators root.
        let gvr = state.net().ok().map(|n| n.genesis_validators_root);
        for (i, &a) in state.accounts.iter().enumerate() {
            let path = Path::validator(state.chain_id, a).map_err(|e| e.to_string())?;
            mounted(self.host)?;
            progress.start_key(i, &path.to_string());
            if output::before_build(&out, &path, false, gvr.as_ref(), None).map_err(|e| e.to_string())?.is_some() {
                self.say("   done in an earlier run, skipped");
                progress.key_done(true);
            } else {
                let account_seed = derive::account_seed(&secret.seed[..], &path).map_err(|e| e.to_string())?;
                let seeds = KeySeeds::from_account_seed(&account_seed);
                let spec = KeySpec { path, b: state.b };
                let ks =
                    |pk: &[u8; 40]| crate::make_keystore(&account_seed, password, pk, &path, Kdf::SCRYPT).map(Some);
                let say = |line: &str| progress.line(line);
                let store =
                    crate::Store { keystore: &ks, gvr: gvr.as_ref(), force: false, seed: Some(&secret.seed[..]) };
                crate::build_one(&mut c, &seeds, &spec, &store, &say)?;
                progress.key_done(false);
                built += 1;
            }
            let m = read_manifest(&out)?.get(&path).cloned().ok_or("the new key is not in the manifest")?;
            if let Some(want) = expected.get(&a) {
                if *want != m.pubkey {
                    return Err(format!(
                        "{path}: the rebuilt public key {} differs from the earlier one, {want}. Check the mnemonic \
                         and passphrase; the earlier keys do not come from them",
                        m.pubkey
                    ));
                }
                self.say("   matches the earlier public key");
            }
            if let Some(pr) = pub_root {
                copied.put(m.clone());
                copy_public(&out, pr, &m, &copied)?;
            }
            pubkeys.push((path, m.pubkey));
        }
        c.backend.wipe().map_err(|e| e.to_string())?;
        let bundle = match pub_root {
            Some(pr) => {
                let summary = self.summary_text(&state, &pubkeys);
                Some(write_sums(pr, &summary)?)
            }
            None => None,
        };
        state.finished = true;
        state.save(ks_root)?;
        let mismatches = progress.mismatches();
        let elapsed = progress.elapsed();
        drop(progress);
        let can_register = public.map(|_| self.can_register(&state));
        let answer =
            self.done(&state, &pubkeys, built, mismatches, elapsed, bundle.as_deref(), can_register.as_ref())?;
        if answer == "r"
            && let (Some(public), Some(Ok(()))) = (public, &can_register)
        {
            if state.validators.is_some() {
                return self.register_after_build(ks, public, &mut state, password);
            }
            // The list comes from another stick, which the station reads with the KEYSTORE USB closed.
            self.host.close_all()?;
            return self.register_menu();
        }
        self.end(ks, answer == "b")
    }

    /// After the last screen: a backup if the operator wants one, then the sticks are closed.
    fn end(&self, ks: Opened, backup: bool) -> Result<Next, String> {
        if backup {
            self.back_up(ks)?;
        } else {
            self.host.close_all()?;
        }
        self.say("All USB disks are closed. Remove them and store them apart.");
        match self.ask("[Enter] power off   [m] menu: ")?.as_str() {
            "m" => Ok(Next::Menu),
            _ => Ok(Next::PowerOff),
        }
    }

    fn summary_text(&self, state: &State, pubkeys: &[(Path, String)]) -> String {
        let mut s = String::new();
        s.push_str("pqkeygen offline keygen station: public bundle\n");
        s.push_str(&format!("tool          pqkeygen {}\n", env!("CARGO_PKG_VERSION")));
        let commit = self.checks.as_ref().map_or("unknown", |c| c.commit.as_str());
        s.push_str(&format!("commit        {commit}\n"));
        s.push_str(&format!("leanvm        {}\n", output::LEANVM_DESCRIBE));
        s.push_str(&format!("iso sha256    {}\n", state.iso_sha256.as_deref().unwrap_or("unknown")));
        s.push_str(&format!("network       {} (chain id {})\n", state.network, state.chain_id));
        s.push_str(&format!("key height    {}{}\n", state.b, if state.b < 32 { " (trial key, pruned)" } else { "" }));
        s.push_str(&format!("passes        {}\n", state.passes));
        s.push_str(&format!("mnemonic      {}\n", state.languages.join("|")));
        s.push_str("validators\n");
        for (p, k) in pubkeys {
            s.push_str(&format!("  {p}  {k}\n"));
        }
        s
    }

    /// Screen 7, the end. Returns the answer to the last question.
    #[allow(clippy::too_many_arguments)]
    fn done(
        &self,
        state: &State,
        pubkeys: &[(Path, String)],
        built: usize,
        mismatches: usize,
        elapsed: f64,
        bundle: Option<&str>,
        can_register: Option<&Result<(), String>>,
    ) -> Result<String, String> {
        self.screen("done");
        self.say(&format!(
            "DONE: {} validator keys on {} ({} built in this run, {} mismatches fixed, {}).",
            pubkeys.len(),
            state.network,
            built,
            mismatches,
            hms(elapsed)
        ));
        for (p, k) in pubkeys {
            self.say(&format!("  {p}  {}...{}", &k[..16], &k[k.len() - 8..]));
        }
        match bundle {
            Some(h) => {
                self.say(&format!("\nPublic bundle: the folder {} on the PUBLIC USB. The sha256 of", state.folder()));
                self.say("its SHA256SUMS, write it down:");
                self.say(&grouped(h));
            }
            None => {
                self.say("\nEvery rebuilt key matches the earlier one.");
                self.say(&format!("\n{RECOVER_WARNING}"));
            }
        }
        match can_register {
            Some(Ok(())) => {
                self.say("\nA backup is better after the registration, because registering uses a leaf of each key.");
                self.ask("[r] register these keys now   [b] make a backup   [Enter] eject the USB disks: ")
            }
            Some(Err(why)) => {
                self.say(&format!("\nRegistration: {why}."));
                self.ask("\n[b] make a backup   [Enter] eject the USB disks: ")
            }
            None => self.ask("\n[b] make a backup   [Enter] eject the USB disks: "),
        }
    }

    /// Menu 4: opens the KEYSTORE USB or a backup stick read-only and checks every key; then, if given, the PUBLIC USB.
    fn check_usb(&mut self) -> Result<Next, String> {
        let Opened { disk: ks_disk, root, .. } = self.open_luks(Want::Either, true, None)?;
        let is_backup = ks_disk.luks.as_deref() == Some(BACKUP_LABEL);
        let out = if is_backup { backup::folder(&root)? } else { root };
        if State::load(&out).is_ok_and(|s| s.is_some_and(|s| s.restoring)) {
            return Err("the restore of this stick was cut. Use 8 to do it again".into());
        }
        let manifest = read_manifest(&out)?;
        if manifest.keys.is_empty() {
            return Err("no keys on this USB".into());
        }
        let mut unfinished = false;
        if let Ok(Some(s)) = State::load(&out) {
            unfinished = !s.finished;
            self.say(&format!(
                "Run record: {} validators on {}, {}.",
                s.accounts.len(),
                s.network,
                if s.finished { "finished" } else { "NOT finished (use 5 to resume)" }
            ));
            if let Some(b) = &s.backup {
                self.say(&format!("This is {}. A backup has no caches.", backup::describe(b)));
            }
        }
        let state = State::load(&out)?;
        let with_keystore = manifest.keys.iter().any(|m| m.keystore.is_some());
        let password = if with_keystore { Some(self.hidden("Keystore password: ")?) } else { None };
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
        let what = if is_backup { "Backup stick" } else { "KEYSTORE USB" };
        self.say(&format!("\n{what}: {} keys, {} with problems.", manifest.keys.len(), bad));
        if !is_backup && self.ask("\nCompare with the PUBLIC USB too? [Enter] yes   [s] skip: ")? != "s" {
            let before = self.disk_names();
            self.say("Insert the PUBLIC USB (it is only read); leave the KEYSTORE USB in.");
            self.ask("[Enter] when it is in: ")?;
            let hide = |d: &Disk| (d.name == ks_disk.name).then_some("");
            let d = self.pick_disk("PUBLIC", &hide, &before)?;
            let root = self.host.open_public(&d, true)?;
            let own = state.as_ref().map(State::folder).ok_or("no run record on the KEYSTORE USB")?;
            // Recovered keys are in the folder of the run before, with other times in the file names.
            let has_all = |r: &stick::Run| {
                let keys = r.keys.as_deref().unwrap_or_default();
                manifest.keys.iter().all(|m| keys.iter().any(|k| k.pubkey == m.pubkey))
            };
            let runs = stick::read_runs(&root)?;
            // That folder has the registrations only, if there are any.
            let run = runs.iter().find(|r| r.folder == own && has_all(r)).or_else(|| runs.iter().rfind(|r| has_all(r)));
            let run = run.or_else(|| runs.iter().find(|r| r.folder == own));
            let run = run.ok_or_else(|| format!("the PUBLIC USB has no folder {own}, and none with all these keys"))?;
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
            for why in registration_problems(&out, &manifest, there).iter().filter(|w| w.starts_with("PUBLIC")) {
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
                            self.say(&format!("  FAIL  {}: a cache on the PUBLIC USB differs", m.path));
                        }
                    }
                    Some(_) => {
                        bad += 1;
                        self.say(&format!("  FAIL  {}: the public key differs", m.path));
                    }
                    None => {
                        bad += 1;
                        self.say(&format!("  FAIL  {}: missing on the PUBLIC USB", m.path));
                    }
                }
            }
        }
        self.host.close_all()?;
        let result = match (bad, unfinished) {
            (0, false) => "Check PASSED".to_string(),
            (0, true) => format!(
                "The {} keys that are there are right, but the run is NOT FINISHED (use 5 to resume)",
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
        check(match protection::read(&out.join(KEYS_DIR).join(name), gvr) {
            Ok(Some(h)) if !h.pubkeys().iter().any(|k| pqkeygen_core::hex::encode(k) == m.pubkey) => {
                Err(format!("{name} is of another key"))
            }
            Ok(_) => Ok(()), // a missing file is reported above
            Err(e) => Err(e.to_string()),
        });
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
        Ok(ks) => match (password.map(|p| ks.decrypt(p)), pqkeygen_core::hex::decode_array::<40>(&ks.pubkey)) {
            (None, Some(_)) => {}
            (Some(Ok(seed)), Some(pubkey)) => {
                let seeds = KeySeeds::from_account_seed(&seed);
                if caches {
                    check(output::load_key(out, m, &seeds, &pubkey).map(|_| ()).map_err(text));
                } else if XmssJob::new(&seeds.xmss, m.b).is_none_or(|j| !pubkey.starts_with(j.public_param())) {
                    check(Err("the keystore's seed is of another key".into()));
                }
            }
            _ => check(Err("the password does not open the keystore".into())),
        },
        Err(e) => check(Err(format!("keystore: {e}"))),
    }
    problems
}

/// Whether a PUBLIC USB can be completed by the run `state`: all its key files, if any, are the run's caches. The
/// manifest does not matter, since the run writes it again.
fn of_this_run(root: &FsPath, state: &State) -> Result<(), String> {
    output::check_layout(root).map_err(|e| e.to_string())?;
    let mut known = std::collections::BTreeSet::new();
    for &a in &state.accounts {
        let n = output::Names::new(&Path::validator(state.chain_id, a).map_err(|e| e.to_string())?, state.started_unix);
        known.extend([n.treecache(), n.vrfcache(), n.xmsscache()]);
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
    std::fs::create_dir_all(&dst).map_err(|e| format!("{}: {e}", dst.display()))?;
    for f in m.caches() {
        let s = src.join(&f.file);
        let bytes = std::fs::read(&s).map_err(|e| format!("{}: {e}", s.display()))?;
        write_synced(&dst.join(&f.file), &bytes)?;
    }
    output::check_caches(pub_root, m).map_err(|e| format!("PUBLIC USB: {e}"))?;
    let (tmp, file) = (pub_root.join(format!("{MANIFEST}.tmp")), pub_root.join(MANIFEST));
    write_synced(&tmp, manifest.to_json().as_bytes())?;
    std::fs::rename(&tmp, &file).map_err(|e| format!("{}: {e}", file.display()))?;
    File::open(pub_root).and_then(|d| d.sync_all()).map_err(|e| format!("{}: {e}", pub_root.display()))
}

/// A treecache has 80 MiB.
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
