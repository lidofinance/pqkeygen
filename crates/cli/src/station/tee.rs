//! Menu 9: keys from a rented machine (docs/tee.md). Two visits. In the first one the station checks the ticket of the
//! machine, derives the account seeds, locks them for that machine and keeps them on the KEYSTORE stick. In the second one
//! it checks every key that the machine made, stores it as a normal run does, and goes on to the registration.
//!
//! The PUBLIC stick comes from an online computer and can hold anything. What is on it chooses the question that comes
//! next. Only the ticket check, the MAC of each key and the secrets on the KEYSTORE stick decide what is right.

use std::cell::Cell;
use std::path::{Path as FsPath, PathBuf};

use pqkeygen_core::derive::{self, KeySeeds, MnemonicLanguage, Path};
use pqkeygen_core::json::printable;
use pqkeygen_core::keygen::{MAX_PASSES, Options};
use pqkeygen_core::keystore::Kdf;
use pqkeygen_core::network;
use pqkeygen_core::output::{self, KEYS_DIR, KeyEntry, Manifest};
use pqkeygen_tee::attest::{Machine, Refused, Release};
use pqkeygen_tee::finish::{Finish, Finished};
use pqkeygen_tee::machine::WAIT;
use pqkeygen_tee::seal::{self, Job, Secrets};
use pqkeygen_tee::store::{self, Hints, KeystoreStick, STICK_FOLDER, Store};
use pqkeygen_tee::ticket::{self, Ticket, short_id};
use pqkeygen_tee::{Error, result, vault};
use zeroize::Zeroizing;

use super::backup::{date, parse_date};
use super::host::{BACKUP_LABEL, Disk, KEYSTORE_LABEL, human_bytes};
use super::registration::{Brought, Public, check_exports, check_older, id, leaves_first, list_to_sign, never_erased};
use super::state::{Mode, State};
use super::stick::{self, Contents, LIST_FILE};
use super::{
    LATER, NEXT_REGISTER, Next, Opened, Params, Station, both_mounted, copy_public, header, keystore_need, not_menu,
    of_seed, of_this_run, public_manifest, read_manifest, write_sums, write_synced,
};
use crate::kill_point;
use crate::progress::{View, amount, hms};

const TITLE: &str = "keys from a rented machine";
/// Seconds for a full key with 2 passes on the machine: 13 minutes, measured on 2026-12-29.
const KEY_SECS: f64 = 792.0;
/// Seconds for the start of the machine and the way to the station and back.
const START_SECS: f64 = 3600.0;
/// The machine deletes itself after 3 days, and it can wait 6 hours of them for its secrets.
const WORK_SECS: f64 = 3.0 * 86400.0 - WAIT as f64;
/// Seconds that the station needs to check a full key and to store it. With 8 threads and a fast disk it took 14.4. A USB
/// stick is slower.
const CHECK_SECS: f64 = 20.0;

/// The secrets of the run are on the KEYSTORE stick.
const GO_ON: &str = "\
The run is on the KEYSTORE stick. To go on, insert the PUBLIC stick and the
KEYSTORE stick. Then pick 9 in the menu.";

/// The operator did not say what the online tool says about a note.
pub(super) const NOT_SETTLED: &str = "\
it is not clear whether a key of this run is wrong. Nothing was
changed. Do not register or import any key of this run until you know.";

/// The folder `pqkeygen-tee` on the PUBLIC stick.
struct Folder {
    root: PathBuf,
    /// A file could not be read, or was larger than it may be.
    unread: Cell<bool>,
}

impl Folder {
    fn new(top: &FsPath) -> Self {
        Self { root: top.join(STICK_FOLDER), unread: Cell::new(false) }
    }

    fn remove(&self, name: &str) -> Result<(), String> {
        let file = self.root.join(name);
        match std::fs::remove_file(&file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{}: {e}", file.display())),
            _ => Ok(()),
        }
    }

    fn remove_results(&self, indices: &[u32]) -> Result<(), String> {
        for &i in indices {
            // The record first: where it is, the other two files are too.
            for name in [store::record(i), store::nodes(i), store::vrf(i)] {
                self.remove(&name)?;
            }
        }
        Ok(())
    }

    /// The indices of the records in it, rising.
    fn results(&self) -> Vec<u32> {
        let files = std::fs::read_dir(self.root.join("results")).into_iter().flatten().flatten();
        let index =
            |n: String| n.strip_suffix(".json")?.parse::<u32>().ok().filter(|i| store::record(*i).ends_with(&n));
        let mut v: Vec<u32> = files.filter_map(|f| index(f.file_name().into_string().ok()?)).collect();
        v.sort_unstable();
        v
    }
}

impl Store for Folder {
    fn put(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        let to = self.root.join(name);
        let tmp = self.root.join(format!("{name}.tmp"));
        let dir = to.parent().expect("in the folder");
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        write_synced(&tmp, bytes)?;
        std::fs::rename(&tmp, &to).map_err(|e| format!("{}: {e}", to.display()))?;
        output::sync_dir(dir).map_err(|e| e.to_string())
    }

    fn get(&self, name: &str, max: usize) -> Result<Option<Vec<u8>>, String> {
        let file = self.root.join(name);
        if file.symlink_metadata().is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
            return Ok(None);
        }
        let read = output::read_untrusted(&file, max as u64);
        read.map(Some).map_err(|e| {
            self.unread.set(true);
            e.to_string()
        })
    }
}

/// What the PUBLIC stick has for menu 9. Nothing of it is checked yet.
struct OnStick {
    disk: Disk,
    ticket: Option<Result<Ticket, String>>,
    /// The machine and the keys of `sealed.json`.
    sealed: Option<(String, Job)>,
    results: Vec<u32>,
    /// The note that a node of a key of this run is wrong.
    wrong: Option<Result<Vec<u8>, String>>,
    hints: Hints,
    /// The files in the top folder.
    contents: Result<Contents, String>,
    /// The folders of finished keys.
    folders: Vec<String>,
}

impl OnStick {
    /// The time of the run that this stick is about.
    fn run_time(&self) -> Option<u64> {
        self.sealed.as_ref().map(|s| s.1.time).or(self.hints.keystore.as_ref().map(|k| k.made))
    }

    /// The ticket is of a machine that has no secrets yet.
    fn new_ticket(&self) -> bool {
        match (&self.ticket, &self.sealed) {
            (Some(Ok(t)), Some((machine, _))) => t.machine_id() != *machine,
            (t, _) => t.is_some(),
        }
    }

    /// Whether a run began that is not finished.
    fn unfinished(&self) -> bool {
        self.sealed.is_some() || !self.results.is_empty() || self.wrong.is_some() || self.hints.keystore.is_some()
    }

    /// The station has finished keys of this run already.
    fn started(&self) -> bool {
        self.run_time().is_some_and(|t| self.folders.iter().any(|f| f.ends_with(&format!("-{t}"))))
    }
}

/// `index 0-149`. A list with many gaps is shortened.
fn indices(v: &[u32]) -> String {
    let all = output::ranges(v);
    match v {
        [first, .., last] if all.len() > 40 => format!("index {first}-{last}, with gaps"),
        _ => format!("index {all}"),
    }
}

fn keys(n: usize) -> String {
    format!("{n} key{}", if n == 1 { "" } else { "s" })
}

/// Seconds that a machine works for a run.
fn work_secs(p: &Params) -> f64 {
    KEY_SECS * p.accounts.len() as f64 * f64::from(p.passes) / 2.0 / (1u64 << (32 - p.b)) as f64
}

/// Why a machine gets nothing: the line behind NO.
fn refusal(r: &Refused) -> String {
    let text = match r {
        Refused::Signature(_) => "Google did not sign this ticket. It is damaged or forged",
        Refused::Purpose(_) => "the ticket is not for pqkeygen-tee",
        Refused::Key => "the key in the ticket is not the key of this machine",
        Refused::Debug => "somebody can log in to this machine",
        Refused::System(_) => "it does not run the locked system of Google",
        Refused::Override(_) => "somebody changed how the program starts",
        Refused::Program(_) => {
            return format!("it does not run the program of this station's release, {}", env!("CARGO_PKG_VERSION"));
        }
        Refused::Memory(_) => "its memory is not locked (Intel TDX is missing)",
        // Google signed it, and it is still text from outside.
        Refused::MemoryOld(status) => {
            return format!("its Intel TDX is not up to date. Google says: {}", printable(status, 60));
        }
        Refused::GpuMode(m) if m == "DEVTOOLS" => {
            "its graphics card is in the mode for developers. That mode has no lock"
        }
        Refused::GpuMode(_) => "its graphics card is not locked (confidential mode is OFF)",
        Refused::Gpu(_) => "it says something about its graphics card that this station does not know",
        Refused::Driver(v) => return format!("its graphics driver {v} is too old. It has known holes"),
        Refused::Firmware(v) => return format!("its graphics card has firmware with known holes, {v}"),
        // They have screens of their own.
        Refused::NoRelease | Refused::Age { .. } => return r.to_string(),
    };
    text.into()
}

/// A sha256 in two rows behind a name.
fn hash_rows(name: &str, digest: &str) -> String {
    let h = digest.strip_prefix("sha256:").unwrap_or(digest);
    let rows = super::grouped(&printable(h, 64));
    format!("{name:<14}{}", rows.trim_start().replace("\n   ", &format!("\n{:14}", "")))
}

/// A long text in rows behind a name, which gets `width` columns.
fn rows(name: &str, width: usize, text: &str) -> String {
    let mut lines = vec![format!("{name:<width$}")];
    for word in text.split(' ') {
        // A word without a space can be longer than a row.
        for part in word.as_bytes().chunks(60).map(String::from_utf8_lossy) {
            match lines.last_mut() {
                Some(l) if l.len() + 1 + part.len() <= 79 => *l = format!("{l} {part}"),
                _ => lines.push(format!("{:width$} {part}", "")),
            }
        }
    }
    lines.join("\n")
}

/// How the station waits for the KEYSTORE stick of a run ends.
enum Run {
    Open(Opened),
    Lost,
}

/// What the checks of the finished keys gave.
struct Checked {
    bad: Vec<u32>,
    new: usize,
    secs: f64,
}

impl Station<'_> {
    pub(super) fn tee(&mut self) -> Result<Next, String> {
        self.rented.set(true);
        loop {
            let d = self.wait_public()?;
            let on = self.read_public(d)?;
            if !on.unfinished() {
                if on.ticket.is_none() {
                    self.screen(TITLE);
                    self.say("The PUBLIC stick has no ticket.\n");
                    self.say("  1  Take the PUBLIC stick back to your online computer.");
                    self.say("  2  Type pqkeygen-tee there and start a machine.");
                    self.say("  3  Come back with the ticket.\n");
                    self.ask_or_menu("[Enter] look again")?;
                    continue;
                }
                // The power can go before the PUBLIC stick has the note about the KEYSTORE stick.
                let keystore = self.host.disks().iter().any(|d| d.luks.as_deref() == Some(KEYSTORE_LABEL));
                if !keystore {
                    return self.start(on, None);
                }
                self.screen(TITLE);
                self.say("A KEYSTORE stick is in.\n");
                if !self.yes_or_no("Does it have a run of a rented machine that is not finished?")? {
                    return self.start(on, None);
                }
            } else if on.results.is_empty()
                && on.wrong.is_none()
                && !on.new_ticket()
                && !on.started()
                && on.sealed.is_some()
            {
                self.screen("go to your online computer");
                let (machine, job) = on.sealed.as_ref().expect("checked");
                self.say(&format!(
                    "The secrets of {} are on the PUBLIC stick, locked for machine {}.",
                    keys(job.indices.len()),
                    short_id(machine)
                ));
                self.say("The PUBLIC stick has no finished key yet.\n");
                self.say("  1  Put the PUBLIC stick in the online computer.");
                self.say("  2  Type pqkeygen-tee if it is not open. Wait until it says \"finished\".");
                self.say("  3  Come back with both sticks.\n");
                return self.leave();
            }
            return self.go_on(on);
        }
    }

    /// The last question of a visit.
    fn leave(&self) -> Result<Next, String> {
        match self.choose("[Enter] power off   [m] menu")? {
            "m" => Ok(Next::Menu),
            _ => Ok(Next::PowerOff),
        }
    }

    /// A question that ends by itself when a disk comes or goes: `None`. `disks` are those of the last look.
    fn ask_or_disk(&self, prompt: &str, disks: &[Disk]) -> Result<Option<&'static str>, String> {
        let keys = super::keys(prompt);
        loop {
            let a = self.term.line_or(&format!("{prompt}   [m] menu: "), &mut || self.host.disks() != disks);
            let Some(a) = a.map_err(|e| format!("terminal: {e}"))? else { return Ok(None) };
            let a = not_menu(a)?.trim().to_lowercase();
            if a.is_empty() {
                return Ok(Some(""));
            }
            if let Some(k) = keys.iter().find(|k| **k == a) {
                return Ok(Some(k));
            }
            self.say("That is not one of the keys in brackets.");
        }
    }

    /// The stick with the folder `pqkeygen-tee`, as soon as it is in. Every other stick is named.
    fn wait_public(&self) -> Result<Disk, String> {
        loop {
            self.host.close_all()?;
            let disks = self.host.disks();
            if let Some(d) = self.with_folder(&disks, None) {
                self.host.close_public()?;
                return Ok(d);
            }
            self.screen(TITLE);
            let other = |d: &Disk| d.usb && d.luks.is_none() && d.fs.as_ref().is_some_and(|f| f.kind.usable());
            if disks.iter().any(|d| d.luks.as_deref() == Some(KEYSTORE_LABEL)) {
                self.say("This is the KEYSTORE stick. Leave it in. Insert the PUBLIC stick too.\n");
            } else if disks.iter().any(other) {
                self.say("This stick has nothing from pqkeygen-tee. Take it out.");
                self.say("Insert the PUBLIC stick, the one that was in your online computer.");
                self.say("Do not start another machine.\n");
            } else {
                self.say("Insert the PUBLIC stick, the one from your online computer.\n");
            }
            self.ask_or_disk("Waiting for the PUBLIC stick", &disks)?;
        }
    }

    /// The first of `disks` that has the folder, still mounted read-only. With `want` it must be that stick.
    fn with_folder(&self, disks: &[Disk], want: Option<&Disk>) -> Option<Disk> {
        let usable = |d: &&Disk| d.fs.as_ref().is_some_and(|f| f.kind.usable());
        let right = |d: &&Disk| want.is_none_or(|w| id(w) == id(d));
        let has = |d: &&Disk| self.host.open_public(d, true).is_ok_and(|r| r.join(STICK_FOLDER).is_dir());
        let found = disks.iter().filter(usable).filter(right).find(has).cloned();
        if found.is_none() {
            let _ = self.host.close_public();
        }
        found
    }

    /// The PUBLIC stick again, to write to it. It may have been out in between.
    fn open_tee(&self, on: &OnStick) -> Result<PathBuf, String> {
        loop {
            self.host.close_public()?;
            let disks = self.host.disks();
            if let Some(d) = self.with_folder(&disks, Some(&on.disk)) {
                return self.host.open_public(&d, false);
            }
            self.screen(TITLE);
            self.say("The PUBLIC stick is out. Insert it again.\n");
            self.ask_or_disk("Waiting for the PUBLIC stick", &disks)?;
        }
    }

    fn read_public(&self, disk: Disk) -> Result<OnStick, String> {
        let root = self.host.open_public(&disk, true)?;
        let folder = Folder::new(&root);
        let ticket = match folder.get(store::TICKET, ticket::MAX_FILE) {
            Ok(None) => None,
            Ok(Some(b)) => Some(Ticket::parse(&b).map_err(|e| e.to_string())),
            Err(e) => Some(Err(e)),
        };
        let sealed = folder.get(store::SEALED, seal::MAX_FILE).ok().flatten().and_then(|b| seal::header(&b).ok());
        self.export_room.set(stick::MAX_EXPORTS);
        let mut contents = stick::read(&root, &self.export_room);
        if let Ok(c) = &mut contents {
            c.runs.retain(|r| r.folder != STICK_FOLDER);
        }
        // Also when a file in the top folder is wrong.
        let folders = stick::read_runs(&root).unwrap_or_default().into_iter().map(|r| r.folder).collect();
        let (results, hints) = (folder.results(), Hints::read(&folder));
        let wrong = folder.get(store::WRONG_NODE, result::MAX_WRONG_NODE).transpose();
        self.host.close_public()?;
        Ok(OnStick { disk, ticket, sealed, results, wrong, hints, contents, folders })
    }

    /// The machine of the ticket and the time when it stops waiting. If it gets nothing, the screen says why and what to
    /// do, and the visit ends.
    fn genuine(&self, on: &OnStick) -> Result<Result<(Machine, u64), Next>, String> {
        loop {
            let checked = match &on.ticket {
                Some(Ok(t)) => self.attestation.check(t, self.now()),
                Some(Err(e)) => Err(Refused::Signature(e.clone())),
                None => return Err("the PUBLIC stick has no ticket".into()),
            };
            let machine = match checked {
                Ok(m) => m,
                Err(Refused::Age { made, .. }) => {
                    self.screen(TITLE);
                    self.say("The ticket is too old, or the clock of this computer is wrong.\n");
                    self.say(&format!("The ticket is from   {}", date(made)));
                    self.say(&format!("This computer says   {}\n", date(self.now())));
                    self.say("A ticket is good for 24 hours.\n");
                    self.say("If the clock is right, take the PUBLIC stick back to your online computer.");
                    self.say("Start a new machine there.\n");
                    match self.ask_or_menu("[Enter] power off   [c] the clock is wrong")? {
                        "c" => self.set_clock()?,
                        _ => return Ok(Err(Next::PowerOff)),
                    }
                    continue;
                }
                Err(Refused::NoRelease) => {
                    self.screen(TITLE);
                    self.say("This station cannot check a rented machine. No machine image is published.\n");
                    self.choose("[Enter] menu")?;
                    return Ok(Err(Next::Menu));
                }
                Err(r) => return self.refused(&r).map(Err),
            };
            let made = machine.facts().made;
            // The machine can have a newer token than its start. A hint can only make the time shorter, and never refuses.
            let hint = on.hints.wait_until.filter(|t| (made..made + WAIT).contains(t));
            let until = hint.unwrap_or(made + WAIT);
            if self.now() <= until {
                return Ok(Ok((machine, until)));
            }
            self.screen(TITLE);
            self.say("THIS TICKET IS TOO OLD. The machine has probably switched itself off.\n");
            self.say(&format!("The machine waited until  {}", date(until)));
            self.say(&format!("This computer says        {}\n", date(self.now())));
            self.say("Do not make a mnemonic now.\n");
            self.say("  1  Take the PUBLIC stick back to your online computer.");
            self.say("  2  Type pqkeygen-tee there and start a new machine.");
            self.say("  3  Come back with the new ticket.\n");
            match self.ask_or_menu("[Enter] power off   [g] it still waits   [c] the clock is wrong")? {
                "c" => self.set_clock()?,
                "g" => return Ok(Ok((machine, until))),
                _ => return Ok(Err(Next::PowerOff)),
            }
        }
    }

    fn set_clock(&self) -> Result<(), String> {
        self.say("\nType the date and time in UTC, like 2026-12-29 14:49.");
        loop {
            if let Some(t) = parse_date(&self.value_or_menu("Date and time in UTC")?) {
                self.clock_shift.set(t as i64 - super::now() as i64);
                return Ok(());
            }
            self.say("That is not a date and a time.");
        }
    }

    fn refused(&self, r: &Refused) -> Result<Next, String> {
        loop {
            self.screen(TITLE);
            self.say("DO NOT USE THIS MACHINE. It got nothing from you.\n");
            self.say(&format!("{}\n", rows("  NO", 6, &refusal(r))));
            self.say("The machine still runs and costs money. Do this now:\n");
            self.say("  1  Go back to your online computer and type pqkeygen-tee.");
            self.say("  2  Press d, then type STOP. That deletes the machine.");
            let version = env!("CARGO_PKG_VERSION");
            if matches!(r, Refused::Program(_)) {
                self.say(&format!("  3  Type pqkeygen-tee --version. It must say {version}."));
                self.say("     If it does not, get the same release for both and start again.");
                self.say(&format!("  4  If both are {version}, do not try again."));
                self.say("     Report the screen behind [d].\n");
            } else {
                self.say("  3  Do not try again today. Report the screen behind [d].\n");
            }
            if self.choose("[d] details   [m] menu")? == "m" {
                return Ok(Next::Menu);
            }
            self.screen("what the machine proved");
            self.say(&format!("Station       pqkeygen {version}"));
            match r {
                Refused::Program(p) => {
                    self.say(&hash_rows("It runs", p));
                    Release::this().image_digests.iter().for_each(|d| self.say(&hash_rows("It should", d)));
                }
                r => self.say(&rows("Reason", 13, &r.to_string())),
            }
            self.choose("\n[Enter] back")?;
        }
    }

    fn details_of(&self, m: &Machine) -> Result<(), String> {
        let f = m.facts();
        self.screen("what the machine proved");
        self.say("  OK   Google vouches for it. The station checked the signature");
        self.say("  OK   it runs the program of this release, and nobody can log in");
        self.say("  OK   its memory is locked, also for Google's staff (Intel TDX)");
        self.say("  OK   its graphics card is locked (confidential mode)");
        self.say("  OK   only this machine can open what the station gives it");
        self.say("  OK   the ticket is not older than 24 hours\n");
        self.say(&format!("Machine       {}, in {}", short_id(m.id()), f.zone));
        self.say(&format!("Project       {}", f.project));
        self.say(&format!("Ticket made   {}", date(f.made)));
        self.say(&hash_rows("Program", &f.program));
        self.say(&format!("System        Confidential Space {}", f.system));
        self.say(&format!("Card          {}, driver {}, firmware {}\n", f.gpu, f.driver, f.firmware));
        self.say("What this does not show: that Intel, NVIDIA and Google made no mistake, and that");
        self.say("nobody opened the machine in the data centre.\n");
        self.choose("[Enter] back").map(|_| ())
    }

    /// `about 5 hours`, or the most it can be if the clock is behind the ticket.
    fn time_left(&self, until: u64) -> String {
        match until.saturating_sub(self.now()) {
            // The operator knows better than the ticket.
            0 => "an unknown time".into(),
            s if s >= WAIT => "at most 6 hours".into(),
            s => format!("about {}", amount(s as f64)),
        }
    }

    fn say_keys(&self, p: &Params) {
        self.say(&format!("Network          {} (chain id {})", p.network.name, p.network.chain_id));
        self.say(&format!("Validators       {} ({})", p.accounts.len(), indices(&p.accounts)));
        if let Some(l) = &p.list {
            self.say(&format!("List code        {}. Compare it with that of validators-file", l.code()));
        }
        if (p.b, p.passes) != (32, 2) {
            let height = if p.b < 32 {
                format!("TRIAL KEYS of height {}, for development networks", p.b)
            } else {
                "full keys".into()
            };
            self.say(&format!("Keys             {height}, {} passes", p.passes));
        }
        self.say(&format!("Building time    about {}", amount(START_SECS + work_secs(p))));
    }

    /// The keys that the file on the stick names, if it has their indices.
    fn keys_of_file(&self, brought: &Brought) -> Result<Option<Params>, String> {
        let (Some((_, f)), Some(n)) = (&brought.file, &brought.network) else { return Ok(None) };
        if !f.has_index() {
            return Ok(None);
        }
        let list = f.list(n, None)?;
        Ok(Some(Params { network: n.clone(), accounts: list.indices(), b: 32, passes: 2, list: Some(list) }))
    }

    /// Asks for the keys. With `all` also for the passes and the height.
    fn ask_keys(&self, mode: Mode, brought: &Brought, all: bool) -> Result<Params, String> {
        loop {
            self.screen("the keys");
            let mut nets = network::built_in();
            nets.retain(|n| n.chain_id != 1);
            let other = "For another network, put its network.json on the PUBLIC stick and start again.";
            let Some(mut p) = self.network_of(nets, other, mode, brought)? else { continue };
            if all {
                p.passes = self.number(&format!("Passes, 2 to {MAX_PASSES}"), 2)?;
                let Some(b) = self.key_height()? else { continue };
                p.b = b;
                if !(2..=MAX_PASSES).contains(&p.passes) {
                    continue;
                }
            }
            return Ok(p);
        }
    }

    /// Why one machine cannot make these keys.
    fn too_many(&self, p: &Params) -> Option<String> {
        let n = p.accounts.len();
        let most = ((WORK_SECS / work_secs(p) * n as f64) as usize).min(pqkeygen_core::seeds::MAX_KEYS);
        (n > most).then(|| {
            format!("{n} keys are too many for one machine. It works for 3 days at most.\nTake {most} keys or fewer.")
        })
    }

    /// Why these keys cannot be made: too many, or of another height than those of the `lost` run, which the machine may have
    /// made already.
    fn not_these(&self, p: &Params, lost: Option<&Job>) -> Option<String> {
        let again = |job: &&Job| job.chain_id == p.network.chain_id && job.b != p.b;
        let both = |job: &Job| p.accounts.iter().copied().filter(|a| job.indices.contains(a)).collect::<Vec<_>>();
        let two = lost.filter(again).map(|job| (job.b, both(job))).filter(|(_, both)| !both.is_empty());
        let two = two.map(|(b, both)| {
            format!(
                "The run with the lost stick has keys of height {b} for {}.\nOne index must not have keys of two heights. \
                 Take height {b}, or other indices.",
                indices(&both)
            )
        });
        two.or_else(|| self.too_many(p))
    }

    /// The first visit. `lost` is the job of a run whose KEYSTORE stick is lost: the same keys once more.
    fn start(&mut self, mut on: OnStick, lost: Option<Job>) -> Result<Next, String> {
        let (machine, until) = match self.genuine(&on)? {
            Ok(m) => m,
            Err(next) => return Ok(next),
        };
        let contents = std::mem::replace(&mut on.contents, Ok(Contents::default()));
        let cannot = |e: String| format!("the station cannot use the files on the PUBLIC stick: {e}");
        let contents = contents.map_err(cannot)?;
        let not_used = contents.not_used();
        let brought = self.brought(&on.disk, contents).map_err(cannot)?;
        if brought.network.as_ref().is_some_and(|n| n.chain_id == 1) {
            return Err("the files on the PUBLIC stick are for mainnet. A rented machine makes keys for testnets and \
                        devnets only"
                .into());
        }
        let mut p = self.keys_of_file(&brought)?;
        if let (None, Some(job)) = (&p, &lost) {
            let network = brought.network.clone().or_else(|| network::by_chain_id(job.chain_id));
            let network = network.filter(|n| n.chain_id == job.chain_id);
            let of_job =
                |network| Params { network, accounts: job.indices.clone(), b: job.b, passes: job.passes, list: None };
            p = network.map(of_job);
        }
        if let (Some(p), Some(job)) = (&mut p, &lost) {
            // The file does not say how high the keys were.
            (p.b, p.passes) = (job.b, job.passes);
        }
        let mode = loop {
            self.screen(TITLE);
            self.say("THIS MACHINE IS GENUINE. It can make your keys. It never gets your mnemonic.\n");
            self.say(&format!("Machine          {}. It costs money while it runs", short_id(machine.id())));
            self.say(&format!("Time left        {} to be back at your online computer\n", self.time_left(until)));
            match (&p, &brought.file) {
                (Some(p), file) => {
                    match file {
                        Some((name, _)) if p.list.is_some() => {
                            self.say(&format!("Your keys, from {name} on the PUBLIC stick:\n"))
                        }
                        _ => self.say("Your keys:\n"),
                    }
                    self.say_keys(p);
                }
                (None, Some((name, f))) => {
                    self.say(&format!("{name} has {} validators without key indices.", f.count()));
                    self.say("The station asks for the first index.");
                }
                (None, None) => self.say("The PUBLIC stick has no validators.json. The station asks for the numbers."),
            }
            self.say("\nYou need now: an empty KEYSTORE stick, two new passwords, and paper.\n");
            let make = if lost.is_some() { "" } else { "[n] new mnemonic   " };
            let change = if p.is_some() { "   [e] change keys" } else { "" };
            match self.ask_or_menu(&format!("{make}[x] my mnemonic{change}   [d] details"))? {
                "d" => self.details_of(&machine)?,
                "e" => p = Some(self.ask_keys(Mode::Mnemonic, &brought, true)?),
                a => {
                    if let Some(why) = p.as_ref().and_then(|p| self.not_these(p, lost.as_ref())) {
                        self.note.set(why);
                        continue;
                    }
                    break if a == "n" { Mode::New } else { Mode::Mnemonic };
                }
            }
        };
        // A new mnemonic has no earlier leaves.
        if mode == Mode::Mnemonic {
            if !(brought.exports.is_empty() && brought.unread.is_empty() && not_used.is_empty()) {
                self.screen("files on the PUBLIC stick");
                self.say_files(&brought.exports, &brought.unread, &not_used);
                self.say("");
                if brought.unread.is_empty() {
                    self.ask_or_menu("[Enter] go on")?;
                } else {
                    self.say("The export of a signer lists leaves that a key has used. The station does not");
                    self.say("know the leaves in a file that it cannot read. Copy such a file again.\n");
                    if !self.yes_or_no("Go on without these files?")? {
                        self.host.close_all()?;
                        return Ok(Next::Menu);
                    }
                }
            }
            if lost.is_none() {
                self.made_before()?;
            }
        }
        let p = match p {
            Some(p) => p,
            None => {
                let mut all = false;
                loop {
                    let p = self.ask_keys(mode, &brought, all)?;
                    self.screen("the keys");
                    self.say_keys(&p);
                    all = true;
                    if let Some(why) = self.not_these(&p, lost.as_ref()) {
                        self.say(&format!("\n{why}"));
                        self.ask_or_menu("[Enter] change it")?;
                    } else if self.ask_or_menu("\n[Enter] go on   [e] change it")?.is_empty() {
                        break p;
                    }
                }
            }
        };

        self.screen("passwords");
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
        let ks = self.new_keystore_stick(&password, keystore_need(p.b, p.accounts.len()), &brought)?;
        self.say("\nLocking the secrets. This takes some seconds.");
        let state = self.state(mode, &p, &secret, &brought);
        let job = Job {
            chain_id: state.chain_id,
            b: state.b,
            passes: state.passes,
            time: state.started_unix,
            indices: state.accounts.clone(),
        };
        let mut seeds = Vec::with_capacity(job.indices.len());
        for &i in &job.indices {
            let path = Path::validator(job.chain_id, i).map_err(|e| e.to_string())?;
            seeds.push(derive::account_seed(&secret.seed[..], &path).map_err(|e| e.to_string())?);
        }
        let text = |e: Error| e.to_string();
        let secrets = Secrets::new(seeds).map_err(text)?;
        let locked = vault::lock(&password, &job, &secrets).map_err(text)?;
        if !secret.made_here {
            leaves_first(&ks.root, &state, &secret.seed[..], &brought.exports)?;
        }
        state.save(&ks.root)?;
        kill_point("tee run recorded");
        pqkeygen_core::ckpt::write_private(&ks.root.join(vault::NAME), locked.as_bytes()).map_err(|e| e.to_string())?;
        output::sync_dir(&ks.root).map_err(|e| e.to_string())?;
        self.on_stop.set(Some(GO_ON));
        kill_point("tee secrets kept");
        // The LUKS header is new, so the UUID is too. A mounted stick is not in the list.
        self.host.close_all()?;
        let uuid = self.host.disks().into_iter().find(|d| d.name == ks.disk.name).and_then(|d| d.uuid);
        self.send(&on, &machine, &job, &secrets, &job.indices, uuid)?;
        self.go_back(&state, job.indices.len(), until, None)
    }

    /// Seals the secrets of `indices` for `machine` and puts them on the PUBLIC stick. What was there for these keys goes.
    fn send(
        &self,
        on: &OnStick,
        machine: &Machine,
        job: &Job,
        secrets: &Secrets,
        indices: &[u32],
        uuid: Option<String>,
    ) -> Result<(), String> {
        let (part, some) = secrets.for_indices(job, indices).ok_or("an index is not in this run")?;
        let sealed = seal::seal(machine, &part, &some).map_err(|e| e.to_string())?;
        let folder = Folder::new(&self.open_tee(on)?);
        // With another run on the stick, all its results are of no use: nobody has their key any more.
        let same = on.run_time() == Some(job.time);
        folder.remove_results(if same { indices } else { &on.results })?;
        // One of this run has ended it before.
        folder.remove(store::WRONG_NODE)?;
        // Before the new note: with an old file beside it the sticks would seem to be of two runs.
        folder.remove(store::SEALED)?;
        let mut hints = Hints::read(&folder);
        hints.damaged.retain(|i| same && indices.contains(i));
        hints.keystore = uuid.map(|uuid| KeystoreStick { uuid, made: job.time });
        hints.write(&folder)?;
        kill_point("tee stick noted");
        folder.put(store::SEALED, sealed.as_bytes())?;
        kill_point("tee secrets sent");
        self.host.close_all()
    }

    /// The last screen of a visit after [`Station::send`]. `done` of all keys are finished already.
    fn go_back(&self, state: &State, sent: usize, until: u64, done: Option<usize>) -> Result<Next, String> {
        self.on_stop.set(None);
        // The note about the new stick was for the screen before.
        self.note.take();
        self.screen("go to your online computer");
        if let Some(done) = done.filter(|n| *n > 0) {
            self.say(&format!("{done} of {} keys are finished and good.", state.accounts.len()));
        }
        self.say(&format!("The secrets of {} are on the PUBLIC stick, locked for this machine.\n", keys(sent)));
        self.say(&format!("You have {}. The machine costs money while it waits.\n", self.time_left(until)));
        self.say("  1  Take out both sticks.");
        self.say("  2  Write down both passwords. Keep them apart from the sticks.");
        self.say("     Nobody can open the keys without them.");
        self.say("  3  Keep the KEYSTORE stick and the paper here. NEVER put the KEYSTORE");
        self.say("     stick in the online computer. It may offer to erase the stick.");
        self.say("  4  Put the PUBLIC stick in the online computer. Type pqkeygen-tee if it");
        self.say("     is not open. Wait until it says \"building\".");
        if state.validators.is_none() && self.can_register(state).is_ok() {
            self.say("  5  Put validators.json on the PUBLIC stick before you come back.");
            self.say("     You need it to register the keys.");
        }
        self.say("");
        self.leave()
    }

    /// An empty stick for the keys, as soon as it is in. A stick that was in before needs its number.
    fn new_keystore_stick(&self, password: &str, need: u64, brought: &Brought) -> Result<Opened, String> {
        let mut before = self.host.disks();
        let mut first = true;
        let mut pick = || loop {
            if first {
                self.screen("KEYSTORE stick");
                self.say("Insert the empty KEYSTORE stick. Leave the PUBLIC stick in.");
                self.say("The station erases the KEYSTORE stick and locks it with a password.\n");
            }
            first = false;
            let disks = self.host.disks();
            let new: Vec<&Disk> = disks
                .iter()
                .filter(|d| d.usb && !brought.is_stick(d))
                .filter(|d| !before.iter().any(|b| (&b.name, b.seq) == (&d.name, d.seq)))
                .collect();
            if let [d] = new[..] {
                // Its partitions can show a moment later.
                self.term.pause(std::time::Duration::from_secs(1));
                if !self.host.disks().contains(d) {
                    continue;
                }
                before = disks.clone();
                match never_erased(d) {
                    Some(why) => self.say(&format!("{} is {why}. Take another stick.", d.name)),
                    None => return Ok(d.clone()),
                }
            }
            let a = self.ask_or_disk("Waiting for the KEYSTORE stick   [Enter] it is in", &disks)?;
            if a.is_some() {
                let hide = |d: &Disk| never_erased(d).or(brought.is_stick(d).then_some(""));
                let names: Vec<String> = before.iter().map(|d| d.name.clone()).collect();
                return self.pick_disk("KEYSTORE", &hide, &names);
            }
            before.retain(|b| self.host.disks().iter().any(|d| (&b.name, b.seq) == (&d.name, d.seq)));
        };
        self.format_new_keystore(password, need, &mut pick)
    }

    /// The KEYSTORE stick of the run that the PUBLIC stick is about, open. `text` says what for, `insert` what to do.
    fn run_stick(&self, on: &OnStick, text: &str, insert: &str) -> Result<Run, String> {
        let mut wrong: Vec<Disk> = Vec::new();
        let hint = on.hints.keystore.as_ref();
        loop {
            self.host.close_all()?;
            let disks = self.host.disks();
            let labelled = |l: &str| disks.iter().filter(|d| d.luks.as_deref() == Some(l)).cloned().collect::<Vec<_>>();
            let sticks = labelled(KEYSTORE_LABEL);
            let hinted = |d: &&Disk| hint.is_none_or(|h| d.uuid.as_ref() == Some(&h.uuid));
            let mut take = sticks.iter().find(|d| hinted(d) && !wrong.contains(d)).cloned();
            if take.is_none() {
                self.screen("finish the keys");
                let mut prompt = "Waiting for the KEYSTORE stick   [l] I lost that stick";
                if !sticks.is_empty() {
                    self.say("This is not the KEYSTORE stick of this run. Nothing was changed on it.");
                    self.say("Take it out.");
                    if let Some(t) = on.run_time() {
                        self.say(&format!("Insert the one that you made here on {}.", date(t)));
                    }
                    self.say("");
                    // The note on the PUBLIC stick can be wrong.
                    if sticks.iter().any(|d| !wrong.contains(d)) {
                        prompt = "Waiting   [u] use this stick   [l] I lost the right stick";
                    }
                } else if !labelled(BACKUP_LABEL).is_empty() {
                    self.say("This is a backup stick. Take it out.\n");
                    self.say(&format!("{text}\n{insert}\n"));
                } else {
                    self.say(&format!("{text}\n{insert}\n"));
                }
                match self.ask_or_disk(prompt, &disks)? {
                    Some("l") => return Ok(Run::Lost),
                    Some("u") => take = sticks.iter().find(|d| !wrong.contains(d)).cloned(),
                    _ => continue,
                }
            } else {
                self.screen("finish the keys");
                self.say(text);
                self.say("The KEYSTORE stick is in. Leave both sticks in.");
            }
            let Some(d) = take else { continue };
            let ks = self.unlock(d.clone(), false, None)?;
            crate::register::may_sign(&ks.root)?;
            let kept = kept_job(&ks.root)?;
            let state = State::load(&ks.root)?;
            let time = on.run_time();
            match (&kept, &state) {
                (Some(job), Some(s)) if job.time == s.started_unix => {
                    let Some(other) = time.filter(|t| *t != job.time) else { return Ok(Run::Open(ks)) };
                    // A second start makes a new stick, and the older one is the lost one. A cut in that start leaves an
                    // older sealed file, never a newer one.
                    if on.sealed.as_ref().is_some_and(|s| s.1.time > job.time) {
                        self.screen("finish the keys");
                        self.say("This KEYSTORE stick is older than the run on the PUBLIC stick.\n");
                        self.say(&format!("PUBLIC stick     a run from {}", date(other)));
                        self.say(&format!("KEYSTORE stick   a run from {}\n", date(job.time)));
                        self.say("Nothing was changed on it. Take it out.\n");
                        self.ask_or_menu("[Enter] another stick")?;
                        wrong.push(d);
                        continue;
                    }
                    // Anybody can change the files on the PUBLIC stick. The secrets here decide about the keys.
                    self.screen("finish the keys");
                    self.say("WARNING: the two sticks do not name the same run.\n");
                    self.say(&format!("PUBLIC stick     a run from {}", date(other)));
                    self.say(&format!("KEYSTORE stick   a run from {}, {}\n", date(job.time), indices(&job.indices)));
                    self.say("Go on only with the KEYSTORE stick that you made last. The station deletes keys");
                    self.say("on the PUBLIC stick that do not fit it.\n");
                    if self.confirmed("Type yes to go on, or [Enter] for another stick", "yes")? {
                        return Ok(Run::Open(ks));
                    }
                }
                // The secrets go when the last key is finished.
                (None, Some(s)) if s.finished && time == Some(s.started_unix) => return Ok(Run::Open(ks)),
                (None, Some(s)) if s.finished => {
                    return Err("the keys on this KEYSTORE stick are finished. Use 6 to register them".into());
                }
                _ => {}
            }
            if kept.is_none() && state.is_some_and(|s| !s.finished) {
                return Err("this KEYSTORE stick has no secrets for a rented machine. Take another stick, and start \
                            again with your mnemonic"
                    .into());
            }
            wrong.push(d);
        }
    }

    /// The text above the wait for the KEYSTORE stick, and how it goes in.
    fn about_run(&self, on: &OnStick) -> (String, &'static str) {
        const INSERT: &str = "Insert the KEYSTORE stick of this run. Leave the PUBLIC stick in.";
        let made = on.results.len();
        let Some((_, job)) = &on.sealed else {
            let made = if made == 0 {
                "The PUBLIC stick has no key yet.\n".into()
            } else {
                format!("The PUBLIC stick has {}.\n", keys(made))
            };
            return (made, INSERT);
        };
        let all = job.indices.len();
        if on.new_ticket() && on.results.len() < all {
            let name = network::by_chain_id(job.chain_id).map_or(format!("chain id {}", job.chain_id), |n| n.name);
            let secs = CHECK_SECS * made as f64 / (1u64 << (32 - job.b)) as f64;
            let first = match made {
                0 => String::new(),
                _ => format!("  -  checks and finishes the {}, in about {}\n", keys(made), amount(secs.max(60.0))),
            };
            let text = format!(
                "The PUBLIC stick has a run that is not finished:\n\n  {name}, {}, from {}. {made} of {all} are made.\n\n\
                 It also has the ticket of a new machine. Do not make a new mnemonic.\n\
                 The secrets are on your KEYSTORE stick. The station\n\n{first}  -  locks the secrets of the other {} for the new \
                 machine\n",
                indices(&job.indices),
                date(job.time),
                keys(all - made)
            );
            return (text, "Insert the KEYSTORE stick of that run. The station does not erase it.");
        }
        (format!("The PUBLIC stick has {made} of {}.\n", keys(all)), INSERT)
    }

    /// The second visit, and every one after a machine that was lost.
    fn go_on(&mut self, on: OnStick) -> Result<Next, String> {
        let (text, insert) = self.about_run(&on);
        let ks = match self.run_stick(&on, &text, insert)? {
            Run::Open(ks) => ks,
            Run::Lost => return self.lost(on),
        };
        self.on_stop.set(Some(GO_ON));
        let mut state = State::load(&ks.root)?.expect("run_stick read it");
        let file = ks.root.join(vault::NAME);
        let Some(_) = kept_job(&ks.root)? else {
            // The power went after the last key.
            self.settle_note(&ks.root, &on, &state, None)?;
            let manifest = read_manifest(&ks.root)?;
            let keystore =
                manifest.keys.iter().find_map(|k| k.keystore.as_ref()).ok_or("no finished keys on this stick")?;
            let password = self.keystore_password(Some(&ks.root.join(KEYS_DIR).join(keystore)), None)?;
            let public = self.public_folder(&on, &state)?;
            return self.all_done(on, ks, public, state, &password, Checked { bad: vec![], new: 0, secs: 0.0 }, false);
        };
        let bytes = output::read_at_most(&file, vault::MAX_FILE as u64).map_err(|e| e.to_string())?;
        let (job, secrets, password) = self.open_secrets(&bytes)?;
        self.settle_note(&ks.root, &on, &state, Some(&secrets))?;
        let public = self.public_folder(&on, &state)?;
        let seeds = |path: &Path| {
            let at = job.indices.iter().position(|i| *i == path.account).ok_or("an index is not in this run")?;
            Ok(KeySeeds::from_account_seed(&secrets.seeds[at]))
        };
        // A text about a stop needs the rows of the passwords.
        self.screen("finish the keys");
        if let Err(e) = self.check_other_runs(&ks.root, &state, &public.root, &seeds) {
            // It can take every key out of the run.
            if State::load(&ks.root)?.is_none() {
                std::fs::remove_file(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            }
            return Err(e);
        }
        let before = finished(&state, &read_manifest(&ks.root)?).len();
        let checked = match self.finish_keys(&ks.root, &public, &on, &state, &job, &secrets, &password)? {
            Ok(checked) => checked,
            Err(end) => {
                self.screen("stopped");
                return Err(end);
            }
        };
        let done = finished(&state, &read_manifest(&ks.root)?);
        let missing: Vec<u32> = state.accounts.iter().copied().filter(|a| !done.contains(a)).collect();
        if missing.is_empty() {
            return self.all_done(on, ks, public, state, &password, checked, before == 0);
        }
        let folder = Folder::new(&public.root);
        let hints = Hints { damaged: checked.bad.clone(), ..Hints::read(&folder) };
        hints.write(&folder)?;
        if on.new_ticket() {
            let (machine, until) = match self.genuine(&on)? {
                Ok(m) => m,
                Err(next) => {
                    self.host.close_all()?;
                    return Ok(next);
                }
            };
            let uuid = ks.disk.uuid.clone();
            self.send(&on, &machine, &job, &secrets, &missing, uuid)?;
            return self.go_back(&state, missing.len(), until, Some(done.len()));
        }
        if let Some(next) = self.not_all(&state, done.len(), &checked.bad)? {
            self.on_stop.set(None);
            self.host.close_all()?;
            return Ok(next);
        }
        state = self.end_with(&ks.root, &state, &done)?;
        self.all_done(on, ks, public, state, &password, checked, before == 0)
    }

    /// A note on the PUBLIC stick that a node of a key of this run is wrong. With the right MAC it ends the run, and the error
    /// is the text for that. The online tool writes one without a MAC if that of the machine did not arrive: then only the end
    /// is offered. Everybody can write any other one, and the operator has to read what the online tool says. Nothing happens
    /// without an answer.
    fn settle_note(
        &self,
        ks_root: &FsPath,
        on: &OnStick,
        state: &State,
        secrets: Option<&Secrets>,
    ) -> Result<(), String> {
        let Some(note) = &on.wrong else { return Ok(()) };
        let note = note.as_deref().unwrap_or_default();
        if let Some(Ok(i)) = secrets.map(|s| result::check_wrong_node(&s.result_key, note)) {
            self.screen("stopped");
            return Err(self.wrong_node(ks_root, on, state, Some(i), ""));
        }
        // The online tool writes a note without a MAC only if the machine said that a key is wrong.
        let from_tool = result::is_unsigned(note);
        self.screen("is a key wrong?");
        if from_tool {
            self.say("pqkeygen-tee wrote a note on the PUBLIC stick: the machine found a wrong key.");
            self.say("Then every key of this run can be wrong.\n");
            self.say("Type END. The station ends the run, and nobody can use its keys after that. Then");
            self.say("start a new run with other sticks. You can use the same mnemonic.\n");
            self.say("If you press [Enter], nothing changes.\n");
        } else {
            self.say("The PUBLIC stick has a note that a key of this run is wrong. The station cannot");
            self.say("check who wrote it. The note alone is no reason for END.\n");
            self.say("Put the PUBLIC stick in your online computer and type pqkeygen-tee. Read the");
            self.say("first line of its screen.\n");
            self.say("  END    if it ends with \"this run has ended\". The station ends the run, and");
            self.say("         nobody can use its keys after that.");
            self.say("  GOOD   only if the screen says that the keys of this run are finished, or that");
            self.say("         the machine still builds them. The station deletes the note and goes");
            self.say("         on.\n");
            self.say("If you see something else, or do not know, press [Enter]. Nothing changes.\n");
        }
        loop {
            let words = if from_tool { "END or [Enter]" } else { "END, GOOD or [Enter]" };
            match &self.value_or_menu(words)?.to_uppercase()[..] {
                "END" => {
                    self.screen("stopped");
                    return Err(self.wrong_node(ks_root, on, state, result::wrong_node_index(note).ok(), ""));
                }
                "GOOD" if !from_tool => break,
                "" => {
                    self.screen("stopped");
                    return Err(NOT_SETTLED.into());
                }
                _ => {}
            }
        }
        Folder::new(&self.open_tee(on)?).remove(store::WRONG_NODE)
    }

    /// A node of the key `index` is wrong, or of one that nobody knows. Nobody can tell if the other keys of the run have wrong nodes too, which their
    /// samples missed, so the run ends as one with a finished GPU key does. Returns the text for that.
    fn wrong_node(&self, ks_root: &FsPath, on: &OnStick, state: &State, index: Option<u32>, detail: &str) -> String {
        let made: Vec<u32> = on.results.iter().copied().chain(index).collect();
        let which = index.map_or("a key of this run".into(), |i| format!("index {i}"));
        let text = self.fail_run(state, ks_root, &format!("a node of {which} is wrong"), detail, &made);
        // Without the mark the next visit needs them to read the note.
        if crate::register::may_sign(ks_root).is_err() {
            let _ = std::fs::remove_file(ks_root.join(vault::NAME));
        }
        text
    }

    /// The operator types the keystore password until it opens the secrets of the run.
    fn open_secrets(&self, bytes: &[u8]) -> Result<(Job, Secrets, Zeroizing<String>), String> {
        loop {
            let password = self.password_or_menu("Keystore password of this run")?;
            self.say("Opening the secrets. This takes some seconds.");
            match vault::open(&password, bytes) {
                Ok((job, secrets)) => return Ok((job, secrets, password)),
                Err(Error::Password) => self.say("That password does not open the secrets of this run."),
                Err(e) => return Err(e.to_string()),
            }
        }
    }

    /// The PUBLIC stick for writing, with the folder of the run.
    fn public_folder(&self, on: &OnStick, state: &State) -> Result<Public, String> {
        let root = self.open_tee(on)?;
        let dir = root.join(state.folder());
        if dir.exists() {
            of_this_run(&dir, state).map_err(|e| format!("the folder {} is not of this run: {e}", state.folder()))?;
        }
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        Ok(Public { root, dir })
    }

    /// Checks and stores every key that the stick has, and moves its caches into the folder of the run. A key that is not
    /// as the machine made it does not stop the others. A key that the machine made wrong ends the run: the inner `Err`
    /// is the text for that.
    #[allow(clippy::too_many_arguments)]
    fn finish_keys(
        &self,
        ks_root: &FsPath,
        public: &Public,
        on: &OnStick,
        state: &State,
        job: &Job,
        secrets: &Secrets,
        password: &str,
    ) -> Result<Result<Checked, String>, String> {
        let before = finished(state, &read_manifest(ks_root)?);
        let here: Vec<u32> = state.accounts.iter().copied().filter(|a| on.results.contains(a)).collect();
        let new = here.iter().filter(|a| !before.contains(a)).count();
        let (free, need) = (self.host.free_bytes(ks_root)?, if new == 0 { 0 } else { keystore_need(state.b, new) });
        if free < need {
            return Err(format!(
                "the KEYSTORE stick has {} free, but {} are needed",
                human_bytes(free),
                human_bytes(need)
            ));
        }
        let todo: Vec<u32> =
            state.accounts.iter().copied().filter(|a| before.contains(a) || here.contains(a)).collect();
        let mut checked = Checked { bad: vec![], new: 0, secs: 0.0 };
        if todo.is_empty() {
            return Ok(Ok(checked));
        }
        let languages: Vec<MnemonicLanguage> = state.languages.iter().filter_map(|l| l.parse().ok()).collect();
        let gvr = state.net()?.genesis_validators_root;
        let copies: Vec<_> =
            state.expected.iter().filter_map(|e| Some((e.account, e.second_copy_of.clone()?))).collect();
        let f = Finish {
            out: ks_root,
            job,
            secrets,
            gvr: &gvr,
            languages: &languages,
            keystore: &|seed, key, spec| crate::make_keystore(seed, password, key, spec, Kdf::SCRYPT).map(Some),
            second_copies: &copies,
            opts: &Options::default(),
            step: &kill_point,
        };
        self.screen("finishing");
        let head = vec![
            header("finishing"),
            String::new(),
            "Checks every key and writes the key files.".into(),
            String::new(),
        ];
        let view = View::new(self.live(head), Default::default(), state.passes, None, vec![false; todo.len()])
            .checks("After a power cut, pick 9 again.");
        let folder = Folder::new(&public.root);
        let mut copied = Manifest::default();
        let mut end = None;
        view.watch(|| -> Result<(), String> {
            for (n, &i) in todo.iter().enumerate() {
                both_mounted(self.host, ks_root, Some(public))?;
                view.start_key(n);
                folder.unread.set(false);
                let (entry, fresh) = match f.key(&folder, i) {
                    Ok(Finished::New(e)) => (e, true),
                    Ok(Finished::Already(e)) => (e, false),
                    Ok(Finished::Missing) => continue,
                    Err(Error::WrongNode(why)) => {
                        // The mark first. The note is for the online computer, and for the next visit if the mark failed.
                        let detail = format!("\nDetail: {}", printable(&why, 200));
                        end = Some(self.wrong_node(ks_root, on, state, Some(i), &detail));
                        kill_point("tee run ended");
                        let _ = folder.put(store::WRONG_NODE, result::wrong_node(&secrets.result_key, i).as_bytes());
                        return Ok(());
                    }
                    Err(e) => {
                        both_mounted(self.host, ks_root, Some(public))?;
                        if !matches!(e, Error::Changed(_) | Error::Format(..)) && !folder.unread.get() {
                            return Err(e.to_string());
                        }
                        checked.bad.push(i);
                        view.key_done(i, "DAMAGED");
                        continue;
                    }
                };
                kill_point("tee key stored");
                checked.new += usize::from(fresh);
                copied.put((*entry).clone());
                move_caches(ks_root, &public.dir, &folder, &entry, fresh, &copied)?;
                view.key_done(i, "OK");
            }
            Ok(())
        })?;
        checked.secs = view.elapsed();
        Ok(end.map_or(Ok(checked), Err))
    }

    /// Keys are missing and there is no new machine. `None` if the operator ends the run with the finished keys.
    fn not_all(&self, state: &State, done: usize, bad: &[u32]) -> Result<Option<Next>, String> {
        let all = state.accounts.len();
        loop {
            self.screen("some keys are missing");
            self.say(&format!("{done} of {all} keys are finished and good."));
            if !bad.is_empty() {
                self.say(&format!("{} on the PUBLIC stick: {}.", damaged(bad.len()), indices(bad)));
                self.say("The station did not use them.");
            }
            self.say("\n  1  Leave the KEYSTORE stick here. Put the PUBLIC stick in the online");
            self.say("     computer.");
            if bad.is_empty() {
                self.say("  2  Type pqkeygen-tee. Wait until it says \"finished\", or start a new machine");
                self.say("     there.");
            } else {
                self.say("  2  Type pqkeygen-tee. It copies the damaged files again.");
            }
            self.say("  3  Come back with the PUBLIC stick and pick 9.\n");
            if !bad.is_empty() {
                self.say("If the same keys are damaged again, start a new machine for them with");
                self.say("pqkeygen-tee.");
            }
            self.say("Do not delete anything.\n");
            self.term.pause(std::time::Duration::ZERO);
            let end = if done > 0 { format!("   [f] end the run with {}", keys(done)) } else { String::new() };
            match self.choose(&format!("[Enter] power off{end}   [m] menu"))? {
                "" => return Ok(Some(Next::PowerOff)),
                "m" => return Ok(Some(Next::Menu)),
                _ => {}
            }
            self.say(&format!("\nNot made: {}. The station deletes their secrets.", keys(all - done)));
            self.say("Type n if pqkeygen-tee says that a key of this run is wrong.");
            if self.yes_or_no("End the run?")? {
                return Ok(None);
            }
        }
    }

    /// The run `state` with only the keys that are finished.
    fn end_with(&self, ks_root: &FsPath, state: &State, done: &[u32]) -> Result<State, String> {
        let rest: Vec<u32> = state.accounts.iter().copied().filter(|a| !done.contains(a)).collect();
        self.leave_out(ks_root, state, &rest)?;
        self.on_stop.set(Some(GO_ON));
        State::load(ks_root)?.ok_or_else(|| "the run record is gone".into())
    }

    /// Every key of the run is finished: the list of files on the PUBLIC stick, the end of the secrets, and on to the
    /// registration. `new`: no key was finished before this visit.
    #[allow(clippy::too_many_arguments)]
    fn all_done(
        &mut self,
        mut on: OnStick,
        ks: Opened,
        public: Public,
        mut state: State,
        password: &str,
        checked: Checked,
        new: bool,
    ) -> Result<Next, String> {
        let manifest = read_manifest(&ks.root)?;
        let mut pubkeys = Vec::new();
        let mut copied = Manifest::default();
        for &a in &state.accounts {
            let path = Path::validator(state.chain_id, a).map_err(|e| e.to_string())?;
            let e = manifest.get(&path).ok_or("a key is not in the manifest")?;
            pubkeys.push((path, e.pubkey.clone()));
            copied.put(e.clone());
        }
        self.say("Making the list of files on the PUBLIC stick. This can take some minutes.");
        public_manifest(&public.dir, &copied)?;
        let bundle = write_sums(&public.dir, &self.summary_text(&state, &pubkeys, &copied))?;
        state.finished = true;
        state.save(&ks.root)?;
        kill_point("tee run finished");
        let file = ks.root.join(vault::NAME);
        if file.exists() {
            std::fs::remove_file(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            output::sync_dir(&ks.root).map_err(|e| e.to_string())?;
        }
        kill_point("tee secrets deleted");

        let mut contents = std::mem::replace(&mut on.contents, Ok(Contents::default()));
        if let Ok(c) = &mut contents
            && state.validators.is_some()
            && c.lists.first().is_some_and(|l| l.0 != LIST_FILE)
        {
            // The run has its list. No question about which file has another one.
            c.lists.clear();
        }
        let brought = contents.and_then(|c| self.brought(&on.disk, c));
        let list = brought.as_ref().is_ok_and(|b| b.file.is_some()) || list_to_sign(&state, &manifest)?.is_some();
        let eject = "[b] make a backup   [Enter] eject the sticks";
        let (text, question) = if self.can_register(&state).is_err() {
            let text = "Your network has no registration contract yet.\nWhen it has one, pick 6 in the menu.".into();
            (text, eject)
        } else if let Err(e) = &brought {
            (format!("The station cannot register now. A file on the PUBLIC stick is wrong:\n{e}."), eject)
        } else if !list {
            let text = "To register, put validators.json on the PUBLIC stick. Then pick 6 in the menu.";
            (text.into(), eject)
        } else {
            let text = "Make the backup after the registration. Registering uses a leaf of each key.";
            (text.into(), "[Enter] register these keys now   [b] make a backup   [e] eject the sticks")
        };
        let result = format!("{} finished in this visit, {}", checked.new, hms(checked.secs));
        self.on_stop.set(None);
        self.done(&state, &pubkeys, &result, &(0, vec![]), Some(&bundle));
        if let Ok(b) = brought.as_ref().map(|b| &b.unread).map_err(|_| ())
            && !b.is_empty()
        {
            self.say("");
            self.say_files(&[], b, &[]);
        }
        self.say(&format!("\n{text}"));
        let answer = self.choose(question)?;
        let folder = public.root.join(STICK_FOLDER);
        std::fs::remove_dir_all(&folder).map_err(|e| format!("{}: {e}", folder.display()))?;
        output::sync_dir(&public.root).map_err(|e| e.to_string())?;
        match (answer, brought) {
            ("", Ok(mut brought)) if question != eject => {
                // The keystores of a new mnemonic did not exist before this visit.
                if state.mode != Mode::New || !new {
                    self.ask_in_signer(&mut brought)?;
                }
                self.register_brought(ks, state, brought, Some((&public, password)))
            }
            (a, _) => {
                let next = if self.can_register(&state).is_ok() { NEXT_REGISTER } else { LATER };
                self.end(ks, a == "b", &state, next)
            }
        }
    }

    /// The KEYSTORE stick of the run is lost: the same keys once more, with the same mnemonic.
    fn lost(&mut self, on: OnStick) -> Result<Next, String> {
        self.screen("the KEYSTORE stick is lost");
        let job = on.sealed.as_ref().map(|s| s.1.clone());
        self.say("The list of the leaves that the keys have used is lost with the stick.\n");
        if self.yes_or_no("Did you register keys of this run, or give them to a signer?")? {
            self.say("\nDo not make these keys again. The new ones would not know the used leaves. Then");
            self.say("others can forge signatures.\n");
            self.say("  With a backup stick, pick 8 in the menu.");
            self.say("  Without one, pick 3 (recover). Give it every PUBLIC stick and the export of");
            self.say("  every signer that had the keys.\n");
            self.choose("[Enter] menu")?;
            self.host.close_all()?;
            return Ok(Next::Menu);
        }
        self.screen("the KEYSTORE stick is lost");
        self.say("Start again with the same mnemonic and an empty stick. The machine makes all");
        self.say("keys of the run again.\n");
        self.say("If you find the old KEYSTORE stick later, destroy it. Two sticks with the same");
        self.say("keys can use one leaf twice. Then others can forge signatures.\n");
        if !on.new_ticket() || job.is_none() {
            self.say("  1  Take the PUBLIC stick to your online computer.");
            self.say("  2  Type pqkeygen-tee there and start a new machine.");
            self.say("  3  Come back with the PUBLIC stick, an empty KEYSTORE stick and your mnemonic.\n");
            return self.leave();
        }
        self.ask_or_menu("[Enter] go on")?;
        self.start(on, job)
    }
}

/// The job of the secrets on a KEYSTORE stick, if there are any.
pub(super) fn kept_job(ks_root: &FsPath) -> Result<Option<Job>, String> {
    let file = ks_root.join(vault::NAME);
    if !file.exists() {
        return Ok(None);
    }
    let bytes = output::read_at_most(&file, vault::MAX_FILE as u64).map_err(|e| e.to_string())?;
    vault::job(&bytes).map(Some).map_err(|e| e.to_string())
}

/// The indices of the run whose keys are finished.
fn finished(state: &State, manifest: &Manifest) -> Vec<u32> {
    let has = |a: &u32| manifest.keys.iter().any(|k| (k.chain_id, k.role, k.account) == (state.chain_id, 0, *a));
    state.accounts.iter().copied().filter(has).collect()
}

fn damaged(n: usize) -> String {
    if n == 1 { "1 key is damaged".into() } else { format!("{n} keys are damaged") }
}

/// Moves the caches of a finished key from the results into the folder of the run, then deletes its record. After a cut it
/// goes on where it was. Caches that are missing or wrong come from the KEYSTORE stick.
fn move_caches(
    ks_root: &FsPath,
    dir: &FsPath,
    folder: &Folder,
    e: &KeyEntry,
    fresh: bool,
    copied: &Manifest,
) -> Result<(), String> {
    let to = dir.join(KEYS_DIR);
    std::fs::create_dir_all(&to).map_err(|e| format!("{}: {e}", to.display()))?;
    let mut moved = 0;
    for (from, file) in [(store::nodes(e.account), &e.xmss_cache.file), (store::vrf(e.account), &e.vrf_cache.file)] {
        let (from, to) = (folder.root.join(from), to.join(file));
        if from.exists() && !to.exists() {
            std::fs::rename(&from, &to).map_err(|e| format!("{}: {e}", to.display()))?;
            moved += 1;
            kill_point("tee cache moved");
        }
    }
    output::sync_dir(&to).map_err(|e| e.to_string())?;
    // The files of a fresh key were read from this stick just now, and their hashes are right.
    if (fresh && moved == 2) || output::check_caches(dir, e).is_ok() {
        public_manifest(dir, copied)?;
    } else {
        copy_public(ks_root, dir, e, copied)?;
    }
    folder.remove_results(&[e.account])?;
    kill_point("tee record deleted");
    Ok(())
}
