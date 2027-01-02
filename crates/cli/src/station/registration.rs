//! Registration on the station, and the USB sticks it works with: the one from an online computer and the PUBLIC USB.

use std::path::{Path as FsPath, PathBuf};

use pqkeygen_core::derive::{KeySeeds, Path};
use pqkeygen_core::json::printable;
use pqkeygen_core::network::{self, Network};
use pqkeygen_core::output::{self, KEYS_DIR, MANIFEST, Manifest};
use pqkeygen_core::protection::Interchange;
use pqkeygen_core::validators::{DEPOSIT_WARNING, File, List};
use pqkeygen_core::{hex, protection};

use super::host::{Disk, human_bytes};
use super::state::State;
use super::stick::{self, Contents, FOLDER, LIST_FILE, NETWORK_FILE, Run};
use super::{CANCEL, Next, Opened, Station, Want, grouped, of_this_run, read_manifest, write_synced};
use crate::kill_point;
use crate::register::{self, Job, Old, OldFile, REG_DIR};

/// What a stick from an online computer brought.
#[derive(Default)]
pub struct Brought {
    /// Volume serial number and size of the stick. A stick with the validators is never erased.
    pub stick: Option<(u32, u64)>,
    /// The network of `network.json` or of the validators.
    pub network: Option<Network>,
    pub file: Option<(String, File)>,
    pub exports: Vec<(String, Interchange)>,
    /// Files that could be exports and cannot be read, and why.
    pub unread: Vec<(String, String)>,
    pub runs: Vec<Run>,
    /// The operator says that a key is in a signer, so the exports have to be complete.
    pub in_signer: bool,
}

impl Brought {
    /// A stick that must not be erased.
    pub fn from_stick(d: &Disk) -> Self {
        Self { stick: id(d), ..Self::default() }
    }

    pub fn is_stick(&self, d: &Disk) -> bool {
        self.stick.is_some() && self.stick == id(d)
    }
}

/// The volume serial number and the size of a stick.
pub fn id(d: &Disk) -> Option<(u32, u64)> {
    d.fs.as_ref().map(|f| (f.serial, d.bytes))
}

/// Why `d` is not offered for erasing if the PUBLIC stick is `public`, as the station saw it before. The kernel gives the
/// name of a stick that was pulled to the next one, with another number, so the name alone says nothing. `still_in`: the
/// PUBLIC stick was not pulled, and no other disk can be it. Else it can be back under another name and number.
pub fn is_public(d: &Disk, public: &Disk, still_in: bool) -> Option<&'static str> {
    if d.name == public.name && (d.seq == public.seq || d.seq == 0 || public.seq == 0) {
        return Some("the PUBLIC stick");
    }
    let alike = d.bytes == public.bytes && id(d) == id(public) && (d.fs.is_some() || d.model == public.model);
    (!still_in && alike)
        .then_some("the PUBLIC stick, or one that looks the same. Take another stick, or type m and start again")
}

/// The PUBLIC USB: its mount point and the station's folder on it, the only place it writes to.
pub struct Public {
    pub root: PathBuf,
    pub dir: PathBuf,
}

/// Validators on one page of the list, at most.
const PAGE: usize = 20;
/// Rows of the screen that a page leaves to the lines around it: its header, the next question, and one that wraps.
const AROUND: usize = 5;
/// Bytes for one registration, with the older copies of the file that grow with it.
const REGISTRATION_BYTES: u64 = 64 << 10;

/// Splits `entries` into pages that fit on a screen of this size, since the console cannot scroll back. An entry with a
/// change takes several rows. A size of 0 is unknown: 25 rows of 80 columns.
fn pages(entries: Vec<String>, (rows, columns): (u16, u16)) -> Vec<Vec<String>> {
    let or = |n: u16, other: usize| if n == 0 { other } else { usize::from(n) };
    let (rows, columns) = (or(rows, 25), or(columns, 80));
    let mut pages: Vec<Vec<String>> = Vec::new();
    let mut used = 0;
    for e in entries {
        let need: usize = e.lines().map(|l| l.len().div_ceil(columns).max(1)).sum();
        match pages.last_mut() {
            Some(page) if page.len() < PAGE && used + need + AROUND <= rows => {
                used += need;
                page.push(e);
            }
            _ => {
                used = need;
                pages.push(vec![e]);
            }
        }
    }
    pages
}

/// Writes the registration files of the KEYSTORE USB to the station's folder on the PUBLIC USB, each under another name
/// first, and reads them back. A file that is there already and is the same stays.
pub fn copy_registrations(ks_root: &FsPath, dir: &FsPath) -> Result<(), String> {
    let dst = dir.join(REG_DIR);
    std::fs::create_dir_all(&dst).map_err(|e| format!("{}: {e}", dst.display()))?;
    for f in &Old::read(ks_root)?.files {
        let (to, tmp) = (dst.join(&f.name), dst.join(format!("{}.tmp", f.name)));
        let read = || output::read_untrusted(&to, f.bytes.len() as u64);
        if read().is_ok_and(|b| b == f.bytes) {
            continue;
        }
        write_synced(&tmp, &f.bytes)?;
        kill_point("registration half copied");
        std::fs::rename(&tmp, &to).map_err(|e| format!("{}: {e}", to.display()))?;
        output::sync_dir(&dst).map_err(|e| e.to_string())?;
        if read().map_err(|e| e.to_string())? != f.bytes {
            return Err(format!("{} reads back with other bytes", to.display()));
        }
        kill_point("registration copied");
    }
    Ok(())
}

/// Fails if a file that could be a signer's export cannot be read: it may list leaves that no other file has.
pub fn all_read(unread: &[(String, String)]) -> Result<(), String> {
    match unread.first() {
        None => Ok(()),
        Some((name, why)) => Err(format!(
            "{name} on the stick cannot be read: {why}. It may be the export of your signer. Copy it again, or delete it \
             if it is something else. Nothing was signed"
        )),
    }
}

/// The seeds of the key of a path: from a mnemonic, or from the account seeds of a run.
pub type SeedsOf<'a> = dyn Fn(&Path) -> Result<KeySeeds, String> + 'a;

/// The indices of `accounts` whose keys in `runs` come from `seeds`, whatever their height. It skips a folder that cannot
/// be read.
pub fn used_before<'a>(
    runs: impl Iterator<Item = &'a Run>,
    chain_id: u32,
    accounts: &[u32],
    seeds: &SeedsOf,
) -> Result<Vec<u32>, String> {
    let mut used = Vec::new();
    for run in runs {
        for k in run.keys.iter().flatten() {
            if k.chain_id != chain_id || k.role != 0 || !accounts.contains(&k.account) {
                continue;
            }
            let path = k.key_path().map_err(|e| e.to_string())?;
            let of_seeds = |k| Ok::<_, String>(output::height_of(&seeds(&path)?.xmss, &k).is_some());
            if hex::decode_array(&k.pubkey).map_or(Ok(false), of_seeds)? {
                used.push(k.account);
            }
        }
        // After a recover a folder has registrations and no manifest.
        for r in run.registered.iter().flatten() {
            if r.chain_id != chain_id || !accounts.contains(&r.index) || used.contains(&r.index) {
                continue;
            }
            let path = Path::validator(chain_id, r.index).map_err(|e| e.to_string())?;
            if output::height_of(&seeds(&path)?.xmss, &r.pubkey).is_some() {
                used.push(r.index);
            }
        }
    }
    used.sort_unstable();
    used.dedup();
    Ok(used)
}

/// Fails if the folder of a run cannot be read. The folder of an older pqkeygen has nothing to say.
pub fn readable(run: &Run) -> Result<(), String> {
    if run.older {
        return Ok(());
    }
    let e = run.registered.as_ref().err().or(run.keys.as_ref().err());
    let text = |e| {
        format!(
            "{} on the stick cannot be read: {e}. The folder may say which indices this mnemonic has used",
            run.folder
        )
    };
    e.map_or(Ok(()), |e| Err(text(e)))
}

/// Says so if `run` has a key from `seeds`, of any height, with one of the indices.
pub fn made_in(run: &Run, chain_id: u32, accounts: &[u32], seeds: &SeedsOf) -> Result<Option<String>, String> {
    let used = used_before(std::iter::once(run), chain_id, accounts, seeds)?;
    let made = || {
        format!("this mnemonic has already made the keys with index {} (folder {})", output::ranges(&used), run.folder)
    };
    Ok((!used.is_empty()).then(made))
}

/// Fails if a key of `runs` has one of the indices and comes from `seeds`. Its used-leaf file is on another
/// stick, and a second file for the same key would not know those leaves.
pub fn check_older<'a>(
    runs: impl Iterator<Item = &'a Run>,
    chain_id: u32,
    accounts: &[u32],
    seeds: &SeedsOf,
) -> Result<(), String> {
    for run in runs {
        // First the used indices: the registrations show some of them also if the manifest is damaged.
        if let Some(made) = made_in(run, chain_id, accounts, seeds)? {
            return Err(format!(
                "{made}. They may have used one-time leaves that a new file would not know. Take indices that are free. \
                 For the old keys, use the KEYSTORE stick that had them first. Only if it is lost, use recover"
            ));
        }
        readable(run)?;
    }
    Ok(())
}

/// Fails if an export lists a key of a new run with another height than `b`.
pub fn check_exports(
    exports: &[(String, Interchange)],
    chain_id: u32,
    accounts: &[u32],
    b: u32,
    seed: &[u8],
) -> Result<(), String> {
    let files: Vec<_> = exports.iter().map(|(name, e)| (name, e.pubkeys())).collect();
    for &a in accounts.iter().filter(|_| !files.is_empty()) {
        let path = Path::validator(chain_id, a).map_err(|e| e.to_string())?;
        let seeds = output::key_seeds(seed, &path).map_err(|e| e.to_string())?;
        for (name, keys) in &files {
            if let Some(h) = output::other_height(&seeds.xmss, b, keys) {
                let fix = format!("Start again with height {h}, or with another index. Nothing was erased");
                let here = format!("this run is for height {b}");
                return Err(output::two_heights(&path, name, h, &here, &fix).to_string());
            }
        }
    }
    Ok(())
}

/// Puts what the signers' exports say about the keys of a new run into used-leaf files that wait for the keys, which then
/// take them over. Without this the leaves would be known only after a registration.
pub fn leaves_first(
    ks_root: &FsPath,
    state: &State,
    seed: &[u8],
    exports: &[(String, Interchange)],
) -> Result<(), String> {
    let gvr = state.net()?.genesis_validators_root;
    let dir = ks_root.join(KEYS_DIR);
    for &a in &state.accounts {
        let path = Path::validator(state.chain_id, a).map_err(|e| e.to_string())?;
        let p = output::public_param(seed, &path, state.b).map_err(|e| e.to_string())?;
        let mut h = Interchange::new(gvr);
        for (_, e) in exports.iter().filter(|(_, e)| e.check_chain(&gvr).is_ok()) {
            e.pubkeys().iter().filter(|k| k.starts_with(&p)).for_each(|k| h.merge(k, e));
        }
        if h.pubkeys().is_empty() {
            continue;
        }
        pqkeygen_core::ckpt::create_private_dir(&dir).map_err(|e| e.to_string())?;
        let name = output::Names::new(&path, state.started_unix).signing_protection();
        protection::write(&dir.join(name), &h).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Removes the used-leaf files of [`leaves_first`] for keys that this run does not build any more. A file without its key
/// would look like one of a lost key. The export itself is on the operator's stick.
pub fn forget_waiting(ks_root: &FsPath, chain_id: u32, accounts: &[u32]) -> Result<(), String> {
    let manifest = read_manifest(ks_root)?;
    let dir = ks_root.join(KEYS_DIR);
    for &a in accounts {
        let path = Path::validator(chain_id, a).map_err(|e| e.to_string())?;
        if let output::Found::History(time) = output::find(ks_root, &manifest, &path).map_err(|e| e.to_string())? {
            let file = dir.join(output::Names::new(&path, time).signing_protection());
            std::fs::remove_file(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            output::sync_dir(&dir).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

impl Station<'_> {
    /// A question with no default.
    pub fn yes_or_no(&self, question: &str) -> Result<bool, String> {
        Ok(self.ask_or_menu(&format!("{question} [y/n]"))? == "y")
    }

    /// Reads the stick from the online computer, read-only, before any secret is typed and with no other stick open.
    /// `needs` goes above the question.
    pub fn bring(&self, needs: &str) -> Result<Brought, String> {
        loop {
            self.screen("files from your online computer");
            if !needs.is_empty() {
                self.say(&format!("{needs}\n"));
            }
            self.say("A USB stick can bring these files, in its top folder:");
            self.say(&format!("  {LIST_FILE} or a deposit_data file   the validators"));
            self.say(&format!("  {NETWORK_FILE}                             a network that is not built in"));
            self.say("The station only reads this stick. It can be your PUBLIC stick.\n");
            if self.ask_or_menu("[y] the stick is in, read it   [Enter] go on without")? != "y" {
                return Ok(Brought::default());
            }
            match self.read_stick() {
                Ok(Some(b)) => return Ok(b),
                Ok(None) => {}
                Err(e) if e == CANCEL || e.starts_with("terminal:") => return Err(e),
                Err(e) => {
                    self.say(&format!("\nThe station cannot use these files: {e}."));
                    self.ask_or_menu("[Enter] try again")?;
                }
            }
        }
    }

    fn read_stick(&self) -> Result<Option<Brought>, String> {
        let d = self.pick_disk("", &|_| None, &self.disk_names())?;
        let root = self.host.open_public(&d, true)?;
        // The same stick can be read again after a change.
        self.export_room.set(stick::MAX_EXPORTS);
        let read = stick::read(&root, &self.export_room);
        self.host.close_all()?;
        let c = read?;
        let not_used = c.not_used();
        let b = self.brought(&d, c)?;
        let Brought { network, file, exports, unread, runs, .. } = &b;
        if network.is_none() && exports.is_empty() && unread.is_empty() && runs.is_empty() {
            return Err(format!("the top folder has neither {LIST_FILE}, a deposit_data file nor {NETWORK_FILE}"));
        }
        self.screen("files from your online computer");
        if let Some(n) = network {
            self.say(&format!("Network      {} (chain id {})", n.name, n.chain_id));
        }
        match (file, network) {
            (Some((name, f)), Some(n)) => {
                self.say(&format!("File         {name}"));
                if f.is_deposit_file() {
                    self.say(&format!("\n{DEPOSIT_WARNING}\n"));
                }
                if f.has_index() {
                    self.say(&f.list(n, None)?.summary());
                } else {
                    self.say(&format!(
                        "Validators   {}, without key indices: the first index is asked later",
                        f.count()
                    ));
                }
            }
            _ => self.say("Validators   no file"),
        }
        self.say_files(exports, unread, &not_used);
        if !runs.is_empty() {
            self.say(&format!("Earlier runs {} folders {FOLDER}*", runs.len()));
        }
        if self.ask_or_menu("\n[Enter] use this   [n] no, read a stick again")? == "n" {
            return Ok(None);
        }
        Ok(Some(b))
    }

    /// Names the files that can say which leaves a key has used, those that cannot be read, and the rest.
    pub(super) fn say_files(
        &self,
        exports: &[(String, Interchange)],
        unread: &[(String, String)],
        not_used: &[String],
    ) {
        for (name, _) in exports {
            self.say(&format!("Used leaves  {name} (EIP-8559)"));
        }
        for (name, why) in unread {
            self.say(&format!("NOT READ     {name}: {why}"));
        }
        not_used.iter().for_each(|l| self.say(l));
    }

    /// The network and the validators in the top folder of the stick `d`. It asks if several files have validators.
    pub(super) fn brought(&self, d: &Disk, c: Contents) -> Result<Brought, String> {
        let Contents { network, mut lists, exports, unread, runs, .. } = c;
        let file = if lists.first().is_some_and(|l| l.0 == LIST_FILE) {
            Some(lists.remove(0))
        } else if lists.is_empty() {
            None
        } else {
            self.say(&format!("\nThere is no {LIST_FILE}. These files have validators:"));
            for (i, (name, f)) in lists.iter().enumerate() {
                let kind = if f.is_deposit_file() { "deposit file" } else { "validators" };
                self.say(&format!("  {}  {name}  ({kind}, {} entries)", i + 1, f.count()));
            }
            loop {
                let n = self.value_or_menu("Number of the file to use, [Enter] for none")?;
                if n.is_empty() {
                    break None;
                }
                let i = n.parse::<usize>().ok().and_then(|n| n.checked_sub(1)).filter(|&i| i < lists.len());
                if let Some(i) = i {
                    break Some(lists.remove(i));
                }
                self.say("There is no file with that number.");
            }
        };
        let network = match (network, &file) {
            (Some(n), Some((name, f))) => {
                f.check_network(&n).map_err(|e| format!("{name}: {e} ({NETWORK_FILE})"))?;
                Some(n)
            }
            (None, Some((name, f))) => {
                let n = network::built_in().into_iter().find(|n| f.check_network(n).is_ok());
                Some(n.ok_or_else(|| {
                    format!("{name} is for a network that is not built in. Put the network's {NETWORK_FILE} beside it")
                })?)
            }
            (n, None) => n,
        };
        Ok(Brought { stick: id(d), network, file, exports, unread, runs, in_signer: false })
    }

    /// Looks at the older folders on the PUBLIC USB before the station erases the KEYSTORE USB, so that a folder that stops
    /// the run stops it while nothing is lost. The stick is only read, and closed again. Returns the disk.
    pub fn look_at_public(&self, chain_id: u32, accounts: &[u32], seeds: &SeedsOf) -> Result<Disk, String> {
        self.screen("PUBLIC stick");
        let before = self.disk_names();
        self.say("Insert the PUBLIC stick. Before the station erases the KEYSTORE stick, it looks for");
        self.say("folders of earlier runs on the PUBLIC stick. It only reads it now.");
        self.ask_or_menu("[Enter] when it is in")?;
        let d = self.pick_disk("PUBLIC", &never_erased, &before)?;
        // What does not mount has nothing that the station could know. It offers to format it later.
        let root = d.fs.as_ref().filter(|f| f.kind.usable()).and_then(|_| self.host.open_public(&d, true).ok());
        let runs = root.map(|r| stick::read_runs(&r)).transpose();
        self.host.close_all()?;
        check_older(runs?.unwrap_or_default().iter(), chain_id, accounts, seeds)?;
        Ok(d)
    }

    /// The PUBLIC USB for the run `state`, with `need` free bytes. A FAT32 or exFAT stick is used as it is: the station
    /// writes to its own folder only. It erases a stick only if that is not possible or the operator asks for it.
    /// `older` checks the folders of earlier runs on the stick, also if the stick has no room: what it shows counts.
    pub fn public_usb(
        &self,
        keystore: &Disk,
        state: &State,
        need: u64,
        brought: &Brought,
        older: &dyn Fn(&FsPath) -> Result<(), String>,
    ) -> Result<Public, String> {
        self.screen("PUBLIC stick");
        // A mounted stick is not in the list, and it would look new after it is closed.
        self.host.close_public()?;
        let before = self.disk_names();
        self.say("Insert the PUBLIC stick. Leave the KEYSTORE stick in.");
        self.say("It gets the public keys, the caches and the registrations. No secrets.");
        self.say("On a FAT32 or exFAT stick your files stay as they are.");
        self.ask_or_menu("[Enter] when it is in")?;
        loop {
            // The stick of the last round is still mounted, and a mounted disk is not in the list.
            self.host.close_public()?;
            let hide = |d: &Disk| if d.name == keystore.name { Some("") } else { never_erased(d) };
            let d = self.pick_disk("PUBLIC", &hide, &before)?;
            let as_it_is = match &d.fs {
                Some(fs) if fs.kind.usable() => match self.host.open_public(&d, false) {
                    Ok(root) => {
                        older(&root)?;
                        self.fits(&root, state, need).map(|(found, free)| (root, found, free))
                    }
                    Err(e) => Err(e),
                },
                Some(fs) => Err(format!("it has {}", fs.kind.name())),
                None => Err("it has no FAT32 or exFAT file system".into()),
            };
            let answer = match as_it_is {
                Ok((root, found, free)) => {
                    let folder = state.folder();
                    let fs = d.fs.as_ref().expect("usable").kind.name();
                    self.say(&format!("\n{} is {fs} with {} free.", d.name, human_bytes(free)));
                    self.say(&if found {
                        format!("It has the folder of this run, {folder}. The station completes it.")
                    } else {
                        format!("The station adds the folder {folder}. The other files stay as they are.")
                    });
                    let a = self.ask_or_menu("[Enter] use it   [f] erase and format it   [o] another stick")?;
                    if a.is_empty() {
                        let dir = root.join(folder);
                        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                        return Ok(Public { root, dir });
                    }
                    a
                }
                Err(why) => {
                    self.say(&format!("\n{} cannot be used as it is: {why}.", d.name));
                    self.ask_or_menu("[o] another stick   [f] erase and format this one")?
                }
            };
            match answer {
                "f" if brought.is_stick(&d) || (state.list_stick.is_some() && state.list_stick == id(&d)) => {
                    self.say("The station does not erase the stick with your validators.");
                }
                "f" => {
                    if let Some(why) = self.has_registrations(&d) {
                        self.say(&format!("The station does not erase {}: {why}.", d.name));
                        self.say("They can be the only list of leaves that those keys have used. Take another stick.");
                        continue;
                    }
                    self.confirm_erase(&d)?;
                    self.still_there(&d)?;
                    let root = self.host.format_public(&d)?;
                    let free = self.host.free_bytes(&root)?;
                    if free < need {
                        return Err(format!("{} is too small: {} needed", d.name, human_bytes(need)));
                    }
                    let dir = root.join(state.folder());
                    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                    self.say(&format!("PUBLIC stick ready: {} (FAT32, label {}).", d.name, super::PUBLIC_LABEL));
                    self.note.set(format!("PUBLIC stick ready: {}.", d.name));
                    return Ok(Public { root, dir });
                }
                _ => {}
            }
        }
    }

    /// Whether the run's folder is on the stick already, and the free bytes. Fails if the folder is of something else or
    /// there is no room for the rest.
    fn fits(&self, root: &FsPath, state: &State, need: u64) -> Result<(bool, u64), String> {
        let dir = root.join(state.folder());
        let found = dir.exists();
        let mut there = 0;
        if found {
            of_this_run(&dir, state).map_err(|e| format!("its folder {} is not of this run: {e}", state.folder()))?;
            let files = std::fs::read_dir(dir.join(KEYS_DIR)).into_iter().flatten().filter_map(|e| e.ok());
            there = files.filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum();
        }
        let free = self.host.free_bytes(root)?;
        let need = need.saturating_sub(there);
        if free < need {
            return Err(format!("it has {} free, but {} are needed", human_bytes(free), human_bytes(need)));
        }
        Ok((found, free))
    }

    /// The contract of the run's network, or why there is none. For a network from a file the operator names it, with
    /// the network's page at hand; nothing is suggested before the first answer.
    fn contract(&self, state: &mut State, ks_root: &FsPath) -> Result<Network, String> {
        let net = state.net()?;
        if net.is_built_in() {
            net.registration()?;
            return Ok(net);
        }
        self.say(&format!("\nWhich EIP-8483 contract does {} have? Its page says it.", net.name));
        for (i, (name, v)) in network::rules().iter().enumerate() {
            self.say(&format!("  {}  as {name}: {}, {}", i + 1, v.validator_contract(), v.value_text()));
        }
        self.say("If the network has none of them, go back to the menu. Your keys are fine. Register later.");
        let saved = network::rules().iter().position(|r| Some(r.0) == state.registration_contract.as_deref());
        let default = saved.map_or(String::new(), |i| format!(" [{}]", i + 1));
        loop {
            let a = self.value_or_menu(&format!("Number{default}"))?;
            let pick = match a.as_str() {
                "" => saved,
                n => n.parse::<usize>().ok().and_then(|n| n.checked_sub(1)),
            };
            if let Some((name, _)) = pick.and_then(|i| network::rules().get(i)) {
                state.registration_contract = Some(name.to_string());
                state.save(ks_root)?;
                return state.net();
            }
        }
    }

    /// Whether the last screen offers registration; else what it says instead.
    pub fn can_register(&self, state: &State) -> Result<(), String> {
        let net = state.net()?;
        if net.is_built_in() { net.registration().map(|_| ()) } else { Ok(()) }
    }

    /// From the last screen of a run: the sticks are open and the list came at the start. `None`: there is no list, so
    /// the operator has to bring one through the menu. `new` keys come from a mnemonic that the station made just
    /// now, so no signer can have them.
    pub(super) fn register_after_build(
        &self,
        ks: Opened,
        public: &Public,
        state: &mut State,
        password: &str,
        new: bool,
    ) -> Result<Next, String> {
        let list =
            list_to_sign(state, &read_manifest(&ks.root)?)?.ok_or("the list has no validator whose key may sign")?;
        self.screen("register keys");
        if !new && self.yes_or_no(IN_SIGNER)? {
            return Err("put the signer's export on a stick and use 6 in the menu".into());
        }
        if state.had_exports {
            return Err(
                "your stick had used-leaf files (EIP-8559), and they may list leaves of these keys. Use 6 in the \
                        menu: it reads that stick again. Nothing was signed"
                    .into(),
            );
        }
        self.contract(state, &ks.root)?;
        let brought = Brought { stick: state.list_stick, ..Brought::default() };
        self.register_keys(ks, public, state, list, &brought, password)
    }

    /// Menu 6.
    pub(super) fn register_menu(&self) -> Result<Next, String> {
        let without: Vec<String> =
            network::built_in().into_iter().filter(|n| n.contract.is_none()).map(|n| n.name).collect();
        let mut brought = self.bring(&format!(
            "No registration contract yet: {}. Your keys are fine. Register later.\n\
             Without a stick, the station takes the list from the start of the run.",
            without.join(", ")
        ))?;
        self.ask_in_signer(&mut brought)?;
        let ks = self.open_luks(Want::Keystore, false, None)?;
        register::may_sign(&ks.root)?;
        register::machine_is_done(&ks.root)?;
        let state = State::load(&ks.root)?.ok_or("no station run on this stick")?;
        self.register_brought(ks, state, brought, None)
    }

    /// The question about signers, for keys that were there before this task.
    pub(super) fn ask_in_signer(&self, brought: &mut Brought) -> Result<(), String> {
        self.screen("register keys");
        brought.in_signer = self.yes_or_no(IN_SIGNER)?;
        if brought.in_signer {
            all_read(&brought.unread)?;
        }
        if brought.in_signer && brought.exports.is_empty() {
            return Err("export the used leaves (EIP-8559) of the signer that has the key, put the file in the top \
                        folder of the stick with the validators, and start again. Nothing was signed"
                .into());
        }
        Ok(())
    }

    /// Registers the keys of `ks` with what a stick `brought`. `open` is the PUBLIC stick and the keystore password, if
    /// the task has them already.
    pub(super) fn register_brought(
        &self,
        ks: Opened,
        mut state: State,
        mut brought: Brought,
        open: Option<(&Public, &str)>,
    ) -> Result<Next, String> {
        let net = self.contract(&mut state, &ks.root)?;
        if !brought.in_signer {
            // An export of another chain is no reason to stop, if the keys are in no signer.
            brought.exports.retain(|(name, e)| {
                let same = e.check_chain(&net.genesis_validators_root).is_ok();
                if !same {
                    self.say(&format!("\nWARNING: {name} was not used: it is for another chain than {}", net.name));
                }
                same
            });
        }
        let manifest = read_manifest(&ks.root)?;
        for (name, e) in &brought.exports {
            let keys: Vec<String> = e.pubkeys().iter().map(|p| hex::encode(p)).collect();
            if !manifest.keys.iter().any(|k| keys.contains(&k.pubkey)) {
                self.say(&format!("\nWARNING: {name} was not used: it has none of these keys"));
            }
        }
        if let Some(n) = &brought.network
            && (n.chain_id, n.genesis_validators_root) != (net.chain_id, net.genesis_validators_root)
        {
            return Err(format!(
                "the files are for {} (chain id {}), but the keys are for {} (chain id {}). Nothing was signed",
                n.name, n.chain_id, net.name, net.chain_id
            ));
        }
        let list = match &brought.file {
            Some((_, f)) if f.has_index() => f.list(&net, None)?,
            Some((name, f)) => {
                self.say(&format!("\n{name} has no key indices. The first validator gets the first index."));
                let first = self.number("First validator index", state.accounts[0])?;
                f.list(&net, Some(first))?
            }
            None => list_to_sign(&state, &manifest)?
                .ok_or(format!("no validators: put {LIST_FILE} or a deposit_data file on a stick and start again"))?,
        };
        if let Some((public, password)) = open {
            return self.register_keys(ks, public, &mut state, list, &brought, password);
        }
        let keystore =
            manifest.keys.iter().find_map(|k| k.keystore.as_ref()).ok_or("no finished keys on this stick")?;
        let password = self.keystore_password(Some(&ks.root.join(KEYS_DIR).join(keystore)), None)?;
        let public = self.public_usb(&ks.disk, &state, registration_need(&list), &brought, &readable_top)?;
        self.register_keys(ks, &public, &mut state, list, &brought, &password)
    }

    /// Shows the list, signs what has not signed, and writes the registration file to both sticks.
    fn register_keys(
        &self,
        ks: Opened,
        public: &Public,
        state: &mut State,
        list: List,
        brought: &Brought,
        password: &str,
    ) -> Result<Next, String> {
        let exports = brought.exports.as_slice();
        let ks_root = ks.root.as_path();
        let net = state.net()?;
        let job = Job {
            out: ks_root,
            network: &net,
            eip8483: net.registration()?,
            given_file: None,
            exports,
            time: state.started_unix,
        };
        let manifest = read_manifest(ks_root)?;
        let entry =
            |index: u32| manifest.keys.iter().find(|k| (k.chain_id, k.role, k.account) == (net.chain_id, 0, index));
        let none: Vec<u32> = list.indices().into_iter().filter(|&i| entry(i).is_none()).collect();
        if !none.is_empty() {
            return Err(format!(
                "this KEYSTORE stick has no finished key for index {}. Nothing was signed. The indices of the list must be \
                 those of the keys",
                output::ranges(&none)
            ));
        }
        let lock = register::lock(ks_root)?;
        let old = Old::read(ks_root)?;
        let is_key = |p: &pqkeygen_core::derive::Path, pubkey: &[u8; 40]| {
            Ok(entry(p.account).is_some_and(|k| k.pubkey == hex::encode(pubkey)))
        };
        let before = state.list()?;
        let plan = register::plan(&job, &old, &list, before.as_ref(), &is_key)?;
        for (name, e) in exports {
            e.check_chain(&net.genesis_validators_root).map_err(|e| format!("{name}: {e}"))?;
        }
        register::one_height_to_sign(&job, &plan, password, "Put it back")?;
        let mut unknown = Vec::new();
        for p in &plan {
            // Now, and not after some of the keys have signed.
            output::check_history(ks_root, entry(p.path.account).expect("checked")).map_err(|e| e.to_string())?;
            let pubkey = hex::decode_array::<40>(&entry(p.path.account).expect("checked").pubkey).expect("checked");
            let has = exports.iter().any(|(_, e)| e.pubkeys().contains(&pubkey));
            if brought.in_signer && !has && p.old.is_none() {
                return Err(format!(
                    "the signer's export does not have the key with index {}. Nothing was signed. Register the keys that \
                     are in no signer on their own",
                    p.path.account
                ));
            }
            if !has && p.old.is_none() {
                unknown.push(p.path.account);
            }
        }
        if state.had_exports && !unknown.is_empty() {
            self.screen("register keys");
            self.say("The stick at the start of this run had used-leaf files (EIP-8559).");
            self.say(&format!("There is none now for the keys with index {}.", output::ranges(&unknown)));
            self.say("A key that signs twice at one leaf can be forged.");
            if !self.yes_or_no("Are you sure that no other tool or signer has used these keys?")? {
                return Err("put that stick in, and use 6 again. Nothing was signed".into());
            }
        }

        self.screen("register keys");
        self.say(&format!("{}\n", register::target(&net, job.eip8483)));
        self.say(&list.summary());
        let not_listed: Vec<u32> =
            manifest.keys.iter().map(|k| k.account).filter(|i| !list.indices().contains(i)).collect();
        if !not_listed.is_empty() {
            self.say(&format!("Not in list  keys with index {}", output::ranges(&not_listed)));
        }
        self.say("\nCompare the contract and the value with the page of the network.");
        self.say("Compare the list code with the one that validators-file printed.");
        let changes = plan.iter().filter(|p| !p.changes.is_empty()).count();
        let changed = format!("{changes} of {} validators CHANGED", plan.len());
        if changes > 0 {
            self.say(&format!("\n{changed} since the list or the registration before."));
            self.say("If you did not mean to change them, type m.");
        }
        let size = self.term.size();
        let lines = plan.iter().map(|p| register::lines(p, entry(p.path.account).map(|k| k.pubkey.as_str())));
        let list_pages = pages(lines.collect(), size);
        for (n, page) in list_pages.iter().enumerate() {
            self.ask_or_menu(&format!("[Enter] show the validators, page {} of {}", n + 1, list_pages.len()))?;
            self.say("\n index  validator (BLS)");
            page.iter().for_each(|l| self.say(l));
        }
        let (kept, kept_lines): (Vec<u32>, Vec<String>) = register::kept(&job, &old, &list)?.into_iter().unzip();
        for page in pages(kept_lines, size) {
            self.ask_or_menu("[Enter] show registrations from before, which the new file has too")?;
            page.iter().for_each(|l| self.say(l));
        }
        if changes > 0 && !self.confirmed(&format!("\n{changed}. Type CHANGE if that is right"), "CHANGE")? {
            return Err(CANCEL.into());
        }
        let to_sign = plan.iter().filter(|p| p.old.is_none()).count();
        let what = match to_sign {
            0 => "All keys have signed before. Type yes to write their registrations".to_string(),
            n => format!("Type yes to sign for {n} validators"),
        };
        if !self.confirmed(&format!("\n{what}"), "yes")? {
            return Err(CANCEL.into());
        }
        let need = registration_need(&list);
        let free = self.host.free_bytes(ks_root)?;
        if free < need {
            return Err(format!(
                "the KEYSTORE stick has {} free, but {} are needed. Nothing was signed",
                human_bytes(free),
                human_bytes(need)
            ));
        }
        // The list goes into the run record first. It keeps the entries of the list before that this one does not touch.
        let mut links = list.links().to_vec();
        for b in before.iter().flat_map(|l| l.links()) {
            if !links.iter().any(|l| l.index == b.index || l.bls_pubkey == b.bls_pubkey) {
                links.push(*b);
            }
        }
        state.validators = Some(List::new(net.chain_id, links)?.to_json());
        let mut in_exports = Vec::new();
        for k in &manifest.keys {
            let pubkey = hex::decode_array::<40>(&k.pubkey).ok_or("pubkey")?;
            if exports.iter().any(|(_, e)| e.pubkeys().contains(&pubkey)) {
                in_exports.push((k.key_path().map_err(|e| e.to_string())?, pubkey));
            }
        }
        // Before the first leaf is used, so that a cut does not hide that the backups are old.
        let new_leaves = to_sign > 0 || !in_exports.is_empty();
        if new_leaves {
            state.backups.iter_mut().for_each(|b| b.old = true);
        }
        state.save(ks_root)?;
        // Every key gets its records now, also one that is not in the list: the stick may not be there the next time.
        for (path, pubkey) in &in_exports {
            register::take_over(&job, path, pubkey)?;
        }
        // Not while a key is without its records, or still to come in a run that was cut: it is asked about when it signs.
        if state.had_exports && state.finished && in_exports.len() == manifest.keys.len() {
            state.had_exports = false;
            state.save(ks_root)?;
        }

        let mut load = |p: &pqkeygen_core::derive::Path| register::load_keystore(ks_root, p, password, "Put it back");
        let check =
            |p: &pqkeygen_core::derive::Path| register::open_keystore(ks_root, p, password, "Put it back").map(|_| ());
        let guard = || match self.host.is_mounted(ks_root) {
            true => Ok(()),
            false => Err("the KEYSTORE stick is not mounted any more; was it pulled?".to_string()),
        };
        let say = |l: &str| self.say(&format!("  {l}"));
        let done = register::carry_out(&job, &old, &plan, &mut load, &check, &guard, &say)?;

        let mut other: Option<Public> = None;
        while let Err(e) = copy_registrations(ks_root, &other.as_ref().unwrap_or(public).dir) {
            self.say(&format!("\nWriting to the PUBLIC stick failed: {e}"));
            self.say("The registrations are safe on the KEYSTORE stick. Nothing has to be signed again.");
            // No `m` here. If the operator leaves in the next questions, he has to know what is missing.
            self.on_stop.set(Some(NOT_COPIED));
            self.choose("[Enter] take another PUBLIC stick")?;
            other = Some(self.public_usb(&ks.disk, state, need, brought, &readable_top)?);
        }
        self.on_stop.set(None);
        // An open lock file would keep the KEYSTORE USB from closing.
        drop(lock);
        let name = done.file.file_name().expect("a file").to_string_lossy();
        self.screen("registered");
        self.say(&format!(
            "REGISTERED: {} validators on {} ({} signed now, {} signed before).",
            plan.len(),
            net.name,
            done.signed,
            plan.len() - done.signed
        ));
        self.say(&format!("\n{}\n", register::target(&net, job.eip8483)));
        self.say(&format!("File on the PUBLIC stick: {}/{REG_DIR}/{name}", state.folder()));
        self.say("It has every registration of these keys for this contract. Write down its sha256:");
        self.say(&grouped(&done.sha256));
        if !kept.is_empty() {
            self.say(register::kept_text(&kept).trim_end());
        }
        self.say("\nNext, on your online computer:");
        self.say("  1. Check the file with pqkeygen check-registration.");
        self.say("  2. Send each calldata from the validator's withdrawal address.");
        self.say("     If a call fails, send the same calldata again.");
        self.say("  3. Import the keys into your signer. Take the signing_protection files that are now");
        self.say("     on the KEYSTORE stick.");
        // Recovered keys have their caches in the folder of an earlier run.
        let has_caches = |r: &Run| {
            let keys = r.keys.as_deref().unwrap_or_default();
            manifest.keys.iter().all(|m| keys.iter().any(|k| k.pubkey == m.pubkey))
        };
        if !stick::read_runs(&other.as_ref().unwrap_or(public).root)?.iter().any(has_caches) {
            self.say("\nThis PUBLIC stick has the registrations. The caches of these keys are on another one.");
            self.say("Keep both. A restore needs the caches and every registration.");
        }
        let what = match state.backups.iter().filter(|b| b.old).count() {
            0 => "make a backup",
            n => {
                let since = if new_leaves { "" } else { ", unless you have updated them since" };
                self.say(&format!("\nWARNING: {n} backup{} of these keys {} now out of date{since}.", s(n), are(n)));
                self.say("An old backup does not know the leaves that were used. Update it now, or destroy it.");
                "update the backups"
            }
        };
        let a = self.choose(&format!("\n[b] {what}   [Enter] eject the USB disks"))?;
        let next = "\
Next: check the registration file on your online computer, and send its calls.
After that, import the keys into your signer.";
        self.end(ks, a == "b", state, next)
    }
}

fn s(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

fn are(n: usize) -> &'static str {
    if n == 1 { "is" } else { "are" }
}

/// A PUBLIC USB for registrations: the station has to be able to look for the caches after it has signed.
fn readable_top(root: &FsPath) -> Result<(), String> {
    stick::read_runs(root).map(|_| ())
}

/// The list in the run record, without the validators of second copies: those keys never sign.
pub(super) fn list_to_sign(state: &State, manifest: &Manifest) -> Result<Option<List>, String> {
    let Some(list) = state.list()? else { return Ok(None) };
    let copy =
        |a: u32| manifest.second_copies().any(|(k, _)| (k.chain_id, k.role, k.account) == (state.chain_id, 0, a));
    let links: Vec<_> = list.links().iter().filter(|l| !copy(l.index)).copied().collect();
    if links.is_empty() { Ok(None) } else { List::new(state.chain_id, links).map(Some) }
}

/// For [`Station::other_sticks`].
const ONE_MORE: &str = "\
Is there one more PUBLIC stick with registrations of these keys, or a stick with
the export (EIP-8559) of a signer that had them?";

/// The keys have signed, and no PUBLIC stick has the registrations yet.
pub(super) const NOT_COPIED: &str = "\
The newest registration is only on the KEYSTORE stick. Before you do anything
else, pick 6 in the menu: it copies the registration to a PUBLIC stick, and no
key signs again. If the KEYSTORE stick is lost before that, a restore cannot
know that the leaves are used.";

/// Operators have the BLS keys of their validators in a signer, and take a shorter question for one about those.
pub(super) const IN_SIGNER: &str = "\
Did you import any of these post-quantum keys into a validator client or signer?
The BLS keys of your validators do not count.";

fn registration_need(list: &List) -> u64 {
    (1 << 20) + REGISTRATION_BYTES * list.links().len() as u64
}

/// Why the station never erases this disk.
pub fn never_erased(d: &Disk) -> Option<&'static str> {
    match d.luks.as_deref() {
        Some(super::KEYSTORE_LABEL) => {
            Some("a KEYSTORE stick. The station never erases it. It can have the only list of used leaves")
        }
        Some(super::BACKUP_LABEL) => Some("a backup stick. The station never erases it"),
        _ => None,
    }
}

/// Registrations whose VRF root is not of their key, as in a file that somebody changed. Their leaves count all the same,
/// and menu 6 puts the root right. Older files stay as they were: the last registration of a key for a contract counts.
pub fn root_problems(ks_root: &FsPath, manifest: &Manifest) -> Vec<String> {
    // A file that does not read is a problem of `registration_problems`.
    let old = Old::read(ks_root).unwrap_or_default();
    let mut last = std::collections::BTreeMap::new();
    for e in old.entries() {
        let r = &e.registration;
        last.insert((r.xmss_pubkey, r.request.chain_id, r.request.eip8483.name()), e);
    }
    let wrong = last.values().filter(|e| !register::own_root(e, manifest).is_ok_and(|other| other.is_none()));
    wrong
        .map(|e| {
            format!(
                "the registration of index {} has a VRF root that is not of its key: somebody changed the file, or it is \
                 damaged. Do not send it. Use 6 to write it again",
                e.index
            )
        })
        .collect()
}

/// Problems of the registrations on the KEYSTORE USB, and on the PUBLIC USB in `public` if given: a file that does not
/// read, a leaf that the used-leaf file lacks, a file that is missing or differs.
pub fn registration_problems(ks_root: &FsPath, manifest: &Manifest, public: Option<&FsPath>) -> Vec<String> {
    let old = match Old::read(ks_root) {
        Ok(o) => o,
        Err(e) => return vec![e],
    };
    let mut problems = Vec::new();
    for e in old.entries() {
        let r = &e.registration;
        let key = manifest.keys.iter().find(|k| k.pubkey == hex::encode(&r.xmss_pubkey));
        let Some(name) = key.and_then(|k| k.signing_protection.as_ref()) else {
            problems.push(format!("a registration of index {}, but no used-leaf file of its key", e.index));
            continue;
        };
        let file = output::read_at_most(&ks_root.join(KEYS_DIR).join(name), u64::MAX - 1).map_err(|e| e.to_string());
        let history = file.and_then(|b| Interchange::parse_any(&b).map_err(|e: protection::Error| e.to_string()));
        let used = history.map(|h| h.history(&r.xmss_pubkey));
        if !used.is_ok_and(|u| u.iter().any(|l| l.0 <= r.leaf && r.leaf <= l.1)) {
            problems.push(format!("{name} does not have leaf {}, which a registration used", r.leaf));
        }
    }
    if let Some(dir) = public {
        for f in &old.files {
            let there = output::read_untrusted(&dir.join(REG_DIR).join(&f.name), f.bytes.len() as u64);
            if there.ok().as_ref() != Some(&f.bytes) {
                problems.push(format!("PUBLIC stick: {} is missing or differs. Use 6 to write it again", f.name));
            }
        }
    }
    problems.sort();
    problems.dedup();
    problems
}

/// The folders of earlier runs whose keys and registrations [`Station::recover`] uses.
pub struct Earlier {
    pub network: Network,
    pub keys: Vec<output::KeyEntry>,
    /// The registration files of those keys, oldest first.
    pub registrations: Vec<OldFile>,
    /// Used-leaf files of the keys: those of a backup stick, and the exports that [`Station::used_leaves`] took.
    pub histories: Vec<Interchange>,
    /// What the top folder of the PUBLIC USB has that is or could be a signer's export, as in [`Brought`].
    pub exports: Vec<(String, Interchange)>,
    pub unread: Vec<(String, String)>,
    /// The text of [`Contents::not_used`].
    pub not_used: Vec<String>,
}

/// What the sticks besides the one with the keys bring, for [`Station::recover`] and [`Station::restore`].
pub struct Others {
    /// Those of the keys, oldest first, with the ones that were known before.
    pub registrations: Vec<OldFile>,
    /// As in [`Brought`]. The names say which stick.
    pub exports: Vec<(String, Interchange)>,
    pub unread: Vec<(String, String)>,
}

/// What the signers' exports on a stick say about the keys that a restore or a recover brings back.
pub struct UsedLeaves {
    pub exports: Vec<Interchange>,
    /// A line for each file. Those that were not used start with WARNING.
    pub notes: Vec<String>,
}

impl Station<'_> {
    /// The exports of this chain with the leaves of `keys`, from the files in the top folder of `stick`. If a key was
    /// `in_signer`, every file has to be readable and every key has to be in one, or the operator says that it was in no
    /// signer. Nothing is left out without a word.
    pub(super) fn used_leaves(
        &self,
        stick: &str,
        exports: Vec<(String, Interchange)>,
        unread: &[(String, String)],
        keys: &[output::KeyEntry],
        network: &Network,
        in_signer: bool,
    ) -> Result<UsedLeaves, String> {
        let mut notes: Vec<String> =
            unread.iter().map(|(name, why)| format!("WARNING: {name} was not read: {why}")).collect();
        let mut used = Vec::new();
        for (name, e) in exports {
            let has = |k: &output::KeyEntry| e.pubkeys().iter().any(|p| hex::encode(p) == k.pubkey);
            if e.check_chain(&network.genesis_validators_root).is_err() {
                notes.push(format!("WARNING: {name} was not used: it is for another chain than {}", network.name));
            } else if !keys.iter().any(has) {
                notes.push(format!("WARNING: {name} was not used: it has none of these keys"));
            } else {
                notes.push(format!("The used leaves in {name} (EIP-8559) are taken over."));
                used.push(e);
            }
        }
        if in_signer {
            all_read(unread)?;
            let listed =
                |m: &&output::KeyEntry| used.iter().any(|e| e.pubkeys().iter().any(|p| hex::encode(p) == m.pubkey));
            let missing: Vec<u32> = keys.iter().filter(|m| !listed(m)).map(|m| m.account).collect();
            if missing.len() == keys.len() {
                return Err(format!(
                    "the top folder of the {stick} has no EIP-8559 export with these keys. Export the used leaves from \
                     the signer, put the file there and start again. Nothing was erased"
                ));
            }
            if !missing.is_empty() {
                self.say(&format!("The export does not have the keys with index {}.", output::ranges(&missing)));
                if !self.yes_or_no("Were these keys in no signer?")? {
                    return Err("export the used leaves of every signer that has these keys. Nothing was erased".into());
                }
            }
        }
        Ok(UsedLeaves { exports: used, notes })
    }

    /// For a recover from a backup stick, which has no place for a signer's export: reads the stick that has it.
    pub(super) fn export_stick(&self) -> Result<Contents, String> {
        let before = self.disk_names();
        self.say("\nPut the signer's export (EIP-8559) in the top folder of a USB stick, on your");
        self.say("online computer. Then insert that stick here. The station only reads it.");
        self.ask_or_menu("[Enter] when it is in")?;
        let d = self.pick_disk("", &|d| d.luks.is_some().then_some(""), &before)?;
        let read = stick::read(&self.host.open_public(&d, true)?, &self.export_room);
        self.host.close_all()?;
        Ok(read?.without_lists())
    }

    /// Registrations that `known` lacks, from other PUBLIC sticks: every registration goes to the stick that was in then.
    /// Without them a leaf is not known as used, and a key could be linked to a second validator. A signer's export can be
    /// on such a stick, or alone on one: [`Station::used_leaves`] decides about those. Leaves no stick open.
    pub(super) fn other_sticks(&self, keys: &[output::KeyEntry], mut known: Vec<OldFile>) -> Result<Others, String> {
        let (mut exports, mut unread) = (Vec::new(), Vec::new());
        let mut sticks = 0;
        self.say("\nEvery registration is on the PUBLIC stick that was in at that time.");
        while self.yes_or_no(ONE_MORE)? {
            let before = self.disk_names();
            self.say("Insert that stick (it is only read).");
            self.ask_or_menu("[Enter] when it is in")?;
            let d = self.pick_disk("other PUBLIC", &|d| d.luks.is_some().then_some(""), &before)?;
            let root = self.host.open_public(&d, true)?;
            let found = stick::read_extra(&root, &self.export_room)
                .and_then(|c| Ok((stick::registrations(&root, &c.runs, keys)?, c)));
            self.host.close_all()?;
            let (registrations, c) = found?;
            sticks += 1;
            let mut new = 0;
            for f in registrations {
                // Equal content under another name counts: it can be the newest again after a change and back.
                let same_name = known.iter().find(|k| k.name == f.name);
                if same_name.is_some_and(|k| k.bytes == f.bytes) {
                    continue;
                }
                if same_name.is_some() {
                    return Err(format!(
                        "{} differs from the file of that name on another stick. One of them is damaged. Nothing was \
                         erased",
                        f.name
                    ));
                }
                new += 1;
                known.push(f);
            }
            self.say(&format!("{new} new registration files of these keys."));
            let not_used = c.not_used();
            for (name, e) in c.exports {
                self.say(&format!("Used leaves  {name} (EIP-8559)"));
                exports.push((format!("{name} (extra stick {sticks})"), e));
            }
            for (name, why) in c.unread {
                self.say(&format!("NOT READ     {name}: {why}"));
                unread.push((format!("{name} (extra stick {sticks})"), why));
            }
            not_used.iter().for_each(|l| self.say(l));
            self.say("You can remove the stick.\n");
        }
        known.sort_by_key(|f| f.time);
        Ok(Others { registrations: known, exports, unread })
    }

    /// Why the station does not erase the stick `d`: it has registrations, which can be the only list of leaves that keys
    /// have used. It mounts the stick.
    fn has_registrations(&self, d: &Disk) -> Option<String> {
        d.fs.as_ref().filter(|f| f.kind.usable())?;
        let root = self.host.open_public(d, true).ok()?;
        let runs = match stick::read_runs(&root) {
            Ok(r) => r,
            Err(e) => return Some(format!("the station cannot see if it has registrations: {e}")),
        };
        let run = runs.iter().find(|r| root.join(&r.folder).join(REG_DIR).is_dir())?;
        Some(format!("it has registrations of earlier keys ({})", printable(&run.folder, 60)))
    }

    /// Reads an earlier PUBLIC USB for recover.
    pub fn earlier(&self, root: &FsPath) -> Result<Earlier, String> {
        let c = stick::read(root, &self.export_room)?.without_lists();
        // Before any question: these files can be the only list of used leaves.
        c.runs.iter().try_for_each(stick::Run::registrations_read)?;
        let not_used = c.not_used();
        let mut with_keys = Vec::new();
        for r in &c.runs {
            match &r.keys {
                Ok(k) if !k.is_empty() => with_keys.push((r, k)),
                Ok(_) => {}
                Err(_) if r.older => self.say(&format!("{} is of an older pqkeygen version.", r.folder)),
                Err(e) => self.say(&format!("{} cannot be read: {e}", r.folder)),
            }
        }
        let pick = match with_keys.len() {
            0 if let Some(r) = c.runs.iter().find(|r| r.older) => {
                return Err(format!(
                    "{} is of an older pqkeygen version. Recover its keys with that version",
                    r.folder
                ));
            }
            0 => return Err(format!("no folder {FOLDER}* with a {MANIFEST} on that stick")),
            1 => 0,
            _ => {
                for (i, (r, k)) in with_keys.iter().enumerate() {
                    self.say(&format!("  {}  {} ({} keys)", i + 1, r.folder, k.len()));
                }
                loop {
                    let n: usize = self.number("Number of the folder to recover", 1)?;
                    if (1..=with_keys.len()).contains(&n) {
                        break n - 1;
                    }
                }
            }
        };
        let keys = with_keys[pick].1.clone();
        let registrations = stick::registrations(root, &c.runs, &keys)?;
        let chain_id = keys[0].chain_id;
        let network = match (network::by_chain_id(chain_id), c.network) {
            (Some(n), _) => n,
            (None, Some(n)) if n.chain_id == chain_id => n,
            _ => {
                return Err(format!(
                    "the keys are for chain id {chain_id}, which is not built in. Put the network's {NETWORK_FILE} in \
                     the top folder of that stick"
                ));
            }
        };
        let (exports, unread) = (c.exports, c.unread);
        Ok(Earlier { network, keys, registrations, histories: Vec::new(), exports, unread, not_used })
    }
}

impl Earlier {
    /// Puts the registrations on the new KEYSTORE USB, and their leaves into used-leaf files that wait for the keys. The
    /// keys then take over those files. `time` is the time of the new run.
    pub fn store(&self, ks_root: &FsPath, time: u64) -> Result<usize, String> {
        let keys_dir = ks_root.join(KEYS_DIR);
        let dir = ks_root.join(REG_DIR);
        for d in [&keys_dir, &dir] {
            pqkeygen_core::ckpt::create_private_dir(d).map_err(|e| e.to_string())?;
        }
        let mut leaves = 0;
        for k in &self.keys {
            let pubkey = hex::decode_array::<40>(&k.pubkey).ok_or("pubkey")?;
            let mut h = Interchange::new(self.network.genesis_validators_root);
            h.add_key(&pubkey);
            let of_key =
                self.registrations.iter().flat_map(|f| &f.entries).filter(|e| e.registration.xmss_pubkey == pubkey);
            let used: std::collections::BTreeSet<_> =
                of_key.map(|e| (e.registration.leaf, e.registration.leaf)).collect();
            self.histories.iter().for_each(|other| h.merge(&pubkey, other));
            if used.is_empty() && h.is_unused() {
                continue;
            }
            leaves += used.len();
            h.add_ranges(&pubkey, &used.into_iter().collect::<Vec<_>>());
            let name = output::Names::new(&k.key_path().map_err(|e| e.to_string())?, time).signing_protection();
            protection::write(&keys_dir.join(name), &h).map_err(|e| e.to_string())?;
        }
        for (n, f) in self.registrations.iter().enumerate() {
            // The old order, before anything the new run signs.
            let name = register::file_name(time.saturating_sub((self.registrations.len() - n) as u64));
            let text = pqkeygen_core::register::write_entries(&f.entries);
            pqkeygen_core::ckpt::write_private(&dir.join(name), text.as_bytes()).map_err(|e| e.to_string())?;
        }
        output::sync_dir(&dir).map_err(|e| e.to_string())?;
        Ok(leaves)
    }
}

#[cfg(test)]
mod tests {
    use super::{PAGE, pages};

    #[test]
    fn a_page_fits_on_the_screen() {
        let plain = "x".repeat(70);
        let changed = format!("{plain}\n{}", "y".repeat(121));
        let sizes = |e: &str, n: usize, size| -> Vec<usize> {
            let p = pages(vec![e.to_string(); n], size);
            assert!(p.concat().len() == n && p.concat().iter().all(|l| l == e));
            p.iter().map(Vec::len).collect()
        };
        assert_eq!(sizes(&plain, 45, (0, 0)), [20, 20, 5]);
        // Three rows each on 80 columns, two on 160.
        assert_eq!(sizes(&changed, 14, (0, 0)), [6, 6, 2]);
        assert_eq!(sizes(&changed, 14, (25, 160)), [10, 4]);
        assert_eq!(sizes(&changed, 45, (200, 160)), [PAGE, PAGE, 5]);
        assert_eq!(sizes(&changed, 2, (3, 10)), [1, 1], "a tiny window still shows them all");
        assert!(pages(vec![], (0, 0)).is_empty());
    }
}
