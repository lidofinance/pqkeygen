//! Registration on the station, and the USB sticks it works with: the one from an online computer and the PUBLIC USB.

use std::path::{Path as FsPath, PathBuf};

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
use crate::register::{self, Job, Old, REG_DIR};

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

fn id(d: &Disk) -> Option<(u32, u64)> {
    d.fs.as_ref().map(|f| (f.serial, d.bytes))
}

/// The PUBLIC USB: its mount point and the station's folder on it, the only place it writes to.
pub struct Public {
    pub root: PathBuf,
    pub dir: PathBuf,
}

/// Validators on one page of the list.
const PAGE: usize = 20;
/// Bytes for one registration, with the older copies of the file that grow with it.
const REGISTRATION_BYTES: u64 = 64 << 10;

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

/// Fails if a key of `runs` has one of the indices and comes from this BIP-39 seed. Its used-leaf file is on another
/// stick, and a second file for the same key would not know those leaves.
pub fn check_older(runs: &[Run], chain_id: u32, accounts: &[u32], seed: &[u8]) -> Result<(), String> {
    for run in runs {
        let keys = run.keys.as_ref().map_err(|e| {
            format!(
                "{} on the stick cannot be read: {e}. It may say which indices this mnemonic has used. Repair or move \
                 that folder, or use another stick",
                run.folder
            )
        })?;
        let mut used = Vec::new();
        for k in keys.iter().filter(|k| k.chain_id == chain_id && k.role == 0 && accounts.contains(&k.account)) {
            let path = k.key_path().map_err(|e| e.to_string())?;
            let p = output::public_param(seed, &path, k.b).map_err(|e| e.to_string())?;
            if k.pubkey.starts_with(&hex::encode(&p)) {
                used.push(k.account);
            }
        }
        if !used.is_empty() {
            return Err(format!(
                "this mnemonic has already made the keys with index {} (folder {}). They may have used one-time leaves \
                 that a new file would not know. Take indices that are free, or use recover for the old keys",
                output::ranges(&used),
                run.folder
            ));
        }
    }
    Ok(())
}

impl Station<'_> {
    /// A question with no default.
    pub fn yes_or_no(&self, question: &str) -> Result<bool, String> {
        loop {
            match self.ask(&format!("{question} [y/n]: "))?.as_str() {
                "y" | "yes" => return Ok(true),
                "n" | "no" => return Ok(false),
                "m" => return Err(CANCEL.into()),
                _ => {}
            }
        }
    }

    /// Reads the stick from the online computer, read-only, before any secret is typed and with no other stick open.
    pub fn bring(&self) -> Result<Brought, String> {
        loop {
            self.screen("files from your online computer");
            self.say("A USB stick can bring these files, in its top folder:");
            self.say(&format!("  {LIST_FILE} or a deposit_data file   the validators"));
            self.say(&format!("  {NETWORK_FILE}                             a network that is not built in"));
            self.say("The station only reads this stick. It can be your PUBLIC stick.\n");
            if self.ask("[y] the stick is in, read it   [Enter] go on without: ")? != "y" {
                return Ok(Brought::default());
            }
            match self.read_stick() {
                Ok(Some(b)) => return Ok(b),
                Ok(None) => {}
                Err(e) if e == CANCEL || e.starts_with("terminal:") => return Err(e),
                Err(e) => {
                    self.say(&format!("\nThe station cannot use these files: {e}."));
                    self.ask("[Enter] try again: ")?;
                }
            }
        }
    }

    fn read_stick(&self) -> Result<Option<Brought>, String> {
        let d = self.pick_disk("", &|_| None, &self.disk_names())?;
        let root = self.host.open_public(&d, true)?;
        let read = stick::read(&root);
        self.host.close_all()?;
        let Contents { network, mut lists, exports, unread, runs } = read?;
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
            let n = self.ask("Number of the file to use ([Enter] none): ")?;
            let i = n.parse::<usize>().ok().and_then(|n| n.checked_sub(1)).filter(|&i| i < lists.len());
            i.map(|i| lists.remove(i))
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
        if network.is_none() && exports.is_empty() && unread.is_empty() && runs.is_empty() {
            return Err(format!("the top folder has neither {LIST_FILE}, a deposit_data file nor {NETWORK_FILE}"));
        }
        self.screen("files from your online computer");
        if let Some(n) = &network {
            self.say(&format!("Network      {} (chain id {})", n.name, n.chain_id));
        }
        match (&file, &network) {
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
        for (name, _) in &exports {
            self.say(&format!("Used leaves  {name} (EIP-8559)"));
        }
        for (name, why) in &unread {
            self.say(&format!("NOT READ     {name}: {why}"));
        }
        if !runs.is_empty() {
            self.say(&format!("Earlier runs {} folders {FOLDER}*", runs.len()));
        }
        if self.ask("\n[Enter] use this   [n] no, read a stick again: ")? == "n" {
            return Ok(None);
        }
        Ok(Some(Brought { stick: id(&d), network, file, exports, unread, runs, in_signer: false }))
    }

    /// The PUBLIC USB for the run `state`, with `need` free bytes. A FAT32 or exFAT stick is used as it is: the station
    /// writes to its own folder only. It erases a stick only if that is not possible or the operator asks for it.
    /// `older` checks the folders of earlier runs on the stick.
    pub fn public_usb(
        &self,
        keystore: &Disk,
        state: &State,
        need: u64,
        brought: &Brought,
        older: &dyn Fn(&[Run]) -> Result<(), String>,
    ) -> Result<Public, String> {
        self.screen("PUBLIC USB");
        let before = self.disk_names();
        self.say("Insert the PUBLIC USB stick. It gets the public keys, the caches and the registrations, no secrets.");
        self.say("A FAT32 or exFAT stick is used as it is. Leave the KEYSTORE USB in.");
        self.ask("[Enter] when it is in: ")?;
        loop {
            let hide = |d: &Disk| if d.name == keystore.name { Some("") } else { never_erased(d) };
            let d = self.pick_disk("PUBLIC", &hide, &before)?;
            let as_it_is = match &d.fs {
                Some(fs) if fs.kind.usable() => {
                    let opened = self.host.open_public(&d, false);
                    opened.and_then(|root| self.fits(&root, state, need).map(|(found, free)| (root, found, free)))
                }
                Some(fs) => Err(format!("it has {}", fs.kind.name())),
                None => Err("it has no FAT32 or exFAT file system".into()),
            };
            let answer = match as_it_is {
                Ok((root, found, free)) => {
                    let folder = state.folder();
                    older(&stick::read_runs(&root)?)?;
                    let fs = d.fs.as_ref().expect("usable").kind.name();
                    self.say(&format!("\n{} is {fs} with {} free.", d.name, human_bytes(free)));
                    self.say(&if found {
                        format!("It has the folder of this run, {folder}. The station completes it.")
                    } else {
                        format!("The station adds the folder {folder}. The other files stay as they are.")
                    });
                    let a = self.ask("[Enter] use it   [f] erase and format it   [o] another stick   [m] menu: ")?;
                    if a.is_empty() {
                        let dir = root.join(folder);
                        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                        return Ok(Public { root, dir });
                    }
                    a
                }
                Err(why) => {
                    self.say(&format!("\n{} cannot be used as it is: {why}.", d.name));
                    self.ask("[o] another stick   [f] erase and format this one   [m] menu: ")?
                }
            };
            match answer.as_str() {
                "m" => return Err(CANCEL.into()),
                "f" if brought.is_stick(&d) || (state.list_stick.is_some() && state.list_stick == id(&d)) => {
                    self.say("The validators came from this stick, so the station does not erase it.");
                }
                "f" => {
                    self.confirm_erase(&d)?;
                    self.still_there(&d)?;
                    let root = self.host.format_public(&d)?;
                    let free = self.host.free_bytes(&root)?;
                    if free < need {
                        return Err(format!("{} is too small: {} needed", d.name, human_bytes(need)));
                    }
                    let dir = root.join(state.folder());
                    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                    self.say(&format!("PUBLIC USB ready: {} (FAT32, label {}).", d.name, super::PUBLIC_LABEL));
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
            let a = self.ask(&format!("Number{default} ([m] menu): "))?;
            let pick = match a.as_str() {
                "m" => return Err(CANCEL.into()),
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
    /// the operator has to bring one through the menu.
    pub(super) fn register_after_build(
        &self,
        ks: Opened,
        public: &Public,
        state: &mut State,
        password: &str,
    ) -> Result<Next, String> {
        let list = state.list()?.ok_or("no list of validators")?;
        self.screen("register keys");
        if self.yes_or_no(IN_SIGNER)? {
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
        let mut brought = self.bring()?;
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
        let ks = self.open_luks(Want::Keystore, false, None)?;
        register::may_sign(&ks.root)?;
        let mut state = State::load(&ks.root)?.ok_or("no station run on this USB")?;
        let net = self.contract(&mut state, &ks.root)?;
        if !brought.in_signer {
            // An export of another chain is no reason to stop, if the keys are in no signer.
            brought.exports.retain(|(_, e)| e.check_chain(&net.genesis_validators_root).is_ok());
        }
        if state.had_exports && brought.exports.is_empty() {
            self.screen("register keys");
            self.say("The stick at the start of this run had used-leaf files (EIP-8559). There is none now.");
            self.say("A key that signs twice at one leaf can be forged.");
            if !self.yes_or_no("Are you sure that no other tool or signer has used these keys?")? {
                return Err("put that stick in, and use 6 again. Nothing was signed".into());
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
            None => state
                .list()?
                .ok_or(format!("no validators: put {LIST_FILE} or a deposit_data file on a stick and start again"))?,
        };
        let manifest = read_manifest(&ks.root)?;
        let keystore = manifest.keys.iter().find_map(|k| k.keystore.as_ref()).ok_or("no finished keys on this USB")?;
        let password = self.keystore_password(Some(&ks.root.join(KEYS_DIR).join(keystore)), None)?;
        let public = self.public_usb(&ks.disk, &state, registration_need(&list), &brought, &|_| Ok(()))?;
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
                "this KEYSTORE USB has no finished key for index {}. Nothing was signed. The indices of the list must be \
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
        for p in &plan {
            let pubkey = hex::decode_array::<40>(&entry(p.path.account).expect("checked").pubkey).expect("checked");
            let has = exports.iter().any(|(_, e)| e.pubkeys().contains(&pubkey));
            if brought.in_signer && !has && p.old.is_none() {
                return Err(format!(
                    "the signer's export does not have the key with index {}. Nothing was signed. Register the keys that \
                     are in no signer on their own",
                    p.path.account
                ));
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
        self.say(
            "\nCompare the contract and the value with the page of the network, and the list code with the one that",
        );
        self.say("validators-file printed.");
        let pages = plan.len().div_ceil(PAGE);
        for (n, page) in plan.chunks(PAGE).enumerate() {
            if self.ask(&format!("[Enter] show the validators, page {} of {pages}   [m] menu: ", n + 1))? == "m" {
                return Err(CANCEL.into());
            }
            self.say("\n index  validator (BLS)");
            for p in page {
                self.say(&register::lines(p, entry(p.path.account).map(|k| k.pubkey.as_str())));
            }
        }
        for page in register::kept(&job, &old, &list)?.chunks(PAGE) {
            if self.ask("[Enter] show registrations from before, which the new file has too   [m] menu: ")? == "m" {
                return Err(CANCEL.into());
            }
            page.iter().for_each(|l| self.say(l));
        }
        if plan.iter().any(|p| !p.changes.is_empty())
            && self.ask("\nSome entries CHANGED, see above. Type CHANGE if that is right: ")? != "CHANGE"
        {
            return Err(CANCEL.into());
        }
        let to_sign = plan.iter().filter(|p| p.old.is_none()).count();
        let what = match to_sign {
            0 => "All keys have signed before. Type yes to write their registrations".to_string(),
            n => format!("Type yes to sign for {n} validators"),
        };
        if self.ask(&format!("\n{what}: "))? != "yes" {
            return Err(CANCEL.into());
        }
        let need = registration_need(&list);
        let free = self.host.free_bytes(ks_root)?;
        if free < need {
            return Err(format!(
                "the KEYSTORE USB has {} free, but {} are needed. Nothing was signed",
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
        if state.had_exports {
            state.had_exports = false;
            state.save(ks_root)?;
        }

        let mut load = |p: &pqkeygen_core::derive::Path| register::load_keystore(ks_root, p, password);
        let guard = || match self.host.is_mounted(ks_root) {
            true => Ok(()),
            false => Err("the KEYSTORE USB is not mounted any more; was it pulled?".to_string()),
        };
        let say = |l: &str| self.say(&format!("  {l}"));
        let done = register::carry_out(&job, &old, &plan, &mut load, &guard, &say)?;

        let mut other: Option<Public> = None;
        while let Err(e) = copy_registrations(ks_root, &other.as_ref().unwrap_or(public).dir) {
            self.say(&format!("\nWriting to the PUBLIC USB failed: {e}"));
            self.say("The registrations are safe on the KEYSTORE USB. Nothing has to be signed again.");
            self.ask("[Enter] take another PUBLIC stick: ")?;
            other = Some(self.public_usb(&ks.disk, state, need, brought, &|_| Ok(()))?);
        }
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
        self.say(&format!("File on the PUBLIC USB: {}/{REG_DIR}/{name}", state.folder()));
        self.say("It has every registration of these keys for this contract. Its sha256, write it down:");
        self.say(&grouped(&done.sha256));
        self.say("\nNext, on your online computer: pqkeygen check-registration, then send each calldata from the");
        self.say("validator's withdrawal address. If a call fails, send the same calldata again. Import the keys into");
        self.say("your signer after that, with the signing_protection files as they are now on the KEYSTORE USB.");
        let what = match state.backups.iter().filter(|b| b.old).count() {
            0 => "make a backup",
            n => {
                let since = if new_leaves { "" } else { ", unless you have updated them since" };
                self.say(&format!("\nWARNING: {n} backup{} of these keys {} now out of date{since}.", s(n), are(n)));
                self.say("An old backup does not know the leaves that were used. Update it now, or destroy it.");
                "update the backups"
            }
        };
        let a = self.ask(&format!("\n[b] {what}   [Enter] eject the USB disks: "))?;
        self.end(ks, a == "b")
    }
}

fn s(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

fn are(n: usize) -> &'static str {
    if n == 1 { "is" } else { "are" }
}

const IN_SIGNER: &str = "Is any of the keys already in a validator client or signer?";

fn registration_need(list: &List) -> u64 {
    (1 << 20) + REGISTRATION_BYTES * list.links().len() as u64
}

/// Why the station never erases this disk.
pub fn never_erased(d: &Disk) -> Option<&'static str> {
    match d.luks.as_deref() {
        Some(super::KEYSTORE_LABEL) => {
            Some("a KEYSTORE USB. It can have the only list of used leaves, so the station never erases it")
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
                problems.push(format!("PUBLIC USB: {} is missing or differs. Use 6 to write it again", f.name));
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
    /// The registrations of those keys, by file.
    pub registrations: Vec<Vec<pqkeygen_core::register::Entry>>,
    /// From a backup stick: the used-leaf files.
    pub histories: Vec<Interchange>,
}

impl Station<'_> {
    /// Reads an earlier PUBLIC USB for recover.
    pub fn earlier(&self, root: &FsPath) -> Result<Earlier, String> {
        output::check_layout(root).map_err(|e| printable(&e.to_string(), 300))?;
        let c = stick::read(root)?;
        let mut with_keys = Vec::new();
        for r in &c.runs {
            match &r.keys {
                Ok(k) if !k.is_empty() => with_keys.push((r, k)),
                Ok(_) => {}
                Err(e) => self.say(&format!("{} cannot be read: {e}", r.folder)),
            }
        }
        let pick = match with_keys.len() {
            0 => return Err(format!("no folder {FOLDER}* with a {MANIFEST} on that USB")),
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
                     the top folder of that USB"
                ));
            }
        };
        let registrations = registrations.into_iter().map(|f| f.entries).collect();
        Ok(Earlier { network, keys, registrations, histories: Vec::new() })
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
            let of_key = self.registrations.iter().flatten().filter(|e| e.registration.xmss_pubkey == pubkey);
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
        for (n, entries) in self.registrations.iter().enumerate() {
            // The old order, before anything the new run signs.
            let name = register::file_name(time.saturating_sub((self.registrations.len() - n) as u64));
            let text = pqkeygen_core::register::write_entries(entries);
            pqkeygen_core::ckpt::write_private(&dir.join(name), text.as_bytes()).map_err(|e| e.to_string())?;
        }
        output::sync_dir(&dir).map_err(|e| e.to_string())?;
        Ok(leaves)
    }
}
