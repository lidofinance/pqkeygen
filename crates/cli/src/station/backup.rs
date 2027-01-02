//! Backup sticks: the private files of a finished KEYSTORE USB without the caches, and the way back.
//!
//! A backup gets old, because every registration uses a leaf that it does not know. So a backup never signs
//! ([`register::may_sign`]), and [`Station::restore`] merges the leaves of the registrations on the PUBLIC USB and of a
//! signer's export into the used-leaf files before the new KEYSTORE USB may sign.
//!
//! Everything on a backup stick is in one folder. An update writes a second folder beside it and then swaps the two names
//! in one step, so a cut leaves the old content or the new one.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path as FsPath, PathBuf};

use pqkeygen_core::ckpt::{create_private_dir, write_private};
use pqkeygen_core::hex;
use pqkeygen_core::keystore::Keystore;
use pqkeygen_core::output::{self, KEYS_DIR, KeyEntry, MANIFEST, Manifest};
use pqkeygen_core::protection::Interchange;
use zeroize::Zeroizing;

use super::host::{BACKUP_LABEL, Disk, KEYSTORE_LABEL, human_bytes};
use super::registration::{
    Brought, Earlier, IN_SIGNER, Others, UsedLeaves, never_erased, registration_problems, root_problems,
};
use super::state::{Backup, RUN_RECORD, State};
use super::stick;
use super::{CANCEL, Next, Opened, Station, Want, copies_text, key_bytes, key_problems, now, read_manifest};
use crate::kill_point;
use crate::register::{self, Old, REG_DIR};

const DIR: &str = "backup";
/// The content of an update until it takes the place of [`DIR`], then the old one until it is removed.
const NEW_DIR: &str = "backup.new";
/// The most bytes of a backup: it is held in memory.
const MAX_BYTES: u64 = 256 << 20;

/// `2026-12-27 12:43 UTC`.
pub fn date(unix: u64) -> String {
    // Days to a date, with years that start in March.
    let z = (unix / 86400) as i64 + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let day = doy - (153 * mp + 2) / 5 + 1;
    format!("{year}-{month:02}-{day:02} {:02}:{:02} UTC", unix / 3600 % 24, unix / 60 % 60)
}

/// The unix time of `2026-12-29 14:49`, in UTC.
pub fn parse_date(text: &str) -> Option<u64> {
    let parts: Vec<u64> = text.split(['-', ' ', ':']).map(|p| p.parse().ok()).collect::<Option<_>>()?;
    let [year @ 2000..=2199, month @ 1..=12, day @ 1..=31, hour, minute] = parts[..] else { return None };
    // Years that start in March, as in `date`.
    let (y, m) = if month > 2 { (year, month - 3) } else { (year - 1, month + 9) };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + day - 1 - 719_468;
    let unix = days * 86400 + hour * 3600 + minute * 60;
    // Only a time that prints as it was typed: no 31 February, no 25:00.
    (date(unix) == format!("{text} UTC")).then_some(unix)
}

pub fn describe(b: &Backup) -> String {
    format!("backup {} of its run, made {}", b.number, date(b.made_unix))
}

/// The folder with the content of a backup stick.
pub fn folder(root: &FsPath) -> Result<PathBuf, String> {
    let dir = root.join(DIR);
    if dir.is_dir() { Ok(dir) } else { Err("this backup was cut before it was complete. Use 7 to update it".into()) }
}

/// The private files of a finished run, by their path in the KEYSTORE USB, without the run record.
struct Files(Vec<(String, Vec<u8>)>);

impl Files {
    /// Reads the files that `manifest` names and the registrations. Fails if they are not complete and consistent: such a
    /// backup would be of no use.
    fn read(root: &FsPath, manifest: &Manifest, state: &State) -> Result<Self, String> {
        let gvr = state.net()?.genesis_validators_root;
        let keys = manifest.keys.iter();
        let mut bad: Vec<String> =
            keys.flat_map(|m| key_problems(root, manifest, m, None, Some(&gvr), false)).collect();
        bad.extend(output::unlisted(root, manifest).map_err(|e| e.to_string())?);
        bad.extend(registration_problems(root, manifest, None));
        if manifest.keys.is_empty() || !bad.is_empty() {
            let why = if bad.is_empty() { "it has no keys".into() } else { bad.join("; ") };
            return Err(format!("the files on this stick have problems, use 4 to check it: {why}"));
        }
        let mut names = vec![MANIFEST.to_string()];
        for k in &manifest.keys {
            names.extend(k.keystore.iter().chain(&k.signing_protection).map(|n| format!("{KEYS_DIR}/{n}")));
        }
        let mut v = Vec::new();
        let mut left = MAX_BYTES;
        for n in names {
            let bytes = output::read_untrusted(&root.join(&n), left).map_err(|e| e.to_string())?;
            left -= bytes.len() as u64;
            v.push((n, bytes));
        }
        for f in Old::read(root)?.files {
            left = left.checked_sub(f.bytes.len() as u64).ok_or("the registrations are too large for a backup")?;
            v.push((format!("{REG_DIR}/{}", f.name), f.bytes));
        }
        Ok(Self(v))
    }

    fn bytes(&self) -> u64 {
        self.0.iter().map(|f| f.1.len() as u64).sum()
    }

    fn get(&self, name: &str) -> Option<&[u8]> {
        self.0.iter().find(|f| f.0 == name).map(|f| f.1.as_slice())
    }

    /// The used-leaf file of a key.
    fn history(&self, k: &KeyEntry, state: &State) -> Result<Interchange, String> {
        let name = k.signing_protection.as_ref().ok_or_else(|| format!("{}: no signing_protection file", k.path))?;
        let bytes = self.get(&format!("{KEYS_DIR}/{name}")).ok_or_else(|| format!("{name} is missing"))?;
        Interchange::parse(bytes, &state.net()?.genesis_validators_root).map_err(|e| format!("{name}: {e}"))
    }

    fn is_keystore_password(&self, p: &str) -> bool {
        let first = self.0.iter().find(|f| f.0.starts_with(&format!("{KEYS_DIR}/keystore-")));
        let text = first.and_then(|f| std::str::from_utf8(&f.1).ok());
        text.and_then(|t| Keystore::from_json(t).ok()).is_some_and(|k| k.check_password(p).is_ok())
    }

    /// Writes the files and `state` as the content of the backup stick at `root`, in place of what it has.
    fn write(&self, root: &FsPath, state: &State) -> Result<(), String> {
        let (new, dir) = (root.join(NEW_DIR), root.join(DIR));
        let io = |p: &FsPath, e: std::io::Error| format!("{}: {e}", p.display());
        let clear = || if new.exists() { std::fs::remove_dir_all(&new).map_err(|e| io(&new, e)) } else { Ok(()) };
        let sync = |d: &FsPath| output::sync_dir(d).map_err(|e| e.to_string());
        clear()?;
        let folders = [new.join(KEYS_DIR), new.join(REG_DIR), new.clone()];
        for d in &folders {
            create_private_dir(d).map_err(|e| e.to_string())?;
        }
        let record = (RUN_RECORD.to_string(), state.to_json().into_bytes());
        for (name, bytes) in self.0.iter().chain([&record]) {
            let p = new.join(name);
            let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&p).map_err(|e| io(&p, e))?;
            f.write_all(bytes).and_then(|_| f.sync_all()).map_err(|e| io(&p, e))?;
            // So that the comparison reads the stick and not the memory.
            unsafe { libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) };
            kill_point("backup file written");
        }
        folders.iter().try_for_each(|d| sync(d))?;
        for (name, bytes) in self.0.iter().chain([&record]) {
            let back = output::read_untrusted(&new.join(name), bytes.len() as u64).map_err(|e| e.to_string())?;
            if back != *bytes {
                return Err(format!("{name} reads back with other bytes. Do not use this stick"));
            }
        }
        kill_point("backup complete");
        swap(&new, &dir).map_err(|e| io(&dir, e))?;
        sync(root)?;
        kill_point("backup swapped");
        clear()?;
        sync(root)
    }
}

/// Gives `new` the name `dir`. If there is a `dir`, it gets the name `new` in the same step.
fn swap(new: &FsPath, dir: &FsPath) -> std::io::Result<()> {
    if !dir.exists() {
        return std::fs::rename(new, dir);
    }
    let [a, b] = [new, dir].map(|p| std::ffi::CString::new(p.as_os_str().as_bytes()).expect("no NUL"));
    let flags = libc::RENAME_EXCHANGE;
    match unsafe { libc::syscall(libc::SYS_renameat2, libc::AT_FDCWD, a.as_ptr(), libc::AT_FDCWD, b.as_ptr(), flags) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// Every leaf of `ranges` is in `known`.
fn has_all(known: &[(u32, u32)], ranges: &[(u32, u32)]) -> bool {
    let mut known = known.to_vec();
    known.sort_unstable();
    ranges.iter().all(|&(first, last)| {
        let mut next = u64::from(first);
        for &(a, b) in &known {
            if u64::from(a) <= next {
                next = next.max(u64::from(b) + 1);
            }
        }
        next > u64::from(last)
    })
}

/// The run record of a KEYSTORE USB that can be backed up.
fn finished_run(root: &FsPath) -> Result<State, String> {
    register::may_sign(root)?;
    let state = State::load(root)?.ok_or("no station run on this stick")?;
    if !state.finished {
        let how = if super::tee::kept_job(root)?.is_some() { "9 to go on with" } else { "5 to resume" };
        return Err(format!("the run on this stick has not finished. Use {how} it, then make the backup"));
    }
    Ok(state)
}

/// The run record, the manifest and the files of a backup stick.
fn content(root: &FsPath) -> Result<(State, Backup, Manifest, Files), String> {
    let dir = folder(root)?;
    let state = State::load(&dir)?.ok_or("no run record on this stick")?;
    let mark = state.backup.ok_or("this stick is not a backup")?;
    let manifest = read_manifest(&dir)?;
    let files = Files::read(&dir, &manifest, &state)?;
    Ok((state, mark, manifest, files))
}

/// What recover needs of a backup stick: the keys and all used leaves.
pub fn earlier(root: &FsPath) -> Result<Earlier, String> {
    let (state, _, manifest, files) = content(root)?;
    let histories = manifest.keys.iter().map(|k| files.history(k, &state)).collect::<Result<_, _>>()?;
    let registrations = Old::read(&folder(root)?)?.files;
    let (exports, unread, not_used) = (Vec::new(), Vec::new(), Vec::new());
    Ok(Earlier { network: state.net()?, keys: manifest.keys, registrations, histories, exports, unread, not_used })
}

/// Fails if the backup stick at `root` is of another run, or knows a leaf or a registration that `files` lacks: the
/// KEYSTORE USB is then an old copy itself. Returns the backup's number, `None` for one that was cut before it had any
/// content.
fn may_update(root: &FsPath, files: &Files, state: &State) -> Result<Option<u32>, String> {
    if !root.join(DIR).exists() {
        return Ok(None);
    }
    let there = State::load(&root.join(DIR))?.ok_or("no run record on this stick")?;
    let mark = there.backup.ok_or("this stick is not a backup")?;
    if !there.same_run(state) {
        return Err(format!("this is a backup of another run, {}. Nothing was changed", there.folder()));
    }
    let (_, _, manifest, old) = content(root)?;
    for k in &manifest.keys {
        let pubkey = hex::decode_array::<40>(&k.pubkey).ok_or("pubkey")?;
        if !has_all(&files.history(k, state)?.history(&pubkey), &old.history(k, state)?.history(&pubkey)) {
            return Err(format!(
                "the backup knows leaves of the key with index {} that the KEYSTORE stick does not. The KEYSTORE stick \
                 may be an old copy: do not register with it. Nothing was changed",
                k.account
            ));
        }
    }
    let regs = old.0.iter().filter(|f| f.0.starts_with(REG_DIR));
    if let Some((n, _)) = regs.into_iter().find(|(n, b)| files.get(n) != Some(b)) {
        return Err(format!("the backup has {n}, but the KEYSTORE stick lacks it. Nothing was changed"));
    }
    Ok(Some(mark.number))
}

impl Station<'_> {
    /// Menu 7.
    pub(super) fn backup_menu(&self) -> Result<Next, String> {
        let ks = self.open_luks(Want::Keystore, false, None)?;
        self.back_up(ks)?;
        Ok(Next::Menu)
    }

    /// Makes or updates backups of the open KEYSTORE USB. It is closed before a backup stick is asked for, so one port is
    /// enough. At the end all sticks are closed.
    pub(super) fn back_up(&self, ks: Opened) -> Result<(), String> {
        let mut state = finished_run(&ks.root)?;
        let manifest = read_manifest(&ks.root)?;
        let files = Files::read(&ks.root, &manifest, &state)?;
        self.screen("backup");
        self.say("A backup has the keystores, the used leaves, the registrations and the run record. No caches.");
        self.say("It opens with the same keystore password. Make a new one, or update it, after every registration.");
        copies_text(&manifest).iter().for_each(|t| self.say(&format!("\n{t}")));
        let mut update = false;
        if !state.backups.is_empty() {
            self.say("\nBackups made of these keys:");
            for b in &state.backups {
                let old = if b.old { "   made before the last signatures" } else { "" };
                self.say(&format!("  {}   {}{old}", b.number, date(b.made_unix)));
            }
            update = self.ask_or_menu("\n[u] update a backup stick   [n] make a new one")? == "u";
        }
        let made_unix = now();
        let last = state.backups.iter().map(|b| b.number).max().unwrap_or(0);
        let mut numbers = last..=last;
        if !update {
            let count = loop {
                let n = self.number("\nHow many backup sticks, 1 to 9", 1u32)?;
                if (1..=9).contains(&n) {
                    break n;
                }
            };
            numbers = last + 1..=last + count;
            // Now, because the KEYSTORE USB can be out when a backup is complete. One too many does no harm.
            state.backups.extend(numbers.clone().map(|number| Backup { number, made_unix, old: false }));
            state.save(&ks.root)?;
        }
        self.host.close_all()?;
        let mut out = "Remove the KEYSTORE stick and insert the backup stick.";
        let mut number = *numbers.start();
        loop {
            state.backup = Some(Backup { number, made_unix, old: false });
            match self.one_backup(&files, &state, &ks.luks, update, out) {
                Ok(()) if update => {
                    if self.choose("[b] update one more backup   [Enter] go on")? != "b" {
                        return Ok(());
                    }
                }
                Ok(()) if number == *numbers.end() => {
                    self.ask("[Enter] go on: ")?;
                    return Ok(());
                }
                Ok(()) => {
                    number += 1;
                    self.ask(&format!("{} more to make. [Enter] go on: ", numbers.end() + 1 - number))?;
                }
                Err(e) if e == CANCEL || e.starts_with("terminal:") => return Err(e),
                Err(e) => {
                    self.host.close_all()?;
                    self.say(&format!("\nNO BACKUP: {e}"));
                    self.ask_or_menu("[Enter] take another stick")?;
                }
            }
            out = "Remove that stick and insert the next backup stick.";
        }
    }

    /// Writes one backup stick and closes it. `state` has the number for a new one.
    fn one_backup(&self, files: &Files, state: &State, luks: &str, update: bool, insert: &str) -> Result<(), String> {
        self.screen("backup");
        let before = self.disk_names();
        self.say("The KEYSTORE stick is closed. The backup stick can go into the same USB port.");
        self.say(insert);
        if !update {
            self.say("The stick will be erased and encrypted (LUKS2).");
        }
        self.ask_or_menu("[Enter] when it is in")?;
        let list = Brought { stick: state.list_stick, ..Brought::default() };
        let is_backup = |d: &Disk| d.luks.as_deref() == Some(BACKUP_LABEL);
        let hide = |d: &Disk| match update {
            true => (!is_backup(d)).then_some(""),
            false if is_backup(d) => Some("a backup stick already. To write to it, go to the menu, 7, u"),
            false => never_erased(d).or(list.is_stick(d).then_some("the stick with the validators")),
        };
        let d = self.pick_disk("backup", &hide, &before)?;
        let need = 3 * files.bytes() + (64 << 20);
        let mut state = state.clone();
        let backup = if update {
            let b = self.unlock(d, false, Some(luks))?;
            if let Some(n) = may_update(&b.root, files, &state)? {
                state.backup = state.backup.map(|b| Backup { number: n, ..b });
            }
            b
        } else {
            // The PUBLIC USB may still be in, and it looks like any other stick.
            if let Some(n) = self.in_use(&d) {
                return Err(format!("{} has {n}. It is a PUBLIC stick or the one with your files", d.name));
            }
            if d.bytes < need {
                return Err(format!("{} has {}, but {} are needed", d.name, human_bytes(d.bytes), human_bytes(need)));
            }
            let same = Some(("KEYSTORE stick", luks));
            self.format_luks(d, BACKUP_LABEL, &|p| files.is_keystore_password(p), same)?
        };
        if !self.host.is_mounted(&backup.root) {
            return Err("the backup stick is not mounted any more; was it pulled?".into());
        }
        let free = self.host.free_bytes(&backup.root)?;
        if free < files.bytes() + (1 << 20) {
            return Err(format!("the backup stick has only {} free", human_bytes(free)));
        }
        self.say("Writing, and reading every byte back...");
        files.write(&backup.root, &state)?;
        self.host.close_all()?;
        let mark = state.backup.as_ref().expect("a backup");
        self.screen("backup done");
        self.say(&format!("BACKUP {}: {}.", if update { "UPDATED" } else { "WRITTEN" }, describe(mark)));
        self.say(&format!("{} files, {}, all read back. The stick is closed: remove it and", files.0.len() + 1, {
            human_bytes(files.bytes())
        }));
        self.say("store it apart from the KEYSTORE stick. A backup never signs. Use 8 in the menu to restore it.\n");
        Ok(())
    }

    /// Menu 8: backup stick, PUBLIC USB (for the caches) and a new KEYSTORE USB. The backup is read first and closed, so
    /// two ports are enough.
    pub(super) fn restore(&self) -> Result<Next, String> {
        let backup = self.open_luks(Want::Backup, true, None)?;
        let (mut state, mark, manifest, files) = content(&backup.root)?;
        let keystore = manifest.keys[0].keystore.as_ref().ok_or("no keystore on this stick")?;
        let password = self.keystore_password(Some(&folder(&backup.root)?.join(KEYS_DIR).join(keystore)), None)?;
        self.host.close_all()?;

        self.screen("restore");
        self.say(&format!("{} keys on {}: {}.", manifest.keys.len(), state.network, describe(&mark)));
        self.say(
            "\nWARNING: this backup does not know the leaves that the keys used after that time. The station finds",
        );
        self.say("the registrations on your PUBLIC sticks. A key that was in a signer has used leaves that only the");
        self.say("signer's own export (EIP-8559) lists. A key that signs twice at one leaf can be forged.");
        self.say("If the power went during a registration, that one can be on the lost KEYSTORE");
        self.say("stick only, and the station cannot see it. Then make new keys instead.\n");
        let signed = self.yes_or_no(IN_SIGNER)?;
        self.screen("restore");
        self.say("Remove the backup stick. First the station reads the sticks that have only");
        self.say("registrations or a signer's export, then the PUBLIC stick with the caches of");
        self.say("these keys.");
        let others = self.other_sticks(&manifest.keys, Vec::new())?;
        self.screen("restore");
        if signed {
            self.say(
                "Put the signer's export (EIP-8559) in the top folder of the PUBLIC stick, on your online computer.",
            );
        }
        let before = self.disk_names();
        self.say(
            "Insert the PUBLIC stick with the caches of these keys (it is only read). It can have registrations too.",
        );
        if self.ask_or_menu("[Enter] when it is in   [n] I do not have it")? == "n" {
            self.say(
                "\nThen build the keys again: use 3 (recover) with your mnemonic and give it this backup stick in",
            );
            self.say("place of the PUBLIC stick. It keeps the used leaves of the backup.");
            self.ask("[Enter] back to the menu: ")?;
            return Ok(Next::Menu);
        }
        let public = self.pick_disk("PUBLIC", &|d| d.luks.is_some().then_some(""), &before)?;
        let from = self.host.open_public(&public, true)?;
        let mut found = self.newer(&from, &state, &manifest, &files, signed, others)?;

        self.screen("restore");
        self.say(&format!("All caches are there. {} registration files are newer than the backup.", found.files.len()));
        found.notes.iter().for_each(|w| self.say(w));
        let ks = self.stick_to_restore(&state, &manifest, &backup.luks, &public, &password)?;
        if keep_cut_restore(&ks.root, &state, &manifest, &files, &mut found)? {
            self.say("\nThis stick has used leaves from the restore that was cut. They are kept.");
        }
        let wrong = self.write_restored(&ks, &mut state, &manifest, &files, &found, &from, &password)?;

        self.screen("restored");
        self.say(&format!("RESTORED: {} keys on a new KEYSTORE stick, every key checked.", manifest.keys.len()));
        let warnings = found.notes.iter().filter(|n| n.starts_with("WARNING"));
        warnings.chain(&wrong).for_each(|w| self.say(&format!("\n{w}")));
        copies_text(&manifest).iter().for_each(|t| self.say(&format!("\n{t}")));
        self.say(
            "\nIf the old KEYSTORE stick turns up, destroy it. Two sticks that sign with the same keys can use one",
        );
        self.say("leaf twice. If a key signed anywhere else, get that signer's export before the key signs again.");
        let a = self.choose("\n[b] update the backup, or make a new one   [Enter] eject the USB disks")?;
        let next = "Next: destroy the old KEYSTORE stick if it turns up. Use only the new one.";
        self.end(ks, a == "b", &state, next)
    }

    /// Reads the PUBLIC USB at `from` for a restore: where the caches are, and what it knows that the backup does not.
    /// `others` is from the other sticks.
    #[allow(clippy::too_many_arguments)]
    fn newer(
        &self,
        from: &FsPath,
        state: &State,
        manifest: &Manifest,
        files: &Files,
        signed: bool,
        others: Others,
    ) -> Result<Newer, String> {
        let mut c = stick::read(from, &self.export_room)?.without_lists();
        let not_used = c.not_used();
        c.exports.extend(others.exports);
        c.unread.extend(others.unread);
        let mut caches = Vec::new();
        let mut none = Vec::new();
        for m in &manifest.keys {
            // A recovered key has its caches in the folder of the run before, under other names.
            let same = |k: &KeyEntry| {
                k.pubkey == m.pubkey && k.caches().iter().zip(m.caches()).all(|(a, b)| a.sha256 == b.sha256)
            };
            let runs = c.runs.iter().filter_map(|r| Some((r, r.keys.as_ref().ok()?)));
            let hit = runs.flat_map(|(r, keys)| keys.iter().map(move |k| (r, k))).find(|(_, k)| same(k));
            match hit {
                Some((r, k)) => caches.push(k.caches().map(|f| from.join(&r.folder).join(KEYS_DIR).join(&f.file))),
                None => none.push(m.account),
            }
        }
        if !none.is_empty() {
            return Err(format!(
                "this PUBLIC stick has no caches for index {}. Take the one with the folder {}, or use 3 (recover) with \
                 this backup stick. Nothing was erased",
                output::ranges(&none),
                state.folder()
            ));
        }
        let UsedLeaves { exports, mut notes } =
            self.used_leaves("PUBLIC stick", c.exports, &c.unread, &manifest.keys, &state.net()?, signed)?;
        notes.extend(not_used);
        let mut registrations = stick::registrations(from, &c.runs, &manifest.keys)?;
        registrations.extend(others.registrations);
        registrations.sort_by_key(|f| f.time);
        let mut newer: Vec<(String, Vec<u8>)> = Vec::new();
        for f in &registrations {
            let name = format!("{REG_DIR}/{}", f.name);
            let known = files.get(&name).or(newer.iter().find(|n| n.0 == name).map(|n| n.1.as_slice()));
            match known {
                Some(b) if b == f.bytes => {}
                Some(_) => {
                    return Err(format!(
                        "{} on a PUBLIC stick differs from the file of that name in the backup or on another stick. \
                         One of them is damaged. Nothing was erased",
                        f.name
                    ));
                }
                None => newer.push((name, f.bytes.clone())),
            }
        }
        let mut histories = Vec::new();
        for m in &manifest.keys {
            let pubkey = hex::decode_array::<40>(&m.pubkey).ok_or("pubkey")?;
            let mut h = files.history(m, state)?;
            let used = registrations.iter().flat_map(|f| &f.entries).map(|e| &e.registration);
            let used: Vec<_> = used.filter(|r| r.xmss_pubkey == pubkey).map(|r| (r.leaf, r.leaf)).collect();
            h.add_ranges(&pubkey, &used);
            exports.iter().for_each(|e| h.merge(&pubkey, e));
            histories.push(h);
        }
        Ok(Newer { caches, files: newer, histories, notes })
    }

    /// The new KEYSTORE USB of a restore, or the one on which this restore was cut.
    fn stick_to_restore(
        &self,
        state: &State,
        manifest: &Manifest,
        luks: &Zeroizing<String>,
        public: &Disk,
        password: &str,
    ) -> Result<Opened, String> {
        let before = self.disk_names();
        self.say(
            "\nLeave the PUBLIC stick in. Insert the new KEYSTORE stick. It will be erased and encrypted (LUKS2).",
        );
        self.say("If this restore was cut before, insert the same KEYSTORE stick again.");
        self.ask_or_menu("[Enter] when it is in")?;
        let lists = [Brought::from_stick(public), Brought { stick: state.list_stick, ..Brought::default() }];
        let hide = |d: &Disk| match d.luks.as_deref() {
            Some(KEYSTORE_LABEL) => None,
            _ if d.name == public.name => Some(""),
            _ => never_erased(d).or(lists.iter().any(|l| l.is_stick(d)).then_some("a stick with your files")),
        };
        let d = self.pick_disk("KEYSTORE", &hide, &before)?;
        if d.luks.as_deref() == Some(KEYSTORE_LABEL) {
            let name = d.name.clone();
            let ks = self.unlock(d, false, Some(luks))?;
            // A cut right after the formatting leaves an empty stick.
            return match State::load(&ks.root)? {
                Some(s) if s.restoring && s.same_run(state) => Ok(ks),
                None if !ks.root.join(KEYS_DIR).exists() => Ok(ks),
                _ => Err(format!("{name} is a KEYSTORE stick in use. The station never erases it")),
            };
        }
        let used = self.in_use(&d);
        self.host.open_public(public, true)?;
        if let Some(n) = used {
            return Err(format!(
                "{} has {n}. It is a PUBLIC stick or the one with your files. Nothing was erased",
                d.name
            ));
        }
        let need = key_bytes(state.b, manifest.keys.len()) + (64 << 20);
        if d.bytes < need {
            return Err(format!("{} has {}, but {} are needed", d.name, human_bytes(d.bytes), human_bytes(need)));
        }
        let is_password = |p: &str| super::encode_password(p) == super::encode_password(password);
        self.format_luks(d, KEYSTORE_LABEL, &is_password, Some(("backup stick", luks)))
    }

    /// Writes the KEYSTORE USB of a restore and checks every key. The run record says `restoring` until all is there.
    /// Returns the warnings for the last screen.
    #[allow(clippy::too_many_arguments)]
    fn write_restored(
        &self,
        ks: &Opened,
        state: &mut State,
        manifest: &Manifest,
        files: &Files,
        found: &Newer,
        public: &FsPath,
        password: &str,
    ) -> Result<Vec<String>, String> {
        let root = &ks.root;
        let text = |e: pqkeygen_core::ckpt::Error| e.to_string();
        let mounted = || match [root.as_path(), public].iter().find(|d| !self.host.is_mounted(d)) {
            Some(d) => Err(format!("{} is not mounted any more; was a stick pulled?", d.display())),
            None => Ok(()),
        };
        mounted()?;
        state.backup = None;
        state.restoring = true;
        state.save(root)?;
        // What a cut restore left. Its used leaves are in `found`, and each file with them is replaced in one step, so
        // another cut does not lose them. Nothing else on the stick goes before they are all written.
        let _ = std::fs::remove_file(root.join(MANIFEST));
        let dir = root.join(KEYS_DIR);
        for d in [&dir, &root.join(REG_DIR)] {
            create_private_dir(d).map_err(text)?;
        }
        kill_point("restore started");
        let mut names = std::collections::BTreeSet::new();
        for (m, h) in manifest.keys.iter().zip(&found.histories) {
            let name = m.signing_protection.as_ref().expect("Files::read has it");
            pqkeygen_core::protection::write(&dir.join(name), h).map_err(|e| e.to_string())?;
            output::drop_from_memory(&dir.join(name));
            names.insert(format!("{KEYS_DIR}/{name}"));
            kill_point("restore leaves");
        }
        for (name, bytes) in files.0.iter().chain(&found.files).filter(|f| f.0 != MANIFEST) {
            // The used-leaf files are there, with more than the backup knows.
            if names.insert(name.clone()) {
                write_private(&root.join(name), bytes).map_err(text)?;
                output::drop_from_memory(&root.join(name));
            }
        }
        for d in [KEYS_DIR, REG_DIR] {
            let io = |e: std::io::Error| format!("{}: {e}", root.join(d).display());
            for e in std::fs::read_dir(root.join(d)).map_err(io)? {
                let e = e.map_err(io)?;
                if !names.contains(&format!("{d}/{}", e.file_name().to_string_lossy())) {
                    std::fs::remove_file(e.path()).map_err(io)?;
                }
            }
        }
        let gvr = state.net()?.genesis_validators_root;
        for (m, caches) in manifest.keys.iter().zip(&found.caches) {
            mounted()?;
            for (src, f) in caches.iter().zip(m.caches()) {
                let bytes = output::read_untrusted(src, f.bytes).map_err(|e| e.to_string())?;
                write_private(&dir.join(&f.file), &bytes).map_err(text)?;
                output::drop_from_memory(&dir.join(&f.file));
            }
            kill_point("restore caches");
            let bad = key_problems(root, manifest, m, Some(password), Some(&gvr), true);
            if !bad.is_empty() {
                return Err(format!("{}: {}. The restore is not complete", m.path, bad.join("; ")));
            }
            self.say(&format!("  OK    {}  {}...", m.path, &m.pubkey[..16]));
        }
        let bad = registration_problems(root, manifest, None);
        if !bad.is_empty() {
            return Err(format!("{}. The restore is not complete", bad.join("; ")));
        }
        let wrong = root_problems(root, manifest).into_iter().map(|why| format!("WARNING: {why}")).collect();
        for d in [KEYS_DIR, REG_DIR] {
            output::sync_dir(&root.join(d)).map_err(|e| e.to_string())?;
        }
        write_private(&root.join(MANIFEST), manifest.to_json().as_bytes()).map_err(text)?;
        kill_point("restore checked");
        let more = |(m, h): (&KeyEntry, &Interchange)| -> Result<bool, String> {
            let pubkey = hex::decode_array::<40>(&m.pubkey).ok_or("pubkey")?;
            Ok(!has_all(&files.history(m, state)?.history(&pubkey), &h.history(&pubkey)))
        };
        let mut newer = !found.files.is_empty();
        for k in manifest.keys.iter().zip(&found.histories) {
            newer |= more(k)?;
        }
        if newer {
            state.backups.iter_mut().for_each(|b| b.old = true);
        }
        state.restoring = false;
        state.save(root)?;
        Ok(wrong)
    }
}

/// Adds to `found` the used leaves and the registrations that an earlier, cut try of this restore left on the KEYSTORE USB:
/// the operator can have given it a stick or an export that he does not give this time. Fails if they cannot be read. True
/// if they have something that `found` lacks.
fn keep_cut_restore(
    root: &FsPath,
    state: &State,
    manifest: &Manifest,
    files: &Files,
    found: &mut Newer,
) -> Result<bool, String> {
    let bad = |why: String| {
        format!(
            "a file from the restore that was cut is damaged on this KEYSTORE stick: {why}. It can list used leaves that \
             no other file has. Nothing was changed. Take a new stick for the restore, and give the station every PUBLIC \
             stick and every export again"
        )
    };
    let mut more = false;
    let old = Old::read(root).map_err(bad)?;
    for f in &old.files {
        let name = format!("{REG_DIR}/{}", f.name);
        let known = files.get(&name).or(found.files.iter().find(|n| n.0 == name).map(|n| n.1.as_slice()));
        match known {
            Some(b) if b == f.bytes => {}
            Some(_) => return Err(bad(format!("{} differs from the file of that name on another stick", f.name))),
            None => {
                found.files.push((name, f.bytes.clone()));
                more = true;
            }
        }
    }
    let gvr = state.net()?.genesis_validators_root;
    for (m, h) in manifest.keys.iter().zip(&mut found.histories) {
        let pubkey = hex::decode_array::<40>(&m.pubkey).ok_or("pubkey")?;
        let before = h.clone();
        let used = old.entries().map(|e| &e.registration).filter(|r| r.xmss_pubkey == pubkey);
        h.add_ranges(&pubkey, &used.map(|r| (r.leaf, r.leaf)).collect::<Vec<_>>());
        let name = m.signing_protection.as_ref().ok_or("no signing_protection file")?;
        let there = pqkeygen_core::protection::read(&root.join(KEYS_DIR).join(name), &gvr);
        if let Some(there) = there.map_err(|e| bad(e.to_string()))? {
            h.merge(&pubkey, &there);
        }
        more |= *h != before;
    }
    Ok(more)
}

/// What a restore takes from the PUBLIC USB.
struct Newer {
    /// The two cache files of each key of the manifest.
    caches: Vec<[PathBuf; 2]>,
    /// Registration files that the backup lacks.
    files: Vec<(String, Vec<u8>)>,
    /// The used leaves of each key of the manifest: of the backup, the registrations and the exports.
    histories: Vec<Interchange>,
    /// What happened to each file that is or could be a signer's export.
    notes: Vec<String>,
}

#[cfg(test)]
mod tests {
    #[test]
    fn dates_and_ranges() {
        assert_eq!(super::date(0), "1970-01-01 00:00 UTC");
        assert_eq!(super::date(951_782_400), "2000-02-29 00:00 UTC");
        assert_eq!(super::date(1_798_375_380), "2026-12-27 12:43 UTC");
        for t in [951_782_400, 1_798_375_380, 1_804_000_020] {
            let text = super::date(t);
            assert_eq!(super::parse_date(text.trim_end_matches(" UTC")), Some(t / 60 * 60));
        }
        for bad in ["", "2026-12-29", "2026-02-30 10:00", "2026-12-29 24:00", "2026-12-29 9:05", "29-12-2026 10:00"] {
            assert_eq!(super::parse_date(bad), None, "{bad:?}");
        }
        let known = [(9, 9), (0, 3), (4, 6), (u32::MAX, u32::MAX)];
        assert!(super::has_all(&known, &[(2, 5), (9, 9), (u32::MAX, u32::MAX)]) && super::has_all(&known, &[]));
        assert!(
            !super::has_all(&known, &[(6, 7)]) && !super::has_all(&known, &[(8, 8)]) && !super::has_all(&[], &[(0, 0)])
        );
    }
}
