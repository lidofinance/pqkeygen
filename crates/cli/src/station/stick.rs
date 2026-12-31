//! What the station reads from a USB stick that was in an online computer: `network.json`, the validators, a signer's
//! EIP-8559 export, and the folders of earlier runs. Such a stick can hold anything, so every file has a size limit, no
//! link is followed, only the top folder and the station's own folders are read, and text goes to the screen as printable
//! ASCII.

use std::cell::Cell;
use std::path::Path as FsPath;

use pqkeygen_core::derive::Path;
use pqkeygen_core::json::printable;
use pqkeygen_core::network::{self, Network};
use pqkeygen_core::output::{self, KeyEntry, MANIFEST, Manifest};
use pqkeygen_core::protection::Interchange;
use pqkeygen_core::validators::{self, File};

use crate::register::{MAX_TIME_BROUGHT, Old, OldFile, REG_DIR};

/// The start of the name of the station's folder on a PUBLIC USB.
pub const FOLDER: &str = "pqkeygen-";
pub const LIST_FILE: &str = "validators.json";
pub const NETWORK_FILE: &str = "network.json";
/// The most bytes of a manifest.
const MAX_FILE: u64 = 32 << 20;
/// The most bytes of all EIP-8559 exports that one task reads, from every stick. In memory they take up to about 60 times
/// as much. An export of 1,000 keys with 100 ranges, 10 blocks and 10 attestations each has 12 MiB if it is indented.
pub const MAX_EXPORTS: u64 = 16 << 20;
/// The most entries of the top folder that the station looks at.
const MAX_NAMES: usize = 1000;
/// The most files it opens that could be an export or a list.
const MAX_CANDIDATES: usize = 50;

/// The top folder of a stick.
#[derive(Default)]
pub struct Contents {
    pub network: Option<Network>,
    /// The file with the validators, or every file that could be it if there is no [`LIST_FILE`].
    pub lists: Vec<(String, File)>,
    /// EIP-8559 files, as a signer exports them.
    pub exports: Vec<(String, Interchange)>,
    /// `.json` files that could be such an export and cannot be read, and why.
    pub unread: Vec<(String, String)>,
    /// The folders of earlier runs.
    pub runs: Vec<Run>,
    /// Every other file: it is no export and no list.
    pub others: Vec<String>,
}

/// The most names in [`Contents::not_used`].
const MAX_SHOWN: usize = 12;

impl Contents {
    /// For a stick whose lists nobody uses: they count as other files.
    pub fn without_lists(mut self) -> Self {
        self.others.extend(self.lists.drain(..).map(|l| l.0));
        self.others.sort();
        self
    }

    /// Text for the screen that names the other files, if there are any, in lines of 80 columns. An operator sees there
    /// that the station did not take a file for what it should be.
    pub fn not_used(&self) -> Vec<String> {
        let mut words: Vec<String> = self.others.iter().take(MAX_SHOWN).cloned().collect();
        if self.others.len() > MAX_SHOWN {
            words.push(format!("and {} more", self.others.len() - MAX_SHOWN));
        }
        let mut lines: Vec<String> = Vec::new();
        for (i, w) in words.iter().enumerate() {
            let w = format!("{w}{}", if i + 1 < words.len() { "," } else { "" });
            match lines.last_mut() {
                Some(l) if l.len() + 1 + w.len() <= 80 => *l = format!("{l} {w}"),
                _ => lines.push(format!("{:<12} {w}", if i == 0 { "Not used" } else { "" })),
            }
        }
        lines
    }
}

/// A folder `pqkeygen-<network>-<time>` of an earlier run.
pub struct Run {
    pub folder: String,
    /// The finished keys, or why they cannot be read.
    pub keys: Result<Vec<KeyEntry>, String>,
    /// An older pqkeygen made the folder. Its keys come from paths without a generation, so none of them can be a key of
    /// this version, and nothing in the folder counts here. A folder with files of both kinds is not older: `registered`
    /// is then an error.
    pub older: bool,
    /// The registrations of every contract, or why they cannot be read. None for an older folder.
    pub registered: Result<Vec<Registered>, String>,
}

impl Run {
    /// Fails if the registrations of the folder cannot be read.
    pub fn registrations_read(&self) -> Result<(), String> {
        let e = self.registered.as_ref().err();
        e.map_or(Ok(()), |e| Err(format!("{} on the stick cannot be read: {e}. Nothing was erased", self.folder)))
    }
}

/// What a registration says about a key.
pub struct Registered {
    pub chain_id: u32,
    pub index: u32,
    pub pubkey: [u8; 40],
    pub leaf: u32,
}

fn registered(folder: &FsPath) -> Result<Vec<Registered>, String> {
    let old = Old::read(folder).map_err(|e| printable(&e, 400))?;
    let of = |e: &pqkeygen_core::register::Entry| {
        let r = &e.registration;
        Registered { chain_id: r.request.chain_id, index: e.index, pubkey: r.xmss_pubkey, leaf: r.leaf }
    };
    Ok(old.entries().map(of).collect())
}

/// The names in the top folder, sorted.
fn names(root: &FsPath) -> Result<Vec<String>, String> {
    let dir = std::fs::read_dir(root).map_err(|e| format!("the top folder: {e}"))?;
    let mut v = Vec::new();
    for e in dir {
        // A name that is not UTF-8 is none the station looks for.
        if let Ok(n) = e.map_err(|e| format!("the top folder: {e}"))?.file_name().into_string() {
            v.push(n);
        }
        if v.len() > MAX_NAMES {
            return Err(format!("more than {MAX_NAMES} files in the top folder"));
        }
    }
    v.sort();
    Ok(v)
}

/// The keys in the manifest of a run's folder. A folder that only has registrations has no manifest.
fn read_keys(folder: &FsPath) -> Result<Vec<KeyEntry>, String> {
    if !folder.join(MANIFEST).exists() && !folder.join(output::KEYS_DIR).exists() {
        return Ok(Vec::new());
    }
    if !folder.join(MANIFEST).exists() {
        return Err(format!("{MANIFEST} is missing. {PUT_BACK}"));
    }
    let bytes = output::read_untrusted(&folder.join(MANIFEST), MAX_FILE).map_err(|e| printable(&e.to_string(), 200))?;
    Manifest::from_json(&bytes).map(|m| m.keys).map_err(|e| match output::is_older_manifest(&bytes) {
        None => format!("{MANIFEST} is damaged. {PUT_BACK}"),
        Some(_) => format!("{MANIFEST}: {}", printable(&e, 200)),
    })
}

/// What to do with a folder whose manifest is missing or damaged. It does not say which version made it.
const PUT_BACK: &str = "Copy it from the KEYSTORE stick of that run. If an older pqkeygen made this folder, move the \
                        folder to another computer";

/// Whether an older pqkeygen made the folder of a run. The manifest says it. Without one, every registration and every key
/// file has to be of an older version. With a damaged one nobody knows. Fails if a file is of an older version and another
/// one is not: a folder that counts as older is passed over, and with it the leaves that its other files show.
fn is_older(folder: &FsPath) -> Result<bool, String> {
    let mut files = Old::by_age(folder).map_err(|e| printable(&e, 400))?;
    let manifest = folder.join(MANIFEST);
    let mut damaged = false;
    match manifest.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            files.extend(key_files_by_age(folder)?);
        }
        Err(e) => return Err(format!("{MANIFEST}: {e}")),
        Ok(_) => {
            let bytes = output::read_untrusted(&manifest, MAX_FILE).unwrap_or_default();
            match output::is_older_manifest(&bytes) {
                Some(older) => files.push((MANIFEST.into(), older)),
                None => damaged = true,
            }
        }
    }
    let first = |older: bool| files.iter().find(|f| f.1 == older).map(|f| printable(&f.0, 80));
    match (first(true), first(false)) {
        (Some(old), Some(new)) => Err(format!(
            "{old} is of an older pqkeygen version, and {new} is not. Put each file back into the folder of its run"
        )),
        (Some(_), None) if damaged => Err(format!("{MANIFEST} is damaged. {PUT_BACK}")),
        (old, _) => Ok(old.is_some()),
    }
}

/// The files in `validator_keys` whose names have a path, and whether an older pqkeygen wrote them: its paths have no
/// generation.
fn key_files_by_age(folder: &FsPath) -> Result<Vec<(String, bool)>, String> {
    let text = |e: std::io::Error| format!("{}: {e}", output::KEYS_DIR);
    let dir = match std::fs::read_dir(folder.join(output::KEYS_DIR)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        r => r.map_err(text)?,
    };
    let mut files = Vec::new();
    for e in dir {
        let name = e.map_err(text)?.file_name().to_string_lossy().into_owned();
        let has = |of: fn(&str) -> bool| name.split('-').any(|part| of(&part.replace('_', "/")));
        if has(|p| Path::parse(p).is_some()) {
            files.push((name, false));
        } else if has(Path::is_old_form) {
            files.push((name, true));
        }
    }
    files.sort();
    Ok(files)
}

/// Why `bytes`, which are no EIP-8559 file by `error`, could still be a damaged one. `None`: they are something else.
fn damaged_export(bytes: &[u8], error: &str) -> Option<String> {
    match serde_json::from_slice::<serde_json::Value>(bytes) {
        Err(_) => Some("it is not complete JSON".into()),
        Ok(v) if !v["metadata"]["interchange_format_version"].is_null() => Some(printable(error, 200)),
        Ok(_) => None,
    }
}

/// Reads the top folder of the stick mounted at `root`. A `network.json` or `validators.json` that is wrong is an error.
/// Other files count only if they have a format the station knows.
pub fn read(root: &FsPath, room: &Cell<u64>) -> Result<Contents, String> {
    let names = names(root)?;
    let get = |name: &str, max: u64| {
        output::read_untrusted(&root.join(name), max).map_err(|e| printable(&e.to_string(), 200))
    };
    let mut c = Contents::default();
    if names.iter().any(|n| n == NETWORK_FILE) {
        let bytes = get(NETWORK_FILE, network::MAX_FILE)?;
        c.network = Some(Network::from_file(&bytes).map_err(|e| format!("{NETWORK_FILE}: {e}"))?);
    }
    if names.iter().any(|n| n == LIST_FILE) {
        let file = File::parse(&get(LIST_FILE, validators::MAX_FILE)?).map_err(|e| format!("{LIST_FILE}: {e}"))?;
        c.lists.push((LIST_FILE.into(), file));
    }
    other_files(root, &names, &[LIST_FILE, NETWORK_FILE], room, &mut c);
    c.runs = runs(root, &names);
    Ok(c)
}

/// What a second PUBLIC stick or one with a signer's export adds: the exports and the folders of earlier runs. Its
/// network and validators are not used, so they can be wrong, but an export with one of those names counts.
pub fn read_extra(root: &FsPath, room: &Cell<u64>) -> Result<Contents, String> {
    let names = names(root)?;
    let mut c = Contents::default();
    other_files(root, &names, &[], room, &mut c);
    c.runs = runs(root, &names);
    Ok(c.without_lists())
}

/// Whether a file starts as a JSON object does. Windows hides the ending of a name, so `export.json.txt` or `export` can be
/// an export. PowerShell writes UTF-16 with a byte order mark, which counts too.
fn starts_as_json(path: &FsPath) -> std::io::Result<bool> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
    let f = std::fs::OpenOptions::new().read(true).custom_flags(flags).open(path)?;
    if !f.metadata()?.is_file() {
        return Ok(false);
    }
    let mut head = Vec::new();
    f.take(512).read_to_end(&mut head)?;
    let text = [&b"\xef\xbb\xbf"[..], b"\xff\xfe", b"\xfe\xff"].iter().find_map(|mark| head.strip_prefix(*mark));
    let mut text = text.unwrap_or(&head).iter().filter(|b| **b != 0 && !b.is_ascii_whitespace());
    Ok(text.next() == Some(&b'{') && matches!(text.next(), None | Some(b'"' | b'}')))
}

/// The files in the top folder other than `skip`: the exports, those that could be one and cannot be read, without a
/// [`LIST_FILE`] every `.json` file that could be the list, and the names of the rest. The exports use up `room`.
fn other_files(root: &FsPath, names: &[String], skip: &[&str], room: &Cell<u64>, c: &mut Contents) {
    let named = names.iter().any(|n| n == LIST_FILE);
    let mut opened = 0;
    // macOS leaves a "._" file beside every file.
    for n in names.iter().filter(|n| !skip.contains(&n.as_str()) && !n.starts_with("._")) {
        let shown = printable(n, 60);
        let json = n.to_ascii_lowercase().ends_with(".json");
        if !json {
            if root.join(n).is_dir() {
                continue;
            }
            match starts_as_json(&root.join(n)) {
                Ok(true) => {}
                Ok(false) => {
                    if !super::of_a_desktop(n) {
                        c.others.push(shown);
                    }
                    continue;
                }
                Err(e) => {
                    c.unread.push((shown, e.to_string()));
                    continue;
                }
            }
        }
        if opened == MAX_CANDIDATES {
            c.unread.push((shown, format!("the station opens only {MAX_CANDIDATES} such files")));
            continue;
        }
        opened += 1;
        if root.join(n).symlink_metadata().is_ok_and(|m| m.is_file() && m.len() > room.get()) {
            let most = MAX_EXPORTS >> 20;
            c.unread
                .push((shown, format!("it is too large. The station reads at most {most} MiB of such files in all")));
            continue;
        }
        let read = output::read_untrusted(&root.join(n), room.get()).map_err(|e| printable(&e.to_string(), 200));
        let bytes = match read {
            Ok(b) => b,
            Err(why) => {
                c.unread.push((shown, why));
                continue;
            }
        };
        let why = match Interchange::parse_any(&bytes) {
            Ok(i) => {
                room.set(room.get().saturating_sub(bytes.len() as u64));
                c.exports.push((shown, i));
                continue;
            }
            Err(e) => damaged_export(&bytes, &e.to_string()),
        };
        if let Some(why) = why {
            c.unread.push((shown, why));
        } else if json
            && !named
            && bytes.len() as u64 <= validators::MAX_FILE
            && let Ok(f) = File::parse(&bytes)
        {
            c.lists.push((shown, f));
        } else {
            c.others.push(shown);
        }
    }
}

fn runs(root: &FsPath, names: &[String]) -> Vec<Run> {
    let ours = names.iter().filter(|n| n.starts_with(FOLDER) && printable(n, 100) == **n && root.join(n).is_dir());
    let run = |n: &String| {
        let folder = root.join(n);
        let (older, registered) = match is_older(&folder) {
            Ok(true) => (true, Ok(Vec::new())),
            Ok(false) => (false, registered(&folder)),
            Err(e) => (false, Err(e)),
        };
        Run { folder: n.clone(), keys: read_keys(&folder), older, registered }
    };
    ours.map(run).collect()
}

/// The folders of earlier runs alone.
pub fn read_runs(root: &FsPath) -> Result<Vec<Run>, String> {
    Ok(runs(root, &names(root)?))
}

/// The registrations of `keys` in the folders of all runs, by file, oldest first. After a recover they are in another
/// folder than the keys.
pub fn registrations(root: &FsPath, runs: &[Run], keys: &[KeyEntry]) -> Result<Vec<OldFile>, String> {
    let mut found = Vec::new();
    for run in runs.iter().filter(|r| !r.older) {
        run.registrations_read()?;
        for mut f in Old::read(&root.join(&run.folder)).map_err(|e| printable(&e, 400))?.files {
            if f.time >= MAX_TIME_BROUGHT {
                return Err(format!(
                    "{}/{REG_DIR}/{}: the time in the name cannot be right. If pqkeygen did not make this file, delete it",
                    run.folder, f.name
                ));
            }
            let all = f.entries.len();
            f.entries.retain(|e| {
                let pubkey = pqkeygen_core::hex::encode(&e.registration.xmss_pubkey);
                keys.iter().any(|k| k.pubkey == pubkey && k.account == e.index)
            });
            if f.entries.is_empty() {
                continue;
            }
            if f.entries.len() < all {
                f.bytes = pqkeygen_core::register::write_entries(&f.entries).into_bytes();
            }
            found.push(f);
        }
    }
    found.sort_by_key(|f| f.time);
    Ok(found)
}

/// The first name in the top folder that an operator puts there or that a run left: such a stick is no spare one.
pub fn in_use(root: &FsPath) -> Result<Option<String>, String> {
    let ours =
        |n: &String| n == LIST_FILE || n == NETWORK_FILE || n.starts_with("deposit_data") || n.starts_with(FOLDER);
    Ok(names(root)?.into_iter().find(ours).map(|n| printable(&n, 60)))
}
