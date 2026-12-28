//! What the station reads from a USB stick that was in an online computer: `network.json`, the validators, a signer's
//! EIP-8559 export, and the folders of earlier runs. Such a stick can hold anything, so every file has a size limit, no
//! link is followed, only the top folder and the station's own folders are read, and text goes to the screen as printable
//! ASCII.

use std::path::Path as FsPath;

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
/// The most bytes of a manifest and of an EIP-8559 export.
const MAX_FILE: u64 = 32 << 20;
/// The most entries of the top folder that the station looks at.
const MAX_NAMES: usize = 1000;
/// The most `.json` files it opens when there is no validators.json.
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
}

/// A folder `pqkeygen-<network>-<time>` of an earlier run.
pub struct Run {
    pub folder: String,
    /// The finished keys, or why they cannot be read.
    pub keys: Result<Vec<KeyEntry>, String>,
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
    let bytes = output::read_untrusted(&folder.join(MANIFEST), MAX_FILE).map_err(|e| printable(&e.to_string(), 200))?;
    Manifest::from_json(&bytes).map(|m| m.keys).map_err(|e| format!("{MANIFEST}: {}", printable(&e, 200)))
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
pub fn read(root: &FsPath) -> Result<Contents, String> {
    let names = names(root)?;
    let get = |name: &str, max: u64| {
        output::read_untrusted(&root.join(name), max).map_err(|e| printable(&e.to_string(), 200))
    };
    let mut c = Contents::default();
    if names.iter().any(|n| n == NETWORK_FILE) {
        let bytes = get(NETWORK_FILE, network::MAX_FILE)?;
        c.network = Some(Network::from_file(&bytes).map_err(|e| format!("{NETWORK_FILE}: {e}"))?);
    }
    let named = names.iter().any(|n| n == LIST_FILE);
    if named {
        let file = File::parse(&get(LIST_FILE, validators::MAX_FILE)?).map_err(|e| format!("{LIST_FILE}: {e}"))?;
        c.lists.push((LIST_FILE.into(), file));
    }
    // macOS leaves a "._" file beside every file.
    let json = names.iter().filter(|n| n.to_ascii_lowercase().ends_with(".json") && !n.starts_with("._"));
    for (i, n) in json.filter(|n| ![LIST_FILE, NETWORK_FILE].contains(&n.as_str())).enumerate() {
        let shown = printable(n, 60);
        if i >= MAX_CANDIDATES {
            c.unread.push((shown, format!("the station opens only {MAX_CANDIDATES} .json files")));
            continue;
        }
        let bytes = match get(n, MAX_FILE) {
            Ok(b) => b,
            Err(why) => {
                c.unread.push((shown, why));
                continue;
            }
        };
        let why = match Interchange::parse_any(&bytes) {
            Ok(i) => {
                c.exports.push((shown, i));
                continue;
            }
            Err(e) => damaged_export(&bytes, &e.to_string()),
        };
        if let Some(why) = why {
            c.unread.push((shown, why));
        } else if !named
            && bytes.len() as u64 <= validators::MAX_FILE
            && let Ok(f) = File::parse(&bytes)
        {
            c.lists.push((shown, f));
        }
    }
    c.runs = runs(root, &names);
    Ok(c)
}

fn runs(root: &FsPath, names: &[String]) -> Vec<Run> {
    let ours = names.iter().filter(|n| n.starts_with(FOLDER) && printable(n, 100) == **n && root.join(n).is_dir());
    ours.map(|n| Run { folder: n.clone(), keys: read_keys(&root.join(n)) }).collect()
}

/// The folders of earlier runs alone.
pub fn read_runs(root: &FsPath) -> Result<Vec<Run>, String> {
    Ok(runs(root, &names(root)?))
}

/// The registrations of `keys` in the folders of all runs, by file, oldest first. After a recover they are in another
/// folder than the keys.
pub fn registrations(root: &FsPath, runs: &[Run], keys: &[KeyEntry]) -> Result<Vec<OldFile>, String> {
    let mut found = Vec::new();
    for run in runs {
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
pub fn in_use(root: &FsPath) -> Option<String> {
    let ours =
        |n: &String| n == LIST_FILE || n == NETWORK_FILE || n.starts_with("deposit_data") || n.starts_with(FOLDER);
    names(root).ok()?.into_iter().find(ours).map(|n| printable(&n, 60))
}
