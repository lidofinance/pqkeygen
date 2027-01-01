//! USB sticks on Linux, macOS and Windows with WSL, and folders on them. The tool never formats a stick and never deletes a file on one.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use pqkeygen_tee::store::{STICK_FOLDER, Store};

use crate::state::write_file;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stick {
    pub path: PathBuf,
    pub name: String,
    pub free: u64,
}

impl Stick {
    pub fn files(&self) -> Folder {
        Folder::new(self.path.join(STICK_FOLDER))
    }
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct Sticks {
    /// Those that a program can read.
    pub open: Vec<Stick>,
    /// One is in, but no program can read it yet: what the operator has to do.
    pub closed: Option<String>,
    /// The KEYSTORE stick is in.
    pub keystore: bool,
}

/// Free bytes of the disk with `path`, from POSIX `df`.
pub fn free(path: &Path) -> Option<u64> {
    // A test gives the number in a file beside the folder.
    #[cfg(debug_assertions)]
    if let Ok(s) = std::fs::read_to_string(path.with_extension("free")) {
        return s.trim().parse().ok();
    }
    let o = Command::new("df").arg("-Pk").arg(path).env("LC_ALL", "C").stderr(Stdio::null()).output().ok()?;
    parse_df(&String::from_utf8_lossy(&o.stdout))
}

/// The stick that the operator named with `--stick`. Then no other one is looked for.
static NAMED: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Whether a stick is mounted at `path`, and not only a folder there.
fn is_mounted(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let disk = |p: &Path| std::fs::metadata(p).ok().filter(|m| m.is_dir()).map(|m| m.dev());
    path.is_absolute() && path.parent().and_then(disk).zip(disk(path)).is_some_and(|(above, here)| above != here)
}

/// Takes the folder of the stick from the operator.
pub fn name(path: &str) -> Result<(), String> {
    // So that `/mnt/e/` and a link count as the folder itself.
    let to = std::fs::canonicalize(path).map_err(|e| format!("{path}: {e}"))?;
    if !is_mounted(&to) {
        return Err(format!("{path} is not the top folder of a stick"));
    }
    if to == Path::new("/mnt/c") {
        return Err(format!("{path} is the disk of Windows and no stick"));
    }
    NAMED.set(to).map_err(|_| "one stick only".into())
}

/// The number before the one with `%` in the last line. The name of a disk can have spaces.
fn parse_df(text: &str) -> Option<u64> {
    let words: Vec<&str> = text.lines().last()?.split_whitespace().collect();
    let at = words.iter().position(|w| w.strip_suffix('%').is_some_and(|n| n.parse::<u32>().is_ok()))?;
    Some(words.get(at.checked_sub(1)?)?.parse::<u64>().ok()? * 1024)
}

pub fn stick(path: PathBuf) -> Option<Stick> {
    let name = path.file_name()?.to_string_lossy().chars().take(20).collect();
    Some(Stick { free: free(&path)?, name, path })
}

pub fn look() -> Sticks {
    // A test has a folder with one folder for each stick.
    #[cfg(debug_assertions)]
    if let Some(dir) = std::env::var_os("PQKEYGEN_TEE_TEST_STICKS") {
        let dir = PathBuf::from(dir);
        let mut open: Vec<Stick> = std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .filter_map(|e| Some(e.ok()?.path()).filter(|p| p.is_dir()).and_then(stick))
            .collect();
        open.sort_by(|a, b| a.path.cmp(&b.path));
        return Sticks { open, closed: None, keystore: dir.join("keystore.in").exists() };
    }
    if let Some(path) = NAMED.get() {
        let open = Some(path.clone()).filter(|p| is_mounted(p)).and_then(stick).into_iter().collect();
        return Sticks { open, closed: None, keystore: false };
    }
    if crate::wsl::is() {
        return crate::wsl::sticks();
    }
    platform()
}

/// `/dev/sdb1 /media/you/MY\040STICK vfat rw,...` as device and folder.
pub fn mounts(text: &str) -> Vec<(String, PathBuf)> {
    let plain = |s: &str| {
        let mut parts = s.split('\\');
        let mut out = parts.next().unwrap_or("").to_string();
        for p in parts {
            match p.get(..3).and_then(|o| u8::from_str_radix(o, 8).ok()) {
                Some(b) => out.extend([b as char].iter().chain(&p[3..].chars().collect::<Vec<_>>())),
                None => out.extend(["\\", p]),
            }
        }
        out
    };
    let line = |l: &str| {
        let mut w = l.split(' ');
        Some((plain(w.next()?), PathBuf::from(plain(w.next()?))))
    };
    text.lines().filter_map(line).collect()
}

#[cfg(target_os = "linux")]
fn platform() -> Sticks {
    let sys = Path::new("/sys/class/block");
    let usb = |dev: &str| std::fs::canonicalize(sys.join(dev)).is_ok_and(|p| p.to_string_lossy().contains("/usb"));
    let all = mounts(&std::fs::read_to_string("/proc/self/mounts").unwrap_or_default());
    let mut used: Vec<&str> = vec![];
    let mut open = vec![];
    for (dev, path) in all.iter().filter_map(|(d, p)| Some((d.strip_prefix("/dev/")?, p))) {
        if usb(dev) && !used.contains(&dev) {
            used.push(dev);
            open.extend(stick(path.clone()));
        }
    }
    // udev names a LUKS disk by its label too.
    let keystore = std::fs::canonicalize("/dev/disk/by-label/PQKEYSTORE").ok();
    let keystore = keystore.and_then(|p| Some(p.file_name()?.to_string_lossy().into_owned()));
    let partitions =
        std::fs::read_dir(sys).into_iter().flatten().filter_map(|e| e.ok()?.file_name().into_string().ok());
    let closed = |dev: String| {
        sys.join(&dev).join("partition").exists()
            && usb(&dev)
            && !used.contains(&&dev[..])
            && keystore.as_ref() != Some(&dev)
    };
    let closed = open.is_empty() && partitions.into_iter().any(closed);
    Sticks { closed: closed.then(|| crate::screens::CLOSED.into()), open, keystore: keystore.is_some() }
}

/// Whether `diskutil info` describes a USB stick or a card, not an own disk or an opened disk image.
#[cfg(any(target_os = "macos", test))]
fn removable(info: &str) -> bool {
    let value = |name: &str| {
        info.lines().find_map(|l| Some(l.trim().strip_prefix(name)?.strip_prefix(':')?.trim().to_string()))
    };
    value("Protocol").is_some_and(|p| p == "USB" || p == "Secure Digital")
}

#[cfg(target_os = "macos")]
fn platform() -> Sticks {
    use std::cell::RefCell;
    // diskutil takes a while, and the answer for a folder does not change while it is there.
    thread_local!(static KNOWN: RefCell<Vec<(PathBuf, bool)>> = const { RefCell::new(vec![]) });
    let folders: Vec<PathBuf> = std::fs::read_dir("/Volumes")
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()))
        .collect();
    let is_stick = |p: &PathBuf| {
        KNOWN.with_borrow_mut(|k| {
            k.retain(|(p, _)| folders.contains(p));
            if let Some((_, known)) = k.iter().find(|(q, _)| q == p) {
                return *known;
            }
            let o = Command::new("diskutil").arg("info").arg(p).stdin(Stdio::null()).stderr(Stdio::null()).output();
            let yes = o.is_ok_and(|o| removable(&String::from_utf8_lossy(&o.stdout)));
            k.push((p.clone(), yes));
            yes
        })
    };
    let open = folders.iter().filter(|p| is_stick(p)).cloned().filter_map(stick).collect();
    // macOS shows no LUKS label.
    Sticks { open, closed: None, keystore: false }
}

/// A folder with the files of docs/tee-protocol.md, on a stick or on this computer.
pub struct Folder(PathBuf);

impl Folder {
    pub fn new(dir: PathBuf) -> Self {
        Self(dir)
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
    /// A folder beside this one that is not there yet. The station deletes this one after the last key.
    fn older(&self) -> Result<PathBuf, String> {
        let places = (1..1000).map(|n| self.0.with_file_name(format!("older-pqkeygen-tee-{n}")));
        let mut free = places.skip_while(|p| p.exists());
        free.next().ok_or_else(|| format!("{}: too many older folders", self.0.display()))
    }
    /// Gives the whole folder another name.
    pub fn set_all_aside(&self) -> Result<(), String> {
        std::fs::rename(&self.0, self.older()?).map_err(|e| format!("{}: {e}", self.0.display()))
    }
    /// The indices of the records in it, rising.
    pub fn results(&self) -> Vec<u32> {
        let names = std::fs::read_dir(self.0.join("results")).into_iter().flatten();
        let index = |n: String| n.strip_suffix(".json")?.parse::<u32>().ok();
        let mut v: Vec<u32> = names.filter_map(|e| index(e.ok()?.file_name().into_string().ok()?)).collect();
        v.sort_unstable();
        v
    }
    pub fn has(&self, name: &str) -> bool {
        self.0.join(name).is_file()
    }
}

impl Store for Folder {
    fn put(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        write_file(&self.0.join(name), bytes)
    }

    fn get(&self, name: &str, max: usize) -> Result<Option<Vec<u8>>, String> {
        let path = self.0.join(name);
        // A stick can hold anything, so no link is followed.
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{}: {e}", path.display())),
            Ok(m) if !m.is_file() => return Err(format!("{} is not a file", path.display())),
            Ok(m) if m.len() > max as u64 => return Err(format!("{} has more than {max} bytes", path.display())),
            Ok(_) => {}
        }
        std::fs::read(&path).map(Some).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Into the first older folder without such a file. Nothing is overwritten.
    fn set_aside(&self, name: &str) -> Result<(), String> {
        let from = self.0.join(name);
        if std::fs::symlink_metadata(&from).is_err_and(|e| e.kind() == ErrorKind::NotFound) {
            return Ok(());
        }
        let text = |e: std::io::Error| format!("{}: {e}", from.display());
        let mut places = (1..1000).map(|n| self.0.with_file_name(format!("older-pqkeygen-tee-{n}")).join(name));
        let to = places.find(|p| !p.exists()).ok_or(format!("{}: no place", from.display()))?;
        std::fs::create_dir_all(to.parent().expect("in a folder")).map_err(text)?;
        std::fs::rename(&from, &to).map_err(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_system_says() {
        let m =
            mounts("proc /proc proc rw 0 0\n/dev/sdb1 /media/you/MY\\040STICK vfat rw 0 0\n/dev/sda2 / ext4 rw 0 0\n");
        assert_eq!(m[1], ("/dev/sdb1".into(), "/media/you/MY STICK".into()));
        assert_eq!(m.len(), 3);
        let df =
            "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/my disk 1000 10 990 2% /Volumes/A B\n";
        assert_eq!(parse_df(df), Some(990 * 1024));
        assert_eq!(parse_df("nothing"), None);
        let info = "   Volume Name:   SANDISK\n   Protocol:                  USB\n   Removable Media:  Removable\n";
        assert!(removable(info) && !removable(&info.replace("USB", "Disk Image")));
    }

    /// Only the top folder of a disk can be a stick.
    #[test]
    fn a_stick_that_the_operator_names() {
        assert!(is_mounted(Path::new("/proc")));
        for p in ["/proc/self", "/etc", "/", "proc", "/none"] {
            assert!(!is_mounted(Path::new(p)), "{p}");
        }
        assert!(name("/etc").unwrap_err().contains("not the top folder"));
        assert!(name("/none/at/all").is_err());
    }

    #[test]
    fn nothing_is_lost_in_a_folder() {
        let dir = std::env::temp_dir().join(format!("pqkeygen-tee-folder-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let f = Folder::new(dir.join("pqkeygen-tee"));
        let old = Folder::new(dir.clone());
        for text in ["one", "two"] {
            f.put("results/1.json", text.as_bytes()).unwrap();
            f.set_aside("results/1.json").unwrap();
        }
        f.set_aside("results/1.json").unwrap();
        assert_eq!(f.get("results/1.json", 9).unwrap(), None);
        assert_eq!(old.get("older-pqkeygen-tee-1/results/1.json", 9).unwrap().unwrap(), b"one");
        assert_eq!(old.get("older-pqkeygen-tee-2/results/1.json", 9).unwrap().unwrap(), b"two");
        assert!(old.get("older-pqkeygen-tee-1/results/1.json", 2).unwrap_err().contains("more than"));
        f.put("ticket.json", b"three").unwrap();
        f.set_all_aside().unwrap();
        assert_eq!(old.get("older-pqkeygen-tee-3/ticket.json", 9).unwrap().unwrap(), b"three");
        std::os::unix::fs::symlink("/etc/hostname", dir.join("link")).unwrap();
        assert!(old.get("link", 100).unwrap_err().contains("not a file"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
