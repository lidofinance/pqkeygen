//! Windows: the tool runs in WSL, and a stick is a drive of Windows. WSL mounts the drives that are there when it starts, and
//! not a stick that comes later. Only root can mount it, so the tool shows the command and waits.
//!
//! Windows says which drives are sticks. Linux sees only a folder of Windows, and every disk looks the same there.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::stick::{Sticks, mounts, stick};

/// Drives on USB, and those that Windows calls removable: letter, file system. `end` shows that the list is whole.
const SCRIPT: &str = "$u = @(Get-Disk -ErrorAction SilentlyContinue | Where-Object BusType -eq 'USB' | \
    Get-Partition -ErrorAction SilentlyContinue | ForEach-Object { \"$($_.DriveLetter):\" }); \
    Get-CimInstance Win32_LogicalDisk | Where-Object { $_.DriveType -eq 2 -or $u -contains $_.DeviceID } | \
    ForEach-Object { 'drive ' + $_.DeviceID + ' ' + $_.FileSystem }; 'end'";
/// Where it is if WSL does not take the PATH of Windows.
const POWERSHELL: &str = "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe";

pub const NO_ANSWER: &str = "Windows does not say which drive it is. Open the stick in WSL yourself. Then start again with \
                             pqkeygen-tee --stick and its folder, for example:\npqkeygen-tee --stick /mnt/e";

/// The folder of a test that stands for a Windows.
fn test_windows() -> Option<PathBuf> {
    #[cfg(debug_assertions)]
    return std::env::var_os("PQKEYGEN_TEE_TEST_WSL").map(Into::into);
    #[cfg(not(debug_assertions))]
    None
}

pub fn is() -> bool {
    // The sticks of a test are folders, also if the test runs in WSL.
    #[cfg(debug_assertions)]
    if std::env::var_os("PQKEYGEN_TEE_TEST_STICKS").is_some() {
        return test_windows().is_some();
    }
    test_windows().is_some() || is_kernel(&std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default())
}

fn is_kernel(release: &str) -> bool {
    release.to_ascii_lowercase().contains("microsoft")
}

/// `gcloud` is the one of Windows. WSL finds the programs of Windows too, and that one cannot work with files of WSL.
pub fn has_gcloud_of_windows() -> bool {
    let all = std::env::var_os("PATH").unwrap_or_default();
    let first = std::env::split_paths(&all).map(|d| d.join("gcloud")).find(|p| p.is_file());
    is() && first.is_some_and(|p| drive_of(&p).is_some())
}

/// The letter of `/mnt/c/...`.
fn drive_of(path: &Path) -> Option<char> {
    let mut parts = path.strip_prefix("/mnt").ok()?.components();
    let first = parts.next()?.as_os_str().to_str()?;
    let mut letters = first.chars();
    letters.next().filter(|c| c.is_ascii_lowercase() && letters.next().is_none())
}

/// What PowerShell prints, if it answers in time.
fn ask_windows() -> Option<String> {
    let ask = |program: &str| {
        let mut c = Command::new(program);
        c.args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT]);
        c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()
    };
    let mut child = ask("powershell.exe").or_else(|_| ask(POWERSHELL)).ok()?;
    let out = crate::gcloud::reader(child.stdout.take()?, 64 << 10);
    let start = Instant::now();
    while child.try_wait().ok()?.is_none() {
        if start.elapsed() > Duration::from_secs(15) {
            let _ = child.kill().and_then(|_| child.wait());
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Some(String::from_utf8_lossy(&out.join().ok()?).into_owned())
}

/// Letters and file systems. `None` if the answer is not whole.
fn drives(text: &str) -> Option<Vec<(char, String)>> {
    let mut lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if lines.pop() != Some("end") {
        return None;
    }
    let drive = |l: &str| {
        let mut w = l.strip_prefix("drive ")?.split(' ');
        let letter = w.next()?.strip_suffix(':')?.chars().next().filter(char::is_ascii_uppercase)?;
        Some((letter, w.next().unwrap_or("").to_string()))
    };
    Some(lines.into_iter().filter_map(drive).collect())
}

/// Where WSL has the drive, from `E:\134 /mnt/e 9p rw,...`.
fn folder_of(letter: char, mounts: &[(String, PathBuf)]) -> Option<PathBuf> {
    let same = |d: &str| d.strip_prefix(letter).is_some_and(|r| r == ":" || r == ":\\");
    // Docker Desktop has copies of the mounts in its own folder.
    mounts.iter().filter(|m| same(&m.0) && !m.1.starts_with("/mnt/wsl")).map(|m| m.1.clone()).next_back()
}

pub fn mount(letter: char) -> String {
    let small = letter.to_ascii_lowercase();
    format!(
        "Windows has it as {letter}:. Type this in a second WSL window:\n\
         sudo mkdir -p /mnt/{small}; sudo mount -t drvfs {letter}: /mnt/{small}"
    )
}

pub fn unmounted(letter: char) -> String {
    format!(
        "WSL has let go of {letter}:. Now right-click {letter}: in Windows, click Eject, and pull the stick out. To use it here \
         again, pull it out first too."
    )
}

/// How the operator takes the stick in `path` out. Every file is written by then. WSL still holds the drive.
pub fn eject(path: &Path) -> Option<String> {
    let letter = drive_of(path).filter(|_| is())?.to_ascii_uppercase();
    eject_text(letter, path.to_str()?)
}

pub fn eject_text(letter: char, path: &str) -> Option<String> {
    Some(format!("To take it out: sudo umount {path}, then right-click {letter}: in Windows, Eject."))
}

/// The sticks behind an answer of Windows, with the folders and the room that they have now.
fn sticks_in(answer: Option<&str>) -> Sticks {
    let table = test_windows().map_or("/proc/self/mounts".into(), |d| d.join("mounts"));
    sticks_with(answer, &std::fs::read_to_string(table).unwrap_or_default())
}

fn sticks_with(answer: Option<&str>, table: &str) -> Sticks {
    let Some(found) = answer.and_then(drives) else {
        return Sticks { open: vec![], closed: Some(NO_ANSWER.into()), keystore: false };
    };
    let mounts = mounts(table);
    let mut was_open = WAS_OPEN.lock().unwrap_or_else(|e| e.into_inner());
    was_open.retain(|l| found.iter().any(|(f, _)| f == l));
    // By what the operator can do about it: mount a stick, or take another one. Windows lists a card reader without a card
    // like a stick that it cannot read, so that note comes last.
    let (mut open, mut to_mount, mut leaving, mut wrong, mut unread) = (vec![], vec![], vec![], vec![], vec![]);
    for (letter, fs) in found {
        match &fs[..] {
            "FAT32" | "exFAT" => match folder_of(letter, &mounts) {
                // After a stick was out, its folder can be there and give errors.
                Some(path) if std::fs::read_dir(&path).is_ok() => {
                    if !was_open.contains(&letter) {
                        was_open.push(letter);
                    }
                    open.extend(stick(path).map(|s| crate::stick::Stick { name: format!("{letter}:"), ..s }));
                }
                Some(path) => to_mount.push(format!(
                    "WSL has lost the stick {letter}:. Type this in a second WSL window:\n\
                     sudo umount {0}; sudo mount -t drvfs {letter}: {0}",
                    path.display()
                )),
                // The operator has just unmounted it, to take it out.
                None if was_open.contains(&letter) => leaving.push(unmounted(letter)),
                None => to_mount.push(mount(letter)),
            },
            "" => unread.push(format!(
                "Windows cannot read the stick {letter}:. If it is the KEYSTORE stick, take it out. Do not format it."
            )),
            other => wrong.push(format!(
                "The stick {letter}: has the format {}. The station reads FAT32 and exFAT. Format it as exFAT in Windows, or \
                 take another one.",
                pqkeygen_core::json::printable(other, 20)
            )),
        }
    }
    // A stick that is not mounted can be the right one, also if another one is open. The others only count without one.
    let others = [leaving, wrong, unread].concat().into_iter().filter(|_| open.is_empty());
    let closed = to_mount.into_iter().chain(others).next();
    Sticks { open, closed, keystore: false }
}

/// The drives that were open since Windows lists them.
static WAS_OPEN: Mutex<Vec<char>> = Mutex::new(vec![]);

/// The last answer of Windows. A thread gets the next one, because PowerShell needs a second or two, and the window has to
/// take keys meanwhile.
struct Answer {
    text: Option<String>,
    at: Instant,
    asking: bool,
}
static LAST: Mutex<Option<Answer>> = Mutex::new(None);

pub fn sticks() -> Sticks {
    let last = || LAST.lock().unwrap_or_else(|e| e.into_inner());
    if last().is_none() {
        let text = ask_windows();
        *last() = Some(Answer { text, at: Instant::now(), asking: false });
    }
    let mut now = last();
    let now = now.as_mut().expect("just set");
    if !now.asking && now.at.elapsed() >= crate::flow::pace(5) {
        now.asking = true;
        std::thread::spawn(move || {
            let text = ask_windows();
            *last() = Some(Answer { text, at: Instant::now(), asking: false });
        });
    }
    sticks_in(now.text.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_windows_says() {
        assert!(is_kernel("6.18.58.1-microsoft-standard-WSL2\n") && is_kernel("4.4.0-19041-Microsoft"));
        assert!(!is_kernel("6.8.0-45-generic"));
        let all = drives("drive E: exFAT\r\ndrive F: \r\ndrive G: FAT32\r\nend\r\n").unwrap();
        assert_eq!(all, [('E', "exFAT".into()), ('F', "".into()), ('G', "FAT32".into())]);
        assert_eq!(drives("end\n"), Some(vec![]));
        // Cut, and an error.
        assert_eq!(drives("drive E: exFAT\r\n"), None);
        assert_eq!(drives(""), None);
    }

    /// What is shown with more than one drive. `mounted` are their letters.
    #[test]
    fn several_drives() {
        let dir = std::env::temp_dir().join(format!("pqkeygen-tee-wsl-{}", std::process::id()));
        let look = |answer: &str, mounted: &str| {
            let lines = mounted.chars().map(|l| {
                std::fs::create_dir_all(dir.join(l.to_string())).unwrap();
                format!("{l}:\\134 {}/{l} 9p rw 0 0\n", dir.display())
            });
            let s = sticks_with(Some(&format!("{answer}end\n")), &lines.collect::<String>());
            (s.open.iter().map(|s| s.name.clone()).collect::<Vec<_>>(), s.closed.unwrap_or_default())
        };
        // A card reader without a card, before the stick.
        let (open, note) = look("drive D: \ndrive F: exFAT\n", "");
        assert!(open.is_empty() && note == mount('F'), "{note}");
        // Another disk is open, and the stick is not. The note is there, so the tool does not take the disk.
        let (open, note) = look("drive E: exFAT\ndrive F: exFAT\n", "E");
        assert!(open == ["E:"] && note == mount('F'), "{note}");
        // What Windows cannot read stands in nobody's way.
        let (open, note) = look("drive D: \ndrive E: exFAT\ndrive G: NTFS\n", "E");
        assert!(open == ["E:"] && note.is_empty(), "{note}");
        // Unmounted to take it out: the next step is Eject, and not the command that mounts it.
        let (open, note) = look("drive E: exFAT\n", "");
        assert!(open.is_empty() && note == unmounted('E'), "{note}");
        // It was out, and is in again.
        assert_eq!(look("", ""), (vec![], String::new()));
        assert_eq!(look("drive E: exFAT\n", "").1, mount('E'));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn folders_of_drives() {
        // Lines of a real WSL.
        let table = "C:\\134 /mnt/c 9p rw,noatime,aname=drvfs;path=C:\\;uid=1000 0 0\n\
                     C:\\134Program\\040Files /Docker/host 9p rw 0 0\n\
                     E:\\134 /mnt/wsl/docker-desktop-bind-mounts/x/1 9p rw 0 0\n\
                     E: /mnt/e drvfs rw 0 0\n/dev/sdc / ext4 rw 0 0\n";
        let m = mounts(table);
        assert_eq!(folder_of('C', &m), Some("/mnt/c".into()));
        assert_eq!(folder_of('E', &m), Some("/mnt/e".into()));
        assert_eq!(folder_of('F', &m), None);
        assert_eq!(drive_of(Path::new("/mnt/c/Users/x/gcloud")), Some('c'));
        for p in ["/mnt/wsl/gcloud", "/usr/bin/gcloud", "/mnt", "/mnt/C/x"] {
            assert_eq!(drive_of(Path::new(p)), None, "{p}");
        }
        for l in mount('E').lines() {
            assert!(l.len() <= 56, "it has to stay in one row: {l}");
        }
    }
}
