//! What the station needs from the machine: the self-check facts, USB disks, LUKS and file systems, power off.
//! [`Linux`] does it on the ISO (as root); the tests use a fake.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use pqkeygen_core::ecc::{self, Ecc};
use pqkeygen_core::json::printable;
use sha2::{Digest, Sha256};

use super::bootsector::{FileSystem, Kind, identify};

/// The facts of the self-check screen.
#[derive(Clone, Debug)]
pub struct Checks {
    /// sha256, bytes and device of the boot medium's ISO image, or why it was not found.
    pub iso: Result<(String, u64, String), String>,
    /// Network interfaces other than loopback, up or not.
    pub nics: Result<Vec<String>, String>,
    /// Active swap areas.
    pub swaps: usize,
    pub root_fs: String,
    /// `None` without EFI variables (BIOS boot).
    pub secure_boot: Option<bool>,
    /// The active lockdown mode (`none`, `integrity`, `confidentiality`) or `unknown`.
    pub lockdown: String,
    pub sig_enforce: bool,
    pub ram_bytes: u64,
    pub ecc: Ecc,
    /// pqkeygen's source commit, from the ISO's build-info.json.
    pub commit: String,
}

/// A disk the station may write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disk {
    /// `sdb`, `vdc`, ...
    pub name: String,
    /// The kernel's number of this disk: another disk that gets the same name later has another one.
    pub seq: u64,
    pub bytes: u64,
    pub model: String,
    pub usb: bool,
    /// The LUKS2 label (`""` for an unlabelled one), for a disk whose first partition starts with a LUKS header.
    pub luks: Option<String>,
    /// The UUID in that LUKS2 header. It is not secret.
    pub uuid: Option<String>,
    /// The FAT file system of the disk: of its largest partition that has one, or of the whole disk.
    pub fs: Option<FileSystem>,
}

impl Disk {
    pub fn describe(&self) -> String {
        let what = match (&self.luks, &self.fs) {
            (Some(l), _) => format!("LUKS {}", printable(l, 48)),
            (_, Some(f)) => format!("{} {}", f.kind.name(), f.label),
            _ => String::new(),
        };
        format!(
            "{:<8} {:>9}  {:<24} {:<8} {what}",
            self.name,
            human_bytes(self.bytes),
            printable(&self.model, 60),
            if self.usb { "USB" } else { "INTERNAL" }
        )
    }
}

pub fn human_bytes(n: u64) -> String {
    let mib = n as f64 / f64::from(1 << 20);
    match n {
        0..0xa0_0000 => format!("{mib:.1} MiB"),
        0xa0_0000..0x4000_0000 => format!("{mib:.0} MiB"),
        _ => format!("{:.1} GiB", mib / 1024.0),
    }
}

pub const KEYSTORE_LABEL: &str = "PQKEYSTORE";
/// A backup of a KEYSTORE USB has a label of its own, so that nobody takes it for the original.
pub const BACKUP_LABEL: &str = "PQBACKUP";
pub const PUBLIC_LABEL: &str = "PQPUBLIC";

/// The partition table of a KEYSTORE USB or a backup, as an sfdisk script: GPT, one partition over the disk, of type
/// Linux LUKS, named `label`, with GPT attribute bits 62 (hidden) and 63 (no drive letter). Windows gives no drive
/// letter to a partition type it does not know, so it does not offer to format the stick.
pub fn luks_table(label: &str) -> String {
    format!("label: gpt\ntype=CA7D7CCB-63ED-4C53-861C-1742536059CC, name={label}, attrs=\"GUID:62,63\"\n")
}
/// The PUBLIC USB's partition table: MBR, one FAT32 (LBA) partition over the disk, as Windows and macOS format a
/// stick.
pub const PUBLIC_TABLE: &str = "label: dos\ntype=c\n";

/// The device name of a disk's first partition: `sdb1`, `vdc1`, `nvme0n1p1`, `mmcblk0p1`.
pub fn first_partition(disk: &str) -> String {
    if disk.ends_with(|c: char| c.is_ascii_digit()) { format!("{disk}p1") } else { format!("{disk}1") }
}

pub trait Host: Sync {
    fn checks(&self) -> Checks;
    /// Disks the station may use: whole disks, not the boot medium, none of them mounted.
    fn disks(&self) -> Vec<Disk>;
    /// The disk that has the name of `disk` now is still that disk.
    fn is_same(&self, disk: &Disk) -> bool;
    /// Erases `disk`, writes [`luks_table`], puts LUKS2 with `label` on the partition with `passphrase` and an ext4 file
    /// system inside, and mounts it. One LUKS stick is open at a time: this closes the one before.
    fn format_keystore(&self, disk: &Disk, label: &str, passphrase: &str) -> Result<PathBuf, String>;
    fn open_keystore(&self, disk: &Disk, passphrase: &str, read_only: bool) -> Result<PathBuf, String>;
    /// Erases `disk`, writes [`PUBLIC_TABLE`] and a FAT32 file system on the partition, and mounts it.
    fn format_public(&self, disk: &Disk) -> Result<PathBuf, String>;
    /// Mounts the FAT32 or exFAT file system of `disk`.
    fn open_public(&self, disk: &Disk, read_only: bool) -> Result<PathBuf, String>;
    /// Unmounts what [`Host::open_public`] or [`Host::format_public`] mounted, if anything.
    fn close_public(&self) -> Result<(), String>;
    /// Free bytes in the file system of `dir`.
    fn free_bytes(&self, dir: &Path) -> Result<u64, String>;
    /// Unmounts both, closes LUKS and flushes the disks. Safe to call when nothing is open.
    fn close_all(&self) -> Result<(), String>;
    /// `dir` is a mount point: the station writes nothing to a USB path that fell back to the RAM disk.
    fn is_mounted(&self, dir: &Path) -> bool;
    fn power_off(&self);
    /// The GPU's temperature, if a sensor shows one.
    fn gpu_temp(&self) -> Option<String>;
}

pub struct Linux;

const KEYSTORE_MAP: &str = "pqkeystore";
const KEYSTORE_DIR: &str = "/run/pqkeygen/keystore";
const PUBLIC_DIR: &str = "/run/pqkeygen/public";

fn read_at(dev: &Path, offset: u64, len: usize) -> Option<Vec<u8>> {
    let f = File::open(dev).ok()?;
    let mut buf = vec![0u8; len];
    f.read_exact_at(&mut buf, offset).ok()?;
    Some(buf)
}

/// Up to `len` bytes, fewer at the end of the device.
fn read_at_most(dev: &Path, offset: u64, len: u64) -> Option<Vec<u8>> {
    let mut f = File::open(dev).ok()?;
    f.seek(SeekFrom::Start(offset)).ok()?;
    let mut buf = Vec::new();
    f.take(len).read_to_end(&mut buf).ok()?;
    Some(buf)
}

fn sys(path: impl AsRef<Path>) -> String {
    std::fs::read_to_string(path).map(|s| s.trim().to_string()).unwrap_or_default()
}

/// The ISO 9660 volume id of a device, if it has one.
fn iso_label(dev: &Path) -> Option<String> {
    let pvd = read_at(dev, 32768, 72)?;
    (&pvd[1..6] == b"CD001").then(|| String::from_utf8_lossy(&pvd[40..72]).trim().to_string())
}

/// The ISO image at the start of a boot medium.
#[derive(Debug, PartialEq, Eq)]
struct IsoImage {
    len: u64,
    /// Sector 1 as the ISO has it, if the medium has another one.
    gpt: Option<[u8; 512]>,
}

/// Finds the end of the ISO image: the backup GPT that xorriso writes last, else the ISO 9660 volume size. `None` when the
/// GPT gives a length past 2^64.
///
/// Windows and some firmware "repair" the partition table of a stick that is larger than the ISO: they write a backup GPT
/// at the end of the stick and change three fields of the header in sector 1. The ISO's own backup is still there, and it
/// has what those fields were.
fn iso_image(dev: &Path) -> Option<IsoImage> {
    const SECTOR: u64 = 512;
    let u64_at = |h: &[u8], at: usize| u64::from_le_bytes(h[at..at + 8].try_into().unwrap());
    let Some(h) = read_at(dev, SECTOR, 512).filter(|h| &h[..8] == b"EFI PART") else {
        let pvd = read_at(dev, 32768, 132)?;
        let blocks = u32::from_le_bytes(pvd[80..84].try_into().unwrap());
        let size = u16::from_le_bytes(pvd[128..130].try_into().unwrap());
        return Some(IsoImage { len: u64::from(blocks) * u64::from(size), gpt: None });
    };
    // The entries: where, how many and how long. The backup header follows its own copy of them, right after the last
    // partition.
    let (count, size) = (h[80..84].try_into().unwrap(), h[84..88].try_into().unwrap());
    let (count, size) = (u32::from_le_bytes(count).min(1024) as usize, u32::from_le_bytes(size) as usize);
    let entries = if size == 128 { read_at(dev, u64_at(&h, 72).checked_mul(SECTOR)?, count * size) } else { None };
    let end = entries.iter().flat_map(|e| e.as_chunks::<128>().0).map(|e| u64_at(e, 40)).max().unwrap_or(0);
    let near = end.checked_mul(SECTOR).and_then(|at| read_at_most(dev, at, 1024 * 512)).unwrap_or_default();
    for (n, b) in near.as_chunks::<512>().0.iter().enumerate() {
        let lba = end + n as u64;
        // A backup names its own place and the primary header in sector 1, and has the same disk GUID.
        if &b[..8] != b"EFI PART" || u64_at(b, 24) != lba || u64_at(b, 32) != 1 || b[56..72] != h[56..72] {
            continue;
        }
        let len = (lba + 1).checked_mul(SECTOR)?;
        if u64_at(&h, 32) == lba {
            return Some(IsoImage { len, gpt: None });
        }
        let mut gpt: [u8; 512] = h.try_into().expect("512 bytes");
        gpt[32..40].copy_from_slice(&lba.to_le_bytes());
        gpt[48..56].copy_from_slice(&b[48..56]);
        gpt[16..20].fill(0);
        let crc = crc32(&gpt[..92]);
        gpt[16..20].copy_from_slice(&crc.to_le_bytes());
        return Some(IsoImage { len, gpt: Some(gpt) });
    }
    Some(IsoImage { len: u64_at(&h, 32).checked_add(1)?.checked_mul(SECTOR)?, gpt: None })
}

/// The CRC-32 of GPT headers (that of zlib).
fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0u32, |crc, &b| {
        (0..8).fold(crc ^ u32::from(b), |c, _| if c & 1 == 1 { c >> 1 ^ 0xedb8_8320 } else { c >> 1 })
    })
}

/// sha256 of the ISO file that was written to `dev`.
fn iso_sha256(dev: &Path, iso: &IsoImage) -> std::io::Result<String> {
    let mut f = File::open(dev)?;
    let mut h = Sha256::new();
    let mut left = iso.len;
    let mut buf = vec![0u8; 1 << 20];
    while left > 0 {
        let n = left.min(buf.len() as u64) as usize;
        f.read_exact(&mut buf[..n])?;
        if left == iso.len
            && n >= 1024
            && let Some(gpt) = &iso.gpt
        {
            buf[512..1024].copy_from_slice(gpt);
        }
        h.update(&buf[..n]);
        left -= n as u64;
    }
    Ok(pqkeygen_core::hex::encode(&h.finalize()))
}

/// Whole-disk block devices, without loop, RAM, device-mapper and the like.
fn block_devices() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir("/sys/block")
        .map(|d| d.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();
    v.retain(|n| !["loop", "ram", "zram", "dm-", "md", "nbd"].iter().any(|p| n.starts_with(p)));
    v.sort();
    v
}

fn boot_media() -> Vec<String> {
    block_devices()
        .into_iter()
        .filter(|n| iso_label(&Path::new("/dev").join(n)).is_some_and(|l| l.starts_with("PQKEYGEN")))
        .collect()
}

fn luks_label(dev: &Path) -> Option<String> {
    let h = read_at(dev, 0, 72)?;
    if &h[..6] != b"LUKS\xba\xbe" {
        return None;
    }
    let raw = &h[24..72];
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    Some(if h[7] == 2 { String::from_utf8_lossy(&raw[..end]).into_owned() } else { String::new() })
}

/// The UUID of a LUKS2 header.
fn luks_uuid(dev: &Path) -> Option<String> {
    let h = read_at(dev, 0, 208)?;
    let raw = &h[168..208];
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    (&h[..8] == b"LUKS\xba\xbe\0\x02" && end > 0).then(|| printable(&String::from_utf8_lossy(&raw[..end]), 40))
}

/// The FAT file system of a disk and its device. A stick made on a Mac has a small EFI partition before the one with the
/// files, so the largest partition counts.
fn fat_dev(disk: &str) -> Option<(PathBuf, FileSystem)> {
    let base = Path::new("/sys/block").join(disk);
    let mut parts: Vec<(u64, String)> = std::fs::read_dir(&base)
        .map(|d| {
            d.filter_map(|e| e.ok())
                .filter(|e| e.path().join("partition").exists())
                .map(|e| {
                    (sys(e.path().join("size")).parse().unwrap_or(0), e.file_name().to_string_lossy().into_owned())
                })
                .collect()
        })
        .unwrap_or_default();
    parts.sort();
    let names = parts.into_iter().rev().map(|p| p.1).chain([disk.to_string()]);
    names.map(|n| Path::new("/dev").join(n)).find_map(|d| identify(&read_at(&d, 0, 512)?).map(|f| (d, f)))
}

/// The first partition of a disk, if the kernel shows one.
fn partition_dev(disk: &str) -> Option<PathBuf> {
    let p = first_partition(disk);
    Path::new("/sys/block").join(disk).join(&p).exists().then(|| Path::new("/dev").join(p))
}

/// Where a KEYSTORE USB's LUKS header is: the first partition.
fn luks_dev(disk: &str) -> Option<PathBuf> {
    partition_dev(disk).filter(|p| luks_label(p).is_some())
}

/// `diskseq` of a disk, 0 if there is none: a number that the kernel gives to one disk only, until the next boot.
fn disk_seq(name: &str) -> u64 {
    sys(Path::new("/sys/block").join(name).join("diskseq")).parse().unwrap_or(0)
}

/// What the disk `name` is. `None` for an empty drive.
fn read_disk(name: &str) -> Option<Disk> {
    let base = Path::new("/sys/block").join(name);
    let read = |seq: u64| {
        let bytes = sys(base.join("size")).parse::<u64>().ok()? * 512;
        if bytes == 0 {
            return None;
        }
        let model =
            format!("{} {}", sys(base.join("device/vendor")), sys(base.join("device/model"))).trim().to_string();
        let usb = std::fs::canonicalize(&base).is_ok_and(|p| p.to_string_lossy().contains("/usb"));
        let luks = luks_dev(name).and_then(|d| luks_label(&d));
        let uuid = luks_dev(name).and_then(|d| luks_uuid(&d));
        let fs = fat_dev(name).map(|f| f.1);
        Some(Disk { luks, uuid, fs, name: name.into(), seq, bytes, model, usb })
    };
    // The number changes if the disk is swapped, and it can change when a new stick is read for the first time. All of
    // this must be of one disk. If it is not after a few tries, the station does not erase the disk.
    let mut seq = disk_seq(name);
    let mut disk = read(seq);
    for _ in 0..5 {
        let now = disk_seq(name);
        if now == seq {
            break;
        }
        seq = now;
        disk = read(seq);
    }
    disk
}

fn mounted_sources() -> String {
    std::fs::read_to_string("/proc/mounts").unwrap_or_default()
}

/// Runs a tool; `input` goes to its stdin (a passphrase, never on the command line). Fails with its stderr.
fn run(tool: &str, args: &[&str], input: Option<&[u8]>) -> Result<(), String> {
    let mut c = Command::new(tool);
    c.args(args).env("DM_DISABLE_UDEV", "1").stdout(Stdio::null()).stderr(Stdio::piped());
    c.stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() });
    let mut child = c.spawn().map_err(|e| format!("{tool}: {e}"))?;
    if let Some(bytes) = input {
        let mut stdin = child.stdin.take().expect("piped");
        stdin.write_all(bytes).map_err(|e| format!("{tool}: {e}"))?;
    }
    let out = child.wait_with_output().map_err(|e| format!("{tool}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("{tool} {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()))
    }
}

fn mount(src: &str, target: &str, fstype: &str, read_only: bool, data: &str) -> Result<(), String> {
    std::fs::create_dir_all(target).map_err(|e| format!("{target}: {e}"))?;
    let c = |s: &str| std::ffi::CString::new(s).expect("no NUL");
    let (s, t, f, d) = (c(src), c(target), c(fstype), c(data));
    let mut flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    if read_only {
        flags |= libc::MS_RDONLY;
    }
    if unsafe { libc::mount(s.as_ptr(), t.as_ptr(), f.as_ptr(), flags, d.as_ptr().cast()) } != 0 {
        return Err(format!("mount {src} on {target}: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

fn umount(target: &str) -> Result<(), String> {
    let t = std::ffi::CString::new(target).expect("no NUL");
    if unsafe { libc::umount2(t.as_ptr(), 0) } != 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EINVAL) && e.raw_os_error() != Some(libc::ENOENT) {
            return Err(format!("umount {target}: {e}"));
        }
    }
    Ok(())
}

fn free_bytes(dir: &Path) -> Result<u64, String> {
    use std::os::unix::ffi::OsStrExt;
    let d = std::ffi::CString::new(dir.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(d.as_ptr(), &mut s) } != 0 {
        return Err(format!("{}: {}", dir.display(), std::io::Error::last_os_error()));
    }
    Ok(s.f_bavail as u64 * s.f_frsize as u64)
}

fn dev(disk: &Disk) -> String {
    format!("/dev/{}", disk.name)
}

/// Whether an ext4 file system was cut off and has to replay its journal: until then its files can be older than what was
/// written and synced. `sb` is its superblock.
fn needs_recovery(sb: &[u8]) -> bool {
    const INCOMPAT_RECOVER: u32 = 4;
    u32::from_le_bytes(sb[0x60..0x64].try_into().expect("4 bytes")) & INCOMPAT_RECOVER != 0
}

impl Linux {
    fn close_keystore(&self) -> Result<(), String> {
        umount(KEYSTORE_DIR)?;
        if Path::new(&format!("/dev/mapper/{KEYSTORE_MAP}")).exists() {
            run("cryptsetup", &["close", KEYSTORE_MAP], None)?;
        }
        Ok(())
    }

    /// Wipes the start of `disk`. The caller has unmounted its own mount point first; the other USB stays open.
    fn erase(&self, disk: &Disk) -> Result<(), String> {
        if mounted_sources().lines().any(|l| l.starts_with(&dev(disk))) {
            return Err(format!("{} is mounted", disk.name));
        }
        if !self.is_same(disk) {
            return Err(format!("{} is another disk now", disk.name));
        }
        run("wipefs", &["--all", "--force", &dev(disk)], None)?;
        // Old partition signatures stay on the disk past the table wipefs removed; zero the first MiB as well.
        let f = std::fs::OpenOptions::new().write(true).open(dev(disk)).map_err(|e| format!("{}: {e}", disk.name))?;
        f.write_all_at(&vec![0u8; 1 << 20], 0).and_then(|_| f.sync_all()).map_err(|e| format!("{}: {e}", disk.name))
    }

    /// Writes `table` (an sfdisk script) on `disk` and returns its first partition once the kernel shows it.
    /// sfdisk also wipes old signatures inside the new partition.
    fn partition(&self, disk: &Disk, table: &str) -> Result<String, String> {
        run(
            "sfdisk",
            &["--quiet", "--wipe", "always", "--wipe-partitions", "always", &dev(disk)],
            Some(table.as_bytes()),
        )?;
        for _ in 0..100 {
            if let Some(p) = partition_dev(&disk.name)
                && p.exists()
            {
                return Ok(p.to_string_lossy().into_owned());
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        Err(format!("{}: no partition after sfdisk", disk.name))
    }
}

impl Host for Linux {
    fn checks(&self) -> Checks {
        // The station can start before the kernel has the boot medium's block device ready; wait up to 20 s.
        let mut media = boot_media();
        for _ in 0..20 {
            if !media.is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
            media = boot_media();
        }
        let iso = match media.first() {
            None => Err("boot medium not found (removed, or not a pqkeygen ISO)".to_string()),
            Some(name) => {
                let d = Path::new("/dev").join(name);
                match iso_image(&d) {
                    None => Err(format!("{name}: no ISO image length")),
                    Some(i) => iso_sha256(&d, &i).map(|h| (h, i.len, name.clone())).map_err(|e| format!("{name}: {e}")),
                }
            }
        };
        let nics = std::fs::read_dir("/sys/class/net")
            .map(|d| {
                let mut v: Vec<String> = d
                    .filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n != "lo")
                    .collect();
                v.sort();
                v
            })
            .map_err(|e| format!("/sys/class/net: {e}"));
        let swaps = sys("/proc/swaps").lines().skip(1).filter(|l| !l.trim().is_empty()).count();
        let root_fs = mounted_sources()
            .lines()
            .map(|l| l.split(' ').collect::<Vec<_>>())
            .filter(|f| f.len() > 2 && f[1] == "/")
            .map(|f| f[2].to_string())
            .next_back()
            .unwrap_or_else(|| "unknown".into());
        let secure_boot = std::fs::read("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
            .ok()
            .map(|v| v.last() == Some(&1))
            .or_else(|| Path::new("/sys/firmware/efi").exists().then_some(false));
        let lockdown = sys("/sys/kernel/security/lockdown");
        let lockdown = lockdown
            .split_whitespace()
            .find_map(|w| w.strip_prefix('[').and_then(|w| w.strip_suffix(']')))
            .unwrap_or("unknown")
            .to_string();
        let sig_enforce = sys("/sys/module/module/parameters/sig_enforce") == "Y";
        let ram_bytes = sys("/proc/meminfo")
            .lines()
            .find_map(|l| l.strip_prefix("MemTotal:"))
            .and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
            .map_or(0, |kb| kb * 1024);
        let commit = std::fs::read("/usr/share/pqkeygen/build-info.json")
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|v| v["pqkeygen_commit"].as_str().map(String::from))
            .unwrap_or_else(|| "unknown".into());
        Checks { iso, nics, swaps, root_fs, secure_boot, lockdown, sig_enforce, ram_bytes, ecc: ecc::read(), commit }
    }

    fn disks(&self) -> Vec<Disk> {
        let boot = boot_media();
        let mounts = mounted_sources();
        block_devices()
            .into_iter()
            .filter(|n| !boot.contains(n) && !n.starts_with("sr") && !n.starts_with("fd"))
            .filter(|n| !mounts.lines().any(|l| l.starts_with(&format!("/dev/{n}"))))
            .filter_map(|name| read_disk(&name))
            .collect()
    }

    fn is_same(&self, disk: &Disk) -> bool {
        disk.seq != 0 && disk_seq(&disk.name) == disk.seq
    }

    fn format_keystore(&self, disk: &Disk, label: &str, passphrase: &str) -> Result<PathBuf, String> {
        self.close_keystore()?;
        self.erase(disk)?;
        let d = self.partition(disk, &luks_table(label))?;
        run(
            "cryptsetup",
            &["luksFormat", "--type", "luks2", "--batch-mode", "--label", label, "--key-file", "-", &d],
            Some(passphrase.as_bytes()),
        )?;
        run("cryptsetup", &["open", "--key-file", "-", &d, KEYSTORE_MAP], Some(passphrase.as_bytes()))?;
        let mapped = format!("/dev/mapper/{KEYSTORE_MAP}");
        run("mkfs.ext4", &["-q", "-F", "-L", "pqkeys", &mapped], None)?;
        mount(&mapped, KEYSTORE_DIR, "ext4", false, "")?;
        Ok(PathBuf::from(KEYSTORE_DIR))
    }

    fn open_keystore(&self, disk: &Disk, passphrase: &str, read_only: bool) -> Result<PathBuf, String> {
        self.close_keystore()?;
        let d = luks_dev(&disk.name).ok_or_else(|| format!("{}: no LUKS header", disk.name))?;
        let d = d.to_string_lossy();
        let mut args = vec!["open", "--key-file", "-"];
        if read_only {
            args.push("--readonly");
        }
        args.extend([d.as_ref(), KEYSTORE_MAP]);
        run("cryptsetup", &args, Some(passphrase.as_bytes()))
            .map_err(|e| if e.contains("No key available") { "wrong USB stick password".to_string() } else { e })?;
        let mapped = format!("/dev/mapper/{KEYSTORE_MAP}");
        let mut options = "";
        if read_only {
            let sb = read_at(Path::new(&mapped), 1024, 1024).ok_or_else(|| format!("{}: no superblock", disk.name))?;
            if needs_recovery(&sb) {
                // The stick was pulled or lost power. The newest used leaves can be in the journal only, so the kernel
                // replays it, which writes to the stick. The mount is read-only all the same.
                run("cryptsetup", &["close", KEYSTORE_MAP], None)?;
                run("cryptsetup", &["open", "--key-file", "-", d.as_ref(), KEYSTORE_MAP], Some(passphrase.as_bytes()))?;
            } else {
                options = "noload";
            }
        }
        mount(&mapped, KEYSTORE_DIR, "ext4", read_only, options)?;
        Ok(PathBuf::from(KEYSTORE_DIR))
    }

    fn format_public(&self, disk: &Disk) -> Result<PathBuf, String> {
        umount(PUBLIC_DIR)?;
        self.erase(disk)?;
        let d = self.partition(disk, PUBLIC_TABLE)?;
        run("mkfs.vfat", &["-F", "32", "-n", PUBLIC_LABEL, &d], None)?;
        mount(&d, PUBLIC_DIR, "vfat", false, "utf8,quiet,umask=0022")?;
        Ok(PathBuf::from(PUBLIC_DIR))
    }

    fn close_public(&self) -> Result<(), String> {
        umount(PUBLIC_DIR)
    }

    fn open_public(&self, disk: &Disk, read_only: bool) -> Result<PathBuf, String> {
        umount(PUBLIC_DIR)?;
        let (d, fs) = fat_dev(&disk.name).ok_or_else(|| format!("{}: no FAT32 or exFAT file system", disk.name))?;
        let (fstype, options) = match fs.kind {
            Kind::ExFat => ("exfat", "iocharset=utf8,umask=0022"),
            Kind::Fat32 | Kind::SmallFat => ("vfat", "utf8,quiet,umask=0022"),
        };
        mount(&d.to_string_lossy(), PUBLIC_DIR, fstype, read_only, options)?;
        Ok(PathBuf::from(PUBLIC_DIR))
    }

    fn free_bytes(&self, dir: &Path) -> Result<u64, String> {
        free_bytes(dir)
    }

    fn close_all(&self) -> Result<(), String> {
        unsafe { libc::sync() };
        umount(PUBLIC_DIR)?;
        self.close_keystore()?;
        unsafe { libc::sync() };
        Ok(())
    }

    fn is_mounted(&self, dir: &Path) -> bool {
        let want = dir.to_string_lossy();
        mounted_sources().lines().any(|l| l.split(' ').nth(1) == Some(want.as_ref()))
    }

    fn power_off(&self) {
        let _ = self.close_all();
        let _ = Command::new("systemctl").arg("poweroff").status();
    }

    fn gpu_temp(&self) -> Option<String> {
        if let Some(t) = nvml::temperature() {
            return Some(format!("{t} C"));
        }
        let dir = std::fs::read_dir("/sys/class/hwmon").ok()?;
        for e in dir.filter_map(|e| e.ok()) {
            let name = sys(e.path().join("name"));
            if ["amdgpu", "i915", "xe", "nouveau", "radeon"].contains(&name.as_str())
                && let Ok(milli) = sys(e.path().join("temp1_input")).parse::<i64>()
            {
                return Some(format!("{} C", milli / 1000));
            }
        }
        None
    }
}

/// The NVIDIA driver's management library, loaded at run time if the ISO has it (the nvidia variant).
mod nvml {
    use std::sync::OnceLock;

    type Init = unsafe extern "C" fn() -> i32;
    type Handle = unsafe extern "C" fn(u32, *mut *mut libc::c_void) -> i32;
    type Temp = unsafe extern "C" fn(*mut libc::c_void, i32, *mut u32) -> i32;

    struct Nvml {
        dev: usize,
        temp: Temp,
    }

    fn load() -> Option<Nvml> {
        unsafe {
            let lib = libc::dlopen(c"libnvidia-ml.so.1".as_ptr(), libc::RTLD_NOW);
            if lib.is_null() {
                return None;
            }
            let sym = |name: &std::ffi::CStr| {
                let p = libc::dlsym(lib, name.as_ptr());
                (!p.is_null()).then_some(p)
            };
            let init: Init = std::mem::transmute(sym(c"nvmlInit_v2")?);
            let handle: Handle = std::mem::transmute(sym(c"nvmlDeviceGetHandleByIndex_v2")?);
            let temp: Temp = std::mem::transmute(sym(c"nvmlDeviceGetTemperature")?);
            if init() != 0 {
                return None;
            }
            let mut dev = std::ptr::null_mut();
            if handle(0, &mut dev) != 0 {
                return None;
            }
            Some(Nvml { dev: dev as usize, temp })
        }
    }

    pub fn temperature() -> Option<u32> {
        static LIB: OnceLock<Option<Nvml>> = OnceLock::new();
        let n = LIB.get_or_init(load).as_ref()?;
        let mut t = 0u32;
        // NVML_TEMPERATURE_GPU = 0.
        (unsafe { (n.temp)(n.dev as *mut libc::c_void, 0, &mut t) } == 0).then_some(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cut_file_system_needs_its_journal() {
        // s_feature_incompat of an ext4 file system: filetype, extents, 64bit, flex_bg, csum_seed; mounted, also recover.
        let mut sb = [0u8; 1024];
        sb[0x60..0x64].copy_from_slice(&0x22c2u32.to_le_bytes());
        assert!(!needs_recovery(&sb));
        sb[0x60..0x64].copy_from_slice(&0x22c6u32.to_le_bytes());
        assert!(needs_recovery(&sb));
    }

    #[test]
    fn the_uuid_of_a_luks_header() {
        let f = std::env::temp_dir().join(format!("pqkeygen-luks-{}", std::process::id()));
        let mut h = vec![0u8; 4096];
        h[..8].copy_from_slice(b"LUKS\xba\xbe\0\x02");
        h[24..34].copy_from_slice(b"PQKEYSTORE");
        let uuid = "4ff1e7a0-1f0e-4bb7-9a52-0d5c1c2f8a11";
        h[168..204].copy_from_slice(uuid.as_bytes());
        std::fs::write(&f, &h).unwrap();
        assert_eq!((luks_label(&f).as_deref(), luks_uuid(&f).as_deref()), (Some("PQKEYSTORE"), Some(uuid)));
        h[7] = 1;
        std::fs::write(&f, &h).unwrap();
        assert_eq!(luks_uuid(&f), None);
        std::fs::remove_file(&f).unwrap();
    }

    /// A small disk image as xorriso writes one: GPT, one partition, the backup at the end.
    fn iso(sectors: u64) -> Vec<u8> {
        let mut d = vec![0u8; sectors as usize * 512];
        d.iter_mut().skip(40 * 512).step_by(7).for_each(|b| *b = 9);
        let mut entries = [0u8; 4 * 128];
        entries[32..40].copy_from_slice(&40u64.to_le_bytes());
        entries[40..48].copy_from_slice(&(sectors - 4).to_le_bytes());
        for (at, my, other, table) in [(1, 1, sectors - 1, 2), (sectors - 1, sectors - 1, 1, sectors - 2)] {
            d[table as usize * 512..][..512].copy_from_slice(&entries);
            let h = &mut d[at as usize * 512..][..512];
            h.fill(0);
            h[..8].copy_from_slice(b"EFI PART");
            h[12..16].copy_from_slice(&92u32.to_le_bytes());
            for (i, v) in [(24, my), (32, other), (40, 3), (48, sectors - 3), (72, table)] {
                h[i..i + 8].copy_from_slice(&u64::to_le_bytes(v));
            }
            h[56..72].fill(0x5a);
            h[80..84].copy_from_slice(&4u32.to_le_bytes());
            h[84..88].copy_from_slice(&128u32.to_le_bytes());
            let crc = crc32(&h[..92]);
            h[16..20].copy_from_slice(&crc.to_le_bytes());
        }
        d
    }

    #[test]
    fn the_hash_of_the_iso_on_a_stick() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        let f = std::env::temp_dir().join(format!("pqkeygen-iso-{}", std::process::id()));
        let hash = |disk: &[u8]| {
            std::fs::write(&f, disk).unwrap();
            let i = iso_image(&f).unwrap();
            (iso_sha256(&f, &i).unwrap(), i.len, i.gpt.is_some())
        };
        // Longer than the buffer of the hash.
        let image = iso(3000);
        let want = pqkeygen_core::output::sha256_hex(&image);
        assert_eq!(hash(&image), (want.clone(), 3000 * 512, false));
        // On a larger stick, as written.
        let mut stick = image.clone();
        stick.resize(5000 * 512, 0xee);
        assert_eq!(hash(&stick), (want.clone(), 3000 * 512, false));
        // The table was "repaired": a new backup at the end of the stick, and the header names it.
        let (mut first, mut last) = (stick[512..1024].to_vec(), stick[2999 * 512..3000 * 512].to_vec());
        for (h, at, v) in [(&mut first, 32, 4999u64), (&mut last, 24, 4999)] {
            h[at..at + 8].copy_from_slice(&v.to_le_bytes());
            h[48..56].copy_from_slice(&4990u64.to_le_bytes());
            h[16..20].fill(0);
            let crc = crc32(&h[..92]);
            h[16..20].copy_from_slice(&crc.to_le_bytes());
        }
        stick[512..1024].copy_from_slice(&first);
        stick[4999 * 512..].copy_from_slice(&last);
        assert_eq!(hash(&stick), (want.clone(), 3000 * 512, true));
        // Any other change shows.
        for at in [100, 512 + 100, 1024 + 33, 45 * 512, 2999 * 512 + 100] {
            let mut bad = stick.clone();
            bad[at] ^= 1;
            assert_ne!(hash(&bad).0, want, "byte {at}");
        }
        // No backup GPT near the last partition: the header's own word. Lengths past 2^64 are none.
        let header = |alternate_lba: u64| {
            let mut disk = vec![0u8; 1024];
            disk[512..520].copy_from_slice(b"EFI PART");
            disk[544..552].copy_from_slice(&alternate_lba.to_le_bytes());
            std::fs::write(&f, &disk).unwrap();
            iso_image(&f).map(|i| i.len)
        };
        assert_eq!((header(99), header(1 << 55), header(u64::MAX)), (Some(51_200), None, None));
        std::fs::remove_file(&f).unwrap();
    }

    /// The C calls that need no disk and no root, for ci/memory.sh. The mount cannot succeed: no kernel has the file
    /// system type.
    #[test]
    fn c_calls_that_change_nothing() {
        let dir = std::env::temp_dir().join(format!("pqkeygen-mount-{}", std::process::id()));
        let target = dir.to_str().unwrap();
        let e = mount("none", target, "pqkeygen-no-such-fs", true, "x=1").unwrap_err();
        assert!(e.contains("mount none on"), "{e}");
        let _ = umount(target);
        assert!(free_bytes(&dir).unwrap() > 0);
        std::fs::remove_dir(&dir).unwrap();
        assert!(free_bytes(&dir).is_err());
        eprintln!("GPU temperature: {:?}", Linux.gpu_temp());
    }
}
