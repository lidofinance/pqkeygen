//! ECC memory, as Linux EDAC reports it under `/sys/devices/system/edac/mc/`.
//!
//! An EDAC memory controller (`mcN`) registers when the platform driver finds ECC enabled, and then counts
//! corrected (`ce_count`) and uncorrected (`ue_count`) errors. The answer is a hint, not proof:
//! - `present`: at least one controller is registered.
//! - `in-band`: the controller is that of an Intel client chip, which keeps the check bits in normal memory. The firmware
//!   can protect all of the memory or a part of it, and the kernel does not say which.
//! - `unknown`: no controller is registered, or there is no EDAC directory at all (WSL, VMs, kernels without
//!   EDAC). On most desktop chipsets this means no ECC; an ECC machine whose EDAC driver is missing reads the same.
//!
//! macOS has no EDAC, so there the answer is always `unknown` (Apple Silicon memory has no ECC that the OS
//! reports). The non-ECC warnings then show, which is right for those machines.

use std::path::Path;

/// Where Linux puts EDAC.
pub const EDAC_DIR: &str = "/sys/devices/system/edac";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Present,
    InBand,
    Unknown,
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Status::Present => "present",
            Status::InBand => "in-band",
            Status::Unknown => "unknown",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ecc {
    pub status: Status,
    /// The registered controllers, sorted (`mc0`, ...).
    pub controllers: Vec<String>,
    /// Corrected errors over all controllers since boot; `None` if there is no controller or a counter is unreadable.
    pub corrected: Option<u64>,
    /// Uncorrected errors, the same way.
    pub uncorrected: Option<u64>,
}

impl Ecc {
    /// The kernel counts memory errors here. With [`Status::InBand`] perhaps not those of all the memory.
    pub fn shown(&self) -> bool {
        self.status != Status::Unknown
    }

    /// How far each counter went up from `before` to `self`: (corrected, uncorrected). `None` where either reading
    /// lacks the counter.
    pub fn increase_since(&self, before: &Ecc) -> (Option<u64>, Option<u64>) {
        let up = |a: Option<u64>, b: Option<u64>| Some(b?.saturating_sub(a?));
        (up(before.corrected, self.corrected), up(before.uncorrected, self.uncorrected))
    }
}

/// Why ECC reads `unknown` on this OS whatever the machine has, for the status line: `None` on Linux.
pub fn platform_note() -> Option<&'static str> {
    if cfg!(target_os = "linux") { None } else { Some("no EDAC on this OS (macOS); ECC cannot be shown") }
}

/// This machine's EDAC state.
pub fn read() -> Ecc {
    read_in(Path::new(EDAC_DIR))
}

/// [`read`] over an EDAC sysfs directory. Off Linux, [`EDAC_DIR`] itself reads `unknown` without a look; another
/// directory (a test's fake tree) is read as on Linux.
pub fn read_in(root: &Path) -> Ecc {
    let unknown = Ecc { status: Status::Unknown, controllers: Vec::new(), corrected: None, uncorrected: None };
    if !cfg!(target_os = "linux") && root == Path::new(EDAC_DIR) {
        return unknown;
    }
    let Ok(dir) = std::fs::read_dir(root.join("mc")) else {
        return unknown;
    };
    let mut controllers: Vec<String> = dir
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.strip_prefix("mc").is_some_and(|i| !i.is_empty() && i.bytes().all(|c| c.is_ascii_digit())))
        .collect();
    controllers.sort();
    if controllers.is_empty() {
        return unknown;
    }
    let sum = |file: &str| -> Option<u64> {
        controllers.iter().try_fold(0u64, |acc, mc| {
            let s = std::fs::read_to_string(root.join("mc").join(mc).join(file)).ok()?;
            acc.checked_add(s.trim().parse().ok()?)
        })
    };
    let (corrected, uncorrected) = (sum("ce_count"), sum("ue_count"));
    // The name that the kernel's igen6_edac gives its controllers.
    let in_band = controllers.iter().any(|mc| {
        let name = std::fs::read_to_string(root.join("mc").join(mc).join("mc_name"));
        name.is_ok_and(|n| n.starts_with("Intel_client_SoC"))
    });
    let status = if in_band { Status::InBand } else { Status::Present };
    Ecc { status, controllers, corrected, uncorrected }
}
