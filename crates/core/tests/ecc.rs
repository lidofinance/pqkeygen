//! ECC memory as Linux EDAC reports it, over a fake sysfs tree.

use pqkeygen_core::ecc::{self, Status};

fn tmp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("pqkeygen-ecc-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn mc(root: &std::path::Path, name: &str, ce: &str, ue: &str) {
    let d = root.join("mc").join(name);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("ce_count"), format!("{ce}\n")).unwrap();
    std::fs::write(d.join("ue_count"), format!("{ue}\n")).unwrap();
}

#[test]
fn edac_states() {
    let root = tmp("edac");
    // No EDAC directory (WSL, a kernel without EDAC): cannot tell.
    let e = ecc::read_in(&root);
    assert_eq!(e.status, Status::Unknown);
    assert_eq!(e.status.to_string(), "unknown");
    assert_eq!((e.corrected, e.uncorrected), (None, None));

    // EDAC loaded, no memory controller registered: also unknown (an ECC machine without its EDAC driver reads
    // the same).
    std::fs::create_dir_all(root.join("mc")).unwrap();
    std::fs::write(root.join("mc").join("power"), "").unwrap();
    let e = ecc::read_in(&root);
    assert_eq!(e.status, Status::Unknown);
    assert_eq!(e.status.to_string(), "unknown");
    assert!(e.controllers.is_empty());

    // Two controllers: present, counters summed.
    mc(&root, "mc0", "3", "0");
    mc(&root, "mc1", "1", "2");
    let e = ecc::read_in(&root);
    assert_eq!(e.status, Status::Present);
    assert_eq!(e.status.to_string(), "present");
    assert_eq!(e.controllers, ["mc0", "mc1"]);
    assert_eq!((e.corrected, e.uncorrected), (Some(4), Some(2)));

    // An unreadable counter leaves the sum unknown, not zero.
    std::fs::remove_file(root.join("mc").join("mc1").join("ue_count")).unwrap();
    let e = ecc::read_in(&root);
    assert_eq!((e.corrected, e.uncorrected), (Some(4), None));
    std::fs::remove_dir_all(&root).unwrap();
}

/// Off Linux (macOS) there is no EDAC: the default directory reads unknown without touching the file system, and
/// the status line says why.
#[test]
fn no_edac_off_linux() {
    let e = ecc::read();
    if cfg!(target_os = "linux") {
        assert_eq!(ecc::platform_note(), None);
    } else {
        assert_eq!(e.status, Status::Unknown);
        assert_eq!((e.corrected, e.uncorrected), (None, None));
        assert!(ecc::platform_note().is_some_and(|n| n.contains("no EDAC")));
    }
    // A fake tree still reads as it is on every system, so the CLI tests run on macOS too.
    let root = tmp("off-linux");
    mc(&root, "mc0", "0", "0");
    assert_eq!(ecc::read_in(&root).status, Status::Present);
    std::fs::remove_dir_all(&root).unwrap();
}
