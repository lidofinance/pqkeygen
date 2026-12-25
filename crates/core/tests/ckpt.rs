//! Checkpoint units: round trip, and every kind of tampering or swap refused.

use std::os::unix::fs::PermissionsExt;

use pqkeygen_core::ckpt::{CkptKey, Scheme, UnitStore};
use pqkeygen_core::derive::Path;

fn tmp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("pqkeygen-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn store(root: &std::path::Path, key: &CkptKey, account: u32, tag: u8) -> UnitStore {
    UnitStore::new(root, key, Scheme::Xmss, &Path::validator(1, account).unwrap(), (0, (1 << 16) - 1), [tag; 20])
        .unwrap()
}

#[test]
fn round_trip_and_tamper() {
    let root = tmp("ckpt");
    let key = CkptKey::random().unwrap();
    let s = store(&root, &key, 0, 1);
    let body: Vec<u8> = (0..20 * 8).map(|i| i as u8).collect();
    assert!(s.load(0, 8).is_none(), "absent");
    s.store(0, 8, &body).unwrap();
    assert_eq!(s.load(0, 8).unwrap().unwrap(), body);
    let mode = std::fs::metadata(s.unit_path(0)).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // One flipped body byte.
    let path = s.unit_path(0);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[60] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    assert!(s.load(0, 8).unwrap().is_err(), "flipped byte");
    bytes[60] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    assert!(s.load(0, 8).unwrap().is_ok());

    // Truncated, or a wrong count.
    std::fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
    assert!(s.load(0, 8).unwrap().is_err(), "truncated");
    std::fs::write(&path, &bytes).unwrap();
    assert!(s.load(0, 7).unwrap().is_err(), "count");

    // The same file at another position.
    std::fs::copy(&path, s.unit_path(8)).unwrap();
    assert!(s.load(8, 8).unwrap().is_err(), "moved to j0=8");

    // Another key, another account, another P: each refuses the file.
    let other_key = store(&root, &CkptKey::random().unwrap(), 0, 1);
    assert!(other_key.load(0, 8).unwrap().is_err(), "other MAC key");
    let other_account = store(&root, &key, 1, 1);
    std::fs::create_dir_all(other_account.unit_path(0).parent().unwrap()).unwrap();
    std::fs::copy(&path, other_account.unit_path(0)).unwrap();
    assert!(other_account.load(0, 8).unwrap().is_err(), "other account");
    let other_p = store(&root, &key, 0, 2);
    std::fs::create_dir_all(other_p.unit_path(0).parent().unwrap()).unwrap();
    std::fs::copy(&path, other_p.unit_path(0)).unwrap();
    assert!(other_p.load(0, 8).unwrap().is_err(), "other P");

    s.remove_all().unwrap();
    assert!(!path.exists());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn key_file() {
    let root = tmp("ckptkey");
    let path = root.join("ckpt.key");
    let a = CkptKey::create_file(&path).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(CkptKey::create_file(&path).is_err(), "never overwrites a key file");
    let b = CkptKey::from_file(&path).unwrap();
    let s1 = store(&root, &a, 0, 1);
    s1.store(0, 1, &[5; 20]).unwrap();
    assert!(store(&root, &b, 0, 1).load(0, 1).unwrap().is_ok(), "same key from the file");
    std::fs::write(&path, [0u8; 31]).unwrap();
    assert!(CkptKey::from_file(&path).is_err(), "31-byte key");
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn pass_markers_hold_a_hash_and_counts_and_bind_like_units() {
    let root = tmp("marker");
    let key = CkptKey::random().unwrap();
    let path = Path::validator(1, 0).unwrap();
    let range = (0, (1 << 16) - 1);
    let units = UnitStore::new(&root, &key, Scheme::Xmss, &path, range, [1; 20]).unwrap();
    let marks = UnitStore::new(&root, &key, Scheme::XmssBuilds, &path, range, [1; 20]).unwrap();
    assert_eq!(Scheme::XmssBuilds.body_len(256), 34, "a marker holds SHA-256 of the unit body and two counts");
    assert_eq!(Scheme::VrfBuilds.body_len(256), 34);
    assert_eq!(Scheme::Xmss.body_len(8), 160);
    assert_ne!(units.unit_path(0), marks.unit_path(0), "markers live apart from the units");
    let hash = [9u8; 34];
    marks.store(0, 8, &hash).unwrap();
    assert_eq!(marks.load(0, 8).unwrap().unwrap(), hash);
    // A marker file copied over a unit, or a unit over a marker, is refused: the scheme is in the header.
    std::fs::copy(marks.unit_path(0), units.unit_path(0)).unwrap();
    assert!(units.load(0, 8).unwrap().is_err(), "marker read as a unit");
    let vrf_marks = UnitStore::new(&root, &key, Scheme::VrfBuilds, &path, range, [1; 20]).unwrap();
    std::fs::copy(marks.unit_path(0), vrf_marks.unit_path(0)).unwrap();
    assert!(vrf_marks.load(0, 8).unwrap().is_err(), "xmss marker read as a vrf marker");
    std::fs::remove_dir_all(&root).unwrap();
}
