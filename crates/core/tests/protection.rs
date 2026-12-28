//! EIP-8559 files and ERC-8570's occasional_leaf.

use std::os::unix::fs::PermissionsExt;

use pqkeygen_core::protection::{self, Interchange, OCCASIONAL_COUNT, occasional_leaf};
use sha2::{Digest, Sha256};

const GVR: [u8; 32] = [0x11; 32];
const PK: [u8; 40] = [0x22; 40];

/// ERC-8570's start leaf: `int.from_bytes(sha256(message), 'big') % 2**20`, computed with big integers as the
/// Python reference does: Horner's rule over every byte, modulo 2^20.
fn erc_start(message: &[u8]) -> u32 {
    Sha256::digest(message).iter().fold(0u64, |acc, &b| (acc * 256 + u64::from(b)) % u64::from(OCCASIONAL_COUNT)) as u32
}

#[test]
fn start_leaf_is_sha256_modulo_2_20() {
    for i in 0u8..32 {
        let m = [i; 40];
        assert_eq!(occasional_leaf(&m, &[], OCCASIONAL_COUNT), Some(erc_start(&m)));
    }
}

#[test]
fn used_leaves_are_skipped_upwards_and_wrap() {
    let m = [7u8; 40];
    let s = erc_start(&m);
    assert_eq!(occasional_leaf(&m, &[(s, s)], OCCASIONAL_COUNT), Some((s + 1) % OCCASIONAL_COUNT));
    // A range covering the start and the following leaves, given in two overlapping parts and out of order.
    let hist = [(s + 3, s + 9), (s, s + 4)];
    assert_eq!(occasional_leaf(&m, &hist, OCCASIONAL_COUNT), Some(s + 10));
    // From the start to the top of the range: wraps to leaf 0, then past the used bottom leaves.
    let hist = [(s, OCCASIONAL_COUNT - 1), (0, 4)];
    assert_eq!(occasional_leaf(&m, &hist, OCCASIONAL_COUNT), Some(5));
    // Leaves of the GENERAL range do not matter.
    assert_eq!(occasional_leaf(&m, &[(OCCASIONAL_COUNT, u32::MAX)], OCCASIONAL_COUNT), Some(s));
    // A range from below the start to above the OCCASIONAL range.
    assert_eq!(occasional_leaf(&m, &[(0, u32::MAX - 1)], OCCASIONAL_COUNT), None);
}

#[test]
fn used_up_range_gives_none() {
    let m = [9u8; 40];
    assert_eq!(occasional_leaf(&m, &[(0, OCCASIONAL_COUNT - 1)], OCCASIONAL_COUNT), None);
    let split = [(0, 100), (101, OCCASIONAL_COUNT - 1)];
    assert_eq!(occasional_leaf(&m, &split, OCCASIONAL_COUNT), None);
    // One leaf left, anywhere: it is found.
    let one_left = [(0, 99_999), (100_001, OCCASIONAL_COUNT - 1)];
    assert_eq!(occasional_leaf(&m, &one_left, OCCASIONAL_COUNT), Some(100_000));
}

#[test]
fn a_small_pruned_key_uses_all_its_leaves() {
    let m = [5u8; 40];
    let count = 1 << 12;
    assert_eq!(occasional_leaf(&m, &[], count), Some(erc_start(&m) % count));
    assert_eq!(occasional_leaf(&m, &[(0, count - 1)], count), None);
}

fn file(data: &str) -> String {
    format!(
        r#"{{"metadata":{{"interchange_format_version":"6","genesis_validators_root":"0x{}"}},"data":{data}}}"#,
        "11".repeat(32)
    )
}

#[test]
fn parse_keeps_other_records_and_adds_the_leaf() {
    let other = format!("0x{}", "33".repeat(40));
    let doc = file(&format!(
        r#"[{{"pubkey":"{other}","used_leaf_ranges":[{{"first":"5","last":"9"}}],
             "signed_blocks":[{{"slot":"96250","signing_root":"0xab"}}],
             "signed_attestations":[{{"source_epoch":"1","target_epoch":"2"}}]}},
            {{"pubkey":"0x{}","used_leaf_ranges":[{{"first":"0","last":"0"}}],"signed_blocks":[],
             "signed_attestations":[]}}]"#,
        "22".repeat(40)
    ));
    let mut f = Interchange::parse(doc.as_bytes(), &GVR).unwrap();
    assert_eq!(f.history(&PK), vec![(0, 0)]);
    f.record(&PK, 77);
    let back = Interchange::parse(f.to_json().as_bytes(), &GVR).unwrap();
    assert_eq!(back.history(&PK), vec![(0, 0), (77, 77)]);
    assert_eq!(back.history(&[0x33; 40]), vec![(5, 9)]);
    let v: serde_json::Value = serde_json::from_str(&back.to_json()).unwrap();
    assert_eq!(v["data"][0]["signed_blocks"][0]["slot"], "96250");
    assert_eq!(v["data"][0]["signed_attestations"][0]["target_epoch"], "2");
    assert_eq!(v["metadata"]["interchange_format_version"], "6");
    // A key with no item gets one.
    let mut empty = Interchange::new(GVR);
    empty.record(&PK, 3);
    let v: serde_json::Value = serde_json::from_str(&empty.to_json()).unwrap();
    assert_eq!(v["data"][0]["pubkey"], format!("0x{}", "22".repeat(40)));
    assert_eq!(v["data"][0]["used_leaf_ranges"], serde_json::json!([{"first": "3", "last": "3"}]));
    assert_eq!(v["data"][0]["signed_blocks"], serde_json::json!([]));
}

#[test]
fn the_history_is_every_item_of_the_key() {
    let pk = "22".repeat(40);
    let doc = file(&format!(
        r#"[{{"pubkey":"0x{pk}","used_leaf_ranges":[{{"first":"1","last":"1"}}],"signed_blocks":[],"signed_attestations":[]}},
            {{"pubkey":"0x{}","used_leaf_ranges":[{{"first":"2","last":"3"}}],"signed_blocks":[],"signed_attestations":[]}}]"#,
        pk.to_uppercase()
    ));
    let f = Interchange::parse(doc.as_bytes(), &GVR).unwrap();
    assert_eq!(f.history(&PK), vec![(1, 1), (2, 3)]);
}

#[test]
fn bad_files_are_refused() {
    let pk = "22".repeat(40);
    let item = |ranges: &str| {
        format!(r#"[{{"pubkey":"0x{pk}","used_leaf_ranges":{ranges},"signed_blocks":[],"signed_attestations":[]}}]"#)
    };
    let bad = [
        file(&item(r#"[{"first":"9","last":"8"}]"#)),
        file(&item(r#"[{"first":"0x1","last":"8"}]"#)),
        file(&item(r#"[{"first":"01","last":"8"}]"#)),
        file(&item(r#"[{"first":"+1","last":"8"}]"#)),
        file(&item(r#"[{"first":"1","last":"4294967296"}]"#)),
        file(&item(r#"[{"first":1,"last":8}]"#)),
        file(&item(r#"[{"first":"1"}]"#)),
        file(r#"[{"pubkey":"0x2222","used_leaf_ranges":[],"signed_blocks":[],"signed_attestations":[]}]"#),
        file(&format!(r#"[{{"pubkey":"0x{pk}","used_leaf_ranges":[],"signed_attestations":[]}}]"#)),
        file(&format!(r#"[{{"pubkey":"0x{pk}","signed_blocks":[],"signed_attestations":[]}}]"#)),
        file(r#"{}"#),
        file(&item("[]")).replace(r#""6""#, r#""5""#),
        file(&item("[]")).replace(r#""6""#, "6"),
        "[]".into(),
    ];
    for doc in bad {
        assert!(Interchange::parse(doc.as_bytes(), &GVR).is_err(), "accepted {doc}");
    }
    let good = file(&item(r#"[{"first":"0","last":"4294967295"}]"#));
    assert!(Interchange::parse(good.as_bytes(), &GVR).is_ok());
    // Another chain's file.
    let e = Interchange::parse(good.as_bytes(), &[0x12; 32]).unwrap_err();
    assert!(matches!(e, protection::Error::OtherChain { .. }), "{e}");
}

/// A whole key from another file: leaves, blocks and attestations, each once, and nothing of other keys.
#[test]
fn merge_takes_every_record_of_one_key() {
    let item = |pk: &str, leaf: u32, slot: u32| {
        format!(
            r#"{{"pubkey":"0x{pk}","used_leaf_ranges":[{{"first":"{leaf}","last":"{leaf}"}}],
                 "signed_blocks":[{{"slot":"{slot}","signing_root":"0xab"}}],
                 "signed_attestations":[{{"source_epoch":"{slot}","target_epoch":"{}"}}]}}"#,
            slot + 1
        )
    };
    let (pk, other) = ("22".repeat(40), "33".repeat(40));
    let read = |items: &[String]| Interchange::parse(file(&format!("[{}]", items.join(","))).as_bytes(), &GVR).unwrap();
    // The key has two items in the other file, one of them known here.
    let from = read(&[item(&pk, 1, 64), item(&other, 2, 70), item(&pk, 3, 80)]);
    let mut to = read(&[item(&pk, 1, 64)]);
    to.merge(&PK, &from);
    let once = to.clone();
    to.merge(&PK, &from);
    assert_eq!(to, once);
    assert_eq!((to.pubkeys(), to.history(&PK)), (vec![PK], vec![(1, 1), (3, 3)]));
    let v: serde_json::Value = serde_json::from_str(&to.to_json()).unwrap();
    let slots: Vec<_> = v["data"][0]["signed_blocks"].as_array().unwrap().iter().map(|b| b["slot"].clone()).collect();
    assert_eq!(slots, ["64", "80"]);
    let targets = v["data"][0]["signed_attestations"].as_array().unwrap();
    assert_eq!(targets.iter().map(|a| a["target_epoch"].clone()).collect::<Vec<_>>(), ["65", "81"]);
    // Into a file without the key, and from one without it.
    let mut empty = Interchange::new(GVR);
    empty.merge(&[0x44; 40], &from);
    assert_eq!(empty, Interchange::new(GVR));
    empty.merge(&PK, &from);
    assert_eq!(empty.history(&PK), [(1, 1), (3, 3)]);
}

/// serde_json keeps the last of two equal keys. Two items run together by damage to the file would lose the first
/// one's used leaves, and the next write would drop them from the disk.
#[test]
fn a_repeated_key_is_refused() {
    let pk = "22".repeat(40);
    let merged = file(&format!(
        r#"[{{"pubkey":"0x{pk}","used_leaf_ranges":[{{"first":"1","last":"1"}}],
             "used_leaf_ranges":[{{"first":"2","last":"3"}}],"signed_blocks":[],"signed_attestations":[]}}]"#
    ));
    let range = file(&format!(
        r#"[{{"pubkey":"0x{pk}","used_leaf_ranges":[{{"first":"1","first":"3","last":"3"}}],"signed_blocks":[],
             "signed_attestations":[]}}]"#
    ));
    let data = file("[]").replace(r#""data":[]"#, r#""data":[],"data":[]"#);
    for doc in [merged, range, data] {
        let e = Interchange::parse(doc.as_bytes(), &GVR).expect_err(&doc).to_string();
        assert!(e.contains("repeated key"), "{e}");
    }
}

#[test]
fn write_is_atomic_private_and_read_back() {
    let dir = std::env::temp_dir().join(format!("pqkeygen-protection-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("signing_protection.json");
    assert!(protection::read(&path, &GVR).unwrap().is_none());
    let mut f = Interchange::new(GVR);
    f.record(&PK, 12);
    {
        let _lock = protection::Lock::acquire(&path).unwrap();
        protection::write(&path, &f).unwrap();
    }
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let back = protection::read(&path, &GVR).unwrap().unwrap();
    assert_eq!(back.history(&PK), vec![(12, 12)]);
    // Only the file and its lock remain: no temporary file.
    let mut names: Vec<String> =
        std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    assert_eq!(names, ["signing_protection.json", "signing_protection.json.lock"]);
    assert!(protection::read(&path, &[0x12; 32]).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn known_roots() {
    let root = |id| protection::known_genesis_validators_root(id).map(|r| pqkeygen_core::hex::encode(&r));
    assert_eq!(root(1).unwrap(), "4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95");
    assert_eq!(root(560048).unwrap(), "212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f");
    assert!(root(7).is_none());
}

/// Two files that both record leaves of one key: each gets the ranges it lacks, once.
#[test]
fn ranges_of_another_file_are_added_once() {
    let (key, other) = ([1u8; 40], [2u8; 40]);
    let mut a = Interchange::new([9; 32]);
    a.record(&key, 5);
    assert!(!a.is_unused());
    let mut b = Interchange::new([9; 32]);
    b.add_key(&key);
    b.add_key(&other);
    assert!(b.is_unused());
    assert_eq!(b.pubkeys(), [key, other]);
    for _ in 0..2 {
        b.add_ranges(&key, &a.history(&key));
        b.add_ranges(&key, &[(7, 9)]);
    }
    assert_eq!(b.history(&key), [(5, 5), (7, 9)]);
    assert!(b.history(&other).is_empty());
}
