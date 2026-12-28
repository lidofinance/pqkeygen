//! A build killed at any backend call, its checkpoint files damaged, then resumed, over a small made-up tree. The
//! resumed build must finish with every node right:
//! - after any damage to the unit and marker files;
//! - and, with two or more passes, also when one build in the first run gave a wrong node.
#![no_main]

use std::cell::Cell;
use std::path::Path as FsPath;
use std::sync::OnceLock;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use pqkeygen_core::ckpt::{CkptKey, Scheme, UnitStore};
use pqkeygen_core::derive::Path;
use pqkeygen_core::keygen::{Error, UNIT_NODES};
use pqkeygen_core::passes::{TreeCounts, TreeJob, run_tree};
use pqkeygen_fuzz::scratch;

#[derive(Arbitrary, Debug)]
enum Change {
    Delete,
    Replace(Vec<u8>),
    Xor(u16, u8),
    Truncate(u16),
    /// Copy another file over this one.
    Copy(u8),
    /// A marker under a valid MAC with any counts, over the unit's real hash or a wrong one.
    Marker {
        agree: u8,
        made: u8,
        right_hash: bool,
    },
}

#[derive(Arbitrary, Debug)]
struct Input {
    nodes: u16,
    call_units: u8,
    chunk_units: u8,
    first_passes: u8,
    passes: u8,
    /// The backend call that fails, which ends the first run.
    die_at: u8,
    /// One wrong byte: (backend call, node in the call, bit).
    fault: Option<(u8, u16, u8)>,
    changes: Vec<(u8, Change)>,
}

fn node(j: u64) -> [u8; 20] {
    let mut n = [0xa5; 20];
    n[..8].copy_from_slice(&j.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(17).to_be_bytes());
    n
}

fuzz_target!(|i: Input| {
    static KEY: OnceLock<(std::path::PathBuf, CkptKey)> = OnceLock::new();
    let (root, key) = KEY.get_or_init(|| (scratch("resume"), CkptKey::random().unwrap()));
    let path = Path::validator(560048, 0).unwrap();
    let new = |scheme| UnitStore::new(root, key, scheme, &path, (0, 0xffff), [1; 20]).unwrap();
    let (units, marks) = (new(Scheme::Xmss), new(Scheme::XmssBuilds));

    let count = u64::from(i.nodes) % (4 * UNIT_NODES) + 1;
    let nunits = count.div_ceil(UNIT_NODES);
    let j0 = |u: u64| u * UNIT_NODES;
    let n = |u: u64| UNIT_NODES.min(count - j0(u)) as u32;
    let run = |passes: u32, die_at: Option<u32>, fault: Option<(u8, u16, u8)>| -> Result<TreeCounts, Error> {
        let job = TreeJob {
            what: "xmss",
            label: "node",
            store: &units,
            marks: (passes >= 2).then_some(&marks),
            first: 0,
            count,
            call_units: u64::from(i.call_units % 3),
            chunk_units: u64::from(i.chunk_units % 4),
            passes,
            samples: 0,
            threads: 1,
            progress: &Default::default(),
        };
        let calls = Cell::new(0u32);
        let mut compute = |first: u64, len: u64, out: &mut [[u8; 20]]| {
            assert_eq!(out.len() as u64, len);
            assert!(first + len <= count, "a call past the tree");
            let call = calls.replace(calls.get() + 1);
            if Some(call) == die_at {
                return Err(Error::Invalid("killed".into()));
            }
            for (k, o) in out.iter_mut().enumerate() {
                *o = node(first + k as u64);
            }
            if let Some((at, slot, bit)) = fault
                && u32::from(at) == call
            {
                out[slot as usize % len as usize][usize::from(bit) / 8 % 20] ^= 1 << (bit % 8);
            }
            Ok(())
        };
        run_tree(&job, &mut compute, &node, &|_| {})
    };
    let all_right = || {
        (0..nunits).all(|u| {
            let want: Vec<u8> = (j0(u)..j0(u) + u64::from(n(u))).flat_map(node).collect();
            matches!(units.load(j0(u), n(u)), Some(Ok(b)) if b == want)
        })
    };

    let first_passes = u32::from(i.first_passes % 5) + 1;
    let first = run(first_passes, Some(i.die_at.into()), i.fault);
    if first.is_ok() && (i.fault.is_none() || first_passes >= 2) {
        assert!(all_right(), "the first run ended with a wrong node");
    }

    // Unit files, then marker files.
    let files: Vec<_> = [&units, &marks].iter().flat_map(|s| (0..nunits).map(|u| s.unit_path(j0(u)))).collect();
    let edit = |f: &FsPath, g: &dyn Fn(&mut Vec<u8>)| {
        if let Ok(mut b) = std::fs::read(f) {
            g(&mut b);
            std::fs::write(f, b).unwrap();
        }
    };
    let mut false_marker = false;
    for (which, change) in i.changes.iter().take(8) {
        let which = usize::from(*which) % files.len();
        let f = &files[which];
        match change {
            Change::Delete => drop(std::fs::remove_file(f)),
            Change::Replace(b) => std::fs::write(f, b).unwrap(),
            Change::Xor(at, x) => edit(f, &|b| {
                if !b.is_empty() {
                    let at = usize::from(*at) % b.len();
                    b[at] ^= x;
                }
            }),
            Change::Truncate(len) => edit(f, &|b| b.truncate((*len).into())),
            Change::Copy(from) => {
                if let Ok(b) = std::fs::read(&files[usize::from(*from) % files.len()]) {
                    std::fs::write(f, b).unwrap();
                }
            }
            Change::Marker { agree, made, right_hash } => {
                let u = which as u64 % nunits;
                if let Some(Ok(b)) = units.load(j0(u), n(u)) {
                    let mut m = pqkeygen_core::hex::decode(&pqkeygen_core::output::sha256_hex(&b)).unwrap();
                    m[0] ^= u8::from(!right_hash);
                    m.extend([*agree, *made]);
                    marks.store(j0(u), n(u), &m).unwrap();
                    false_marker = true;
                }
            }
        }
    }

    let passes = u32::from(i.passes % 5) + 1;
    let r = run(passes, None, None);
    // One pass cannot see a wrong node of the first run, and a false marker vouches for one.
    if i.fault.is_none() || (passes >= 2 && !false_marker) {
        let c = r.expect("the resumed run finishes");
        assert!(all_right(), "a wrong node after the resumed run");
        assert_eq!(c.reused + c.built, nunits);
    }
    units.remove_all().unwrap();
    marks.remove_all().unwrap();
});
