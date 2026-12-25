//! A checkpoint unit or marker file changed on disk: `load` gives the bytes that were stored, or an error. Nothing
//! else passes the MAC.
#![no_main]

use std::sync::OnceLock;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use pqkeygen_core::ckpt::{CkptKey, Scheme, UnitStore};
use pqkeygen_core::derive::Path;
use pqkeygen_fuzz::scratch;

#[derive(Arbitrary, Debug)]
enum Change {
    /// The whole file is these bytes.
    Replace(Vec<u8>),
    /// XOR at positions, then cut or extend.
    Edit {
        xor: Vec<(u16, u8)>,
        cut: u16,
        append: Vec<u8>,
    },
    /// The file of the other unit, or of the other scheme.
    OtherUnit,
    OtherScheme,
}

#[derive(Arbitrary, Debug)]
struct Input {
    marker: bool,
    change: Change,
    ask_count: u8,
}

const COUNT: u32 = 8;

struct Stores {
    units: UnitStore,
    marks: UnitStore,
}

fn body(marker: bool, j0: u64) -> Vec<u8> {
    let scheme = if marker { Scheme::XmssBuilds } else { Scheme::Xmss };
    (0..scheme.body_len(COUNT)).map(|i| i as u8 ^ j0 as u8).collect()
}

fuzz_target!(|i: Input| {
    static S: OnceLock<Stores> = OnceLock::new();
    let s = S.get_or_init(|| {
        let (root, key) = (scratch("unit"), CkptKey::random().unwrap());
        let path = Path::validator(560048, 3).unwrap();
        let new = |scheme| UnitStore::new(&root, &key, scheme, &path, (0, 0xffff), [9; 20]).unwrap();
        Stores { units: new(Scheme::Xmss), marks: new(Scheme::XmssBuilds) }
    });
    for j0 in [0, 8] {
        s.units.store(j0, COUNT, &body(false, j0)).unwrap();
        s.marks.store(j0, COUNT, &body(true, j0)).unwrap();
    }
    let (store, other) = if i.marker { (&s.marks, &s.units) } else { (&s.units, &s.marks) };
    let file = store.unit_path(0);
    let genuine = std::fs::read(&file).unwrap();
    let bytes = match i.change {
        Change::Replace(b) => b,
        Change::Edit { xor, cut, append } => {
            let mut b = genuine.clone();
            for (at, x) in xor {
                let at = at as usize % b.len();
                b[at] ^= x;
            }
            b.truncate(b.len().saturating_sub(cut as usize));
            b.extend(append);
            b
        }
        Change::OtherUnit => std::fs::read(store.unit_path(8)).unwrap(),
        Change::OtherScheme => std::fs::read(other.unit_path(0)).unwrap(),
    };
    std::fs::write(&file, &bytes).unwrap();
    let got = store.load(0, COUNT).expect("the file is there");
    assert_eq!(got.is_ok(), bytes == genuine);
    if let Ok(b) = got {
        assert_eq!(b, body(i.marker, 0));
    }
    // Any other node count is refused, whatever the file holds.
    let count = u32::from(i.ask_count);
    if count != COUNT {
        assert!(store.load(0, count).unwrap().is_err());
    }
});
