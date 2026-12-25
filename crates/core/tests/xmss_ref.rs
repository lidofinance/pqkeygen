//! The independent leanXMSS reference that the verifier uses, against leanVM. TEST SEEDS ONLY: these tests sign with
//! a public test seed to get leanVM's paths; the tool itself never signs.

use lean_xmss::LeanXmssExpandedSecretKey;
use lean_xmss::internals::sig_path;
use pqkeygen_backend::tree::XmssKeyContext;
use pqkeygen_core::xmss_ref::{Upper, XmssRef};

const SEED: &[u8; 32] = b"xmss-ref-TEST-seed-NOT-REAL-KEY!";

#[test]
fn subtree_roots_match_leanvm() {
    for (b, js) in [(10u32, vec![0u32]), (16, vec![0, 1, 63]), (32, vec![0, 5, (1 << 22) - 1])] {
        let ctx = XmssKeyContext::pruned(SEED, b).unwrap();
        let r = XmssRef::new(SEED, b).unwrap();
        assert_eq!(r.public_param(), ctx.public_param(), "P at b={b}");
        for j in js {
            assert_eq!(r.subtree(j).root(), ctx.subtree_root(j), "b={b} j={j}");
        }
    }
}

#[test]
fn paths_match_leanvm_signatures_and_fold_to_the_root() {
    for b in [10u32, 12, 16] {
        let sk = LeanXmssExpandedSecretKey::pruned(SEED, b).unwrap();
        let pk = sk.public_key();
        let ctx = XmssKeyContext::pruned(SEED, b).unwrap();
        let row: Vec<_> = (0..ctx.cached_nodes()).map(|j| ctx.subtree_root(j)).collect();
        let r = XmssRef::new(SEED, b).unwrap();
        let upper = Upper::new(&r, row);
        assert_eq!(upper.root(), *lean_xmss::internals::pk_root(&pk), "b={b} upper root");
        let last = ((1u64 << b) - 1) as u32;
        for e in [0, 1, 1023, last / 3, last] {
            let sub = r.subtree(e >> 10);
            let path = r.auth_path(e, &sub, &upper);
            let sig = lean_xmss::sign(&sk, &[1; 40], e);
            assert_eq!(&path, sig_path(&sig), "b={b} e={e}");
            assert_eq!(r.fold(e, r.leaf(e), &path), upper.root(), "b={b} e={e} fold");
        }
    }
}

#[test]
fn a_wrong_row_node_moves_the_root() {
    let ctx = XmssKeyContext::pruned(SEED, 12).unwrap();
    let mut row: Vec<_> = (0..ctx.cached_nodes()).map(|j| ctx.subtree_root(j)).collect();
    let r = XmssRef::new(SEED, 12).unwrap();
    let good = Upper::new(&r, row.clone()).root();
    row[2][0] ^= 1;
    assert_ne!(Upper::new(&r, row).root(), good);
}
