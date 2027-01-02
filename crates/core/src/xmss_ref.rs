//! A second, plain implementation of the leanXMSS tree: one-time key leaves, level-10 subtrees, the levels above
//! with surrogates, authentication paths and their fold. It uses only leanVM's public hash primitives (`Th` via
//! `node`, `chain`, `wots_pk`, SHAKE256), not its tree code, so the verifier does not check leanVM's tree code
//! against itself.
//!
//! The tree (leanXMSS spec, leanVM 0.25): leaf `e` is `Th(P, ADRSc(WOTS_PK, e), ends)` over 80 chains walked 3 steps
//! from secrets `SHAKE256(P | ADRSc(WOTS_PRF, e) | S)`; node `j` of level `l + 1` is `Th(P, ADRSc(TREE, 0, l + 1, j),
//! left | right)`; a key pruned at `b` has a surrogate `SHAKE256(P | ADRSc(SURROGATE, 0, l, j) | S)` in place of
//! every node of level `l >= b` with no leaf below `2^b`.

use lean_xmss::internals::{
    ADRS_SURROGATE, ADRS_WOTS_PRF, CHAIN_LEN, Digest, N, PublicParam, V, adrs, chain, key_values, node, wipe, wots_pk,
};
use zeroize::Zeroizing;

/// Levels below the cached level, and the tree height.
pub const CACHED_LEVEL: usize = 10;
pub const HEIGHT: usize = 32;

/// One key: the seed, `b` and `P`. The seed copy is wiped on drop.
pub struct XmssRef {
    seed: Zeroizing<[u8; 32]>,
    pp: PublicParam,
    b: u32,
}

/// Levels 0 to 10 of one level-10 subtree: `levels[l]` holds its `2^(10 - l)` nodes of level `l`.
pub struct Subtree {
    pub j: u32,
    pub levels: Vec<Vec<Digest>>,
}

impl Subtree {
    pub fn root(&self) -> Digest {
        self.levels[CACHED_LEVEL][0]
    }
}

impl XmssRef {
    /// `None` unless `10 <= b <= 32`.
    pub fn new(seed: &[u8; 32], b: u32) -> Option<Self> {
        if !(CACHED_LEVEL as u32..=HEIGHT as u32).contains(&b) {
            return None;
        }
        let (pp, mut sk_prf) = key_values(seed, &(0..=((1u64 << b) - 1) as u32));
        wipe(&mut sk_prf);
        Some(Self { seed: Zeroizing::new(*seed), pp, b })
    }

    pub fn public_param(&self) -> PublicParam {
        self.pp
    }

    pub fn b(&self) -> u32 {
        self.b
    }

    /// The leaf of one-time key `e`.
    pub fn leaf(&self, e: u32) -> Digest {
        let mut secrets = Zeroizing::new([[0u8; N]; V]);
        keccak256::shake256(&[&self.pp, &adrs(ADRS_WOTS_PRF, e, 0, 0), &self.seed[..]], secrets.as_flattened_mut());
        let ends: [Digest; V] = core::array::from_fn(|i| chain(&self.pp, e, i, 0, CHAIN_LEN - 1, secrets[i]));
        wots_pk(&self.pp, e, &ends)
    }

    /// The surrogate in place of node `j` of `level`.
    pub fn surrogate(&self, level: usize, j: u32) -> Digest {
        let mut out = [0u8; N];
        keccak256::shake256(&[&self.pp, &adrs(ADRS_SURROGATE, 0, level as u32, j), &self.seed[..]], &mut out);
        out
    }

    /// The level-10 subtree `j`, every level. `b >= 10`, so it has no surrogate.
    pub fn subtree(&self, j: u32) -> Subtree {
        let first = j << CACHED_LEVEL;
        let mut levels = vec![(0..1u32 << CACHED_LEVEL).map(|k| self.leaf(first + k)).collect::<Vec<_>>()];
        for level in 1..=CACHED_LEVEL {
            let below = &levels[level - 1];
            let first_j = j << (CACHED_LEVEL - level);
            let up = (0..below.len() / 2)
                .map(|k| node(&self.pp, level, first_j + k as u32, &[below[2 * k], below[2 * k + 1]]))
                .collect();
            levels.push(up);
        }
        Subtree { j, levels }
    }

    /// The authentication path of leaf `e`: its sibling on each level 0 to 31, from `sub` (the subtree above `e`)
    /// and `upper`.
    pub fn auth_path(&self, e: u32, sub: &Subtree, upper: &Upper) -> [Digest; HEIGHT] {
        assert_eq!(sub.j, e >> CACHED_LEVEL, "the subtree above the leaf");
        core::array::from_fn(|level| {
            let sibling = ((u64::from(e) >> level) ^ 1) as u32;
            if level < CACHED_LEVEL {
                let first = sub.j << (CACHED_LEVEL - level);
                sub.levels[level][(sibling - first) as usize]
            } else {
                upper.node(level, sibling)
            }
        })
    }

    /// The authentication path of leaf `e` for an `upper` over any level, and the node of its row above the leaf, computed
    /// from the leaves. The row must not be above level `b`: the levels up to it have no surrogate then.
    pub fn path_from_leaves(&self, e: u32, upper: &Upper) -> ([Digest; HEIGHT], Digest) {
        let top = upper.first;
        let at = |level: usize| (u64::from(e) >> level) as u32;
        // The first node of `level` below the row's node above the leaf.
        let start = |level: usize| at(top) << (top - level);
        let subs: Vec<Subtree> =
            (0..1 << (top - CACHED_LEVEL)).map(|k| self.subtree(start(CACHED_LEVEL) + k)).collect();
        let mut rows = vec![subs.iter().map(Subtree::root).collect::<Vec<_>>()];
        for level in CACHED_LEVEL + 1..=top {
            let below = rows.last().expect("one");
            let pairs = below.as_chunks::<2>().0.iter().zip(start(level)..);
            rows.push(pairs.map(|(pair, j)| node(&self.pp, level, j, pair)).collect());
        }
        let sub = &subs[(at(CACHED_LEVEL) - start(CACHED_LEVEL)) as usize];
        let path = core::array::from_fn(|level| {
            let sibling = at(level) ^ 1;
            if level < CACHED_LEVEL {
                sub.levels[level][(sibling - (sub.j << (CACHED_LEVEL - level))) as usize]
            } else if level < top {
                rows[level - CACHED_LEVEL][(sibling - start(level)) as usize]
            } else {
                upper.node(level, sibling)
            }
        });
        (path, rows[top - CACHED_LEVEL][0])
    }

    /// The root that `leaf`, at index `e`, and `path` reach.
    pub fn fold(&self, e: u32, leaf: Digest, path: &[Digest; HEIGHT]) -> Digest {
        let (mut value, mut j) = (leaf, u64::from(e));
        for (level, sibling) in path.iter().enumerate() {
            let children = if j % 2 == 0 { [value, *sibling] } else { [*sibling, value] };
            j /= 2;
            value = node(&self.pp, level + 1, j as u32, &children);
        }
        value
    }
}

/// The levels of a key from its cached row up to the root, surrogates filled in from the seed.
pub struct Upper {
    /// The level of the cached row: 10, or 13 for the row of an ERC-8519 cache.
    first: usize,
    /// `levels[k]` is level `first + k`, its real nodes only (those with a leaf below `2^b`).
    levels: Vec<Vec<Digest>>,
    /// Surrogates, by level, of node 1 on each level from `b` to 31 (the only ones a fold or path touches).
    surrogates: Vec<(usize, Digest)>,
}

impl Upper {
    /// `row` must hold `2^(b - 10)` nodes.
    pub fn new(r: &XmssRef, row: Vec<Digest>) -> Self {
        Self::over(r, CACHED_LEVEL, row)
    }

    /// The same over the row of level `first`, not above `b`: `2^(b - first)` nodes.
    pub fn over(r: &XmssRef, first: usize, row: Vec<Digest>) -> Self {
        assert_eq!(row.len(), 1 << (r.b as usize - first), "row length");
        let surrogates: Vec<(usize, Digest)> = (r.b as usize..HEIGHT).map(|l| (l, r.surrogate(l, 1))).collect();
        let mut levels = vec![row];
        for level in first + 1..=HEIGHT {
            let below = levels.last().unwrap();
            let up = if below.len() >= 2 {
                (0..below.len() / 2).map(|k| node(&r.pp, level, k as u32, &[below[2 * k], below[2 * k + 1]])).collect()
            } else {
                // One real node below (index 0): its sibling, index 1, is a surrogate.
                let s = surrogates.iter().find(|(l, _)| *l == level - 1).expect("a surrogate above b").1;
                vec![node(&r.pp, level, 0, &[below[0], s])]
            };
            levels.push(up);
        }
        Self { first, levels, surrogates }
    }

    /// Node `j` of `level` (that of the row to 32): real, or the surrogate.
    pub fn node(&self, level: usize, j: u32) -> Digest {
        let nodes = &self.levels[level - self.first];
        match nodes.get(j as usize) {
            Some(d) => *d,
            None => {
                assert_eq!(j, 1, "only node 1 of a level above b is ever needed");
                self.surrogates.iter().find(|(l, _)| *l == level).expect("a surrogate above b").1
            }
        }
    }

    pub fn root(&self) -> Digest {
        self.levels[HEIGHT - self.first][0]
    }
}
