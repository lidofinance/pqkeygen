//! The key contexts: what building a key in parts needs. Each cached node is built on its own, on any thread and in
//! any order, from leanVM's own subtree code (`lean_xmss::internals::subtree`, `lean_vrf::internals::subtrees`);
//! then the nodes are folded into the public key or the VRF root here, and written in leanVM's cache format. leanVM's
//! unmodified `from_cache_bytes` loads every key built this way; the core checks that for every key.

use std::ops::{Range, RangeInclusive};

use lean_vrf::internals as vrf;
use lean_xmss::LeanXmssPublicKey;
use lean_xmss::internals::{self as xmss, CACHED_LEVEL, Digest, PublicParam};
use zeroize::{Zeroize, Zeroizing};

use crate::{VrfValue, XmssDigest};

/// The leanXMSS tree height.
const HEIGHT: usize = 32;
/// The leanVRF tree depth.
const VRF_DEPTH: usize = 32;

const _: () = assert!(CACHED_LEVEL == crate::XMSS_CACHED_LEVEL as usize && HEIGHT == lean_xmss::LOG_LIFETIME);
const _: () = assert!(VRF_DEPTH == lean_vrf::VRF_TREE_DEPTH);

/// The leaf indices `0..=2^b - 1` of the key pruned at `b`, or `None` if `b > 32`.
fn pruned_leaves(b: u32) -> Option<RangeInclusive<u32>> {
    (b <= HEIGHT as u32).then(|| 0..=((1u64 << b) - 1) as u32)
}

/// The leanXMSS nodes above `below`, which are nodes of `level` from the even index `first` on. A last node without a
/// sibling gets `surrogate(level, index)`.
pub fn level_above(
    pp: &PublicParam,
    level: usize,
    first: u32,
    below: &[Digest],
    surrogate: impl Fn(usize, u32) -> Digest,
) -> Vec<Digest> {
    let pairs = (first / 2..).zip(below.chunks(2));
    let up = pairs.map(|(j, pair)| {
        let right = pair.get(1).copied().unwrap_or_else(|| surrogate(level, 2 * j + 1));
        xmss::node(pp, level + 1, j, &[pair[0], right])
    });
    up.collect()
}

/// A leanXMSS key pruned at `b`: the seed, `b` and the public parameter, not `SK.prf`. The seed copy is wiped on drop.
pub struct XmssKeyContext {
    seed: Zeroizing<[u8; 32]>,
    pp: PublicParam,
    b: u32,
}

impl XmssKeyContext {
    /// The key of `seed` pruned at `b`, the leaf indices `0..2^b`. `None` if `b > 32`.
    pub fn pruned(seed: &[u8; 32], b: u32) -> Option<Self> {
        let (pp, mut sk_prf) = xmss::key_values(seed, &pruned_leaves(b)?);
        sk_prf.zeroize();
        Some(Self { seed: Zeroizing::new(*seed), pp, b })
    }

    /// The public parameter, the public key's first 20 bytes.
    pub fn public_param(&self) -> PublicParam {
        self.pp
    }

    /// The number of nodes at level 10: `2^(b - 10)`, at least 1.
    pub fn cached_nodes(&self) -> u32 {
        1 << self.b.saturating_sub(CACHED_LEVEL as u32)
    }

    /// Node `j` at level 10, the root of the subtree over the leaf indices `2^10 j..2^10 (j + 1)`: leanVM's
    /// `subtree`, which its key generation and signing use. Hashes `2^min(b, 10)` one-time keys.
    ///
    /// # Panics
    ///
    /// When `j` is not below [`Self::cached_nodes`].
    pub fn subtree_root(&self, j: u32) -> XmssDigest {
        assert!(j < self.cached_nodes(), "node {j} is not on the cached level");
        xmss::subtree(&self.pp, &self.seed, self.b, j << CACHED_LEVEL)[CACHED_LEVEL][0]
    }

    /// The public key over `cached`, the nodes at level 10 in order, folded one node at a time: the left children
    /// wait on a stack, a left child at the last leaf's node of its level gets the surrogate as its sibling. `None`
    /// if the count is wrong.
    pub fn assemble(&self, cached: &[Digest]) -> Option<LeanXmssPublicKey> {
        if cached.len() != self.cached_nodes() as usize {
            return None;
        }
        let last = *pruned_leaves(self.b).expect("b checked").end();
        let mut left: Vec<Digest> = Vec::with_capacity(HEIGHT - CACHED_LEVEL);
        let mut root = None;
        for (j, node) in (0u32..).zip(cached) {
            let (mut value, mut j) = (*node, j);
            root = None;
            for level in CACHED_LEVEL..HEIGHT {
                let children = if j % 2 == 1 {
                    [left.pop().expect("a left sibling waits"), value]
                } else if j == last >> level {
                    [value, xmss::surrogate(&self.pp, &self.seed, level, j + 1)]
                } else {
                    left.push(value);
                    break;
                };
                (value, j) = (xmss::node(&self.pp, level + 1, j / 2, &children), j / 2);
                if level + 1 == HEIGHT {
                    root = Some(value);
                }
            }
        }
        let mut bytes = [0; lean_xmss::PUB_KEY_SIZE];
        bytes[..20].copy_from_slice(&self.pp);
        bytes[20..].copy_from_slice(&root?);
        Some(LeanXmssPublicKey::from_bytes(&bytes))
    }

    /// leanVM's cache over `cached`: LE32 first leaf index, LE32 last, then the nodes at level 10. What
    /// `LeanXmssExpandedSecretKey::cache_to_bytes` writes and `from_cache_bytes` loads.
    pub fn cache_to_bytes(&self, cached: &[Digest]) -> Vec<u8> {
        let leaves = pruned_leaves(self.b).expect("b checked");
        [&leaves.start().to_le_bytes()[..], &leaves.end().to_le_bytes(), cached.as_flattened()].concat()
    }
}

/// A leanVRF key over a range of slots: the seed, the range and the cached layer's height. The seed copy is wiped on
/// drop.
pub struct VrfKeyContext {
    seed: Zeroizing<[u8; 32]>,
    /// The range, its end exclusive.
    slots: Range<u64>,
    level: usize,
}

impl VrfKeyContext {
    /// The context of the key over `slots`, both ends included. `None` if the range is empty.
    pub fn pruned(seed: [u8; 32], slots: RangeInclusive<u32>) -> Option<Self> {
        let slots = (!slots.is_empty()).then(|| u64::from(*slots.start())..u64::from(*slots.end()) + 1)?;
        let (level, _, _) = vrf::layer(&slots);
        Some(Self { seed: Zeroizing::new(seed), slots, level })
    }

    /// The height of the cached layer: each cached node is the root of `2^level` slots.
    pub fn level(&self) -> usize {
        self.level
    }

    /// The indices of the cached nodes, at the cached layer's height.
    pub fn cached_nodes(&self) -> RangeInclusive<u64> {
        let (_, first, last) = vrf::layer(&self.slots);
        first..=last
    }

    /// Cached node `j`, the root of its subtree: leanVM's `subtrees`, which `VrfKey::pruned` and its proofs use. A
    /// surrogate stands in place of each part with no slot of the range.
    ///
    /// # Panics
    ///
    /// When `j` is not in [`Self::cached_nodes`].
    pub fn subtree_root(&self, j: u64) -> VrfValue {
        assert!(self.cached_nodes().contains(&j), "node {j} is not cached");
        let below = j << self.level..(j + 1) << self.level;
        let (mut secrets, levels) = vrf::subtrees(&self.seed, &self.slots, below, self.level);
        secrets.zeroize();
        levels[self.level][0]
    }

    /// The root over `nodes`, the cached nodes in order, folded one node at a time. A sibling with no slot of the
    /// range is its surrogate. `None` if the count is wrong.
    pub fn assemble(&self, nodes: &[VrfValue]) -> Option<VrfValue> {
        let cached = self.cached_nodes();
        if nodes.len() as u64 != cached.end() - cached.start() + 1 {
            return None;
        }
        let outside = |z: usize, j: u64| {
            let below = j << z..(j + 1) << z;
            below.end <= self.slots.start || below.start >= self.slots.end
        };
        let mut left: Vec<VrfValue> = Vec::with_capacity(VRF_DEPTH);
        let mut root = None;
        for (j, node) in cached.zip(nodes) {
            let (mut value, mut j) = (*node, j);
            root = None;
            for z in self.level..VRF_DEPTH {
                let pair = if j % 2 == 1 {
                    let sibling = if outside(z, j - 1) {
                        vrf::surrogate(&self.seed, z, j - 1)
                    } else {
                        left.pop().expect("a left sibling waits")
                    };
                    [sibling, value]
                } else if outside(z, j + 1) {
                    [value, vrf::surrogate(&self.seed, z, j + 1)]
                } else {
                    left.push(value);
                    break;
                };
                let mut up = [0; 40];
                keccak256::shake256(&[&pair[0], &pair[1]], &mut up);
                (value, j) = (up, j / 2);
                if z + 1 == VRF_DEPTH {
                    root = Some(value);
                }
            }
        }
        root
    }

    /// The key's cache over `nodes`: LE32 first slot, LE32 last slot, then the cached nodes. What
    /// `VrfKey::cache_to_bytes` writes and `VrfKey::from_cache_bytes` loads.
    pub fn cache_to_bytes(&self, nodes: &[VrfValue]) -> Vec<u8> {
        let (first, last) = (self.slots.start as u32, (self.slots.end - 1) as u32);
        [&first.to_le_bytes()[..], &last.to_le_bytes(), nodes.as_flattened()].concat()
    }
}

#[cfg(test)]
mod tests {
    use lean_vrf::VrfKey;
    use lean_xmss::LeanXmssExpandedSecretKey;

    use super::*;

    const SEED: &[u8; 32] = b"tree-rs-TEST-seed-NOT-A-REAL-KEY";

    /// The contexts give the public key, the root and the cache bytes of leanVM's whole-key build, for `b` below, at
    /// and above level 10 and for ranges that start and end inside cached subtrees. A wrong node count gives `None`.
    #[test]
    fn contexts_give_leanvms_keys() {
        for b in [0, 3, 10, 11, 13] {
            let sk = LeanXmssExpandedSecretKey::pruned(SEED, b).unwrap();
            let ctx = XmssKeyContext::pruned(SEED, b).unwrap();
            let row: Vec<_> = (0..ctx.cached_nodes()).map(|j| ctx.subtree_root(j)).collect();
            assert_eq!(ctx.assemble(&row), Some(sk.public_key()), "b={b}");
            assert_eq!(ctx.cache_to_bytes(&row), sk.cache_to_bytes(), "b={b}");
            assert_eq!(ctx.assemble(&row[1..]), None, "b={b}");
        }
        for slots in [0..=0, 7..=7, 5..=9, 0..=1023, 1000..=70_000, u32::MAX - 4..=u32::MAX] {
            let key = VrfKey::pruned(*SEED, slots.clone()).unwrap();
            let ctx = VrfKeyContext::pruned(*SEED, slots.clone()).unwrap();
            let nodes: Vec<_> = ctx.cached_nodes().map(|j| ctx.subtree_root(j)).collect();
            assert_eq!(ctx.assemble(&nodes), Some(key.root()), "{slots:?}");
            assert_eq!(ctx.cache_to_bytes(&nodes), key.cache_to_bytes(), "{slots:?}");
            assert_eq!(ctx.assemble(&nodes[1..]), None, "{slots:?}");
        }
    }
}
