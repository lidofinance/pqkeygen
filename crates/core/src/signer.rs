//! A leanXMSS key that signs from an ERC-8519 XMSS cache.
//!
//! leanVM loads a key from its nodes at level 10 only, and an ERC-8519 cache has level [`CACHE_LEVEL`]. So this module
//! holds the tree from that level up and computes the levels below it from the seed, one subtree for each signature.
//! These are public nodes. The one-time signature itself, with its search for the smallest randomizer, is leanVM's
//! `wots_sign`, the function behind `lean_xmss::sign`. Never replace it (AGENTS.md).

use std::ops::RangeInclusive;

use lean_xmss::internals::{self as xmss, CACHED_LEVEL, Digest, N, pk_public_param, pk_root};
use lean_xmss::{LOG_LIFETIME, LeanXmssPublicKey, LeanXmssSignature, Message, SIG_SIZE};
use pqkeygen_backend::tree::level_above;
use zeroize::{Zeroize, Zeroizing};

use crate::cache;

/// The level of the nodes in an XMSS cache.
const CACHE_LEVEL: usize = cache::XMSS_LEVEL as usize;

const _: () = assert!(CACHED_LEVEL <= CACHE_LEVEL && CACHE_LEVEL < LOG_LIFETIME);

/// The number of real nodes at `level` of a key of height `b`.
fn count(b: u32, level: usize) -> usize {
    1 << (b as usize).saturating_sub(level)
}

pub struct SigningKey {
    seed: Zeroizing<[u8; 32]>,
    sk_prf: Zeroizing<[u8; 32]>,
    public_key: LeanXmssPublicKey,
    b: u32,
    /// Level `CACHE_LEVEL + k` is `upper[k]`: its nodes with a leaf below `2^b`.
    upper: Vec<Vec<Digest>>,
}

impl SigningKey {
    /// The key of `seed` and height `b` over `nodes`, its nodes at [`CACHE_LEVEL`]. `None` if the seed does not give the
    /// public parameter of `public_key`, or the nodes do not give its root. `public_key` must come from a place that the
    /// cache cannot change, as a keystore after its password check.
    pub fn load(seed: &[u8; 32], b: u32, public_key: &LeanXmssPublicKey, nodes: &[u8]) -> Option<Self> {
        Self::over(seed, b, public_key, CACHE_LEVEL, nodes)
    }

    /// The same from leanVM's cache: LE32 first leaf, LE32 last leaf, the nodes at level 10.
    pub fn from_leanvm_cache(seed: &[u8; 32], public_key: &LeanXmssPublicKey, cache: &[u8]) -> Option<Self> {
        let (first, rest) = cache.split_first_chunk()?;
        let (last, nodes) = rest.split_first_chunk()?;
        let last = u32::from_le_bytes(*last);
        let b = last.count_ones();
        if u32::from_le_bytes(*first) != 0 || u64::from(last) + 1 != 1 << b {
            return None;
        }
        Self::over(seed, b, public_key, CACHED_LEVEL, nodes)
    }

    fn over(seed: &[u8; 32], b: u32, public_key: &LeanXmssPublicKey, level: usize, nodes: &[u8]) -> Option<Self> {
        if b > 32 {
            return None;
        }
        let (pp, mut sk_prf) = xmss::key_values(seed, &(0..=((1u64 << b) - 1) as u32));
        let mut key = Self {
            seed: Zeroizing::new(*seed),
            sk_prf: Zeroizing::new(sk_prf),
            public_key: *public_key,
            b,
            upper: Vec::new(),
        };
        sk_prf.zeroize();
        // Before any node is hashed, as ERC-8519 wants it.
        if pp != *pk_public_param(public_key) {
            return None;
        }
        let (row, []) = nodes.as_chunks::<N>() else { return None };
        if row.len() != count(b, level) {
            return None;
        }
        let row = (level..CACHE_LEVEL).fold(row.to_vec(), |below, l| key.above(l, 0, &below));
        key.upper.push(row);
        for l in CACHE_LEVEL..LOG_LIFETIME {
            let up = key.above(l, 0, key.upper.last().expect("one"));
            key.upper.push(up);
        }
        (key.upper.last().expect("the root")[0] == *pk_root(public_key)).then_some(key)
    }

    /// The key's ERC-8519 XMSS cache.
    pub fn cache_file(&self) -> Vec<u8> {
        cache::xmss_file(self.b, &self.upper[0])
    }

    fn above(&self, level: usize, first: u32, below: &[Digest]) -> Vec<Digest> {
        level_above(pk_public_param(&self.public_key), level, first, below, |l, j| self.surrogate(l, j))
    }

    fn surrogate(&self, level: usize, j: u32) -> Digest {
        xmss::surrogate(pk_public_param(&self.public_key), &self.seed, level, j)
    }

    pub fn public_key(&self) -> LeanXmssPublicKey {
        self.public_key
    }

    pub fn leaf_indices(&self) -> RangeInclusive<u32> {
        0..=((1u64 << self.b) - 1) as u32
    }

    /// The authentication path of `leaf`: its sibling at each level.
    fn path(&self, leaf: u32) -> [Digest; LOG_LIFETIME] {
        let at = |level: usize| (u64::from(leaf) >> level) as u32;
        let pp = pk_public_param(&self.public_key);
        // Levels 0 to 10 under the level-10 node above the leaf, then the levels from there to the cache.
        let mut lower = xmss::subtree(pp, &self.seed, self.b, leaf);
        let own = at(CACHED_LEVEL);
        let first = at(CACHE_LEVEL) << (CACHE_LEVEL - CACHED_LEVEL);
        let end = (u64::from(first) + (1 << (CACHE_LEVEL - CACHED_LEVEL))).min(count(self.b, CACHED_LEVEL) as u64);
        let others = |j: u32| xmss::subtree(pp, &self.seed, self.b, j << CACHED_LEVEL)[CACHED_LEVEL][0];
        let row = (first..end as u32).map(|j| if j == own { lower[CACHED_LEVEL][0] } else { others(j) }).collect();
        lower[CACHED_LEVEL] = row;
        for level in CACHED_LEVEL + 1..CACHE_LEVEL {
            let up = self.above(level - 1, first >> (level - 1 - CACHED_LEVEL), &lower[level - 1]);
            lower.push(up);
        }
        std::array::from_fn(|level| {
            let sibling = at(level) ^ 1;
            let (nodes, first) = if level < CACHED_LEVEL {
                (&lower[level], own << (CACHED_LEVEL - level))
            } else if level < CACHE_LEVEL {
                (&lower[level], first >> (level - CACHED_LEVEL))
            } else {
                (&self.upper[level - CACHE_LEVEL], 0)
            };
            nodes.get((sibling - first) as usize).copied().unwrap_or_else(|| self.surrogate(level, sibling))
        })
    }

    /// The signature that `lean_xmss::sign` gives: that of the smallest valid randomizer. `None` if `leaf` is outside the
    /// key. Never sign two messages at one leaf.
    pub fn sign(&self, message: &Message, leaf: u32) -> Option<LeanXmssSignature> {
        if !self.leaf_indices().contains(&leaf) {
            return None;
        }
        let (pp, root) = (pk_public_param(&self.public_key), pk_root(&self.public_key));
        let (randomizer, chains) = xmss::wots_sign(pp, root, &self.seed, &self.sk_prf, leaf, message)?;
        let path = self.path(leaf);
        let bytes = [&leaf.to_be_bytes()[..], &randomizer, chains.as_flattened(), path.as_flattened()].concat();
        let bytes: [u8; SIG_SIZE] = bytes.try_into().expect("the parts of a signature");
        Some(LeanXmssSignature::from_bytes(&bytes))
    }
}
