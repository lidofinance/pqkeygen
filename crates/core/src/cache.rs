//! The cache files of ERC-8519, one format for the leanXMSS and the leanVRF tree of full and of pruned keys: version 1, the
//! level of the nodes, LE32 first and LE32 last leaf or slot, then the nodes of that level.
//!
//! The height `b` of the tree comes from the keystore, never from the file. A reader refuses a file with another version,
//! level, range or length before it hashes a node.

use lean_xmss::internals::Digest;

const VERSION: u8 = 1;
const HEADER: usize = 10;

/// The level of the nodes in an XMSS cache: the one that ERC-8519 asks every tool to write and to load.
pub const XMSS_LEVEL: u32 = 13;

/// The level of the nodes in the VRF cache of a tree of height `b`: ERC-8519's default. leanVM's cache has the same.
pub fn vrf_level(b: u32) -> u32 {
    b.div_ceil(2)
}

/// `None` if `b` is no height.
fn header(level: u32, b: u32) -> Option<[u8; HEADER]> {
    let last = ((1u64 << (b <= 32).then_some(b)?) - 1) as u32;
    let [l0, l1, l2, l3] = last.to_le_bytes();
    Some([VERSION, level as u8, 0, 0, 0, 0, l0, l1, l2, l3])
}

fn read<const NODE: usize>(cache: &[u8], level: u32, b: u32) -> Option<&[u8]> {
    let nodes = cache.strip_prefix(&header(level, b)?)?;
    (nodes.len() == NODE << b.saturating_sub(level)).then_some(nodes)
}

/// The XMSS cache of a key of height `b` over its nodes at [`XMSS_LEVEL`].
pub fn xmss_file(b: u32, nodes: &[Digest]) -> Vec<u8> {
    [&header(XMSS_LEVEL, b).expect("a height")[..], nodes.as_flattened()].concat()
}

/// The nodes of an XMSS cache, for [`crate::signer::SigningKey::load`]. `None` if the file is not one of a key of height `b`.
pub fn xmss_nodes(cache: &[u8], b: u32) -> Option<&[u8]> {
    read::<20>(cache, XMSS_LEVEL, b)
}

/// The VRF cache of a tree of height `b`, from leanVM's cache. That has the same bytes after the version and the level.
pub fn vrf_file(b: u32, leanvm: &[u8]) -> Vec<u8> {
    [&[VERSION, vrf_level(b) as u8], leanvm].concat()
}

/// leanVM's cache in a VRF cache, for `VrfKey::from_cache_bytes`, which also checks the proofs of the first and the last
/// slot. `None` if the file is not one of a tree of height `b`.
pub fn vrf_leanvm(cache: &[u8], b: u32) -> Option<&[u8]> {
    read::<40>(cache, vrf_level(b), b).map(|_| &cache[2..])
}
