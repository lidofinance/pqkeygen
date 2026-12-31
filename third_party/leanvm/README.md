# leanVM, vendored

The crates pqkeygen builds on (`lean_xmss`, `lean_vrf` and `keccak256`, which both depend on), copied from upstream
leanVM:

- upstream: https://github.com/leanEthereum/leanVM
- commit: a6dbe02005b94faaf5a57adb9438e2455ae7bbfa (main, "feat(protocol): write the guest and its compiler in Lean
  (#756)")
- licence: MIT or Apache-2.0, at the upstream author's choice; `LICENSE-MIT` and `LICENSE-APACHE` are upstream's files.

`Cargo.toml` is upstream's root manifest, unchanged. The three crates take `version`, `edition`, `[lints]` and their
dependency entries from its `[workspace]` tables. It lists workspace members that are not copied here. The pqkeygen
workspace excludes `third_party` and uses these crates as path dependencies. Cargo then reads only the inherited tables.

`UPSTREAM` lists the copied paths and the patches applied on top. `ci/check-leanvm-vendor.sh` rebuilds this directory
from upstream and fails if one byte differs. Nothing else here is pqkeygen's.

## Patches

`patches/leanvm-expose-subtrees.patch` (in the pqkeygen repo root) is commit 627b0d85 of the `feat/expose-subtrees`
branch of github.com/cnupy/leanVM, written by `git format-patch`. It exposes the subtree code that key generation
already uses: `lean_xmss::internals::{subtree, surrogate, CACHED_LEVEL}` and `lean_vrf::internals::{subtrees, surrogate,
layer}`, with tests. pqkeygen's key contexts, fold and cache writer (`crates/backend/src/tree.rs`) call them. Drop the
patch when upstream has the change.

`patches/leanvm-expose-wots-sign.patch` changes `pub(crate)` to `pub` for `lean_xmss::internals::wots_sign`. pqkeygen
signs with it from an ERC-8519 cache of level 13 (`crates/core/src/signer.rs`), which leanVM does not load.
