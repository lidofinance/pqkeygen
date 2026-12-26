# Architecture

## Formats

pqkeygen follows ERC-8517 for seed derivation, ERC-8519 for the keystore, and the leanVM 0.25 key format (`P | root`,
big-endian leaf index in signatures) as ERC-8519 and EIP-8483 use it. leanVM is upstream plus one small patch, vendored
in the repo. [The leanVM dependency](building.md#the-leanvm-dependency) has the details.

## Crates

Three crates:

- `pqkeygen-backend`: the `SubtreeBackend` trait, the backends and the conformance suite.
- `pqkeygen-core`: ERC-8517 derivation, ERC-8519 keystore, checkpoints, the key build and its checks, the output directory.
- `pqkeygen` (`crates/cli`): the command line.

A backend only computes the expensive bottom of the trees: leanXMSS level-10 nodes (each the root of 1,024 one-time
keys) and leanVRF cache-level nodes. The core owns everything else: seeds, scheduling, checkpoints, the fold to the
public key, the caches and every check of what a backend returns. A backend is trusted with the seed, not with
correctness.

```rust
pub trait SubtreeBackend: Send {
    fn info(&self) -> BackendInfo;
    fn xmss_subtree_roots(&mut self, job: &XmssJob, js: Range<u32>, out: &mut [XmssDigest]) -> Result<()>;
    fn vrf_subtree_roots(&mut self, job: &VrfJob, js: Range<u64>, out: &mut [VrfValue]) -> Result<()> {
        Err(Error::Unsupported) // the core then runs the VRF on the CPU
    }
    fn wipe(&mut self) -> Result<()>;
    fn preferred_xmss_nodes(&self) -> u32 { 256 }
    fn preferred_vrf_nodes(&self, job: &VrfJob) -> u64 { 256 } // the core asks for whole units reaching this
}
```

`XmssJob` holds the seed (zeroized on drop), `P` and `b`; `VrfJob` the seed and the slot range. Every call carries its
job, so a backend holds device state but never a key between calls. The core calls `wipe` after every key.

## Where the VRF runs

`BackendInfo` names the device's kind (CPU, integrated GPU, discrete GPU, other) and whether `--vrf auto` should put the
VRF on the device (`vrf_auto_on_device`). The CPU VRF runs while the GPU builds leanXMSS, and the GPU VRF runs after it,
so the hint is set only where the GPU VRF beats the CPU VRF running in parallel: discrete GPUs (every backend but
`metal` sets it from the device kind). `metal` leaves it off: the M1's GPU VRF is faster than its CPU VRF, but the CPU
VRF is hidden inside leanXMSS. `--vrf gpu` takes any GPU. On the backend, the VRF runs after the leanXMSS key, on the
same device.

The VRF kernel (in `cuda/xmss.cu`, `sycl/xmss.cpp`, `shaders/xmss.comp` and `metal/xmss.metal`) runs one thread per
unit, a subtree of height min(cache height, 10) inside one secret batch: it squeezes the batch's SHAKE256 stream block
by block, hashes each leaf as soon as its secret is read and merges upwards keeping one pending node per height, with
surrogates beside the range's ends. Small kernels then hash the heights above the units up to the cache level. The core
asks for 16 checkpoint units (4,096 cached nodes) per call on the full tree: with one unit per call the GPU is half
empty.

## Backends

`cuda`, `hip` and `sycl` share their Rust side (`crates/backend/src/native.rs`): each C++ library exports the same eight
functions under its own prefix. A binary can hold all of them. `metal` drives Metal through objc2-metal
(`crates/backend/src/metal.rs`). A backend the binary lacks fails to open with "not built" and the feature and toolchain
it needs.

To add a backend: implement the trait behind a cargo feature, return it from `pqkeygen_backend::open`, and run the
conformance suite on it (`crates/backend/tests/conformance.rs`, [testing.md](testing.md)). The core needs no change.

[backends.md](backends.md) lists the backends and their speed.

## Not done

- Checkpoint key from a TEE platform, signed manifests, station attestation, GPU attestation.
- A `verify` command that re-checks an existing output directory against the mnemonic. The station's "recover" does this for a
  PUBLIC USB stick by rebuilding the keys.
- What the backends lack is in [backends.md](backends.md#not-tested-or-not-built-yet).
