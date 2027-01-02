# Architecture

## Formats

pqkeygen follows ERC-8517 for seed derivation, ERC-8519 for the keystore, and the leanVM 0.25 key format (`P | root`,
big-endian leaf index in signatures) as ERC-8519 and EIP-8483 use it. leanVM is upstream plus two small patches, vendored
in the repo ([The leanVM dependency](building.md#the-leanvm-dependency)).

## Crates

- `pqkeygen-backend`: the `SubtreeBackend` trait, the backends and the conformance suite.
- `pqkeygen-core`: ERC-8517 derivation, ERC-8519 keystore, checkpoints, the key build and its checks, the output
  directory.
- `pqkeygen` (`crates/cli`): the command line and the station.
- `pqkeygen-tee` (`crates/tee`): formats and checks for keys from a rented machine ([tee-protocol.md](tee-protocol.md)). No
  network code. The station links it.
- `pqkeygen-tee-machine` (`crates/tee-machine`): the program on the rented machine. It calls `curl` and `pqkeygen`.
- `pqkeygen-tee-online` (`crates/tee-online`): the `pqkeygen-tee` command on the online computer. It calls `gcloud` and
  `curl`.

A backend computes only the expensive bottom of the trees: leanXMSS level-10 nodes (each the root of 1,024 one-time
keys) and leanVRF cache-level nodes. The core owns everything else: seeds, scheduling, checkpoints, the fold to the
public key, the caches and every check of what a backend returns. The core trusts a backend with the seed, but checks
its results.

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

`XmssJob` holds the seed (zeroized on drop), `P` and `b`. `VrfJob` holds the seed and the slot range. Every call carries
its job. A backend holds device state but never a key between calls. The core calls `wipe` after every key.

## Backends

`cuda`, `hip` and `sycl` share their Rust side (`crates/backend/src/native.rs`). Each C++ library exports the same eight
functions under its own prefix, and a binary can hold all of them. `metal` drives Metal through objc2-metal
(`crates/backend/src/metal.rs`). A backend that the binary lacks fails to open with "not built" and names the feature
and toolchain that it needs.

To add a backend:

1. Implement the trait behind a cargo feature.
2. Return it from `pqkeygen_backend::open`.
3. Run the conformance suite on it (`crates/backend/tests/conformance.rs`, [testing.md](testing.md)).

The core needs no change. [backends.md](backends.md) lists the backends and their speed.

## Where the VRF runs

`BackendInfo` names the device's kind (CPU, integrated GPU, discrete GPU, other) and whether `--vrf auto` should put the
VRF on the device (`vrf_auto_on_device`).

The CPU VRF runs while the GPU builds leanXMSS. The GPU VRF runs after leanXMSS, on the same device. The hint is set
only where the GPU VRF beats the CPU VRF running in parallel, which is on discrete GPUs. Every backend but `metal` sets
it from the device kind. `metal` leaves it off: the M1's GPU VRF is faster than its CPU VRF, but the CPU VRF ends before
leanXMSS does. `--vrf gpu` takes any GPU. [usage.md](usage.md#where-the-vrf-tree-is-built) has the times.

The VRF kernel is in `cuda/xmss.cu`, `sycl/xmss.cpp`, `shaders/xmss.comp` and `metal/xmss.metal`. It runs one thread per
unit. A unit is a subtree of height min(cache height, 10) inside one secret batch. The thread squeezes the batch's
SHAKE256 stream block by block and hashes each leaf as soon as its secret is read. It merges upwards and keeps one
pending node per height, with surrogates beside the range's ends. Small kernels then hash the heights above the units up
to the cache level.

The core asks for 16 checkpoint units (4,096 cached nodes) per call on the full tree. With one unit per call the GPU is
half empty.

## Not done

- Checkpoint key from a TEE platform, signed manifests, station attestation, GPU attestation.
- A `verify` command that checks an existing output directory against the mnemonic. The station's "recover" does this
  for a PUBLIC stick by rebuilding the keys.
- What the backends lack is in [backends.md](backends.md#not-tested-or-not-built-yet).
