# Checks, passes and checkpoints

How pqkeygen finds hardware faults and forged files, and what it can miss.

- [Checks on every key](#checks-on-every-key): the CPU recomputes a sample and checks the finished key.
- [Passes](#passes): the backend builds every node more than once and compares.
- [Checkpoints](#checkpoints): a run that stopped can go on, and a MAC protects the stored nodes.
- [Secrets in memory](#secrets-in-memory).

## Checks on every key

Any failure fails the key with `VERIFICATION FAILED` (exit code 3). The tool then writes nothing for that key.

### leanXMSS

1. **Sampled nodes.** The CPU recomputes a random sample of level-10 nodes with leanVM and compares the bytes. The
   sample has 256 nodes by default (`--samples`), plus the first and the last. With two or more passes it also has the
   first 64.
   - The sample is spread over the chunks of the [schedule](#schedule). Each chunk's share is drawn from the OS after
     the backend has returned the chunk and all its builds agree. A wrong kernel fails the key in the first chunks and
     not at the end.
   - If a CPU value differs from the node, the CPU computes it twice more. The node stands only if both give the node's
     value (2 of 3). Otherwise the key fails. The log names a settled fault. A warning at the end of the key says that
     the CPU may be unstable.
2. **Cache.** leanVM loads the cache under the folded public key (`from_cache_bytes`).
3. **Second tree implementation.** `crates/core/src/xmss_ref.rs` uses leanVM's hash primitives only and not its tree
   code. It refolds the whole row to the same root. It checks the authentication paths of random leaves (`--auth-paths`,
   default 16, plus the first and the last) and rebuilds each leaf's subtree from the seed. It signs nothing and uses no
   leaf.

### leanVRF

1. The same sampled recompute per chunk, with 64 nodes, or `--samples` if that is lower.
2. `VrfKey::from_cache_bytes` under the root. It opens the first and last slot itself.
3. Proofs of 16 random slots plus the first and last, verified against the root. A proof reveals that slot's VRF output.
   The proofs stay in memory and are never written.

### What sampling cannot do

The sample finds one wrong node out of 4,194,304 with a probability of about samples / 4M. This is 0.006% with the
defaults. The checks catch systematic faults (wrong kernel, wrong batch edge, wrong device) and any wrong node they land
on.

Checks 2 and 3 work on the row as built. A wrong node passes them: the fold takes it in, and the public key is the root
of a tree with that node in it. This happened once. The first full CPU build of the full32 test key had a wrong node
(537461). Only a comparison of two full builds found it.

A wrong node has these results:

- The public key is not the one that the mnemonic gives.
- While its `.xmsscache` exists, the key works, except for 8,192 leaves. A signer computes the subtree of 8,192 leaves
  around a wrong node again, and the result does not fit the cache. Signatures at these leaves fail verification.
- If the cache is lost, a rebuild from the mnemonic gives the correct tree and another public key. The registered key is
  lost for good.
- Security does not suffer. Nobody knows the one-time keys behind a wrong node.

## Passes

The passes close the gap that [sampling](#what-sampling-cannot-do) leaves. With `--passes N` (default 2 on GPUs), the
same backend builds every leanXMSS level-10 node and every leanVRF cached node N times before the fold. If the CPU
builds the leanVRF tree, the CPU does its passes. The code is in `crates/core/src/passes.rs`.

The passes guard against faults that change between builds: a bit flip, a GPU glitch, a bad memory cell or core. A fault
that repeats on every build is what the sampled checks find.

[usage.md](usage.md#passes-and-ecc-memory) has the times and the warnings.

### Schedule

Each tree is cut into chunks of 16 checkpoint units (4,096 nodes). Step t builds chunk t in pass 1, then chunk t-1 in
pass 2, and so on to chunk t-(N-1) in pass N.

- A device or kernel that gives wrong values shows in the first chunks. A node with no majority fails the key a few
  chunks after its own. The CPU check of a chunk runs as soon as all its builds agree.
- No node is built twice in a row, the extra builds of a vote included. A fault that lasts a few milliseconds cannot
  reach two builds of one node. A tree of one call is the exception. It has nothing to build in between.
- A tree of one chunk (pruned keys up to 2^22 leaves) has nothing to interleave. Its passes run back to back.

Why 16 units: on a GPU the core already asks for 16 units per leanVRF call, the smallest call that fills the card. A
leanVRF chunk is one call. A leanXMSS chunk is 16 calls of one unit (256 nodes, the native batch), about 0.8 s per pass
of a full key on the RTX 5060 Ti. Smaller chunks would split leanVRF calls and leave the card half empty. Larger ones
fail later.

### Layout

A backend puts node `start + i` of a call in slot i. The slot is output offset i, the i-th part of its buffers, and the
threads that compute it.

Each pass moves its call boundaries by its own offset. Pass 1 cuts at multiples of the call size. Passes 2 to 5 cut at
52, 40, 28 and 16 nodes past them. Extra builds cut at 58, 46, 34, 22, 10, 4 and 62. Every node then sits in another
slot in each build. A stuck memory cell or a weak core hits a different node each time, and the other builds outvote it.

The core does this by choosing the ranges it asks for. No backend or kernel had to change. Two limits follow:

- A call cannot start before node 0, and node j can only move to slots up to j. The first 64 nodes of a tree cannot all
  get their own slot. With two or more passes the CPU recomputes all of them.
- The offsets after pass 1 decrease. This keeps two consecutive chunk builds off each other's nodes.

A backend that splits a call into smaller batches inside still gives each build its own slots, as long as a batch holds
at least 64 nodes. All offsets are below 64 and distinct.

### Agreement

The tool accepts a unit when its N builds agree byte for byte. After a mismatch:

1. The log names the tree, unit, node and values.
2. The tool builds the unit again, one extra build after each later chunk build. It stops when every node has one value
   in a strict majority of all builds of the unit, with at least one build after the mismatch.
3. A corrected unit replaces the stored one.
4. After N + 2 extra builds without a majority, the key fails with `VERIFICATION FAILED`.

With N = 2, a one-time fault costs one extra build (2 of 3, as in the earlier design). With N = 3, the third scheduled
build settles a fault in one of the first two. A fault in the third costs one extra build. Every mismatch goes into the
log and the [manifest](output.md#fields-of-a-mismatch).

## Checkpoints

The level-10 nodes go to checkpoint units of 256 nodes (5 KiB; VRF 10 KiB), one file each, written atomically. A killed
run resumes from the valid units. The unit size is fixed, and any backend can resume the units of another.

Each unit carries an HMAC-SHA256 over a header. The header binds it to the scheme, the range, the ERC-8517 path, the
key's public parameter `P` and its position. A valid unit cannot move to another key or position.

Before folding, the tool reads every unit and checks its HMAC again. It folds no unchecked byte. At the end, the SHA-256
of every unit in the finished caches must be the one it had when its builds agreed. A memory fault in between, or a
second process that writes the same checkpoints, cannot put another node into the key.

When a check fails (`VERIFICATION FAILED`), the tool writes the file `failed` beside the units at once. No build uses
these units again. The next run renames their folder in one step, deletes it and builds the key from the start. A check
shows that one node is wrong, but not which others are.

Finished keys can have wrong nodes too, which their samples missed. `generate` names those in the output folder that a
GPU built, or a part of them. The station ends such a run ([station.md](station.md#resume)). The file `builders` beside
the units names every backend that built some of them, and the manifest takes them over.

A rise of EDAC's uncorrected errors, or a unit that changed after its check, is a memory fault of the computer. The
message says so.

### The checkpoint key

The MAC key never comes from the seed. There are two choices:

- **`--checkpoint-key-file F`**: 32 random bytes in `F`, created 0600 if missing. A later run can resume. Whoever can
  read `F` and write the checkpoint directory can plant a node. The sampled checks will most likely not find a single
  planted node. A node built from someone else's one-time keys lets that person sign at those 1,024 leaves. Keep `F`
  where the checkpoints are not, or on the same offline medium that holds the output. Delete it after the run.
- **No key file**: 32 random bytes held only in this process's memory. Nothing on disk can forge a unit. A restarted run
  cannot check the old units. It rejects them all, says this in the log and rebuilds from the start.

A key sealed by the platform to an attested image is not built.

### Passes and resume

The passes resume too, in the middle of the schedule. A unit's first build is its checkpoint file. With two or more
passes each unit also has a marker next to the units (`xmss-builds-*`, `vrf-builds-*`). The marker is a record under the
same HMAC scheme and header, with its own scheme byte (5 and 6). The hash-only markers of the earlier design had 3 and
4, and the tool does not read them. The body has the SHA-256 of the unit body, the number of builds that agreed with it
and the number made. Each later build updates it.

| A resumed run finds | It does |
|---|---|
| a unit with a valid marker, whose hash matches the unit as it is now | counts its recorded builds, and asks only for the passes that it still lacks |
| a valid unit without a valid marker | counts it as one build |
| a unit rebuilt with other bytes, a marker that fails its MAC, or a marker with a vote that had not ended | starts again from the stored build |

The body of a marker has 34 bytes. Storing every build would take more copies of 80 MiB each. The marker reuses the unit
code and its tests, and the hash ties it to the exact bytes that it vouches for. Whoever holds the key file can forge a
marker as easily as a unit. The passes add nothing against that attacker.

## Secrets in memory

- The program's allocator wipes every block of up to 4 MiB when it is freed. This covers copies of a mnemonic or a
  password in text helpers. It also covers the secrets of a leanVRF subtree, whose largest block has 3.7 MB.
- The mnemonic, passphrase, BIP-39 seed, account seeds and key seeds sit in `Zeroizing` buffers.
- leanVM's key contexts (`crates/backend/src/tree.rs`) wipe their seed copies and the VRF secrets of each subtree.
  leanVM's `LeanXmssExpandedSecretKey` (used for the cache check) and the key that signs (`crates/core/src/signer.rs`)
  wipe their seed and `SK.prf` on drop. leanVM's `VrfKey` does not wipe its seed copy.
- The process disables core dumps (`RLIMIT_CORE = 0`), marks itself non-dumpable (Linux only) and sets umask 077. It
  does not lock memory. The caches are large and GPU drivers map a lot.
- GPU backends receive the seed and every intermediate value. `wipe` zeroes every device and host-visible buffer after
  each key. The conformance suite reads the device memory back after a wipe and expects zero.

A consumer GPU has no confidential-computing mode. Use it only on an offline machine that you own.
