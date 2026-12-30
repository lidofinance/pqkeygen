# Checks, passes and checkpoints

How pqkeygen finds hardware faults and forged files, and what it can miss.

## Checks on every key

Any failure fails the key with `VERIFICATION FAILED` (exit code 3) and writes nothing for it.

leanXMSS:
1. The CPU recomputes a random sample of level-10 nodes with leanVM (`--samples`, default 256, plus the first and the
   last, and with two or more passes the first 64) and compares bytes. The sample is spread over the chunks of the
   schedule ([Passes](#passes)). Each chunk's share is drawn from the OS once the backend has returned the chunk and all
   its builds agree, so a wrong kernel fails the key in the first chunks instead of at the end. If a CPU value differs
   from the node, the CPU computes it twice more. The node stands only if both give the node's value (2 of 3); otherwise
   the key fails. A settled fault is logged, with a warning at the end of the key that the CPU may be unstable.
2. leanVM loads the cache under the folded public key (`from_cache_bytes`).
3. A second tree implementation (`crates/core/src/xmss_ref.rs`, built on leanVM's hash primitives only, not its tree
   code) refolds the whole row to the same root and checks the authentication paths of random leaves (`--auth-paths`,
   default 16, plus the first and the last), rebuilding each leaf's subtree from the seed. Verify-only: nothing is
   signed, no leaf is used.

leanVRF: the same sampled recompute per chunk (64 nodes, or `--samples` if that is lower), `VrfKey::from_cache_bytes`
under the root (it opens the first and last slot itself), and proofs of 16 random slots plus the first and last,
verified against the root. A proof reveals that slot's VRF output, so proofs stay in memory and are never written.

### What sampling cannot do

One wrong node out of 4,194,304 is found with probability about samples / 4M, 0.006% with the defaults. The checks catch
systematic faults (wrong kernel, wrong batch edge, wrong device) and any wrong node they land on. Checks 2 and 3 work on
the row as built, so a wrong node passes them: the fold takes it in, and the public key is the root of a tree with that
node in it. This happened once: the first full CPU build of the full32 test key had a wrong node (537461), found only by
comparing two full builds. A wrong node then costs:

- The public key is not the one the mnemonic gives. While its `.treecache` exists the key works, except that the 1,024
  leaves under the wrong node give signatures that fail verification. If the cache is lost, rebuilding from the mnemonic
  gives the correct tree and so another public key: the registered key is lost for good.
- Security does not suffer: nobody knows the one-time keys behind a wrong node.

## Passes

The passes close the gap that [sampling](#what-sampling-cannot-do) leaves. With `--passes N` (default 2 on GPUs) every
leanXMSS level-10 node and every leanVRF cached node is built N times on the same backend before the fold (the leanVRF
tree on the CPU when the CPU builds it). The code is in `crates/core/src/passes.rs`.

### Schedule

Each tree is cut into chunks of 16 checkpoint units (4,096 nodes). Step t builds chunk t in pass 1, then chunk t-1 in
pass 2, and so on to chunk t-(N-1) in pass N: a pipelined diagonal. A device or kernel that gives wrong values shows in
the first chunks. A node with no majority fails the key a few chunks after its own, and the CPU check of a chunk runs as
soon as all its builds agree. No node is built twice in a row, the extra builds of a vote included, so a fault that lasts
a few milliseconds cannot reach two builds of one node. A tree of one call has nothing to build in between. Why 16 units: on a GPU the core already asks for 16 units per leanVRF call, the smallest call
that fills the card, so a leanVRF chunk is one call; a leanXMSS chunk is 16 calls of one unit (256 nodes, the native
batch), about 0.8 s per pass of a full key on the RTX 5060 Ti. Smaller chunks would split leanVRF calls and leave the
card half empty; larger ones fail later. A tree of one chunk (pruned keys up to 2^22 leaves) has nothing to interleave,
and its passes run back to back.

### Layout

A backend puts node `start + i` of a call in slot i: output offset i, the i-th part of its buffers, and the threads that
compute it. Each pass moves its call boundaries by its own offset: pass 1 cuts at multiples of the call size, passes 2
to 5 at 52, 40, 28 and 16 nodes past them, and extra builds at 58, 46, 34, 22, 10, 4 and 62. Every node then sits in
another slot in each build, and a stuck memory cell or a weak core hits a different node each time, where the other
builds outvote it. The core does this by choosing the ranges it asks for, so no backend or kernel changed. Two limits
follow from it. A call cannot start before node 0, so node j can only move to slots up to j: the first 64 nodes of a
tree cannot all get their own slot, and with two or more passes the CPU recomputes all of them. And the offsets after
pass 1 decrease, which keeps two consecutive chunk builds off each other's nodes. A backend that splits a call into
smaller batches inside still gives each build its own slots, as long as a batch holds at least 64 nodes, because all
offsets are below 64 and distinct.

### Agreement

A unit is accepted when its N builds agree byte for byte. On a mismatch the log names the tree, unit, node and values,
and the unit is built again, one extra build after each later chunk build, until every node has one value in a strict
majority of all builds of the unit, with at least one build after the mismatch. A corrected unit replaces the stored
one. After N + 2 extra builds without a majority the key fails with `VERIFICATION FAILED`. With N = 2 a one-time fault
costs one extra build (2 of 3, as the old second pass did). With N = 3 a fault in one of the first two builds is settled
by the third scheduled build, and a fault in the third by one extra build. Every mismatch goes into the log and the
manifest. The passes guard against faults that change between builds (a bit flip, a GPU glitch, a bad memory cell or
core); a fault that repeats on every build is what the sampled checks find.

## Checkpoints

The level-10 nodes go to checkpoint units of 256 nodes (5 KiB; VRF 10 KiB), one file each, written atomically. A killed
run resumes from the valid units. Each unit carries HMAC-SHA256 over a header that binds it to the scheme, the range,
the ERC-8517 path, the key's public parameter `P` and its position, so a valid unit cannot move to another key or
position. Before folding, every unit is read and its HMAC checked again: no unchecked byte is folded. At the end, the
SHA-256 of every unit in the finished caches must be the one it had when its builds agreed. So neither a memory fault in
between nor a second process that writes the same checkpoints can put another node into the key. The unit size is fixed, so
any backend resumes any other's units.

When a check fails (`VERIFICATION FAILED`), the tool removes the checkpoints of that key, and the next run builds all of it
again: a check shows that one node is wrong, but not which others are.

The passes resume too, mid-schedule. A unit's first build is its checkpoint file. With two or more passes each unit also
has a marker next to the units (`xmss-builds-*`, `vrf-builds-*`): a record under the same HMAC scheme and header, with
its own scheme byte (5 and 6; the old second pass's hash-only markers had 3 and 4 and are not read), whose body is
SHA-256 of the unit body, the number of builds that agreed with it and the number made. Each later build updates it. A
resumed run takes a unit whose marker is valid and whose hash matches the unit as it is now at its recorded builds, and
asks only for the passes it still lacks; a unit with a valid file and no valid marker counts as one build. A unit
rebuilt with other bytes, or a marker that fails its MAC, starts again from the stored build, and so does a unit whose
marker records a vote that had not ended. Why a marker and not a store of every build: it is 34 bytes per unit instead
of more 80 MiB copies, it reuses the unit code and its tests, and the hash ties it to the exact bytes it vouches for.
Whoever holds the key file can forge a marker as easily as a unit, so the passes add nothing against that attacker.

The MAC key never comes from the seed. There are two choices, and they trade resume against a forged node:

- `--checkpoint-key-file F`: 32 random bytes in `F` (created 0600 if missing). A later run can resume. Whoever can read
  `F` and write the checkpoint directory can plant a node; the sampled checks will most likely not find a single planted
  node, and a planted node built from someone else's one-time keys lets that person sign at those 1,024 leaves. Keep `F`
  where the checkpoints are not, or on the same offline medium that holds the output, and delete it after the run.
- No key file: 32 random bytes held only in this process's memory. Nothing on disk can forge a unit. A restarted run
  cannot check the old units, rejects them all and rebuilds from scratch (the log says so).

A key sealed by the platform to an attested image is not built.

## Secrets in memory

- The program's allocator wipes every block of up to 4 MiB when it is freed, so that copies of a mnemonic or a password in
  text helpers do not stay in memory, nor the secrets of a leanVRF subtree, whose largest block has 3.7 MB.
- The mnemonic, passphrase, BIP-39 seed, account seeds and key seeds sit in `Zeroizing` buffers. leanVM's key contexts
  (`crates/backend/src/tree.rs`) wipe their seed copies and the VRF secrets of each subtree; leanVM's
  `LeanXmssExpandedSecretKey` (used for the cache check) wipes its seed and `SK.prf` on drop, its `VrfKey` does not wipe
  its seed copy.
- The process disables core dumps (`RLIMIT_CORE = 0`), marks itself non-dumpable (Linux only) and sets umask 077. It
  does not lock memory: the caches are large and GPU drivers map a lot.
- GPU backends receive the seed and every intermediate value. `wipe` zeroes every device and host-visible buffer after
  each key; the conformance suite reads the device memory back after a wipe and expects zero. A consumer GPU has no
  confidential-computing mode: use it only on an offline machine the operator owns.
