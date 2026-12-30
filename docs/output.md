# Output files

`generate` writes these files. Directories are 0700 and files 0600. This is the output for validators 0 and 1 on Hoodi:

    keys/
      manifest.json
      validator_keys/
        keystore-m_5326_3600_560048_0_0-1798300000.json
        keystore-m_5326_3600_560048_0_0-1798300000.treecache
        keystore-m_5326_3600_560048_0_0-1798300000.vrfcache
        signing_protection-m_5326_3600_560048_0_0-1798300000.json
        ...the same four files for validator 1
      pq_registrations/
        pq_registration_data-<time>.json       (from register)

In a name, `m_5326_3600_560048_0_0` is the derivation path: `560048` is the chain id, and the last number is the index
of the key. `1798300000` is the unix time at which the run started, the same for all its keys. A key keeps its time for
good.

| File | Content | Secret |
|---|---|---|
| `keystore-*.json` | ERC-8519: the account seed, encrypted with your password, and the full public key in clear | **yes** |
| `signing_protection-*.json` | EIP-8559 file (version 6): the one-time leaves that this key has used. **Back it up.** A new one has the chain's genesis validators root and one item for the key with no used leaves | no |
| `keystore-*.treecache` | ERC-8519 tree cache, to load the key without a rebuild: version 1, level 10, the `2^22` nodes (80 MiB). Full keys | no |
| `keystore-*.xmsscache` | leanVM's cache: LE32 first leaf, LE32 last leaf, the `2^(b-10)` level-10 nodes. Pruned trial keys, in place of the `.treecache` | no |
| `keystore-*.vrfcache` | leanVM's VRF cache: LE32 first slot, LE32 last slot, the cached nodes (2.5 MiB at b = 32). `VrfKey::from_cache_bytes` loads it | no |
| `manifest.json` | the finished keys, [below](#the-manifest) | no |

The mnemonic, the BIP-39 passphrase, the keystore password and the checkpoint key file are secret too.

The keystore, the `.treecache` and the `signing_protection` file have standard formats. The other files are pqkeygen's
own. `register` and the station load the leanXMSS nodes from the `.treecache`. They put leanVM's 8-byte header in place
of the 2-byte one and give the result to `LeanXmssExpandedSecretKey::from_cache_bytes`, which checks the nodes against
the public key.

Empty lock files may lie next to these: `manifest.json.lock`, and after a registration `signing_protection-*.json.lock`
and `pq_registrations.lock`. You can leave them behind when you copy the keys.

`generate` signs nothing. The proof of possession is a separate command, [`register`](registration.md).

## What to back up

- **The mnemonic**, and the BIP-39 passphrase if you use one. You can rebuild every key from them.
- **The `signing_protection` file of every key**, again after each `register` run, until you import the key into a
  signer. From then on only the signer's own export is a valid copy. The mnemonic cannot bring the list of used leaves
  back.
- The keystores and their password, if you do not want to rebuild the keys from the mnemonic.
- The caches and the manifest. They are not secret, but `register` needs them to use the keystore.

The offline station writes the keystores, the `signing_protection` files and the manifest to a [backup
stick](station.md#backup).

Copy each key's `signing_protection` file along with the key wherever the key goes.

A key that you build in an empty directory gets a new `signing_protection` file with no used leaves. Before you sign
anything with that key, copy your latest file over the new one. Keep the name of the new one.

## One mnemonic per folder

Every mnemonic has the same paths. A folder therefore holds the keys of one mnemonic with one passphrase. Use another
`--out` for another mnemonic.

Before it builds or writes anything, `generate` compares every finished key in the folder with the mnemonic. The first
20 bytes of a leanXMSS public key come from the seed and the key height alone, and this check needs no key build.
`generate` also compares the public key in each keystore with the manifest.

If a key does not fit, the run stops, also with `--force`. If it should be the same mnemonic, check the BIP-39
passphrase. A wrong passphrase looks the same as another mnemonic.

`register --from-mnemonic` makes the same check. The manifest holds nothing from the mnemonic but the public keys and
the name of the word list.

## Reruns

| You run | What happens |
|---|---|
| the same command again | finished keys are skipped, the others are built |
| more validators into the same `--out` | they join the same manifest, with the time of the new run in their names |
| a command again after it was cut | it goes on. If the cut came while a key's files were written, that key keeps the time it had |
| `--force` | finished keys are built again and their files replaced under the same names. The `signing_protection` file is not touched. Without a new keystore the old one stays |
| two processes into one `--out` | each key is written by one of them at a time. If both build the same key, the first one to finish wins. Give each its own `--checkpoint-dir` |

`--force` needs the same key. It stops if `--b` gives another one, and changes nothing. Use another directory for
another key.

`generate` decrypts each keystore again before it writes it, to check the password and the secret. After a validator's
files are written and read back, it deletes the checkpoints of that key.

## When the tool stops

pqkeygen never guesses about files that it cannot explain. It changes nothing and says what it found when:

- `manifest.json` has another `manifest_version`. Use the version of pqkeygen that made the keys.
- `manifest.json` does not parse, or is missing while key files are there. Put back a good copy. The station's PUBLIC
  stick has one.
- `validator_keys` has files of a key that the manifest does not list, for example keys of another tool.
- A key has a second `signing_protection` file or keystore, or one with another time in its name.
- The manifest names a `signing_protection` file that is gone. An empty new one would forget used leaves.
- A `signing_protection` file has the name of a key and does not list it. It is then of another key.
- `pq_registrations` has a registration of a key that has no `signing_protection` file, and `generate` would make an
  empty one.

A `signing_protection` file may be in `validator_keys` before its key. `generate` then checks that it belongs to the
key, takes over its time and keeps it. `register --from-mnemonic` leaves such a file when it signs for a key without
other files.

`manifest.json.writing` exists only while a key is written and after a cut. It names that key. The next run uses it to
tell the files of a cut run from files whose manifest was lost. Do not delete it.

## The manifest

`manifest.json` has `manifest_version` (3), `tool` and `keys`, with one entry per finished key:

- path, chain id, role, index and `time`,
- public key and VRF root,
- the names of the keystore and the `signing_protection` file. The latter has no hash here, as every signature changes
  it,
- the caches with their size and SHA-256,
- leanVM describe and commit,
- backend, `vrf_choice` (`--vrf` as given) and `vrf_backend` (where the VRF ran),
- `mnemonic_language`: the BIP-39 word list, or `none` for `build-test-seed`. [Mnemonic](usage.md#mnemonic) says what it
  is for a mnemonic valid in several lists,
- the checks done and the timings,
- [the passes and ECC](#manifest-fields-for-the-passes-and-ecc).

The manifest has everything that is true about a key and its safety. It goes along to the station's PUBLIC and backup
sticks. pqkeygen reads no manifest of another `manifest_version`.

A key enters the manifest after all its files are written, synced and read back. pqkeygen writes the new manifest to
another file, syncs it, renames it over the old one and syncs the directory. After a power cut the manifest is the old
one or the new one, and every key in it is complete.

### Second copies

The same mnemonic and index always give the same key. If two runs made it, only the older copy may sign. The other one
does not know the leaves that the older one has used. The entry of such a second copy has one field more:

    "second_copy_of": { "folder": "pqkeygen-hoodi-1798300000", "time": 1798300000 }

`folder` is the station's folder on the PUBLIC stick that has the older key. `time` is the time in the names of its
files. An entry without the field is no known second copy.

- `register` and the station refuse to sign with a second copy.
- `generate`, the station's screens and `station-summary.txt` name it. The files of the key stay.
- The station writes the note to the KEYSTORE stick when it [resumes a run](station.md#a-key-that-was-made-twice). The
  PUBLIC stick gets it when that run has finished.
- `--force`, a backup, a restore and a recover keep it.

## Manifest fields for the passes and ECC

| Field | Content |
|---|---|
| `passes.passes`, `passes.chosen_by` | builds per node; `default` (from the device kind) or `flag` (`--passes`) |
| `passes.xmss_nodes_compared`, `vrf_nodes_compared` | nodes accepted on two or more agreeing builds, including units done before a resume |
| `passes.mismatches` | one entry per node where the builds of its unit differed. [Its fields](#fields-of-a-mismatch) |
| `passes.extra_builds` | builds beyond N, over every unit that a vote settled |
| `passes.warning`, `single_pass_accepted_by` | with one pass: the risk warning as printed, and `prompt` (answered yes) or `flag` (`--i-accept-single-pass`) |
| `ecc`, `ecc_corrected`, `ecc_uncorrected` | EDAC's answer when the key was written: [`present`, `in-band` or `unknown`](usage.md#how-the-tool-sees-ecc-memory), and its error counts since boot |
| `ecc_warning` | the machine showed no ECC memory and the run warned about it |
| `ecc_corrected_during`, `ecc_uncorrected_during` | how far EDAC's counts rose while this key was built |

### Fields of a mismatch

| Field | Content |
|---|---|
| `tree` | `xmss` or `vrf` |
| `unit` | the first node of the unit |
| `node` | the node |
| `builds` | builds made when the vote ended |
| `kept` | the value kept, in hex |
| `outvoted` | each build that disagreed: `build` (counted from 1, where build 1 is the checkpoint file), `value` (hex) and `bits` (how many bits differ from the kept value) |
