# Output files

`generate` writes these files. Directories are 0700 and files 0600.

    <out>/manifest.json
    <out>/validator_keys/keystore-<key>-<time>.json
    <out>/validator_keys/keystore-<key>-<time>.treecache
    <out>/validator_keys/keystore-<key>-<time>.vrfcache
    <out>/validator_keys/signing_protection-<key>-<time>.json
    <out>/pq_registrations/pq_registration_data-<time>.json       (from register)

`<key>` is `m_5326_3600_<chain id>_0_<index>`, the derivation path. `<time>` is the unix time at which the run started,
the same for all its keys. A key keeps its time for good.

| File | Content | Secret |
|---|---|---|
| `keystore-*.json` | ERC-8519: the account seed under the password, the full public key in clear | yes |
| `keystore-*.treecache` | ERC-8519 tree cache: version 1, level 10, the `2^22` nodes (80 MiB). Full keys | no |
| `keystore-*.xmsscache` | leanVM's cache: LE32 first leaf, LE32 last leaf, the `2^(b-10)` level-10 nodes. Pruned trial keys, which have no `.treecache` | no |
| `keystore-*.vrfcache` | leanVM's VRF cache: LE32 first slot, LE32 last slot, the cached nodes (2.5 MiB at b = 32). `VrfKey::from_cache_bytes` loads it | no |
| `signing_protection-*.json` | EIP-8559 file (version 6) with the chain's genesis validators root and one item for the key with no used leaves | no |
| `manifest.json` | the finished keys, [below](#the-manifest) | no |

The keystore, the `.treecache` and the `signing_protection` file have standard formats. The other files are pqkeygen's
own. `register` and the station load the leanXMSS nodes from the `.treecache`: they put leanVM's 8-byte
header in place of the 2-byte one and give the result to `LeanXmssExpandedSecretKey::from_cache_bytes`, which checks the
nodes against the public key.

Lock files may lie next to these: `manifest.json.lock`, and `signing_protection-*.json.lock` after a registration. They
are empty and you can leave them behind when you copy the keys. `register` also leaves a `pq_registrations.lock`.

## The manifest

`manifest.json` has `manifest_version` (3), `tool` and `keys`, one entry per finished key: path, chain id, role, index,
`time`, public key, VRF root, the names of the keystore and the `signing_protection` file, the caches with their size
and SHA-256, leanVM describe and commit, backend, `vrf_choice` (`--vrf` as given) and `vrf_backend` (where the VRF ran),
`mnemonic_language` (the BIP-39 word list, `none` for `build-test-seed`; [Mnemonic](usage.md#mnemonic) for one valid in
several lists), checks done, the passes and ECC ([below](#manifest-fields-for-the-passes-and-ecc)), timings. The
`signing_protection` file has no hash there, because every signature changes it.

What is true about a key and its safety is here, and it goes along to the station's PUBLIC and backup sticks. pqkeygen
reads no manifest of another `manifest_version`: it says so and changes nothing.

### Second copies

The same mnemonic and index always give the same key. If two runs made it, only the older copy may sign, because the other
one does not know the leaves that the older one has used. The entry of such a second copy has one field more:

    "second_copy_of": { "folder": "pqkeygen-hoodi-1798300000", "time": 1798300000 }

`folder` is the station's folder on the PUBLIC stick that has the older key, and `time` is the time in the names of its
files. Entries without the field are no known second copies. `register` and the station refuse to sign with a second copy,
and `generate`, the station's screens and `station-summary.txt` name it. The files of the key stay. The station writes the
note to the KEYSTORE stick when it [resumes a run](station.md#a-key-that-was-made-twice). The PUBLIC stick gets it when
that run has finished. `--force`, a backup, a restore and a recover keep it.

A key enters the manifest after all its files are written, synced and read back. The new manifest is written to another
file, synced and renamed over the old one, and then the directory is synced. So after a power cut the manifest is the
old one or the new one, and every key in it is complete.

## Manifest fields for the passes and ECC

| Field | Content |
|---|---|
| `passes.passes`, `passes.chosen_by` | builds per node; `default` (from the device kind) or `flag` (`--passes`) |
| `passes.xmss_nodes_compared`, `vrf_nodes_compared` | nodes accepted on two or more agreeing builds, including units done before a resume |
| `passes.mismatches` | one entry per node where the builds of its unit differed: `tree` (`xmss` or `vrf`), `unit` (its first node), `node`, `builds` (builds made when the vote ended), `kept` (the value kept, hex), `outvoted` (each build that disagreed: `build`, counted from 1, where build 1 is the checkpoint file; `value`, hex; `bits`, how many bits differ from the kept value) |
| `passes.extra_builds` | builds beyond N, over every unit a vote settled |
| `passes.warning`, `single_pass_accepted_by` | with one pass: the risk warning as printed, and `prompt` (answered yes) or `flag` (`--i-accept-single-pass`) |
| `ecc`, `ecc_corrected`, `ecc_uncorrected` | EDAC's answer when the key was written: `present`, `in-band` (an Intel client chip, perhaps for a part of the memory) or `unknown`, and its error counts since boot |
| `ecc_warning` | the machine showed no ECC memory and the run warned about it |
| `ecc_corrected_during`, `ecc_uncorrected_during` | how far EDAC's counts rose while this key was built |

## One mnemonic per folder

Every mnemonic has the same paths, so a folder holds the keys of one mnemonic with one passphrase. Before it builds or
writes anything, `generate` compares every finished key in the folder with the mnemonic: the first 20 bytes of a
leanXMSS public key come from the seed and the key height alone, so this takes no key build. It also compares the public
key in each keystore with the manifest. If a key does not fit, the run stops, also with `--force`. Use another `--out`
for another mnemonic. If it should be the same mnemonic, check the BIP-39 passphrase: a wrong one looks the same as
another mnemonic.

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

`--force` needs the same key: it stops if `--b` gives another one, and changes nothing.
Use another directory for another key.

After a validator's files are written and re-read, its checkpoints are deleted. The keystore is decrypted again before
it is written, to check the password and the secret.

## When the tool stops

pqkeygen never guesses about files it cannot explain. It changes nothing and says what it found when:

- `manifest.json` has another `manifest_version`. Use the version of pqkeygen that made the keys.
- `manifest.json` does not parse, or is missing while key files are there. Put back a good copy. The station's PUBLIC
  stick has one.
- `validator_keys` has files of a key that the manifest does not list, for example keys of another tool.
- A key has a second `signing_protection` file or keystore, or one with another time in its name.
- The manifest names a `signing_protection` file that is gone. An empty new one would forget used leaves.
- A `signing_protection` file has the name of a key and does not list it, so it is of another key.
- `pq_registrations` has a registration of a key that has no `signing_protection` file, and `generate` would make an
  empty one.

`manifest.json.writing` exists only while a key is written and after a cut. It names that key, so that the next run can
tell the files of a cut run from files whose manifest was lost. Do not delete it.

A `signing_protection` file may be in `validator_keys` before its key. `generate` then checks that it belongs to the
key, takes over its time and keeps it. `register --from-mnemonic` leaves such a file when it signs for a key without
other files.

`generate` signs nothing. The proof of possession is a separate command, [`register`](registration.md). Copy each key's
`signing_protection` file along with the key wherever the key goes.

## What to back up

Register first, then import the keys into your signer.

- The mnemonic, and the BIP-39 passphrase if you use one. Every key can be rebuilt from them.
- The `signing_protection` file of every key, again after each `register` run, until you import the key into a signer.
  From then on only the signer's own export is a valid copy. It lists the one-time leaves the key has
  used, and the mnemonic cannot bring that list back. A key built in an empty directory gets a new file with no used
  leaves. Before you sign anything with that key, copy your latest file over the new one and keep the name of the new
  one.
- The keystores and their password, if you do not want to rebuild the keys from the mnemonic.

The offline station writes all but the mnemonic to a [backup stick](station.md#backup).

The caches and the manifest are not secret, but keep them with the keys. `register` needs them to use the keystore.
