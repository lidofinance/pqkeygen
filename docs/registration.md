# Registration (EIP-8483)

Registration links a new key to its validator. It needs a network with an EIP-8483 registration contract. No built-in
network has one that pqkeygen knows. Keys for Hoodi are fine without it. Register them later.

`register` signs a proof of possession for each validator and writes the call for the contract. pqkeygen never sends
anything. You send each call from the validator's withdrawal address.

The [station](station.md#register-the-keys) does the same from its menu.

## Steps

1. On your online computer, [make the list of validators](#the-list-of-validators) and a
   [`network.json`](usage.md#networks). Take the values from the page of your network.
2. On the offline machine, sign. The keys must be made for the same network:

       pqkeygen register --network-file network.json --registration-contract hegota-devnet-1 \
           --from-json validators.json --out keys

   [`--registration-contract`](usage.md#the-registration-contract) names the contract of your network. The command shows
   the network, the contract, the fee and the list, and asks for a yes. Compare the contract and the fee with the page
   of your network. Write down the SHA-256 that it prints.
3. Copy `keys/pq_registrations/pq_registration_data-<time>.json` to the online computer and check it:

       pqkeygen check-registration --network-file network.json --registration-contract hegota-devnet-1 \
           --file pq_registration_data-1798300000.json --sha256 <the hash you wrote down>

4. For each entry, send `calldata` to `contract` with the value `value_wei`, from the validator's withdrawal address.
5. Import each key into your signer, together with its `signing_protection` file as `register` left it.

**Register first, then import the keys.** After the import only the signer signs, and only its own export is a valid
copy of the used leaves.

**If a call fails or gets lost, send the same calldata again.** The proof stays valid. It signs only the chain id and
the two public keys. This works for a call that ran out of gas, was dropped or went out with the wrong value.

In a script, `--yes`, `--not-in-signer`, `--accept-changes` and `--no-history` answer the questions. Like `generate`,
`register` refuses to run while a network interface is up, unless you give `--allow-network`.

## The list of validators

`--from-json` takes a file like this:

    {"role": "validator", "chain_id": 31337,
     "data": [{"pubkey": "0x...", "index": 0}, {"pubkey": "0x...", "index": 1, "sweep_threshold": 64}]}

- `chain_id` is that of your network.
- `pubkey` is the validator's BLS public key. It can come from any mnemonic or tool.
- `index` is the number of the new key in its path, `m/5326/3600/<chain id>/0/<index>/0`. Give an `index` to every
  entry. If no entry has one, the entries count up from `--start-index`, which is 0 by default. The order of the file
  then matters.
- `sweep_threshold` is optional: 32 to 8192 ETH, or 0 for none.

**Remove validators that have exited before you make the list.** If you take one out later, every index after it moves,
unless the entries have an `index`.

`register` also takes a `deposit_data-*.json`, in the order of the file. pqkeygen is offline and cannot see exited
validators or deposits that were never sent. If you have any, make a `validators.json` without them.

### Make the file

`pqkeygen validators-file` writes `validators.json`. It refuses a key that is there twice.

    pqkeygen validators-file --network-file network.json --deposit-data deposit_data-1.json
    pqkeygen validators-file --network-file network.json --pubkeys keys.txt      # one key a line, or a JSON list

Or use jq, with your chain id:

    # from a deposit file
    jq '{role: "validator", chain_id: 560048, data: [to_entries[] | {pubkey: ("0x" + .value.pubkey), index: .key}]}' \
        deposit_data-1.json > validators.json
    # from the JSON list of public keys that a signer prints
    jq '{role: "validator", chain_id: 560048, data: [to_entries[] | {pubkey: .value, index: .key}]}' \
        keys.json > validators.json
    # from the keymanager API: first jq '[.data[].validating_pubkey]' keystores.json > keys.json
    # from a text file with one key a line
    jq -Rn '{role: "validator", chain_id: 560048,
        data: [[inputs | select(length > 0)] | to_entries[] | {pubkey: .value, index: .key}]}' keys.txt > validators.json

`validators-file`, `register`, the station and `check-registration` print the same list code for the same list. Compare
the code instead of 150 public keys.

### What `register` refuses

`register` refuses the whole file and names the entry in these cases. It never skips an entry.

- Some entries have an `index` and others do not.
- An index or a public key is there twice.
- The file is for another chain id.
- The file is for builders.
- In a `validators.json`, an entry has a `consolidation_target` or another key that `register` does not know.
- A sweep threshold is not 0 and not from 32 to 8192 ETH.

From a deposit file, `register` takes only the public keys and their order. It ignores keys that it does not know.

It also refuses chain id 1 (mainnet) until EIP-8483 is final. The [contract versions](#contract-versions) differ in
domain, byte order, contract and fee, and the EIP may still change.

## A key signs once

`register` keeps every registration in `<out>/pq_registrations` and reads all of them first.

- A key that has a proof for the same validator and contract does not sign again. `register` uses the old proof.
- A changed `sweep_threshold` gives a new call with the old proof, which does not sign the threshold. This shows as
  `CHANGED: ...` and needs a typed word, or `--accept-changes`.
- A key that has signed for one validator is never linked to another one. Two validators with one key would sign at the
  same one-time leaves. Give the second validator a key with another index.
- A validator can get a key with another index. This shows as `CHANGED: ...` too. The contract takes the newest call.
- The leaves of all registration files go into the `signing_protection` file if it lacks them, as an older copy does.

Anybody can make a registration that verifies for your validator, and the proof does not sign the VRF root. `register`
therefore compares the whole public key and the VRF root of every old registration with the manifest, also for
validators that are not in the list. It stops at another key, and puts a wrong VRF root right.

### Keys that a signer has used

If a key is already in a validator client or signer, export that signer's EIP-8559 file and pass it with
`--signing-protection`. If a key has no file, `register` lists it and asks whether it has never signed.

`register` stops and signs nothing if:

- a key has more than one `signing_protection` file in `validator_keys`,
- the file has another time in its name than the key,
- the manifest names a file that is gone,
- the file does not list the key. It then belongs to another key.

`--no-history` does not change that. Put your latest copy back.

## Where the key comes from

**Keystore (default).** `register` opens the key's keystore in `<out>/validator_keys`. It asks once for the password, or
takes `--keystore-password-file`. For each key it goes through these steps and stops if one fails:

1. It checks the password. The checksum also covers the public key, the VRF root, the chain id, the role and the heights.
2. It compares the chain id, the role and the path with the network and the key index of this run. It refuses a trial key
   of mainnet.
3. It derives the public parameter `P` from the seed and the height and compares it with the public key. If they differ,
   do not use that keystore.
4. It compares the public key, the VRF root and the heights with the manifest.
5. It loads the two caches and checks them against the heights, the public key and the VRF root.

A key that has signed before goes through steps 1 to 4 too, also if it is not in your list. Its registration goes into
the new file with the VRF root of the keystore. `register` checks these keys before the first key signs. It therefore
asks for the password also when no key signs, and with `--from-mnemonic`.

**`--from-mnemonic`.** `register` rebuilds the key in memory with `generate`'s backends, passes, checks and options. A
full key takes as long as `generate`. Use this for keys made with `--no-keystore`, or when the keystore of a key that
has not signed yet is gone.

- `--b` must be the height of the key that the folder has for the index. With [another height](output.md#trial-keys)
  `register` stops before it builds.
- If the manifest lists the key, the rebuilt key must match. The mnemonic must be the one of the other keys in the
  folder.
- If a key that has signed before has a keystore, `register` asks for the keystore password and takes the VRF root from
  there. If that keystore file is gone, it stops. Put the file back, or make it again with `generate --force`, the same
  mnemonic and `--b`, and the password of the other keystores. The `signing_protection` file with the used leaves stays.
  If you forgot the password, do this for every key in the folder with a new one.
- If the manifest does not list such a key, or if the key was made without a keystore, `register` builds the key again
  before it uses the old proof. The registration of such a key must be in the list, or `register` stops.
- A second batch in a folder without a manifest therefore builds the keys of the first batch again. Before it asks
  anything, `register` says how many keys it builds, how many of them only for that check, and about how long this
  takes.

## Output

`<out>/pq_registrations/pq_registration_data-<unix time>.json` is a JSON array. It has one entry for each validator that
the folder has registered at this contract, old and new. The newest file is always complete. `register` writes it again
after each validator.

`register` names the entries that are not in your list. Do not send one of them if that validator has got a newer key
since, from another folder. The contract takes the newest call.

Each entry has `role`, `bls_pubkey`, `xmss_pubkey`, `vrf_root`, `sweep_threshold`, `pq_data`, `signature`, `calldata`,
`chain_id`, `network_name`, `leaf_index`, `path`, `eip8483` and `eip8483_source`, `contract`, `value_wei` (decimal
string), `tool` and `tool_version`.

`check-registration` checks every proof as the contract does, the contract address, the value and the chain id. It also
checks that every other field says what the calldata says. It prints the list code of the validators in the file.

## What is signed

The proof is a leanXMSS signature, at any leaf, of this 40-byte message:

    keccak256(POP_DOMAIN | uint256(chain_id) | validator_pubkey | xmss_pubkey) | 0^8

It does not sign the sweep threshold or the VRF root. They go in the call unsigned. EIP-8483 needs no BLS signature, no
withdrawal credential, no SSZ signing root and no fork version.

From the BLS side, pqkeygen needs only the validator's public key. It checks that the key is in compressed form and not
the point at infinity. It has no BLS library and cannot tell a key off the curve.

The contract does not check who sends the call. The consensus layer accepts it only from the execution address in the
validator's withdrawal credentials.

The call has 2,394 bytes:

    validator_pubkey (48) | pq_data (80: P | root | VRF root) | sweep_threshold (2) | proof (2,264)

### Contract versions

EIP-8483 still changes, and each network has one version of the contract. The registration file names it as `eip8483`.
For a network from a file, [`--registration-contract`](usage.md#the-registration-contract) picks it. There is no
default.

| Contract version | `--registration-contract` | Text | `POP_DOMAIN` string | Sweep threshold | Value |
|---|---|---|---|---|---|
| `hegota-devnet-1` | `hegota-devnet-1` | ethereum/EIPs `113fd3392a` (master at `ab15ef2` has the same text), sys-asm `38c6ece0` | `leanXMSS registration proof of possession v1` | little-endian | at least 0.0005 ETH |
| `eip8483-pr13058` | `hegota-devnet-2` | ethereum/EIPs `f47b12ce76` (PR 13058), sys-asm `6eedcea1` | `leanXMSS validator registration proof of possession v1` | big-endian | exactly 0 (ACDC #194 dropped the fee) |
| `eip8483-pr12998` | `hegota-devnet-2-old` | ethereum/EIPs PR 12998 at `b50ea91eda` | the same as `eip8483-pr13058` | big-endian | exactly 0 |

[usage.md](usage.md#the-registration-contract) has the contract addresses. A proof for `hegota-devnet-1` does not verify
under the domain of the two later versions. Those two differ only in the contract address.

## Leaf and EIP-8559 file

ERC-8570 (ethereum/ERCs PR 2401 at `9dd7fc3c`) splits the leaves of a key:

| Range | Leaves | Used for |
|---|---|---|
| `OCCASIONAL` | 0 to 31,743 | registrations |
| `DEDICATED` | 31,744 to 32,767 | the voluntary exit, at 32,767. The others are not used |
| `GENERAL` | 32,768 and up | the duties of a validator, 16 leaves for each epoch |

`register` takes the leaf `sha256(message) mod 31744` over the exact 40-byte message. If the key's EIP-8559 history lists
that leaf, it hashes the digest again, until the leaf is free.

A trial key must have a height of 16 or more. `register` refuses a smaller one.

**Keys registered with 0.1.0-alpha.5 or older** used a leaf anywhere below `2^20`. It can be in the `GENERAL` range. The
leaf stays in the key's `signing_protection` file, and pqkeygen never signs there again. The registration stays valid.
Import the `signing_protection` file together with the key. Without it, your signer does not know that this leaf is used.

If you have lost that file, you can still find the leaf. It is `leaf_index` in the registration file. In the calldata of
the registration call it is the 4 bytes at offset 130, big-endian. Add the leaf of each registration to
`used_leaf_ranges` before your signer uses the key. Do this only if the key has signed nothing but registrations.
Otherwise take the export of the signer, or make a new key for that validator.

If the history has leaf 32,767, the tool that signs a voluntary exit takes a free `OCCASIONAL` leaf instead. It needs the
key's `signing_protection` file for that.

For each validator, `register` takes a lock file next to the EIP-8559 file. Then it:

1. reads the file. This is the key's `signing_protection` file in `<out>/validator_keys`, or the one from
   `--signing-protection F`. With `F` it reads both, and both get every leaf, block and attestation that the other lists
   for the key. It refuses a file that is not EIP-8559 version 6, or whose `genesis_validators_root` is another chain's.
   The genesis validators root comes with the network;
2. picks the leaf, and stops if all 31,744 are used;
3. adds `{"first": leaf, "last": leaf}` to the key's item and writes the file (temporary file, fsync, rename, fsync of
   the directory);
4. signs. leanVM's `wots_sign` makes the one-time signature with the smallest valid randomizer
   ([AGENTS.md](../AGENTS.md)). pqkeygen adds the authentication path (`crates/core/src/signer.rs`);
5. checks the call as the contract does, with leanVM's verifier: the length, `pq_data` not starting with 32 zero bytes,
   and the proof against the call's own BLS key, leanXMSS key and chain id.

A crash after step 3 leaves a recorded leaf and no signature. This is safe. `register` keeps the records of other keys,
blocks and attestations in the file.

The same message from the same history always gives the same leaf and the same bytes. On two copies of one folder,
`register` writes identical calls. If the registration file is lost, the leaf is still in the history. The next run then
signs at another leaf, as ERC-8570 says.

The result is a standard EIP-8559 file: version `"6"`, the chain's genesis validators root, and one item per key. The
item has the 40-byte leanXMSS public key as `pubkey`, the used leaves, and the `signed_blocks` and `signed_attestations`
of the exports that you gave. **Never sign with a key again from an older copy of its file.**

## How the signing is tested

- `crates/core/tests/register.rs` compares a signature byte for byte with the one of the lean-xmss specification
  (`formal/Tests/Spec.lean` at `3b90ffe0`, the seed `80..9f`, `b = 2`, leaf 3). The specification picks the smallest
  randomizer. Every proof is also compared with leanVM's `sign` and verified with leanVM's `verify`.
- Both `POP_DOMAIN` values are compared with the hashes in the EIP texts, and the message layout is checked. So are the
  contract addresses and the fees. Flipping
  any signed byte of a call fails the contract check. Changing the sweep threshold or the VRF bytes does not.
- The start leaves are compared with those of the Python code in ERC-8570.
- The full 2^32 test key (`full32`, from `build-test-seed`) signs at an `OCCASIONAL` leaf for every version, in
  `crates/core/tests/register.rs` and through the CLI (`crates/cli/tests/register.rs`, test-seed mode).
- `ci/ethstaker-crosscheck.py` rebuilds a hegota-devnet-1 registration with an independent implementation (py-lean-pq
  0.25.0). It gets the same leaf and the same 2,394 bytes for accounts 0 and 1 of the test mnemonic at `b = 16`, sweep
  threshold 64.
- `ci/ethstaker-from-json.py` gives the same `validators.json` and `network.json` to that implementation. It gets the
  same key index for every BLS public key and the same calldata, with and without `index`. A test in
  `crates/cli/tests/register.rs` runs it.
- `ci/ethstaker-layout.py` gives it an output directory with pruned keys. It finds and opens the keystores and records
  its leaves in the same `signing_protection` files. `register` then signs at the next leaves. A test in
  `crates/cli/tests/register.rs` runs it.

## Not covered

- Builder registrations. pqkeygen makes no builder keys.
- Consolidations. They need no post-quantum key and no signature. Any tool can build the 128 bytes.
- The Izar pre-fork. About 1,000 epochs before Izar, per ACDC #194, registrations stop being processed. The dates are
  not set.
