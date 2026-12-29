# Registration (EIP-8483)

`register` signs each validator's EIP-8483 proof of possession, records the leaf it used in the key's EIP-8559 file
before it signs, and writes the call for the validator registration contract. The [station](station.md) does the same
from its menu.

    pqkeygen register --network-file network.json --registration-contract hegota-devnet-1 --from-json validators.json \
        --out /media/out --keystore-password-file /dev/fd/3

It shows the network, the contract, the fee and the list, and asks for a yes. Compare the contract and the fee with the
page of your network. In a script, `--yes`, `--not-in-signer`, `--accept-changes` and `--no-history` answer the
questions.

**Register first, then import the keys into your signer. If a call fails or gets lost, send the same calldata again.**
The proof signs only the chain id and the two public keys, so a call that ran out of gas, was dropped or went out with
the wrong value can be sent again as it is.

## The list of validators

`--from-json` takes a file like this:

    {"role": "validator", "chain_id": 31337,
     "data": [{"pubkey": "0x...", "index": 0}, {"pubkey": "0x...", "index": 1, "sweep_threshold": 64}]}

`pubkey` is the validator's BLS public key. It can come from any mnemonic or tool. `index` is the number of the new key,
the last part of `m/5326/3600/<chain id>/0/<index>`. Give an `index` to every entry. If no entry has one, the entries
count up from `--start-index`, which is 0 by default, and then the order of the file matters.

Remove validators that have exited before you make the list. If you take one out later, every index after it moves,
unless the entries have an `index`.

A `deposit_data-*.json` works directly too, in the order of the file. pqkeygen is offline and cannot see exited
validators or deposits that were never sent. If you have any, make a `validators.json` without them.

To make the file, use `pqkeygen validators-file --network NAME` with `--deposit-data deposit_data-1.json` or with
`--pubkeys keys.txt` (one key a line, or a JSON list). Or use jq, with your chain id:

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
it instead of 150 public keys.

`register` refuses the whole file, and names the entry, if some entries have an `index` and others do not, if an index
or a public key is there twice, for another chain id, for builders, for a `consolidation_target`, and for any key it
does not know. It never skips an entry.

## A key signs once

`register` keeps every registration in `<out>/pq_registrations` and reads all of them first.

- A key that has a proof for the same validator and contract does not sign again. The old proof is used again.
- A changed `sweep_threshold` gives a new call with the old proof, which does not sign the threshold. This shows as
  `CHANGED: ...` and needs a typed word, or `--accept-changes`.
- A key that has signed for one validator is never linked to another one. Two validators with one key would sign at the
  same one-time leaves. Give the second validator a key with another index.
- A validator can get a key with another index. This shows as `CHANGED: ...` too. The contract takes the newest call.
- Anybody can make a registration that verifies for your validator, and the proof does not sign the VRF root. So
  `register` compares the whole public key and the VRF root of every old registration with the manifest, also for
  validators that are not in the list. It stops at another key, and puts a wrong VRF root right.
- If the manifest does not list the key, `--from-mnemonic` builds the key again before it uses the proof again. A
  registration of such a key has to be in the list, or `register` stops. So a second batch in a folder without a manifest
  builds the keys of the first one again. Before it asks anything, `register` says how many keys it builds, how many of
  them only for that check, and about how long that takes.
- The leaves of all registration files go into the `signing_protection` file if it lacks them, as an older copy does.

If a key is already in a validator client or signer, export that signer's EIP-8559 file and pass it with
`--signing-protection`. With no file for a key, `register` lists those keys and asks whether they have never signed.

`register` stops, and signs nothing, if a key has more than one `signing_protection` file in `validator_keys`, if the
file has another time in its name than the key, if the manifest names a file that is gone, or if the file does not list
the key and so is of another one. `--no-history` does not change that: put your latest copy back.

## What is signed

The proof is a leanXMSS signature, at any leaf, of the 40-byte message `keccak256(POP_DOMAIN | uint256(chain_id) |
validator_pubkey | xmss_pubkey) | 0^8`. That is all: no BLS signature, no withdrawal credential, no SSZ signing root or
fork version, and not the sweep threshold or the VRF root, which ride in the call unsigned. The contract does not check
who sends the call; the consensus layer accepts it only from the execution address in the validator's withdrawal
credentials. So pqkeygen needs the validator's BLS public key and nothing else from the BLS side. It checks that each
key is in compressed form and not the point at infinity, but it has no BLS library and cannot tell a key off the curve.
The withdrawal address sends the call; pqkeygen never goes online.

EIP-8483 is still moving, so each network has one version of the contract. The registration file names it as `eip8483`.
[`--registration-contract`](usage.md#networks) picks it for a network from a file. There is no default:

| Contract version | Text | `POP_DOMAIN` string | Sweep threshold | Contract | Value |
|---|---|---|---|---|---|
| `hegota-devnet-1` | ethereum/EIPs `113fd3392a` (master at `ab15ef2` has the same text), sys-asm `38c6ece0` | `leanXMSS registration proof of possession v1` | little-endian | `0x8874C93c00294137fc7f76089058d1cdf40A8483` | at least 0.0005 ETH |
| `eip8483-pr12998` (`--registration-contract hegota-devnet-2`) | ethereum/EIPs PR 12998 at `b50ea91eda` (open) | `leanXMSS validator registration proof of possession v1` | big-endian | `0x49712d0f0EB49256e45299F9b50F1Df6080A8483` | exactly 0 (ACDC #194 dropped the fee) |

A proof made for one version does not verify under the other's domain. The call is 2,394 bytes: `validator_pubkey (48) |
pq_data (80: P | root | VRF root) | sweep_threshold (2) | proof (2,264)`.

## Leaf and EIP-8559 file

The leaf is ERC-8570's `occasional_leaf` (ethereum/ERCs PR 2401 at `25b16f9`): `sha256(message) mod 2^20` over the exact
40-byte message, or the next leaf up, wrapping inside leaves `0` to `2^20 - 1`, that the key's EIP-8559 history does not
list. A pruned key smaller than `2^20` leaves uses all its leaves. For each validator, under
a lock file next to the EIP-8559 file, `register`:

1. reads the file (`--signing-protection F`, default the key's `signing_protection` file in `<out>/validator_keys`) and
   refuses it if it is not EIP-8559 version 6, or its `genesis_validators_root` is another chain's. With
   `--signing-protection` it reads both, and both get every leaf, block and attestation the other lists for the key;
2. picks the leaf, and stops if all `2^20` are used;
3. adds `{"first": leaf, "last": leaf}` to the key's item, writes the file (temporary file, fsync, rename, fsync of the
   directory), and only then
4. signs with upstream leanVM's `sign`, which returns the smallest valid randomizer ([AGENTS.md](../AGENTS.md)), and
5. checks the call as the contract does, with leanVM's verifier: the length, `pq_data` not starting with 32 zero bytes,
   and the proof against the call's own BLS key, leanXMSS key and chain id.

A crash after step 3 leaves a recorded leaf and no signature, which is safe. Records of other keys, blocks and
attestations in the file are kept. The genesis validators root comes with the network.

The same message from the same history always gives the same leaf and the same bytes: run on two copies of one folder,
`register` writes identical calls. If the registration file is lost, the leaf is still in the history, so the next run
signs at the next leaf up, as ERC-8570 says.

Import each key's file, as `register` left it, into the signer together with the key. After that only the signer signs,
and only its own export is a valid copy. It is a standard
EIP-8559 file: version `"6"`, the chain's genesis validators root, one item per key with the 40-byte leanXMSS public key
as `pubkey`, its used leaves, and the `signed_blocks` and `signed_attestations` of the exports you gave, if any. Never sign with a key again from an
older copy of its file.

## Where the key comes from

- Keystore (default): the key's keystore in `<out>/validator_keys` with the password (asked once, or
  `--keystore-password-file`), then the `.treecache` loads under the keystore's public key, which the keystore checksum
  covers, and the `.vrfcache` under the manifest's VRF root. The keystore's public key must be the manifest's.
- `--from-mnemonic`: the key is rebuilt from the mnemonic with `generate`'s backends, passes and checks (the same
  options), in memory, and must match the manifest if that lists the key. The mnemonic must be the one of the other keys
  in the folder. A full key takes as long as `generate`. Use it for pruned test keys, which have no keystore, or when
  the keystore is gone.

Refused: chain id 1 (mainnet), until EIP-8483 is final (the two versions above differ in domain, byte order, contract
and fee, and either may still change; Hegota devnets and testnets are the targets for now), a used-up `OCCASIONAL`
range, an EIP-8559 file of another chain, and a sweep threshold that is not from 32 to 8192 ETH. Like `generate`, it
refuses to run with a network interface up unless `--allow-network` is given.

## Output

`<out>/pq_registrations/pq_registration_data-<unix time>.json`, rewritten after each validator: a JSON array with one
entry for each validator that the folder has registered at this contract, old and new. So the newest file is always
complete. `register` names the ones that are not in the list. Do not send one of them if that validator has got a newer key
since, from another folder: the contract takes the newest call. Each entry has `role`, `bls_pubkey`, `xmss_pubkey`, `vrf_root`, `sweep_threshold`, `pq_data`, `signature`,
`calldata`, `chain_id`, `network_name`, `leaf_index`, `path`, `eip8483` and `eip8483_source`, `contract`, `value_wei`
(decimal string), `tool` and `tool_version`.

`register` prints the SHA-256 of the file. Before you send the calls, check the file on the online computer:

    pqkeygen check-registration --network-file network.json --registration-contract hegota-devnet-1 \
        --file pq_registration_data-1798300000.json --sha256 <the hash you wrote down>

It checks every proof as the contract does, the contract address, the value, the chain id and that every other field
says what the calldata says. It prints the list code of the validators in the file.

## How the signing is tested

- The lean-xmss specification's signature (`formal/Tests/Spec.lean` at `3b90ffe0`, the seed `80..9f`, `b = 2`, leaf 3),
  byte for byte (`crates/core/tests/register.rs`): the specification picks the smallest randomizer, so this pins the
  deterministic signature. Every proof is also compared with leanVM's `sign` and verified with leanVM's `verify`.
- Both `POP_DOMAIN` values against the hashes in the EIP texts; the message layout; flipping any signed byte of a call
  fails the contract check, changing the sweep threshold or the VRF bytes does not.
- The full 2^32 test key (`full32`, from `build-test-seed`) signs at an `OCCASIONAL` leaf for both versions, in
  `crates/core/tests/register.rs` and through the CLI (`crates/cli/tests/register.rs`, test-seed mode).
- `ci/ethstaker-crosscheck.py` rebuilds a hegota-devnet-1 registration with an independent implementation
  (py-lean-pq 0.25.0): the same leaf and the same 2,394 bytes for accounts 0 and 1 of the test mnemonic at
  `b = 12`, sweep threshold 64.
- `ci/ethstaker-from-json.py`, run by a test in `crates/cli/tests/register.rs`, gives the same `validators.json` and
  `network.json` to that implementation: the same key index for every BLS public key and the same calldata,
  with and without `index`.
- `ci/ethstaker-layout.py`, run by a test in `crates/cli/tests/register.rs`, gives an output directory with pruned keys
  to it. It finds and opens the keystores and records its leaves in the
  same `signing_protection` files. `register` then signs at the next leaves.

## Not covered

Out of scope: builder registrations (pqkeygen makes no builder keys) and consolidations (no PQ key, no signature: any
tool can build the 128 bytes). Not done: running the contracts' EVM bytecode on the calls, and anything about the Izar
pre-fork (about 1,000 epochs before Izar, per ACDC #194, registrations stop being processed; dates not set).
