# pqkeygen

pqkeygen makes leanXMSS signing keys and leanVRF keys for Ethereum validators from a mnemonic. It works offline, on a
GPU or a CPU, and checks every key before it writes it.

> For Ethereum devnets and testnets, not for mainnet.

Do not use a mnemonic that also controls mainnet keys or funds.

## Make keys

**The easiest way is the [offline station](docs/station.md).** It is a bootable ISO without network that asks for
everything step by step. You type no commands, and it can make a new mnemonic for you.

The steps below use the command line, on Linux with an NVIDIA GPU, for two validators on Hoodi.

### 1. Build the tool

You need Docker with buildx, bash and git. For another card, take the variant from the [table](#which-backend).

```sh
docker login dhi.io          # the base images need a login, a free account is enough
container/build.sh cuda      # writes out/cuda/bin/pqkeygen
out/cuda/bin/pqkeygen list-backends
```

### 2. Generate

Use an offline machine: the tool refuses to run while a network interface is up. If you built elsewhere, copy
`out/cuda/bin/pqkeygen` there.

```sh
mkdir -m 700 keys
out/cuda/bin/pqkeygen generate --network hoodi --validators 0..2 --backend cuda \
    --out keys --checkpoint-key-file keys/ckpt.key
```

`0..2` means validators 0 and 1. `--network` takes `mainnet`, `hoodi` or `sepolia`, and `--network-file` takes a file
for [any other network](docs/usage.md#networks). The tool asks for the mnemonic, the BIP-39 passphrase and a new
keystore password. If the run stops, start the same command again and it goes on.

`ckpt.key` is not a validator key. It protects an unfinished run: with it, the tool can tell its own stored results from
forged ones. Keep it private, and delete it after the run.

For a quick rehearsal, add `--b 20 --pruned`. That makes small trial keys without a keystore.

### 3. Know your files

The folder has the structure and the file names of the
[EthStaker deposit CLI](https://github.com/ethstaker/ethstaker-deposit-cli), so tools that import its leanXMSS keys find
what they need in `validator_keys`:

```
keys/
  manifest.json
  validator_keys/
    keystore-m_5326_3600_560048_0_0-1798300000.json
    keystore-m_5326_3600_560048_0_0-1798300000.treecache
    keystore-m_5326_3600_560048_0_0-1798300000.vrfcache
    signing_protection-m_5326_3600_560048_0_0-1798300000.json
    ...the same four files for validator 1
```

In a name, `560048` is the chain id, the last number before the `-` is the validator, and `1798300000` is the time of
the run.

| File | Secret | What it is |
|---|---|---|
| `keystore-*.json` | **yes** | the key's seed, encrypted with your password |
| `signing_protection-*.json` | no | the one-time leaves this key has used. **Back it up** |
| `keystore-*.treecache`, `keystore-*.vrfcache` | no | stored tree nodes, to load the key without a rebuild |
| `manifest.json` | no | the finished keys: public keys, file hashes and the checks done |

EthStaker has no `.vrfcache` and no `manifest.json`. Small trial keys have an `.xmsscache` instead of the `.treecache`.

The mnemonic, the BIP-39 passphrase, the keystore password and `ckpt.key` are secret too. To add validators later, run
`generate` with the same mnemonic, the same `--out` and a wider range. Finished keys stay as they are.

A folder holds the keys of one mnemonic. For another mnemonic use another `--out`: the tool stops if the folder has keys
of a different one, or if the BIP-39 passphrase is wrong.

### 4. Register

This links each new key to its validator. The network needs the EIP-8483 registration contract. No built-in network has
one that pqkeygen knows. On Hoodi your keys are fine, and you register later.

On your online computer, make the list of validators. Remove validators that have exited before you make the list. With
a deposit file, or with the JSON list of public keys that a signer prints:

```sh
jq '{role: "validator", chain_id: 560048, data: [to_entries[] | {pubkey: ("0x" + .value.pubkey), index: .key}]}' \
    deposit_data-*.json > validators.json
jq '{role: "validator", chain_id: 560048, data: [to_entries[] | {pubkey: .value, index: .key}]}' \
    keys.json > validators.json
```

Set `chain_id` to the one of your network. `index` is the number of the validator's new key. `pqkeygen validators-file`
does the same and refuses a key that is there twice. Then, offline, with keys that were made for the same network:

```sh
out/cuda/bin/pqkeygen register --network-file network.json --registration-contract hegota-devnet-1 \
    --from-json validators.json --out keys
```

[network.json](docs/usage.md#networks) describes the network, and `--registration-contract` names its contract. Compare the
contract address that the tool shows with the page of your network. The command writes
`keys/pq_registrations/pq_registration_data-<time>.json`. Back on the online computer, check that file:

```sh
out/cuda/bin/pqkeygen check-registration --network-file network.json --registration-contract hegota-devnet-1 \
    --file pq_registration_data-<time>.json
```

For each entry, send `calldata` to `contract` with the value `value_wei`, from the validator's withdrawal address.
pqkeygen never sends anything itself. After that, import each key into your signer together with its updated
`signing_protection` file. [Registration](docs/registration.md) has the details.

## Do not get these wrong

- **Back up the mnemonic**, and the BIP-39 passphrase if you use one. All keys come from them.
- **Back up the `signing_protection` files, again after every registration.** The mnemonic cannot bring them back: a key
  built in a new directory gets an empty file. Never sign with an older copy. The key could then sign two messages at
  one leaf, which is not safe.
- **Keep exactly one `signing_protection` file for each key, and do not rename it.** Tools find it by the name of the
  keystore. `register` stops if there are two, or if the one it wrote is gone.
- **Register first, then import the keys into your signer.** After the import only the signer signs, and only its own
  export is a valid copy of the used leaves.
- **If a registration call fails or gets lost, send the same calldata again.** The proof stays valid.
- **Use ECC memory and at least two passes.** A memory fault can put a wrong node in a key. If you lose the cache of
  such a key, the mnemonic gives another public key and the registered one is gone. A GPU does two passes by default, a
  CPU one. For important keys without ECC memory, use `--passes 3` ([why](docs/checks.md#what-sampling-cannot-do)).

## Which backend

| Your card | Build variant | `--backend` | Measured on | Time for 2^24 leaves |
|---|---|---|---|---|
| NVIDIA, RTX 20xx or newer | `cuda` | `cuda` | RTX 5060 Ti | 3.11 s |
| AMD | `rocm` | `hip` | RX 7700 XT | not run; 2^26 leaves took 15.83 s |
| Intel GPU | `sycl` | `sycl` | UHD 770 | 124 s |
| Apple GPU | [cargo on the Mac](docs/building.md#build-with-cargo) | `metal` | Apple M1 | 33.20 s |
| other GPU with Vulkan | `vulkan` | `vulkan` | RTX 5060 Ti, Windows driver | 5.015 s |
| no GPU | `cpu` | `cpu` | i7-13700, 8 threads | 93 s |

The times are for one pass over leanXMSS leaves, without the checks. A full key has 2^32 leaves, 256 times as many. On
the RTX 5060 Ti a full key with two passes and every check took 28 min 41 s. [docs/backends.md](docs/backends.md) says
which cards have run the tool and has all measurements.

## More

- [Offline station](docs/station.md): build the ISO, make keys, recover, resume
- [Usage and options](docs/usage.md): mnemonics, passes, scripted runs
- [Output files](docs/output.md): every file, the manifest, what to back up
- [Registration](docs/registration.md): what is signed, contract versions, used leaves
- [Checks, passes and checkpoints](docs/checks.md): how keys are checked and what the checks can miss
- [GPU backends and measurements](docs/backends.md)
- [Building](docs/building.md), [architecture](docs/architecture.md) and [testing](docs/testing.md)
- [Releases](docs/release.md) and [third-party licences](docs/licensing.md)

[SECURITY.md](SECURITY.md) says how to report a vulnerability. [CONTRIBUTING.md](CONTRIBUTING.md) covers pull requests,
and [AGENTS.md](AGENTS.md) the rule for any code that signs.

## License

[Apache License 2.0](LICENSE), unless a file says otherwise. `third_party/leanvm` and the test vectors in
`crates/core/tests/vectors` keep their own licences.
