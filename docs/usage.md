# Usage and options

`pqkeygen --help` prints every option of every command. The commands have no `--help` of their own.

| Command | What it does | Where you run it |
|---|---|---|
| `list-backends` | shows the devices that each backend finds | anywhere |
| `generate` | makes the keys | offline |
| `validators-file` | makes the `validators.json` for `register` and the station | online computer |
| `register` | signs the registrations ([registration.md](registration.md)) | offline |
| `check-registration` | checks the registration file before you send the calls | online computer |
| `station` | the guided key generation of the offline ISO ([station.md](station.md)) | the ISO only |

## Make keys

    pqkeygen list-backends
    mkdir -m 700 /media/out
    pqkeygen generate --network hoodi --validators 0..150 --backend cuda --out /media/out \
        --checkpoint-key-file /media/out/ckpt.key

- `--validators` takes `A..B` (A to B-1), `A..=B` or a single `A`.
- `--backend` is `cpu` if you leave it out. `--backend cuda:1` picks the second device.
- The tool makes the `--out` directory itself. The directory of the checkpoint key file must exist.
- With the checkpoint key file, a run that stopped goes on when you start the same command again. Without it, the run
  starts from the beginning. The file is not a validator key. Keep it private, and delete it after the run
  ([Checkpoints](checks.md#checkpoints) says why).
- `--network mainnet` prints a warning and asks for a yes. pqkeygen is not for mainnet yet. `--i-accept-mainnet` answers
  the question in a run without a terminal.

The tool asks for the mnemonic, the BIP-39 passphrase and the keystore password on the terminal. It does not show what
you type. It asks twice for the passphrase and the password.

To add validators later, run `generate` with the same mnemonic, the same `--out` and a wider range. Finished keys stay
as they are. [output.md](output.md) lists the files and says what [other reruns](output.md#reruns) do.

### Scripts

Secrets are never flags. Give them as files:

- `--mnemonic-file`
- `--passphrase-file`, or `--no-passphrase`
- `--keystore-password-file`

`/dev/fd/N` works for each of them. Without `--mnemonic-file`, the tool runs only if stdin is a terminal.

`--account-seeds-file` takes the chain, the indices and the account seeds from a pipe in place of the network, the
validators and the mnemonic. It is for a rented machine that must not have the mnemonic
([tee-protocol.md](tee-protocol.md#account-seeds-on-a-pipe)).

A key that fails a check ends the run with `VERIFICATION FAILED` and exit code 3. Other errors give exit code 1.
If a node was wrong, the message also names the finished keys in the output folder that a GPU built. Do not register or
import them. Build them again with another backend in a new folder.

### Offline by default

Run pqkeygen on an offline machine or on a confidential VM. The tool refuses to run while a network interface other than
loopback is up, or if it cannot list the interfaces. On
Linux it looks at the network namespace that it runs in. `--allow-network` runs anyway, with a warning. It is for tests and
development machines.

## Progress

On a terminal, `generate` shows how far the run is, in a block that stays in place. The station has the same view.

    All keys   [#######-------------------]  27%   key 41 of 150
    This key   [###############-----------]  61%   building the tree, 2 passes

    Elapsed    19:32:10          Left  about 52 hours
    GPU        71 C              Mismatches fixed  0
    Last key   index 39   OK   finished 11 minutes ago
    /  working

- The clock and the wheel move once a second. The last line warns you if no part of the key was finished for 5 minutes,
  or for four times the usual time of a step if that is longer.
- The bar of a key covers both trees. It stops at 99% until the key is checked and stored. The first bar also counts
  keys that an earlier run finished.
- The time left comes from the speed of the last 5 minutes. Parts from checkpoints do not make it shorter. The other
  keys count with the average of the keys built in this run. Before the first key is done, the station takes the
  estimate of its speed test, and `generate` takes this key's own speed. The view says `estimating...` until it has 10
  seconds of work to measure.
- The last three warnings stay below the block, with the number of all of them. Warnings are mismatches, rejected
  checkpoints and memory errors.

Above the block, `generate` prints the public key and the times of each finished key, and every warning in full.

It prints log lines instead of the block with `--plain-progress`, without a terminal on stderr, with `TERM=dumb`, or in
a window of fewer than 13 rows.

## Networks

`--network` takes `mainnet`, `hoodi` or `sepolia`. For another network, give a JSON file to `--network-file`. It has the
format of the `devnet_chain_setting` object of deposit tools:

    {"network_name": "my-devnet", "chain_id": 31337,
     "genesis_validator_root": "<32 bytes of hex>",
     "genesis_fork_version": "20000910", "exit_fork_version": "40000910"}

Take the values from the page of your network. All five keys are required. `multiplier`, `min_activation_amount` and
`min_deposit_amount` may be there, and pqkeygen does not use them. Any other key is an error. A file that has some
values of a built-in network must have all of them.

### The registration contract

The network file has no contract address and no fee. The file comes from an online computer, and a changed address would
send your ETH to the wrong place. `register` and `check-registration` take the name of a contract that pqkeygen knows:

| `--registration-contract` | Contract | Value of each call |
|---|---|---|
| `hegota-devnet-1` | `0x8874C93c00294137fc7f76089058d1cdf40A8483` | 0.0005 ETH |
| `hegota-devnet-2` | `0x8b60B223EedAaffD3d87794C0233a8cB540a8483` | 0 |
| `hegota-devnet-2-old` | `0x49712d0f0EB49256e45299F9b50F1Df6080A8483` | 0 |

`hegota-devnet-2` is the address in EIP-8483 since 2026-12-29. `hegota-devnet-2-old` is the draft address before that.
Use it only if the page of your network names it.

pqkeygen never guesses a contract version. Compare the contract with the page of your network.

The two devnets are not in the `--network` list. Their chain id and genesis validators root were not published on
2026-12-26. Put them in a network file.

## Mnemonic

`generate` does not make a new mnemonic. You bring your own. The offline station can make one, with 24 English words.

The mnemonic can be in any of the ten BIP-39 word lists: English, Chinese (simplified and traditional), Czech, French,
Italian, Japanese, Korean, Portuguese and Spanish. It has 12, 15, 18, 21 or 24 words and a valid checksum.

- Type the words in lower case, as in the lists.
- Put one space between words, and none before the first or after the last. The tool refuses a double space, a tab or a
  leading space. BIP-39 hashes the string as it is, and any of those would give another seed.
- You can type accented words composed or decomposed. The tool normalizes the mnemonic with NFKD first.
- Japanese mnemonics have the ideographic space U+3000 between words. NFKD turns it into an ASCII space. U+3000, ASCII
  spaces or a mix of the two give the same seed, the one that BIP-39 defines. Two separators in a row are an error here
  too.

Error messages never show the words. A mnemonic that is in no list fails with a bad checksum, or with the position of
the first word that is in no list matching the words before it.

### Other versions

The same mnemonic gives other keys than with 0.1.0-alpha.5 and older. [Keys from older
versions](output.md#keys-from-010-alpha5-and-older) says what to keep.

### Word list

The tool finds the word list itself. It checks the words and the checksum against all ten lists and prints the result:
`mnemonic language: japanese (detected)`. On a terminal it then asks `Right? [Y/n]`. Enter goes on. `n` stops the run
before any key is built. A wrong list would have failed the checksum. The question is there to make you look.

`--mnemonic-language` names one list: `english`, `chinese_simplified`, `chinese_traditional`, `czech`, `french`,
`italian`, `japanese`, `korean`, `portuguese` or `spanish`. The tool then checks the mnemonic against that list only.
With this option or without a terminal it prints the line and does not ask.

A mnemonic can be valid in more than one list. Simplified and traditional Chinese share 1,275 characters. A 12-word
mnemonic made only of those has about a 0.3% chance to be valid in both. English and French share 100 words, and there
it is rare. The key is the same in either list: BIP-39 hashes the string and not the word numbers. The tool then prints
a note and does not ask: `mnemonic language: chinese_simplified or chinese_traditional (valid in both; the key is the
same)`.

The manifest records the list as `mnemonic_language`. If several lists fit and you gave no `--mnemonic-language`, it
records all of them joined with `|`, as in `chinese_simplified|chinese_traditional`.

## Options that change what comes out

- `--b 32` is the default, a full key.
- `--b B --pruned` builds a small [trial key](output.md#trial-keys) over leaf indices `0..2^B`, with the same number of
  VRF slots. `B` is 16 to 31. Trial keys are for development networks only. The tool refuses them for mainnet.
- `--no-keystore` writes no keystores. Use it on a machine that must not output secrets.
- Every key gets the two ERC-8519 caches, `.xmsscache` and `.vrfcache`, which other tools read.
- `--force` builds finished keys again under their old names ([Reruns](output.md#reruns)).

### Where the VRF tree is built

`--vrf auto` is the default. It builds the leanVRF tree on the backend's device if that is a discrete GPU with a VRF
kernel. Otherwise leanVM builds it on the CPU. This is the case for the cpu backend, llvmpipe, an OpenCL CPU, an Intel
iGPU and an Apple GPU on `metal`.

- `--vrf gpu` uses the backend's GPU, integrated or discrete. It fails on a CPU device.
- `--vrf cpu` always uses the CPU.

The CPU VRF runs while a GPU builds the leanXMSS key. If the backend's device is the CPU, it runs after that.

| Full VRF | On the GPU | On the CPU |
|---|---|---|
| Intel UHD 770 with an i7-13700 (8 threads) | 478 s | 282 s |
| Apple M1 | 74.6 s | about 7 min |

On the M1 the GPU is faster, but `auto` still takes the CPU. The CPU VRF is done before the leanXMSS pass on the M1 GPU
ends. That pass takes about 2.3 h (estimated from 2^24 leaves). The GPU VRF runs after it and adds more than a minute a
pass.

The driver says what kind of device it is: Vulkan's device type, `integrated` in CUDA and HIP, and SYCL's
`ext_oneapi_is_integrated_gpu` aspect. Metal is always integrated, as Apple GPUs share the host memory. `list-backends`
shows the kind.

## Passes and ECC memory

`--passes N` (1 to 5) builds every cached node of both trees N times. The tool accepts a node only when the builds agree
([how passes work](checks.md#passes)). The default is 2 on a GPU, integrated or discrete, Apple GPUs included. It is 1
on CPU devices: the cpu backend, llvmpipe and an OpenCL CPU.

For important keys, use a machine with ECC memory, or `--passes 3`.

| Passes | 2^24 leaves, RTX 5060 Ti (best of 3) | Earlier design |
|---|---|---|
| 1 | 4.95 s | 5.0 s |
| 2 | 8.60 s | 8.3 s |
| 3 | 11.92 s | |

The full32 test key with 2 passes took 28 min 41 s on the RTX 5060 Ti: leanXMSS 1,701 s, leanVRF 15.7 s, verification
3.4 s, and no mismatch. The earlier design built the whole key and then built it again. It took 28 min 11 s on the same
card. Both gave the same public key and VRF root, and the VRF cache is byte-identical to the CPU run's.

On the CPU, each pass adds another full build. This is about 7 h on 8 threads of an i7-13700 (an estimate from the first
CPU build).

### Warnings

| Passes | ECC memory | What the tool does |
|---|---|---|
| 1 | any | prints the risks at the start and the end, and asks once before any key is built. If the machine shows no ECC memory, the warning starts with that |
| 2 or more | `unknown` | prints a shorter warning at the start and the end, and does not ask |
| 2 or more | `present` or `in-band` | no warning |

With one pass, only `yes` goes on. An empty answer, end of input or anything else stops the run, and nothing is written.
If stdin is not a terminal, the run fails unless you give `--i-accept-single-pass`. This flag skips the question but not
the warning. The manifest records the warning.

Without ECC memory, memory errors are more likely. The passes catch a fault that changes between builds. They do not
catch one that repeats in every pass. The manifest then has `ecc_warning: true`.

### How the tool sees ECC memory

The tool asks Linux EDAC (`/sys/devices/system/edac/mc/mc*`):

- `present`: a memory controller is registered.
- `in-band`: the controller is that of an Intel client chip. The firmware may protect only a part of the memory.
- `unknown`: EDAC has no controller, or there is no EDAC at all, as on WSL and most VMs. An ECC machine whose EDAC
  driver is missing reads `unknown` too.

macOS has no EDAC. ECC always reads `unknown` there, and the status line adds "no EDAC on this OS (macOS)". The warnings
show, which is right for Apple Silicon.

With a controller, the tool also shows the corrected and uncorrected errors. It reads the counters before and after each
key and prints any rise. An uncorrected error during a key fails that key with `VERIFICATION FAILED` (exit code 3).

`PQKEYGEN_EDAC_DIR` points the tool at another EDAC directory. The tests use it for fake ones. It works in test mode
only (`PQKEYGEN_ALLOW_TEST_SEEDS=1`, as for `build-test-seed`). Outside test mode the tool reads the real EDAC and warns
that it ignored the variable.
