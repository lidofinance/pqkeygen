# Usage and options

`pqkeygen --help` prints every option. The commands have no `--help` of their own.

| Command | What it does |
|---|---|
| `generate` | makes the keys, offline |
| `register` | signs the registrations, offline ([registration.md](registration.md)) |
| `validators-file` | makes the `validators.json` for `register` and the station, on the online computer |
| `check-registration` | checks the registration file before you send the calls, on the online computer |
| `list-backends` | shows the devices each backend finds |
| `station` | the guided keygen of the offline ISO ([station.md](station.md)) |

## Make keys

    pqkeygen list-backends
    mkdir -m 700 /media/out
    pqkeygen generate --network hoodi --validators 0..150 --backend cuda --out /media/out \
        --checkpoint-key-file /media/out/ckpt.key

The tool makes the `--out` directory itself, but the directory of the checkpoint key file must exist. Delete the key
file after the run ([Checkpoints](checks.md#checkpoints) says why).

With `--network mainnet` it warns and asks for a yes first, because it is not for mainnet yet. `--i-accept-mainnet` answers
that for a run without a terminal.

It asks for the mnemonic, the BIP-39 passphrase and the keystore password on the terminal, with echo off. It asks for the
passphrase and the password twice.
Secrets are never flags. For scripted runs pass files: `--mnemonic-file`, `--passphrase-file` (or `--no-passphrase`),
`--keystore-password-file`; `/dev/fd/N` works. Without `--mnemonic-file` the tool refuses to run unless stdin is a
terminal. `--validators` takes `A..B` (A to B-1), `A..=B` or `A`.

[output.md](output.md) lists the files it writes. A key that fails a check ends the run with `VERIFICATION FAILED` and
exit code 3. Other errors give exit code 1.

## Progress

On a terminal, `generate` shows how far the run is, in a block that stays in place. The station has the same view.

    All keys   [#######-------------------]  27%   key 41 of 150
    This key   [###############-----------]  61%   building the tree, 2 passes

    Elapsed    19:32:10          Left  about 52 hours
    GPU        71 C              Mismatches fixed  0
    Last key   index 39   OK   finished 11 minutes ago
    /  working

- The clock and the wheel move once a second. If no part of the key was finished for 5 minutes, or for four times the
  usual time of a step if that is longer, the last line says for how long.
- The bar of a key covers both trees. It stops at 99% until the key is checked and stored. Keys that an earlier run
  finished count in the first bar.
- The time left comes from the speed of the last 5 minutes, so parts taken over from checkpoints do not make it
  shorter. The other keys count with the average of the keys built in this run. Before the first one is done, the station
  takes the estimate of its speed test, and `generate` takes this key's own speed. The view says `estimating...` until
  there are 10 seconds of work to go by.
- The last three warnings (mismatches, rejected checkpoints, memory errors) stay below the block, with the number of all
  of them.

`generate` also prints the public key and the times of each finished key, and every warning in full, above the block.
With `--plain-progress`, without a terminal on stderr, with `TERM=dumb`, or in a window of fewer than 13 rows, it prints
log lines instead. Scripts get the same lines as before.

## Networks

`--network` takes `mainnet`, `hoodi` or `sepolia`. For another network, `--network-file` takes a JSON file with
its values (the `devnet_chain_setting` object of deposit tools):

    {"network_name": "my-devnet", "chain_id": 31337,
     "genesis_validator_root": "<32 bytes of hex>",
     "genesis_fork_version": "20000910", "exit_fork_version": "40000910"}

pqkeygen needs all of these keys. `multiplier`,
`min_activation_amount` and `min_deposit_amount` may be there and are not used. Any other key is an error. A file that
has some values of a built-in network must have all of them.

The file has no contract address and no fee, because it comes from an online computer and a changed address would send
your ETH to the wrong place. `register` and `check-registration` take `--registration-contract` instead, the name of the
network whose contract yours has:

| `--registration-contract` | Contract | Value |
|---|---|---|
| `hegota-devnet-1` | `0x8874C93c00294137fc7f76089058d1cdf40A8483` | 0.0005 ETH |
| `hegota-devnet-2` (draft) | `0x49712d0f0EB49256e45299F9b50F1Df6080A8483` | 0 |

The two devnets are not in the `--network` list, because their chain id and genesis validators root were not published
on 2026-12-26. Take these values from the page of the network and put them in a file. pqkeygen never guesses a contract
version.

## Mnemonic

The mnemonic can be in any of the ten BIP-39 word lists: English, Chinese (simplified and traditional), Czech, French,
Italian, Japanese, Korean, Portuguese and Spanish. `generate` does not make a new mnemonic, you bring your own. The
offline station can make one, with 24 English words.

The tool NFKD-normalizes the mnemonic, then needs 12, 15, 18, 21 or 24 words with a valid checksum, one space between
words and none before or after. It refuses a double space, a tab or a leading space instead of joining the words again:
BIP-39 hashes the normalized string as it is, so any of those would give another seed. Accented words may be typed
composed or decomposed. Words must be lower case, as in the lists.

Japanese mnemonics are written with the ideographic space U+3000 between words. NFKD turns U+3000 into an ASCII space,
so U+3000, ASCII spaces or a mix of the two all give the same seed, the one BIP-39 defines. Two separators in a row are
refused like a double space.

The tool finds the word list itself: it checks the words and the checksum against all ten lists. A mnemonic valid in
exactly one list is used. One valid in more than one list is used too, and the tool keeps every list as a candidate.
This happens with simplified and traditional Chinese, which share 1,275 characters (a 12-word mnemonic made only of
those has about a 0.3% chance), and rarely with English and French, which share 100 words. The seed is the same in
either list, since BIP-39 hashes the string and not the word numbers, so the key does not depend on the choice. A
mnemonic in no list fails with the position of the first word that is in no list matching the words before it, or with a
bad checksum. Error messages never show the words.

`--mnemonic-language` names one list: `english`, `chinese_simplified`, `chinese_traditional`, `czech`, `french`,
`italian`, `japanese`, `korean`, `portuguese` or `spanish`. The tool then checks the mnemonic against that list only,
and refuses it if the words or the checksum are not valid there.

The tool prints the list it used (`mnemonic language: japanese (detected)`). On a terminal it asks `Right? [Y/n]` for a
detected list; Enter goes on, `n` stops the run before any key is built. A wrong list would have failed the checksum
anyway, so the question is there to make the operator look. With `--mnemonic-language` or without a terminal it only
prints the line. A mnemonic valid in several lists gets a note and no question: `mnemonic language: chinese_simplified
or chinese_traditional (valid in both; the key is the same)`.

The manifest records the list as `mnemonic_language`. For a mnemonic valid in several lists, with no
`--mnemonic-language`, it records all of them joined with `|`, as in `chinese_simplified|chinese_traditional`.

## Options that change what comes out

Run `pqkeygen --help` for every option. The ones that change what comes out:

- `--b 32` is the default and the only key ERC-8519 describes. `--b B --pruned` builds a key over leaf indices `0..2^B`
  (VRF slots the same). The tool warns that pruned keys may not be allowed on mainnet, and writes no keystore for them,
  because an ERC-8519 keystore must hold the full key's public key.
- `--no-keystore` writes no keystores, for a keygen station that must not output secrets.
- A full key's tree nodes go to the ERC-8519 `.treecache`, which other tools read. Pruned keys have an `.xmsscache` in
  leanVM's own format, since ERC-8519 describes full keys only.
- `--force` builds finished keys again under their old names ([Reruns](output.md#reruns)).
- `--vrf auto` (the default) builds the leanVRF tree on the backend's device if it is a discrete GPU with a VRF kernel.
  Otherwise leanVM builds it on the CPU: the cpu backend, llvmpipe, an OpenCL CPU, an Intel iGPU (the UHD 770 takes 478
  s for the full VRF, 8 threads of the i7-13700 282 s), an Apple GPU on `metal`. The M1 GPU builds the full VRF in 74.6
  s and the M1 CPU in about 7 min, but the CPU VRF runs during the leanXMSS pass on the M1 GPU (about 2.3 h, estimated
  from 2^24 leaves) and costs nothing, while the GPU VRF runs after it and adds more than a minute a pass. `--vrf gpu`
  uses the backend's GPU, integrated or discrete, and fails on a CPU device. `--vrf cpu` always uses the CPU. The CPU
  VRF runs while a GPU builds the leanXMSS key, or after it when the backend's device is the CPU. The device kind comes
  from the driver (Vulkan's device type, CUDA and HIP's `integrated`, SYCL's `ext_oneapi_is_integrated_gpu` aspect;
  Metal is always integrated, since Apple GPUs share the host memory); `list-backends` shows it.

## Passes and ECC memory

`--passes N` (1 to 5) builds every cached node of both trees N times and accepts a node only when the builds agree ([how
passes work](checks.md#passes)). The default is 2 on a GPU, integrated or discrete (Apple GPUs included), and 1 on CPU
devices: the cpu backend, llvmpipe, an OpenCL CPU. On the RTX 5060 Ti a 2^24-leaf key took 4.95 s with 1 pass, 8.60 s
with 2 and 11.92 s with 3 (best of 3 each); the old whole-key second pass took 5.0 s and 8.3 s. The full32 test key with
2 passes took 28 min 41 s wall on the same card (leanXMSS 1,701 s, leanVRF 15.7 s, verification 3.4 s; no mismatch),
against 28 min 11 s for the old design, which built the whole key and then built it again. Same public key and VRF root
as before, and the VRF cache is byte-identical to the CPU run's. On the CPU each pass adds another full build, about 7 h
on 8 threads of an i7-13700 (an estimate from the first CPU build).

With one pass, the tool prints a warning with the risks at the start of the run and again at the end, and records it in
the manifest. On a machine that shows no ECC memory the warning starts with that. On a terminal it then asks once per
run, before any key is built: only `yes` goes on; an empty answer, end of input or anything else stops the run and
nothing is written. When stdin is not a terminal the run fails unless `--i-accept-single-pass` is given; that flag skips
the question but not the warning. Two or more passes never ask.

With two or more passes on a machine that shows no ECC memory, the tool prints a shorter warning at the start and the
end, without asking: memory errors are more likely there, the passes catch a fault that changes between builds but not
one that repeats in every pass, and `--passes 3` or a machine with ECC memory is safer for important keys. The manifest
records `ecc_warning: true`. With ECC memory present and two or more passes there is no warning.

ECC comes from Linux EDAC (`/sys/devices/system/edac/mc/mc*`): `present` if a memory controller is registered, with its
corrected and uncorrected error counts, and `unknown` otherwise: EDAC loaded with no controller, or no EDAC at all (WSL,
most VMs). An ECC machine whose EDAC driver is missing reads `unknown` too. macOS has no EDAC: there ECC always reads
`unknown`, the status line adds "no EDAC on this OS (macOS)", and the no-ECC warnings show, which is right for Apple
Silicon. The tool reads the counters before and after each key and prints any rise; an uncorrected error during a key
fails that key with `VERIFICATION FAILED` (exit code 3). `PQKEYGEN_EDAC_DIR` points the tool at another EDAC directory,
in test mode only (`PQKEYGEN_ALLOW_TEST_SEEDS=1`, as for `build-test-seed`); the tests use it for fake ones. Outside
test mode the tool reads the real EDAC and warns that it ignored the variable.

## Offline by default

pqkeygen is made to run offline (live USB) or on a confidential VM. The tool refuses to run while a network interface
other than loopback is up, or when it cannot list the interfaces. `--allow-network` runs anyway, with a warning (tests
and development machines).
