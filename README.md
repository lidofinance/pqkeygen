# pqkeygen

pqkeygen makes post-quantum validator keys for Ethereum from a mnemonic: leanXMSS signing keys and leanVRF keys. It
works offline, on a GPU or a CPU. It checks every key before it writes it.

> For Ethereum devnets and testnets, not for mainnet. This is an early release. File formats can still change.

Never use a mnemonic that also controls mainnet keys or funds.

There are two ways to make keys:

- The [offline station](#offline-station), a bootable USB stick that asks for everything step by step. Start here.
- The [command line](#command-line), for scripts and for your own Linux or macOS machine.

## Offline station

### Write the ISO to a USB stick

1. Download `SHA256SUMS` and one ISO from the [releases](https://github.com/lidofinance/pqkeygen/releases):

   | Your GPU | ISO |
   |---|---|
   | NVIDIA | `nvidia` |
   | AMD RX 7000 or RX 9000 card | `rocm` |
   | Intel Arc card | `sycl` |
   | any other AMD or Intel GPU | `vulkan` |
   | none of these | `cpu` |

   If `rocm` or `sycl` does not start on your computer, take `vulkan`.
2. Open a terminal in the folder with the two files.
3. Check the ISO and write it to the stick with the commands below. **This erases the whole stick.**

**Windows**, in PowerShell. It prints a line with the name of your ISO if the hash is right. If it
prints nothing, do not use the file:

```powershell
Select-String -Path SHA256SUMS -Pattern (Get-FileHash pqkeygen-*.iso).Hash
```

Then write the ISO with [Rufus](https://rufus.ie). Choose "DD Image" if it asks. If Windows then offers to format the
stick, say no.

**macOS**. The check must say `OK`. The second command shows the name of your stick, for example `disk4`:

```sh
shasum -a 256 --ignore-missing -c SHA256SUMS
diskutil list external
```

Change `diskX` to that name:

```sh
DISK=diskX
diskutil unmountDisk /dev/$DISK && sudo dd if="$(ls pqkeygen-*.iso)" of=/dev/r$DISK bs=4m && diskutil eject /dev/$DISK
```

**Linux**. The check must say `OK`. The second command shows the name of your stick, for example `sdb`:

```sh
sha256sum --ignore-missing -c SHA256SUMS
lsblk -d -o NAME,SIZE,MODEL,TRAN
```

Change `sdX` to that name:

```sh
DISK=sdX
sudo umount /dev/$DISK?*
test -b /dev/$DISK && sudo dd if="$(ls pqkeygen-*.iso)" of=/dev/$DISK bs=4M conv=fsync status=progress
```

### Make your first key

1. Have two more USB sticks ready, KEYSTORE and PUBLIC. The station erases the KEYSTORE stick.
2. Start the computer from the ISO stick. The boot menu is often on F12, F11, F8 or Esc.
3. Pick "create new keys" and follow the screen. For a quick rehearsal, choose key height 20.

[docs/station.md](docs/station.md) describes every step, and what to do if something goes wrong.

## Command line

These steps make keys for two validators on Hoodi, on Linux with an NVIDIA GPU. You need Docker with buildx, bash and
git. For another card, take the build variant and the backend from the [table](#which-backend).

```sh
container/build.sh cuda
out/cuda/bin/pqkeygen list-backends
```

Copy `out/cuda/bin/pqkeygen` to an offline machine. The tool refuses to run while a network interface is up.
On Linux it looks at the network namespace that it runs in.

```sh
mkdir -m 700 keys
out/cuda/bin/pqkeygen generate --network hoodi --validators 0..2 --backend cuda \
    --out keys --checkpoint-key-file keys/ckpt.key
```

The tool asks for the mnemonic, the BIP-39 passphrase and a new keystore password. `0..2` means validators 0 and 1. If
the run stops, start the same command again.

Add `--b 20 --pruned` for small trial keys. They are for development networks only. Never use the index of a trial key
again for a full key.

Delete `ckpt.key` after the run. Your signer needs the files in `keys/validator_keys`. [Output files](docs/output.md)
explains each of them.

Registration links each new key to its validator. It needs a network with an EIP-8483 contract. Hoodi has none that
pqkeygen knows. [Registration](docs/registration.md) has the steps.

## Do not lose your keys

- **Back up the mnemonic**, and the BIP-39 passphrase if you use one. All keys come from them.
- **Back up the `signing_protection` files, again after every registration.** They list the one-time leaves that a key
  has used. The mnemonic cannot bring this list back. Never sign with an older copy: two signatures at one leaf can let
  others forge signatures.
- **Keep one `signing_protection` file for each key.** Do not rename it.
- **Register first, then import the keys into your signer.** After the import, only the signer signs.
- **Use ECC memory and at least two passes.** On a CPU, add `--passes 2`: the default there is one. A memory fault can put
  a wrong node in a key. The mnemonic then gives another public key than the one you registered.
  [Checks](docs/checks.md#what-sampling-cannot-do) has the details.

## Which backend

| Your card | Build variant | `--backend` | Measured on | Time for 2^24 leaves |
|---|---|---|---|---|
| NVIDIA, RTX 20xx or newer | `cuda` | `cuda` | RTX 5060 Ti | 3.11 s |
| AMD | `rocm` | `hip` | RX 7700 XT | 15.83 s for 2^26 leaves |
| Intel GPU | `sycl` | `sycl` | RTX 5060 Ti | 3.26 s |
| Apple GPU | [cargo on the Mac](docs/building.md#build-with-cargo) | `metal` | Apple M1 | 33.20 s |
| other GPU with Vulkan | `vulkan` | `vulkan` | RTX 5060 Ti, Windows driver | 5.015 s |
| no GPU | `cpu` | `cpu` | i7-13700, 8 threads | 93 s |

These times are for one pass over the leanXMSS leaves, without the checks. A full key has 2^32 leaves, 256 times as
many. On the RTX 5060 Ti, a full key with two passes and every check took 28 min 41 s. [More
measurements](docs/backends.md#measurements).

## Feedback

Please [open a problem report](https://github.com/lidofinance/pqkeygen/issues/new?template=bug.yml) if something fails
or confuses you. Never post a mnemonic, a password or a key file. [SECURITY.md](SECURITY.md) says how to report a
vulnerability.

## Documentation

- Make keys: [station](docs/station.md), [command line options](docs/usage.md), [output files](docs/output.md),
  [registration](docs/registration.md)
- How it works: [checks and passes](docs/checks.md), [backends](docs/backends.md), [architecture](docs/architecture.md)
- Work on the code: [building](docs/building.md), [testing](docs/testing.md), [releases](docs/release.md),
  [contributing](CONTRIBUTING.md), [the rule for code that signs](AGENTS.md)

## License

[Apache License 2.0](LICENSE), unless a file says otherwise. `third_party/leanvm` and the test vectors in
`crates/core/tests/vectors` keep their own licences. [docs/licensing.md](docs/licensing.md) lists the third-party parts.
