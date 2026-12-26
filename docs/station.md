# Offline station

The station is a bootable ISO (Ubuntu 26.04, no network) that starts `pqkeygen station`, a guided keygen. The operator
answers questions and types no commands. This is the recommended way.

## Before you start

- A PC, better with Secure Boot on and with ECC memory. The `nvidia` ISO uses an NVIDIA GPU. The `cpu` ISO builds on the
  CPU, which is slow: about 7 h a pass for a full key on 8 threads of an i7-13700 (an estimate).
- Three USB sticks: one for the ISO, one KEYSTORE stick and one PUBLIC stick. The station erases the KEYSTORE stick. It
  uses a PUBLIC stick with FAT32 or exFAT as it is and leaves your files on it alone. A full key takes about 90 MB on
  each.
- To register the keys: `validators.json` in the top folder of the PUBLIC stick or of another one, made on your online
  computer ([how](registration.md#the-list-of-validators)). Remove validators that have exited before you make the list.
  A `deposit_data-*.json` works too. For a network that is not built in, put its [`network.json`](usage.md#networks)
  beside it.
- Paper for the mnemonic and the hash of the public bundle.

NVIDIA's licence does not allow GeForce and Titan cards in data centers ([licensing.md](licensing.md)).

## Build the ISO

`iso/build.sh` takes the output of `container/build.sh` ([building.md](building.md)). It needs Docker, bash and git.

    container/build.sh cpu && iso/build.sh                 # out/iso/pqkeygen-cpu.iso
    container/build.sh cuda && iso/build.sh -v nvidia      # out/iso/pqkeygen-nvidia.iso

`iso/test.sh ISO WORKDIR` boots an ISO headless in QEMU, in a container, and makes two trial keys with it.
[release.md](release.md) says how a release is made and checked.

Check the ISO against its `.sha256` file, then write it to a stick. This erases the stick, so check the device name
first:

    sudo dd if=out/iso/pqkeygen-cpu.iso of=/dev/sdX bs=4M conv=fsync status=progress

## Run it

1. Boot from the stick. The self-check shows the ISO's sha256, the network, swap, Secure Boot, the GPU, ECC memory and
   RAM. Compare the hash with the published one. If the station finds a network interface or swap, it only offers to
   power off.
2. Pick "create new keys" (the station makes a mnemonic of 24 English words) or "create keys from my mnemonic".
3. If you have a stick with `validators.json` or `network.json`, insert it and type `y`. The station only reads it.
   Compare the list code with the one that `validators-file` printed.
4. For your own mnemonic, say whether it has made post-quantum keys before. The station then has no default for the first
   index, and refuses an index that an older folder on your sticks shows as used by this mnemonic.
5. Give the network, the first validator index, the number of validators and the passes. Enter takes the value of your
   file, or Hoodi without one. If your numbers differ from the file, the station asks for a yes. The default is 2 passes.
   Without ECC memory the station suggests 3. For a rehearsal, pick a key height below 32, which builds a small trial key.
6. Choose the keystore password.
7. Write a new mnemonic on paper. The station then asks for all of it again, one word at a time. The first four letters
   of a word are enough, `<` goes back one word and `s` shows the new mnemonic again. An existing mnemonic can be in any
   BIP-39 word list, you may leave out accents, and it can have a mnemonic passphrase (BIP-39). A new one has none.
8. Insert the KEYSTORE stick, type `ERASE` and choose the USB stick password.
9. Insert the PUBLIC stick. The station shows the free space and the folder it will add. It offers to format the stick
   only if it cannot use it as it is, or if you ask for it.
10. The last screen before the build shows the time and the space on both sticks. Store both passwords now.
11. Wait for the keys. At the end, write down the sha256 of the public bundle. Type `r` to
    [register the keys](#register-the-keys), or store the two sticks apart.

The keystore password and the USB stick password need 12 characters or more each, and they must differ. They
lock the file and the stick and do not change the keys. The mnemonic passphrase does change them.

## What is on the sticks

| Stick | Content |
|---|---|
| KEYSTORE | LUKS2 in one partition. `manifest.json` and `validator_keys/` with every file of [output.md](output.md), the encrypted keystores and the `signing_protection` files among them. Beside them are the checkpoints, their key and the run record |
| PUBLIC | FAT32 or exFAT, no secrets. The station writes only to a folder of its own, `pqkeygen-<network>-<time>/`: `manifest.json`, `validator_keys/` with the caches only, `station-summary.txt`, `SHA256SUMS`, and `pq_registrations/` after a registration. No keystore and no `signing_protection` file |

The station never writes the mnemonic, the BIP-39 passphrase, the USB stick password or the keystore password to a
stick.

All files of a run have the time of its start in their names, also after a power cut.

**The `signing_protection` files are only on the KEYSTORE stick.** Back them up from there, and again after each
registration. After you import a key into a signer, only the signer's own export is a valid copy.

The station never erases a KEYSTORE stick, because it can hold the only list of used leaves, and never the stick that
your files came from. To use an old KEYSTORE stick for something else, format it on another computer.

To import the keys, open the KEYSTORE stick ([below](#register-the-keys)) and give `validator_keys` to your tool.

The station does not read sticks from before this structure (`keys/m_5326_3600_...`). It says so and leaves them as they
are.

## Other menu entries

- Recover rebuilds the keys from your mnemonic onto a new KEYSTORE stick and compares each public key with an earlier
  PUBLIC stick. It takes over the registrations on that stick and marks their leaves as used. **It cannot know any other
  leaf.** If a key signed anything else, copy your latest old `signing_protection` file over the new one before the key
  signs again. Keep the name of the new file: its number is that of the new keystore. For a network that is not built in,
  the PUBLIC stick needs the `network.json` in its top folder.
- Check a key USB verifies every file and the keystore password, loads each key from its caches, and looks for missing
  or extra files. It checks that the leaf of every registration is in the used-leaf file, and compares the PUBLIC stick
  if you want.
- Resume finishes a run that lost power. You type the mnemonic again, also when the station made it. Finished keys are
  kept. The station completes the folder of the run on the PUBLIC stick, or makes it again on another stick.

## Register the keys

Type `r` on the last screen of a run, or pick "register keys" from the menu later, with both sticks. The network must
have a registration contract that the station knows. For Hoodi there is none yet: your keys are fine, and you register
later.

1. From the menu, the station first asks for the stick with `validators.json`, with the KEYSTORE stick still closed.
   Without one it uses the list that you gave at the start of the run.
2. It asks if a key is already in a validator client or signer. If so, it needs that signer's exported used-leaf file
   (EIP-8559) on the same stick. Register first and import after that, then you never need this.
3. For a network from a file, pick the contract that the page of the network names.
4. Compare the contract, the value and the list code. The station shows every validator with its key, 20 on a page. What
   differs from an older list or registration shows as `CHANGED: ...` and needs the word `CHANGE`.
5. Type `yes`. For each key the station writes the used leaf to the KEYSTORE stick first and then signs. A key that has
   signed for this validator before does not sign again.
6. Write down the sha256 of the registration file. It is in `pq_registrations/` in the station's folder on the PUBLIC
   stick, and on the KEYSTORE stick.

If the power goes, start again from the menu. If the PUBLIC stick is full or was pulled out, the station asks for
another one, and nothing has to sign again.

On your online computer, run [`check-registration`](registration.md#output) on the file, then send the calls. After
that, import the keys into your signer.
