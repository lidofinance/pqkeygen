# Offline station

The station is a bootable ISO that guides you through key generation. It runs Ubuntu 26.04 from RAM, without a network.
You answer questions and type no commands. This is the recommended way to make keys.

- [Before you start](#before-you-start)
- [Write the ISO](#write-the-iso)
- [Run it](#run-it)
- [Register the keys](#register-the-keys)
- [What is on the sticks](#what-is-on-the-sticks), and how to [import the keys](#import-the-keys)
- [Backup](#backup) and [restore](#restore)
- [Resume, check and recover](#other-menu-entries)
- [Build the ISO](#build-the-iso)

## Before you start

You need:

- **A PC** with at least 4 GB of memory. Secure Boot and ECC memory make it safer. [Which ISO](#which-iso) says what
  each ISO runs on.
- **Three USB sticks**: one for the ISO, one KEYSTORE stick and one PUBLIC stick. A full key takes about 13 MB on each
  of the last two. The build needs 180 MB more on the KEYSTORE stick. The station erases the KEYSTORE stick. It uses a
  PUBLIC stick with FAT32 or exFAT as it is, and leaves your files on it alone.
- **A fourth stick for a [backup](#backup)**, if you can. The station erases it.
- **Two free USB ports.** You can remove the ISO stick after the self-check. A backup needs one port.
- **Paper** for the mnemonic and for the hash of the public bundle.
- **Two new passwords** of 12 characters or more, one for the keystores and one for the USB stick. They must differ.

The station has only the US English keyboard layout. On many keyboards, y, z and most signs are on other keys. Use
letters and digits that are in the same place on your keyboard and on a US one. Otherwise the password does not open
anything on another computer.

To register the keys, you also need a list of your validators:

- Remove validators that have exited before you make the list.
- Make a `validators.json` on your online computer ([how](registration.md#the-list-of-validators)). A
  `deposit_data-*.json` works too.
- For a network that is not built in, add its [`network.json`](usage.md#networks).
- Put the files in the top folder of the PUBLIC stick or of another stick.

### Which ISO

| ISO | Builds the keys on | Time for a full key |
|---|---|---|
| `nvidia` | an NVIDIA GPU | RTX 5060 Ti, 2 passes: 28 min 41 s, measured with the command line |
| `vulkan` | an AMD or Intel GPU, also one inside the processor | estimates of the station for 2 passes: 8 h on an AMD laptop (Renoir), 34 h on an Intel N100 |
| `rocm` | an AMD GPU, best an RX 7000 or RX 9000 card, with ROCm or Vulkan | see `vulkan` |
| `sycl` | an Intel Arc card, with SYCL or Vulkan | [tell us](../README.md#feedback) the two times that it shows |
| `cpu` | the CPU | i7-13700, 8 threads: about 7 h a pass (an estimate) |

The `rocm` ISO measures ROCm (`hip`) and Vulkan for some seconds, shows both times and takes the faster one. The `sycl`
ISO does the same with SYCL and Vulkan. If one of the two does not run on your GPU, the station uses the other one. If
neither runs, the CPU builds the keys. On the screen before the build, `o` changes to the other one.

The `sycl` ISO has Intel's driver for Arc A and Arc B cards and for the graphics chips in Intel processors since the 11th
generation. The `rocm` ISO has ROCm code for RX 6000, 7000 and 9000 cards, Vega cards and the graphics chips in
Ryzen processors. Other GPUs use Vulkan.

On every ISO the CPU checks each key before it is written: it computes a random sample of the key's nodes again
([checks](checks.md)).

NVIDIA's licence does not allow GeForce and Titan cards in data centers ([licensing.md](licensing.md)).

## Write the ISO

The [README](../README.md#write-the-iso-to-a-usb-stick) has the commands for Windows, macOS and Linux. Writing erases
the whole stick. Check twice that you picked the right disk.

- Check the hash on your other computer, before you write the stick. The station shows a hash on its first screen too,
  but a changed ISO could show any hash there.
- On Windows, `Select-String` prints the line of your ISO if the hash is right. It prints nothing if the hash is wrong.
- In Rufus, pick the stick and the ISO and press START. If Windows offers to format the stick afterwards, say no.
- If macOS says that it cannot read the disk, click "Ignore".
- On Linux, `umount` may say that nothing is mounted. You can ignore that.

To start from the stick, press the key for the boot menu right after power on. On most computers this is F12, F11, F8 or
Esc.

## Run it

Every question shows the keys that it takes. Small and capital letters both work. After any other key the station asks
again. `m` goes back to the menu at every question before the build or the signature. The one exception is the mnemonic
passphrase, which can be an `m`.

1. **Read the self-check.** It shows the hash of the ISO, the network, swap, Secure Boot, the GPU, ECC memory and RAM.
   If the station finds a network interface or swap, it builds no keys. Pull out USB network adapters and phones, or
   turn off the network card in the firmware settings. Then type `r` to check again. You can now remove the ISO stick.
   "Check again" needs that stick to read the hash once more. Without the stick, the station says this and keeps the
   first hash.
2. **Pick "create new keys" or "create keys from my mnemonic".** The first one makes a mnemonic of 24 English words.
3. **Insert the stick with `validators.json` or `network.json`**, if you have one, and type `y`. The station only reads
   it. Compare the list code with the one that `validators-file` printed.
4. **Say whether your own mnemonic has made post-quantum keys before.** The station skips this question for a new
   mnemonic. See [Keys from a mnemonic that you used before](#keys-from-a-mnemonic-that-you-used-before).
5. **Give the network, the first validator index, the number of validators, the passes and the key height.** Enter takes
   the value of your file, or Hoodi without a file. If your numbers differ from the file, the station asks for a yes.
   The default is 2 passes. Take 3 if the station suggests it: then it sees no ECC memory, or ECC that may protect only
   a part of the memory. For a rehearsal, pick a key height from 16 to 31. This builds a small [trial
   key](output.md#trial-keys), for development networks only. Never use its index again for a full key.
6. **Choose the keystore password.** At "Again", [Enter] alone shows what you typed. Press [Enter] once more to clear
   that screen. This works for every new password and for the mnemonic passphrase. It does not work over a serial line,
   where the other end can keep a log.
7. **Write down a new mnemonic, or type your own.**
   - New: write it on paper. The station then asks for all of it, one word at a time. The first four letters of a word
     are enough, and `s` shows the mnemonic again. A new mnemonic has no passphrase. If you go to the menu before you
     have typed all words, the station forgets the mnemonic. It asks you first. Then destroy the paper.
   - Your own: it can be in any BIP-39 word list, and you may leave out accents. It can have a mnemonic passphrase
     (BIP-39).
8. **Insert the PUBLIC stick, if you typed your own mnemonic.** The station only reads it now. It looks for folders of
   earlier runs with the same indices before it erases anything.
9. **Insert the KEYSTORE stick**, type `ERASE` and choose the USB stick password. If the disk is not a USB stick, the
   station asks for the name of the disk. Be careful: it can be the disk inside the computer.
10. **Choose the PUBLIC stick.** The station shows the free space and the folder that it will add. It offers to
    format the stick only if it cannot use it as it is, or if you ask for it.
11. **Check the last screen before the build.** It shows the time, the space on both sticks and whether you gave a
    mnemonic passphrase. Store both passwords now.
12. **Wait for the keys.** The screen shows [how far the run is](usage.md#progress). At the end, write down the sha256
    of the public bundle.
13. **Register, then back up.** Type `r` to [register the keys](#register-the-keys) if you can do it now. Registration
    uses a leaf of each key, and an earlier backup does not know that leaf. Type `b` to make a [backup](#backup). Then
    store the sticks apart. The last screen says what is on each stick and what to do next.

The keystore password and the USB stick password lock the files and the stick. They do not change the keys. The mnemonic
passphrase does change the keys.

### Keys from a mnemonic that you used before

Type a first index above every index that you have used. The station has no default here.

The station looks at the older folders on your sticks. It refuses an index that this mnemonic has already used for a key
or a registration. If a signer's exported used-leaf file (EIP-8559) is on the stick with your files, the new keys get
the leaves that it lists. If the file lists an index with [another key height](output.md#trial-keys), the station stops.

If a used index shows only when you insert the PUBLIC stick, the run ends there. The station removes the used indices
from the run.

- To make the others, pick "resume".
- If none is left, start again with free indices and another KEYSTORE stick.
- For the old keys, use the KEYSTORE stick that had them first. Only if it is lost, use [recover](#recover).
- If a key is finished on this KEYSTORE stick and in an older run too, see [A key that was made
  twice](#a-key-that-was-made-twice).

If the station cannot read an older folder, or if a folder has files of this version and of an older one, repair that
folder first. If its `manifest.json` is missing or damaged, copy it from the KEYSTORE stick of that run. If an older
version of pqkeygen made the folder, move the folder to another computer. Resume only then, or if you know that the
indices are free.

### Sticks of an older version

The same mnemonic gives other keys than with 0.1.0-alpha.5 and older
([why](output.md#keys-from-010-alpha5-and-older)). An index that you used with such a version is free in this one.

- **PUBLIC stick:** you can use it. The old folders stay as they are.
- **KEYSTORE stick and backup stick:** this version does not open their runs. Keep them.
- **To check, register, restore or recover old keys,** use the ISO that made them.

## Register the keys

The network must have a registration contract that the station knows. Hoodi has none yet. Your keys are fine without it.
Register them later.

Register before you import the keys into a signer.

Type `r` on the last screen of a run, or pick "register keys" from the menu later. You need both sticks.

1. From the menu, the station first asks for the stick with `validators.json`. The KEYSTORE stick is still closed at
   that point. Without such a stick it uses the list from the start of the run.
2. The station asks if you imported any of these post-quantum keys into a validator client or signer. The BLS keys of
   your validators do not count. If you did, put that signer's exported used-leaf file (EIP-8559) on the same stick. The
   station does not ask this right after a run with a new mnemonic. It uses every such file on the stick, whatever you
   answer. It names a file that it cannot read.
3. For a network from a file, pick the contract that the page of the network names.
4. Compare the contract, the value and the list code. The station shows every validator with its key, at most 20 on a
   page. A difference to an older list or registration shows as `CHANGED: ...`. The station then says how many
   validators changed and asks for the word `CHANGE`. It also shows older registrations that are not in your list. The
   new file has them too.
5. Type `yes`. For each key, the station first writes the used leaf to the KEYSTORE stick and then signs. A key that has
   signed for this validator before does not sign again.
6. Write down the sha256 of the registration file. The file is in `pq_registrations/` in the station's folder on the
   PUBLIC stick, and on the KEYSTORE stick. If it has registrations that are not in your list, the last screen gives
   their indices. Do not send one of them if that validator has got a newer key since.
7. Type `b` to make a [backup](#backup) or to update the ones you have.

If the power goes, start again from the menu. If the PUBLIC stick is full or was pulled out, the station asks for
another one. Nothing has to sign again.

On your online computer, run [`check-registration`](registration.md#output) on the file. Then send the calls. After
that, [import the keys](#import-the-keys) into your signer.

## What is on the sticks

| Stick | Format | Content |
|---|---|---|
| KEYSTORE | LUKS2 in one partition, label `PQKEYSTORE` | `manifest.json` and `validator_keys/` with every file of [output.md](output.md), with the encrypted keystores and the `signing_protection` files. The checkpoints, their key and the run record, `run-record.json` |
| Backup | LUKS2, label `PQBACKUP` | One folder `backup/` with `manifest.json`, the keystores, the `signing_protection` files, `pq_registrations/` and `run-record.json`. No caches and no checkpoints |
| PUBLIC | FAT32 or exFAT, no secrets | One folder for each run, `pqkeygen-<network>-<time>/`, with `manifest.json`, `validator_keys/` with the caches only, `station-summary.txt`, `SHA256SUMS`, and `pq_registrations/` after a registration. No keystore and no `signing_protection` file |

- The station never writes the mnemonic, the BIP-39 passphrase, the USB stick password or the keystore password to a
  stick.
- **The `signing_protection` files are only on the KEYSTORE stick and its backups.** Make a [backup](#backup), and
  update it after each registration.
- All files of a run have the time of its start in their names, also after a power cut.
- `manifest.json` is on every stick. It has what is known about a key, for example that it is a [second
  copy](output.md#second-copies).
- `run-record.json` has what the station needs to resume a run, to register its keys and to keep track of backups.
- The station does not read a stick of another format version. It says so and changes nothing.

### What the station erases

The station never erases:

- a KEYSTORE stick or a backup stick. It can hold the only list of used leaves.
- the stick that your files came from.
- a PUBLIC stick that has registrations.

It does not take a stick with a `pqkeygen-` folder as the KEYSTORE stick. To use an old stick for something else, format
it on another computer. If a stick was swapped after you confirmed it, the station stops and erases nothing.

### Import the keys

[Register the keys](#register-the-keys) first, if your network has a contract. Then open the KEYSTORE stick on a Linux
computer. Windows and macOS cannot open it. **If they offer to format or initialize it, say no.**

Find the partition with the type `crypto_LUKS` and the label `PQKEYSTORE`, for example `sdb1`:

```sh
lsblk -o NAME,SIZE,TYPE,FSTYPE,LABEL
```

Change `sdXN` in the first line to that name. The second line asks for the USB stick password. These commands only read
the stick:

```sh
PART=sdXN
sudo cryptsetup open --readonly /dev/$PART pqkeystore
sudo mkdir -p /mnt/pqkeystore
sudo mount -o ro /dev/mapper/pqkeystore /mnt/pqkeystore
sudo cp -r /mnt/pqkeystore/validator_keys .
sudo chown -R "$(id -u)" validator_keys
sudo umount /mnt/pqkeystore
sudo cryptsetup close pqkeystore
```

Give the `validator_keys` folder to your signer. The signer asks for the keystore password. Take the
`signing_protection` files with the keys, as they are after the last registration. Delete the copy of the folder when
the signer has the keys.

From then on, only the signer signs with these keys. Only the signer's own export is a valid copy of the used leaves.

If `mount` fails, the stick was pulled out or lost power while it was in use. Open it once with menu entry 4, "check", on the
station. This completes what was cut. Then try again.

## Backup

Type `b` on the last screen of a run or of a registration, or pick "make a backup" from the menu later.

1. The station reads the private files of the KEYSTORE stick into memory and closes the stick.
2. Take the KEYSTORE stick out. You can insert the backup stick in the same port.
3. Choose a password for the backup stick. Enter alone takes the USB stick password of the KEYSTORE stick.
4. The station erases the backup stick, encrypts it, writes the files and reads every byte back.

You can make several backups, one after the other. The KEYSTORE stick keeps a list of them. It gets the entries before
the station writes the first backup. After an error the list can have too many entries, but never too few.

A backup never signs. "Register keys" and `pqkeygen register` refuse it.

### Update a backup

**A backup gets old.** Every registration uses a leaf of each key that signs, and a backup from before does not know it.
The station then says how many backups are out of date. Type `b` and then `u` to update them.

- The station writes the new content beside the old one and swaps the two in one step. After a power cut, one of them is
  complete.
- It does not update a backup of another run, or a backup that knows more than the KEYSTORE stick.
- The KEYSTORE stick can be out during an update and does not get a note about it. The station repeats the warning after
  a later registration.

### Restore

Pick "restore a lost KEYSTORE stick" if the KEYSTORE stick is lost or broken. The station builds no key again. You need:

- the backup stick,
- the PUBLIC stick with the caches of these keys,
- every other PUBLIC stick that you used to register them,
- a new stick.

Without the PUBLIC stick, use [recover](#recover) with your mnemonic and the backup stick.

1. Insert the backup stick and type the keystore password. The backup stick comes out before the others go in.
2. Say whether you imported a post-quantum key into a validator client or signer. BLS keys do not count. If you did, the
   station needs that signer's exported used-leaf file (EIP-8559) in the top folder of the PUBLIC stick.
3. If you registered with another PUBLIC stick, or have a signer's export on another stick, insert it when the station
   asks. You can give it several, one after the other. The station shows what it found on each.
4. Insert the PUBLIC stick with the caches. The station takes over the registrations on all these sticks that the backup
   does not have. It marks their leaves as used.
5. Insert the new KEYSTORE stick. The station writes it and checks every key. After a power cut, start the restore again
   with the same stick. The station keeps the used leaves that the first try wrote there. The stick does not sign until
   the restore is complete.
6. Destroy the old KEYSTORE stick if it turns up. Two sticks that sign with the same keys can use one leaf twice.

**The station cannot see a registration that is only on the lost KEYSTORE stick.** This happens if the power went before
the station wrote the registration to the PUBLIC stick. If that may have happened, make new keys for those validators
instead.

## Other menu entries

### Resume

Resume finishes a run that lost power, that you left with `m` after the KEYSTORE stick was ready, or that stopped with
an error, for example a stick that was pulled out.

Type the mnemonic again, also if the station made it. The station keeps the finished keys. It completes the folder of
the run on the PUBLIC stick, or makes it again on another stick.

If a build on the `rocm` or `sycl` ISO says `no part finished for 10 minutes`, turn the computer off. Start it again,
resume the run, and press `o` on the screen before the build. The other backend goes on with what is built. You can also
resume the run with the `vulkan` ISO.

If the GPU stops with an error, the station leaves that backend out until the computer starts again. Resume goes on with
the next one, and in the end with the CPU.

**If a node of a key is wrong**, the CPU's check fails and the run stops. The check takes a sample of each key. Finished
keys of the run can be wrong too, and those that the same GPU built in other runs.

- If a GPU built a finished key of the run, or a part of it, the run ends for good. The same happens if the station is not
  sure. Resume, registration and backup refuse the run on every computer. Do not use its keys. Start a new run with
  another KEYSTORE stick and another PUBLIC stick, or format both on another computer first. You can use the same mnemonic.
- If not, resume builds the key again from the start. The station leaves every GPU backend out that built a part of the
  key, until the computer starts again.

The same rule holds if the speed test before a resume finds a wrong node. A run of a rented machine ends after every
[wrong node](tee-protocol.md#a-wrong-node).

A power cut can damage the file system of the PUBLIC stick. If the station cannot write to that stick, take another one,
or repair this one on another computer. The keys are safe on the KEYSTORE stick.

### Check a stick

This checks a KEYSTORE stick:

- every file and the keystore password,
- that each key loads from its caches,
- missing and extra files,
- that the leaf of every registration is in the used-leaf file,
- the PUBLIC stick against it, if you want.

It also takes a backup stick, which has no caches. It opens every keystore there and checks that the seed gives the
first half of the public key.

If the keystore password opens nothing, you can type it again.

### Recover

Recover rebuilds the keys from your mnemonic onto a new KEYSTORE stick. It compares each public key with an earlier
PUBLIC stick or a backup stick. It takes over the registrations on that stick and marks their leaves as used. From a
backup stick it also keeps the used leaves.

- Give it every PUBLIC stick that was in when you registered these keys. The station asks for more sticks.
- If a key was in a validator client or signer, put that signer's exported used-leaf file (EIP-8559) in the top folder
  of the PUBLIC stick or of one of the other sticks. If you start with a backup stick, the station asks for another
  stick with the export.
- For a network that is not built in, put its `network.json` in the top folder of the PUBLIC stick.

**Recover cannot know any other leaf.** If a key signed anything else, copy your latest old `signing_protection` file
over the new one before the key signs again. Keep the name of the new file. Its number is that of the new keystore.

### Keys from a rented machine

The menu does not have this entry yet. No machine image is published.

Entry 9 is for operators without a graphics card. [tee.md](tee.md) describes both visits to the station. The secrets of
the run stay on the KEYSTORE stick, in `tee-run.json`, until every key is finished. Until then, "resume" and "make a
backup" refuse this stick.

### The export of a signer

The export can have any file name. Put it in the top folder of the stick. The station opens no folders other than its
own. It names the files in the top folder that it does not use. Look for your export there.

The station reads at most 16 MiB of exports in all. This is enough for 1,000 keys. It names a file that does not fit.

### A key that was made twice

If you resume a run and the PUBLIC stick has another run with the same keys, the station first takes the indices that
are not built yet out of this run. They stay out, whatever you answer and whatever stick you take next. The free indices
stay in the run.

A key can also be finished on this KEYSTORE stick and in the other run. Then only the older copy may sign. The station
shows both dates for each such key. It also shows which other copies have a registration.

**The other date is earlier.** The station asks. Type `COPY` if this KEYSTORE stick has the second copy. The station
notes that in the manifest of the KEYSTORE stick, and nothing signs with that key any more. Do not import it into a
signer. Then resume with the PUBLIC stick of this run and let the run finish. That stick gets the note only then. An
earlier PUBLIC stick of this run that you do not use again keeps the key without the note. Do not recover from it. Sign
with the KEYSTORE stick that had the key first. If it is lost, or if the second copy has registered or signed, use
recover: the first stick does not know the leaves that the second copy used. Do it as below, under "You do not know
which one was first". After `n` or `m` the key stays as it is.

**The other date is the same or later.** The key stays as it is. The same happens if the other run has only a
registration of the key, which has no date, or if the public key is another one. A date is wrong if the clock of the
computer was wrong. Find out yourself which stick had the key first. If it is the other one, do not sign with this one.
If this one has registered or signed, use recover in the same way.

**This KEYSTORE stick had the key first.** Go on with it only if the other copy never registered or signed. This stick
does not know the leaves that the other copy used.

1. Take the other KEYSTORE stick. First check that it has no other keys. Then destroy it.
2. Resume with another PUBLIC stick. A run of a rented machine needs its own PUBLIC stick: move the folder of each other
   run from it to another stick, on another computer. Then pick 9 again.

If the other copy has registered or signed, or you do not know, use recover as below.

**You do not know which one was first.** Use recover. Give it every PUBLIC stick and the export of every signer that had
the key. The new KEYSTORE stick then knows every leaf that these files list. Take each other KEYSTORE
stick. First check that it has no other keys. Then destroy it.

**The other KEYSTORE stick has other keys too.** Keep it, and never register or import the double key from it. The
station can note that with 5 and `COPY` only while the run on that stick is not finished.

The station asks nothing if the folder on the stick is a copy of this run's own folder, or if the other run has the note
that its key is the second copy of the one here.

#### If a note is wrong

Recover from the PUBLIC stick of the other run. It has the key without the note.

Without that stick, edit the note out:

1. Open `manifest.json` in the run's folder on the PUBLIC stick with a text editor.
2. In the entry of the key, delete the `second_copy_of` field and the comma before it.
3. Recover from that stick.

In both cases, give recover every other PUBLIC stick and every export too. The key learns the leaves that it has used
only from them.

## Build the ISO

You need Docker, bash and git. `iso/build.sh` takes the output of `container/build.sh` ([building.md](building.md)).

    container/build.sh cpu && iso/build.sh                 # out/iso/pqkeygen-cpu.iso
    container/build.sh cuda && iso/build.sh -v nvidia      # out/iso/pqkeygen-nvidia.iso
    container/build.sh vulkan && iso/build.sh -v vulkan    # out/iso/pqkeygen-vulkan.iso
    container/build.sh rocm && iso/build.sh -v rocm        # out/iso/pqkeygen-rocm.iso
    container/build.sh sycl && iso/build.sh -v sycl        # out/iso/pqkeygen-sycl.iso

Check the ISO against its `.sha256` file. Then [write it to a stick](#write-the-iso).

`iso/test.sh ISO WORKDIR` boots an ISO without a screen in QEMU, in a container, and makes two trial keys with it.
[release.md](release.md) says how a release is made and checked.
