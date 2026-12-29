# Offline station

The station is a bootable ISO (Ubuntu 26.04, no network) that starts `pqkeygen station`, a guided keygen. The operator
answers questions and types no commands. This is the recommended way.

## Before you start

- A PC, better with Secure Boot on and with ECC memory. The `nvidia` ISO uses an NVIDIA GPU, and the
  `vulkan` ISO an AMD or Intel GPU, also one inside the processor. The `cpu` ISO builds on the CPU, which is slow: about
  7 h a pass for a full key on 8 threads of an i7-13700 (an estimate). The `vulkan` ISO has started on two small
  graphics chips. For a full key with 2 passes the station estimated 8 h on an AMD laptop (Renoir) and 34 h on an Intel
  N100. No key that such a chip made with the ISO has been compared with one of another machine yet.
- Three USB sticks: one for the ISO, one KEYSTORE stick and one PUBLIC stick. The station erases the KEYSTORE stick. It
  uses a PUBLIC stick with FAT32 or exFAT as it is and leaves your files on it alone. A full key takes about 90 MB on
  each.
- Better a fourth stick for a [backup](#backup) of the KEYSTORE stick. The station erases it too.
- Two USB ports. The ISO stick can come out after the self-check, and a backup needs one port.
- To register the keys: `validators.json` in the top folder of the PUBLIC stick or of another one, made on your online
  computer ([how](registration.md#the-list-of-validators)). Remove validators that have exited before you make the list.
  A `deposit_data-*.json` works too. For a network that is not built in, put its [`network.json`](usage.md#networks)
  beside it.
- Paper for the mnemonic and the hash of the public bundle.
- Two new passwords that you can type on a keyboard with the US English layout. The station has no other one, whatever is
  printed on your keys. The letters y and z and most signs are on other keys on many keyboards. A password that you typed
  with your own layout in mind opens nothing on another computer. Letters and digits that are in the same place on both
  are the safe choice.

NVIDIA's licence does not allow GeForce and Titan cards in data centers ([licensing.md](licensing.md)).

## Build the ISO

`iso/build.sh` takes the output of `container/build.sh` ([building.md](building.md)). It needs Docker, bash and git.

    container/build.sh cpu && iso/build.sh                 # out/iso/pqkeygen-cpu.iso
    container/build.sh cuda && iso/build.sh -v nvidia      # out/iso/pqkeygen-nvidia.iso
    container/build.sh vulkan && iso/build.sh -v vulkan    # out/iso/pqkeygen-vulkan.iso

`iso/test.sh ISO WORKDIR` boots an ISO headless in QEMU, in a container, and makes two trial keys with it.
[release.md](release.md) says how a release is made and checked.

Check the ISO against its `.sha256` file, then [write it to a stick](../README.md#write-the-iso-to-a-usb-stick).

## Run it

Every question says which keys it takes, in small or capital letters. After any other key it asks again. `m` goes back to
the menu at every question before the build or the signature, except at the mnemonic passphrase, which can be an `m`.

1. Boot from the stick. The self-check shows the ISO's sha256, the network, swap, Secure Boot, the GPU, ECC memory and
   RAM. The hash on this screen comes from the ISO itself, and a changed ISO could show any hash. Only the check on
   another computer, before you write the stick, is proof. If the station finds a network interface or swap, it only
   offers to power off. You can now remove the ISO stick, because the system runs from RAM. "Check again" needs it to
   read the hash once more. Without it the station says so and keeps the first hash.
2. Pick "create new keys" (the station makes a mnemonic of 24 English words) or "create keys from my mnemonic".
3. If you have a stick with `validators.json` or `network.json`, insert it and type `y`. The station only reads it.
   Compare the list code with the one that `validators-file` printed.
4. For your own mnemonic, say whether it has made post-quantum keys before. The station then has no default for the
   first index, and refuses an index that an older folder on your sticks shows as used by this mnemonic, by its keys or
   by its registrations. If a signer's exported used-leaf file (EIP-8559) is on the stick with your files, the new keys
   get the leaves it lists. If the station finds a used index only on the PUBLIC stick, the run ends there, and the used
   indices leave it. "Resume" goes on with the others. If none is left, start again with free indices and another
   KEYSTORE stick. For the old keys use recover. If a key is finished on this KEYSTORE stick and in an older run too,
   see [below](#a-key-that-was-made-twice). If the station cannot read an older folder, repair that folder first. Resume
   only then, or if you know that the indices are free.
5. Give the network, the first validator index, the number of validators and the passes. Enter takes the value of
   your file, or Hoodi without one. If your numbers differ from the file, the station asks for a yes. The default is 2
   passes. Without ECC memory the station suggests 3. For a rehearsal, pick a key height below 32, which builds a small
   trial key.
6. Choose the keystore password. [Enter] alone at "Again" shows what you typed, on a screen that you then clear with
   [Enter]. This works for every new password and for the mnemonic passphrase, but not over a serial line, because the
   other end can keep a log.
7. Write a new mnemonic on paper. The station then asks for all of it again, one word at a time. The first four
   letters of a word are enough, and `s` shows the new mnemonic again. An existing mnemonic can be in any BIP-39 word
   list, you may leave out accents, and it can have a mnemonic passphrase (BIP-39). A new one has none. If you go to the
   menu before you have typed all words of a new one, the station forgets it. It asks first. Then destroy the paper.
8. Insert the KEYSTORE stick, type `ERASE` and choose the USB stick password. For a disk that is not a USB stick the
   station wants the name of the disk instead: it can be the one inside the computer.
9. Insert the PUBLIC stick. The station shows the free space and the folder it will add. It offers to format the stick
   only if it cannot use it as it is, or if you ask for it.
10. The last screen before the build shows the time, the space on both sticks and whether you gave a mnemonic
    passphrase. Store both passwords now.
11. Wait for the keys. The screen shows [how far the run is](usage.md#progress). At the end, write down the sha256
    of the public bundle. Type `r` to [register the keys](#register-the-keys), `b` to make a [backup](#backup), or store
    the two sticks apart. The very last screen says what is on each stick and what comes next. If you can register now,
    do that first: it uses a leaf of each key, which an earlier backup does not know.

The keystore password and the USB stick password need 12 characters or more each, and they must differ. They
lock the file and the stick and do not change the keys. The mnemonic passphrase does change them.

## What is on the sticks

| Stick | Content |
|---|---|
| KEYSTORE | LUKS2 in one partition. `manifest.json` and `validator_keys/` with every file of [output.md](output.md), the encrypted keystores and the `signing_protection` files among them. Beside them are the checkpoints, their key and the run record, `run-record.json` |
| Backup | LUKS2 like the KEYSTORE stick, with the label `PQBACKUP`. One folder `backup/` with `manifest.json`, the keystores, the `signing_protection` files, `pq_registrations/` and `run-record.json`. No caches and no checkpoints |
| PUBLIC | FAT32 or exFAT, no secrets. The station writes only to a folder of its own, `pqkeygen-<network>-<time>/`: `manifest.json`, `validator_keys/` with the caches only, `station-summary.txt`, `SHA256SUMS`, and `pq_registrations/` after a registration. No keystore and no `signing_protection` file |

The station never writes the mnemonic, the BIP-39 passphrase, the USB stick password or the keystore password to a
stick.

All files of a run have the time of its start in their names, also after a power cut.

What is known about a key, for example that it is a [second copy](output.md#second-copies), is in `manifest.json` on every
stick. `run-record.json` has what the station needs to resume a run, to register its keys and to keep track of backups.
The station reads no stick of another format version. It says so and changes nothing.

**The `signing_protection` files are only on the KEYSTORE stick and its backups.** Make a [backup](#backup), and update it
after each registration. After you import a key into a signer, only the signer's own export is a valid copy.

The station never erases a KEYSTORE stick or a backup stick, because it can hold the only list of used leaves, and never
the stick that your files came from. It does not erase a PUBLIC stick that has registrations either, and it takes no
stick with a `pqkeygen-` folder for the KEYSTORE stick. To use an old one for something else, format it on another computer. If a stick was
swapped after you confirmed it, the station stops and erases nothing.

### Import the keys

[Register the keys](#register-the-keys) first, if your network has a contract. Then open the KEYSTORE stick on a Linux
computer. Windows and macOS cannot open it. **If they offer to format or initialize it, say no.**

Find the partition of the stick. It has the type `crypto_LUKS` and the label `PQKEYSTORE`, for example `sdb1`:

```sh
lsblk -o NAME,SIZE,TYPE,FSTYPE,LABEL
```

Change `sdXN` in the first line to that name. The second line asks for the USB stick password, and the stick is only read:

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

Give the `validator_keys` folder to your signer. It asks for the keystore password. Take the `signing_protection` files
with the keys, as they are after the last registration. From then on only the signer signs with these keys. Delete the
copy of the folder when the signer has them.

If `mount` fails, the stick was pulled out or lost power while it was in use. Let "check a key USB" on the station open it
once, which completes what was cut, and try again.

## Other menu entries

- Recover rebuilds the keys from your mnemonic onto a new KEYSTORE stick and compares each public key with an earlier
  PUBLIC stick. It takes over the registrations on that stick and marks their leaves as used. It asks for more PUBLIC
  sticks: give it every one that was in when you registered these keys. If a key was in a validator client or signer,
  put that signer's exported used-leaf file (EIP-8559) in the top folder of the PUBLIC stick. With a backup stick
  instead, the station asks for another stick that has the export. One of the other sticks can have it too. **It cannot
  know any other leaf.** If a key signed anything else, copy your latest old `signing_protection` file over the new one
  before the key signs again. Keep the name of the new file: its number is that of the new keystore. For a network that
  is not built in, the PUBLIC stick needs the `network.json` in its top folder. A backup stick works in place of the
  PUBLIC stick, and its used leaves are kept.
- Check a key USB verifies every file and the keystore password, loads each key from its caches, and looks for missing
  or extra files. It checks that the leaf of every registration is in the used-leaf file, and compares the PUBLIC stick
  if you want. It also takes a backup stick, which has no caches: it opens every keystore and checks that its seed gives
  the first half of the public key. If the keystore password opens nothing, it lets you type it again.
- Resume finishes a run that lost power, that you left with `m` after the KEYSTORE stick was ready, or that stopped
  with an error such as a stick that was pulled out. You type the mnemonic again, also when the station made it.
  Finished keys are kept. The station completes the folder of the run on the PUBLIC stick, or makes it again on another
  stick.

The export of a signer can have any file name. The station names the files in the top folder that it does not use, so look
for yours there. It opens no folders other than its own. It reads at most 16 MiB of exports in all, which is enough for
1,000 keys, and names a file that does not fit.

### A key that was made twice

If you resume a run and the PUBLIC stick has another run with the same keys, the station first takes the indices that are
not built yet out of this run. That stays so, whatever you answer and whatever stick you take next. The free indices stay.

For a key that is finished on this KEYSTORE stick and in the other run, only the older copy may sign. The station shows
both dates, for each such key.

- If the other date is earlier, it asks. Type `COPY` if this KEYSTORE stick has the second copy. The station notes that in
  the manifest of the KEYSTORE stick, and nothing signs with that key any more. Do not import it into a signer. Then resume
  with the PUBLIC stick of this run and let it finish: that stick gets the note only then. A PUBLIC stick that you used for
  this run before and do not use again keeps the key without the note, so do not recover from it. After `n` or `m` the key
  stays as it is.
- If the other date is the same or later, if the other run has only a registration of the key, which has no date, or if
  the public key is another one, the key stays as it is too. A date is wrong if the clock of the computer was wrong, so
  find out yourself which stick had the key first. If it is this one, resume with another PUBLIC stick. If it is the
  other one, do not sign with this one.
- If you do not know, use recover and give it every PUBLIC stick, and the export of every signer that had the key. The new
  KEYSTORE stick then knows every leaf that these files list. Destroy the other ones.

A copy of this run's own folder on the stick is no other run. If the other run has the note that its key is the second copy
of the one here, the station asks nothing.

If a note is wrong, recover from the PUBLIC stick of the other run, which has the key without the note. Without that stick,
open `manifest.json` in the run's folder on the PUBLIC stick with a text editor, take the `second_copy_of` field and the
comma before it out of the entry of the key, and recover from that stick. Give recover every other PUBLIC stick and every
export too: it is the only way that the key learns the leaves it has used.

## Backup

Type `b` on the last screen of a run or of a registration, or pick "make a backup" from the menu later. The station reads
the private files of the KEYSTORE stick into memory and closes the stick. Then you can take it out and insert the backup
stick in the same port. The station erases that stick, encrypts it, writes the files and reads every byte back. Enter
alone takes the USB stick password of the KEYSTORE stick. You can make several backups, one after the other. The KEYSTORE
stick keeps a list of them. It gets the entries before the first backup is written, so after an error it can have too many,
but never too few.

**A backup gets old.** Every registration uses a leaf of each key that signs, and a backup from before does not know it.
The station then says how many backups are out of date. Type `b` and then `u` to update them. The station writes the new
content beside the old one and swaps the two in one step, so a power cut leaves one of them complete. It does not update
a backup of another run, or one that knows more than the KEYSTORE stick. The KEYSTORE stick can be out during an update,
so it does not note it, and the station repeats the warning after a later registration.

A backup never signs. "Register keys" and `pqkeygen register` refuse it.

### Restore

Pick "restore a KEYSTORE USB" if the KEYSTORE stick is lost or broken. You need the backup stick, the PUBLIC stick with
the caches of these keys, every other PUBLIC stick that you used to register them, and a new stick. The backup stick comes out before the others go in. No key is built again.

1. Insert the backup stick and type the keystore password.
2. Say whether you imported a post-quantum key into a validator client or signer. BLS keys do not count. If so, the
   station needs that signer's exported used-leaf file (EIP-8559) in the top folder of the PUBLIC stick.
3. If you registered with another PUBLIC stick than the one with the caches, or have a signer's export on another stick,
   insert it when the station asks. The station shows what it found on each stick. You can
   give it several, one after the other.
4. Insert the PUBLIC stick with the caches. The station takes over the registrations on all these sticks that the backup
   does not have, and marks their leaves as used.
5. Insert the new KEYSTORE stick. The station writes it and checks every key. After a power cut, start the restore again
   and give it the same stick. It keeps the used leaves that the first try wrote there. Until the restore is complete,
   that stick does not sign.
6. Destroy the old KEYSTORE stick if it turns up. Two sticks that sign with the same keys can use one leaf twice.

The station cannot see a registration that is only on the lost KEYSTORE stick. That happens if the power went before the
station wrote it to the PUBLIC stick. If that may have happened, make new keys for those validators instead.

Without the PUBLIC stick, use recover with your mnemonic and the backup stick.

## Register the keys

Type `r` on the last screen of a run, or pick "register keys" from the menu later, with both sticks. The network must
have a registration contract that the station knows. For Hoodi there is none yet: your keys are fine, and you register
later.

1. From the menu, the station first asks for the stick with `validators.json`, with the KEYSTORE stick still closed.
   Without one it uses the list that you gave at the start of the run.
2. It asks if you imported any of these post-quantum keys into a validator client or signer. The BLS keys of your
   validators do not count. It does not ask right after a run for which the station made the mnemonic just before. If
   you did, it needs that signer's exported used-leaf file (EIP-8559) on the same stick. Register first and import after
   that, then you never need this. The station takes over what every such file on the stick says about your keys,
   whatever you answer. It names a file that it cannot read.
3. For a network from a file, pick the contract that the page of the network names.
4. Compare the contract, the value and the list code. The station shows every validator with its key, at most 20 on a
   page. What differs from an older list or registration shows as `CHANGED: ...`. The station says how many validators
   changed and wants the word `CHANGE`. It also shows older registrations that are not in your list, because the new
   file has them too.
5. Type `yes`. For each key the station writes the used leaf to the KEYSTORE stick first and then signs. A key that has
   signed for this validator before does not sign again.
6. Write down the sha256 of the registration file. If the file has registrations that are not in your list, the last
   screen gives their indices. Do not send one of them if that validator has got a newer key since. The file is in
   `pq_registrations/` in the station's folder on the PUBLIC stick, and on the KEYSTORE stick.
7. Type `b` to make a [backup](#backup) or to update the ones you have.

If the power goes, start again from the menu. If the PUBLIC stick is full or was pulled out, the station asks for
another one, and nothing has to sign again.

On your online computer, run [`check-registration`](registration.md#output) on the file, then send the calls. After
that, [import the keys](#import-the-keys) into your signer.
