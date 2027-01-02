# Keys from a rented machine

Status: for Ethereum devnets and testnets, not for mainnet. **You cannot use
this yet. No machine image is published.** Until then `pqkeygen-tee` starts
nothing, and the station does not show entry 9.

For operators without a graphics card. `pqkeygen-tee` rents one machine with a
locked NVIDIA H100 in your own Google project. That machine makes the keys. Your
mnemonic stays on your [offline station](station.md). The machine gets one
secret for each key. The station checks the machine first.

If you have an NVIDIA card, use the station alone. It needs no trust in a cloud.

## Install

On the online computer, with the version of your station in place of `VERSION`:

    curl -fsSL https://github.com/lidofinance/pqkeygen/releases/download/vVERSION/install.sh | sh
    pqkeygen-tee

This is for Linux and for WSL in [Windows](#windows). It installs only
`pqkeygen-tee`, into `~/.local/bin`, without `sudo`. The script has the SHA-256
of the program and stops if the download has another one. `| sh -s -- --dir
FOLDER` takes another folder. The same line with a newer version updates it.

If you want to read the script first:

    curl -fsSLO https://github.com/lidofinance/pqkeygen/releases/download/vVERSION/install.sh
    less install.sh
    sh install.sh

There is no program for macOS in the release yet. Build it there with
[Rust](https://rustup.rs): `cargo build --release --locked -p
pqkeygen-tee-online`. Then copy `target/release/pqkeygen-tee` into your `PATH`.

**Never install the offline station like this.** For the station always take the
ISO, and [check its hash](station.md#write-the-iso).

## What you need

- The offline station and paper, as for a normal run.
- An empty USB stick, the KEYSTORE stick. The station erases it.
- A second USB stick, the PUBLIC stick. Nobody erases it. It needs 13 MB for
  each key, 2 GB for 150 keys.
- `validators.json` on the PUBLIC stick, if you have the
  [list](station.md#register-the-keys) already.
- A computer with Linux, macOS or [Windows](#windows),
  [`pqkeygen-tee`](#install), `curl` and Google's
  [`gcloud`](https://cloud.google.com/sdk/docs/install). It needs the same free
  space as the PUBLIC stick, and 100 MB more for the image of the machine.
- `pqkeygen-tee` and the station from the same release.
- A Google project with billing and a quota for one H100. A new project has no
  quota. You ask for it once. Google can take days to answer.
- [The rights](#your-rights-in-the-project) in that project. Its owner has them.

You need not prepare any of this at Google. `pqkeygen-tee` looks first, and
shows what is missing and what to type or click. It asks before it switches on a
Google service. Nothing costs money before you press Enter at `start the
machine`.

## What you do

| | Where | You do | Then |
|---|---|---|---|
| 1 | online | Put in the PUBLIC stick. Type `pqkeygen-tee`. Press Enter | The machine starts. Its ticket is on the stick |
| 2 | station | Pick 9. Put in the PUBLIC stick. Make or type the mnemonic, choose two passwords, put in the KEYSTORE stick | The secrets are on the PUBLIC stick, locked for this machine |
| 3 | online | Put in the PUBLIC stick | The machine makes the keys. They are saved on the computer and on the stick. The machine is deleted |
| 4 | station | Pick 9. Put in both sticks. Type both passwords | The station checks every key and writes the key files |

After step 4 [register](station.md#register-the-keys) the keys, then [back
up](station.md#backup) and check.

You have 6 hours between step 1 and step 3. Then the machine switches itself
off.

You can close the window and the online computer after step 1 and during step 3.
Type `pqkeygen-tee` to come back to the run. While you wait in Google's queue,
keep the window open.

`c` closes the window. `d` deletes the machine. Closing the window never deletes
anything.

[tee-screens.txt](tee-screens.txt) has every screen.

## Windows

`pqkeygen-tee` runs in WSL, the Linux inside Windows. Only these steps differ.

1. Install WSL. In PowerShell as administrator: `wsl --install`. Then start the
   computer again and open Ubuntu.
2. Do the rest in that window, also [the install](#install). Install `gcloud`
   there with Google's steps for Linux, not in Windows. Sign in with `gcloud
   auth login --no-launch-browser`. Open its link in your browser in Windows,
   and copy the code back.
3. Format the PUBLIC stick in Windows as exFAT, if it is not FAT32 or exFAT.
4. Type `pqkeygen-tee`. WSL does not see a stick that you put in later. The tool
   then shows the command, for the drive `E:` this one:

       sudo mkdir -p /mnt/e; sudo mount -t drvfs E: /mnt/e

5. Before you pull the stick out, type `sudo umount /mnt/e`. Then right-click
   the drive in Windows and click Eject.

If the tool does not find the stick, mount it and start the tool with its
folder: `pqkeygen-tee --stick /mnt/e`.

If Windows asks to format the KEYSTORE stick, say no. That stick belongs to the
station only.

## Time

Before the machine starts, `pqkeygen-tee` downloads the image of its program and
sends it to your project. It has 41 MB. That is about 40 seconds with an upload
of 10 Mbit/s, calculated. Nobody has measured it yet. The machine does not run
yet then. The next run has the image on your computer already.

One full key took 13 minutes on Google's H100, measured on 2026-12-29. The times
below are calculated from that.

| Keys | Time |
|---|---|
| 10 | 3 h |
| 50 | 12 h |
| 150 | 34 h |

Each has an hour for the start and your way to the station. In the test Google
had a machine in under a minute, twice. On another day you can wait in a queue.

The machine costs money while it runs, also while it waits for you. It deletes
itself after 3 days at the latest. One machine makes at most 300 keys.

## What it makes in your project

A network with one subnet, an account for the machine, a registry with the image
of its program, a storage bucket and the machine. All have the name `pqkeygen-tee-` and the random number of the run. At
the end `pqkeygen-tee` deletes them and asks Google whether they are gone. It
deletes nothing else in your project.

If Google does not confirm a deletion, the screen says so. `pqkeygen-tee` tries
again until Google confirms it.

The Google services that you switch on for it stay on. Google keeps log lines
with the names of the run for up to 400 days. They have no secret.

### Your rights in the project

The owner of a project can do all of this. Another account needs these roles:

| Role | For |
|---|---|
| Service Usage Admin (`roles/serviceusage.serviceUsageAdmin`) | to switch on the services |
| Compute Admin (`roles/compute.admin`) | network and machine |
| Service Account Admin (`roles/iam.serviceAccountAdmin`) | the account of the machine |
| Service Account User (`roles/iam.serviceAccountUser`) | to start the machine with it |
| Project IAM Admin (`roles/resourcemanager.projectIamAdmin`) | the one right of that account in the project |
| Storage Admin (`roles/storage.admin`) | the bucket |
| Artifact Registry Administrator (`roles/artifactregistry.admin`) | the registry with the image |

The services are `compute`, `confidentialcomputing`, `iam`,
`cloudresourcemanager`, `storage` and `artifactregistry`, each with
`.googleapis.com` behind it.

## If something goes wrong

- **The image is not the one of this release.** Nothing was rented. Get
  `pqkeygen-tee` from the release again.
- **The machine is not genuine.** It got nothing. Report the text on the screen.
- **Google stops the machine.** The finished keys are safe. Start a new machine
  for the others. Take both sticks to the station. You need both passwords.
- **You lose the PUBLIC stick.** Nobody else can open the secrets on it. Put in
  another stick and press `s`. The online computer has a copy of the finished
  keys.
- **You lose the KEYSTORE stick before step 4.** Start again with your mnemonic
  and another stick. If you find the old stick later, destroy it.
- **The station finds a damaged key.** Put the PUBLIC stick into the online
  computer and type `pqkeygen-tee`. It copies the key again.

- **A key is wrong.** The run has ended, and you cannot use any of its keys, also those that the station called good.
  The screen names them. Take both sticks to the station and pick 9, so that it
  ends the run too. Then start a new run with other sticks, or format both on another computer first. You can use the same
  mnemonic.

## Who you trust

Google, Intel and NVIDIA, for the time of the run. If their protection fails
while the machine works, somebody can get the secrets of these keys. They do not
get your mnemonic, your other keys or your BLS keys. See the [list of
threats](tee-protocol.md#threats).
