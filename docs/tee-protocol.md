# pqkeygen-tee: the protocol

Status: for Ethereum devnets and testnets, not for mainnet. You cannot use this
yet. No machine image is published. [tee.md](tee.md) is the operator's page.

## Parties

| Party | Has | Can do | Cannot do |
|---|---|---|---|
| Station, offline | mnemonic, account seeds, result key | everything | reach a network |
| Machine, in Google Confidential Space | the account seeds of this run, the result key, its own private key, all in memory | make these keys, or make them wrong | learn the mnemonic, another key or a BLS key |
| Online computer | ticket, sealed file, results | rent, delete, delay | open the sealed file, change a result unnoticed |
| Bucket and PUBLIC stick | the same files | lose or damage them | the same |
| Google, as host | the same files, what its own hardware leaks | stop the machine | read its memory, if TDX and the H100 hold |
| Google, as signer of tokens | the key that signs them | vouch for a false machine, and so get the seeds | get the mnemonic |

## Steps

1. The online computer makes a registry, a bucket and a machine, and gives the
   image of the release to the registry. The machine makes a key
   pair, gets a token for it from Google and stores `ticket.json`. The online
   computer makes every check of step 2 itself. Then it copies the ticket to the
   PUBLIC stick.
2. The station checks the ticket. It derives the account seed of every key
   (ERC-8517, generation 0), makes a random result key, seals both for the machine and writes
   `sealed.json` to the PUBLIC stick. It keeps the same secrets in
   `tee-run.json` on the KEYSTORE stick, under the keystore password.
3. The online computer puts `sealed.json` into the bucket. The machine opens it
   and makes one key after the other. Each goes to the bucket as soon as it is
   finished. The online computer copies them and deletes machine and bucket.
4. The station opens `tee-run.json` with the keystore password, checks each key
   and writes what a normal run writes.

## Files

All are JSON. A reader refuses a file that is too large, a key that is twice in
one object, a key it does not know and another version. Hex is in small letters.

### `ticket.json`, at most 128 KiB

| Field | Content |
|---|---|
| `pqkeygen_tee_ticket` | 1 |
| `token` | the token of Google, a JWT of the type `PKI` |
| `public_key` | the X-Wing public key of the machine, 1,216 bytes |

The **machine id** is SHA-256 of `pqkeygen-tee machine key v1` and the public
key. The token has it as nonce, 64 hex characters. Screens show the first 8.

### `sealed.json`, at most 256 KiB

| Field | Content |
|---|---|
| `pqkeygen_tee_sealed` | 1 |
| `header` | JSON text: `machine` (the machine id) and `job` |
| `encapsulated` | 1,120 bytes |
| `ciphertext` | 32 bytes for the result key, 32 for each seed, 16 for the tag |

HPKE (RFC 9180), base mode: X-Wing (ML-KEM-768 and X25519), HKDF-SHA256,
AES-256-GCM. `info` is `pqkeygen-tee seeds v1`. The associated data is the text
of `header`, byte for byte. The seeds are in the order of the indices.

A `job` has `chain_id`, `b` (16 to 32), `passes` (1 to 5), `time` (the time in
the file names of the run) and `indices`: 1 to 1,000, rising, below 2^31. Chain
id 1 is refused.

### `results/<index>.json`, at most 4 MiB

| Field | Content |
|---|---|
| `pqkeygen_tee_result` | 1 |
| `manifest` | JSON text: a [`manifest.json`](output.md#the-manifest) with this one key |
| `hmac` | HMAC-SHA256 under the result key, of `pqkeygen-tee result v1`, a zero byte and the text of `manifest` |

`results/<index>.nodes` is the `.xmsscache` of ERC-8519 with the nodes of level
13, and `results/<index>.vrf` the `.vrfcache`. Both together have 13 MB for a
full key, and less for a trial key. The manifest has their sizes and SHA-256.
The MAC covers both. The record is written last. A reader refuses a cache of
more than 11 MiB.

### `results/wrong-node.json`, at most 4 KiB

| Field | Content |
|---|---|
| `pqkeygen_tee_wrong_node` | 1 |
| `index` | the key with the wrong node |
| `hmac` | HMAC-SHA256 under the result key, of `pqkeygen-tee wrong node v1`, a zero byte and the index as 4 bytes, big-endian |

It is only there after [a wrong node](#a-wrong-node). The machine or the station writes it. The online tool writes one with
an empty `hmac` if that of the machine did not arrive.

### `status.json`, at most 16 KiB

`phase` (`waiting`, `building`, `finished`, `failed`), `done`, `total`, `now`,
`key_started`, `key_secs`, `error`. For the progress screen only. It has no MAC,
and nothing is decided by it.

### The PUBLIC stick

All files are in the folder `pqkeygen-tee` in the top folder of the stick, under
the names they have in the bucket: `ticket.json`, `sealed.json` and `results/`.
`status.json` is not copied. `hints.json` is only on the stick.

The station moves the two caches of a finished key into the folder of the run
and then deletes the record. When all keys are finished it deletes the folder
`pqkeygen-tee`.

### `hints.json`, at most 64 KiB

Both sides write it. It helps to choose the right question or to copy the right
file. **Anybody can change it, and no check may use it.** A side that does not
find it, or cannot read it, works without it. Each side keeps the fields of the
other one. The file is written under another name first and then renamed.

| Field | Content | Written by |
|---|---|---|
| `pqkeygen_tee_hints` | 1 | both |
| `wait_until` | unix time when the machine stops waiting, or `null`. A machine that waits renews its token. `iat` can be later than its start | online computer, with each ticket |
| `keystore` | `null`, or `uuid`, the LUKS UUID of the KEYSTORE stick of the run, and `made`, the `time` of the job | station, with `sealed.json` |
| `damaged` | indices, rising, whose files the station refused. Empty at the start | station |

For each index in `damaged` the online computer replaces the three files on the
stick with its own copies, then empties the list. An index can also be in the
job of a new `sealed.json`. Then the online computer moves its own old copies of
that key out of the way, and takes the ones of the new machine.

The station deletes the results of every index that it puts into a new
`sealed.json`, and a note about a wrong node of an older run.

### `tee-run.json`, at most 256 KiB

Only on the KEYSTORE stick, inside its encryption.

| Field | Content |
|---|---|
| `pqkeygen_tee_run` | 1 |
| `job` | JSON text of the job, the associated data |
| `salt`, `nonce` | 32 and 12 random bytes |
| `ciphertext` | the plaintext of `sealed.json`, with AES-256-GCM |

The key is scrypt (n = 2^18, r = 8, p = 1) of the keystore password, which is
prepared as for a keystore. The costs are fixed.

The file has the same account seeds that the keystores of the run get on the
same stick, under the same two passwords. So it adds no weaker place, and it
saves the operator from typing 24 words a second time. The station deletes it at
the end.

### Account seeds on a pipe

`pqkeygen generate --account-seeds-file /dev/stdin` reads text:

    pqkeygen account seeds 1
    chain 560048
    7 <64 hex digits>

It writes no keystore and no `signing_protection` file. Those are made on the
station only. It refuses trial keys for chain id 1, and an index for which the
folder has a key of [another height](output.md#trial-keys).

## Checks of a ticket

In this order. The first that fails ends it.

| Check | Value |
|---|---|
| The release has a machine image | else every ticket is refused |
| Certificates in the token | exactly three; the last is the root in this program, byte for byte |
| Chain | RSA with SHA-256, 2,048 bits or more; issuers are authorities; all valid when the token was made |
| Signature of the token | RS256, by the first certificate |
| `iss`, `aud` | Google's issuer; `pqkeygen-tee v1` alone |
| `eat_nonce` | has the machine id |
| `iat` | within 24 hours of the station's clock, either way |
| `dbgstat`, `swname`, `secboot` | `disabled-since-boot`, `CONFIDENTIAL_SPACE`, true |
| `support_attributes` | has `STABLE` |
| `cmd_override`, `env_override`, `args_override` | absent or empty |
| `image_digest` | in `release.json` |
| `hwmodel` | `GCP_INTEL_TDX` |
| `tdx.gcp_attester_tcb_status` | `UpToDate` |
| `nvidia_gpu` | `cc_mode` `ON`, `cc_feature` `SPT`, no claim that this version does not know |
| `gpus` | exactly one: a model of `release.json`, driver and firmware not below its minimum, `ueid` and `l4_serial_number` in hex, with or without `0x` |

`crates/tee/src/release.json` has all values that a release changes.
`crates/tee/src/attest.rs` has all names of claims.

**The root.** Google signs `OIDC` tokens with keys that change without a
schedule: one of two changed between October and December 2026. A station that
is offline for months cannot follow that. The `PKI` type has a chain to
"Confidential Space Root CA", valid until 2034-01-16, SHA-256
`148b293821bb0c6a317f413c8ba475814091cb22d49b9e3c94198db8e8f86c39`. The program
has this certificate. The ticket needs nothing else with it.

**The age.** A token ends after one hour. That is made for services which take
it as a password. Here it says which key a machine has, and the key stays in the
memory of that machine until it stops. Many computers keep local
time, and the station's clock can be wrong by hours. The station takes 24 hours.
The machine itself gives up after 6. With an old ticket the private key is gone,
and nobody can open the seeds. It would help only somebody who took the private key out of a genuine machine, and that attack works within
an hour as well.

The machine puts a new token into `ticket.json` every 50 minutes while it waits,
for the same key.

**The state of TDX.** Google documents `gcp_attester_tcb_status` as the TCB level
of its platform. `UpToDate` means that the version was up to date with Intel's
values [when Google began to install
it](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/reference/token-claims).
It does not say that it is up to date today. Every other value is a refusal, and
so is a missing one.

**The minimums.** Driver 595.58.03 and firmware 96.00.DB.00.02 are the versions
of the real machine of 2026-12-29 in europe-west4-c. NVIDIA names 96.00.D9.00.00
as the oldest for confidential mode. A machine of another zone can have an older
one than ours. Then it is refused until a release takes it.

**Unknown claims.** A claim about the GPU that this version does not know is a
refusal: it could be a failed result.

## Checks of a finished key

The station does all of this for each key before it writes anything:

1. The HMAC. Then the manifest version, path, height, passes and leanVM version
   against the job.
2. Size and SHA-256 of both caches. The version, the level, the range and the
   length have to be those of a key of this height.
3. The CPU recomputes the first, the last and 256 random nodes of the leanXMSS
   cache, and 66 of the leanVRF cache, from the account seed. The leanXMSS cache
   has the nodes of level 13, 524,288 for a full key. If it has 258 or fewer, the
   CPU recomputes all.
4. All nodes fold to the public key and to the VRF root. The second tree
   implementation folds the leanXMSS nodes too. Both caches load as they do for a
   signature and for a proof.
5. 18 authentication paths and 18 VRF proofs.
6. The keystore is written, with the public key and the VRF root that passed. That
   of a trial key has the key height too.

A full key took 14.4 s for all of this and the files, on 8 threads of an i7-13700
and a fast disk. A USB stick takes longer.

What 3 and 5 find in the leanXMSS cache of a full key, calculated:

| Wrong, with the public key made from it | Found in |
|---|---|
| one node at a random place | 0.05% of the keys |
| a piece with 1% of the leaves | 93% of the keys |

[Sampling](checks.md#what-sampling-cannot-do) misses a single wrong node.
Against faults there are the two passes on the machine. Against a changed file
there is the HMAC.

**One index has keys of one height.** The station refuses an index if the PUBLIC
stick has a key of the same mnemonic for it in the folder of another run, at any
height. It looks at both visits. At the first one it also stops if the export of
a signer lists a key of another height. After a lost KEYSTORE stick it makes the
keys of that run only with the height that they had.

### A wrong node

A wrong node in one key ends the run for good, if the machine finds it in a build or the station finds it in a key with
the right HMAC: the card can have given wrong nodes in the other keys too, which the samples missed. The station marks
the KEYSTORE stick, names every key that was made, and no station and no `pqkeygen register` checks, registers or backs
up that stick after that, while `pqkeygen-tee` gives no machine to that run any more.

This is the rule of [a normal run](station.md#resume) with a finished key from a GPU. It is the same for the first key of
a run, and for keys that an earlier machine of the run made. Until the last key is finished, no key leaves the run: the
station and `pqkeygen register` refuse a KEYSTORE stick that still has `tee-run.json`.

**The machine** does not try such a key again. It writes `results/wrong-node.json` and ends. After every other error it
tries the key once more.

**`pqkeygen-tee`** cannot check the HMAC. So a note alone ends nothing and deletes no machine. If the machine is off, keys
are missing and its note or `status.json` says that a key is wrong, the run has ended for the tool. It keeps the note, or
writes one without an HMAC if that of the machine did not arrive. On this computer every stick with the ticket or the
`sealed.json` of that run gets the note and is refused, also later and while another run works. That needs the folder of the
machine in `~/pqkeygen-tee`. Another computer knows nothing of it. A note on the stick that the tool does not know can be
from the station. The tool shows that, and the operator decides.

**The station** looks for a note before it looks at a key. With the right HMAC the note ends the run. With an empty one it
is from `pqkeygen-tee`, and the station offers only `END`, which ends the run. For any other note it asks what the screen of
`pqkeygen-tee` says: `END`, or `GOOD`, which deletes the note and goes on. Without an answer nothing changes, and no key is
finished. Somebody who can write to the stick can write a note with an empty HMAC. If you are sure that `pqkeygen-tee` did
not write it, delete `pqkeygen-tee/results/wrong-node.json` on the stick by hand. Before the station itself calls a node wrong, its CPU computes the node twice more,
and the files in its memory have to have the hashes of the record. Otherwise it is a fault of this computer, and the run
stays. After a wrong node that it finds, it writes a note to the PUBLIC stick too.

A file that is not as the machine wrote it says nothing about the card. It is copied again.

If the machine is gone before it can write a word, nobody knows of the wrong node. The same holds if somebody deletes the
note on the stick and the operator does not read what `pqkeygen-tee` says. The keys that are there passed their own checks
then, as every key does.

The manifest keeps its format. `backend` names the card, and `verification` has
the numbers of the station's own checks. That a key comes from a rented machine
is not in the manifest.

## Threats

| Who | Tries | What stops it |
|---|---|---|
| Online computer, bucket, network | gives the station a machine of its own | the chain to Google's root, the image hash |
| the same | starts another program on the machine | the image hash, [below](#a-changed-image-gets-no-secrets) |
| the same | gives a genuine ticket with its own key | the nonce |
| the same | an old ticket | nobody has its private key any more; 24 hours |
| the same | a genuine machine with a shell or other arguments | `dbgstat`, the override claims |
| the same | reads or changes `sealed.json` | HPKE, the header as associated data |
| the same | puts a false node into a key, to sign with it later | the HMAC |
| the same | swaps two keys, or brings one of another run | index and path in the record; a new result key for each run |
| the same | leaves keys out | the station counts them |
| the same | deletes everything | nothing. It costs the money of the run |
| Somebody with the PUBLIC stick | reads it | it has no readable secret |
| the same, or with the bucket | writes a false note about a wrong key | the HMAC. The station asks, and the machine works on |
| the same | deletes a true note | `pqkeygen-tee` writes it again, if the stick comes there |
| Somebody with the KEYSTORE stick | reads it | LUKS2, then scrypt and AES-256-GCM |
| A later break of X25519 by a quantum computer | opens a saved `sealed.json` | ML-KEM-768 |
| Google's staff, other customers | read the machine | TDX, confidential mode of the H100. **Not stopped:** physical attacks on the memory bus such as TEE.fail |
| Google, as signer | vouches for a false machine | **not stopped** |
| A fault in the image of a release | sends the seeds away | two equal builds, and the hash in the station. **Not stopped** if the source has it |
| A faulty card | a wrong node | two passes, sampling, the fold. One that is found [ends the run](#a-wrong-node) |

## What we chose, and why

**One language, Rust.** The check of the ticket runs on the station, next to the
mnemonic. In Rust it needs no second runtime there, and freed memory is wiped.
One parser serves all three sides. The sealing is compared with Go's
`crypto/hpke` (`crates/tee/tests/vectors`).

**The online tool calls `gcloud`** and has no network code of its own. It gets
the sign-in and proxies from there, and no OAuth client has to be registered. The
operator installs one more program. For the image it calls `curl`: gcloud cannot
give an image to a registry. So nobody needs Docker.

**The image is a file of the release**, and the tool gives it to a registry in
the operator's own project. A public registry would be one more place that has to
be there for years, with an account and a bill of its own. This way one command
does all, and the machine still needs no way into the internet.

**The program on the machine** is a crate of its own, `crates/tee-machine`, which
the station does not link. It talks to Google with `curl`, a program of its own.
So nothing that reads bytes from the network has a secret in its memory.

**Two sticks, two visits.** The PUBLIC stick carries everything. No file on it is
a secret that others can open. The result files become the caches of the PUBLIC
folder by a rename. Nothing is copied twice.

**One menu entry.** The station sees on the stick which step comes next.

**The time that is left.** The machine waits 6 hours. The station takes the end
from `hints.json`, or from `iat` without it, and warns when it has passed. It
does not refuse: the clock can be wrong, and the operator can type the time.

**No question about passes or key height.** 2 passes, full keys. `e` changes
them.

**The seeds die with the machine.** A sealed copy would save a visit if a
machine is lost, but then a key exists that opens seeds later.

### New crates

| Crate | Licence | Why |
|---|---|---|
| `hpke` 0.15 | MIT or Apache-2.0 | HPKE with X-Wing |
| `aes-gcm` 0.11 | Apache-2.0 or MIT | `tee-run.json`; `hpke` needs it too |
| `rsa` 0.10 | MIT or Apache-2.0 | RS256. Public keys only: a release never makes or uses a private one |
| `x509-cert` 0.3 | Apache-2.0 or MIT | reads the three certificates |
| `base64ct` 1 | Apache-2.0 or MIT | strict base64 |

With what they need these are about 45 crates, nearly all of the RustCrypto
project, from which pqkeygen already takes its hashes and AES. `x25519-dalek`
and `curve25519-dalek` are BSD-3-Clause. Together they add 0.8 MB to a program.
None opens a network connection. `cargo deny` checks their licences and the
advisories. Some exist twice in the build: the older crates of pqkeygen use the
generation before.

`ring` with `rustls-webpki` would be fewer crates. `ring` compiles C and
assembly, and `ci/check-metal.sh`, which checks the macOS build on Linux, fails
with it. `webpki` is made for web servers with any chain. Here the chain has
exactly three known places.

The checks of the chain are our own code, on top of these crates.

## Where the parts are

| Part | Where |
|---|---|
| Formats, sealing, `tee-run.json`, ticket check, finish | `crates/tee` |
| Account seeds from a pipe | `pqkeygen generate --account-seeds-file` |
| The program on the machine | `crates/tee-machine`, with the loop in `crates/tee/src/machine.rs` |
| Station menu, entry 9 | `crates/cli/src/station/tee.rs` |
| Online tool | `crates/tee-online` |
| Image | `container/build.sh tee` |

`release.json` names no image yet. Until it does, `pqkeygen-tee` starts nothing, the
station does not show entry 9, and every ticket is refused.
[testing.md](testing.md#keys-from-a-rented-machine) says what the tests do.

A release build has no way to set another root. `Root::test` exists only with
debug assertions, which the release profile does not have.

## The machine at Google

The online tool makes these things. Each has the name `pqkeygen-tee-<run id>`, 10
random hex digits, and a mark with the run id: the label `pqkeygen-tee-run`, or
the description where Google has no labels. The tool deletes only what has the
name and the mark. The disk of the machine and the role have no mark. They are
found by the name.

| Thing | Setting |
|---|---|
| Machine | `a3-highgpu-1g`, TDX, flex-start, no public address, image family `confidential-space`, `--max-run-duration=3d` with `DELETE` |
| Network | one subnet with Private Google Access, no firewall rule |
| Account of the machine | `confidentialcomputing.workloadUser` in the project, `storage.objectUser` for the bucket, `artifactregistry.reader` for the registry |
| Registry | Artifact Registry for Docker in the region of the machine, without the scan for vulnerabilities, which costs money |
| Bucket | closed to the public, no soft delete, files go after 30 days |

The program on the machine finds the bucket in the metadata key
`pqkeygen-tee-bucket`. The machine gets the image from
`<region>-docker.pkg.dev/<project>/pqkeygen-tee-<run id>/pqkeygen-tee@<hash>`.
It reaches that server over Private Google Access, without a public address.

### The way of the image

1. The release has the file `pqkeygen-<version>-tee-image.oci.tar`, an OCI
   archive. The tool takes it from its own folder or from `~/pqkeygen-tee`, or
   downloads it from the release of its own version. A download goes on where it
   stopped.
2. The tool has the hash of the image from `release.json`. It looks for the
   manifest with that hash in the archive, and checks the hash of every file that
   the manifest names. Nothing is made at Google before.
3. It makes the registry, and sends each file with its hash and then the
   manifest, as they are. Google's registry takes a file only as a whole. After a
   lost connection that file begins again, and those that are there stay. The
   image has 41 MB: 30 MB of Debian, 11 MB of our programs and `curl`.
4. It asks the registry for the manifest with the hash, and hashes the answer.
   Then it asks for the machine, by that hash.

The access token of `gcloud` goes to `curl` through a pipe, never in an argument,
and only to the address of the registry. The tool takes a new one for each
request, and keeps `gcloud` from writing it into its log file.

### A changed online tool gets no secrets

The online computer can have a virus, and somebody can change `pqkeygen-tee` or
its installer. The secrets do not depend on them:

- The tool gets files without a readable secret: the ticket, `sealed.json` and
  the results. `sealed.json` opens with a key that is only in the memory of the
  machine.
- The station does not take the tool's word for the machine. It checks the
  signature of Google, the hash of the image and the key in the token itself.
- A genuine machine that somebody else rents has the same program. It gives the
  seeds to nobody, whoever pays for it.
- The tool cannot change a key unnoticed: the results have a MAC, and the tool
  does not have its key.

A changed tool can delete or delay, waste money, and change the files that are
not secret, such as `validators.json`. The station shows a code of that list to
compare. It can also **lie to the operator**. So two rules do not come from a
program: type the mnemonic and the passwords at the station only, and never put
the KEYSTORE stick into the online computer.

### A changed image gets no secrets

Whoever controls the project can put another image into the registry, or start
the machine with one. The secrets do not depend on that:

- The launcher of Confidential Space, and not the program in the image, says
  which image runs. Its hash is the claim `image_digest` in the token that Google
  signs.
- The station compares it with the hash in its own `release.json`. That is in the
  ISO, which the operator checked. Nothing from the project or the online
  computer changes it.
- The token has the hash of the key that the secrets are locked for. A changed
  program can make a key and get a token for it, but that token has the hash of
  the changed image.

So a changed image gives a ticket that the station refuses, and the seeds are
never sealed for it. The checks of the online tool only save time and money.

Before the start the tool asks Google's quota API for the card (`gcloud quotas info describe`), since the list of
`compute regions describe` does not have that quota. If the API does not answer, the tool says so and goes on. Google then
refuses the machine if there is no quota, the tool deletes what it made and shows the page to ask for it.

Google's launcher writes the claims, the arguments and the environment to Cloud
Logging, also with the redirect of the program's output off. No secret may be in
them.

A thing counts as deleted only when a list of Google works and does not have it.
Before the bucket goes, the tool fetches all records again and compares them with
its copy. It also checks the size and SHA-256 of both caches of each key. The
tool cannot check the HMAC. A record belongs to this run if it is the same as in
the bucket of the run, byte for byte.

## The program on the machine

It takes no argument and no variable. In this order it

1. makes a small key from a random seed that nobody uses. This finds a card, a
   driver or a sandbox that does not work before anybody walks to a station,
2. makes its key pair and puts `status.json` and `ticket.json` into the bucket,
3. looks for `sealed.json` every 10 seconds, for 6 hours,
4. makes one key after the other and stores each,
5. ends.

Google's launcher switches the machine off when the program ends, with or without
an error. That is so in the launcher's source, for the production image and
`tee-restart-policy=Never`. If the wait itself hangs, a second thread ends the
program an hour later. A single key gets 3 hours, and Google deletes the machine
after 3 days.

**No network for pqkeygen.** The child that gets a seed runs in a network and a
user namespace of its own, like under `unshare -rn`, and refuses to run if it sees
an interface that is up. Its environment is empty but for the driver's folder. The
seed comes through a pipe.

**No secret outside of memory.** Checkpoints and caches are in `/dev/shm` and are
public. Freed memory is wiped, and there are no core dumps. The access token of
the machine's account is in a file in memory for `curl`, and in no argument. The
image forbids that Google redirects the output.

**The image.** `container/build.sh tee` writes it as an OCI archive with its hash.
The registry has the same hash, because the archive goes there as it is. The hash goes into
`release.json`. The image itself has an empty list there and no time of a commit.
The commit that adds the hash builds the same image.

## Measured on a real machine

On 2026-12-29, with `a3-highgpu-1g` in europe-west4-c and Confidential Space
261200:

- A full key with 2 passes: 12 min 57 s, with a speed that does not depend on
  the batch size.
- From the request to the machine: 52 s and 46 s. From the request to the first
  command in the container: 2 min 37 s.
- A real `PKI` token has the chain and the claims above. This check took it,
  with the audience and the image of the test in place of ours. It refused the
  token of the debug image.
- A token is valid for 1 hour.
