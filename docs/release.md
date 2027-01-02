# Releases

A release is a signed tag `v<version>` on `main`. `.github/workflows/release.yml` builds it and makes a draft. A person
publishes the draft. Every release is for Ethereum devnets and testnets, not for mainnet.

## Make a release

1. Set `version` in the root `Cargo.toml` and run `cargo check` to update `Cargo.lock`. If `pqkeygen-tee` rents machines in
   this release, run `container/build.sh tee` after that and put the digest that it prints into `image_digests` of
   `crates/tee/src/release.json`. It has to be the only one. Merge that to `main`.
2. Run the conformance suite on each GPU backend ([testing.md](testing.md)). CI has no GPU.
3. Rehearse: Actions, release, "Run workflow" on `main`. It builds and compares everything and makes no draft.
4. Tag the commit on `main` and push the tag:

       git tag -s v0.1.0 -m "pqkeygen 0.1.0"
       git push origin v0.1.0

5. Wait for the draft under Releases. You can [compare it with your own build](#compare-with-your-own-build).
6. Add the changes to the notes, keep the status line at the top, and publish.

If a job fails, there is no draft. Fix the problem on `main` and tag a new version. Do not move a tag. If the `draft`
job says that it could not delete a partial draft, delete it by hand.

## What the workflow does

| Job | What it does |
|---|---|
| `plan` | `release/check-tag.sh`: the tag is `v` plus the version in `Cargo.toml`, annotated, with a signature GitHub has verified, on a commit of `main` |
| `binary` | each of the five variants twice, in lanes a and b: `container/build.sh --notices`, `release/package.sh binary` |
| `iso` | each ISO twice, from its lane's binary: `iso/build.sh`, `release/package.sh iso`; lane a boots it (`iso/test.sh`) |
| `tee-image` | the image of the rented machine twice: `container/build.sh --notices tee`, `release/package.sh tee-image`. No file as long as `crates/tee/src/release.json` names no image |
| `tee-online` | `pqkeygen-tee` for the online computer twice, and `install.sh`: `container/build.sh tee-online`, `release/package.sh tee-online` |
| `compare` | `release/compare.sh`: every file of the two lanes has the same hash, or the release stops; writes `SHA256SUMS` |
| `attest` | GitHub's build provenance for every file in `SHA256SUMS` |
| `draft` | `release/draft.sh`: checks the tag and the hashes again, then makes the draft |

## Compare with your own build

The two lanes run on separate machines, but both are GitHub's. To compare with a build of your own, use a clean checkout
of the tag:

    container/build.sh --notices all
    for v in cpu cuda rocm sycl vulkan; do release/package.sh binary $v out/$v dist; done
    iso/build.sh -v cpu && release/package.sh iso cpu out/iso dist
    iso/build.sh -v nvidia && release/package.sh iso nvidia out/iso dist
    iso/build.sh -v vulkan && release/package.sh iso vulkan out/iso dist
    iso/build.sh -v rocm && release/package.sh iso rocm out/iso dist
    iso/build.sh -v sycl && release/package.sh iso sycl out/iso dist
    container/build.sh --notices tee && release/package.sh tee-image cuda out/tee dist
    container/build.sh tee-online && release/package.sh tee-online all out/tee-online dist   # ATTESTED=no, see below
    release/compare.sh dist DOWNLOADED sums      # DOWNLOADED: the draft's files without SHA256SUMS

If the notes of the release say that it has no build attestation, put `ATTESTED=no` before `release/package.sh
tee-online`. `install.sh` has that answer in it.

## What an admin sets up

- A tag ruleset for `v*`: only maintainers create such tags, and nobody updates or deletes them. The workflow accepts
  any signature that GitHub has verified. This rule decides who can release.
- Artifact attestations need no setting in a public repo. In a private repo they need GitHub Enterprise Cloud. If the
  `attest` job fails for that reason, set the repository variable `ATTESTATIONS` to `off`. The release notes then say
  that there is none.

## Not in a release

- Container images in a registry. They would need one (GHCR) and `packages: write`. The image of the rented machine is a
  file of the release. `pqkeygen-tee` gives it to a registry in the operator's own project.
- macOS, also for `pqkeygen-tee`. It needs a macOS job, two builds that match, and an Apple Developer account to sign and notarize.
