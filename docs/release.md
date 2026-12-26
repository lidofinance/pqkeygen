# Releases

A release is a signed tag `v<version>` on `main`. `.github/workflows/release.yml` builds it and makes a draft; a human
publishes the draft. Nothing here changes the status of the project: for Ethereum devnets and testnets, not for
mainnet, with no audit and none planned.

## Make a release

1. Set `version` in the root `Cargo.toml`, run `cargo check` so `Cargo.lock` follows, and merge that to `main`.
2. Run the conformance suite on each GPU backend (README, Tests). CI has no GPU.
3. Rehearse: Actions, release, "Run workflow" on `main`. It builds and compares everything and makes no draft.
4. Tag the commit on `main` and push the tag:

       git tag -s v0.1.0 -m "pqkeygen 0.1.0"
       git push origin v0.1.0

5. Wait for the draft under Releases. To check a file against a build of your own, see below.
6. Add the changes to the notes, keep the status line at the top, and publish.

If a job fails, no draft exists. If the `draft` job says that it could not delete a partial draft, delete it by hand. Fix it on `main` and tag a new version. Do not move a tag.

## What the workflow does

| Job | What it does |
|---|---|
| `plan` | `release/check-tag.sh`: the tag is `v` plus the version in `Cargo.toml`, annotated, with a signature GitHub has verified, on a commit of `main`. `ci/iso-variants.sh`: the `nvidia` ISO only in a private repo |
| `binary` | each of the five variants twice, in lanes a and b: `container/build.sh --notices`, `release/package.sh binary` |
| `iso` | each ISO twice, from its lane's binary: `iso/build.sh`, `release/package.sh iso`; lane a boots it (`iso/test.sh`) |
| `compare` | `release/compare.sh`: every file of the two lanes has the same hash, or the release stops; writes `SHA256SUMS` |
| `attest` | GitHub's build provenance for every file in `SHA256SUMS` |
| `draft` | `release/draft.sh`: checks the tag, the hashes and, for the `nvidia` ISO, the repo's visibility again, then makes the draft |

The two lanes run on separate machines, but both are GitHub's. To compare with a build of your own, in a clean checkout
of the tag:

    container/build.sh --notices all
    for v in cpu cuda rocm sycl vulkan; do release/package.sh binary $v out/$v dist; done
    iso/build.sh -v cpu && release/package.sh iso cpu out/iso dist
    iso/build.sh -v nvidia && release/package.sh iso nvidia out/iso dist
    release/compare.sh dist DOWNLOADED sums      # DOWNLOADED: the draft's files without SHA256SUMS

## What an admin sets up

- Repository secrets `DHI_USERNAME` and `DHI_TOKEN`: a Docker account and an access token with public read-only
  permission, made for this repo alone. dhi.io refuses anonymous pulls. Every branch of this repo can read the secrets,
  forks cannot. Without them `containers.yml` and `iso.yml` skip with a warning and a release fails.
- A tag ruleset for `v*`: only maintainers create such tags, and nobody updates or deletes them. The workflow accepts
  any signature GitHub has verified, so this rule decides who can release.
- Artifact attestations need no setting. In a private repo they need GitHub Enterprise Cloud. If the `attest` job fails
  for that reason, set the repository variable `ATTESTATIONS` to `off`; the release notes then say there is none.

## Before the repository becomes public

Releases and workflow artifacts that already exist become public with the repository. Delete every one that contains
the `nvidia` ISO first ([licensing.md](licensing.md)):

    gh release list
    gh release delete-asset TAG FILE            # each pqkeygen-*-nvidia.iso*
    gh api --paginate repos/lidofinance/pqkeygen/actions/artifacts --jq '.artifacts[] | "\(.id) \(.name) \(.created_at)"' | grep nvidia
    gh api -X DELETE repos/lidofinance/pqkeygen/actions/artifacts/ID

Then run both lists again. After the change the workflows leave the `nvidia` ISO out by themselves.

## Not in a release

- Container images. They would need a registry (GHCR) and `packages: write`, and an image also redistributes its base
  image. The operators run a binary or an ISO.
- macOS. It needs a macOS job, two builds that match, and an Apple Developer account to sign and notarize.
