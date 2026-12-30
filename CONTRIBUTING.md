# Contributing

Feedback helps most right now. If something fails or confuses you, [open a problem
report](https://github.com/lidofinance/pqkeygen/issues/new?template=bug.yml).

Do not report vulnerabilities in public issues or pull requests. Follow [SECURITY.md](SECURITY.md).

Code changes go through branches and pull requests, also for maintainers. Nothing lands on `main` without review.

## Pull requests

- Make one change per PR. Explain what changes, why, and how you tested it.
- Run what CI runs:

  ```
  cargo fmt --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo clippy --manifest-path fuzz/Cargo.toml -- -D warnings
  cargo test --workspace
  ci/test.sh check
  ci/check-leanvm-vendor.sh
  ci/check-metal.sh
  cargo deny check
  ci/lint.sh
  release/test.sh
  ```

  Do not pass `--all` to `cargo fmt`. It follows the path dependencies into `third_party/leanvm` and fails.
- `ci/lint.sh` needs shellcheck, clang-format, hadolint, actionlint and zizmor, in the versions pinned in
  `.github/workflows/lint.yml`. `ci/lint.sh --fix` reformats the kernels. If a finding is wrong, ignore it on that line
  and give the reason.
- CI has no GPU. If you change a kernel or a GPU backend, run the conformance suite on that backend
  ([docs/testing.md](docs/testing.md)). Name the backends and cards you ran in the PR.
- Get at least one reviewer approval. The author does not count.
- Squash when merging. The final commit follows the rules below.

## Commits

Use [Conventional Commits](https://www.conventionalcommits.org/) with the part of the repo as the scope, for example:

```
fix(core): reject a checkpoint unit from another key
```

- Scopes: `core`, `backend`, `cli`, `station`, `iso`, `container`, `mac`, `third_party`. Repo-wide changes use `build`,
  `ci` or `docs` without a scope.
- Use a lower-case subject, at most 72 characters, without a final period. Explain why in the body.
- A change to a file format, the key format or the output of `generate` or `register` needs `!` and a `BREAKING CHANGE:`
  footer.
- Sign every commit (GPG or SSH, with a key on your GitHub account).

## Rules for the code

- Any code that signs returns the smallest valid randomizer. Read [AGENTS.md](AGENTS.md) before you touch it.
- Do not edit `third_party/leanvm` by hand. Change `UPSTREAM` or a file in `patches/`, then run
  `ci/check-leanvm-vendor.sh --write` ([docs/building.md](docs/building.md#the-leanvm-dependency)).
- Pin every download in `container/` and `iso/` by SHA-256 or digest. Pin GitHub Actions by commit.
- Tests use public test seeds and mnemonics only.

## What never goes into the repo

Never commit secrets, real mnemonics, personal paths or private infrastructure names. Use fake values in examples and
tests.

CI scans for secrets only. Review your diff before you push. If the scan flags public test data, add its fingerprint to
`.gitleaksignore` and say in the PR where the data comes from.
