# Releasing smb-rs

PRs, main pushes and manual **CI** runs validate without publication credentials.
Only pushing a stable `vX.Y.Z` tag on a commit reachable from `main` in
`JayTsu-sh/smb-rs` starts **Publish immutable release**. Merging alone does not
publish. Never move or reuse a tag. Restrict version tag creation to trusted
maintainers with a repository ruleset; environment tag filters alone do not
prevent a writer from tagging a modified workflow.

## Trusted Publishing only

1. Check the [PyPI publisher](https://pypi.org/manage/project/smb-rs/settings/publishing/):
   project `smb-rs`, owner `JayTsu-sh`, repository `smb-rs`, workflow filename
   `release.yml`, environment `pypi`. No PyPI token is needed.
2. In GitHub Settings → Environments check that `pypi` and `crates-io` allow
   only **tags** `v*.*.*`. Require approvals where available. Do not store a
   publishing secret at repository scope.
3. Before tagging, verify the GitHub Trusted Publisher in crates.io Settings
   on **each** of the eight crates in `scripts/registry.py`: owner `JayTsu-sh`,
   repository `smb-rs`, filename `release.yml`, environment `crates-io`.
   Do not leave the environment blank. The two registries publish independently;
   a missing grant can leave a partial release. Never restore bootstrap secrets.
   Revoke old tokens at https://crates.io/settings/tokens, not just in GitHub.
4. Verify separate active rules for `refs/tags/v*.*.*`: administrators alone
   can create tags; nobody can update or delete them. Review Dependabot changes
   against upstream releases and keep external actions pinned to full SHAs.

## Release checklist

- Update the workspace version, all exact internal `=X.Y.Z` pins, lockfile
  and changelog in one reviewed PR. Keep `smb-python` and `smb-tests` private.
  Use recent stable Cargo with multi-package staging, and Python 3.11+:

  ```sh
  python -B -m unittest discover -s scripts -t . -v
  python -B scripts/release.py version --tag v0.14.0
  cargo audit  # install with: cargo install cargo-audit --locked
  cargo package --locked --workspace --exclude smb-tests --exclude smb-python
  ```

- Resolve RustSec findings **before tagging**. The tag workflow blocks both
  registries on a failing `cargo audit`, even when PR CI is green.
- Wait for CI on the intended main commit. Inspect `immutable-release`: eight
  `.crate` files, one Linux x86_64 cp311-abi3 wheel, one sdist and `SHA256SUMS`.
  CI tests the wheel on Python 3.11 and 3.12 and a clean sdist install on 3.12
  against disposable Samba servers. The tag run repeats validation and attests
  its own files. Never substitute a local rebuild for those files.
- Only with explicit release approval, tag the reviewed main SHA. For example:

  ```sh
  git fetch origin main --tags
   git tag -a "${TAG:?new version required}" "${REVIEWED_SHA:?}" -m "smb-rs $TAG"
   git push origin "refs/tags/$TAG"
  ```

- Confirm the final verification job matched every registry SHA-256. To
  repeat read-only verification, download that run's `immutable-release`
  into `dist/`, run `(cd dist && sha256sum -c SHA256SUMS)`, then
  `python scripts/registry.py verify --artifacts dist --version 0.14.0`.

## Recovery

Publication is not atomic. On rate limiting (especially new crate names),
wait for the registry quota to recover, then **re-run failed jobs**, not all
jobs. Reuse the original artifact. The Rust uploader rechecks all hashes and
skips identical crates in dependency order. If PyPI reports success but the
job failed, re-run preflight and its dependent jobs against the same artifact
instead of uploading again. A partial PyPI file set, changed bytes or an
ambiguous registry error must be investigated; never bypass verification.
If a correction requires changed artifacts, prepare a new version.
