# Release Checklist

How a maintainer cuts a recordprims release. A release is one signed annotated
tag, `vX.Y.Z`, at a commit of `main`; it releases the root Go module and the
`recordprims` Rust crate together. The signing material and the trust rules are in
[docs/security/README.md](docs/security/README.md).

Signing, tagging, publishing and registry uploads are maintainer steps on the
maintainer's machine. CI holds no signing, release or registry authority.

## Prerequisites

- `gpg`, `minisign`, `gh`, `jq` and `python3` (3.11 or newer, with `PyYAML`
  installed; `Makefile` selects the first of `python3`, `python3.14`,
  `python3.13` or `python3.12` on `PATH` with `PyYAML`, or honors an explicit
  `PYTHON=/path/to/python3`). `make doctor` reports each tool's version against
  the recommended minimum in `.goneat/tools.yaml` and fails on any tool that is
  missing, older, or whose version it cannot read.
- decernor 0.1.8 or newer as a regular file at an absolute path.
- A `gh` login that can read the repository's administration settings
  (workflow token permissions, rulesets and immutable releases). A token
  without that access fails `make release-github-preflight` with HTTP 403.
- limensafe and the maintainer's catalog, which the pre-tag gate requires for
  the public-surface scan (it never runs in CI).
- The ceremony environment (outside this repository), exported in the shell
  (`scripts/release-tag-operator.sh` also accepts an optional
  `RECORDPRIMS_APPROVED_ENV_LOADER` pointing to a readable absolute regular
  file outside the repository for `release-prepare-tag-message`, `release-tag`
  and `release-push-tag` after `RECORDPRIMS_RELEASE_TAG` is set):

  ```bash
  export RECORDPRIMS_RELEASE_TAG="vX.Y.Z"                  # explicit; never derived
  export RECORDPRIMS_TAG_MESSAGE_DIR="$(mktemp -d)/$RECORDPRIMS_RELEASE_TAG"
  export RECORDPRIMS_DECERNOR_BIN=/absolute/path/to/decernor
  export RECORDPRIMS_TAGGER_NAME='3 Leaps Infosec Team'    # config/release/tagger-identity.txt
  export RECORDPRIMS_TAGGER_EMAIL=infosec@3leaps.net
  export RECORDPRIMS_PGP_KEY_ID='<signing subkey>!'        # config/release/signing-subkey.txt
  export RECORDPRIMS_GPG_HOMEDIR=/path/outside/the/repository
  export RECORDPRIMS_GPG_SIGNING_FINGERPRINT='<primary>'   # approved primary, from a trusted channel
  export RECORDPRIMS_RELEASE_ANCHOR_FILE=/path/outside/the/repository/anchor
  export RECORDPRIMS_LIMENSAFE_CATALOG_PATH=/path/outside/the/repository/catalog
  ```

  `RECORDPRIMS_TAG_MESSAGE_DIR` must resolve outside the repository to a
  maintainer-owned, non-group/world-writable directory whose basename equals
  `$RECORDPRIMS_RELEASE_TAG` under a maintainer-owned, non-group/world-writable
  parent (for example `"$(mktemp -d)/$RECORDPRIMS_RELEASE_TAG"` in OS temp or a
  private external release directory; `make release-prepare-tag-message`
  creates the `$RECORDPRIMS_RELEASE_TAG` directory with mode `0700` if absent).
  `RECORDPRIMS_RELEASE_ANCHOR_FILE` must lie in an existing durable directory
  outside the repository (not OS temp, since later ceremony steps read it) and
  not yet exist before `make release-record-anchor`. A bare `RELEASE_TAG` is
  refused by `make`.

Start each ceremony in a fresh shell on a clean `main`: load the maintainer
environment file, check that it reports the intended `RECORDPRIMS_RELEASE_TAG`,
and run every later step in that shell.

## 0. First adoption only: public pins

The pins are written once and land on `main` through review before any release
uses them.

- [ ] With `RECORDPRIMS_GPG_HOMEDIR`, `RECORDPRIMS_PGP_KEY_ID`,
  `RECORDPRIMS_MINISIGN_PUB_EXPORT` (the approved minisign public key) and
  `RECORDPRIMS_DECERNOR_BIN` loaded: `make release-export-pin`. It writes
  `docs/security/release-signing-keys.asc`,
  `docs/security/recordprims-minisign.pub` and
  `config/release/signing-subkey.txt`, refusing to overwrite and writing
  nothing unless all three validate. Commit them, then
  `scripts/release-validate-pin.sh --pins-only`.
- [ ] `make release-insert-anchors`: decernor derives
  `keys/expected-fingerprints.{txt,ndjson}` from the committed exports, twice,
  and compares. Commit them.
- [ ] `make release-validate-pin`. The anchors must match the organization's
  published release fingerprints; a mismatch is a stop.

## Changing a workflow

Every file under `.github/workflows/` and `.github/actions/` is pinned by
digest in `config/release/release-workflow.sha256`; every workflow must declare
top-level `permissions: contents: read` with no job granting more. Editing one
fails `make check` until the pin is updated, and tag verification checks the
pin in the tagged commit. To change one:

- [ ] Edit the workflow or action and update its line in the pin file in the
  same change (`shasum -a 256 <file>`).
- [ ] Have the change reviewed as a trust-file change.

## 1. Release pack

- [ ] All in-scope PRs merged; on `main`, clean, in sync with `origin/main`.
- [ ] Set the version through the Makefile, never by hand: `make version-patch`,
  `version-minor`, `version-major` or `version-set V=X.Y.Z`. `VERSION` is the
  single source of truth; the target writes it to `Cargo.toml` and
  `Cargo.lock`, and `make version-check` confirms every site agrees.
- [ ] `CHANGELOG.md`: move `[Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`, and
  **advance the compare links by hand**: `[Unreleased]: .../compare/vX.Y.Z...HEAD`
  and `[X.Y.Z]: .../compare/vPREV...vX.Y.Z` (the first release links to its
  tag). Every `## [x.y.z]` heading needs its footer definition.
- [ ] `docs/releases/vX.Y.Z.md`: the permanent notes for this release,
  starting with `# vX.Y.Z`.
- [ ] `RELEASE_NOTES.md`: add `## vX.Y.Z - YYYY-MM-DD` at the top, summarizing
  the release and linking its `docs/releases/` notes. Keep the latest three
  releases; remove the oldest when adding a fourth (its notes stay in
  `docs/releases/`).
- [ ] Read `README.md` through and correct anything the release changes
  (status, bindings, supported platforms and toolchains).
- [ ] Merge the release pack with an exact squash message whose body ends with
  the standard attribution footer, then check it: `git log -1 --format=%B`.
- [ ] `make release-github-preflight` (also run by `make release-preflight`):
  verifies the GitHub-hosted repository settings that live outside git —
  read-only default `GITHUB_TOKEN` permissions with PR review approval disabled,
  the active `Tag Publish Protection` ruleset on `refs/tags/v*` restricting
  tag creation, update, deletion and force-push to Organization Admin bypass,
  and GitHub immutable releases enabled.
- [ ] `make release-preflight` on the merged `main`: the checker, a clean tree
  on `main` equal to `origin/main`, `make release-github-preflight`,
  `make check`, the tool and ceremony controls, the required release-scope
  surface scan, the changelog entry, the release notes and
  `docs/releases/vX.Y.Z.md`.
- [ ] Main CI is green on this exact commit. Preflight alone is not enough.

## 2. Tag

- [ ] `make release-prepare-tag-message`. It writes `vX.Y.Z.txt` in
  `RECORDPRIMS_TAG_MESSAGE_DIR`, already complete: one line,
  `recordprims X.Y.Z`. Nothing needs editing; the tag must carry exactly
  that message.
- [ ] `make release-validate-pin`.
- [ ] `make release-tag`: the tag, signed by the committed subkey, local only,
  at `HEAD`, which must equal `origin/main`.
- [ ] `make release-verify-tag`: message bytes, tagger, target, and the
  signature against the pin committed in the tagged commit.
- [ ] `make release-push-tag`: one push, then the remote object is
  re-verified. It prints the tag object and commit, and the exact
  `release-record-anchor` command for them.
- [ ] `make release-verify-remote-tag`: the tag verifies against the committed
  pin and the approved primary, and GitHub reports it verified.
- [ ] Record the ceremony identity once, outside the repository, and keep
  `RECORDPRIMS_RELEASE_ANCHOR_FILE` set for every later step: run the
  `RECORDPRIMS_EXPECTED_TAG_OBJECT=... RECORDPRIMS_EXPECTED_COMMIT=... make release-record-anchor`
  line that `make release-push-tag` printed, after checking both values.

## 3. After the tag

- [ ] `go list -m github.com/3leaps/recordprims@vX.Y.Z` resolves.
- [ ] Someone other than the publisher independently runs
  `make release-validate-pin` and `make release-verify-remote-tag` (with
  `RECORDPRIMS_RELEASE_TAG=vX.Y.Z`, `RECORDPRIMS_GPG_SIGNING_FINGERPRINT`,
  `RECORDPRIMS_EXPECTED_TAG_OBJECT` and `RECORDPRIMS_EXPECTED_COMMIT` set to the
  recorded ceremony values) from a clean checkout to confirm the published tag
  object, commit, OpenPGP subkey signature, committed anchors and GitHub
  verification status match.

## 4. Release page

After the anchor is recorded, in the same ceremony shell
(`RECORDPRIMS_RELEASE_TAG`, `RECORDPRIMS_RELEASE_ANCHOR_FILE`,
`RECORDPRIMS_GPG_SIGNING_FINGERPRINT`, `RECORDPRIMS_DECERNOR_BIN`). Every step
reads the tag object and commit from the anchor. `release-download`,
`release-sign`, `release-create-draft`, `release-publish`,
`release-recover-draft` and `release-verify-published` also re-verify the
published tag against it, so they need network access (as does
`release-find-run`, which only reads workflow runs). `release-notes`,
`release-checksums`, `release-verify-checksums` and `release-verify` are
local: they read the anchored commit's blobs and the staged files, and can
run offline. Assets stage in
`RECORDPRIMS_RELEASE_DIR` (default `dist/release/vX.Y.Z` in this checkout).

- [ ] The `Release` workflow run for the tag is green.
- [ ] `make release-find-run`: prints `export RECORDPRIMS_RELEASE_RUN_ID=<id>`
  and `export RECORDPRIMS_RELEASE_RUN_ATTEMPT=<attempt>` for the one
  successful `Release` (`release.yml`) push run at the anchored tag and
  commit; it ignores any run id or attempt already set. Export both, or unset
  both to let each step find the run itself. A run id left from an earlier
  release is refused by `release-download` and `release-crates-fetch`, which
  name the tag and commit the pinned run belongs to.
- [ ] `make release-download`: the source archive from that one run
  (`RECORDPRIMS_RELEASE_RUN_ID` when set; the run's current attempt must equal
  `RECORDPRIMS_RELEASE_RUN_ATTEMPT` when set), whose release identity must be
  the anchor and whose archive must hold exactly the anchored commit. A tag
  whose commit has no `release.yml` (v0.1.0) is built locally instead with
  `RECORDPRIMS_RELEASE_BACKFILL=1`, which is refused for any other tag.
- [ ] `make release-notes`: LICENSE files, NOTICE, the public keys and
  fingerprints, and the page body (`docs/releases/vX.Y.Z.md`), from the
  tagged commit.
- [ ] `make release-checksums`, then inspect `SHA256SUMS` and `SHA512SUMS`.
- [ ] `make release-verify-checksums`: both manifests list exactly the staged
  release files, once each and in order, every listed file is present and
  matches (checked with `sha256sum`/`sha512sum` or `shasum`), and no other
  file is staged beside the manifests, their signatures and the page body.
- [ ] `make release-sign` with `RECORDPRIMS_MINISIGN_KEY`,
  `RECORDPRIMS_PGP_KEY_ID` and `RECORDPRIMS_GPG_HOMEDIR` (`minisign` prompts
  `Password:` twice — once for `SHA256SUMS` and once for `SHA512SUMS` — to
  unlock the secret key in `RECORDPRIMS_MINISIGN_KEY`). It copies the set
  to a sibling (`<dir>.signing.*`), runs every unsigned check on that copy (a
  stale manifest is refused before any signature), signs and verifies the
  copy, then swaps it in as a set: `<dir>` is renamed to `<dir>.unsigned`, the
  signed copy to `<dir>`, and `<dir>.unsigned` is removed. The release
  directory is therefore either unsigned or completely signed; a failure
  before the swap leaves it unsigned, so run the step again. It ends with
  `make release-verify`. If a run stops between the two renames, the next run
  refuses and says which state it found:
  - `<dir>` missing and `<dir>.unsigned` present: rename `<dir>.unsigned` back
    to `<dir>` and run `make release-sign` again.
  - both present: the swap completed. Run `make release-verify`; if it passes,
    remove `<dir>.unsigned`. If it fails, remove `<dir>`, rename
    `<dir>.unsigned` to `<dir>` and sign again.
- [ ] `make release-create-draft`: one draft with every asset, checked byte for
  byte. Inspect the draft page. If creation fails partway and leaves a
  partial draft, `make release-recover-draft` with
  `RECORDPRIMS_RELEASE_DRAFT_ID` (the draft's release id) and
  `RECORDPRIMS_RELEASE_DRAFT_ACTION=upload` completes it from the verified
  set, or `=delete` removes it so `make release-create-draft` can run again.
  It refuses a release that is not the only one for the tag, not a draft at
  the anchored commit, or holds an uploaded asset that differs from the set.
  A failed upload can leave a zero-byte asset in GitHub's `starter` state:
  `upload` deletes it by its exact asset id and uploads it again with the
  other missing assets; `delete` removes the whole draft whatever its assets'
  state. Publish refuses a draft that holds a `starter` asset.
- [ ] `make release-publish`: publishes only if the draft still holds the
  verified bytes and body and immutable releases are enabled, then requires
  GitHub to report the release immutable. A partial draft is refused.
- [ ] `make release-verify-published`, and the same from a second checkout by
  someone other than the publisher.

## 5. crates.io

The publication steps never compile release code on the maintainer's machine
and run only after the immutable GitHub Release page for `vX.Y.Z` is published.
Credential-free CI (`Release` workflow, `Verify crate package` job) compiles
and verifies the `recordprims` crate package at the workspace MSRV and records
its SHA-256; the maintainer packages without compiling, must reproduce that
archive byte for byte, and uploads through `scripts/release-cargo-provider.py`,
a Cargo credential provider that releases the token only for `recordprims`,
version `X.Y.Z` and that exact archive checksum.

- [ ] The crates.io token is in a regular file outside the repository
  (`RECORDPRIMS_CARGO_TOKEN_FILE`), and neither `~/.cargo/credentials*` nor
  `CARGO_REGISTRY_TOKEN` / `CARGO_REGISTRIES_CRATES_IO_TOKEN` is present. Pass
  `RECORDPRIMS_CARGO_TOKEN_FILE` only on the final publication command in a
  clean shell with no `LD_*` or `DYLD_*` loader overrides (and `TMPDIR` pointing
  to a private `0700` directory with no world-writable ancestors on Linux). Use
  a short-lived crate-scoped `publish-update` token for `recordprims` (crates.io
  Trusted Publishing requires a separately reviewed workflow integration and is
  not wired here).
- [ ] `make release-crates-clean` so no `dist/crates/*.identity.json`,
  `*.artifact.json` or `.crate` from an earlier release remains (this preserves
  any publication attempt journals in `dist/crate-outcomes/`).
- [ ] Confirm the `Verify crate package` job of the tag's `Release` workflow run
  is green.
- [ ] `make release-crates-fetch`: downloads `crate-recordprims` by its exact
  numeric GitHub Actions artifact id from the successful `Release` run at the
  anchored commit, verifies the artifact zip digest, `release.yml` workflow
  digest, tag object, commit, run, attempt and archive SHA-256, and records the
  artifact binding in `dist/crates/recordprims.artifact.json`. It uses the
  same run as `release-download`: `RECORDPRIMS_RELEASE_RUN_ID` and
  `RECORDPRIMS_RELEASE_RUN_ATTEMPT` from `make release-find-run` when set
  (`RECORDPRIMS_CRATE_RUN_ID` is still accepted and must name the same run
  when both are set), else the one successful run it finds. A pinned run for
  another tag or commit, or at another attempt, is refused.
- [ ] `make release-crate-dry-run`: packages `recordprims` locally without
  compiling (`cargo package --no-verify --locked`), verifies `.cargo_vcs_info.json`
  and confirms the archive SHA-256 equals the CI-verified archive; nothing is
  uploaded.
- [ ] `make release-crate-publish`: verifies the immutable GitHub Release page is
  published for `vX.Y.Z`, re-fetches and verifies the live CI `crate-recordprims`
  artifact into private state against `dist/crates/`, prompts for typed
  confirmation (`recordprims`, or
  `RECORDPRIMS_CRATE_PUBLISH_CONFIRM=recordprims@X.Y.Z:<sha256>` without a
  terminal), durably claims the attempt in
  `dist/crate-outcomes/crates-io-recordprims-X.Y.Z.outcome.json` before invoking
  Cargo, uploads through `scripts/release-cargo-provider.py`, waits for the
  sparse-index entry, and verifies both the sparse-index `cksum` and the
  downloaded `.crate` archive against the CI-verified SHA-256. A version already
  on the index or an existing unresolved `.outcome.json` is refused.
- [ ] If upload acceptance, index propagation, or post-index archive download is
  uncertain (`outcome-unknown` or `published-but-verification-failed` with
  `reason: "download-failed"` in
  `dist/crate-outcomes/crates-io-recordprims-X.Y.Z.outcome.json`), **never retry
  blindly**: run the read-only `make release-crate-verify-published` (no registry
  token needed) to inspect the sparse-index `cksum` and downloaded `.crate`
  archive against the approved SHA-256. If it reports `complete`, publication
  succeeded and no retry is needed; if a content mismatch is recorded in
  `published-but-verification-failed`, stop and follow withdrawal/new-version
  procedures rather than retrying.
- [ ] Optional post-ceremony cleanup: `make release-clean` removes staged
  `dist/release` and `dist/crates` artifacts while preserving durable
  publication attempt journals in `dist/crate-outcomes/`.
