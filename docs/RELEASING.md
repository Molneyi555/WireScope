# Release process

This checklist covers source distributions and pure-Python wheels. It does not imply that PyPI, Homebrew, signed binaries, or a notarized macOS application are currently published.

## 1. Prepare the release

- Work from a clean branch based on `main` with all required CI checks passing.
- Choose a semantic version and update `wirescope.__version__` once.
- Move relevant `Unreleased` entries in `CHANGELOG.md` under the version and release date.
- Confirm user-facing commands and data-format compatibility are documented.
- Run `session verify` against representative schema-v3/forensic/recovered sessions and migrate synthetic schema-v1 and schema-v2 fixtures by copy.
- Verify share-safe/private session exports, attachment-path redaction, retention preview/apply, recovery, hash-chain tampering, support bundles, importer limits, cohort baselines, rule packs, query limits, and Network Manifest failure modes.
- Review dependency changes, security-sensitive code, redaction behavior, and generated-artifact permissions.
- Run `make release-privacy` to flag tracked evidence and credential-like filenames. Review all source files for secrets and personal data separately. Public repositories must never include real session databases or capture artifacts. If the gate fails, retain private originals locally and prepare a reviewed source-only release; do not delete evidence or assume removing a current file erases it from history.

## 2. Run the release checks

Use a fresh virtual environment:

```bash
python3 -m venv /private/tmp/wirescope-release-venv
. /private/tmp/wirescope-release-venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
make ci
make benchmark
```

Record the benchmark parameters, elapsed timings, peak RSS, Python/macOS versions, and machine model in the release notes. Benchmark numbers from different machines are not directly comparable; the release gate is that all core paths complete within their documented bounds, not an unqualified performance claim.

Validate that the source version and installed distribution metadata match:

```bash
python -c 'import importlib.metadata, wirescope; assert importlib.metadata.version("wirescope") == wirescope.__version__'
```

The package job must produce exactly one `.tar.gz` and one `.whl` and pass
`twine check`. It uses `SOURCE_DATE_EPOCH=315532800` (1980-01-01 UTC, the
ZIP timestamp floor) for the build and sdist normalization. This is a fixed
archive timestamp, not a release date. Compare both SHA-256 digests after a
clean build and a repeat in the same disposable checkout, with the same
Python/build backend, locale, timezone and input tree. A match establishes
repeatability for that tested environment only, not across operating systems,
backend versions or hosted CI. A mismatch is a release-review blocker until
explained; do not overwrite an existing approved artifact.

Review the **wheel file** rather than running the checkout a second time. The same reviewer gate runs locally and in the CI package job:

```bash
python3 scripts/offline_wheel_smoke.py dist/*.whl
```

See [offline wheel verification, including digest checks](OFFLINE-WHEEL.md).
The gate intentionally uses synthetic input instead of `doctor`, which
inspects host capabilities. Actual native sensors require separate authorized
testing and are not release evidence from this command.

## 3. Create the GitHub release

- Create an annotated tag named `vX.Y.Z` from the reviewed commit. The current release tag is `v0.9.0`; 0.7 work was combined into 0.8, while the historical combined release used only `v0.5.0` and intentionally skipped `v0.3.0`/`v0.4.0`.
- Use the immutable `release-candidate-<commit SHA>` artifact produced by the
  required CI package job for that exact commit. The release workflow refuses
  to rebuild distributions because Python sdists are not assumed reproducible.
- Generate SHA-256 checksums for every uploaded artifact.
- Draft release notes from the changelog; clearly separate features, fixes, security/privacy changes, and known limitations.
- The tag workflow verifies checksums, creates provenance attestations, and creates or reconciles a **draft** GitHub Release from those immutable artifacts.
- The workflow must leave the release as a draft. Verify downloads and checksums from a clean machine, then require separate explicit human confirmation before publication.

Do not describe an artifact as signed, notarized, reproducible, or supported by a package manager unless that property was actually verified for the release.

## 4. Optional distribution channels

- **PyPI:** not part of 0.9 and not automated by the GitHub release workflow.
- **Homebrew:** no published formula is part of 0.9; [HOMEBREW.md](HOMEBREW.md) remains maintainer guidance only.
- **macOS application:** use a separate checklist for Developer ID signing, hardened runtime, entitlements, notarization, stapling, update integrity, and privileged-helper review.

## 5. Post-release verification

- Confirm the README installation instructions point only to channels that now exist.
- Open a tracking issue for every deferred known problem.
- Announce the release with one reproducible use case and an honest visibility boundary.
- Start the next `Unreleased` section in `CHANGELOG.md`.

Reference: [Python Packaging User Guide — packaging flow](https://packaging.python.org/en/latest/flow/) and [PyPI Trusted Publishing](https://docs.pypi.org/trusted-publishers/).
