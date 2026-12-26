# Local release candidate: 0.11.1rc1

This is a public source preview for evaluation, not a tagged or signed binary release. The Python CLI
uses 0.11.1rc1; Apple metadata maps this to marketing version 0.11.1, build
1. Unsigned native application source is included, not a distributable app.

## Before publishing

1. Confirm upstream main (the offline base is fixed in the external provenance
   report). Review the generated name/status diff, binary hashes and source manifest.
   Never push the original local history, mirrors or all refs.
2. Run `git add` only for files approved for inclusion.
   `python3 scripts/release_privacy.py --json` inspects the Git index, not
   unstaged edits. Names suggesting evidence, credentials, archives, symlinks
   or Git submodules are blocked. Only explicitly listed source paths
   (`packaging/release/source-paths.txt`) are accepted; binary exceptions
   have reviewed SHA-256 digests. Additions need explicit human review.
3. The scanner detects known token signatures and PEM private-key banners.
   It does not certify absence of secrets, inspect private user captures,
   search provider APIs, or grant rights to publish art, text or data.
   Make sure the reviewer recognizes all code, screenshots/icons and fixtures.
   Keep the full Apache-2.0 and Public Suffix List MPL-2.0 notices.
4. Only package a clean checkout of the exact reviewed candidate commit.
   Keep private session outputs outside the checkout; verify the hashes of
   both built archives. Verify the wheel in a new venv and run a synthetic
   demo. Remote CI and signed-device validation are independent checks.
   Do not tag, upload packages, or publish a release without owner approval.

## Compatibility checked on this candidate

The Python package currently declares 3.9 or later; the macOS Swift package
targets macOS 14+, and the iOS project targets iOS 18+. Declared targets
are not all validated releases. On this Apple Silicon Mac (macOS 27.2.1),
the full engine suites passed on Python 3.9.6, 3.12.15 and 3.13.16.
Python 3.10/3.11, macOS 14, Intel, signed native apps and physical iPhones
have not been verified by this candidate run. Hosted CI has not run.
Closed legacy WAL-mode exports without sidecars are opened using a bounded
private temporary snapshot (up to 8 GiB, cleaned on close); incomplete
WAL sidecar sets are rejected rather than silently ignoring transactions.
Active writers with both sidecars retain ordinary SQLite concurrency.

## Private session data, upgrade and rollback

`wirescope record`, `wirescope session record` and `wirescope session import`
without an output argument create distinct files under **~/Library/Application
Support/WireScope/Sessions** on macOS, or under the XDG data home on
other systems. The Sessions directory is private (0700); files are 0600.
An explicit `-o` still uses the location you choose. This change does not
move or delete any old database. Browser exports and other capture commands
can still use paths you specify; a release checkout is not an evidence store.

Use a separate venv for each candidate. Run the new CLI via its full path; to
roll back, switch back to the previous venv rather than replacing evidence
files or forcing a Git reset. For recordings from a newer version, test older
readers on a copy; cross-version migration is not implied. To uninstall the
Python CLI run `/path/to/that/venv/bin/python -m pip uninstall wirescope`.
Do not remove the WireScope Sessions directory or any source artifacts.
