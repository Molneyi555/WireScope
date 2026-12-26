# Copy and recheck a local full macOS candidate

This is a **copy-only local rollback workflow**, not an installer, updater,
launch, migration, or distribution. It requires a previously trusted, built
WireScope **local full** candidate (identifier `com.molneyi.WireScope.local`,
ad-hoc signature, no session document registration). A synthetic-only Review
app or the ordinary installed app is not accepted. The copy/check commands
require macOS for real native code-signature verification.

## Preserve two separate candidates

1. Keep the known previous app at its existing location. Do not remove it or
   its data to prepare the new candidate. Choose an existing local non-synced
   destination directory outside Applications and outside user evidence
   folders (sessions, notes, captures). The destination parent must be
   owned by the current user and not group- or world-writable. Choose a folder
   outside all application bundles. The selected source is excluded by actual
   directory identity, including case aliases, before anything is created.
2. Run the new source-only tool with explicit absolute paths:

   ```bash
   python3 script/local_candidate.py check "/absolute/path/to/verified/WireScope.app"
   python3 script/local_candidate.py copy "/absolute/path/to/verified/WireScope.app" --parent "/absolute/existing/local/folder"
   ```

3. The copy command makes a new private `WireScope-Local-…` folder, copies
   bytes with macOS `ditto`, checks the copied bundle, and checks the source
   again. Directory inode identity and ownership/mode are checked around the
   path-based copy; a detected replacement fails closed. No previous folder or file is replaced. Only a passing new copy
   gets the version-1 `copy-verification.json` receipt. Recheck it later:

   ```bash
   python3 script/local_candidate.py verify-copy "/absolute/path/to/WireScope-Local-…"
   ```

   Reverification requires an owner-only copy folder (0700) and receipt (0600).
   The receipt records the relative-tree SHA-256, file/directory/link counts,
   byte count, metadata and strict deep ad-hoc code-signature CDHash evidence;
   it contains no input paths. The selected original, delivered copy and
   source recheck must agree. Internal relative framework links must resolve
   without escaping the bundle. Linked path components, special files,
   oversized bundles and unexpected app identity fail closed.

A failed fresh folder has no verified receipt; do not launch that output.
The tool does not delete a previously existing app, evidence, data or failed
copy. It does not open the graphical interface, run the embedded engine,
install anything, register file types, edit sessions or touch user notes.
Copy success therefore does **not** prove successful app launch or data
migration. A synced Documents folder can gain Finder information *after* initial success.
That can invalidate the strict code signature even when file byte hashes still
match. Recheck the copy before relying on it. If strict validation fails, keep
the failed copy unverified, recheck the untouched source, and choose a fresh
private folder already known to be local (for example directly beneath your
home outside synced Documents). Do not strip attributes, relax signature checks,
or re-sign the copy to make a failing receipt pass. Mode and inode checks
are not a complete ACL validation or protection against a hostile process
running under the same UID. Choose a trusted dedicated destination with no
other writable ACL entries.

**Rollback:** retain both app folders and their receipts. For a future
authorized launch, explicitly choose the known previous verified bundle if the
new one is unsuitable. The copy workflow itself performs no launch or data
rollback. Do not replace session databases with guessed older versions; verify
reader compatibility with copies of invented sessions before upgrading real
evidence. The full local candidate has a separate bundle identity from the
normal app, but deliberate investigation actions may still access user-chosen
sessions or shared data after launch; this is outside the copy test.

## Distribution gate (not cleared by local checks)

- Confirm reviewed source provenance, exact version, artifact digest and
  trusted delivery. The local receipt is an integrity record, not publisher
  authentication or a substitute for verifying an independently known digest.
- Use the hash-pinned build dependencies under
  `packaging/release/macos-arm64-py312-build.txt` in a fresh environment.
  Dependency pinning does not establish a bit-reproducible Swift/PyInstaller
  app, SDK equivalence or support on other platforms.
- Inspect the actual embedded runtime and library inventory (including
  transitive native libraries); map each shipped component to exact origin,
  version, license and redistribution obligations. Include required notices
  and source/offer obligations where applicable. The existing
  `Notices/runtime-notices.json` inventories CPython and installed build-tool
  notices, some of which are not embedded, and explicitly lists missing
  materials. Its hashes validate the recorded bytes, **not** coverage of
  every bundled component or redistribution permission.
- Review dependencies, bundle entitlements, signing identity, update
  integrity and privacy/privilege boundaries. Ad-hoc signing and local
  `codesign --verify --deep --strict` are not Developer ID signing or
  notarization. Public distribution requires separate signing/notarization
  and installation validation, independent of this receipt. Do not disable
  Gatekeeper to work around an unverified candidate.
- Run real build and synthetic engine smoke on the intended Mac SDK and
  architecture, plus separately authorized GUI/runtime/upgrade/rollback
  tests. Linux test fixtures only establish copy/digest logic and the
  fail-closed native-platform boundary.
- Keep publication and installation separate, explicitly authorized actions.

No public distribution, third-party licensing clearance, native signing on
Linux, or notarization is asserted by this source-only workflow.

### Inventory direct native runtime references (macOS, local only)

For an already verified local full candidate, inspect thin arm64 Mach-O load
commands without launching or modifying it:

```bash
python3 script/native_runtime_inventory.py /absolute/path/to/WireScope.app
```

The path-free JSON receipt distinguishes direct system-library references,
relative load tokens, library install names, and search paths. It redacts
non-system absolute references; an Xcode toolchain search path is classified
explicitly and must be considered in a distribution review, not assumed to be
loaded or required. The selected candidate's signed tree is verified before
and after inspection. It does **not** resolve relative references, inspect
static dependencies, Python archive modules, runtime `dlopen`, licenses or
notarization; absence of non-system direct load references is not proof of
redistribution clearance. No dependency is loaded or downloaded by this tool.
