# Rehearse a wheel replacement and rollback, offline

Use only two explicitly trusted local WireScope pure-Python wheels and independently
verified SHA-256 pins. This checks compatibility of those **exact bytes**, not
the authenticity of a publisher. Python 3.9+ with venv and ensurepip; POSIX only.

    python3 scripts/offline_upgrade.py previous/wirescope-V-py3-none-any.whl candidate/wirescope-W-py3-none-any.whl --previous-sha256 OLD_DIGEST --candidate-sha256 NEW_DIGEST

The script stages both byte-pinned wheels before creating a temporary virtual
environment, then uses pip without indexes, cache or dependencies. It replaces
the package twice in the **same venv**, even if both metadata versions are the
same: previous → candidate → previous. Each time it checks the entry point
version, matches the entire installed wirescope/ data and sources against the
expected wheel inventory (no candidate-only files may survive rollback), and
uses a guarded CLI in an empty work directory with a temporary home. The
initial and upgraded phases each generate and import a different invented HAR
then remove its source. Verify/show must reopen the prior and current synthetic
sessions, preserve full DB file hashes and known zero vs measured transfer
sizes, and leave no SQLite companions. The JSON receipt contains no file
paths, HAR URLs, session IDs or captures. No actual user installation changes.

This is not a migration or rollback command for real data. It does not cover
all legacy schemas, active writers, configs, native apps, arbitrary packages,
the correctness of the wheel's code, or a full backup/restore. The Python
audit hook covers the application probes, not pip or native system calls.
A failing exact-state or golden contract requires review, not forcing install.
