# Offline session checks and copy-first compaction

Use a **finished** recording. The input and output are local private files; JSON receipts may contain paths, source metadata or findings. Do not share them without review.

    wirescope session doctor recording.wsdb --json
    wirescope session compact recording.wsdb -o smaller.wsdb
    wirescope session verify smaller.wsdb --json

- Doctor returns `state: error` and exits 1 if verification fails. An empty coverage array in this state means **not evaluated**, not that nothing happened. Doctor does not retry higher-level queries against the failed input. An unknown newer schema is never treated as an empty recording.
- A readable legacy v1/v2 file remains read-only. Compaction migrates a **separate** copy to the current schema, checks it, then publishes it without replacing the input. To roll back, simply select the old file. This is not a downgrade converter or repair of corrupted evidence.
- The output must be new. SQLite-reserved companion suffixes (`-wal`, `-shm`, `-journal`, ignoring case) are not valid output names. Do not remove companions from an active database; choose another output name.
- Temporary DBs and sidecars stay inside a private staging directory. Before publication WireScope checks the source identity and a bounded fingerprint covering the main database and any durable WAL/journal. Copy publication checks for companion files before and after the exclusive link. Storage failures or concurrent updates can abort the operation. This is a point-in-time consistency check, **not** a lock against later changes, a hostile same-user process, or power loss.
- Verify streams checkpoint rows. The last event sequence must be a nonnegative SQLite integer in the stored range; malformed text and fractions fail instead of being truncated. On non-forensic sessions, verification checks for unexpected chain fields in SQL; forensic sessions still verify every link.

Covered with locally generated current and v2-shaped fixtures plus rejected future/invalid formats. These are not field results on archived installations or validation of a macOS application build.
