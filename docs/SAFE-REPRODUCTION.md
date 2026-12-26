# Reproduce an issue without disclosing a real capture / безопасный пример

Use a new empty directory for the output paths below (run from an existing
source checkout). The commands only process invented data.

```sh
python3 -m wirescope demo --format jsonl -o invented.jsonl
python3 -m wirescope export invented.jsonl --format json --share-safe --preview
python3 -m wirescope export invented.jsonl --format json --private -o private-example.json
python3 -m wirescope export invented.jsonl --format json --share-safe -o share-example.json
```

The preview is **policy only**: it prints categories that are intended to be
hidden/omitted, and categories that may remain visible. It reads no input,
generates no report and does not validate the recording. It is not a scan of
actual secrets. For a stable machine-readable result append `--json`.
For a Russian explanation add `--language ru` before the command.

Compare the two JSON files locally. Both contain 8 requests. The private file
can contain the invented query secret and test IP; share-safe hides them but
retains useful domain names, timings, statuses, counts and findings.
The original file remains unchanged. Never publish a private report, even
if it has undergone default recording-time redaction.

For a database derivative, also try:

```sh
python3 -m wirescope session import invented.jsonl -o invented.wsdb
python3 -m wirescope session verify invented.wsdb
python3 -m wirescope session export invented.wsdb --format html --preview
python3 -m wirescope session export invented.wsdb --private -o private-session.json
python3 -m wirescope session export invented.wsdb --share-safe -o share-session.json
```

Ordinary recording export keeps private mode by default for compatibility;
`session export` defaults to share-safe. Both accept explicit `--private` or
`--share-safe`. JSONL session export is the bounded timeline only; HTML and
JSON include additional summaries. The policy cannot establish that unfamiliar
text, domains or event IDs are anonymous. Review derived data **and filenames**
before sharing. Raw HAR, JSONL, PCAP, database files and attachments remain
private. Use the private and share-safe paths explicitly; never use the
source itself as destination.

## Retention is intentional

Keep only what you need in a private folder. No automatic deletion is promised.
Closing the app or uninstalling it does not clean up captures. Try a proposed
30-day / 10,000-unreferenced-event policy on the invented database:

```sh
python3 -m wirescope session retention set invented.wsdb --max-age-days 30 --max-events 10000
python3 -m wirescope session retention check invented.wsdb --json
```

Setting the policy stores it; checking only previews candidate deletion.
Only add `--apply` after reviewing the candidates on the intended database
and keeping an appropriate backup. Evidence-linked and marker events can be
preserved, so an upper bound is not a guarantee of complete deletion.
A referenced external file is not erased by removing its reference.

## Support checklist / Что приложить к обращению

- WireScope version, operating system, Python version, command name and
  expected vs observed behavior. Replace private paths and identifiers.
- A minimal **invented** event with equivalent structural issue, or specify
  the snapshot version and command above. No full HAR, PCAP, raw JSONL or
  database files. Do not upload secrets or real recordings.
- Inspect error text and screenshots first; crop/redact them locally. Public
  issues are not a private support inbox. For vulnerabilities use SECURITY.md.
- Share-safe не означает анонимность. Перед отправкой самостоятельно
  проверь имена доменов, время, выводы, текст и имена файлов.
  Для воспроизведения лучше использовать синтетическое демо и номер версии.

See [privacy field matrix](PRIVACY-FIELDS.md).
