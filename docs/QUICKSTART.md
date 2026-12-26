# First report in three commands

This walkthrough uses only invented events. You do not need an account,
administrator access, a browser connection, a native sensor or Internet access.
Start from an existing, trusted WireScope source checkout and Python 3.9+.
The Python demo is portable; the live/native sensors are macOS-specific.

```sh
python3 -m wirescope --version
python3 -m wirescope demo -o example-report.html
python3 -m wirescope demo --format jsonl -o invented.jsonl
```

Open `example-report.html` in your local browser (on Mac: `open example-report.html`).
It is a standalone HTML file with offline tabs, no external assets, and an
explicit **Synthetic demo (not real traffic)** label. Do not visit the displayed
hosts; they are illustrative. Both commands refuse existing destinations.
Choose a new name if you repeat them.

## Three things to learn

* Overview: 8 requests, 2 domains, 2,344,440 transferred bytes, 1,625 ms page
  span. Findings are rule-based observations of the fixture, not a measured
  network or a security verdict.
* Slow resource: 1,480 ms and 1,800,000 bytes for the invented hero image.
  Compare its row in Requests with the Waterfall. The large size is an
  observation, not proof of the cause of the delay.
* Duplicate request: a single duplicate excess among the 8 requests; compare
  the two example product fetches. In Requests, search `shop.example.test`.
  Strict export hides URL paths/query values, so consult the local invented
  JSONL when learning which request was repeated.
* HTTP error: set the status filter to **Errors** to find the one 503 response.
  A 503 is not a DNS or transport failure; the fixture has zero transport failures.

Use [the versioned snapshot contract](DEMO-SNAPSHOT.md) for precise assertions.
[See how private and share-safe differ](SAFE-REPRODUCTION.md). The demo does not
exercise live capture, protected macOS permissions, or real iPhone networking.
For installation/permission issues see [troubleshooting](TROUBLESHOOTING.md).

[Русская инструкция](QUICKSTART-RU.md).

To test an actual release wheel rather than this checkout, see [offline wheel review](OFFLINE-WHEEL.md).
