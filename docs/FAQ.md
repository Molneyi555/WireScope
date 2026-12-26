# Demo and support FAQ (local draft)

- **Is it an account or paid cloud service?** No account is needed for the
  local CLI demo. Existing downloads/source are required; the demo itself
  does not access the network.
- **Does it decrypt all traffic?** No. System sockets and encrypted packet
  captures cannot reveal arbitrary HTTPS contents. Browser capture applies
  only to the selected browser context; explicit collection can be sensitive.
- **Does 503 prove that the local network is broken?** No. In the demo it is
  an intentionally invented HTTP error, not a DNS or transport failure.
- **Which commands show the demo?** See [Quickstart](QUICKSTART.md) or
  [Русский старт](QUICKSTART-RU.md).
- **Can I safely publish share-safe reports?** Not automatically. Domain
  names, timings, findings and unfamiliar text remain potentially sensitive.
  [Review the policy and reproduction checklist](SAFE-REPRODUCTION.md).
- **Are Mac and iPhone releases signed and available?** The 0.11.1rc1
  candidate is a source preview with local verification, not a signed binary release.
  See [release boundary](RELEASE-BOUNDARY.md). A build or simulator test does
  not imply App Store availability or physical-device validation.
- **I have a problem.** Consult [troubleshooting](TROUBLESHOOTING.md), then
  report the smallest synthetic reproduction and software versions, without
  credentials, actual captures or personal identifiers.
- **Does it delete recordings on exit?** No. Retention and deletion require
  deliberate choices; derivatives do not erase originals.

This draft FAQ is suitable for maintainer review before a discussion/demo
post. No real user reviews, downloads, adoption figures, or support SLA
are asserted.
