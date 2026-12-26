# What a manifest TLS minimum checks

This check compares recorded TLS version labels on explicitly HTTPS/WSS requests against
the approved profile minimum. A TLS label on an HTTP request is not evidence about an HTTPS
request. The recording and session paths apply the same decision to equivalent observations.

For a minimum of TLS 1.2:

| Observations | Decision | Reason |
| --- | --- | --- |
| HTTPS 1.1 + HTTPS version missing | violation | the 1.1 observation alone disproves the minimum |
| HTTPS 1.3 + HTTPS version missing or unrecognised | unevaluable | no counterexample, but coverage is incomplete |
| HTTPS 1.2 + HTTP with a stray 1.0 annotation | pass | the sole applicable record meets the minimum |
| HTTP only, or all secure labels unavailable | unevaluable | no measured secure request |

An optional TLS check may warn instead of failing when evidence is missing; a **confirmed
violation** fails even an optional check. Results describe the input file only. An absent
or unsupported version is not a weakness; a pass does not imply all traffic was observed,
encryption was verified, or cleartext was blocked.
