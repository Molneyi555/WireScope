# Review a Python release candidate without using live traffic

This procedure is for macOS/Linux, Python 3.9+ with venv and bundled pip. It
runs a **trusted** local WireScope wheel, not an arbitrary file sent by someone
else. The review script is included in the source checkout and source
distribution, not installed into the runtime wheel. No GitHub account, admin
rights, packet capture, DNS server, Mac sensor, browser or global install is
needed. The build toolchain is separate from the install check.

**Already have the candidate?** From the unpacked reviewed source, run:

```sh
python3 scripts/offline_wheel_smoke.py /path/to/wirescope-VERSION-py3-none-any.whl
```

Substitute the real wheel filename. If a separate trusted channel supplied its
64-hex SHA-256, append `--sha256 EXPECTED_DIGEST`; mismatch stops **before**
creating the environment or installing anything. A digest reported by this
script identifies the file tested; it does not authenticate a publisher.

**Only have the source tree?** Use the [source-only demo](QUICKSTART.md) first.
To prepare a fresh wheel and sdist without downloading build tools, use an
existing, isolated developer environment with `build`, the required setuptools
backend from `pyproject.toml`, and the backend's wheel dependencies already
available. Build from a clean, reviewed copy with no local capture files.
For example (POSIX shell, new output directory):

```sh
out="$(mktemp -d)"
export SOURCE_DATE_EPOCH=315532800 LC_ALL=C TZ=UTC
python3 -m build --no-isolation --outdir "$out"
python3 scripts/normalize_sdist.py "$out"/*.tar.gz
python3 scripts/offline_wheel_smoke.py "$out"/*.whl
```

If `build` or the backend isn't installed, the recipe cannot create a wheel;
use a trusted wheel or the source-only demo. Do not fetch a random wheel or
disable system protections to make the check pass.

## What success means

The script returns zero only after running the wheel in a new temporary venv
from an empty working directory and disposable home, outside the checkout:

- Explicit wheel install via pip `--no-index --no-deps`, no editable install.
- Imported module resides in this venv; distribution metadata, module
  version, CLI version, filename and bundled public-suffix lookup agree.
- Both console aliases work. The packaged demo emits all 33 expected events
  (pinned canonical digest); share-safe HTML has its synthetic label and does
  not include the invented sensitive query string used in the fixture.
- Filtered watch replay has 5 synthetic snapshots, 1 visibility gap and 2 final
  matches. Budget checks cover measured pass, fail, unavailable and invalid
  outcomes plus supported/unsupported policy versions. Installed Python
  probes cover the HAR and packet SDKs, classic PCAP, a minimal supported PCAPNG and
  minimized SARIF. Across these guarded commands and probes a Python audit
  hook fails on socket or child-process attempts, including caught attempts. That hook is
  a regression tripwire, **not** a system sandbox or a claim about all code paths.
- Uninstall removes both console scripts and the importable package. The
  temporary venv, fixtures and output are cleaned up on normal completion.
  A short JSON receipt prints only the version, wheel digest and test results.

A failed check exits nonzero. `venv/ensurepip` errors mean the local Python
cannot prepare the environment. `wrong CLI version` or a snapshot mismatch
means **do not sign off**: confirm the source and artifact belong together.
Passing does not establish signed Apple distribution, hosted CI status,
iPhone compatibility, or live-monitor fidelity.

## Коротко по-русски

Из папки проверенных исходников запусти
`python3 scripts/offline_wheel_smoke.py /путь/к/файлу.whl`, подставив настоящий
файл. Если есть SHA-256 из отдельного доверенного источника, добавь
`--sha256 ХЕШ`. Скрипт ставит пакет во временное окружение, запускает только
выдуманные примеры, проверяет сохранённый результат и удаляет пакет. Он не
запускает датчики и не читает твой трафик. В ответе `"ok": true` и хеш именно
проверенного файла. Это не сертификат безопасности или подпись Apple.
