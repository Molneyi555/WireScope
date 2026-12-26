PYTHON ?= python3
WIRESCOPE_PYINSTALLER_VENV ?= /private/tmp/wirescope-pyinstaller-venv
TYPECHECK_TARGETS = wirescope/models.py wirescope/artifacts.py wirescope/redact.py wirescope/public_suffix.py wirescope/tracker.py wirescope/assessment.py wirescope/budget.py wirescope/session.py wirescope/session_health.py wirescope/findings_export.py wirescope/query.py wirescope/importers.py wirescope/import_preview.py wirescope/session_report.py wirescope/lifecycle.py wirescope/rules.py wirescope/baseline.py wirescope/manifest.py wirescope/network_check.py wirescope/quality.py wirescope/diagnostics.py wirescope/guide.py wirescope/demo.py wirescope/export_preview.py scripts/release_privacy.py wirescope/watch.py wirescope/watch_demo.py wirescope/watchlist.py scripts/normalize_sdist.py

.PHONY: test check lint typecheck package benchmark release-privacy ci doctor native-test ios-test ios-build apple-test bootstrap-native-engine native-engine native-app native-verify

test:
	PYTHONPYCACHEPREFIX=/private/tmp/wirescope-pycache $(PYTHON) -m unittest discover -s tests -v

check:
	PYTHONPYCACHEPREFIX=/private/tmp/wirescope-pycache $(PYTHON) -m compileall -q wirescope tests scripts

lint:
	$(PYTHON) -m ruff check wirescope tests scripts

typecheck:
	$(PYTHON) -m mypy $(TYPECHECK_TARGETS)

package:
	$(PYTHON) -m build
	@for archive in dist/*.tar.gz; do $(PYTHON) scripts/normalize_sdist.py "$$archive"; done
	$(PYTHON) -m twine check dist/*.whl dist/*.tar.gz

benchmark:
	PYTHONPYCACHEPREFIX=/private/tmp/wirescope-pycache $(PYTHON) -m benchmarks.benchmark_core --quick

release-privacy:
	$(PYTHON) scripts/release_privacy.py
	$(PYTHON) scripts/check_release_version.py

ci: release-privacy lint typecheck check test package

doctor:
	./bin/wirescope doctor

native-test:
	swift test

ios-test:
	swift test --package-path iosapp

ios-build:
	xcodebuild -project iosapp/WireScopeIOS.xcodeproj -scheme WireScopeIOS -sdk iphonesimulator -configuration Debug -derivedDataPath /private/tmp/wirescope-ios-build CODE_SIGNING_ALLOWED=NO build

apple-test: native-test ios-test ios-build

bootstrap-native-engine:
	$(PYTHON) -m venv "$(WIRESCOPE_PYINSTALLER_VENV)"
	"$(WIRESCOPE_PYINSTALLER_VENV)/bin/python" -m pip install --disable-pip-version-check "pyinstaller==6.17.0"

native-engine:
	./script/build_engine.sh

native-app:
	./script/build_and_run.sh

native-verify:
	./script/build_and_run.sh --verify
