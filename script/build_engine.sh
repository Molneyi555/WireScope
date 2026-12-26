#!/bin/zsh

set -euo pipefail
umask 077

SCRIPT_DIR="${0:A:h}"
PROJECT_ROOT="${SCRIPT_DIR:h}"
PYINSTALLER_VENV="${WIRESCOPE_PYINSTALLER_VENV:-/private/tmp/wirescope-pyinstaller-venv}"
PYINSTALLER="$PYINSTALLER_VENV/bin/pyinstaller"
OUTPUT_ROOT="${WIRESCOPE_ENGINE_OUTPUT_ROOT:-$PROJECT_ROOT/.build/wirescope-engine}"
EXPECTED_VERSION="6.17.0"

if [[ ! -x "$PYINSTALLER" ]]; then
    echo "PyInstaller $EXPECTED_VERSION is required at $PYINSTALLER_VENV" >&2
    echo "Prepare it with:" >&2
    echo "  /usr/bin/python3 -m venv $PYINSTALLER_VENV" >&2
    echo "  $PYINSTALLER_VENV/bin/python -m pip install pyinstaller==$EXPECTED_VERSION" >&2
    exit 69
fi

ACTUAL_VERSION="$($PYINSTALLER --version)"
if [[ "$ACTUAL_VERSION" != "$EXPECTED_VERSION" ]]; then
    echo "Expected PyInstaller $EXPECTED_VERSION, found $ACTUAL_VERSION" >&2
    exit 65
fi

if [[ -e "$OUTPUT_ROOT" || -L "$OUTPUT_ROOT" ]]; then
    echo "Engine output already exists; choose a fresh WIRESCOPE_ENGINE_OUTPUT_ROOT." >&2
    exit 73
fi
mkdir -p "${OUTPUT_ROOT:h}"
BUILD_ROOT="$(mktemp -d "${OUTPUT_ROOT:h}/.wirescope-engine-build.XXXXXX")"
trap 'rm -rf "$BUILD_ROOT"' EXIT
mkdir -p "$BUILD_ROOT/config"
cd "$PROJECT_ROOT"
PYTHONHASHSEED=0 PYINSTALLER_CONFIG_DIR="$BUILD_ROOT/config" "$PYINSTALLER" \
    --noconfirm \
    --clean \
    --onedir \
    --name wirescope-engine \
    --paths "$PROJECT_ROOT" \
    --paths "$PROJECT_ROOT/script" \
    --hidden-import review_engine \
    --hidden-import review_har \
    --hidden-import review_compare \
    --add-data "$PROJECT_ROOT/wirescope/data:wirescope/data" \
    --distpath "$BUILD_ROOT/dist" \
    --workpath "$BUILD_ROOT/work" \
    --specpath "$BUILD_ROOT" \
    "$PROJECT_ROOT/macapp/engine_entry.py"

ENGINE="$BUILD_ROOT/dist/wirescope-engine/wirescope-engine"
test -x "$ENGINE"
python3 "$PROJECT_ROOT/script/native_offline_smoke.py" "$ENGINE"
# Preserve installed runtime/build notices with the local frozen engine.
# The resulting manifest explicitly is not publication clearance.
"$PYINSTALLER_VENV/bin/python" "$PROJECT_ROOT/script/collect_engine_notices.py" \
    "$BUILD_ROOT/dist/wirescope-engine/Notices"
# Move only a fully built and verified engine into a previously absent path.
[[ ! -e "$OUTPUT_ROOT" && ! -L "$OUTPUT_ROOT" ]]
mv "$BUILD_ROOT/dist" "$OUTPUT_ROOT"
echo "$OUTPUT_ROOT/wirescope-engine/wirescope-engine is ready (synthetic offline verification)"
