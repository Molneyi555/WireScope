#!/bin/zsh

set -euo pipefail
umask 077

SCRIPT_DIR="${0:A:h}"
PROJECT_ROOT="${SCRIPT_DIR:h}"
APP_NAME="WireScope"
DIST="$PROJECT_ROOT/dist"
APP_BUNDLE="$DIST/$APP_NAME.app"
MODE="${1:---run}"
ICON_SOURCE="$PROJECT_ROOT/macapp/Assets/WireScope.icns"
LOCALIZATION_CATALOG="$PROJECT_ROOT/macapp/Sources/WireScopeMac/Resources/Localizable.xcstrings"
PYTHON="${WIRESCOPE_REVIEW_PYTHON:-$(command -v python3)}"
BUILD_ROOT=""
REVIEW=0
LOCAL_FULL=0

cleanup() {
    [[ -z "$BUILD_ROOT" ]] || rm -rf "$BUILD_ROOT"
}
trap cleanup EXIT

verify_bundle() {
    local bundle="$1"
    local resources="$bundle/Contents/Resources"
    local info="$bundle/Contents/Info.plist"
    test -x "$bundle/Contents/MacOS/$APP_NAME" || return 65
    test -x "$resources/wirescope-engine/wirescope-engine" || return 65
    test -s "$resources/WireScope.icns" || return 65
    test -s "$resources/ru.lproj/Localizable.strings" || return 65
    cmp "$ICON_SOURCE" "$resources/WireScope.icns" || return 65
    cmp "$PROJECT_ROOT/LICENSE" "$resources/LicenseNotices/LICENSE" || return 65
    cmp "$PROJECT_ROOT/LICENSES/MPL-2.0.txt" "$resources/LicenseNotices/MPL-2.0.txt" || return 65
    cmp "$PROJECT_ROOT/THIRD_PARTY_NOTICES.md" "$resources/LicenseNotices/THIRD_PARTY_NOTICES.md" || return 65
    cmp "$PROJECT_ROOT/macapp/Sources/WireScopeMac/Resources/OfflineDemo.v1.json" \
        "$resources/WireScopeMac_WireScopeMac.bundle/Contents/Resources/OfflineDemo.v1.json" || return 65
    /usr/bin/plutil -lint "$info" || return 65
    [[ "$(/usr/bin/plutil -extract CFBundleIconFile raw "$info")" == "WireScope.icns" ]] || return 65
    /usr/bin/codesign --verify --deep --strict --verbose=2 "$bundle" || return 65
    local -a smoke_args
    smoke_args=("$PROJECT_ROOT/script/native_offline_smoke.py" "$resources/wirescope-engine/wirescope-engine")
    if (( REVIEW )); then
        [[ "$(/usr/bin/plutil -extract CFBundleIdentifier raw "$info")" == "com.molneyi.WireScope.review" ]] || return 65
        [[ -s "$resources/wirescope-engine/REVIEW-ONLY.txt" ]] || return 65
        if /usr/bin/plutil -extract CFBundleDocumentTypes xml1 -o - "$info" >/dev/null 2>&1; then
            echo "Review bundle must not register session files" >&2
            return 65
        fi
        smoke_args+=(--review)
    else
        if (( LOCAL_FULL )); then
            [[ "$(/usr/bin/plutil -extract CFBundleIdentifier raw "$info")" == "com.molneyi.WireScope.local" ]] || return 65
            if /usr/bin/plutil -extract CFBundleDocumentTypes xml1 -o - "$info" >/dev/null 2>&1; then
                echo "Local full candidate must not register session files" >&2
                return 65
            fi
        else
            [[ "$(/usr/bin/plutil -extract CFBundleIdentifier raw "$info")" == "com.molneyi.WireScope" ]] || return 65
        fi
        [[ ! -e "$resources/wirescope-engine/REVIEW-ONLY.txt" ]] || return 65
        "$PYTHON" "$PROJECT_ROOT/script/collect_engine_notices.py" --verify "$resources/wirescope-engine/Notices" || return 65
    fi
    "$PYTHON" "${smoke_args[@]}" || return 65
}

build_app() {
    # Never stop any running app. Keep pre-existing builds intact.
    if [[ -L "$DIST" || ( -e "$DIST" && ! -d "$DIST" ) ]]; then
        echo "Unsafe dist destination" >&2
        return 73
    fi
    if (( ! REVIEW && ! LOCAL_FULL )) && [[ -e "$APP_BUNDLE" || -L "$APP_BUNDLE" ]]; then
        echo "App already exists at $APP_BUNDLE; move it to a safe location before building another full app." >&2
        return 73
    fi
    mkdir -p "$DIST"
    BUILD_ROOT="$(mktemp -d /private/tmp/wirescope-app-build.XXXXXX)"
    local stage="$BUILD_ROOT/WireScope.app"
    local CONTENTS="$stage/Contents"
    local resources="$CONTENTS/Resources"
    local macos="$CONTENTS/MacOS"
    local scratch="${WIRESCOPE_SWIFT_BUILD_PATH:-$BUILD_ROOT/swift-build}"
    local -a swift_flags
    swift_flags=(--scratch-path "$scratch" --manifest-cache none --disable-dependency-cache --disable-automatic-resolution)
    # No package resolution/install step; Package.swift is dependency-free.
    local frozen="$BUILD_ROOT/frozen"
    cd "$PROJECT_ROOT"
    if (( ! REVIEW )); then
        WIRESCOPE_ENGINE_OUTPUT_ROOT="$frozen" "$PROJECT_ROOT/script/build_engine.sh"
    fi
    env CLANG_MODULE_CACHE_PATH="$BUILD_ROOT/clang-cache" \
        SWIFTPM_MODULECACHE_OVERRIDE="$BUILD_ROOT/swift-cache" \
        swift build "${swift_flags[@]}" --product "$APP_NAME"
    local bin_dir
    bin_dir="$(env CLANG_MODULE_CACHE_PATH="$BUILD_ROOT/clang-cache" \
        SWIFTPM_MODULECACHE_OVERRIDE="$BUILD_ROOT/swift-cache" \
        swift build "${swift_flags[@]}" --show-bin-path)"
    local demo_bundle="$bin_dir/WireScopeMac_WireScopeMac.bundle"
    test -s "$demo_bundle/Contents/Resources/OfflineDemo.v1.json"
    mkdir -p "$macos" "$resources"
    ditto "$bin_dir/$APP_NAME" "$macos/$APP_NAME"
    if (( REVIEW )); then
        "$PYTHON" -I -B "$PROJECT_ROOT/script/prepare_review_engine.py" "$resources/wirescope-engine"
    else
        ditto "$frozen/wirescope-engine" "$resources/wirescope-engine"
    fi
    ditto "$ICON_SOURCE" "$resources/WireScope.icns"
    mkdir "$resources/LicenseNotices"
    ditto "$PROJECT_ROOT/LICENSE" "$resources/LicenseNotices/LICENSE"
    ditto "$PROJECT_ROOT/LICENSES/MPL-2.0.txt" "$resources/LicenseNotices/MPL-2.0.txt"
    ditto "$PROJECT_ROOT/THIRD_PARTY_NOTICES.md" "$resources/LicenseNotices/THIRD_PARTY_NOTICES.md"
    xcrun xcstringstool compile "$LOCALIZATION_CATALOG" \
        --output-directory "$resources" \
        --serialization-format binary
    ditto "$demo_bundle" "$resources/WireScopeMac_WireScopeMac.bundle"

    cat > "$CONTENTS/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>WireScope</string>
    <key>CFBundleIdentifier</key>
    <string>com.molneyi.WireScope</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>WireScope</string>
    <key>CFBundleDisplayName</key>
    <string>WireScope</string>
    <key>CFBundleIconFile</key>
    <string>WireScope.icns</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>0.11.1</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>CFBundleLocalizations</key>
    <array>
        <string>en</string>
        <string>ru</string>
    </array>
    <key>CFBundleDocumentTypes</key>
    <array>
        <dict>
            <key>CFBundleTypeExtensions</key>
            <array>
                <string>wsdb</string>
            </array>
            <key>CFBundleTypeName</key>
            <string>WireScope Session</string>
            <key>CFBundleTypeRole</key>
            <string>Viewer</string>
            <key>LSItemContentTypes</key>
            <array>
                <string>com.molneyi.wirescope.session</string>
            </array>
        </dict>
    </array>
    <key>UTExportedTypeDeclarations</key>
    <array>
        <dict>
            <key>UTTypeIdentifier</key>
            <string>com.molneyi.wirescope.session</string>
            <key>UTTypeDescription</key>
            <string>WireScope Session</string>
            <key>UTTypeConformsTo</key>
            <array>
                <string>public.database</string>
                <string>public.data</string>
            </array>
            <key>UTTypeTagSpecification</key>
            <dict>
                <key>public.filename-extension</key>
                <array><string>wsdb</string></array>
            </dict>
        </dict>
    </array>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
    <key>NSSupportsAutomaticGraphicsSwitching</key>
    <true/>
</dict>
</plist>
PLIST

    if (( REVIEW )); then
        # Separate local identity; do not claim the system document UTI or
        # reuse the full app's preferences. Only its synthetic UI is supported.
        /usr/bin/plutil -replace CFBundleIdentifier -string com.molneyi.WireScope.review "$CONTENTS/Info.plist"
        /usr/bin/plutil -replace CFBundleDisplayName -string "WireScope Review" "$CONTENTS/Info.plist"
        /usr/bin/plutil -replace CFBundleName -string "WireScope Review" "$CONTENTS/Info.plist"
        /usr/bin/plutil -remove CFBundleDocumentTypes "$CONTENTS/Info.plist"
        /usr/bin/plutil -remove UTExportedTypeDeclarations "$CONTENTS/Info.plist"
    elif (( LOCAL_FULL )); then
        # The complete local candidate keeps its own launch state and does
        # not change system document associations or the normal app identity.
        /usr/bin/plutil -replace CFBundleIdentifier -string com.molneyi.WireScope.local "$CONTENTS/Info.plist"
        /usr/bin/plutil -replace CFBundleDisplayName -string "WireScope Local" "$CONTENTS/Info.plist"
        /usr/bin/plutil -remove CFBundleDocumentTypes "$CONTENTS/Info.plist"
        /usr/bin/plutil -remove UTExportedTypeDeclarations "$CONTENTS/Info.plist"
    fi
    /usr/bin/plutil -lint "$CONTENTS/Info.plist"
    # Local ad-hoc signature only. Never modify the source or a running bundle.
    /usr/bin/xattr -cr "$stage"
    /usr/bin/codesign --force --deep --sign - "$stage"
    verify_bundle "$stage"

    if (( REVIEW )); then
        local output_dir
        # A local home-level review folder avoids File Provider metadata in
        # Documents-backed project trees. Nothing is installed in Applications.
        output_dir="$(mktemp -d "$HOME/WireScope-Review.XXXXXX")"
        APP_BUNDLE="$output_dir/WireScope Review.app"
    elif (( LOCAL_FULL )); then
        local output_dir
        output_dir="$(mktemp -d "$HOME/WireScope-Full.XXXXXX")"
        APP_BUNDLE="$output_dir/WireScope.app"
    fi
    [[ ! -e "$APP_BUNDLE" && ! -L "$APP_BUNDLE" ]]
    ditto "$stage" "$APP_BUNDLE"

    # Verify the actual delivered app, not only a cleaned copy. The fresh
    # generated bundle may receive FinderInfo during copying; remove only it.
    /usr/bin/xattr -dr com.apple.FinderInfo "$APP_BUNDLE" 2>/dev/null || true
    if ! verify_bundle "$APP_BUNDLE"; then
        echo "Delivered bundle verification failed; use a local non-synced destination." >&2
        return 65
    fi
    # Check a second private copy also preserves the signature and engine.
    local copied="$BUILD_ROOT/copied.app"
    ditto "$APP_BUNDLE" "$copied"
    /usr/bin/xattr -cr "$copied"
    verify_bundle "$copied"
    if (( REVIEW )); then
        echo "Local review app (synthetic features only, existing Python required): $APP_BUNDLE"
    else
        echo "Local full app (ad-hoc signature only): $APP_BUNDLE"
    fi
}

launch_app() {
    /usr/bin/open -n "$APP_BUNDLE"
}

stream_logs() {
    /usr/bin/log stream --style compact --level info --predicate 'process == "WireScope"'
}

case "$MODE" in
    --review|review)
        REVIEW=1
        build_app
        ;;
    --verify-local)
        LOCAL_FULL=1
        build_app
        ;;
    --build|build|--verify|verify)
        build_app
        ;;
    --logs|logs)
        [[ -d "$APP_BUNDLE" ]] || build_app
        pgrep -x "$APP_NAME" >/dev/null 2>&1 || launch_app
        stream_logs
        ;;
    --telemetry|telemetry)
        build_app
        launch_app
        stream_logs
        ;;
    --debug|debug)
        build_app
        exec /usr/bin/lldb -- "$APP_BUNDLE/Contents/MacOS/$APP_NAME"
        ;;
    --run|run)
        build_app
        launch_app
        ;;
    *)
        echo "Usage: $0 [--review|--run|--build|--verify|--verify-local|--debug|--logs|--telemetry]" >&2
        exit 64
        ;;
esac
