#!/bin/bash
# Builds mac/build/ZapKey.app using only the Xcode Command Line Tools.
#   ./build.sh            build the app
#   ./build.sh test       build and run the protocol tests
#   ./build.sh install    build, copy to ~/Applications, and launch
#   ./build.sh release    build for Apple-silicon and Intel Macs and zip it to ../dist/ZapKey-mac.zip
set -euo pipefail
cd "$(dirname "$0")"

TARGET="$(uname -m)-apple-macosx13.0"

if [[ "${1:-}" == "test" ]]; then
    mkdir -p build
    swiftc -O -target "$TARGET" Sources/Core.swift Tests/main.swift -o build/zapkey-tests
    exec build/zapkey-tests
fi

if [[ "${1:-}" == "release" ]]; then
    # The download on the Releases page: one app that runs on both kinds of Mac. It is signed ad hoc
    # (no certificate), because a certificate made on this Mac means nothing on anyone else's; macOS
    # asks whoever downloads it to approve it once under Privacy & Security.
    OUT="build/release"
    APP="$OUT/ZapKey.app"
    rm -rf "$OUT"
    mkdir -p "$APP/Contents/MacOS"
    for arch in arm64 x86_64; do
        swiftc -O -target "$arch-apple-macosx13.0" Sources/*.swift -o "$OUT/ZapKey-$arch"
    done
    lipo -create "$OUT/ZapKey-arm64" "$OUT/ZapKey-x86_64" -output "$APP/Contents/MacOS/ZapKey"
    rm "$OUT/ZapKey-arm64" "$OUT/ZapKey-x86_64"
    cp Info.plist "$APP/Contents/Info.plist"
    codesign --force --options runtime --sign - "$APP"
    mkdir -p ../dist
    rm -f ../dist/ZapKey-mac.zip
    ditto -c -k --keepParent "$APP" ../dist/ZapKey-mac.zip
    echo "Built ../dist/ZapKey-mac.zip ($(lipo -archs "$APP/Contents/MacOS/ZapKey"))"
    exit 0
fi

APP="build/ZapKey.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS"
swiftc -O -target "$TARGET" Sources/*.swift -o "$APP/Contents/MacOS/ZapKey"
cp Info.plist "$APP/Contents/Info.plist"
# Sign with the local certificate from setup-signing.sh when it exists, so macOS keeps the app's
# Accessibility and Keychain permissions across rebuilds. Otherwise fall back to ad-hoc signing,
# which makes macOS treat every build as a new app.
IDENTITY="ZapKey Local Signing"
if security find-identity -p codesigning 2>/dev/null | grep -q "\"$IDENTITY\""; then
    codesign --force --options runtime --sign "$IDENTITY" "$APP"
    echo "Signed with $IDENTITY"
else
    codesign --force --options runtime --sign - "$APP"
    echo "Signed ad hoc (run ./setup-signing.sh once to keep permissions across rebuilds)"
fi
echo "Built $APP"

if [[ "${1:-}" == "install" ]]; then
    DEST="$HOME/Applications/ZapKey.app"
    mkdir -p "$HOME/Applications"
    pkill -x ZapKey 2>/dev/null || true
    rm -rf "$DEST"
    cp -R "$APP" "$DEST"
    open "$DEST"
    echo "Installed and launched $DEST"
fi
