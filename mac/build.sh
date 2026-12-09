#!/bin/bash
# Builds mac/build/ZapKey.app using only the Xcode Command Line Tools.
#   ./build.sh            build the app
#   ./build.sh test       build and run the protocol tests
#   ./build.sh install    build, copy to ~/Applications, and launch
set -euo pipefail
cd "$(dirname "$0")"

TARGET="$(uname -m)-apple-macosx13.0"

if [[ "${1:-}" == "test" ]]; then
    mkdir -p build
    swiftc -O -target "$TARGET" Sources/Core.swift Tests/main.swift -o build/zapkey-tests
    exec build/zapkey-tests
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
