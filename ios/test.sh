#!/bin/bash
# Builds and runs the iOS core tests on macOS (no Xcode needed), then type-checks the whole app.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
swiftc -O -target "$(uname -m)-apple-macosx14.0" \
    ZapKey/Protocol.swift ZapKey/MacConnection.swift ZapKey/KeyStore.swift ZapKey/MacSession.swift \
    ../mac/Sources/Core.swift ../mac/Sources/Server.swift Tests/main.swift -o build/ios-core-tests
build/ios-core-tests
swiftc -typecheck -parse-as-library -target "$(uname -m)-apple-macosx14.0" ZapKey/*.swift
echo "All app sources type-check"
