#!/bin/bash
# One-time setup: creates a self-signed code-signing certificate called "ZapKey Local Signing" in
# your login keychain. build.sh then signs ZapKey with it, so macOS recognises each rebuild as the
# same app and keeps its Accessibility and Keychain permissions.
#
# The certificate is only meaningful on this Mac. When codesign asks to use the key, choose
# "Allow" rather than "Always Allow": that way nothing can sign as ZapKey without your password.
#
# To undo: delete "ZapKey Local Signing" (certificate and private key) in Keychain Access.
set -euo pipefail

NAME="ZapKey Local Signing"
if security find-identity -p codesigning 2>/dev/null | grep -q "\"$NAME\""; then
    echo "\"$NAME\" already exists."
    exit 0
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
PASS="$(/usr/bin/openssl rand -hex 16)"

/usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
    -keyout "$TMP/key.pem" -out "$TMP/cert.pem" -subj "/CN=$NAME" \
    -addext "keyUsage=critical,digitalSignature" \
    -addext "extendedKeyUsage=critical,codeSigning" \
    -addext "basicConstraints=critical,CA:false" 2>/dev/null
/usr/bin/openssl pkcs12 -export -inkey "$TMP/key.pem" -in "$TMP/cert.pem" \
    -out "$TMP/id.p12" -passout "pass:$PASS" -name "$NAME"
# -x: the private key can't be exported from the keychain again.
security import "$TMP/id.p12" -k "$HOME/Library/Keychains/login.keychain-db" -P "$PASS" -x -T /usr/bin/codesign
echo "Created \"$NAME\" in your login keychain."
