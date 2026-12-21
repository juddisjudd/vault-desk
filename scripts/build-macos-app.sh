#!/usr/bin/env bash
# Builds dist/VaultDesk.app for the Mac this runs on. The app is not notarized.
# It is signed ad hoc unless CODESIGN_IDENTITY names a certificate in your keychain. With an ad hoc
# signature every rebuild counts as a new app, so macOS asks again before it lets VaultDesk read its Keychain entries.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

cargo build --release -p vault-desk

version="$(cargo metadata --no-deps --format-version 1 | sed -n 's/.*"name":"vault-desk","version":"\([^"]*\)".*/\1/p')"
if [ -z "$version" ]; then
    echo "could not read the version from cargo metadata" >&2
    exit 1
fi

app="dist/VaultDesk.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp target/release/vault-desk "$app/Contents/MacOS/vault-desk"

# The source icon is 256 px, so the icon set stops there.
iconset="$(mktemp -d)/VaultDesk.iconset"
mkdir -p "$iconset"
for spec in 16:16x16 32:16x16@2x 32:32x32 64:32x32@2x 128:128x128 256:128x128@2x 256:256x256; do
    sips -z "${spec%%:*}" "${spec%%:*}" assets/vault-desk.png --out "$iconset/icon_${spec##*:}.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$app/Contents/Resources/VaultDesk.icns"
rm -rf "$(dirname "$iconset")"

cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>VaultDesk</string>
    <key>CFBundleDisplayName</key>
    <string>VaultDesk</string>
    <key>CFBundleIdentifier</key>
    <string>com.vaultdesk.app</string>
    <key>CFBundleExecutable</key>
    <string>vault-desk</string>
    <key>CFBundleIconFile</key>
    <string>VaultDesk</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleShortVersionString</key>
    <string>$version</string>
    <key>CFBundleVersion</key>
    <string>$version</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.utilities</string>
    <key>LSMinimumSystemVersion</key>
    <string>11.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSSupportsAutomaticGraphicsSwitching</key>
    <true/>
</dict>
</plist>
PLIST

codesign --force --sign "${CODESIGN_IDENTITY:--}" "$app"
echo "$root/$app ($version)"
