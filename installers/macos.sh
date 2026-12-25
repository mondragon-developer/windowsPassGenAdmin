#!/usr/bin/env bash
set -euo pipefail
trap 'echo "::error title=macOS test package::Stopped at macos.sh line $LINENO"' ERR
arch=$(uname -m)
case "$arch" in
  arm64|x86_64) ;;
  *) echo 'Unsupported architecture' >&2; exit 1 ;;
esac
app=SecurePass-Test.app
binary=Contents/MacOS/SecurePass-Test
stage="$RUNNER_TEMP/dmg-content"
mount="$RUNNER_TEMP/securepass-volume"
installed="$RUNNER_TEMP/installed/$app"
mkdir -p "$stage" "$mount" "$RUNNER_TEMP/installed" packages
dmg="$PWD/packages/SecurePass-1.2.2-dev-macOS-$arch-Test.dmg"
# Local ad-hoc signatures only. No Apple identity or notarization is implied.
ditto "dist/$app" "$stage/$app"
codesign --force --sign - --timestamp=none "$stage/$app"
codesign --verify --deep --strict --all-architectures --verbose=2 "$stage/$app"
actual=$(lipo -archs "$stage/$app/$binary")
if [[ "$actual" != "$arch" ]]; then
  echo "::error::Expected $arch, got $actual"
  exit 1
fi
ln -s /Applications "$stage/Applications"
hdiutil create -volname "SecurePass Test 1.2.2" -srcfolder "$stage" -fs HFS+ -format UDZO "$dmg"
codesign --force --sign - --timestamp=none "$dmg"
codesign --verify --strict --verbose=2 "$dmg"
hdiutil verify "$dmg"
hdiutil attach -readonly -nobrowse -mountpoint "$mount" "$dmg"
trap 'hdiutil detach "$mount"' EXIT
codesign --verify --deep --strict --all-architectures "$mount/$app"
ditto "$mount/$app" "$installed"
hdiutil detach "$mount"
trap - EXIT
codesign --verify --deep --strict --all-architectures --verbose=2 "$installed"
cmp "$stage/$app/$binary" "$installed/$binary"
echo "::notice title=macOS integrity verified::Ad-hoc signatures checked on $arch for disk image, mounted bundle and installed copy. No Developer ID or notarization."
echo "SP_BINARY=$installed/$binary" >> "$GITHUB_ENV"
echo "SP_INSTALLER=$dmg" >> "$GITHUB_ENV"
