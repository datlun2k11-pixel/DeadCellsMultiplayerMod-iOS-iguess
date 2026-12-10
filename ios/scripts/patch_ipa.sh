#!/usr/bin/env bash
# Inject 1 dylib vào IPA đã decrypt + fake-sign để cài qua TrollStore
# (hoặc Sideloadly/AltStore sẽ re-sign lại bằng cert thật khi sideload).
# Dùng: ./patch_ipa.sh <game.ipa> <DeadCellsCoop.dylib> [output.ipa]
set -euo pipefail

IPA="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
DYLIB="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
OUT="${3:-DeadCells-patched.ipa}"
case "$OUT" in /*) ;; *) OUT="$PWD/$OUT" ;; esac

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

unzip -q "$IPA" -d "$WORK"
APP="$(ls -d "$WORK"/Payload/*.app | head -1)"
EXEC_NAME="$(plutil -extract CFBundleExecutable raw -o - "$APP/Info.plist")"
echo "App: $APP  (CFBundleExecutable=$EXEC_NAME)"

mkdir -p "$APP/Frameworks"
cp "$DYLIB" "$APP/Frameworks/"

# insert_dylib: thêm LC_LOAD_DYLIB vào binary chính
if ! command -v insert_dylib >/dev/null 2>&1; then
  git clone --depth 1 https://github.com/Tyilo/insert_dylib "$WORK/insert_dylib-src"
  clang -o "$WORK/insert_dylib" "$WORK/insert_dylib-src/insert_dylib/main.c" -framework Security
fi
"$WORK/insert_dylib" --inplace --all-yes \
  "@executable_path/Frameworks/$(basename "$DYLIB")" "$APP/$EXEC_NAME"

# fake-sign (TrollStore chấp nhận ad-hoc; AltStore/Sideloadly sẽ re-sign lại)
ENT="$(cd "$(dirname "$0")" && pwd)/entitlements.plist"
sign_adhoc() {
  if command -v ldid >/dev/null 2>&1; then
    ldid -Sentitlements.plist "$1" 2>/dev/null || ldid -S "$1"
  else
    if [ -f "$ENT" ]; then
      codesign -f -s - --entitlements "$ENT" "$1"
    else
      codesign -f -s - --preserve-metadata=entitlements,requirements "$1"
    fi
  fi
}
sign_adhoc "$APP/Frameworks/$(basename "$DYLIB")"
sign_adhoc "$APP/$EXEC_NAME"

# Chuẩn bị sẵn cho Phase multiplayer (iOS 14+ yêu cầu khai báo mạng LAN)
plutil -replace NSLocalNetworkUsageDescription \
  -string "Kết nối mạng LAN để chơi co-op" "$APP/Info.plist"
# Cho phép xem Documents của game (log tweak) qua Files app / Finder
plutil -replace UIFileSharingEnabled -bool true "$APP/Info.plist"
plutil -replace LSSupportsOpeningDocumentsInPlace -bool true "$APP/Info.plist"

cd "$WORK"
rm -f "$OUT"
zip -qyr "$OUT" Payload
echo "Done: $OUT"
