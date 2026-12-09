#!/usr/bin/env bash
# Inject 1 dylib vào IPA đã decrypt + fake-sign để cài qua TrollStore
# (hoặc Sideloadly/AltStore sẽ re-sign lại bằng cert thật khi sideload).
# Dùng: ./patch_ipa.sh <game.ipa> <DeadCellsCoop.dylib> [output.ipa]
set -euo pipefail

IPA="$1"
DYLIB="$2"
OUT="${3:-DeadCells-patched.ipa}"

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
ldid -S "$APP/Frameworks/$(basename "$DYLIB")"
ldid -S "$APP/$EXEC_NAME"

# Chuẩn bị sẵn cho Phase multiplayer (iOS 14+ yêu cầu khai báo mạng LAN)
plutil -replace NSLocalNetworkUsageDescription \
  -string "Kết nối mạng LAN để chơi co-op" "$APP/Info.plist"

cd "$WORK"
rm -f "$OLDPWD/$OUT"
zip -qyr "$OLDPWD/$OUT" Payload
echo "Done: $OUT"
