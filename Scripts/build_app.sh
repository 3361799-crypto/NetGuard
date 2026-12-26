#!/bin/bash
# 构建 dist/NetGuard.app（Release，默认同时包含 arm64 与 x86_64）。只需要 CommandLineTools，不需要 Xcode。
#
#   Scripts/build_app.sh            通用二进制
#   Scripts/build_app.sh --native   只编译当前架构，更快
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$ROOT/.build"
APP="$ROOT/dist/NetGuard.app"
MIN_MACOS="13.0"
VERSION="1.0.0"
BUNDLE_ID="app.netguard.NetGuard"

case "${1:-}" in
    "")       ARCHS=(arm64 x86_64) ;;
    --native) ARCHS=("$(uname -m)") ;;
    *)        echo "未知参数：$1（可用：--native）" >&2; exit 64 ;;
esac

command -v swiftc >/dev/null || { echo "未找到 swiftc，请先运行：xcode-select --install" >&2; exit 1; }

mkdir -p "$BUILD"
SOURCES=()
while IFS= read -r -d '' file; do SOURCES+=("$file"); done \
    < <(find "$ROOT/Sources" -name '*.swift' -print0 | sort -z)

echo "▸ 编译 ${#SOURCES[@]} 个源文件（${ARCHS[*]}）"
PIDS=()
for arch in "${ARCHS[@]}"; do
    swiftc -O -wmo -swift-version 5 -parse-as-library \
        -target "$arch-apple-macosx$MIN_MACOS" \
        -module-name NetGuard \
        -module-cache-path "$BUILD/cache-$arch" \
        "${SOURCES[@]}" -o "$BUILD/NetGuard-$arch" >"$BUILD/$arch.log" 2>&1 &
    PIDS+=($!)
done
swiftc -O -swift-version 5 -module-cache-path "$BUILD/cache-icon" \
    "$ROOT/Scripts/GenerateIcon.swift" -o "$BUILD/GenerateIcon" >"$BUILD/icon.log" 2>&1 &
PIDS+=($!)

FAILED=0
for pid in "${PIDS[@]}"; do wait "$pid" || FAILED=1; done
# CommandLineTools 的兼容库可能不含 x86_64 切片，链接器会提示忽略它；最低系统为 13.0，用不到该库。
cat "$BUILD"/*.log | grep -v 'libswiftCompatibility' >&2 || true
[ "$FAILED" -eq 0 ] || { echo "✗ 编译失败" >&2; exit 1; }

echo "▸ 组装 NetGuard.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
BINARIES=()
for arch in "${ARCHS[@]}"; do BINARIES+=("$BUILD/NetGuard-$arch"); done
lipo -create "${BINARIES[@]}" -output "$APP/Contents/MacOS/NetGuard"
"$BUILD/GenerateIcon" "$APP/Contents/Resources/AppIcon.icns"
printf 'APPL????' > "$APP/Contents/PkgInfo"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key><string>zh-Hans</string>
    <key>CFBundleLocalizations</key><array><string>zh-Hans</string></array>
    <key>CFBundleExecutable</key><string>NetGuard</string>
    <key>CFBundleIconFile</key><string>AppIcon</string>
    <key>CFBundleIdentifier</key><string>$BUNDLE_ID</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleName</key><string>NetGuard</string>
    <key>CFBundleDisplayName</key><string>NetGuard</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>$VERSION</string>
    <key>CFBundleVersion</key><string>1</string>
    <key>LSMinimumSystemVersion</key><string>$MIN_MACOS</string>
    <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
    <key>LSUIElement</key><true/>
    <key>NSHighResolutionCapable</key><true/>
    <key>NSLocalNetworkUsageDescription</key><string>WebRTC 泄露检测会收集本机的局域网候选地址，用于判断网页能否看到它们。</string>
</dict>
</plist>
PLIST
plutil -lint -s "$APP/Contents/Info.plist"

echo "▸ 签名（ad-hoc）"
xattr -cr "$APP"
codesign --force --deep --sign - "$APP"
codesign --verify --deep --strict "$APP"

echo "✓ 完成：$APP（$(lipo -archs "$APP/Contents/MacOS/NetGuard")）"
