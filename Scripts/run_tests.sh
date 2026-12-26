#!/bin/bash
# 编译并运行独立测试。不依赖 XCTest，也不会改动真实网络：断网流程使用假的链路控制器。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$ROOT/.build"
mkdir -p "$BUILD"

swiftc -swift-version 5 -parse-as-library -module-cache-path "$BUILD/cache-tests" \
    "$ROOT"/Sources/Core/*.swift \
    "$ROOT/Sources/Services/LocalDiagnosticsService.swift" \
    "$ROOT/Sources/Services/LinkController.swift" \
    "$ROOT/Sources/Services/KillSwitchService.swift" \
    "$ROOT/Sources/App/KillSwitchController.swift" \
    "$ROOT/Tests/CoreTests.swift" \
    -o "$BUILD/CoreTests"
"$BUILD/CoreTests"
