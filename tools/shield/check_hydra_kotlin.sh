#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
src="$root/V2rayNG/app/src/main/java/com/v2ray/ang/joker/shield"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
command -v kotlinc >/dev/null
command -v java >/dev/null
kotlinc "$src/AiCore.kt" "$src/Sentinel.kt" "$src/HydraDiagnostics.kt" \
    "$src/HydraEvaluation.kt" "$root/tools/shield/HydraKotlinSmoke.kt" \
    -include-runtime -d "$tmp/hydra-smoke.jar"
java -jar "$tmp/hydra-smoke.jar"
