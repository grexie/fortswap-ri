#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FORC_BIN="${FORC:-forc}"
if ! command -v "$FORC_BIN" >/dev/null 2>&1; then
  if [ -x "$ROOT_DIR/../fort/target/release/forc" ]; then
    FORC_BIN="$ROOT_DIR/../fort/target/release/forc"
  else
    echo "error: forc binary not found in PATH or ../fort/target/release/forc" >&2
    exit 1
  fi
fi

OUT_DIR="$ROOT_DIR/out"
mkdir -p "$OUT_DIR"

build_contract() {
  local src="$1"
  local name="$2"
  local has_circuits="${3:-0}"
  echo "==> Building $name ($src)"
  local args=(
    build "$ROOT_DIR/$src"
    --storage slots
    --out "$OUT_DIR/$name.wasm"
    --solid "$OUT_DIR/$name.solid"
    --abi "$OUT_DIR/$name.abi.json"
    --layout "$OUT_DIR/$name.layout.json"
  )
  if [ "$has_circuits" = "1" ]; then
    args+=(--circuits "$OUT_DIR/$name.circuits.json")
  fi
  "$FORC_BIN" "${args[@]}"
  local sz wasm_sz
  sz=$(wc -c < "$OUT_DIR/$name.solid" | tr -d ' ')
  wasm_sz=$(wc -c < "$OUT_DIR/$name.wasm" | tr -d ' ')
  if [ "$sz" -gt 65536 ] || [ "$wasm_sz" -gt 65536 ]; then
    echo "ERROR: $name exceeds 65,536 byte Fortitude cap (solid=$sz B, wasm=$wasm_sz B)" >&2
    exit 1
  fi
}

build_contract "contracts/tokens/WFORT.for"                         "WFORT"                              1
build_contract "contracts/tokens/ShieldedFRC34Token.for"            "ShieldedFRC34Token"                 1
build_contract "contracts/tokens/TestShieldedFRC34Token.for"        "TestShieldedFRC34Token"             1
build_contract "contracts/tokens/ScopedPermitFRC20.for"             "ScopedPermitFRC20"                  1
build_contract "contracts/core/ShieldedAssetVault.for"              "ShieldedAssetVault"                 1
build_contract "contracts/v2/FortSwapV2Pair.for"                    "FortSwapV2Pair"                     1
build_contract "contracts/v2/FortSwapV2Factory.for"                 "FortSwapV2Factory"                  0
build_contract "contracts/v2/FortSwapV2Router.for"                  "FortSwapV2Router"                   1
build_contract "contracts/v3/FortSwapV3Pool.for"                    "FortSwapV3Pool"                     0
build_contract "contracts/v3/FortSwapV3Factory.for"                 "FortSwapV3Factory"                  0
build_contract "contracts/v3/FortSwapV3ShieldedPositionManager.for" "FortSwapV3ShieldedPositionManager"  1
build_contract "contracts/v4/FortSwapMathEngine.for"                "FortSwapMathEngine"                 0
build_contract "contracts/v4/FortSwapV4PoolManager.for"             "FortSwapV4PoolManager"              0
build_contract "contracts/v4/hooks/ShieldedDynamicFeeHook.for"      "ShieldedDynamicFeeHook"             0
build_contract "contracts/v4/FortSwapV4Router.for"                  "FortSwapV4Router"                   1

echo ""
echo "All 15 FortSwap RI contracts compiled cleanly (<= 65,536 B each):"
ls -lh "$OUT_DIR"/*.solid "$OUT_DIR"/*.wasm
