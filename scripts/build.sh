#!/usr/bin/env bash
set -euo pipefail

MIN_FORC_MAJOR=0
MIN_FORC_MINOR=9
MIN_FORC_PATCH=4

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

# Enforce minimum forc version (>= 0.9.4) required for native `tag40`/`bytes40`/`address`, `noteset`, `external shielded`, and `custody.emitSealedOutput` (WFORT).
FORC_VER_RAW="$("$FORC_BIN" --version 2>&1 | head -n 1 || true)"
FORC_SEMVER="$(echo "$FORC_VER_RAW" | sed -E 's/^[^0-9]*([0-9]+\.[0-9]+\.[0-9]+).*$/\1/')"
if [[ ! "$FORC_SEMVER" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "error: unable to parse forc version from '$FORC_VER_RAW' (require >= ${MIN_FORC_MAJOR}.${MIN_FORC_MINOR}.${MIN_FORC_PATCH})" >&2
  exit 1
fi
IFS='.' read -r F_MAJ F_MIN F_PAT <<< "$FORC_SEMVER"
version_ok=0
if [ "$F_MAJ" -gt "$MIN_FORC_MAJOR" ]; then
  version_ok=1
elif [ "$F_MAJ" -eq "$MIN_FORC_MAJOR" ] && [ "$F_MIN" -gt "$MIN_FORC_MINOR" ]; then
  version_ok=1
elif [ "$F_MAJ" -eq "$MIN_FORC_MAJOR" ] && [ "$F_MIN" -eq "$MIN_FORC_MINOR" ] && [ "$F_PAT" -ge "$MIN_FORC_PATCH" ]; then
  version_ok=1
fi
if [ "$version_ok" -ne 1 ] && [ "${FORC_ALLOW_UNRELEASED:-0}" != "1" ]; then
  echo "error: forc >= ${MIN_FORC_MAJOR}.${MIN_FORC_MINOR}.${MIN_FORC_PATCH} is required for noteset, external shielded, custody.emitSealedOutput (WFORT), and v0.8.9 artifacts (found: $FORC_VER_RAW)" >&2
  exit 1
fi
echo "==> Using $FORC_VER_RAW ($FORC_BIN)"

OUT_DIR="$ROOT_DIR/out"
mkdir -p "$OUT_DIR"

build_contract() {
  local src="$1"
  local name="$2"
  local has_circuits="${3:-0}"
  echo "==> Building $name ($src)"
  local args=(
    build "$ROOT_DIR/$src"
    -I "$ROOT_DIR/contracts"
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
