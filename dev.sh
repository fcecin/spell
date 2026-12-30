#!/bin/sh
# dev.sh — Self-sufficient recursive Shimu + spell dev & demo harness.
# Lets you build, run, learn, and develop `spell` 100% inside this repository
# without ever modifying ~/shimu or polluting ~/.shimu/ext.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
DEPS_SHIMU="$ROOT/.deps/shimu"
SHIMU_COMMIT="${SHIMU_COMMIT:-ea60fee3fd038ecdcec4787a7f8cb754919555a1}"

find_shimu() {
  if [ -n "${SHIMU_BIN:-}" ] && [ -x "${SHIMU_BIN}" ]; then
    printf '%s\n' "$SHIMU_BIN"
  elif [ -x "$DEPS_SHIMU/shimu" ]; then
    printf '%s\n' "$DEPS_SHIMU/shimu"
  elif command -v shimu >/dev/null 2>&1; then
    command -v shimu
  elif [ -x "$ROOT/../shimu/shimu" ]; then
    printf '%s\n' "$ROOT/../shimu/shimu"
  else
    return 1
  fi
}

require_shimu() {
  SHIMU=$(find_shimu) || { echo "shimu not found — run: ./dev.sh bootstrap" >&2; exit 1; }
}

cmd_bootstrap() {
  mkdir -p "$ROOT/.deps"
  if [ -d "$DEPS_SHIMU/.git" ]; then
    echo "Fetching pinned Shimu commit $SHIMU_COMMIT in $DEPS_SHIMU..."
    git -C "$DEPS_SHIMU" fetch --depth 1 origin "$SHIMU_COMMIT"
    git -C "$DEPS_SHIMU" checkout -q "$SHIMU_COMMIT"
  else
    echo "Cloning Shimu (pinned at $SHIMU_COMMIT) into $DEPS_SHIMU..."
    git clone --no-checkout --filter=blob:none https://github.com/fcecin/shimu.git "$DEPS_SHIMU"
    git -C "$DEPS_SHIMU" checkout -q "$SHIMU_COMMIT"
  fi
  "$DEPS_SHIMU/shimu" --verify
  echo "Ready: $DEPS_SHIMU/shimu ($SHIMU_COMMIT)"
}

export SPELL_ROOT="$ROOT"
export SHIMU_EXT_PATH="$ROOT/ext${SHIMU_EXT_PATH:+:$SHIMU_EXT_PATH}"

cmd="${1:-help}"
if [ $# -gt 0 ]; then shift; fi

case "$cmd" in
  bootstrap)
    cmd_bootstrap
    ;;
  shimu)
    require_shimu
    exec "$SHIMU" "$@"
    ;;
  spell)
    require_shimu
    exec "$SHIMU" -x ext run spell "$@"
    ;;
  machine)
    require_shimu
    exec "$SHIMU" "$ROOT/ext/spell/runner.shimu" "$@"
    ;;
  cloud)
    require_shimu
    exec "$SHIMU" "$ROOT/ext/spell/cloud_runner.shimu" "$@"
    ;;
  desktop)
    require_shimu
    export SHIMU_BIN="$SHIMU"
    exec node "$ROOT/host/desktop.mjs" "$@"
    ;;
  native)
    if [ ! -x "$ROOT/native/spell-native" ] || \
       [ "$ROOT/native/spell_native.c" -nt "$ROOT/native/spell-native" ] || \
       [ "$ROOT/native/wasm_vm.c" -nt "$ROOT/native/spell-native" ] || \
       [ "$ROOT/native/ws_client.c" -nt "$ROOT/native/spell-native" ]; then
      make -C "$ROOT/native" spell-native
    fi
    exec "$ROOT/native/spell-native" "$@"
    ;;
  web)
    node "$ROOT/web/build.mjs" "$@"
    echo "Built: $ROOT/web/index.html (serve over http://127.0.0.1 for Web Worker isolation; file:// uses in-process fallback)"
    ;;
  magic-build)
    node "$ROOT/magic/build.mjs" "$@"
    echo "Built: $ROOT/magic/index.html (run ./dev.sh magic to serve over http://127.0.0.1:4319/ with Web Worker isolation)"
    ;;
  magic)
    if [ -n "${SHIMU_ENGINE_JS:-}" ] || [ -f "$DEPS_SHIMU/src/web/01_engine.js" ] || [ -f "$ROOT/../shimu/src/web/01_engine.js" ]; then
      node "$ROOT/magic/build.mjs"
    elif [ -f "$ROOT/magic/index.html" ]; then
      echo "Note: Shimu web source tree not found locally — serving prebuilt magic/index.html (run ./dev.sh bootstrap to rebuild)." >&2
    else
      echo "magic/index.html missing and Shimu source tree not found — run: ./dev.sh bootstrap" >&2
      exit 1
    fi
    exec node "$ROOT/magic/serve.mjs" "$@"
    ;;
  pages)
    if [ "${CONFIRM_PAGES:-0}" != "1" ]; then
      echo "Refusing force-push to gh-pages without CONFIRM_PAGES=1 (run: CONFIRM_PAGES=1 ./dev.sh pages)" >&2
      exit 1
    fi
    TMP_P=$(mktemp -d)
    trap 'rm -rf "$TMP_P"' EXIT
    node "$ROOT/magic/build.mjs"
    node "$ROOT/web/build.mjs" --pages "$TMP_P"
    mkdir -p "$TMP_P/magic"
    cp "$ROOT/magic/index.html" "$TMP_P/magic/index.html"
    (cd "$TMP_P" && git init -q -b gh-pages && git add -A && git commit -q -m "deploy: SPELL/1 Sea Browser, Magic Glass & spell-atlas/1 mirror" && git push -f git@github.com:fcecin/spell.git gh-pages:gh-pages)
    echo "Deployed -> https://fcecin.github.io/spell/  &  https://fcecin.github.io/spell/magic/  &  atlas.json"
    ;;
  atlas)
    exec node "$ROOT/host/atlas.mjs" "$@"
    ;;
  discover)
    require_shimu
    export SHIMU_BIN="$SHIMU"
    exec node "$ROOT/host/lichen_net.mjs" discover "$@"
    ;;
  archive)
    require_shimu
    export SHIMU_BIN="$SHIMU"
    exec node "$ROOT/host/lichen_net.mjs" archive "$@"
    ;;
  wind)
    require_shimu
    export SHIMU_BIN="$SHIMU"
    exec node "$ROOT/host/lichen_net.mjs" wind "$@"
    ;;
  deploy-ces)
    exec node "$ROOT/ces/deploy.mjs" "$@"
    ;;
  e2e-ces)
    exec node "$ROOT/ces/e2e_local_ces.mjs" "$@"
    ;;
  showcase)
    exec node "$ROOT/lab/live_showcase.mjs" "$@"
    ;;
  test)
    require_shimu
    export SHIMU_BIN="$SHIMU"
    if [ -z "${SHIMU_ENGINE_JS:-}" ]; then
      for _sd in "$DEPS_SHIMU" "$ROOT/../shimu" "$(dirname "$SHIMU")" "$HOME/shimu"; do
        if [ -f "$_sd/src/web/01_engine.js" ]; then
          export SHIMU_ENGINE_JS="$_sd/src/web/01_engine.js"
          [ -z "${SHIMU_WASM:-}" ] && [ -f "$_sd/dist/shimu.wasm" ] && export SHIMU_WASM="$_sd/dist/shimu.wasm"
          [ -z "${SHIMU_WASM_HOST_JS:-}" ] && [ -f "$_sd/src/web/03_wasm_host.js" ] && export SHIMU_WASM_HOST_JS="$_sd/src/web/03_wasm_host.js"
          break
        fi
      done
    fi
    echo "=== Checking Shimu extension syntax & discovery ==="
    "$SHIMU" --check "$ROOT/ext/spell/vmsdk.shimu"
    "$SHIMU" --check "$ROOT/ext/spell/machine.shimu"
    "$SHIMU" --check "$ROOT/ext/spell/boot.shimu"
    "$SHIMU" --check "$ROOT/ext/spell/sea.shimu"
    "$SHIMU" --check "$ROOT/ext/spell/cloud.shimu"
    "$SHIMU" --check "$ROOT/ext/spell/iso_worker.shimu"
    "$SHIMU" --check "$ROOT/ext/spell/cloud_runner.shimu"
    "$SHIMU" --check "$ROOT/ext/spell/desktop_win.shimu"
    "$SHIMU" --check "$ROOT/ext/spell/runner.shimu"
    "$SHIMU" --check "$ROOT/host/harness.shimu"
    "$SHIMU" --check "$ROOT/magic/mcp.shimu"
    "$SHIMU" --check "$ROOT/ext/spell/ext.shimu"
    "$SHIMU" --check "$ROOT/ext.shimu"
    "$SHIMU" -x ext check spell
    "$SHIMU" -x ext run spell info >/dev/null
    echo "=== Running SPELL/1 Normative Conformance Suite (TV-01..TV-17) ==="
    "$SHIMU" "$ROOT/spec/conformance_test.shimu"
    echo "=== Running Counterfactual #! shard / #! loom / #! prism & Multi-Ref Seal Suite ==="
    "$SHIMU" "$ROOT/ext/spell/test_loom_prism.shimu"
    echo "=== Running Headless VM-SDK & Self-Rewriting Machine Suite ==="
    "$SHIMU" "$ROOT/ext/spell/test_machine.shimu"
    echo "=== Running 11-World Distributed Sea Swarm Suite (exp16) ==="
    SPELL_OFFLINE="${SPELL_OFFLINE:-0}" "$SHIMU" "$ROOT/lab/exp16_sea_swarm.shimu"
    echo "=== Running 7-Language Zoo & 5-Layer Bootstrap Suite (exp17) ==="
    "$SHIMU" "$ROOT/lab/exp17_language_zoo.shimu"
    echo "=== Running Live Spell->Shimu->C99->WASM32 JIT Suite (exp18) ==="
    "$SHIMU" "$ROOT/lab/exp18_wasm_jit.shimu"
    echo "=== Running 7-Pin Local Cloud & Black Hole Suite (exp19) ==="
    "$SHIMU" "$ROOT/lab/exp19_local_cloud.shimu"
    echo "=== Running Native MCP JSON-RPC 2.0 Suite for magic (exp20) ==="
    SPELL_NO_EXTERNAL_PUBLISH=1 "$SHIMU" "$ROOT/lab/exp20_magic_mcp.shimu"
    echo "=== Checking JS syntax across host/, web/, magic/, ces/, native/ & lab/ ==="
    for f in "$ROOT"/host/*.mjs "$ROOT"/host/*.js "$ROOT"/web/*.mjs "$ROOT"/web/*.js "$ROOT"/magic/*.mjs "$ROOT"/magic/*.js "$ROOT"/ces/*.mjs "$ROOT"/native/*.mjs "$ROOT"/lab/*.mjs "$ROOT"/lab/flagship/*.mjs "$ROOT"/lab/r0_ref/*.js "$ROOT"/lab/scratch_01_engine_v2.js; do
      [ -f "$f" ] && node --check "$f"
    done
    if [ -f "$ROOT/host/test_host.mjs" ]; then
      echo "=== Running host/ Worker security, SSRF & Tier-0 JS suite ==="
      node "$ROOT/host/test_host.mjs"
    fi
    if [ -f "$ROOT/host/test_atlas.mjs" ]; then
      echo "=== Running host/ spell-atlas/1 & spell-pack/1 DAG suite ==="
      node "$ROOT/host/test_atlas.mjs"
    fi
    if [ -f "$ROOT/host/test_desktop.mjs" ]; then
      echo "=== Running host/ Native Desktop Host suite ==="
      node "$ROOT/host/test_desktop.mjs"
    fi
    if [ -f "$ROOT/host/test_lichen_net.mjs" ]; then
      echo "=== Running host/ Decentralized CES + Lichen Plane & /c/ /k/ Policy suite ==="
      node "$ROOT/host/test_lichen_net.mjs"
    fi
    if [ -f "$ROOT/lab/flagship/test_whisper.mjs" ]; then
      echo "=== Running lab/flagship/ Whisper in the Wind WASM32 suite ==="
      node "$ROOT/lab/flagship/test_whisper.mjs"
    fi
    if [ -f "$ROOT/magic/test_serve.mjs" ]; then
      echo "=== Running magic/serve.mjs security & closed-loop suite ==="
      node "$ROOT/magic/test_serve.mjs"
    fi
    if [ -f "$ROOT/native/test_native.mjs" ] && command -v cc >/dev/null 2>&1; then
      echo "=== Running native/ Pure-C99 SPELL Runtime, ASan/UBSan Fuzz & WS suite ==="
      node "$ROOT/native/test_native.mjs"
    fi
    echo "=== Running Node lab suite (exp14) ==="
    node "$ROOT/lab/exp14_ai_resident_and_cli_inspect.mjs" >/dev/null
    LUAJIT="${LUAJIT_BIN:-$(command -v luajit 2>/dev/null || true)}"
    if [ -z "$LUAJIT" ] && [ -x "$ROOT/../pc/cesdk/vendor/luajit/src/luajit" ]; then
      LUAJIT="$ROOT/../pc/cesdk/vendor/luajit/src/luajit"
    fi
    if [ -n "$LUAJIT" ] && [ -x "$LUAJIT" ]; then
      echo "=== Running CES zero-VPS LuaJIT service suite (ces/test_spell_service.lua) ==="
      "$LUAJIT" "$ROOT/ces/test_spell_service.lua"
      echo "=== Running LuaJIT lab suite (exp20) ==="
      "$LUAJIT" "$ROOT/lab/exp20_server_lua_sandbox_test.lua"
    fi
    echo "ALL SPELL DEV CHECKS PASSED!"
    ;;
  help|-h|--help)
    cat <<'EOF'
spell self-contained dev & demo harness (./dev.sh)

Usage:
  ./dev.sh desktop [args]   Launch zero-chrome native Linux desktop host (Wayland/X11/Headless)
  ./dev.sh native [args]    Build & run zero-Node/zero-V8 pure-C99 standalone SPELL runtime
  ./dev.sh magic            Start zero-chrome Magic Glass (http://127.0.0.1:4319/) + live WS rooms & MCP
  ./dev.sh atlas <cmd>      Build, search, inspect, verify, pack, or merge spell-atlas/1 catalogs
  ./dev.sh discover [opts]  Walk CES rocks, Lichen archives & federated /peers into spell-discovery/1
  ./dev.sh archive <cmd>    Publish, ls, verify, get, fund signed Lichen spell archives & commons tithe
  ./dev.sh wind <cmd>       Mint opaque lichen:r1:... rooms & bridge live whispers to CES WS chan
  ./dev.sh deploy-ces       Package /c/ runtime blobs & deploy zero-VPS CES service (default: --build-only)
  ./dev.sh e2e-ces          Run full real-stack CES + cesweb + 2-tab headless Chrome multiplayer E2E
  ./dev.sh magic-build      Rebuild standalone magic/index.html
  ./dev.sh cloud            Launch native multi-window 7-Pin Local Cloud (#! sea)
  ./dev.sh machine          Launch live native VM-SDK window (Invaders / Sheet / X-Ray / Mode40)
  ./dev.sh web              Rebuild zero-server web/index.html (Engine Room)
  ./dev.sh pages            Deploy web/ + magic/ to gh-pages
  ./dev.sh bootstrap        Clone/verify Shimu locally into .deps/shimu/ (zero touch to ~/shimu)
  ./dev.sh showcase         Launch Landmark #1 (4-exhibit interactive browser showcase)
  ./dev.sh spell [cmd...]   Run `shimu -x ext run spell ...` live from ./ext/spell/
  ./dev.sh shimu [args...]  Run Shimu with SHIMU_EXT_PATH="$PWD/ext"
  ./dev.sh test             Verify extension, conformance, VM-SDK, Local Cloud, MCP, and JS suites
EOF
    ;;
  *)
    echo "dev.sh: unknown command '$cmd' (try: ./dev.sh --help)" >&2
    exit 1
    ;;
esac
