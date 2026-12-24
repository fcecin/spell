# 15 — Live WebSocket Rooms, Unified v3 Offline HTML & C99 ASan GC Proof (Experiments 16, 17, 18, 19)

*Status: ALL 4 Experiments (16, 17, 18, and 19) Executed & Passed (`allPassed: true`) across Chrome 159 / Firefox 159 / WebKit 27.2 / GCC C11 ASan+UBSan.*

Drivers:
- [`experiments/exp16_live_ws_and_idempotency.mjs`](../../lab/exp16_live_ws_and_idempotency.mjs)
- [`experiments/exp17_unified_offline_v3_roundtrip.mjs`](../../lab/exp17_unified_offline_v3_roundtrip.mjs)
- [`experiments/exp18_progressive_webgl_and_overlay.mjs`](../../lab/exp18_progressive_webgl_and_overlay.mjs)
- [`experiments/exp19_c99_val_layout_and_gc_probe.c`](../../lab/exp19_c99_val_layout_and_gc_probe.c)

---

## 1. Lazy Opt-In WebSocket Rooms, 64-Socket Saturation & `sys.request` Idempotency (`exp16`)

Faithfully models [`../ces/cesweb/src/progws.js`](https://github.com/fcecin/ces/blob/main/cesweb/src/progws.js) (`maxTotal = 64`, `maxMsg = 65536`, `Origin: null` allowed for sandboxed pages, `HTTP/1.1 503 Service Unavailable` when full, `1009` close on oversized frames) paired with Three-Plane `ces-kernel/2` (`connect-src` locked strictly to the post's own `/live/<slug>`, confined Worker locked to `connect-src 'none'`):

| Verification Assertion | Chrome 159 (Blink) | Firefox 159 (Gecko) | WebKit 27.2 (Safari) |
|---|---:|---:|---:|
| **Zero HN-Hug-of-Death Cliff:** WS upgrade attempts at cold load (`Tab A` + `Tab B`) | **`0`** | **`0`** | **`0`** |
| Sandboxed `Origin: null` accepted by `progws`-style server on explicit `Join Live Room` | **PASS** | **PASS** | **PASS** |
| Confined Worker direct `new WebSocket(...)` blocked (`connect-src 'none'`) | `onerror` | `NS_ERROR_CONTENT_BLOCKED` | `SecurityError` |
| Plane-1 cross-slug `ws://.../@alice/blog/live/secret` blocked by CSP | `onerror` | `NS_ERROR_CONTENT_BLOCKED` | `SecurityError` |
| Two-tab burn pulse (`Tab A -> Server -> Tab B confined Worker -> Safe UI Tree`): `Heat: 35% \| Readers: 2 \| Pulses: 1` | **PASS** (`1969 ms`* bg-tab throttle) | **PASS** (`120 ms`) | **PASS** (`49 ms`) |
| **64/64 Socket Saturation:** Tab C clicks `Join Live Room` -> server returns `503` -> graceful `Live room busy (503) — local mode`, local click STILL works (`Local Clicks: 1`), zero crash | **PASS (`64/64`, `503`)** | **PASS (`64/64`, `503`)** | **PASS (`64/64`, `503`)** |
| **Recovery:** Freeing slots lets Tab C click `Join Live Room` again -> connects cleanly (`Readers: 3`) | **PASS** | **PASS** | **PASS** |

*\*Note on Chrome 159 `1969 ms`: Tab B was backgrounded while Tab A fired the pulse; Chromium throttles background-tab timer/Worker wakeups by ~1–2 s while foreground WebKit (`49 ms`) and Firefox (`120 ms`) propagated instantaneously — a real multi-tab UX detail to keep in mind for live rooms (use `visibilitychange` to snap state immediately when returning to a tab).*

**Protocol & Idempotency Proofs (`exp16` `protocolChecks`):**
- **64 KiB frame cap (`progws.js` `maxMsg = 65536`):** Sending a 70 KiB WS frame triggers exact RFC 6455 close code **`1009`** (`Message Too Big`).
- **Deferred §7 online `blog.comment` idempotency protocol probe:** Demonstrates the idempotency-key deduplication pattern (`{ ok: true, id: "c-1", deduplicated: true }`, rejecting missing keys with `E_NO_IDEMPOTENCY_KEY`); v1 live HTTP Studio Broker `idempotencyKey` deduplication is verified over real HTTP in [`exp13`](./12-EDITOR-AND-PUBLISH-LAB.md) (`saveIdemDedupOk: true`).

---

## 2. Unified Hardened v5 Offline-Editable `.html` Round-Trip (`exp17` v3 — True `file://` Three-Plane Sandbox!)

Closed Audits #7C-C2, #8C-H5/H6/M2/L2, & #9C-H1/M1 completely: **ZERO `new Function` or `eval` ever runs in the outer `file://` window!** Bundles the **full hardened v5.1 reflective engine** (`scratch_01_engine_v2.js`, `61.5 KiB` gz, with generative `T_RECORD`, `(fields td)`, Layered-Mark Chain hygiene, and `FuelError`), pure-JS SHA-256 verification of EVERY unpacked CAS blob, outer `<meta>` CSP pinned strictly by `'sha256-...'` hash (`img-src data:`, `<meta http-equiv="x-dns-prefetch-control" content="off">`, invariant across `v1.html → v2.html`), a **three-plane `<iframe sandbox="allow-scripts" srcdoc>` → confined `blob:` Worker** walking the prototype chain to freeze `['Worker','SharedWorker','BroadcastChannel','importScripts']` fail-closed + pre-bound `_post` + Plane-2 output filtering/caps (`whParentBlocked: true`, `workerHasDom: false`, `nestedWorkerBlocked: true`, `w.onerror`, `MAX_QUEUE=64`, `<= 262 KiB` output cap, bounded DOM render), streaming 4 MiB gzip-bomb rejection verified live in **BOTH** browser & CLI (`browserGzipBombBlocked: true`, `cliGzipBombBlocked: true`, unified `shimu-offline/3` schema matching `exp14`!), split preview/editor panes (`draftSurvivedGuestClick: true`), clean template-string `reExport` (`extJunkStripped: true`), and unbrickable bad-edit recovery (`recoveredFromBadEdit: true`)!

| Metric / Assertion (`file://`, `offline: true`) | Chrome 159 (Blink) | Firefox 159 (Gecko) | WebKit 27.2 (Safari) |
|---|---:|---:|---:|
| **`v1.html` total single-file size (full v5.1 reflective engine + app + locked-down prototype-walk 3-plane sandbox + editor + static fallback)** | **`101.2 KiB`** | **`101.2 KiB`** | **`101.2 KiB`** |
| Zero `new Function`/`eval` in outer `file://` window (`whParentBlocked` / `workerHasDom` / `nestedWorkerBlocked`) | **`true` / `false` / `true`** | **`true` / `false` / `true`** | **`true` / `false` / `true`** |
| 5 MiB gzip bomb rejected cleanly in BOTH browser (0 unhandled rejections) & CLI `html unpack` | **`true` / `true`** | **`true` / `true`** | **`true` / `true`** |
| Unbrickable bad-edit recovery (`recoveredFromBadEdit`) & clicking `+1 Guest` preserves unsaved edits (`draftSurvivedGuestClick`) | **`true` / `true`** | **`true` / `true`** | **`true` / `true`** |
| Clean template-string re-export strips injected browser-extension DOM (`extJunkStripped`) | **`true`** | **`true`** | **`true`** |
| Offline edit (`+ coffee 600`) → re-exported **`v2.html`** size (engine-specific `CompressionStream`) | **`101.8 KiB`** | **`102.1 KiB`** | **`103.1 KiB`** |
| Re-opening `v2.html` offline in fresh tab + clicking `+1 Guest` (`7200 / 3 = 2400`) + Edit intact | **PASS (`2400`)** | **PASS (`2400`)** | **PASS (`2400`)** |
| CLI `html unpack` (`shimu-offline/3`, 4 MiB cap + CAS SHA-256 verify) bit-for-bit round-trip | **PASS** | **PASS** | **PASS** |

---

## 3. ASan + UBSan C99 `Val` ABI & 2-Pass GC Stress Proof (`exp19` v4 — Closing Audit #7B-H4, #8B-H3, & #9B-H3)

Compiled with `gcc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -g` against the exact 24-byte header + 48-byte union layout, `v->rc = 0` fresh-Val baseline, shared `T_SYM`/`T_STR` prefix ABI, Layered-Mark Chain `Val *prev` + interned `sc.sym`, and real `e->keys == e->ikeys` + delayed `ht` `Env` of [`src/c/00_core.c`](https://github.com/fcecin/shimu/blob/main/src/c/00_core.c#L197-L1310):

```json
{"pass":true,"sizeofVal":72,"headerBytes":24,"symHashOffsetExact":true,"envSpilledHt":true,"layeredPrevChainOk":true,"gcRuns":102,"freelistReuses":60,"fuelChurnTripped":1,"allFreedClean":true}
```

- **Exact `00_core.c` ABI proven at compile time:** `_Static_assert(sizeof(Val) == 72)`, `_Static_assert(offsetof(Val, u) == 24)`, AND `_Static_assert(offsetof(Val, u.sym.hash) == offsetof(Val, u.str.hash))` passed with `-Werror` (`u.sym` shares `{ char *s; uz len, cap; u64 hash; }` + `u32 gs_id` = 40 B `<= 48 B`; `u.sc` carries `{ const char *sym; u32 gs_id; u32 mark_id; Env *env; Val *prev; }` = 32 B `<= 48 B`!).
- **Real `00_core.c` `Env` + `v->rc = 0` + interned `sc.sym` + 2-level `prev` chain (`envSpilledHt: true, layeredPrevChainOk: true`):** Mirrors `e->keys == e->ikeys` (never NULL), interned pointer equality via `intern_sym_c` directly on `sc->u.sc.sym`, delayed `ht` at `cap >= 16`, parallel `ikey_gs_ids`/`ikey_stamps` -> `key_gs_ids`/`key_stamps`, walking `sc_inner -> prev (sc_outer)` -> `300`, with full `gc_note_alloc` on grow & all heap strings!
- **Pass-1 `VF_MARK` surviving-child `val_release` + `g_val_free`/`g_env_free` freelists:** Across **102 stress-GC runs**, dead `T_RECORD`, `T_TYPE_CONTRACT`, and dead `T_SYN_CLOSURE` wrapper Pass-1 `val_release` restored surviving `rc` cleanly, freelists recycled **60** `Val`/`Env` nodes cleanly with **0 LeakSanitizer bytes leaked**, and monotonic `g_fuel_alloc_bytes` tripped on a GC-churn bomb!

---

## 4. Progressive WebGL `uHot` Shader Veil + "Leaves the Box" 2D Overlay (`exp18`, Hardened v5)

Honoring the author's `progressive-3d-canvas-demo` progressive 3D pattern directly inside a hardened zero-egress Plane-3 `!world` `sandbox="allow-scripts"` `srcdoc` CSP (now freezing all 7 WebRTC constructors pre-boot, one-shot `booted` guard + `removeEventListener`, `frame-ancestors 'none'`, `nosniff`, `no-referrer`, and `x-dns-prefetch-control: off` per Audit #8A-M5; note `!world` puts self-contained prose inside the Plane-3 iframe so the 2D walker can read live `<h2>` rects!):

| Verification Assertion | Chrome 159 (Blink) | Firefox 159 (Gecko) | WebKit 27.2 (Safari) |
|---|---:|---:|---:|
| Real GLSL `uHot` fragment shader compiles & runs inside zero-egress Plane-3 `srcdoc` (`normalGlActive`) | **`true`** | **`true`** | **`true`** |
| `deviceScaleFactor: 3` clamped to `dpr <= 2` (`dprClampedTo2`) | **`true`** | **`true`** | **`true`** |
| 2D foreground walker layer (`z-index: 3`) has `pointer-events: none` & tracks real `<h2>` `getBoundingClientRect().top` (`shelfY`) | **`118 px`** | **`118 px`** | **`118 px`** |
| Live `MessagePort` burn flare (`uHot: 0.15 -> 0.95`) + `Pause` freezes `rAF` + `Kill` removes iframe (`0` errors) | **PASS** | **PASS** | **PASS** |
| **3D-Off PC Fallback (`no3d=1`, `getContext('webgl') -> null`):** `canvas.hidden = true`, `0` errors, 2D foreground walker still animates across prose! | **PASS (`11` frames)** | **PASS (`10` frames)** | **PASS (`5` frames)** |
| **`prefers-reduced-motion: reduce`:** draws exactly `1` calm still frame and stops `rAF` | **`1` frame** | **`1` frame** | **`1` frame** |
