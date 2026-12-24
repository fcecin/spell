# Cold Audit #1C — CES Economics, Storage Physics & Incentive Failure Modes

*Raw unedited findings from cold isolated subagent (`CES Economics Skeptic`) on `00-SUBSTRATE-PHYSICS.md`, `01-AUTOPSY-FEAT-KERNEL-RINGS.md`, and `02-KERNEL-ABI-SPEC.md` (v1).*

---

## 1. CAS Link-Rot, Rent Tragedy & Cold-Start Wipes

**Failure mode:** `/p/cas/<sha256>` is *ownerless*, not *free*. Moving Ring 1–3 interpreters out of `@wizard`'s blog KV solves single-author abandonment by replacing it with a textbook **public-goods free-rider trap**: every blogger assumes someone else is topping up `01_engine.js` or `bloggerish`, while their own fuel budget only funds their Lua service.
- **Chain fragility scales geometrically:** `02-KERNEL-ABI-SPEC.md` enforces fail-closed upfront verification up to `MAX_DEPTH = 8`. If a Ring-4 post depends on $k$ independent CAS rings each with survival probability $p$, whole-post survival is $p^k$; one expired intermediate ring bricks the post completely.
- **Local-node locality & wipes:** `00-SUBSTRATE-PHYSICS.md` §2 notes `ces.file_read("/p/cas/" .. sha, off, len, 0)` reads **only off the local CES node** and refuses paid retrieval (`max_price_per_kb = 0`). If a CAS blob expires on Node A while alive on Node B, or Node A wakes cold after a disk wipe/migration, `ces.file_read` returns `ENOENT` and every post on Node A hard-halts.

**Concrete fixes:**
1. **Automatic Dependency Keepalive:** Every blog `server.lua` stores its transitive `deps[]` CAS hashes and runs a wake-time / `ces.every` `ces.file_stat` sweep. Whenever `ttl_s < T_min` (e.g., 30 days), auto-deposit a small rent top-up (`ces.file_deposit`) from blog fuel or siphon 5–10% of incoming keeps/tips into `deps[]` rent.
2. **Untrusted-Transport Hydration:** Because SHA-256 verification makes retrieval transport untrusted, never treat local `/p/cas/` as a single point of failure:
   - Keep a compact gzipped recovery manifest (or gossip/peer mirror lookup) so a cold/wiped node can re-hydrate (`ces.file_create` + `file_write` + `file_deposit`) from a peer node or Studio client pushing the verified blob back to `/p/cas/<sha256>`.
   - Let Layer 0 accept an ordered read fallback list (`primary gateway -> peer CES gateway -> Studio local cache`).

---

## 2. The `progws.js` 64-Socket HN Cliff & Per-Blog Cache Amplification

**Failure mode A — Instant Hug-of-Death:** `02-KERNEL-ABI-SPEC.md` §6–§7 puts `sys.read(ref)` (loading `/p/cas/` rings) onto `wss://.../live/<slug>` through `progws.js`. Yet `00-SUBSTRATE-PHYSICS.md` §1.4 proves `progws.js` caps the **entire `cesweb` gateway** at `maxTotal = 64` concurrent sockets (`maxPerIp = 16`, `idleMs = 600000`, `maxMs = 1800000`).
- When a `#!bloggerish` post hits Hacker News with **500 concurrent readers**, readers #1–#64 hold persistent sockets for telemetry/presence; **readers #65–#500 (87.2%) receive `503 gateway socket pool is full` and cannot even boot a static essay**, while also blacking out WebSockets for every other app on `cesweb`.
- Compare against HTTP `GET` hitting `cesweb`'s **64 MiB RAM micro-cache** (`service_proxy.js`, up to 3,600 s TTL): **10,000+ readers/sec, 0 WebSockets, 0 Lua wakeups.**

**Failure mode B — Per-Blog Cache Amplification:** `02-KERNEL-ABI-SPEC.md` §2 uses `<script src="<mount>/k/<boot_sha256>.js">`. Because `cesweb`'s micro-cache keys on full URL, $N = 1{,}000$ blogs serving `01_engine.js` (51 KB gz / 225 KB raw) under `/@<user>/blog/k/<sha>.js` consume **$N \times S$ = 51 MiB gz (or 225 MiB raw — 3.5× the entire 64 MiB cache!)**, trigger $1{,}000\times$ Lua wakeups/hr, and shatter cross-blog browser caching.

**Concrete fixes:**
1. **Hard-split Cold Boot/CAS from Hot Presence:** Booting and `sys.read("cas:...")` MUST use **HTTP**, never WebSockets. Make `wss://.../live/<slug>` strictly optional/lazy for live room features, degrading gracefully to read-only on `503`.
2. **Global Content-Addressed URL Namespace ($O(S)$, not $O(N \cdot S)$):**
   - **Zero-`cesweb`-patch path:** Serve all CAS blobs from ONE canonical gateway service URL (e.g., `/@ces/cas/k/<sha256>.js`) using a tiny classic-`<script>` JSONP-style data envelope (`__cesCas("<sha>", "<b64>")`) with `Content-Type: text/javascript`, `Content-Encoding: gzip`, and `Cache-Control: public, max-age=3600`. Works under opaque `null` origin + `nosniff` + zero CORS, hits the 64 MiB RAM cache once globally, and Layer 0 verifies `sys.sha256()` before executing.
   - **Preferred 3-line `cesweb` patch:** Emit `Access-Control-Allow-Origin: *` exclusively on `/p/cas/<64-hex>` in `file_cache.js` (ownerless, public, zero-price, cookie-less). Then sandboxed pages `fetch("/p/cas/<sha>")` directly from `cesweb`'s **256 MiB disk `FileCache`** with **0 Lua wakeups ever** — even on cold RAM misses.

---

## 3. Lua Gzip Non-Existence, Hash-Identity Trap & RSS Double-Billing

**Failure mode:**
1. **No `zlib` in `cesluaworkerd`:** `install_ces_api` (`00-SUBSTRATE-PHYSICS.md` §2) has zero compression primitives. `server.lua` cannot gzip `01_engine.js` (225,228 B) on the fly; pure-Lua DEFLATE would burn compute budget and bloat `server.lua`.
2. **CAS Hash vs. Gzip Identity Mismatch:** If `/p/cas/` stores raw bytes, every transfer pays 4.4× wire weight (225 KB vs. 51 KB). If it stores pre-gzipped bytes under `sha256(raw)`, `server.lua` cannot find the file by raw hash without a sidecar index; if stored under `sha256(gz)`, non-deterministic gzip headers (`mtime`, OS byte, level) break global deduplication across publishers.
3. **Lua RSS Double-Billing:** Caching 20 CAS blobs in a Lua table (~3–4.5 MiB raw + Lua string interning + 2× GC headroom = **8–15 MiB RSS**) pays continuous compute RAM billing for data already cached in `cesweb` (64 MiB RAM / 256 MiB disk) and readable locally via `ces.file_read` (1 MiB/call).

**Concrete fixes:**
1. **Store Canonical Pre-Gzipped Blobs at `sha256(wire_bytes)`:** Publish large cells (> 8 KiB) with deterministic gzip (`gzip -9n`, OS byte `0x03`). Store verbatim at `/p/cas/<sha256(gz)>`. `server.lua` serves the raw bytes with `Content-Encoding: gzip` (or binary flag `0x01`) at **0 CPU cost**. Layer 0 checks `sha256(wire_bytes) === ref` **before** calling `DecompressionStream("gzip")` (blocking zip-bomb DoS) and caps decompressed output (e.g., 4 MiB).
2. **Zero-Retention Streaming in Lua:** Never cache CAS blobs in Lua globals. Read via `ces.file_read` on miss, emit to `cesweb`'s 1-hour HTTP micro-cache, drop references, and let `server.lua` hibernate at baseline RSS.

---

## 4. Royalty Stripping Theater vs. Schelling-Point Economics

**Failure mode:** Client-side code is readable plaintext.
- If `author`/`royalty_bp` live in blog metadata instead of the CAS hash, `@mallory` wraps `@wizard`'s exact `cas:<sha>` with `royalty_bp = 0` or her own pubkey.
- Even if embedded in the blob, `@mallory` edits 1 byte (`royalty_bp = 0`), publishes `cas:<sha_fork>`, and maps her blog's `$PATH["shimu"]` to `cas:<sha_fork>`. Readers see `#!shimu` and never notice.
- At `MAX_DEPTH = 8`, uncapped additive `royalty_bp` can exceed 100%, and micro-tips fragmented across 6 `ces.transfer` calls lose value to fee/dust floors.

**Concrete fixes (Incentive-Compatible Equilibrium, Not DRM):**
1. **Signed In-Blob Provenance + Studio Verification:** Embed an Ed25519-signed header (`author`, `royalty_bp`, `sig`) inside canonical CAS cells. Studio's Veil badges canonical signed hashes ("Verified `@wizard`") vs. unverified forks.
2. **Make Canonical Cheaper Than Forking:** Keep total ancestor royalties strictly capped (e.g., `<= 1500 bp` / 15%, normalized proportionally, skipping sub-dust payouts) and auto-route a slice (e.g., 20% of royalties) directly into `ces.file_deposit` on that CAS hash. Stripping a 3% occasional tip forces `@mallory` to pay **100% of `/p/cas/` rent alone**, forfeit global browser/`cesweb` cache hits, and trigger an "Untrusted Fork" badge.
3. **Broker-Side Payout Enforcement:** Compute and execute royalty splits in Studio's native `shimu` broker (outside both sandbox JS and `@mallory`'s `server.lua`).

---

## 5. Offline Single-File HTML Export: Exact Byte Budget & WhatsApp Reality

Using measured sizes (`00-SUBSTRATE-PHYSICS.md` §3, `02-KERNEL-ABI-SPEC.md` §1) and grounded estimates for unbuilt userland rings:

| Component | Raw Bytes | Gzip-9 | Gzip+Base64 (+33.3%) |
|---|---:|---:|---:|
| HTML shell + Veil chrome | ~3 KB | ~1.5 KB | (raw ~2 KB) |
| Layer 0 (`boot.js`) | ~8 KB (6–10 KB) | ~3 KB | (raw ~8 KB) |
| `01_engine.js` (measured) | **225.2 KB** | **51.0 KB** | **68.0 KB** |
| `bloggerish` (est., vs. 79.6 KB monolith) | ~20 KB | ~6.5 KB | ~8.7 KB |
| `paper-editor` (est., editable export only) | ~25 KB | ~8.0 KB | ~10.7 KB |
| Post body (prose + inline SVG/JSON) | ~15 KB | ~5.0 KB | ~6.7 KB |
| **Full Editable Bundle Total** | **~296 KB** | **~66–71 KB** (joint gz) | **~98–104 KB** |
| **Read-Only `#!bloggerish` (tree-shaken)** | **~46 KB** | **~16 KB** | **~29 KB** |

**Two real traps (neither is WhatsApp's 2 GB file limit):**
1. **Mobile WhatsApp WebView execution kill:** Opening `.html` inside iOS/Android WhatsApp QuickLook/WebView disables JS, `DecompressionStream`, and `blob:` Workers; `<meta http-equiv="Content-Security-Policy">` also **ignores `sandbox`** per spec.
2. **Unnecessary bloat:** Bundling `01_engine.js` + `paper-editor` into every prose post inflates exports 3.5×–6×.

**Concrete fixes:**
1. **Closure Tree-Shaking + Joint Gzip/Base64:** Bundle *only* transitive `#!` dependencies (and omit `paper-editor` unless "Export Editable" is chosen). One 500 B bootstrapper inflates the joint gzip+Base64 payload via `DecompressionStream("gzip")`, cutting full editable exports from **~296 KB → ~100 KB**.
2. **Graceful Static Fallback HTML:** Pre-render readable static HTML inside `<noscript>` / initial DOM before Layer 0 hydrates so crippled WhatsApp mobile previews still display the essay cleanly, with an explicit "Open in Browser to Run/Edit" banner.
