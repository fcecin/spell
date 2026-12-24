# 06 — Economics, `/c/` CAS Commons, Security Threat Model, & Offline Survivability

> **Upstream Alignment Note (CES `fb6755dc`):** Sealed ownerless CAS moved from `/p/cas/<sha256>` to first-class top-level `/c/<sha256>` (and signed mutable heads to `/k/<64-hex>/<label>`), with `cesweb` natively emitting `Access-Control-Allow-Origin: *` on `/c/` and skipping `/index.html` dir-hint probes — **zero `cesweb` patches required!** Read `/p/cas/` below as `/c/`.

> [!NOTE]
> **v4 Convergence Pointer (Post-Audits #4–#7):** This doc preserves the Loop 5 threat model and economic analysis. Five empirically driven updates superseded details below and are locked in [`07-MASTER-ARCHITECTURE-ADR-0010.md`](07-MASTER-ARCHITECTURE-ADR-0010.md), [`13-CESWEB-SERVER-AND-AI-RESIDENTS.md`](13-CESWEB-SERVER-AND-AI-RESIDENTS.md), and [`15-LIVE-ROOMS-AND-OFFLINE-CONVERGENCE.md`](15-LIVE-ROOMS-AND-OFFLINE-CONVERGENCE.md): (1) **Zero JSONP** (eliminated pre-hash Ring-0 RCE; replaced strictly by the 3-line `cesweb` `file_cache.js:385 & 540` patch preserving `max-age=60` quarantine eviction); (2) **Content Identity = `sha256(raw_uncompressed_bytes)` ALWAYS** (killing `gzip -9n` after `exp07b` proved Chrome/Firefox/WebKit produce 3 different gzip sizes; Caddy compresses transparently on the wire); (3) Plane-2/Plane-3 scripts are inlined inside single-file `/s/r0/v2/shell.js` authorized ONLY via `'sha256-...'` CSP hashes (closing CSP3 `?query` exfil); (4) `exp17` v2 proves **true three-plane `file://` sandboxing** across all 3 engines (`94.6–96.4 KiB`, honest full-editor Slice-6 target `~100–120 KiB`); (5) automatic `deps[]` siphons and signed wizard royalties are cleanly shelved under ADR-0010 §7 (*"True, Not Now"*).

*Loop 5 Synthesis · Grounded in `00-SUBSTRATE-PHYSICS.md`, Cold Audits #1–#2, and live Chrome 155 red-team proofs (`exp01a`, `exp01c`, `exp02`, `exp03`, `exp05`).*

---

## 1. The Economic Physics of a Living CES Commons

> *"Of course, it has physical constraints, because if it doesn't have physical constraints, it's not a thing, it's not real."*
> *"The game is real if and only if it survives its economy at zero."*

### 1.1 Why `/p/cas/<sha256>` Is `/bin` and `/usr/lib`
Per-blog `immutable: true` cells fail on link-rot: if `@wizard` stops paying rent on their personal blog service, every post across CES that invokes `#!@wizard/blog/sheet#<sha>` bricks.

CES natively provides `/p/cas/<sha256>` (`owner = 0000...0000`, irreversible, ownerless, globally deduplicated, readable at `pricePerKb = 0`, co-fundable by anyone via `ces.file_deposit`).

### 1.2 Solving the Public-Goods Free-Rider Problem (Rent Expiry)
Because `/p/cas/<sha256>` requires rent and nobody "owns" it, every blogger is tempted to free-ride on someone else keeping `01_engine.js` or `bloggerish` alive. And with chain depth $k$, whole-post survival drops as $p^k$.

**Three concrete mechanisms close the loop:**
1. **Automatic Dependency Keepalive (`deps[]`):** Every blog `server.lua` records the transitive `/p/cas/<sha256>` hashes referenced by its published living posts (extracted from Byte 0 `#!` and `:::pins`). On wake / `ces.every`, it runs `ces.file_stat` and automatically tops up any dependency whose `ttl_s < 30 days` via `ces.file_deposit` (and routes a small slice — e.g., 5–10% — of incoming post keepalive deposits into its `deps[]`).
2. **Untrusted-Transport Hydration (Wipe Resilience):** Because SHA-256 verification makes retrieval transport untrusted, a cold or wiped CES node does NOT break links permanently: Studio clients and peer-hydrated gateways can re-upload the exact canonical bytes to `/p/cas/<sha256>` (`file_create` + `file_write` + `file_deposit`), restoring every post on the node immediately.
3. **One-Click "Keep Alive Tree" in Veil / Studio:** Clicking `Keep alive` on a living story shows the post's TTL alongside the minimum TTL of its pinned CAS dependencies, extending the whole dependency chain cleanly in one transaction.

### 1.3 Honest Wizard Royalties (Schelling-Point Equilibrium, Not Fake DRM)
Cold Audit #1C and #2B killed the naive DRM illusion: client-side source is readable plaintext, so `@mallory` can always copy `@wizard`'s code, strip `royalty_bp`, and publish a fork at `cas:<sha_fork>`.

**What DOES work honestly (and aligns with CES's social & economic physics):**
1. **Ed25519-Signed In-Blob Provenance:** Canonical wizard cells embed a signed header (`author_pubkey`, `royalty_bp`, `sig` over body).
2. **Broker-Side Enforcement + Hard Aggregate Cap:** Studio's native `shimu` broker (outside untrusted JS and outside `@mallory`'s `server.lua`) computes lineage payouts when readers tip or unlock, capping total ancestor royalties at `<= 1500 bp` (15%, proportionally normalized, skipping sub-dust transfers).
3. **Why Canonical Wins Without DRM:**
   - **Social trust & Veil identity:** Veil badges canonical signed cells (`Verified @wizard · 3% royalty`) vs. unsigned/re-signed forks (`Unverified Fork`), just like signed packages vs. shady mirrors.
   - **Shared cache & co-funding network effects:** Everyone using canonical `cas:<sha_wizard>` shares one global `cesweb` cache entry, one browser cache entry, and collective co-funding of `/p/cas/` rent; a pirate fork starts at `ttl = 0` and pays 100% of its own storage rent and cold-start miss cost.

### 1.4 Eliminating the `progws.js` 64-Socket HN Cliff & Lua RSS Double-Billing
- **Never boot CAS interpreters over `progws.js` WebSockets** (`maxTotal = 64` sockets gateway-wide).
- **Global $O(S)$ HTTP CAS Delivery:**
  - *Preferred (3-line `cesweb` patch):* Add `Access-Control-Allow-Origin: *` exclusively to `/p/cas/<64-hex>` in `file_cache.js` (public, ownerless, zero-price, zero-cookie). Ring 0 `fetch()`es straight from `cesweb`'s 256 MiB disk `FileCache` with **0 Lua wakeups ever**!
  - *Zero-`cesweb`-patch fallback:* One shared gateway service (`/@ces/cas/k/<sha256>.js`) streaming `ces.file_read` into a 1-line JSONP capsule with `Cache-Control: public, max-age=3600` (hits `cesweb`'s 64 MiB RAM cache globally + Caddy automatic `zstd`/`gzip`).
- **Canonical Wire Compression:** Seal blobs > 8 KiB with deterministic `gzip -9n` (OS byte `0x03`) at `/p/cas/<sha256(gz)>`. Ring 0 checks `sha256(wire_bytes) === hash` **before** calling `DecompressionStream("gzip")` (defeating zip-bombs) and caps inflated output at 4 MiB.
- **Zero-Retention Lua Streaming:** Never cache CAS blobs in Lua global tables (avoids double-billing compute RSS).
- **WebSockets Strictly Lazy/Optional:** Open `wss://.../live/<slug>` ONLY when a post actively uses live rooms/presence, degrading cleanly to read-only if `progws.js` returns `503`.

---

## 2. Complete Red-Team Security Threat Model

Every single threat below was either caught by Cold Audits #1–#2 or verified empirically in real Chrome 155 (`exp01a`, `exp01c`, `exp02`, `exp03`, `exp05`):

| Threat / Attack Vector | Concrete Defense | Verification Status |
|---|---|---|
| **Cross-tenant cookie/storage theft on shared `ces.pubcom.org`** | Outer `CSP: sandbox allow-scripts` (no `allow-same-origin` -> opaque `origin: "null"`). `document.cookie` and `localStorage` throw `SecurityError`. | **PROVEN** (`exp01a`, Chrome 155) |
| **External exfil (`fetch`, `<img>`, `sendBeacon`, CSS `url()`, `<link>`, rogue `WS`)** | Inner guest CSP: `connect-src 'none'`; `img-src https://<host>/h/<owner>/ data: blob:`; `font-src data:`; `X-DNS-Prefetch-Control: off`. | **PROVEN** (`0` hits, `exp01a` & `exp01c`) |
| **Self-navigation exfil (`location.replace`, `<meta refresh>`, `<a href>.click()`)** | Outer Ring-0 Shell enforces `frame-src 'none'`, allowing `about:srcdoc` while hard-blocking all external navigations of guest iframes. | **PROVEN** (`0` hits, `exp01c`) |
| **Same-host multi-tenant exfil & mutable script injection (`/@attacker/trap/{img,s.js,ws}`)** | Exact script URL allowlist (`r0/shell.js`, `r0/guest.js` — NEVER `https://<host>`), zero `'unsafe-inline'`, inner `connect-src 'none'`, owner-pinned `img-src /h/<owner>/`. | **PROVEN** (`0` hits, `exp01c`) |
| **WebRTC STUN/DNS covert channel (`RTCPeerConnection`)** | Worker tier has **no `RTCPeerConnection`** (`"undefined"`). DOM-tier `r0/guest.js` freezes `window.RTCPeerConnection = undefined` (`configurable: false`) before guest code runs; attempting recovery via `about:blank` iframe throws `SecurityError` due to distinct opaque `null` origin! | **PROVEN** (`exp05`, Chrome 155) |
| **Same-realm primordial hijacking & Pause/Veil spoofing** | Two-Plane Ring 0 / Guest split: ZERO untrusted code runs in Ring 0's V8 realm or DOM; communication strictly via transferred `MessageChannel` (`MessagePort`). | **PROVEN** (`exp01c`, `exp02`, `exp05`) |
| **Infinite-loop tab freeze (`while(true){}`)** | Worker-first execution for pure filters, Ring-3 `shimu`, `!stage` `OffscreenCanvas`, and Editor live preview: `worker.terminate()` hard-kills in **35–51 ms**. Separate boot timeout (2,000 ms) from CPU budget (250 ms) so slow Android cold-starts never false-kill. | **PROVEN** (`exp01a`, `exp02`, `exp05`) |
| **Hiccup Island XSS / UI-Redress / Tree-Bomb DoS** | Ring-0 Safe-Hiccup renderer: strict tag & CSS property allowlist (no `position`, `z-index`, `url()`, `id`, `name`, `on*`, `javascript:`, `<script>`, `<svg>`, `<iframe>`), `MAX_NODES = 1024`, `MAX_DEPTH = 24`. | **PROVEN** (`0` XSS, `0` exfil, `exp05`) |
| **Mutable AI Data Cell injecting `#!js`** | Leading `~ref` in `bloggerish` pipes is read strictly as inert `Uint8Array` `stdin` fed to hash-pinned immutable downstream code; never executed. | **PROVEN** (`exp03`) |
| **Hostile 3rd-party Editor stealing unpublished draft or backdooring save** | `EDIT_AIRGAP_CAPS`: `net: false`, `read: "local-and-cas"` (closes cross-blog `@stranger/<secret>` lookup oracle!), isolated sibling preview iframe, untamperable Ring-0 before/after save diff with 350 ms arm delay. | **PROVEN** (`exp02` + `02` v2) |
| **Prompt injection against AI residents (`programs-with-pages`)** | AI residents treat all cell/comment/room bytes strictly as untrusted data; only the user's direct signed command is instruction; irreversible actions require human confirmation + compiler/devnet verification. | Architectural rule |

### 2.1 Verified Cross-Engine Matrix (Chrome 159 + Firefox 159 + WebKit 27.2)

Executed live via `experiments/exp05b_cross_engine_matrix.mjs` across all three major browser engines on 2026-12-23:

| Primitive / Defense | Chrome `159.0.8154.112` | Firefox `159.0` | WebKit `27.2` |
|---|---|---|---|
| Opaque `origin === "null"` (`CSP: sandbox allow-scripts`) | **PASS** | **PASS** | **PASS** |
| Native `DecompressionStream("gzip")` in opaque origin | **PASS** | **PASS** | **PASS** |
| `blob:` Worker + hard `terminate()` on `while(true){}` | **PASS** | **PASS** | **PASS** |
| `OffscreenCanvas` 2D in Worker (`!stage` overlay) | **PASS** | **PASS** | **PASS** |
| `contenteditable="plaintext-only"` + `Range` caret rect | **PASS** (`17px`) | **PASS** (`23px`) | **PASS** (`22px`) |
| `RTCPeerConnection` freeze + `about:blank` recovery blocked | **PASS (`SecurityError`)** | **PASS (`SecurityError`)** | **PASS (`SecurityError`)** |
| Outer `frame-src 'none'` blocks `location.replace` in `srcdoc` | **PASS (`0` hits)** | **PASS (`0` hits)** | **PASS (`0` hits)** |

---

## 3. Bridging Online CES and Offline Single-File HTML (`EXECUTABLE-DOCUMENT.md`)

> *"Save as an independent application... Someone else can open it offline, inspect the calculation, change the rules, and give a working copy to a third person."*

Cold Audits #1C and #2B surfaced two real traps for offline export — and our **Hybrid Static-Prose + Safe-Hiccup + Single-File Export** design solves both cleanly:

1. **WhatsApp / Mobile WebView Reality:** When opened inside crippled in-app previewers (WhatsApp QuickLook / Android `content://`) where JS, Workers, or `DecompressionStream` are disabled, the exported `.html` file **ALREADY contains the clean pre-rendered static HTML essay/summary in its body** (100% readable!) plus a calm banner: *"Static preview — open in your browser to interact, edit, or save a copy."*
2. **Honest Online vs. Offline CSP Split:**
   - **Online (`https://ces.pubcom.org`):** Multi-tenant shared host → enforces strict HTTP-header Two-Plane CSP (`sandbox allow-scripts`, pinned `/r0/` URLs, zero `'unsafe-inline'`).
   - **Offline (`file://` single-file `.html`):** Self-contained portable artifact (browsers ignore `sandbox` in `<meta>` CSP anyway and `file://` has no HTTP server for `/r0/shell.js`). The offline exporter tree-shakes **only** the cell's transitive `#!` + `:::pins` CAS closure (plus `paper-editor` when *"Export Editable"* is checked), packs them into ONE joint `gzip-9` + Base64 blob (~**29 KB** for read-only `#!bloggerish`, ~**100 KB** for full editable `shimu` + `paper-editor`!), and includes a ~1 KB self-inflating inline bootstrapper that feeds the verified CAS map directly into Layer 0's resolver!
   - **Zero rewrite of cells:** The exact same `#!cas:<sha>` cell runs online on `ces.pubcom.org`, inside Shimu Studio (`127.0.0.1`), AND offline from a USB stick or WhatsApp attachment!
