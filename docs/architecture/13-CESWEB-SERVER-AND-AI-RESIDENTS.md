# 13 — `cesweb` Integration, Syntax-Blind `server.lua` Budget & AI Residents (Experiment 14 & 20, Hardened v5)

*Status: Hardened v5 Verified against `../ces/cesweb/src/{url,resolver,file_cache,server,service_proxy}.js`, `file_cache.test.mjs`, `git cat-file main:apps/blog/src/server.lua`, `luajit -r` (`33/33` LuaJIT assertions!), and `exp14_ai_resident_and_cli_inspect.mjs` (CommonMark §4.5 fence-aware + unified `shimu-offline/3` + gzip-bomb guarded).*

---

## 1. Exact `cesweb` Route Ground Truth — Zero Patches Required! (Upstream CES `fb6755dc`)

Reading [`../ces/cesweb/src/url.js`](https://github.com/fcecin/ces/blob/main/cesweb/src/url.js#L17-L275), [`../ces/cesweb/src/resolver.js`](https://github.com/fcecin/ces/blob/main/cesweb/src/resolver.js#L274-L296), [`../ces/cesweb/src/file_cache.js`](https://github.com/fcecin/ces/blob/main/cesweb/src/file_cache.js#L455-L550), and [`../ces/src/cesh/docs/files/zones.md`](https://github.com/fcecin/ces/blob/main/src/cesh/docs/files/zones.md) on live CES `c972e515` (`fb6755dc`) proves that **zero `cesweb` patches are needed**:
1. **First-class `/c/<64-hex>` & `/k/<64-hex>/<label>` zones (`url.js:17,265-272`):** Sealed ownerless CAS blobs live in `/c/<64-hex>` and signed mutable head pointers live in `/k/<64-hex>/<label>` with strict `SEALED_RE` / `HEAD_RE` edge validation (zero reserved-subfolder hacks in `/p/`).
2. **`Access-Control-Allow-Origin: *` already shipped on `/c/` (`file_cache.js:543-544`):** `if (contentType.startsWith('font/') || entry.path.startsWith('/c/')) headers['access-control-allow-origin'] = '*';` — while preserving `cache-control: public, max-age=60, stale-while-revalidate=300` and `QUARANTINED` -> `FILE_NOT_FOUND` eviction (`resolver.js:286`).
3. **Directory-hint probe already skipped for `/c/` & `/k/` (`file_cache.js:461-462`):** `const hasDirs = !cesPath.startsWith('/c/') && !cesPath.startsWith('/k/');` — closing Audit #8A-M4 upstream!
4. **Operator `/s/r0/v<N>/shell.js` static zone (`url.js:245-260`):** Served natively with `trusted: true`, `content-type: text/javascript; charset=utf-8`, `etag`, `max-age=60, stale-while-revalidate=300`, `nosniff`, `referrer-policy: no-referrer`, and NO `pageCsp` sandbox; classic `<script src="/s/r0/v2/shell.js">` requires no CORS!

### Verified Invariants & Hotfix Policy (`Audit #6C-H2, #7A-L2, #7C-H6`)
- `/p/site/page.html` and `/@alice/files/*` keep `access-control-allow-origin: undefined`.
- `/c/<64-hex>` keeps `content-type: application/octet-stream`, `nosniff`, `cache-control: public, max-age=60, stale-while-revalidate=300` (quarantine eviction intact!), `x-frame-options: SAMEORIGIN`, `Service-Worker` 403 block, and `304` ACAO preservation.
- **Hotfix & Versioning Rule for `/s/r0/v<N>/shell.js`:** Plane-1-only security patches preserving Plane-2/3 bootstrap hashes deploy in-place (`max-age=60`); any Plane-2/3 bootstrap edit MUST bump `v<N>` and keep `v<N-1>` live during deprecation while blogs run `shimu -x blog upgrade`!
- **`service_proxy.js:344` XFO Note:** `service_proxy.js` unconditionally emits `X-Frame-Options: SAMEORIGIN` while passing `Content-Security-Policy: ...; frame-ancestors 'none'` verbatim (modern UAs honor `frame-ancestors 'none'`).
- **Quarantined `404` diagnostic honesty:** Because `cesweb/src/server.js:76-170` (`sendStaticError`) does not emit `access-control-allow-origin: *` on non-200/304 responses (`404`/`429`/`503`/`416`), an opaque `null`-origin `fetch()` to a quarantined `404` CAS blob surfaces as `TypeError` (`E_CAS_NET`).

---

## 2. Hardened Syntax-Blind `server.lua` Byte Budget (`ljcheck -r` Verified, v4)

| `apps/blog/src/server.lua` Variant | Raw Size | Delta vs bare `main` | Security & Architecture Notes |
|---|---:|---:|---|
| Bare `main` (`1ab2564`) | **205,662 B (200.8 KiB)** | baseline | Static zero-JS Markdown blog |
| `feat/kernel-rings` (`b5fcdd3`, bombed) | **303,779 B (296.7 KiB)** | **+98,117 B (+95.8 KiB)** | Inlined 79.6 KiB `kernel.js` + duplicated parser |
| Hardened v5 [`server_v2_snippet.lua`](../../lab/server_v2_snippet.lua) (`350 LOC`) | **+15,438 B (+15.1 KiB raw / +4.7 KiB gz)** | ~220.8 KiB vs bare `main` *(re-measure after Slice 0 Quick Pack #1–#8!)* | Strict slug `^[a-zA-Z0-9_-]+$`, origin-only `gateway_http`/`gateway_ws`, subdomain `mount == ""` support (`8A-M4`), fail-closed malformed `cfg.shell_sri`, mandatory `type(json_encode) == "function"`, `#sl.stages == 1` for `frame`/`world`, `kind: "island", show_source: true`, **O(N) strict HTML tag/attribute allowlist `M.is_safe_static_html`** (tag `<= 2048 B`, `< 50 ms` on 20k-space ReDoS tag, HTML5 ASCII whitespace, `/h/<64-hex>/` images only, validated `data-kind`, proven live on `compilePublishArtifact()` output!), strict `^~@[a-zA-Z0-9_%-]+/...` `is_safe_data_ref`, `resolve_data_ref(ref, 32769)` rejecting `> 32768 B` & NUL bytes, exact v5 `'sha256-...'` CSP hashes! |

Validated live in REAL LuaJIT via [`exp20_server_lua_sandbox_test.lua`](../../lab/exp20_server_lua_sandbox_test.lua) (**`33/33`** live assertions passed):
```text
{"allPassed":true,"luajitSandboxVerified":true,"checks":33}
```

---

## 3. Passive `~mutable-data` Resolution Path (Zero New CORS Holes)

Because `cesweb/src/service_proxy.js:317` strips `access-control-*` from Lua services AND Ring-0 `connect-src` is locked strictly to `/c/` + optional own `/live/<slug>`, passive `~` data cells (`~@market-bot/blog/prices-today`, strictly `^~@[a-zA-Z0-9_%-]+/[a-zA-Z0-9_%-]+/[a-zA-Z0-9_./%-]+$`) are resolved **server-side by `server.lua` at `GET` time** via `ces.file_read(path, 0, 32769, 0)` (zero-price — verify `max_price_per_kb=0` on live CES in Slice 3! — rejecting any snapshot `> 32768 B` or containing NUL bytes, max 4 refs, cached 60s in `cesweb`'s 64 MiB RAM cache) and embedded as inert UTF-8 strings in `#ces-manifest.data_snapshots`! Real-time updates optionally stream over `/live/<slug>`. Proven live in 3 browsers in `exp11` (`Market Total: 1890`)!

---

## 4. AI Residents ("Programs with Pages" + Conway's Life) & 3-AM CLI Toolkit (`exp14` v5)

Verified on hardened v5 `scratch_01_engine_v2.js` (`allPassed: true`):
- **Data-Publishing AI Residents (`~@market-bot/blog/market-prices`):** Publish plain passive CSV/JSON via `shimu -x blog post -`; smuggled `#!js (def hacked true) <script>alert(1)</script>` NEVER executes (`promptInjectionExecuted: false`); price update `450 → 390` reactively updates `@alice`'s living total `1890 → 1830` with 0 edits to `@alice`'s post!
- **All 5 3-AM CLI Inspection Verbs Hardened (Audit #8C-H6/M4):** CommonMark §4.5 fence-aware + 4-space indented-code safe + UTF-8 BOM safe + inline `cas:<64-hex>` stage tracing + `MAX_SHEBANG_DEPTH = 8` across `cas verify`, `cell trace`, `pin audit`, `html unpack` (unified `shimu-offline/3` format matching `exp17` verbatim, 4 MiB gzip-bomb cap verified on 5 MiB bomb, per-CAS SHA-256 verification!), and `export --plain-md`.
