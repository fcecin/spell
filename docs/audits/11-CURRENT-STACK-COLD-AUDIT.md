# Audit 11 — Cold Adversarial Audit of Current `spell` Stack

> **Audit Trail:** Three-pass cold adversarial audit of the live **8-pin Worker + `#! rio` + Native Desktop Host + Magic Shell + CES LuaJIT Service + Autonomous `[AI]` Citizens + Flagship Worlds** stack (replacing superseded Spike-1 audits `audit01`–`audit09`).
> - **Pass 1 (Baseline @ `fdd6fe0`):** **`BLOCKED`** — 20 concrete findings (4 Critical, 8 High, 6 Medium, 2 Low)
> - **Pass 2 (Re-Audit @ `227ce9c`):** **`CONDITIONAL GO`** — 16/20 closed; 4 residuals (`AUD11-R1`–`AUD11-R4`) + 3 Low items caught
> - **Pass 3 (Final Sign-Off @ `583c573`):** **`GO`** — **20/20 original findings + 4/4 residuals + 3/3 Low items verified `CLOSED`** (`0` Critical, `0` High, `0` Medium open)

---

## 1. Score Progression & Final Verdict

| Dimension | Baseline (`fdd6fe0`) | Re-Audit (`227ce9c`) | Final (`583c573`) |
|---|---:|---:|---:|
| **Security / OCap Isolation** | 4.5 / 10 | 7.5 / 10 | **9.0 / 10** |
| **Runtime & Desktop Host Engineering** | 5.5 / 10 | 8.5 / 10 | **9.0 / 10** |
| **CES / MCP / WebSocket Surface** | 5.5 / 10 | 8.0 / 10 | **9.0 / 10** |
| **Doc-to-Code Honesty** | 6.0 / 10 | 9.5 / 10 | **9.8 / 10** |
| **Overall Verdict** | **`BLOCKED`** | **`CONDITIONAL GO`** | **`GO`** |

---

## 2. Scope & Methodology

- **Audited Surface (line-by-line inspection, zero reliance on Spike-1 `audit01`–`audit09`):**
  - Canonical docs: `docs/CURRENT.md`, `AI.md`
  - 8-pin Browser Worker & `#! rio` OCap boundary: `host/{harness.shimu,worker_src.js,runtime_src.js}`, `ext/spell/spells/{rio,wiretap,biti,magic-home}.spell`
  - Zero-Chrome Native Linux Desktop Host: `host/desktop.mjs`, `ext/spell/desktop_win.shimu`
  - Browser Shell, Local Server & Live CES LuaJIT Service: `magic/{app.js,serve.mjs}`, `ces/spell_service.lua`
  - Autonomous `[AI]` Citizen Swarm & Flagship Worlds: `lab/citizens.mjs`, `lab/flagship/{loomweave,atlas-sea,alquimia-beaker,allefant-forest}.c.spell`

---

## 3. Baseline Findings (`fdd6fe0`) & Verified Final Dispositions (`583c573`)

| ID | Orig. Sev. | Component | Finding | Final Status | Code-Backed Verification (`583c573`) |
|---|---|---|---|---|---|
| `AUD11-01` | **Critical** | Desktop Host | Arbitrary local file read & exfiltration via `fetchRef`/`warmChain` & unvalidated `gh:` | **`CLOSED`** | `host/desktop.mjs`: `allowLocalFile = false` everywhere except CLI `opts.target`; `resolveGhRefUrl` + `resolveNetUrl` enforce strict `raw.githubusercontent.com` path validation. (`host/test_desktop.mjs` T4) |
| `AUD11-02` | **Critical** | Browser Shell | One-click personal machine takeover & `IDB_KV` theft via `?m=` session fixation | **`CLOSED`** | `magic/app.js`: `?m=` accepted only on loopback origins (`isLoopbackOrigin`); `openedImmutableUrl` blocks WS `cast`, `machine_state`, and WS/SSE `reset`. (`magic/test_serve.mjs`) |
| `AUD11-03` | **Critical** | CES / Browser | One-click `coreSpells` hijack & personal `IDB_KV` theft via untrusted `?pack=/c/<sha>` | **`CLOSED`** | `ces/spell_service.lua` stamps `pack_hash`/`default_pack_hash`/`pack_untrusted`; `magic/app.js` isolates untrusted `?pack=` under `pack:<sha>:`, withholds `__id_pub`, and disables `persist`/LKG across reloads & resets. |
| `AUD11-04` | **Critical** | Browser / Desktop | `[FULL]` / `sys_boot` elevates untrusted `/c/` spells into personal store & overwrites root OS | **`CLOSED`** | `magic/app.js` & `host/desktop.mjs` isolate non-`magic-home` `sys_boot`/`sys_boot_src` under `app:<sha>:`, withhold `__id_pub`, disable root persist, and restore personal store on `sys_back()`; Beam `[FULL]` removed in `magic-home.spell`. Desktop rollback closed in `AUD11-R1`. |
| `AUD11-05` | **High** | `#! rio` / OS | `#! rio` `WIN_EV_BOOT` widened child caps to `P_CAPS_DEF` + ungated `boot_src` CAS put + slot bomb | **`CLOSED`** | `magic-home.spell` passes `p_caps[p] & P_CAPS_DEF` with focus + 30-tick cooldown; `rio.spell` gates `boot_src` CAS put on `WIN_CAP_CAS`. (`host/test_host.mjs` §25) |
| `AUD11-06` | **High** | Worker / `#! rio` | 32-slot WASM FIFO cap evicted host `w1` (`magic-home.spell`) & allowed 512 MiB OOM | **`CLOSED`** | `host/worker_src.js` rejects compile at 32 live instances with `E_FUEL` (never evicts `w1`); `rio.spell` caps each portal at `<= 4` live `owned-wids` (`7×4+1 = 29 < 32`). |
| `AUD11-07` | **High** | Harness / `#! rio` | Uncaptured Shimu globals & mutable `__host_dispatch` bypassed intra-VM OCap guards | **`CLOSED`** | `rio.spell` & `harness.shimu` capture all stdlib/boot primitives lexically at init; `worker_src.js` seals dispatch under unguessable per-cast symbol + decoy trap (`AUD11-R2`). |
| `AUD11-08` | **High** | Browser Shell | Emergency `Reset` button threw `ReferenceError: idbKvDel is not defined` when `os_mat` existed | **`CLOSED`** | `magic/app.js` calls `delMachineKv('os_mat')` and respects `isUntrustedPack`. (`magic/test_serve.mjs`) |
| `AUD11-09` | **High** | Desktop Host | Predictable world-readable (`0644`) `/dev/shm/spell_fb_<pid>_*.rgb` framebuffers | **`CLOSED`** | `host/desktop.mjs`: `createFbShmDir()` creates randomized `0700` `mkdtempSync` directory with `0600` framebuffers and cleanup in both `display.close()` and `process.on('exit')`. (`host/test_desktop.mjs` T6) |
| `AUD11-10` | **High** | CES Service | Global `MAX_TOTAL_BUF` victim-kill DoS & HTTP `Content-Length`/`Transfer-Encoding` parser flaws | **`CLOSED`** | `ces/spell_service.lua`: rejects `Transfer-Encoding`, duplicate/non-decimal `Content-Length`, sweeps partial buffers after 5s (`buf_since_us`), and evicts oldest stalled peer sockets first (`AUD11-R3`). (`ces/test_spell_service.lua` §15c–e) |
| `AUD11-11` | **High** | CES Service | 64 anonymous `/publish` calls erased owner-pinned flagship worlds & broke "permanent" `/#c=` claim | **`CLOSED`** | `ces/spell_service.lua`: owner `on_l2call publish` entries default `pinned = true`, owner `sea_pin` added, FIFO eviction skips pinned entries (`503 E_SEA_FULL` if all 64 pinned); docs state rolling 64-entry ring honestly. (`ces/test_spell_service.lua` §15f) |
| `AUD11-12` | **High** | CES Service | Unsanitized `Host` / `X-Forwarded-Host` poisoned manifests/URLs & busted `/atlas` cache | **`CLOSED`** | `ces/spell_service.lua`: `get_public_host()` + `parse_host_port()` + `sanitize_host()` pin canonical host/loopback and reject arbitrary domains/ports (`AUD11-R4`). (`ces/test_spell_service.lua` §15b) |
| `AUD11-13` | **Medium** | Worker / Hosts | `store` cap drift (2 MiB vs 64 KiB), in-worker `__id_pub` mutation, `app:` cross-write, `0644` `store.json`, unbounded disk CAS | **`CLOSED`** | Aligned `4095 B` / `65536 B` caps + read-only `__id_pub` + `Object.create(null)` + namespace guards across `worker_src.js`, `magic/app.js`, and `host/desktop.mjs` (`0600` debounced `store.json` + 64 MiB LRU disk CAS). |
| `AUD11-14` | **Medium** | CES / Local | `GLASS_CSP` allowed wildcard `wss:` & loopback `ws://`, lacked `frame-ancestors`; `serve.mjs` lacked security headers | **`CLOSED`** | `ces/spell_service.lua` removes wildcard `wss:` and loopback `ws://`, adds `frame-ancestors 'none'` + `X-Frame-Options: DENY`; `magic/serve.mjs` sends `X-Frame-Options: DENY` & `X-Content-Type-Options: nosniff`; `CURRENT.md` documents `'unsafe-inline'` loader shell. |
| `AUD11-15` | **Medium** | `[AI]` Citizens | Deterministic `machineId` lockout, `fetch()` publisher deadlock, unsandboxed `shimu`, missing abuse budgets | **`CLOSED`** | `lab/citizens.mjs`: random 24-hex per-session `machineId`, `fetchBounded` (15s timeout + 512 KiB streaming cap), strict header regex, `--allow fs-read,c-compiler --deny exec,fs-write,net,...` sandboxed `shimu` (`SHIMU_NATIVE_BIN` + isolated `HOME`), per-`oid`/hourly Loomwright & global Oracle budgets. (`lab/test_citizens.mjs` 49/49) |
| `AUD11-16` | **Medium** | Local Server | Silent WS cast drop `>= 64 KiB`, stale `machineAcks`, unbounded RAM maps, CES parity drift | **`CLOSED`** | `magic/serve.mjs`: `<= 12288 B` inline threshold + `stage/<sha>` staging, `machineAcks.delete()`, LRU bounds on `machineCasts`/`machineAcks`/`deliveredAtBySeq`/`wsTopics`, and CES-aligned `192 KiB` / `8 extra_spells` caps. (`magic/test_serve.mjs` 100/100) |
| `AUD11-17` | **Medium** | CES Service | WS slot/topic exhaustion, 30s idle-tab eviction, missing CSWSH `Origin` check, unjoined `chan` relay | **`CLOSED`** | `ces/spell_service.lua`: WS `Origin` validation, `if topic_join` relay guard, 2-tier eviction prioritizing un-acked machines before active MCP machines; `magic/app.js` 25s `{type:'ping'}` keepalive. (`ces/test_spell_service.lua` §15g) |
| `AUD11-18` | **Medium** | OS / Flagships | Unauthenticated `chan` beam/chime/chat spam, card/tree slot exhaustion, remote disk churn | **`CLOSED`** | `magic-home.spell` rate-limits `B|`/`M `/`C `/echo `send_hb()` & drops Beam `[FULL]`; `loomweave.c.spell` caps remote peers at 6 cards & reserves 8 local slots; `allefant-forest.c.spell` caps remote peers at 12 trees, reserves 24 local slots, & debounces remote store flushes to 180 ticks. |
| `AUD11-19` | **Low** | Worker / `#! rio` | Child clipboard write (`surface copy`), missing `store` amber badge highlight, 9-point `rectOwned` bypass | **`CLOSED`** | Child `surface copy` denied in `worker_src.js` & `rio.spell`; `store` added to amber badge regex; full-area `rectOwnRatio` + unconditional fallback prevents 1-px dot suppression. |
| `AUD11-20` | **Low** | Docs / Parity | `.cloud-tile`, `/stage/` & local routes, `proc:ro`, `list_tongues`, `8-Pin` headers, `GET /sea?limit=`, `desktop_win.shimu` args, `wiretap` `max-ms` decay | **`CLOSED`** | All 8 items fixed across `docs/CURRENT.md`, `AI.md`, `ces/spell_service.lua`, `magic/serve.mjs`, `host/harness.shimu`, `host/worker_src.js`, `ext/spell/desktop_win.shimu`, and `ext/spell/spells/wiretap.spell`. |

---

## 4. Pass-2 Re-Audit Residuals (`227ce9c`) & Final Closures (`583c573`)

| ID | Sev. | Finding Caught in Pass 2 | Final Status | Code-Backed Closure (`583c573`) |
|---|---|---|---|---|
| `AUD11-R1` | **High** | Desktop `E_BOOT_ERRORS` threw before updating `activeStoreNs`, allowing `flushStoreResync()` to push personal `store.json` + `__id_pub` into a live untrusted spell | **`CLOSED`** | `host/desktop.mjs:1560-1561, 1677, 1690-1704`: sets `activeStoreNs = nextStoreNs` and `bootState.workerBooted = true` before `workerClient.call({ cmd: 'boot' })`; post-boot errors reboot `curWorld` in a fresh Worker before resyncing `__last_err` (terminating fail-closed on rollback failure). |
| `AUD11-R2` | **High** | Mutable global `__host_dispatch` + shared Shimu scope let a `caps = 0` Shimu `#! rio` child intercept host calls | **`CLOSED`** | `host/worker_src.js:509, 542, 1583-1590`: real host dispatch binds to a per-cast 92-bit unguessable symbol (`vmDispatchSym = 'h' + sha256Str('sym:' + vmSecret).slice(0, 23)`) with fail-closed seal check, while `__host_dispatch` is poisoned with `E_NO_PIN`; `docs/CURRENT.md:73` transparently scopes raw `#! shimu` vs. isolated WASM32/built-in tongues. (`host/test_host.mjs` §25g) |
| `AUD11-R3` | **Medium** | `evict_largest_buffers()` let 65×16 KiB attacker sockets self-evict legitimate `> 16 KiB` POSTs | **`CLOSED`** | `ces/spell_service.lua:3269-3298, 3348, 3401`: passes `current_st` and evicts other stalled sockets first by oldest `buf_since_us` (tie-breaking on largest `buf_bytes`). (`ces/test_spell_service.lua` §15d) |
| `AUD11-R4` | **Medium** | `sanitize_host()` still reflected arbitrary `X-Forwarded-Host` domains & multi-colon ports into manifests, CSP, and `/atlas` cache | **`CLOSED`** | `ces/spell_service.lua:155-191`: pins canonical `sys:cfg("public_host")` (default `"ces.pubcom.org"`) + loopback only, enforcing `^[A-Za-z0-9.-]+(:[0-9]{1,5})?$` (`1..65535`). (`ces/test_spell_service.lua` §15b) |
| Low #1–#3 | **Low** | Stale `AI.md:78` layer list, `magic/app.js` `__proto__` override map & `openedImmutableUrl` rollback symmetry, `magic/serve.mjs` `stage/` prefix parity | **`CLOSED`** | Closed across `AI.md:78`, `magic/app.js:1503, 1519, 1561, 1577, 1858-1875`, and `magic/serve.mjs:1706, 1721, 1732`. |

---

## 5. Verified Strengths & Admitted Architectural Ceilings

- **Code-Backed Strengths:** Pre-instantiation WASM32 binary validator with active Section 4/5 max-limit injection (`host/worker_src.js`); defense-in-depth SSRF & origin allowlist (`host/runtime_src.js`, `host/desktop.mjs`); per-cast fresh VM reset & fail-closed SHA-256 CAS; localhost DNS-rebinding & `Origin` defenses (`magic/serve.mjs`); zero-shell POSIX FIFO native IPC (`host/desktop.mjs`, `ext/spell/desktop_win.shimu`); Stage-0 C99 integer bounds hygiene across all 4 flagship worlds (`lab/flagship/*.c.spell`); exact 13-tool MCP parity & 3-slot atomic LKG recovery.
- **Documented Ceilings (verified honest in `docs/CURRENT.md`):** Shared Web Worker / whole-tab watchdog across sibling `#! rio` portals (and shared Shimu interpreter scope for raw untrusted `#! shimu` children); `file://` in-process fallback (fail-closed on `http:`/`https:`); bearer-capability `/m/<machine-id>/mcp`; experimental open-internet moderation/economics.
- **Non-Blocking Operational Note:** In production CES deployments, ensure the edge reverse proxy overwrites (never passes through untrusted client-supplied) `X-Forwarded-Host` and `X-Forwarded-Prefix` so clients cannot vary `ces.pubcom.org:<port>` or loopback port variants on `sanitize_host()`.
