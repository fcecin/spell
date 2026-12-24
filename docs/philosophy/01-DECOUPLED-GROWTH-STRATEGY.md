# 01 — Decoupled Growth Strategy: Do Not Shove `spell` Into Blog

*Recorded from voice notes (2026-12-23).*

---

## 1. Keep the Shipped Win Clean

Shimu `v0.2.0` (`CES` + `Lichen` + `Shimu Blog v1.0.0`) is already a massive, cohesive, shipped win:
- Simple, serene, static zero-JS publishing works today.
- CES mesh client, broker, mining, and Lichen P2P protocols are live and tested.

**Do not push our luck by jamming living `#!` chaos into `apps/blog`.** Forcing `spell` into Blog too early would:
1. Risk destabilizing a finished, dignified publishing app.
2. Trap `spell` inside a "blog post" mental box before `spell` even knows what it wants to become.

---

## 2. Build `spell` Directly on Shimu's Programmable Platform

Blog is not programmable — **Shimu itself is.**

`spell` lives in its own standalone repository (`~/spell`, `github.com/fcecin/spell`) as a native Shimu extension (`ext.shimu`) and builds **its own runtime and connections** directly on top of Shimu's existing programmable primitives:

- **`base/lib/websrv/` + `base/lib/webapp/`** — local C99 HTTP/WebSocket host, JSON-RPC 2.0 bridge, detached browser launcher.
- **`base/lib/ces/`** — Ed25519 identity, `/c/<sha256>` ownerless sealed coral, `/k/<pub>/<label>` signed mutable heads, remote Lua compute services, PoW fuel.
- **`base/lib/lichen/`** — zero-server-address P2P Commons, rooms, queues, pipes, archives, encrypted parcels.
- **`base/lib/proc/`** — OS process spawning & capability-jailed IPC.
- **`01_engine.js`** — portable browser Shimu Lisp runtime.

Because `spell` owns its own runtime, local server, WebSockets, and CES/Lichen connections, it can evolve wildly, break things, rewrite its own rules, and explore weird new forms with **zero friction** against Shimu's core release train.

---

## 3. Three Future Horizons (Decided Later, Once `spell` Is Ludicrous)

Only after `spell` is already ludicrous and undeniably working on its own legs do we choose which fight(s) to buy:

1. **Horizon A — The Open Web / Standalone Sites:**
   Compile and publish `spell` websites anywhere (standard static hosts, gateways, or standalone ~100 KiB self-editing `.html` files).
2. **Horizon B — Native Shimu Blog Integration:**
   Bring the proven `spell` engine into Shimu Blog cleanly as an opt-in living-post layer.
3. **Horizon C — Maximum Madness: Text Nodes = `spell` on Lichen on CES:**
   Every P2P text node across Lichen's Commons, archives, and rooms *is* a `spell` — an entire decentralized living hypertext-and-tongues civilization layered cleanly on top of Lichen on top of CES.

Count the layers of madness — and keep every single one decoupled so each layer wins on its own before the next one climbs on top.

---

## 4. Self-Sufficient Recursive Repo Layout (`~/spell` Is Our World)

We do **not** need to touch or commit to `~/shimu` at all while evolving `spell`:

- **Clean installable extension subdirectory (`ext/spell/`):** Separate the small, clean extension payload users actually install from the giant growing laboratory (`docs/`, `audits/`, `lab/`, dev harnesses).
  - *Ground truth in Shimu:*
    - `$SHIMU_EXT_PATH` loads `ext/spell/ext.shimu` directly with zero copy (`SHIMU_EXT_PATH="$PWD/ext"`).
    - Local `shimu -x ext add ~/spell/ext/spell spell` installs only that subdirectory.
    - Shimu `0.2.1` (local) adds true sparse/blobless git subdirectory installs (`shimu -x ext add https://github.com/fcecin/spell.git#ext/spell` or `--subdir ext/spell`), downloading ONLY `ext/spell/` (~12 KiB, zero `docs/`/`lab/`/`.git/`). Keeping a tiny root `ext.shimu` shim preserves compatibility with Shimu `0.2.0`.
- **Shimu as a dev/build dependency of `spell`:** Inside a full clone of `~/spell`, a lightweight dev bootstrap (`.deps/shimu/`, gitignored) can pull, build, and run Shimu directly from inside `spell` — giving `spell` a 100% self-contained "use, learn, and develop" sandbox without ever modifying `~/shimu`.

