# Landmark #7 — The 6-Pin Local Cloud & `#! sea` Black Hole

*Recorded: 2026-12-24 · Preceded by: Landmark #6 (`06-LIVE-WASM-JIT-FLOOR.md`), Audit 10A/10B, `SPELL/1.0-rc1`, and Philosophy #19 (`19-THE-EVENT-HORIZON.md`)*

---

## 1. What Changed (Why This Is a Landmark)

Previously, `spell` ran one cartridge on one fixed `640×400` canvas surrounded by bespoke host glue for Sea fetching, sealing, and X-Ray inspection.

Landmark #7 crosses **o pulo do gato**:
1. **`SPELL/1.0-rc1` Hardened:** Real OCap `pin "cc"` and `pin "clock"` (closing `#! interp` → `#! wasm-jit` amplification), binary-safe `0x00` delegated bodies, root-confined resolvers, reserved `/c/` namespace, `sea/driver-alias` `E_INTEGRITY` verification, unified native `runner.shimu`, and `0`-leak `amber-crt` / adaptive `profile` (`50/50` normative conformance assertions).
2. **6-Pin Local Cloud Kernel (`ext/spell/cloud.shimu`):** `surface` (unified draw/blit/post-filter/multi-window `sub`), `wasm` (pure compute), `proc` (non-amplifying child spawning + true zero-capability OS isolation via `shimu --allow "" --ipc-fds 3,4`), `chan` (bounded FIFO + pub/sub rooms), `cas` (sync SHA-256 store), and `net` (origin-allowlisted, SSRF-blocking async HTTP -> `chan`).
3. **`#! sea` Black Hole Grammar (`ext/spell/spells/sea.spell` & `cloud-demo.spell`):** In **16 lines of plain text**, a `#! sea` tape declares `mount`s, `alias`es, inline `/c/<sha256>` `seal`ing, a bounded pub/sub `chan lobby`, and spawns **3 live interactive windows** — **Peer A (RGB + CAS)**, **Peer B (uniform `surface "filter"` P3 Amber)**, and a **read-only `cloud-monitor.spell` (`[proc:ro]`)** — each framed by a host-computed Event Horizon pin badge *(note: sibling windows inside one cast share a single interpreter namespace; see `spec/worlds/SHIMU-1.md` §7)*.

---

## 2. Exact 1-Command Reproduction (Humans & Cold AIs)

```sh
git clone https://github.com/fcecin/spell.git && cd spell

# 1. Run full 195-assertion native verification suite (incl. 35/35 exp19 Local Cloud + OS --allow '' isolation!)
./dev.sh test

# 2. Launch REAL multi-window native Local Cloud (3 OS windows on Wayland/X11/Cocoa/Win32, or --backend headless)
./dev.sh cloud --backend headless --frames 5
./dev.sh cloud

# 3. Rebuild and open the zero-server Multi-Surface Browser Sea & click `cloud-demo.spell`:
./dev.sh web
# Click Peer A's grid -> stroke appears live in P3 Amber on Peer B -> Cloud Monitor increments counters live!
```

---

## 3. Verified Quantitative Proof

- **Native Suite (`./dev.sh test`):** **195/195 assertions passed** (`50` `SPELL/1` `TV-01..TV-14` + `42` VM-SDK + `22` `exp16` Sea Swarm + `24` `exp17` Language Zoo + `22` `exp18` WASM AOT + **`35` `exp19` 6-Pin Local Cloud**).
- **OS Isolation Proof (`exp19`):** `shimu --allow "" --ipc-fds 3,4 ext/spell/iso_worker.shimu` evaluates `(+ 40 2) == 42` in a separate OS address space and physically rejects adversarial floor tape `(fs/read "/etc/passwd")`.
- **Browser Multi-Surface Proof (`web/index.html`):** Clicking Peer A's canvas tile at `(72, 96)` updates `local_edits=1` on Peer A, delivers `peer_msgs=1` over bounded `chan lobby` onto Peer B (rendered with `0` non-amber RGB leaks via `surface "filter"`), updates `watched_procs=3` in unprivileged `cloud-monitor.spell [proc:ro]`, displays all 3 untamperable host Event Horizon pin badges, cleanly restores the single `640×400` CRT on switching back to `mandelbrot.c.spell` (`< 2 ms/f`), with **0 console errors**.
