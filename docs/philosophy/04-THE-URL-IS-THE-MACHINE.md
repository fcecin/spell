# 04 — The URL Is the Machine

*Captured from voice notes (2026-12-23) — the 1 KB URL hackathon meets the Self-Rewriting UTF-8 Machine.*

---

## 1. Beyond "Program in a URL"

The classic 1 KB URL hack compresses a static game or script into a URL hash and feeds it to a **fixed machine** (like an Atari 2600 cartridge feeding a frozen 6502 instruction set). That is already neat.

**`spell` breaks that ceiling:**

> **The URL does not just carry a program. The URL *is* the self-rewriting machine.**

The hosted runtime (`01_engine.js` today; compiled C99 `wasm32` silicon next) is ONLY the **Virtual Machine Application SDK** — a bounded `640×420` pixel/text/audio CRT chalk circle + the microscopic Byte-0 seed.

When someone clicks a `#s=<compressed-spell>` or `#play=<compressed-spell>` URL:
1. The browser unpacks the raw UTF-8 string directly from the URL fragment (**zero server, zero database, zero accounts**).
2. The Byte-0 machine reads the UTF-8 string, dynamically rewrites its own character-level `readers`, `opcodes`, `registers`, and hardware CRT mode (`320×200` video, `640×400` forms, `80×25` IBM VGA text, `40×25` chunky text).
3. The machine boots **inside the `<canvas>` CRT** — running a custom arcade game, a custom Forms spreadsheet, an invented 10-line micro-language, or a live X-Ray inspector — **pixel-for-pixel identical to the native Linux Wayland desktop window.**
4. One click on **Lift the Veil** reveals the live UTF-8 tape beside the CRT. Change three lines, watch the live URL byte meter update (`~300–900 bytes`), click **Copy Playable Link**, and hand someone a brand-new machine inside a single tweet.
