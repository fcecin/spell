// ============================================================================
// host/guide.mjs — Canonical MCP Literacy Guide & Verified Examples for `spell`
//
// Single source of truth stamped into `ces/dist/spell_service.lua` by
// `ces/deploy.mjs` and imported directly by `magic/serve.mjs`.
// Every code example in this file is compiled/tested in `host/test_atlas.mjs`
// (and `dev.sh test`) so cold MCP-only chat AIs receive 100% ground-truth ABIs.
// ============================================================================

export const SPELL_GUIDE_SECTIONS = {
  overview: `# SPELL/1 Personal Machine — Production Software, OS & Games Guide

You are connected to the user's personal phantom-localhost WASM32 machine running at 60 FPS inside their browser.
- Every \`cast\` updates ONLY this user's machine and persists in their browser's \`IndexedDB\` (reloading keeps their software alive!).
- Calling \`publish\` seals the program to an immutable content-addressed \`/c/<sha256>\` blob in the World Map Atlas and returns a permanent shareable link (\`/#c=<sha256>\`) anyone can run or fork.

## Quality Bar & Self-Bootstrapping Capabilities
- Build **production-quality** software: crisp pixel-perfect desktop apps, tools, instruments, games, or even full **desktop OSes / IDEs**!
- **Counterfactuals First (Rule of Five Alternatives):** \`spell\` is a counterfactuals-driven language platform — \`/c/<sha256>\` is cheap collision-free glass, and \`#!\` is a counterfactual swap operator. Before settling on one design, ideate at least five distinct counterfactual alternatives (different tongues, open \`#! loom\` seams, \`#! prism\` parallel worlds, or capability envelopes) instead of defaulting to monolithic floor scripts.
- **World Map Discovery:** Before reinventing from scratch, search the Atlas (\`atlas_search({ query, kind, latest_only: true })\`) — results rank newest published versions first with direct \`share_url\` and \`sha256\`, so you can load (\`cast({ ref: "/c/<sha256>" })\`), inspect, fork, re-weave via \`#! loom /c/<sha256>\`, and re-\`publish\`.
- **Closed-Loop Multimodal Workflow:**
  1. Call \`read_guide({ topic: "c-kit" })\` FIRST.
  2. Call \`cast({ source, name, title })\` (up to 192 KiB inline, or unlimited size via \`ref: "/c/<sha256>"\`).
  3. Call \`peek\` (or \`peek({ detail: "casefile" })\` for one compact deterministic JSON Case File: active app/hash, lineage, sovereign \`identity\`, \`store_keys\`, \`last_err\`, \`lkg.recovered_from\`, \`viewport\`, and \`tabs\`).
  4. Call \`look\` to **SEE the live rendered screenshot** as a real image! For 1:1 native-pixel close-up inspection of small text or icons, pass \`look({ x, y, w, h, refresh: true })\` (e.g. a 320x200 crop) and call \`look()\` once more.
  5. Use \`machine_state({ op: "list"|"get"|"put"|"del"|"export"|"import", ... })\` to read, edit, snapshot, or hydrate the browser's persistent \`IndexedDB\` store (workspace files & Petnames, 0 server KV rent, live-synced into the running OS without rebooting) and \`machine_drive({ actions, include_casefile, include_image })\` to send live key/text/paste/mouse inputs (<= 32 actions) without rebooting.
  6. Polish until sharp, then call \`publish({ name, title, caption })\` when ready to mint a permanent shareable \`#c=<sha256>\` URL.

## Sovereign Identity, LKG Recovery & Browser Input
- **Zero-Custody Identity:** On \`/\`, the browser mints a persistent Ed25519 keypair in \`IndexedDB\` (\`spell_id_v1\`, private key never crosses the Event Horizon) and injects read-only \`__id_pub\` (64-hex) plus default \`__id_handle\` (\`<pigment>-<first4hex>\`, e.g. \`cobalt-a1b2\`, preserving any user-customized \`__id_handle\` in \`IDB_KV\`) into \`store_*\` for \`who\`/\`say\`/\`beam\`. Untrusted \`#c=\`/\`#play=\`/\`#gh=\` links do not see personal keys or \`__id_pub\`.
- **3-Slot Atomic LKG Unbrickability:** Before booting any non-default persisted root on \`/\`, the browser arms \`lkg_booting\` and clears it on first \`ack(ok:true)\`. If a reload finds \`lkg_booting\` still set (crashed/frozen boot), it automatically falls back to \`previous\` then \`factory\` (\`magic-home.spell\`), writes \`"LKG recovered from crashed root <sha12>"\` into \`__last_err\`, and reports \`lkg.recovered_from\` in \`peek({ detail: "casefile" })\`.
- **Clipboard Paste, IME & Modifiers:** \`Ctrl+V\`/\`Cmd+V\` paste and IME \`compositionend\` (e.g. Portuguese \`ã/ç/é\`) feed straight into the running canvas (ignored when focus is inside the Navigator Bar URL input); keyboard events pass modifier bits (\`1=Shift, 2=Ctrl, 4=Alt, 8=Meta\`).

## Picking the Right Tongue
- \`#! c-kit\` — **#1 RECOMMENDED for apps, tools, editors, OSes, IDEs, synths, and games!** C99->WASM32 supporting up to **1,048,576 pixels** (\`640x400\` default, \`1280x720\`/\`1280x800\`, or exact **dynamic native viewport** via \`frame_w() == 0\`), pre-loaded with 95-glyph 5x7 font (with descenders), 2D/gradient/rounded-rect/alpha primitives, buttons/sliders/panels, full keyboard typing (\`on_char\`), multi-wave polyphonic WebAudio (\`snd_play\`/\`snd_beep\`), **zero-room 60 FPS multiplayer** (\`chan_send\`/\`chan_recv\`), **non-blocking HTTP** (\`net_get\`/\`net_post\`/\`net_poll\`), **persistent browser disk** (\`store_get\`/\`store_put\`/\`store_del\`), and self-bootstrapping \`sys_boot("/c/<sha256>")\` + \`sys_boot_src(src, name)\`.
- \`#! rio\` — **Composable Plan-9 Portal Windowing Layer** (stack \`#! rio\\n#! c-kit\`): run up to 7 isolated child worlds (\`mandelbrot_hd.c.spell\`, \`coral-room\`, \`tracker\`, \`md\`, inline \`#!\` source, or SHA-256 verified \`/c/<sha256>\`) inside alpha-tagged (\`win_portal(1..7)\`) rectangles with automatic painter's Z-order occlusion, untamperable host Event Horizon pin badges, live resize, audio mute, and zero DOM tiles.
- \`#! c-wasm\` — Raw bare-metal C99->WASM32 (\`fb[1048576]\` + \`snd_play\`/\`snd_beep\` + \`chan_send\`/\`chan_recv\` + \`net_get\`/\`net_post\`/\`net_poll\` + \`store_*\` + \`sys_boot\`/\`sys_boot_src\` + \`on_char\`/\`on_key\`/\`on_mouse\`).
- \`#! lua-wasm\` — Integer Lua->WASM32 (\`fb[256000]\`, default 160x100 upscaled, up to 640x400) for grid/cellular simulations.
- \`#! coral-room\` — Instant 40x20 multiplayer collaborative pixel canvas automatically synced across all peers running the same program hash.
- \`#! tracker\` — 4-channel 16-step WebAudio chiptune sequencer.
- \`#! basic\`, \`#! logo\`, \`#! forth\`, \`#! md\`, \`#! csv-sheet\`, \`#! sea\` — Classic & multi-window tongues (\`read_guide({ topic: "classic" })\`).`,

  'c-kit': `# \`#! c-kit\` — Production 60 FPS WASM32 App, OS & Game Standard Library

\`#! c-kit\` compiles straight to native WASM32 at 60 FPS with a zero-overhead C99 standard library pre-injected. **Do NOT redeclare \`fb\`, \`main\`, or any helper below.**

## Resolution, Viewport & Pre-Injected Globals
- \`CK_W\`, \`CK_H\` — Active framebuffer dimensions (default \`640x400\`).
  - **HD Fixed Resolution:** Export \`int frame_w(void) { return 1280; } int frame_h(void) { return 720; }\` (any \`W * H <= 1,048,576\`, e.g. \`1280x800\`, \`1280x720\`, \`1024x768\`, \`960x600\`).
  - **Dynamic Pixel-Perfect Native Viewport (Great for OSes & IDEs!):** Export \`int frame_w(void) { return 0; }\` — the machine automatically sizes \`CK_W x CK_H\` to fill the user's browser window at crisp 1:1 aspect ratio (up to \`1,048,576\` pixels) and calls optional \`int on_resize(int w, int h)\` on window resize!
- \`mx\`, \`my\` (exact pixels in \`0..CK_W-1\`, \`0..CK_H-1\`), \`mdown\` (1 while held), \`mbtn\` (0=left, 1=mid, 2=right), \`mclicked\` (1 on click frame), \`mreleased\` (1 on release frame) — **updated automatically!**

## Exports You Write (Only \`render\` is Required)
- \`int frame_w(void)\` / \`int frame_h(void)\` — Optional fixed resolution or \`0\` for dynamic native viewport.
- \`int init(void)\` — Optional startup setup (persistent \`store_get\` disk is ALREADY loaded before \`init\` runs!).
- \`int on_resize(int w, int h)\` — Optional callback when dynamic viewport resizes.
- \`int tick(void)\` — Optional 60 Hz physics/simulation update.
- \`int render(int t)\` — **REQUIRED.** Draw UI/world and return \`0\`.
- \`int on_char(int ch)\` — Optional full keyboard typing! Exact ASCII \`32..126\` + \`8=Backspace, 9=Tab, 13=Enter, 27=Esc, 127=Delete\`.
- \`int on_key(int code)\` — Optional key-down hook: \`1=Up 2=Dn 3=Lt 4=Rt 5=Space 6=R 7=P 8=S 9=G 10=C 11=W 12=A 13=D 14=Enter 15=BS 16=Tab 17=Esc 18=Home 19=End 20=PgUp 21=PgDn 22=Del\` (plus ASCII \`32..126\`).
- \`int on_mouse(int act, int x, int y)\` / \`int on_mouse_btn(int act, int btn, int x, int y)\` — Optional direct mouse callbacks (\`act\`: \`1=down 2=move 3=up\`, \`btn\`: \`0=L 1=M 2=R\`; raw coords are \`0..W-1 x 0..H-1\` when \`W > 640 || H > 400\`, else \`0..639 x 0..399\` — prefer \`mx\`/\`my\`, which \`c-kit\` always maps into \`0..CK_W-1 x 0..CK_H-1\`).

## Pre-Injected Stdlib APIs (Ready to Call Directly!)
- **Color & Pixels:** \`rgb(r, g, b)\`, \`clear_fb(col)\`, \`px_set(x, y, col)\`, \`px_blend(x, y, r, g, b, alpha)\`
- **2D Vector & Layout:** \`fill_rect(x, y, w, h, col)\`, \`fill_grad_v(x, y, w, h, col_top, col_bot)\`, \`fill_round_rect(x, y, w, h, r, col)\`, \`stroke_rect(x, y, w, h, col)\`, \`draw_bevel(x, y, w, h, bg, hi, lo)\`, \`draw_line(x0, y0, x1, y1, col)\`, \`draw_circle(cx, cy, r, col)\`, \`fill_circle(cx, cy, r, col)\`, \`draw_grid(x, y, w, h, step, col)\`
- **Crisp 5x7 Full-ASCII Typography (32..126, \`6*scale\` px/char, crisp descenders for \`g, j, p, q, y\`, supports \`\\n\`):**
  \`draw_char(x, y, ch, col, scale)\`, \`draw_text(x, y, "HELLO", col, scale)\`, \`draw_text_center(cx, y, "TITLE", col, scale)\`, \`draw_text_w("HELLO", scale)\`, \`draw_int(x, y, val, col, scale)\`
- **Immediate-Mode Interactive UI:**
  - \`ui_hit(x, y, w, h)\` -> \`1\` if mouse inside
  - \`ui_panel(x, y, w, h, "TITLE", bg, border, accent)\` -> framed window with header
  - \`ui_button(x, y, w, h, "LABEL", active)\` -> beveled button with hover/press/active states; returns \`1\` on click!
  - \`ui_slider(x, y, w, h, val, minv, maxv, accent)\` -> draggable slider returning new clamped value!
- **Persistent Local Machine Disk (\`IndexedDB\`, survives reloads & shared across apps/OSes!):**
  - \`int store_get(const char *key, char *out, int cap)\` -> synchronous read; returns byte length or \`-1\` if missing. On \`/\`, read-only \`__id_pub\` (64-hex Ed25519 public key) and \`__id_handle\` (\`<pigment>-<first4hex>\`, e.g. \`cobalt-a1b2\`, or user-customized handle) are pre-injected automatically; \`__last_err\` carries compiler bounce-back or 3-slot LKG crash-recovery notes.
  - \`int store_put(const char *key, const char *val)\` -> saves string (up to 4095 B, total personal store <= 64 KiB; \`__id_pub\` is read-only) immediately to RAM & \`IndexedDB\`. Also live-accessible to the user's AI via MCP \`machine_state\`.
  - \`int store_del(const char *key)\` -> removes key from persistent local disk.
- **Zero-Room 60 FPS Multiplayer (\`chan\` on orthogonal \`app:<sha256>\` topic):**
  - \`int chan_send(const char *msg)\` -> broadcasts null-terminated ASCII message (up to 511 B) across all tabs/machines running the same \`#c=<sha256>\` URL (zero rooms, zero code-cast exposure). Returns \`0\` or \`-1\` if send queue is full.
  - \`int chan_recv(char *out, int cap)\` -> pops next remote \`chan\` message into \`out\` (null-terminated). Returns byte length \`>= 0\` or \`-1\` if empty.
- **Non-Blocking HTTP (\`net\` pin — same-origin APIs + allowlisted HTTPS, isolated from \`chan_recv\`):**
  - \`int net_get(const char *url)\` -> queues an async HTTP GET (\`url\` up to 511 B: clean same-origin relative paths like \`"sea?latest=1&limit=24"\`, \`"atlas"\`, \`"blob/<sha256>"\`, or allowlisted HTTPS origins like \`https://ces.pubcom.org/\` and \`https://raw.githubusercontent.com/\`). Returns positive request ID \`rid >= 1\`, or \`-1\` if \`net\` is unavailable or the outgoing queue is full.
  - \`int net_post(const char *url, const char *body)\` -> queues an async same-origin JSON HTTP POST (\`Content-Type: application/json\`, \`url\` up to 511 B e.g. \`"publish"\`, \`body\` up to 32,767 B; cross-origin POST is blocked with \`E_NET_DENIED\`). Returns positive \`rid >= 1\`, or \`-1\` if unavailable/full.
  - \`int net_poll(int *status_out, char *body_out, int cap)\` -> pops the next completed response; writes HTTP status (\`200\`, \`404\`, or \`0\` on network/policy error) to \`*status_out\` when non-NULL, copies null-terminated body clamped to \`min(cap - 1, 32767)\` bytes into \`body_out\` when non-NULL and \`cap > 0\`, and returns matching \`rid >= 1\` (or \`0\` if no response is ready yet).
- **Self-Bootstrapping, Composable Layers & Clipboard:**
  - \`int sys_boot(const char *ref)\` -> fetches, SHA-256 verifies, and boots another \`/c/<sha256>\` program (pushes parent onto the boot stack).
  - \`int sys_boot_src(const char *src, const char *name)\` -> compiles and boots raw \`.spell\` source \`src\` (up to 65,535 B) in-place (enables live IDEs/REPLs and vertical layer composition like \`#! frame\\n#! c-kit\\n...\` or \`#! frame\\n/c/<sha256>\`; compile/boot errors bounce cleanly back to parent with \`store_get("__last_err", ...)\` populated).
  - \`int sys_back(void)\` -> pops the boot stack back to the parent OS/IDE/launcher (also reachable via Browser Back or \`Shift+Escape\`, or via the pure-spell \`#! frame\` composable return layer with zero host HTML chrome!).
  - \`int sys_copy(const char *text)\` -> copies text to clipboard on user click/key gesture.
- **Math & Real WebAudio Synth:** \`ksin(a)\`, \`kcos(a)\` (\`a\` in \`0..255\` = full circle, returns \`-1024..1024\`), \`isqrt(n)\`, \`iabs(x)\`, \`iclamp(v, lo, hi)\`, \`ilerp(a, b, t256)\`, \`krand()\` (\`0..32767\`), \`snd_play(hz, ms, wave, vol)\`, \`snd_beep(hz, ms)\`!
  - \`int snd_play(int hz, int ms, int wave, int vol)\` — multi-wave WebAudio synth (\`hz\` \`30..8000\`, \`ms\` \`5..1000\`, \`wave\`: \`0=square, 1=sine, 2=triangle, 3=sawtooth, 4=noise\`, \`vol\`: \`1..100\`). Queues up to **16 voices per frame**, drained every \`tick\`/\`render\`/input hook so polyphonic chords, basslines & drums play simultaneously (browser unlocks audio on first click/keypress).
  - \`int snd_beep(int hz, int ms)\` — shorthand delegating to \`snd_play(hz, ms, 0, 50)\`.

## Compiler Rules (Same Fast Integer C99->WASM32 Compiler)
- **SUPPORTED:** \`int\`, \`long\`, \`unsigned int\`, \`unsigned char\`, \`char\`, \`const char *\`, \`void\`, \`struct\`, \`#define\`, \`static\`, \`const\`, 1D arrays, \`for\`/\`while\`/\`if\`/\`else\`, \`?:\`, \`+=\`, \`++\`, string literals \`"..."\`.
- **NOT SUPPORTED:** NO \`float\`/\`double\` (use integer/fixed-point), NO \`switch\`/\`case\` (use \`if/else if\`), NO 2D arrays (\`a[y*W+x]\`), NO \`#include\`/stdlib, params \`<= 6\`.

## Verified Runnable Example (Interactive 640x400 Synth & Scope Pad)
\`\`\`c
#! c-kit
int freq = 440; int mod_depth = 40; int mode = 0;
int render(int t) {
  clear_fb(rgb(13, 16, 22));
  ui_panel(12, 12, 616, 376, "HARMONIC LAB // C-KIT 640x400", rgb(18, 22, 30), rgb(44, 54, 72), rgb(92, 225, 230));
  if (ui_button(24, 40, 88, 24, "PLAY TONE", 0)) snd_beep(freq, 120);
  if (ui_button(120, 40, 80, 24, "SINE", mode == 0)) { mode = 0; snd_beep(330, 30); }
  if (ui_button(208, 40, 80, 24, "FM", mode == 1)) { mode = 1; snd_beep(520, 30); }
  draw_text(306, 48, "FREQ:", rgb(160, 174, 196), 1);
  freq = ui_slider(342, 42, 150, 20, freq, 110, 1200, rgb(92, 225, 230));
  draw_int(500, 48, freq, rgb(245, 210, 110), 1);
  draw_text(536, 48, "Hz", rgb(140, 154, 176), 1);
  fill_rect(24, 78, 592, 252, rgb(8, 10, 14));
  draw_grid(24, 78, 592, 252, 32, rgb(20, 26, 36));
  stroke_rect(24, 78, 592, 252, rgb(52, 66, 88));
  int py = 204;
  for (int x = 0; x < 588; x++) {
    int ph = ((x * freq) >> 7) + t * 4;
    if (mode == 1) ph += (ksin(ph * 3) * mod_depth) >> 9;
    int y = 204 - ((ksin(ph) * 95) >> 10);
    if (x > 0) draw_line(26 + x - 1, py, 26 + x, y, rgb(110, 238, 244));
    py = y;
  }
  draw_text(24, 348, "DRAG SLIDER OR CLICK PLAY TONE (WEBAUDIO LIVE)", rgb(120, 136, 160), 1);
  return 0;
}
\`\`\``,

  'c-wasm': `# \`#! c-wasm\` — 60 FPS C99 -> WASM32 AOT Reference

\`#! c-wasm\` compiles pure integer C directly to native WASM32 inside the browser Worker.

## Pre-Declared Environment (DO NOT Redeclare!)
- \`int fb[1048576];\` is already declared (up to \`1,048,576\` RGBA32 pixels = 4,194,304 bytes -> supports \`1280x800\`, \`1280x720\`, \`1024x768\`, \`640x400\`, or dynamic viewport \`frame_w() == 0\`).
- \`get_fb\`, \`fb_bytes\`, and \`main\` are auto-injected — DO NOT define \`main()\` or \`fb[]\`.
- Pixel format (little-endian RGBA32, alpha=255):
  \`int rgba(int r, int g, int b) { return (-16777216) | (r & 255) | ((g & 255) << 8) | ((b & 255) << 16); }\`

## Exports (Only \`render\` is Required)
- \`int render(int t)\` — **REQUIRED.** Called every frame; write \`fb[y * W + x]\`, return \`0\`.
- \`int frame_w(void)\` / \`int frame_h(void)\` — Optional resolution (default \`640\`x\`400\`; \`320\`x\`200\` upscales crisp 2x and is 4x faster!; export \`frame_w() == 0\` for dynamic native viewport + optional \`int on_resize(int w, int h)\`). Must satisfy \`W * H <= 1048576\`.
- \`int init(void)\` — Optional one-time startup hook (\`store_get\` disk is pre-loaded before \`init\` runs).
- \`int tick(void)\` — Optional fixed 60 Hz physics/state update.
- \`int on_key(int code)\` — Optional key-down hook. Exact codes:
  \`1=Up 2=Down 3=Left 4=Right 5=Space 6=R 7=P 8=S 9=G 10=C 11=W 12=A 13=D 14=Enter 15=BS 16=Tab 17=Esc 18=Home 19=End 20=PgUp 21=PgDn 22=Del\` (plus ASCII \`32..126\`).
- \`int on_char(int ch)\` — Optional full ASCII text typing (\`32..126\` + \`8=BS 9=Tab 13=Enter 27=Esc 127=Del\`).
- \`int on_mouse(int act, int x, int y)\` / \`int on_mouse_btn(int act, int btn, int x, int y)\` — Optional pointer hooks (\`act\`: \`1=down 2=move 3=up\`, \`btn\`: \`0=L 1=M 2=R\`; coords are \`0..W-1 x 0..H-1\` when \`W > 640 || H > 400\`, else \`0..639 x 0..399\`).
- **Pre-Injected Hardware Primitives:**
  - \`int snd_play(int hz, int ms, int wave, int vol)\` — Multi-wave WebAudio synth (\`hz\` \`30..8000\`, \`ms\` \`5..1000\`, \`wave\`: \`0=square, 1=sine, 2=triangle, 3=sawtooth, 4=noise\`, \`vol\`: \`1..100\`; up to 16 voices queued per frame; unlocks on first click/key). \`snd_beep(hz, ms)\` delegates to \`snd_play(hz, ms, 0, 50)\`.
  - \`int chan_send(const char *msg)\` / \`int chan_recv(char *out, int cap)\` — Zero-room 60 FPS multiplayer on orthogonal \`app:<sha256>\` across any tabs sharing the same \`#c=<sha256>\` URL (\`msg\` up to 511 B null-terminated ASCII; \`chan_send\` returns \`0\` or \`-1\` if full; \`chan_recv\` returns length \`>= 0\` or \`-1\` if empty).
  - \`int net_get(const char *url)\` / \`int net_post(const char *url, const char *body)\` / \`int net_poll(int *status_out, char *body_out, int cap)\` — Non-blocking HTTP over the \`net\` pin (completely isolated from \`chan_recv\`). \`net_get\` permits clean same-origin relative paths (\`"sea?latest=1&limit=24"\`, \`"atlas"\`, \`"blob/<sha256>"\`) and allowlisted HTTPS origins; \`net_post\` sends same-origin JSON (\`Content-Type: application/json\`, \`body\` up to 32,767 B, e.g. \`"publish"\`; cross-origin POST is denied); both return positive \`rid >= 1\` or \`-1\`. \`net_poll\` writes HTTP status (\`200\`, \`404\`, or \`0\` on error) to \`*status_out\`, copies null-terminated body clamped to \`min(cap - 1, 32767)\` into \`body_out\`, and returns \`rid >= 1\` or \`0\` when idle.
  - \`int store_get(const char *key, char *out, int cap)\` / \`int store_put(const char *key, const char *val)\` / \`int store_del(const char *key)\` — Persistent \`IndexedDB\` machine disk (up to 4095 B/value).
  - \`int sys_boot(const char *ref)\` / \`int sys_boot_src(const char *src, const char *name)\` / \`int sys_copy(const char *text)\` — Boot \`/c/<sha256>\`, compile & boot raw \`.spell\` source (up to 65,535 B) in-place for live IDEs/REPLs, or copy to clipboard.
- Avoid exporting \`hud_val\` unless you want a debug telemetry bar drawn over your canvas.

## STRICT Compiler Subset Rules (READ CAREFULLY!)
- **SUPPORTED:** \`int\` (32-bit signed), \`long\` (64-bit signed, great for fixed-point!), \`unsigned int\`, \`void\`, \`struct\`, \`#define\`, \`const\`, \`static\`, 1D arrays (\`int a[64];\`, \`int p[4] = {1,2,3,4};\`), \`for\`/\`while\`/\`if\`/\`else\`, ternary \`?:\`, \`+=\`, \`++\`, bitwise ops.
- **NOT SUPPORTED (WILL FAIL TO COMPILE):**
  1. **NO \`float\` or \`double\`** — use integer / fixed-point math (\`int\` / \`long\`)!
  2. **NO \`switch\` / \`case\`** — use \`if / else if / else\`.
  3. **NO 2D arrays (\`int a[10][10]\`)** — use 1D arrays \`int a[100]; a[y * 10 + x]\`.
  4. **NO \`#include\` or C stdlib** (no \`sin\`, \`cos\`, \`sqrt\`, \`abs\`, \`rand\`, \`printf\`) — write small integer helpers!
  5. **Keep function parameters \`<= 6\`** and avoid infinite loops (watchdog kills hangs with \`E_FUEL\`).

## Verified Runnable 60 FPS Interactive Example (320x200 Ripple + Player)
\`\`\`c
#! c-wasm
int px = 160; int py = 100;
int rx = 160; int ry = 100; int rt = 999;

int _px(int r, int g, int b) {
  if (r < 0) r = 0; if (r > 255) r = 255;
  if (g < 0) g = 0; if (g > 255) g = 255;
  if (b < 0) b = 0; if (b > 255) b = 255;
  return (-16777216) | r | (g << 8) | (b << 16);
}
int _sin256(int a) {
  a = a & 255; int s = 1;
  if (a >= 128) { a = a - 128; s = -1; }
  if (a > 64) a = 128 - a;
  return s * ((a * (128 - a)) >> 4);
}
int frame_w(void) { return 320; }
int frame_h(void) { return 200; }
int init(void) { px = 160; py = 100; rt = 0; return 0; }
int tick(void) { if (rt < 999) rt = rt + 1; return 0; }
int on_key(int c) {
  if (c == 1 || c == 11) py -= 6;
  else if (c == 2 || c == 8) py += 6;
  else if (c == 3 || c == 12) px -= 6;
  else if (c == 4 || c == 13) px += 6;
  else if (c == 5) { rx = px; ry = py; rt = 0; }
  if (px < 8) px = 8; if (px > 311) px = 311;
  if (py < 8) py = 8; if (py > 191) py = 191;
  return 0;
}
int on_mouse(int act, int x, int y) {
  if (act == 1 || act == 2) { rx = x >> 1; ry = y >> 1; rt = 0; }
  return 0;
}
int render(int t) {
  for (int y = 0; y < 200; y++) {
    int row = y * 320;
    int dy = y - ry; int pdy = y - py;
    for (int x = 0; x < 320; x++) {
      int dx = x - rx; int pdx = x - px;
      int w = _sin256((dx * dx + dy * dy) / 24 - t * 4);
      int r = 16 + ((w + 256) >> 3);
      int g = 24 + ((_sin256(x + t * 2) + 256) >> 3);
      int b = 44 + ((w + 256) >> 2);
      if (pdx * pdx + pdy * pdy < 36) { r = 255; g = 215; b = 120; }
      fb[row + x] = _px(r, g, b);
    }
  }
  return 0;
}
\`\`\``,

  'lua-wasm': `# \`#! lua-wasm\` — 60 FPS Integer Lua -> WASM32 Reference

Compiles integer-only Lua directly to C99 -> WASM32.
- Pre-declared: \`fb[256000]\` (\`W * H <= 256000\`, up to \`640x400\`; default \`160x100\` upscaled, override with \`frame_w()\`/\`frame_h()\`) and \`rgba(r, g, b)\`.
- Declare global 0-indexed integer arrays with \`buf = array(16000)\` (up to \`1,048,576\` ints per array).
- Integer division is \`//\`, inequality is \`~=\`, bitwise \`& | ^ << >>\` supported, \`for i = 0, 159 do\` is inclusive.
- Exports: \`init()\`, \`tick()\`, \`render(t)\`, \`on_key(code)\` (1=Up 2=Dn 3=Lt 4=Rt 5=Space 6=R 8=S 9=G 10=C), \`on_mouse(act, vx, vy)\` (\`vx\` 0..639, \`vy\` 0..399).

## Verified Runnable Example
\`\`\`lua
#! lua-wasm
heat = array(16000)
function on_mouse(act, vx, vy)
  local gx = vx // 4
  local gy = vy // 4
  if gx >= 1 and gx < 159 and gy >= 1 and gy < 99 then
    heat[gy * 160 + gx] = 255
  end
  return 0
end
function tick()
  for y = 1, 98 do
    local r = y * 160
    for x = 1, 158 do
      local avg = (heat[r + x - 1] + heat[r + x + 1] + heat[r - 160 + x] + heat[r + 160 + x]) // 4
      if avg > 2 then heat[r + x] = avg - 2 else heat[r + x] = 0 end
    end
  end
  return 0
end
function render(t)
  heat[50 * 160 + 80] = 255
  for i = 0, 15999 do
    local h = heat[i]
    fb[i] = rgba(h, (h * 140) // 255, (h * 40) // 255)
  end
  return 0
end
\`\`\``,

  'coral-room': `# \`#! coral-room\` — Live Multiplayer Collaborative Pixel Canvas

A 40x20 interactive pixel board synced live across ALL connected browser tabs in the room over WebSocket \`chan\`.
- Body syntax: one \`x y #rrggbb\` per line (\`0 <= x < 40\`, \`0 <= y < 20\`), comments start with \`;\`.
- Users can click to paint in real time with each other and click \`[Seal /c/]\` to snapshot the board.

## Verified Runnable Example
\`\`\`text
#! coral-room
; Shared phosphor smiley synced across all open tabs
16 6 #ffe066
23 6 #ffe066
14 12 #5ce1e6
15 13 #5ce1e6
16 14 #5ce1e6
17 14 #5ce1e6
18 14 #5ce1e6
19 14 #5ce1e6
20 14 #5ce1e6
21 14 #5ce1e6
22 14 #5ce1e6
23 14 #5ce1e6
24 13 #5ce1e6
25 12 #5ce1e6
\`\`\``,

  tracker: `# \`#! tracker\` — 4-Channel 16-Step WebAudio Chiptune Sequencer

Turns plain-text note grids into an interactive visual step sequencer with WebAudio square-wave synth (click canvas to unlock audio & edit steps).
- Directives: \`TITLE <text>\`, \`BPM <60..240>\`, \`CH1\`..\`CH4\` followed by up to 16 notes (\`C2..C6\`, \`.\` rest, optional \`|\` barlines).

## Verified Runnable Example
\`\`\`text
#! tracker
TITLE Midnight Arpeggio
BPM 138
CH1 C4 . E4 . | G4 . B4 . | C5 . B4 . | G4 . E4 .
CH2 C3 . . .  | G2 . . .  | A2 . . .  | G2 . . .
CH3 .  . G4 . | .  . B4 . | .  . E5 . | .  . D5 .
\`\`\``,

  classic: `# Classic Tongues & Composable \`#!\` Layers

## Composable Layers (Stack on Line 1 Above Any Tongue)
- \`#! loom\` / \`#! shard\` — Polyglot open-seam content-addressed weaver (\`tongue =\`, \`wrap =\`, \`use slot = ref\`, \`set slot = val\`, single-pass \`@{slot}\` textual transclusion, \`alias\`, monotonic \`deny <pin>\`, topological preamble dedup by True Name) AND 3-line counterfactual re-binder (\`#! loom /c/<sha256>\` overrides any transitive seam, tongue, wrapper, or pin without editing the original).
- \`#! prism\` — Counterfactual multi-world runner (\`base = <ref>\` + 1..16 \`world "Label" key=ref wrap=layer deny=pin ...\` branches) flipping live on canvas (\`1..9\`, \`[\`/\`]\`, click pills, per-world fault isolation) or evaluating all branches in headless \`mode = all\`.
- \`#! rio\` — Plan-9 alpha-tag (\`1..7\`) portal compositor layer for \`#! c-kit\`/\`#! c-wasm\` desktops (\`win_portal\`, \`win_spawn\`, \`win_place\`, \`win_mouse\`, \`win_key\`, \`win_focus\`, \`win_kill\`, \`win_mute\`, \`win_stat\`, \`win_frames\`, \`win_title\`, \`win_badge\`, \`win_err\`, \`win_poll_event\`; capability bitmask \`WIN_CAP_COMPUTE=1, CAS=2, CHAN=4, CLOCK=8, NET=16, STORE=32, PROC_RO=64, AMBER=128\`).
- \`#! amber-crt\` — Remaps any tongue's framebuffer onto 1982 IBM P3 amber phosphor.
- \`#! frame\` — Pure-canvas \`<- BACK\` return-frame overlay with zero host HTML chrome.
- \`#! profile\` — Overlays a live microsecond frame-time sparkline.
- \`#! wasm-jit\` — Fail-closed capability guard requiring \`pin "compute"\`.

## Other Built-In Tongues
- \`#! basic\` — 1981 line-numbered BASIC (\`10 CLS\`, \`20 COLOR #5ce1e6\`, \`30 PRINT "HI"\`, \`40 PLOT X,Y\`, \`50 LINE X1,Y1,X2,Y2\`, \`60 RECT X,Y,W,H\`, \`70 FOR I=1 TO 10\` / \`NEXT I\`, \`GOTO\`, \`IF ... THEN\`, \`BEEP\`, \`END\`).
- \`#! logo\` — Turtle graphics (\`TO STAR :N\`, \`REPEAT 5 [ FD 80 RT 144 ]\`, \`END\`, \`COLOR #5ce1e6\`, \`HOME\`, \`PU\`, \`PD\`).
- \`#! md\` — Zero-clock Markdown document rendered onto the CRT.
- \`#! csv-sheet\` — Live formula spreadsheet (\`Item,Qty,Price,Total\` with \`=B1*C1\`, \`=SUM(D1:D3)\`).
- \`#! sea\` — Declarative multi-window Local Cloud spawning multiple linked surfaces (\`chan lobby\`, \`window a 640x400 "A" -> coral-room [chan:lobby]\`).`,
};

export const SPELL_GUIDE_RESOURCES = [
  { uri: 'spell://guide/overview', name: 'SPELL/1 Overview & Vision Loop', description: 'Production software guide: read_guide, cast, peek/casefile, machine_state, machine_drive, look, sovereign identity, and 3-slot LKG recovery.', mimeType: 'text/markdown', key: 'overview' },
  { uri: 'spell://guide/c-kit', name: 'c-kit 60 FPS App & Game Stdlib', description: 'Recommended C99->WASM32 stdlib (up to 1M px / dynamic viewport): 5x7 font with descenders, 2D/gradient/round-rect UI, store_*, sys_boot/sys_boot_src, chan_send/chan_recv multiplayer, net_get/net_post/net_poll HTTP, and multi-wave WebAudio snd_play.', mimeType: 'text/markdown', key: 'c-kit' },
  { uri: 'spell://guide/c-wasm', name: 'c-wasm 60 FPS C99->WASM32 Guide', description: 'Raw integer-only C99 ABI (fb[1048576]), keycodes, on_char, on_mouse, snd_play/snd_beep, chan_send/chan_recv, net_get/net_post/net_poll, store_*, sys_boot/sys_boot_src, compiler limits, and runnable example.', mimeType: 'text/markdown', key: 'c-wasm' },
  { uri: 'spell://guide/lua-wasm', name: 'lua-wasm 60 FPS Integer Lua Guide', description: 'Integer Lua->WASM32 syntax, fb[256000], array(), rgba(), and runnable example.', mimeType: 'text/markdown', key: 'lua-wasm' },
  { uri: 'spell://guide/coral-room', name: 'coral-room Multiplayer Pixel Canvas', description: 'Live WebSocket multi-tab collaborative pixel board format.', mimeType: 'text/markdown', key: 'coral-room' },
  { uri: 'spell://guide/tracker', name: 'tracker 4-Channel Chiptune Sequencer', description: 'Plain-text 16-step WebAudio synthesizer grid format.', mimeType: 'text/markdown', key: 'tracker' },
  { uri: 'spell://guide/classic', name: 'Classic Tongues & #! Layers', description: 'amber-crt, profile, basic, logo, md, csv-sheet, and multi-window #! sea.', mimeType: 'text/markdown', key: 'classic' },
];

export function getGuideText(topic = 'overview') {
  const k = String(topic || 'overview').trim().toLowerCase();
  if (k === 'all') {
    return Object.values(SPELL_GUIDE_SECTIONS).join('\n\n---\n\n');
  }
  if (Object.prototype.hasOwnProperty.call(SPELL_GUIDE_SECTIONS, k)) {
    return SPELL_GUIDE_SECTIONS[k];
  }
  return null;
}
