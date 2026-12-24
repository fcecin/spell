// ============================================================================
// host/guide.mjs — Canonical MCP Literacy Guide & Verified Examples for `spell`
//
// Single source of truth stamped into `ces/dist/spell_service.lua` by
// `ces/deploy.mjs` and imported directly by `magic/serve.mjs`.
// Every code example in this file is compiled/tested in `host/test_atlas.mjs`
// (and `dev.sh test`) so cold MCP-only chat AIs receive 100% ground-truth ABIs.
// ============================================================================

export const SPELL_GUIDE_SECTIONS = {
  overview: `# SPELL/1 Live Glass — Quick Start for AI Agents

You are connected to a live 640x400 browser CRT running an isolated WASM32 Web Worker.
Every \`cast\` hot-swaps every open browser tab watching this room within ~1 second.

## Closed-Loop Multimodal Workflow
1. Call \`read_guide\` for the tongue you want (\`c-wasm\`, \`lua-wasm\`, \`coral-room\`, \`tracker\`, or \`classic\`).
2. Call \`cast({ source, name, title })\` — Line 1 MUST start with \`#! <tongue>\`.
3. Call \`peek\` to check real browser WASM32 compilation/runtime telemetry (\`ok\`, \`err\`, \`bloom_ms\`, \`fps\`).
4. Call \`look\` to **SEE the live rendered screenshot** of the user's browser CRT as an image!
5. Visually critique your own output (layout, contrast, legibility, bugs) and re-\`cast\` until sharp.

## Picking the Right Tongue
- \`#! c-wasm\` — **Best for 60 FPS visuals, games, shaders, physics, synths-visuals, interactive art.** Live C99 -> WASM32 AOT.
- \`#! lua-wasm\` — **Best for cellular automata / grid sims (default 160x100 upscaled).** Integer Lua -> C99 -> WASM32 AOT.
- \`#! coral-room\` — **Best for instant multiplayer collaborative pixel art** (40x20 grid synced across all browser tabs over WebSocket).
- \`#! tracker\` — **Best for playable WebAudio chiptune music** (4-channel 16-step sequencer with clickable note grid).
- \`#! basic\`, \`#! logo\`, \`#! forth\`, \`#! md\`, \`#! csv-sheet\`, \`#! sea\` — Classic/declarative tongues (\`read_guide({ topic: "classic" })\`).
- **Composable \`#!\` layers** (stack above any tongue): \`#! amber-crt\` (P3 amber phosphor), \`#! profile\` (live ms/frame HUD).`,

  'c-wasm': `# \`#! c-wasm\` — 60 FPS C99 -> WASM32 AOT Reference

\`#! c-wasm\` compiles pure integer C directly to native WASM32 inside the browser Worker.

## Pre-Declared Environment (DO NOT Redeclare!)
- \`int fb[256000];\` is already declared (\`640*400 = 256000\` pixels = 1,024,000 bytes).
- \`get_fb\`, \`fb_bytes\`, and \`main\` are auto-injected — DO NOT define \`main()\` or \`fb[]\`.
- Pixel format (little-endian RGBA32, alpha=255):
  \`int rgba(int r, int g, int b) { return (-16777216) | (r & 255) | ((g & 255) << 8) | ((b & 255) << 16); }\`

## Exports (Only \`render\` is Required)
- \`int render(int t)\` — **REQUIRED.** Called every frame; write \`fb[y * W + x]\`, return \`0\`.
- \`int frame_w(void)\` / \`int frame_h(void)\` — Optional resolution (default \`640\`x\`400\`; \`320\`x\`200\` upscales crisp 2x and is 4x faster!). Must satisfy \`W * H <= 256000\`.
- \`int init(void)\` — Optional one-time startup hook.
- \`int tick(void)\` — Optional fixed 60 Hz physics/state update.
- \`int on_key(int code)\` — Optional key-down hook. Exact codes:
  \`1=Up  2=Down  3=Left  4=Right  5=Space  6=R  7=P  8=S  9=G  10=C  11=W  12=A  13=D\`
- \`int on_mouse(int act, int x, int y)\` — Optional pointer hook: \`act\`: \`1=down 2=move 3=up\`; \`x\` is \`0..639\`, \`y\` is \`0..399\` (canvas coordinates: divide by 2 if \`frame_w() == 320\`).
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
- Pre-declared: \`fb[256000]\` and \`rgba(r, g, b)\`. Default frame size: \`160x100\` (override with \`frame_w()\`/\`frame_h()\`).
- Declare global 0-indexed integer arrays with \`buf = array(16000)\`.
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
- \`#! amber-crt\` — Remaps any tongue's framebuffer onto 1982 IBM P3 amber phosphor.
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
  { uri: 'spell://guide/overview', name: 'SPELL/1 Overview & Vision Loop', description: 'How to cast, inspect telemetry, and visually see the live CRT via look.', mimeType: 'text/markdown', key: 'overview' },
  { uri: 'spell://guide/c-wasm', name: 'c-wasm 60 FPS C99->WASM32 Guide', description: 'Exact integer-only C99 ABI, keycodes, mouse coords, compiler limits, and runnable 60 FPS example.', mimeType: 'text/markdown', key: 'c-wasm' },
  { uri: 'spell://guide/lua-wasm', name: 'lua-wasm 60 FPS Integer Lua Guide', description: 'Integer Lua->WASM32 syntax, array(), rgba(), and runnable example.', mimeType: 'text/markdown', key: 'lua-wasm' },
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
