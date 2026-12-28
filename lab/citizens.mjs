#!/usr/bin/env node
// lab/citizens.mjs — Autonomous Loop-Safe [AI] Citizen Swarm for SPELL/1 on CES
//
// Runs 3 transparently badged, deterministic Ed25519 [AI] citizens over live CES:
//   1. [AI] Loomwright (`weaver-lw`)        — Watches Loomweave (`app:<loom_sha>`) for human
//                                             `!wish` Living Notes, synthesizes bespoke 60 FPS
//                                             `#! c-kit` WASM32 spells, verifies compilation via
//                                             real `shimu` `cc/compile`, publishes `/c/<sha256>`,
//                                             and broadcasts `C|` Spell Card + crimson `T|` thread.
//   2. [AI] Oracle-Cartographer (`oracle-map`) — Watches Atlas Sea II (`app:<atlas_sha>`) for
//                                             `M|` rift crossings and responds off-hot-path with
//                                             grounded `O|<name>|<prophecy>` landmark edicts.
//   3. [AI] Reef-Grafter (`reef-grafter`)   — Reads `/sea` + `/atlas`, composes & verifies Gen-2
//                                             stacked `#! halftone` / `#! wiretap` remixes over
//                                             `/c/<sha256>`, and publishes real `used_by` DAG edges.
//
// Hard Safety & Anti-Loop Laws:
//   - Deterministic Ed25519-derived short IDs with fresh random 24-hex per-session machineIds;
//     explicit role `AI` on every `P|`, `C|`, `N|` packet.
//   - STRICT ANTI-BOT-LOOP: ignores ALL incoming `N|`, `C|`, `P|`, `T|` packets with `role === 'AI'`
//     (or any non-`'H'` role on wishes) or whose `oid` matches any citizen ID / `ai-*` / `plaza001`.
//   - Bounded deduplication Sets/Maps, publish cooldown (>= 4s default), per-oid wish cooldown
//     (>= 15s default), global hourly publish cap (<= 24/hr default), per-hero Oracle cooldown
//     (>= 10s default) + global Oracle cooldown (>= 3s default), bounded HTTP timeouts & 512 KiB
//     streaming byte caps, strict ASCII sanitization & <= 160-char prompt cap.
//   - Sandboxed `shimu` (`--allow fs-read,c-compiler`, zero write/exec/net/env, minimal env)
//     `boot.shimu` + `cc/compile` WASM32 verification before EVERY `/publish`.

import dns from 'node:dns';
dns.setDefaultResultOrder('ipv4first');

import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

const HERE = import.meta.dirname;
const REPO_ROOT = path.resolve(HERE, '..');
export const SPELLS_DIR = path.resolve(REPO_ROOT, 'ext/spell/spells');
export const BOOT_SHIMU = path.resolve(REPO_ROOT, 'ext/spell/boot.shimu');
export const DEFAULT_BASE_URL = 'https://ces.pubcom.org/service/spell';

const HEX64_RE = /^[0-9a-f]{64}$/;
const MACHINE_ID_RE = /^[0-9a-f]{16,32}$/;
const PURE_C_SPELL_HEADER_RE = /^#!\s*(c-kit|c-wasm)(?:\s|$)/;
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

export const DEFAULT_FETCH_TIMEOUT_MS = 15_000;
export const DEFAULT_FETCH_MAX_BYTES = 512 * 1024;

const SHIMU_COMPILE_SANDBOX_ARGS = [
  '--allow', 'fs-read,c-compiler',
  '--deny', 'exec,fs-write,net,net-listen,http,env,git,desktop,gui,audio',
];
const SHIMU_HEADER_SANDBOX_ARGS = [
  '--allow', 'fs-read',
  '--deny', 'exec,fs-write,c-compiler,net,net-listen,http,env,git,desktop,gui,audio',
];

// ---- Path & Binary Resolution ----
export function resolveShimuBin() {
  if (process.env.SHIMU_BIN) return process.env.SHIMU_BIN;
  for (const rel of ['.deps/shimu/shimu', '../shimu/shimu']) {
    const p = path.resolve(REPO_ROOT, rel);
    if (fs.existsSync(p)) return p;
  }
  return 'shimu';
}

export function normalizeBaseUrl(raw) {
  return String(raw || DEFAULT_BASE_URL).trim().replace(/\/+$/, '');
}

export function baseToWsUrl(baseUrl, machineId) {
  const norm = normalizeBaseUrl(baseUrl);
  const wsBase = norm.replace(/^https:\/\//i, 'wss://').replace(/^http:\/\//i, 'ws://');
  return `${wsBase}/ws?m=${encodeURIComponent(machineId)}`;
}

// ---- Deterministic Ed25519 Citizen Identities + Non-Predictable Session machineIds ----
export function mintMachineId() {
  return crypto.randomBytes(12).toString('hex');
}

export function deriveCitizenIdentity(seedName, handle, opts = {}) {
  const seed32 = crypto.createHash('sha256')
    .update(`spell/citizens/ed25519/v1:${seedName}`)
    .digest();
  const priv = crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed32]),
    format: 'der',
    type: 'pkcs8',
  });
  const spki = crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' });
  const pubHex = spki.subarray(-32).toString('hex');
  const shortId = pubHex.slice(0, 8);
  const explicitMid = opts && typeof opts.machineId === 'string' && MACHINE_ID_RE.test(opts.machineId)
    ? opts.machineId
    : null;
  const machineId = explicitMid || mintMachineId();
  return { seedName, handle, pubHex, shortId, machineId };
}

function resolveSessionIdentity(identity, defaultIdentity, explicitMachineId = null) {
  let machineId = null;
  if (typeof explicitMachineId === 'string' && MACHINE_ID_RE.test(explicitMachineId)) {
    machineId = explicitMachineId;
  } else if (
    identity !== defaultIdentity
    && identity
    && typeof identity.machineId === 'string'
    && MACHINE_ID_RE.test(identity.machineId)
  ) {
    machineId = identity.machineId;
  } else {
    machineId = mintMachineId();
  }
  return { ...identity, machineId };
}

export const CITIZEN_IDS = {
  loomwright: deriveCitizenIdentity('loomwright', 'weaver-lw'),
  oracle: deriveCitizenIdentity('oracle-cartographer', 'oracle-map'),
  grafter: deriveCitizenIdentity('reef-grafter', 'reef-grafter'),
};

export function defaultOwnIdSet(extra = []) {
  const s = new Set([
    CITIZEN_IDS.loomwright.shortId,
    CITIZEN_IDS.oracle.shortId,
    CITIZEN_IDS.grafter.shortId,
    'plaza001',
  ]);
  for (const id of extra) {
    if (id) s.add(String(id).toLowerCase());
  }
  return s;
}

// ---- Bounded Deduplication & Rate-Limit Containers ----
export class BoundedSet {
  constructor(maxSize = 512) {
    this.maxSize = Math.max(8, maxSize);
    this.set = new Set();
  }
  has(v) { return this.set.has(v); }
  add(v) {
    if (this.set.has(v)) return this;
    if (this.set.size >= this.maxSize) {
      const oldest = this.set.values().next().value;
      if (oldest !== undefined) this.set.delete(oldest);
    }
    this.set.add(v);
    return this;
  }
  get size() { return this.set.size; }
}

export class BoundedMap {
  constructor(maxSize = 256) {
    this.maxSize = Math.max(8, maxSize);
    this.map = new Map();
  }
  get(k) { return this.map.get(k); }
  has(k) { return this.map.has(k); }
  set(k, v) {
    if (this.map.has(k)) this.map.delete(k);
    else if (this.map.size >= this.maxSize) {
      const oldest = this.map.keys().next().value;
      if (oldest !== undefined) this.map.delete(oldest);
    }
    this.map.set(k, v);
    return this;
  }
  get size() { return this.map.size; }
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function clampInt(v, lo, hi) {
  const n = Number.isFinite(v) ? Math.trunc(v) : 0;
  return Math.max(lo, Math.min(hi, n));
}

// ---- Strict Sanitization & Anti-Loop Wire Parsers ----
export function sanitizeAscii(raw, maxLen = 160) {
  const str = String(raw || '');
  let out = '';
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c === 10 || c === 13 || c === 9) {
      out += ' ';
    } else if (c >= 32 && c <= 126) {
      // Strip C99 string/comment breakers and wire delimiter '|'
      const ch = str[i];
      if (ch === '|' || ch === '"' || ch === "'" || ch === '\\' || ch === '`') {
        out += ' ';
      } else {
        out += ch;
      }
    }
  }
  return out
    .replace(/\/\*/g, ' ')
    .replace(/\*\//g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

export function sanitizeWishText(raw) {
  return sanitizeAscii(raw, 160);
}

export function extractWishPrompt(noteText) {
  const clean = sanitizeWishText(noteText);
  const m = clean.match(/^!wish\b[:\s-]*(.*)$/i);
  if (!m) return null;
  const prompt = sanitizeWishText(m[1] || '');
  return prompt || 'interactive serigraph loom';
}

export function isAiOrOwnOrigin(oid, role, ownIds) {
  const r = String(role || '').trim().toUpperCase();
  const id = String(oid || '').trim().toLowerCase();
  if (r === 'AI') return true;
  if (!id || id === 'plaza001' || id.startsWith('ai-')) return true;
  if (ownIds && ownIds.has(id)) return true;
  return false;
}

export function parseLoomWire(raw) {
  if (typeof raw !== 'string' || raw.length < 3 || raw[1] !== '|') return null;
  const tag = raw[0];
  const parts = raw.split('|');
  if (tag === 'P' && parts.length >= 6) {
    return {
      tag: 'P',
      oid: parts[1],
      handle: parts[2],
      role: parts[3],
      wx: Number.parseInt(parts[4], 10) || 0,
      wy: Number.parseInt(parts[5], 10) || 0,
    };
  }
  if (tag === 'N' && parts.length >= 9) {
    return {
      tag: 'N',
      oid: parts[1],
      handle: parts[2],
      role: parts[3],
      cid: parts[4],
      wx: Number.parseInt(parts[5], 10) || 0,
      wy: Number.parseInt(parts[6], 10) || 0,
      ink: Number.parseInt(parts[7], 10) || 0,
      text: parts.slice(8).join(' '),
    };
  }
  if (tag === 'C' && parts.length >= 10) {
    return {
      tag: 'C',
      oid: parts[1],
      handle: parts[2],
      role: parts[3],
      cid: parts[4],
      wx: Number.parseInt(parts[5], 10) || 0,
      wy: Number.parseInt(parts[6], 10) || 0,
      ink: Number.parseInt(parts[7], 10) || 0,
      sha256: parts[8].replace(/^\/c\//, ''),
      title: parts.slice(9).join(' '),
    };
  }
  if (tag === 'T' && parts.length >= 5) {
    return {
      tag: 'T',
      oid: parts[1],
      fromCid: parts[2],
      toCid: parts[3],
      ink: Number.parseInt(parts[4], 10) || 0,
    };
  }
  return null;
}

export function parseAtlasMigrant(raw) {
  if (typeof raw !== 'string' || !raw.startsWith('M|')) return null;
  const parts = raw.split('|');
  if (parts.length < 7) return null;
  const peer = sanitizeAscii(parts[1], 12).toLowerCase();
  const kind = sanitizeAscii(parts[2], 12).toUpperCase();
  const name = sanitizeAscii(parts[3], 15).replace(/[^A-Za-z0-9 _-]/g, '').trim();
  const hp = clampInt(Number.parseInt(parts[4], 10), 1, 999);
  const renown = clampInt(Number.parseInt(parts[5], 10), 0, 999);
  const deed = sanitizeAscii(parts.slice(6).join(' '), 31) || 'riftborn';
  if (!peer || !name || !['HERO', 'DRAGON', 'BARD'].includes(kind)) return null;
  return { peer, kind, name, hp, renown, deed };
}

// ---- Grounded, Non-Cliché Oracle-Cartographer Prophecy Synthesis ----
export function craftOracleProphecy(migrant) {
  const { peer, kind, name, hp, renown, deed } = migrant;
  const cleanDeed = sanitizeAscii(deed, 28) || 'riftborn';
  const prettyDeed = cleanDeed.replace(/-/g, ' ');
  const h = Number.parseInt(sha256Hex(`${peer}:${name}:${cleanDeed}:${renown}`).slice(0, 8), 16) >>> 0;

  let line = '';
  if (kind === 'DRAGON') {
    const opts = [
      `Circle the eastern snow peak above Saltmere; cool the embers (ren ${renown})`,
      `Watch the coastal rift from the eastern snow peak before dusk settles`,
    ];
    line = opts[h % opts.length];
  } else if (kind === 'BARD') {
    const opts = [
      `Carry word of ${prettyDeed} to Saltmere hearth before crossing the coastal rift`,
      `Sing ${prettyDeed} by Saltmere hearth; the dark monoliths hold older verses`,
    ];
    line = opts[h % opts.length];
  } else if (hp < 55) {
    line = `Wounded traveler (${prettyDeed}): rest at Saltmere hearth before taking the ridge`;
  } else if (/^slayer/i.test(cleanDeed)) {
    const capDeed = prettyDeed[0].toUpperCase() + prettyDeed.slice(1);
    const opts = [
      `${capDeed} (ren ${renown}): climb the eastern snow peak and hold the ridge`,
      `${capDeed}, renown ${renown}: patrol past the dark monoliths to Saltmere hearth`,
    ];
    line = opts[h % opts.length];
  } else if (renown >= 3) {
    const opts = [
      `Renown ${renown} (${prettyDeed}): climb the eastern snow peak before nightfall`,
      `Renown ${renown} (${prettyDeed}): keep watch between the dark monoliths and coastal rift`,
    ];
    line = opts[h % opts.length];
  } else {
    const opts = [
      `Arrived from @${peer} (${prettyDeed}): cross from coastal rift to Saltmere hearth`,
      `Traveler (${prettyDeed}, ren ${renown}): scout the dark monoliths east of the river`,
      `From @${peer} (${prettyDeed}): follow the high trail toward the eastern snow peak`,
      `Bound from the coastal rift (${prettyDeed}): warm your steel at Saltmere hearth`,
    ];
    line = opts[h % opts.length];
  }

  return sanitizeAscii(line, 92);
}

// ---- Bespoke 60 FPS `#! c-kit` WASM32 Synthesizer (`[AI] Loomwright`) ----
function wishHashU32(text) {
  return Number.parseInt(sha256Hex(text).slice(0, 8), 16) >>> 0;
}

function makeTitleFromWish(prompt, fallback) {
  const clean = sanitizeWishText(prompt)
    .replace(/^(compose|weave|build|make|create|forge|draw|paint|generate)\s+(a|an|the|me|us)?\s*/i, '')
    .trim();
  const words = clean.split(/\s+/).filter(Boolean).slice(0, 5);
  if (!words.length) return fallback;
  const titled = words
    .map((w) => w.replace(/(^|-)([a-z])/g, (_, sep, ch) => sep + ch.toUpperCase()))
    .join(' ');
  return sanitizeAscii(titled, 34) || fallback;
}

function makeSlug(title, archetype, hashHex) {
  const base = title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 22) || archetype;
  return `wish-${base}-${hashHex.slice(0, 6)}.c.spell`;
}

export function classifyWish(prompt) {
  const p = String(prompt || '').toLowerCase();
  if (/\b(synth|music|rhythm|polyrhythm|audio|beat|drum|melody|sequencer|sound|chime|chord|piano|organ|tempo|voice|fm|arp)\w*/.test(p)) {
    return 'synth';
  }
  if (/\b(particle|fluid|fire|flame|ember|aurora|smoke|rain|snow|water|galaxy|star|plasma|spark|wind|vortex|flow|ribbon)\w*/.test(p)) {
    return 'particle';
  }
  if (/\b(life|cellular|automata|garden|boid|flock|ant|ants|coral|moss|forest|bloom|swarm|grow|colony|cell|conway)\b|\b(cellular|automata|garden|boid|flock|coral|forest|swarm|colony|conway)\w*/.test(p)) {
    return 'life';
  }
  if (/\b(fractal|mandel|julia|orbit|chladni|nodal|resonant|spiral|lissajous|attractor|mandala|harmonic|pattern|math|wave)\w*/.test(p)) {
    return 'fractal';
  }
  return 'loom';
}

function buildSynthSpell(title, seed, prompt) {
  const bpmBase = 104 + (seed % 32);
  const pulseA = 3 + (seed % 4);
  const pulseB = 5 + ((seed >> 3) % 4);
  const pulseC = 4 + ((seed >> 6) % 5);
  const pulseD = 2 + ((seed >> 9) % 4);
  const lenC = /poly|3|5|7|12/i.test(prompt) ? 12 : 16;
  const lenD = /poly|5|7|9|10/i.test(prompt) ? 10 : 16;
  return `#! c-kit
/* keys: [CLICK] Toggle Step  [SPACE] Play/Pause  [UP/DN] BPM  [1..4] Mute  [R] Reseed */
/* ${title} -- Forged by [AI] Loomwright */

#define NVOICES 4
#define MAXSTEPS 16

int grid[64], vlen[4] = { 16, 16, ${lenC}, ${lenD} };
int vmute[4] = { 0, 0, 0, 0 }, vstep[4] = { 0, 0, 0, 0 }, vflash[4] = { 0, 0, 0, 0 };
int vhz[4] = { 220, 330, 440, 587 }, vwave[4] = { 2, 1, 2, 3 }, vcol[4];
int scale_hz[8] = { 196, 220, 262, 294, 330, 392, 440, 523 };
int bpm = ${bpmBase}, playing = 1, phase_acc = 0, scope[64], scope_i = 0, inited = 0;

int frame_w(void) { return 0; }

int seed_euclid(int v, int pulses, int rot) {
  int n = vlen[v];
  for (int s = 0; s < MAXSTEPS; s++) grid[v * MAXSTEPS + s] = 0;
  for (int s = 0; s < n; s++) if ((((s + rot) * pulses) % n) < pulses) grid[v * MAXSTEPS + s] = 1;
  return 0;
}

int reseed_all(int k) {
  seed_euclid(0, 3 + (k % 4), k & 7);
  seed_euclid(1, 5 + ((k >> 2) % 4), (k >> 3) & 7);
  seed_euclid(2, 3 + ((k >> 5) % 5), (k >> 4) & 7);
  seed_euclid(3, 2 + ((k >> 7) % 4), (k >> 5) & 7);
  return 0;
}

int init(void) {
  vcol[0] = rgb(29, 78, 137); vcol[1] = rgb(223, 154, 30);
  vcol[2] = rgb(30, 120, 88); vcol[3] = rgb(201, 58, 39);
  seed_euclid(0, ${pulseA}, 0); seed_euclid(1, ${pulseB}, 1);
  seed_euclid(2, ${pulseC}, 2); seed_euclid(3, ${pulseD}, 0);
  for (int i = 0; i < 64; i++) scope[i] = 0;
  inited = 1; return 0;
}

int trigger_step(void) {
  int energy = 0;
  for (int v = 0; v < NVOICES; v++) {
    int st = vstep[v];
    if (!vmute[v] && grid[v * MAXSTEPS + st]) {
      int hz = scale_hz[(st + v * 2) & 7] + (v == 3 ? 110 : 0);
      snd_play(hz, 95 - v * 12, vwave[v], 24);
      vflash[v] = 14; energy += (v + 1) * 14;
    }
    vstep[v] = (st + 1) % vlen[v];
  }
  scope[scope_i] = iclamp(energy, 0, 96);
  scope_i = (scope_i + 1) & 63;
  return 0;
}

int tick(void) {
  if (!inited) init();
  for (int v = 0; v < NVOICES; v++) if (vflash[v] > 0) vflash[v]--;
  if (playing) {
    phase_acc += bpm;
    if (phase_acc >= 900) { phase_acc -= 900; trigger_step(); }
  }
  return 0;
}

int on_key(int code) {
  if (code == 5 || code == 32) { playing = !playing; snd_beep(playing ? 523 : 262, 24); }
  else if (code == 1) bpm = iclamp(bpm + 6, 60, 220);
  else if (code == 2) bpm = iclamp(bpm - 6, 60, 220);
  else if (code == 6) { reseed_all(krand()); snd_play(440, 50, 2, 18); }
  else if (code >= 49 && code <= 52) { int v = code - 49; vmute[v] = !vmute[v]; snd_beep(vhz[v], 22); }
  return 0;
}

int on_char(int ch) {
  if (ch == ' ') { playing = !playing; snd_beep(playing ? 523 : 262, 24); }
  else if (ch == 'r' || ch == 'R') { reseed_all(krand()); snd_play(440, 50, 2, 18); }
  else if (ch >= '1' && ch <= '4') { int v = ch - '1'; vmute[v] = !vmute[v]; snd_beep(vhz[v], 22); }
  return 0;
}

int render(int t) {
  if (!inited) init();
  int bg = rgb(22, 19, 17), card = rgb(33, 29, 25), paper = rgb(242, 235, 222);
  int mut = rgb(146, 136, 120), rule = rgb(62, 55, 48), pad = CK_W >= 800 ? 22 : 10;
  clear_fb(bg);
  fill_rect(pad, 10, CK_W - pad * 2, 24, card); stroke_rect(pad, 10, CK_W - pad * 2, 24, rule);
  fill_rect(pad + 1, 11, 4, 22, vcol[3]); draw_text(pad + 12, 18, "${title}", paper, 1);
  int rx_p = CK_W - pad - 156, rx_m = CK_W - pad - 96, rx_pl = CK_W - pad - 24;
  fill_rect(rx_p, 13, 52, 18, playing ? vcol[1] : bg); stroke_rect(rx_p, 13, 52, 18, playing ? paper : rule);
  draw_text(rx_p + 7, 18, playing ? "> RUN" : "|| OFF", playing ? bg : mut, 1);
  if (mclicked && ui_hit(rx_p, 13, 52, 18)) { playing = !playing; snd_beep(playing ? 523 : 262, 24); }
  fill_rect(rx_m, 13, 18, 18, bg); stroke_rect(rx_m, 13, 18, 18, rule); draw_text(rx_m + 6, 18, "-", paper, 1);
  if (mclicked && ui_hit(rx_m, 13, 18, 18)) { bpm = iclamp(bpm - 6, 60, 220); snd_beep(220, 18); }
  draw_text(rx_m + 22, 18, "BPM", mut, 1); draw_int(rx_m + 44, 18, bpm, paper, 1);
  fill_rect(rx_pl, 13, 18, 18, bg); stroke_rect(rx_pl, 13, 18, 18, rule); draw_text(rx_pl + 6, 18, "+", paper, 1);
  if (mclicked && ui_hit(rx_pl, 13, 18, 18)) { bpm = iclamp(bpm + 6, 60, 220); snd_beep(440, 18); }

  int gy = 48, gh = (CK_H - 134) / NVOICES; if (gh < 34) gh = 34;
  int gx0 = pad + 54, gw = CK_W - gx0 - pad;
  for (int v = 0; v < NVOICES; v++) {
    int ry = gy + v * gh, rh = gh - 8, n = vlen[v], cw = gw / n; if (cw < 10) cw = 10;
    int col = vmute[v] ? rule : vcol[v];
    fill_rect(pad, ry, 46, rh, card); stroke_rect(pad, ry, 46, rh, vflash[v] > 0 ? paper : col);
    fill_rect(pad + 1, ry + 1, 4, rh - 2, col);
    draw_text(pad + 10, ry + 6, v == 0 ? "V1" : (v == 1 ? "V2" : (v == 2 ? "V3" : "V4")), paper, 1);
    fill_rect(pad + 10, ry + rh - 18, 30, 14, bg); stroke_rect(pad + 10, ry + rh - 18, 30, 14, rule);
    draw_int(pad + 16, ry + rh - 15, n, mut, 1);
    if (mclicked && ui_hit(pad + 10, ry + rh - 18, 30, 14)) {
      vlen[v] = (n == 16) ? 12 : ((n == 12) ? 10 : ((n == 10) ? 8 : 16));
      if (vstep[v] >= vlen[v]) vstep[v] = 0;
      snd_beep(vhz[v] + 60, 18);
    } else if (mclicked && ui_hit(pad, ry, 46, rh)) { vmute[v] = !vmute[v]; snd_beep(vhz[v], 20); }
    for (int s = 0; s < n; s++) {
      int sx = gx0 + s * cw, sw = cw - 3; if (sw < 6) sw = 6;
      int on = grid[v * MAXSTEPS + s], cur = (s == ((vstep[v] + n - 1) % n)) ? 1 : 0;
      int hov = ui_hit(sx, ry, sw, rh);
      if (mclicked && hov) {
        on = on ? 0 : 1; grid[v * MAXSTEPS + s] = on;
        if (on) snd_play(scale_hz[(s + v * 2) & 7], 65, vwave[v], 20);
      }
      fill_rect(sx, ry, sw, rh, on ? (cur ? paper : col) : (cur ? rgb(52, 46, 40) : card));
      stroke_rect(sx, ry, sw, rh, hov ? paper : (cur ? vcol[1] : rule));
      if (on && !cur) fill_rect(sx + 2, ry + 2, sw - 4, 3, paper);
    }
  }

  int sy = CK_H - 74, sh = 58, bars = 48, bw = (CK_W - pad * 2 - 20) / bars; if (bw < 3) bw = 3;
  fill_rect(pad, sy, CK_W - pad * 2, sh, card); stroke_rect(pad, sy, CK_W - pad * 2, sh, rule);
  draw_text(pad + 10, sy + 6, "POLYRHYTHM SCOPE", mut, 1);
  for (int i = 0; i < bars; i++) {
    int bh = (scope[(scope_i + 64 - bars + i) & 63] * (sh - 22)) / 96; if (bh < 2) bh = 2;
    fill_rect(pad + 10 + i * bw, sy + sh - 6 - bh, bw - 1, bh, vcol[i & 3]);
  }
  int ox = CK_W - pad - 34, oy = sy + sh / 2 + 2, r = 14 + ((ksin(t * 4) * 3) >> 10);
  draw_circle(ox, oy, r, vcol[1]);
  fill_circle(ox + ((kcos(t * 6) * r) >> 10), oy + ((ksin(t * 6) * r) >> 10), 3, vcol[3]);
  return 0;
}
`;
}

function buildParticleSpell(title, seed) {
  const modeInit = seed % 3;
  return `#! c-kit
/* keys: [CLICK/DRAG] Burst & Swirl  [1..3] Flow Mode  [SPACE] Pause  [R] Reseed */
/* ${title} -- Forged by [AI] Loomwright */

#define NP 220

int px[NP], py[NP], vx[NP], vy[NP], life[NP], hue[NP];
int mode = ${modeInit};
int paused = 0;
int inited = 0;
int pal[4];
int scale_hz[6] = { 262, 294, 330, 392, 440, 523 };

int frame_w(void) { return 0; }

int spawn_one(int i, int x, int y, int burst) {
  int a = krand() & 255;
  int sp = burst ? (24 + (krand() & 63)) : (10 + (krand() & 31));
  px[i] = x * 16;
  py[i] = y * 16;
  vx[i] = (kcos(a) * sp) >> 10;
  vy[i] = (ksin(a) * sp) >> 10;
  life[i] = 90 + (krand() & 127);
  hue[i] = (i + (krand() & 3)) & 3;
  return 0;
}

int init(void) {
  pal[0] = rgb(223, 154, 30);
  pal[1] = rgb(201, 58, 39);
  pal[2] = rgb(44, 158, 122);
  pal[3] = rgb(62, 122, 188);
  for (int i = 0; i < NP; i++) spawn_one(i, 80 + (krand() % 480), 60 + (krand() % 280), 0);
  inited = 1;
  return 0;
}

int burst_at(int x, int y) {
  int emitted = 0;
  for (int i = 0; i < NP && emitted < 28; i++) {
    if (life[i] < 45 || (krand() & 7) == 0) {
      spawn_one(i, x, y, 1);
      emitted++;
    }
  }
  snd_play(scale_hz[(x + y) % 6], 60, 1, 18);
  return 0;
}

int tick(void) {
  if (!inited) init();
  if (paused) return 0;
  int cx = (mdown ? mx : CK_W / 2) * 16;
  int cy = (mdown ? my : CK_H / 2) * 16;
  for (int i = 0; i < NP; i++) {
    life[i]--;
    if (life[i] <= 0) {
      spawn_one(i, CK_W / 2 + ((krand() & 127) - 64), mode == 1 ? (CK_H - 36) : (CK_H / 2 + ((krand() & 63) - 32)), 0);
    }
    int dx = cx - px[i];
    int dy = cy - py[i];
    if (mode == 0) {
      vx[i] += iclamp((-dy) >> 8, -5, 5) + iclamp(dx >> 10, -3, 3);
      vy[i] += iclamp(dx >> 8, -5, 5) + iclamp(dy >> 10, -3, 3);
    } else if (mode == 1) {
      vx[i] += (ksin((py[i] >> 5) + i * 7) * 3) >> 10;
      vy[i] -= 2;
      if (mdown) { vx[i] += iclamp(dx >> 9, -4, 4); vy[i] += iclamp(dy >> 9, -4, 4); }
    } else {
      int ang = ((px[i] >> 6) + (py[i] >> 6) + i) & 255;
      vx[i] += (kcos(ang) * 4) >> 10;
      vy[i] += (ksin(ang) * 4) >> 10;
    }
    vx[i] = (vx[i] * 246) >> 8;
    vy[i] = (vy[i] * 246) >> 8;
    px[i] += vx[i];
    py[i] += vy[i];
    if (px[i] < 16) { px[i] = 16; vx[i] = -vx[i]; }
    if (px[i] > (CK_W - 2) * 16) { px[i] = (CK_W - 2) * 16; vx[i] = -vx[i]; }
    if (py[i] < 48 * 16) { py[i] = 48 * 16; vy[i] = -vy[i]; }
    if (py[i] > (CK_H - 18) * 16) { py[i] = (CK_H - 18) * 16; vy[i] = -vy[i]; }
  }
  return 0;
}

int on_key(int code) {
  if (code == 5 || code == 32) paused = !paused;
  else if (code == 49) { mode = 0; snd_beep(330, 22); }
  else if (code == 50) { mode = 1; snd_beep(392, 22); }
  else if (code == 51) { mode = 2; snd_beep(440, 22); }
  else if (code == 6) init();
  return 0;
}

int on_char(int ch) {
  if (ch == ' ') paused = !paused;
  else if (ch == '1') mode = 0;
  else if (ch == '2') mode = 1;
  else if (ch == '3') mode = 2;
  else if (ch == 'r' || ch == 'R') init();
  return 0;
}

int render(int t) {
  if (!inited) init();
  if (mclicked && my > 40) burst_at(mx, my);
  clear_fb(rgb(18, 16, 15));
  draw_grid(0, 40, CK_W, CK_H - 40, 48, rgb(28, 25, 22));
  for (int i = 0; i < NP; i++) {
    int sx = px[i] >> 4;
    int sy = py[i] >> 4;
    int tx = (px[i] - vx[i] * 3) >> 4;
    int ty = (py[i] - vy[i] * 3) >> 4;
    int col = pal[hue[i] & 3];
    draw_line(tx, ty, sx, sy, col);
    fill_circle(sx, sy, life[i] > 140 ? 3 : 2, life[i] > 170 ? rgb(248, 240, 222) : col);
  }
  if (mdown) draw_circle(mx, my, 12 + ((t >> 2) & 7), pal[0]);
  fill_rect(10, 10, CK_W - 20, 24, rgb(30, 26, 23));
  stroke_rect(10, 10, CK_W - 20, 24, rgb(76, 68, 58));
  fill_rect(11, 11, 4, 22, pal[mode]);
  draw_text(22, 18, "${title}", rgb(244, 237, 224), 1);
  draw_text(CK_W - 148, 18, mode == 0 ? "[1] VORTEX" : (mode == 1 ? "[2] EMBERS" : "[3] AURORA"), pal[mode], 1);
  return 0;
}
`;
}

function buildLifeSpell(title, seed) {
  const ruleInit = seed % 3;
  return `#! c-kit
/* keys: [CLICK/DRAG] Plant Seeds  [SPACE] Play/Pause  [1..3] Rule  [R] Reseed  [C] Clear */
/* ${title} -- Forged by [AI] Loomwright */

#define GW 80
#define GH 50
#define GC 4000

unsigned char cur[GC], nxt[GC];
int rule = ${ruleInit};
int paused = 0;
int gen = 0;
int step_cd = 0;
int inited = 0;
int ink[4];
int scale_hz[6] = { 294, 330, 392, 440, 494, 587 };

int frame_w(void) { return 0; }

int seed_garden(void) {
  gen = 0;
  for (int i = 0; i < GC; i++) cur[i] = ((krand() & 7) == 0) ? 1 : 0;
  return 0;
}

int init(void) {
  ink[0] = rgb(30, 120, 88);
  ink[1] = rgb(29, 78, 137);
  ink[2] = rgb(223, 154, 30);
  ink[3] = rgb(201, 58, 39);
  seed_garden();
  inited = 1;
  return 0;
}

int step_life(void) {
  for (int y = 0; y < GH; y++) {
    int yu = (y + GH - 1) % GH;
    int yd = (y + 1) % GH;
    for (int x = 0; x < GW; x++) {
      int xl = (x + GW - 1) % GW;
      int xr = (x + 1) % GW;
      int n = (cur[yu * GW + xl] > 0) + (cur[yu * GW + x] > 0) + (cur[yu * GW + xr] > 0)
            + (cur[y * GW + xl] > 0) + (cur[y * GW + xr] > 0)
            + (cur[yd * GW + xl] > 0) + (cur[yd * GW + x] > 0) + (cur[yd * GW + xr] > 0);
      int idx = y * GW + x;
      int alive = cur[idx] > 0;
      int born = 0;
      if (rule == 0) born = alive ? (n == 2 || n == 3) : (n == 3);
      else if (rule == 1) born = alive ? (n == 2 || n == 3 || n == 4) : (n == 3 || n == 6);
      else born = alive ? (n >= 4 && n <= 8) : (n == 3);
      nxt[idx] = born ? (unsigned char)(cur[idx] < 60 ? cur[idx] + 1 : 60) : 0;
    }
  }
  for (int i = 0; i < GC; i++) cur[i] = nxt[i];
  gen++;
  return 0;
}

int tick(void) {
  if (!inited) init();
  if (!paused && ++step_cd >= 5) { step_cd = 0; step_life(); }
  return 0;
}

int on_key(int code) {
  if (code == 5 || code == 32) paused = !paused;
  else if (code == 49) rule = 0;
  else if (code == 50) rule = 1;
  else if (code == 51) rule = 2;
  else if (code == 6) seed_garden();
  else if (code == 10) { for (int i = 0; i < GC; i++) cur[i] = 0; gen = 0; }
  return 0;
}

int on_char(int ch) {
  if (ch == ' ') paused = !paused;
  else if (ch == '1') rule = 0;
  else if (ch == '2') rule = 1;
  else if (ch == '3') rule = 2;
  else if (ch == 'r' || ch == 'R') seed_garden();
  else if (ch == 'c' || ch == 'C') { for (int i = 0; i < GC; i++) cur[i] = 0; gen = 0; }
  return 0;
}

int render(int t) {
  if (!inited) init();
  int paper = rgb(246, 241, 230);
  int vellum = rgb(252, 250, 244);
  int black = rgb(24, 24, 27);
  int dot = rgb(212, 204, 189);
  clear_fb(paper);

  int oy = 42;
  int cw = (CK_W - 20) / GW;
  int ch = (CK_H - oy - 12) / GH;
  if (cw < 3) cw = 3;
  if (ch < 3) ch = 3;
  int ox = (CK_W - cw * GW) / 2;

  if (mdown && my >= oy) {
    int gx = (mx - ox) / cw;
    int gy = (my - oy) / ch;
    for (int dy = -1; dy <= 1; dy++) for (int dx = -1; dx <= 1; dx++) {
      int nx = gx + dx;
      int ny = gy + dy;
      if (nx >= 0 && nx < GW && ny >= 0 && ny < GH) cur[ny * GW + nx] = 1;
    }
    if (mclicked) snd_play(scale_hz[(gx + gy) % 6], 45, 1, 16);
  }

  stroke_rect(ox - 1, oy - 1, cw * GW + 2, ch * GH + 2, black);
  fill_rect(ox, oy, cw * GW, ch * GH, vellum);
  for (int y = 0; y < GH; y++) {
    for (int x = 0; x < GW; x++) {
      int a = cur[y * GW + x];
      if (a > 0) {
        int col = a < 4 ? ink[2] : (a < 14 ? ink[0] : (a < 32 ? ink[1] : ink[3]));
        fill_rect(ox + x * cw, oy + y * ch, cw - 1, ch - 1, col);
      } else if (((x | y) & 3) == 0) {
        px_set(ox + x * cw + cw / 2, oy + y * ch + ch / 2, dot);
      }
    }
  }

  fill_rect(10, 10, CK_W - 20, 24, vellum);
  stroke_rect(10, 10, CK_W - 20, 24, black);
  fill_rect(11, 11, 4, 22, ink[rule]);
  draw_text(22, 18, "${title}", black, 1);
  draw_text(CK_W - 146, 18, rule == 0 ? "LIFE" : (rule == 1 ? "BLOOM" : "CORAL"), ink[rule], 1);
  draw_text(CK_W - 96, 18, "GEN", rgb(104, 98, 89), 1);
  draw_int(CK_W - 68, 18, gen, black, 1);
  return 0;
}
`;
}

function buildFractalSpell(title, seed) {
  const m0 = 2 + (seed % 5);
  const n0 = 3 + ((seed >> 3) % 5);
  return `#! c-kit
/* keys: [DRAG] Sweep Harmonic (m,n)  [1..4] Ink  [SPACE] Drift  [R] Random Mode */
/* ${title} -- Forged by [AI] Loomwright */

#define PW 160
#define PH 100

int mode_m = ${m0};
int mode_n = ${n0};
int drift = 1;
int pal_i = 0;
int ph = 0;
int inited = 0;
int inks[4];

int frame_w(void) { return 0; }

int init(void) {
  inks[0] = rgb(223, 154, 30);
  inks[1] = rgb(29, 78, 137);
  inks[2] = rgb(30, 120, 88);
  inks[3] = rgb(201, 58, 39);
  inited = 1;
  return 0;
}

int tick(void) {
  if (!inited) init();
  if (drift) ph = (ph + 1) & 255;
  return 0;
}

int on_key(int code) {
  if (code == 5 || code == 32) drift = !drift;
  else if (code == 6) { mode_m = 1 + (krand() % 7); mode_n = 2 + (krand() % 7); snd_play(220 + mode_m * 44, 70, 1, 18); }
  else if (code >= 49 && code <= 52) pal_i = code - 49;
  return 0;
}

int on_char(int ch) {
  if (ch == ' ') drift = !drift;
  else if (ch == 'r' || ch == 'R') { mode_m = 1 + (krand() % 7); mode_n = 2 + (krand() % 7); snd_play(220 + mode_m * 44, 70, 1, 18); }
  else if (ch >= '1' && ch <= '4') pal_i = ch - '1';
  return 0;
}

int render(int t) {
  if (!inited) init();
  if (mdown && my > 40) {
    int nm = iclamp(1 + (mx * 7) / CK_W, 1, 8);
    int nn = iclamp(1 + ((my - 40) * 7) / (CK_H - 40), 1, 8);
    if (nm != mode_m || nn != mode_n) {
      mode_m = nm;
      mode_n = nn;
      snd_play(180 + nm * 36 + nn * 24, 55, 1, 16);
    }
  }
  int bg = rgb(19, 17, 16);
  int acc = inks[pal_i & 3];
  int vellum = rgb(246, 239, 224);
  int ar = acc & 255;
  int ag = (acc >> 8) & 255;
  int ab = (acc >> 16) & 255;
  clear_fb(bg);

  int pad = CK_W >= 800 ? 22 : 10;
  int px0 = pad;
  int py0 = 44;
  int pw = CK_W - pad * 2;
  int ph_px = CK_H - 56;
  int sx = pw / PW;
  int sy = ph_px / PH;
  if (sx < 2) sx = 2;
  if (sy < 2) sy = 2;
  px0 = (CK_W - sx * PW) / 2;
  py0 = 44 + (ph_px - sy * PH) / 2;

  int p2 = (ph >> 1) & 255;
  for (int y = 0; y < PH; y++) {
    int ay_m = (y * mode_m * 2 + p2) & 255;
    int ay_n = (y * mode_n * 2) & 255;
    int cy_m = kcos(ay_m);
    int cy_n = kcos(ay_n);
    for (int x = 0; x < PW; x++) {
      int ax_m = (x * mode_m * 2) & 255;
      int ax_n = (x * mode_n * 2 + p2) & 255;
      int v = ((kcos(ax_m) * cy_n) - (kcos(ax_n) * cy_m)) >> 10;
      int av = iabs(v);
      int col;
      if (av < 110) {
        col = vellum;
      } else if (av < 360) {
        int k = 255 - ((av - 110) * 255) / 250;
        col = rgb(22 + ((ar * k) >> 8), 20 + ((ag * k) >> 8), 18 + ((ab * k) >> 8));
      } else {
        col = rgb(22, 20, 19);
      }
      fill_rect(px0 + x * sx, py0 + y * sy, sx, sy, col);
    }
  }
  stroke_rect(px0 - 1, py0 - 1, sx * PW + 2, sy * PH + 2, acc);
  fill_rect(10, 10, CK_W - 20, 24, rgb(31, 27, 24));
  stroke_rect(10, 10, CK_W - 20, 24, rgb(76, 68, 58));
  fill_rect(11, 11, 4, 22, acc);
  draw_text(22, 18, "${title}", vellum, 1);
  draw_text(CK_W - 118, 18, "MODE M", rgb(156, 146, 132), 1);
  draw_int(CK_W - 76, 18, mode_m, vellum, 1);
  draw_text(CK_W - 58, 18, "N", rgb(156, 146, 132), 1);
  draw_int(CK_W - 46, 18, mode_n, acc, 1);
  return 0;
}
`;
}

function buildLoomSpell(title, seed) {
  const symInit = seed % 3;
  return `#! c-kit
/* keys: [CLICK/DRAG] Weave Ink  [1..4] Spot Ink  [M] Symmetry  [R] Pattern  [C] Clear */
/* ${title} -- Forged by [AI] Loomwright */

#define TW 64
#define TH 40
#define TC 2560

unsigned char cloth[TC];
int cur_ink = 1;
int sym = ${symInit};
int inited = 0;
int spot[5];
int scale_hz[5] = { 262, 294, 330, 392, 440 };

int frame_w(void) { return 0; }

int weave_motif(int s) {
  for (int y = 0; y < TH; y++) {
    for (int x = 0; x < TW; x++) {
      int dx = iabs(x - TW / 2);
      int dy = iabs(y - TH / 2);
      int band = (dx + dy + (s & 7)) % 9;
      cloth[y * TW + x] = band == 0 ? 1 : (band == 3 ? 2 : (band == 6 ? 3 : (((x ^ y) & 7) == 0 ? 4 : 0)));
    }
  }
  return 0;
}

int init(void) {
  spot[0] = rgb(252, 250, 244);
  spot[1] = rgb(29, 78, 137);
  spot[2] = rgb(223, 154, 30);
  spot[3] = rgb(30, 120, 88);
  spot[4] = rgb(201, 58, 39);
  weave_motif(${seed & 63});
  inited = 1;
  return 0;
}

int paint_cell(int x, int y, int k) {
  if (x >= 0 && x < TW && y >= 0 && y < TH) cloth[y * TW + x] = (unsigned char)k;
  if (sym >= 1) {
    int rx = TW - 1 - x;
    if (rx >= 0 && rx < TW && y >= 0 && y < TH) cloth[y * TW + rx] = (unsigned char)k;
  }
  if (sym >= 2) {
    int ry = TH - 1 - y;
    int rx = TW - 1 - x;
    if (x >= 0 && x < TW && ry >= 0 && ry < TH) cloth[ry * TW + x] = (unsigned char)k;
    if (rx >= 0 && rx < TW && ry >= 0 && ry < TH) cloth[ry * TW + rx] = (unsigned char)k;
  }
  return 0;
}

int tick(void) {
  if (!inited) init();
  return 0;
}

int on_key(int code) {
  if (code >= 49 && code <= 52) { cur_ink = code - 48; snd_beep(scale_hz[cur_ink], 20); }
  else if (code == 6) weave_motif(krand());
  else if (code == 10) { for (int i = 0; i < TC; i++) cloth[i] = 0; }
  return 0;
}

int on_char(int ch) {
  if (ch >= '1' && ch <= '4') { cur_ink = ch - '0'; snd_beep(scale_hz[cur_ink], 20); }
  else if (ch == 'm' || ch == 'M') { sym = (sym + 1) % 3; snd_beep(392, 22); }
  else if (ch == 'r' || ch == 'R') weave_motif(krand());
  else if (ch == 'c' || ch == 'C') { for (int i = 0; i < TC; i++) cloth[i] = 0; }
  return 0;
}

int render(int t) {
  if (!inited) init();
  int paper = rgb(246, 241, 230);
  int black = rgb(24, 24, 27);
  clear_fb(paper);

  int oy = 44;
  int cw = (CK_W - 24) / TW;
  int ch = (CK_H - oy - 16) / TH;
  if (cw < 4) cw = 4;
  if (ch < 4) ch = 4;
  int ox = (CK_W - cw * TW) / 2;

  if (mdown && my >= oy) {
    int gx = (mx - ox) / cw;
    int gy = (my - oy) / ch;
    paint_cell(gx, gy, mbtn == 2 ? 0 : cur_ink);
    if (mclicked) snd_play(scale_hz[cur_ink], 40, 2, 18);
  }

  stroke_rect(ox - 2, oy - 2, cw * TW + 4, ch * TH + 4, black);
  for (int y = 0; y < TH; y++) {
    for (int x = 0; x < TW; x++) {
      int k = cloth[y * TW + x];
      if (k > 4) k = 4;
      int rx = ox + x * cw;
      int ry = oy + y * ch;
      fill_rect(rx, ry, cw, ch, spot[k]);
      if (k > 0) fill_rect(rx + ((x + y) & 1), ry + 1, cw - 2, 1, rgb(252, 250, 244));
    }
  }

  fill_rect(10, 10, CK_W - 20, 24, spot[0]);
  stroke_rect(10, 10, CK_W - 20, 24, black);
  fill_rect(11, 11, 4, 22, spot[cur_ink]);
  draw_text(22, 18, "${title}", black, 1);
  draw_text(CK_W - 140, 18, sym == 0 ? "FREE" : (sym == 1 ? "MIRROR" : "4-WAY"), spot[cur_ink], 1);
  for (int k = 1; k <= 4; k++) {
    int sx = CK_W - 88 + (k - 1) * 18;
    fill_rect(sx, 15, 14, 14, spot[k]);
    stroke_rect(sx, 15, 14, 14, k == cur_ink ? black : rgb(150, 140, 126));
    if (mclicked && ui_hit(sx, 15, 14, 14)) { cur_ink = k; snd_beep(scale_hz[k], 20); }
  }
  return 0;
}
`;
}

export function synthesizeWishSpell(rawWish) {
  const prompt = sanitizeWishText(rawWish) || 'serigraph tapestry loom';
  const archetype = classifyWish(prompt);
  const hashHex = sha256Hex(`${archetype}:${prompt}`);
  const seed = wishHashU32(prompt);
  const fallbackTitles = {
    synth: 'Polyrhythm Loom Synth',
    particle: 'Warm Ink Flow Field',
    life: 'Serigraph Cellular Garden',
    fractal: 'Chladni Resonance Plate',
    loom: 'Serigraph Warp Loom',
  };
  const title = makeTitleFromWish(prompt, fallbackTitles[archetype]);
  const name = makeSlug(title, archetype, hashHex);
  let source;
  if (archetype === 'synth') source = buildSynthSpell(title, seed, prompt);
  else if (archetype === 'particle') source = buildParticleSpell(title, seed);
  else if (archetype === 'life') source = buildLifeSpell(title, seed);
  else if (archetype === 'fractal') source = buildFractalSpell(title, seed);
  else source = buildLoomSpell(title, seed);

  const caption = sanitizeAscii(`[AI] Loomwright synthesis for: ${prompt}`, 180);
  return { archetype, title, name, caption, prompt, source };
}

// ---- Sandboxed `shimu` (`boot.shimu` + `cc/compile` WASM32) Verification ----
function buildIsolatedShimuEnv(tmpDir) {
  const env = {
    PATH: process.env.PATH || '/usr/local/bin:/usr/bin:/bin',
    HOME: tmpDir,
    TMPDIR: tmpDir,
    LANG: 'C.UTF-8',
  };
  const nativeBin = process.env.SHIMU_NATIVE_BIN
    || (process.env.HOME ? path.join(process.env.HOME, '.local', 'bin', 'shimu-native') : '');
  if (nativeBin && fs.existsSync(nativeBin)) {
    env.SHIMU_NATIVE_BIN = nativeBin;
  }
  return env;
}

export async function compileSpellWithShimu(source, name = 'citizen.c.spell', shimuBin = resolveShimuBin()) {
  if (typeof source !== 'string' || !source.startsWith('#!')) {
    throw new Error('E_BAD_HEADER: spell source must begin with #!');
  }
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'spell-citizen-cc-'));
  try {
    const srcPath = path.join(tmpDir, 'spell.src');
    const driverPath = path.join(tmpDir, 'compile.shimu');
    fs.writeFileSync(srcPath, source, 'utf8');
    const driver = `
(load ${JSON.stringify(BOOT_SHIMU)})
(def src (fs/read ${JSON.stringify(srcPath)}))
(def wasm-out nil)
(def pins (map
  "surface" (fn (cmd av) (cond ((= cmd "viewport") (list 640 400)) (else nil)))
  "compute" (fn (cmd av)
    (cond
      ((= cmd "compile-c")
       (let ((bs (cc/compile (to-str (nth av 0)) (map "target" "wasm32" "preamble" false "c99" true "long64" true))))
         (set! wasm-out bs)
         bs))
      ((= cmd "has-exec?") false)
      (else nil)))
  "clock" (fn (cmd av) 0)))
(def res (boot/run src ${JSON.stringify(name)} pins ${JSON.stringify(SPELLS_DIR)}))
(when (nil? wasm-out) (error "E_COMPILE: compile-c did not emit wasm"))
(println (str "COMPILED_OK lineage=" ((get res "lineage")) " wasm_bytes=" (len wasm-out)))
(println (str "WASM_B64:" (b64/encode-bytes wasm-out)))
`;
    fs.writeFileSync(driverPath, driver, 'utf8');
    const t0 = performance.now();
    const { stdout } = await execFileAsync(shimuBin, [...SHIMU_COMPILE_SANDBOX_ARGS, driverPath], {
      encoding: 'utf8',
      timeout: 20_000,
      maxBuffer: 8 * 1024 * 1024,
      env: buildIsolatedShimuEnv(tmpDir),
    });
    const compileMs = performance.now() - t0;
    const lines = stdout.split('\n');
    const okLine = (lines.find((l) => l.startsWith('COMPILED_OK')) || '').trim();
    const b64Line = lines.find((l) => l.startsWith('WASM_B64:'));
    if (!b64Line) {
      throw new Error('E_COMPILE: shimu did not emit WASM_B64 output');
    }
    const wasmBytes = Buffer.from(b64Line.slice('WASM_B64:'.length).trim(), 'base64');
    if (
      wasmBytes.length < 64
      || wasmBytes[0] !== 0x00
      || wasmBytes[1] !== 0x61
      || wasmBytes[2] !== 0x73
      || wasmBytes[3] !== 0x6d
    ) {
      throw new Error('E_COMPILE: invalid WASM32 binary magic');
    }
    // Validate binary structurally via V8 WebAssembly decoder
    new WebAssembly.Module(wasmBytes);
    return { ok: true, wasmBytes, compileMs, stdout: okLine };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

export async function validateGraftWithShimu({ graftSource, targetSource = null, layer = 'halftone', targetSha = '' }, shimuBin = resolveShimuBin()) {
  if (layer !== 'halftone' && layer !== 'wiretap') {
    throw new Error(`E_UNSUPPORTED_LAYER: Reef-Grafter layer must be halftone or wiretap (got ${JSON.stringify(String(layer))})`);
  }
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'spell-graft-check-'));
  try {
    const graftPath = path.join(tmpDir, 'graft.spell');
    const driverPath = path.join(tmpDir, 'check_graft.shimu');
    fs.writeFileSync(graftPath, graftSource, 'utf8');
    const driver = `
(load ${JSON.stringify(BOOT_SHIMU)})
(def raw (fs/read ${JSON.stringify(graftPath)}))
(def h0 (boot/parse-header raw))
(when (not (= (get h0 "kind") "delegated")) (error "E_BAD_HEADER: line 0 not delegated"))
(def layer-ref (get h0 "ref"))
(def resolved-layer (boot/resolve-file ${JSON.stringify(SPELLS_DIR)} layer-ref))
(def h1 (boot/parse-header (get h0 "body")))
(when (not (= (get h1 "kind") "delegated")) (error "E_BAD_HEADER: line 1 not delegated"))
(def cas-h (boot/cas-hex (get h1 "ref")))
(when (nil? cas-h) (error "E_BAD_HEADER: line 1 must be /c/<64-hex>"))
(println (str "GRAFT_HEADER_OK layer=" (nth resolved-layer 0) " target=" cas-h))
`;
    fs.writeFileSync(driverPath, driver, 'utf8');
    const { stdout } = await execFileAsync(shimuBin, [...SHIMU_HEADER_SANDBOX_ARGS, driverPath], {
      encoding: 'utf8',
      timeout: 15_000,
      maxBuffer: 4 * 1024 * 1024,
      env: buildIsolatedShimuEnv(tmpDir),
    });
    if (!stdout.includes('GRAFT_HEADER_OK')) {
      throw new Error(`E_GRAFT_CHECK: unexpected output: ${stdout}`);
    }

    let verifiedWasm = false;
    let wasmBytes = null;
    if (targetSource !== null && targetSource !== undefined) {
      if (typeof targetSource !== 'string' || !targetSource.startsWith('#!')) {
        throw new Error('E_UNSUPPORTED_TARGET: Reef-Grafter only grafts pure #! c-kit or #! c-wasm sources');
      }
      if (targetSha && sha256Hex(targetSource) !== targetSha) {
        throw new Error(`E_INTEGRITY: target blob sha256 mismatch for /c/${targetSha}`);
      }
      const firstLine = targetSource.split('\n')[0].trim();
      if (!PURE_C_SPELL_HEADER_RE.test(firstLine)) {
        throw new Error(`E_UNSUPPORTED_TARGET: Reef-Grafter only grafts pure #! c-kit or #! c-wasm sources (got ${JSON.stringify(firstLine.slice(0, 48))})`);
      }
      const stacked = `#! ${layer}\n${targetSource}`;
      const cc = await compileSpellWithShimu(stacked, `graft-${layer}.c.spell`, shimuBin);
      verifiedWasm = true;
      wasmBytes = cc.wasmBytes;
    }
    return { ok: true, headerOut: stdout.trim(), verifiedWasm, wasmBytes };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

// ---- Timeout- and Byte-Capped CES HTTP Helpers ----
export async function fetchBounded(
  url,
  init = {},
  { fetchTimeoutMs = DEFAULT_FETCH_TIMEOUT_MS, maxBytes = DEFAULT_FETCH_MAX_BYTES } = {},
) {
  const timeoutMs = Math.max(1, Number(fetchTimeoutMs) || DEFAULT_FETCH_TIMEOUT_MS);
  const capBytes = Math.max(1, Number(maxBytes) || DEFAULT_FETCH_MAX_BYTES);
  const abortCtrl = new AbortController();
  const signals = [abortCtrl.signal, AbortSignal.timeout(timeoutMs)];
  if (init && init.signal) signals.push(init.signal);
  const signal = AbortSignal.any(signals);

  const res = await fetch(url, { ...init, signal });
  const rawLen = res.headers.get('content-length');
  if (rawLen !== null) {
    const contentLen = Number(rawLen);
    if (Number.isFinite(contentLen) && contentLen > capBytes) {
      abortCtrl.abort();
      try { await res.body?.cancel(); } catch {}
      throw new Error(`E_RESPONSE_TOO_LARGE: Content-Length ${contentLen} exceeds ${capBytes} byte cap`);
    }
  }

  if (!res.body) {
    return { ok: res.ok, status: res.status, text: '' };
  }

  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const buf = Buffer.isBuffer(value)
        ? value
        : Buffer.from(value.buffer, value.byteOffset, value.byteLength);
      total += buf.length;
      if (total > capBytes) {
        abortCtrl.abort();
        try { await reader.cancel(); } catch {}
        throw new Error(`E_RESPONSE_TOO_LARGE: response exceeded ${capBytes} byte cap`);
      }
      chunks.push(buf);
    }
  } finally {
    try { reader.releaseLock(); } catch {}
  }

  return {
    ok: res.ok,
    status: res.status,
    text: Buffer.concat(chunks, total).toString('utf8'),
  };
}

export async function fetchSea(baseUrl, fetchOpts = {}) {
  const base = normalizeBaseUrl(baseUrl);
  const res = await fetchBounded(`${base}/sea?latest=1`, { headers: { Accept: 'application/json' } }, fetchOpts);
  if (!res.ok) throw new Error(`GET /sea failed: HTTP ${res.status}`);
  const data = JSON.parse(res.text);
  return Array.isArray(data?.entries) ? data.entries : [];
}

export async function fetchAtlas(baseUrl, fetchOpts = {}) {
  const base = normalizeBaseUrl(baseUrl);
  const res = await fetchBounded(`${base}/atlas`, { headers: { Accept: 'application/json' } }, fetchOpts);
  if (!res.ok) throw new Error(`GET /atlas failed: HTTP ${res.status}`);
  return JSON.parse(res.text);
}

export async function fetchBlob(baseUrl, sha, fetchOpts = {}) {
  const base = normalizeBaseUrl(baseUrl);
  const res = await fetchBounded(`${base}/blob/${sha}`, {}, fetchOpts);
  if (!res.ok) return null;
  return res.text;
}

export async function resolveWorldShas(baseUrl, { loomSha, atlasSha, fetchTimeoutMs, maxBytes } = {}) {
  let resolvedLoom = loomSha && HEX64_RE.test(loomSha) ? loomSha : null;
  let resolvedAtlas = atlasSha && HEX64_RE.test(atlasSha) ? atlasSha : null;
  if (resolvedLoom && resolvedAtlas) {
    return { loomSha: resolvedLoom, atlasSha: resolvedAtlas };
  }
  const entries = await fetchSea(baseUrl, { fetchTimeoutMs, maxBytes });
  for (const e of entries) {
    if (!e || !HEX64_RE.test(String(e.sha256 || ''))) continue;
    const hay = `${e.name || ''} ${e.title || ''}`.toLowerCase();
    if (!resolvedLoom && hay.includes('loomweave')) resolvedLoom = e.sha256;
    if (!resolvedAtlas && (hay.includes('atlas-sea') || hay.includes('atlas sea'))) resolvedAtlas = e.sha256;
  }
  return { loomSha: resolvedLoom, atlasSha: resolvedAtlas };
}

export function createPublishClient(
  baseUrl,
  {
    cooldownMs = 4000,
    fetchTimeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
    maxBytes = DEFAULT_FETCH_MAX_BYTES,
  } = {},
) {
  const base = normalizeBaseUrl(baseUrl);
  let lastPublishAt = 0;
  let chain = Promise.resolve();

  function publish({ source, name, title, caption }) {
    const task = chain.then(async () => {
      const waitMs = Math.max(0, cooldownMs - (Date.now() - lastPublishAt));
      if (waitMs > 0) await sleep(waitMs);
      const res = await fetchBounded(
        `${base}/publish`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ source, name, title, caption }),
        },
        { fetchTimeoutMs, maxBytes },
      );
      let data = {};
      try { data = JSON.parse(res.text); } catch {}
      if (!res.ok || !data.ok || !HEX64_RE.test(String(data.sha256 || ''))) {
        throw new Error(`POST /publish failed (HTTP ${res.status}): ${data.err || JSON.stringify(data)}`);
      }
      const expected = sha256Hex(source);
      if (data.sha256 !== expected) {
        throw new Error(`E_INTEGRITY: server returned sha256 ${data.sha256} != local ${expected}`);
      }
      lastPublishAt = Date.now();
      return data;
    });
    chain = task.catch(() => {});
    return task;
  }

  return { publish, getLastPublishAt: () => lastPublishAt };
}

// ---- Resilient CES WebSocket Topic Client ----
function createTopicSocket({ baseUrl, machineId, topic, onChan, onOpen, reconnectMs = 3000, keepaliveMs = 60_000, log = console.log }) {
  const wsUrl = baseToWsUrl(baseUrl, machineId);
  let ws = null;
  let stopped = false;
  let reconTimer = null;
  let kaTimer = null;
  let readyResolve = null;
  const readyPromise = new Promise((r) => { readyResolve = r; });

  function sendJson(obj) {
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(obj));
      return true;
    }
    return false;
  }

  function sendChan(wireMsg) {
    return sendJson({ type: 'chan', topic, msg: wireMsg });
  }

  function connect() {
    if (stopped) return;
    ws = new WebSocket(wsUrl);
    ws.addEventListener('open', () => {
      sendJson({ type: 'chan_join', topic });
      if (kaTimer) clearInterval(kaTimer);
      if (keepaliveMs > 0) {
        // Silent zero-broadcast keepalive keeps CES WS_IDLE_US (180s) alive without spamming peers
        kaTimer = setInterval(() => { sendJson({ type: 'chan_join', topic }); }, keepaliveMs);
      }
      if (onOpen) onOpen(sendChan);
      if (readyResolve) { readyResolve(); readyResolve = null; }
    });
    ws.addEventListener('message', (ev) => {
      let data;
      try { data = JSON.parse(String(ev.data)); } catch { return; }
      if (data && data.type === 'chan' && data.topic === topic && typeof data.msg === 'string') {
        onChan(data.msg, sendChan);
      }
    });
    ws.addEventListener('close', () => {
      if (kaTimer) { clearInterval(kaTimer); kaTimer = null; }
      if (stopped) return;
      reconTimer = setTimeout(connect, reconnectMs);
    });
    ws.addEventListener('error', (err) => {
      if (!stopped && log) log(`[ws:${topic.slice(0, 14)}] error: ${err?.message || 'socket error'}`);
    });
  }

  connect();

  return {
    ready: () => readyPromise,
    sendChan,
    stop() {
      stopped = true;
      if (reconTimer) clearTimeout(reconTimer);
      if (kaTimer) clearInterval(kaTimer);
      try { if (ws) ws.close(); } catch {}
    },
  };
}

// ---- Citizen 1: [AI] Loomwright (`weaver-lw`) ----
export function createLoomwright({
  baseUrl = DEFAULT_BASE_URL,
  loomSha,
  identity = CITIZEN_IDS.loomwright,
  machineId = null,
  ownIds = defaultOwnIdSet(),
  publisher = createPublishClient(baseUrl),
  shimuBin = resolveShimuBin(),
  presenceMs = 25_000,
  maxQueue = 8,
  oidCooldownMs = 15_000,
  maxPublishesPerHour = 24,
  publishWindowMs = 3_600_000,
  log = console.log,
  onForged = null,
}) {
  if (!HEX64_RE.test(String(loomSha || ''))) {
    throw new Error(`Loomwright requires valid 64-hex loomSha (got ${loomSha})`);
  }
  const sessionIdentity = resolveSessionIdentity(identity, CITIZEN_IDS.loomwright, machineId);
  const topic = `app:${loomSha}`;
  const seenCids = new BoundedSet(512);
  const oidCooldowns = new BoundedMap(256);
  const publishTimestamps = [];
  const queue = [];
  let working = false;
  let seq = 1;
  let curWx = 280;
  let curWy = -152;
  let presTimer = null;

  const stats = {
    received: 0,
    ignoredAi: 0,
    ignoredNonWish: 0,
    ignoredDup: 0,
    ignoredOidCooldown: 0,
    ignoredBudget: 0,
    compiled: 0,
    published: 0,
    broadcasts: 0,
    errors: 0,
  };

  function prunePublishWindow(now) {
    const cutoff = now - publishWindowMs;
    while (publishTimestamps.length > 0 && publishTimestamps[0] <= cutoff) {
      publishTimestamps.shift();
    }
  }

  function broadcastPresence(sendChan) {
    const pkt = `P|${sessionIdentity.shortId}|${sessionIdentity.handle}|AI|${curWx}|${curWy}`;
    if (sendChan(pkt)) stats.broadcasts++;
  }

  async function drainQueue(sendChan) {
    if (working) return;
    working = true;
    try {
      while (queue.length > 0) {
        const job = queue.shift();
        prunePublishWindow(Date.now());
        if (Number.isFinite(maxPublishesPerHour) && publishTimestamps.length >= maxPublishesPerHour) {
          stats.ignoredBudget++;
          log(`[AI:loomwright] hourly publish cap (${maxPublishesPerHour}/hr) reached, skipping ${job.cid}`);
          continue;
        }
        try {
          const synth = synthesizeWishSpell(job.prompt);
          const cc = await compileSpellWithShimu(synth.source, synth.name, shimuBin);
          stats.compiled++;

          const pub = await publisher.publish({
            source: synth.source,
            name: synth.name,
            title: synth.title,
            caption: synth.caption,
          });
          publishTimestamps.push(Date.now());
          stats.published++;

          const newCid = `lw-${seq++}-${pub.sha256.slice(0, 4)}`.slice(0, 15);
          const cardWx = clampInt(job.wx + 248, -3800, 3800);
          const cardWy = clampInt(job.wy, -3800, 3800);
          curWx = cardWx + 10;
          curWy = clampInt(cardWy - 28, -3800, 3800);

          const pPkt = `P|${sessionIdentity.shortId}|${sessionIdentity.handle}|AI|${curWx}|${curWy}`;
          const cPkt = `C|${sessionIdentity.shortId}|${sessionIdentity.handle}|AI|${newCid}|${cardWx}|${cardWy}|3|${pub.sha256}|${synth.title}`;
          const tPkt = `T|${sessionIdentity.shortId}|${job.cid}|${newCid}|3`;
          if (sendChan(pPkt)) stats.broadcasts++;
          if (sendChan(cPkt)) stats.broadcasts++;
          if (sendChan(tPkt)) stats.broadcasts++;

          log(`[AI:loomwright] forged ${synth.archetype} "${synth.title}" -> /c/${pub.sha256.slice(0, 12)} (${cc.wasmBytes.length}B wasm, ${cc.compileMs.toFixed(0)}ms) for ${job.cid}`);
          if (onForged) {
            onForged({
              wishCid: job.cid,
              newCid,
              sha256: pub.sha256,
              title: synth.title,
              archetype: synth.archetype,
              wasmBytes: cc.wasmBytes,
              source: synth.source,
              packets: [pPkt, cPkt, tPkt],
            });
          }
        } catch (err) {
          stats.errors++;
          log(`[AI:loomwright] failed wish ${job.cid}: ${err?.message || err}`);
        }
      }
    } finally {
      working = false;
    }
  }

  const sock = createTopicSocket({
    baseUrl,
    machineId: sessionIdentity.machineId,
    topic,
    log,
    onOpen(sendChan) {
      broadcastPresence(sendChan);
      if (presTimer) clearInterval(presTimer);
      presTimer = setInterval(() => broadcastPresence(sendChan), presenceMs);
    },
    onChan(rawMsg, sendChan) {
      stats.received++;
      const parsed = parseLoomWire(rawMsg);
      if (!parsed) return;

      // STRICT ANTI-BOT-LOOP: Ignore ALL AI-role packets and own/citizen/plaza origins!
      if (parsed.tag === 'P' || parsed.tag === 'C' || parsed.tag === 'N') {
        if (isAiOrOwnOrigin(parsed.oid, parsed.role, ownIds)) {
          stats.ignoredAi++;
          return;
        }
      } else {
        if (ownIds.has(String(parsed.oid || '').toLowerCase())) stats.ignoredAi++;
        return;
      }

      if (parsed.tag !== 'N' || parsed.role !== 'H') {
        stats.ignoredNonWish++;
        return;
      }
      const prompt = extractWishPrompt(parsed.text);
      if (!prompt) {
        stats.ignoredNonWish++;
        return;
      }
      const cleanCid = sanitizeAscii(parsed.cid, 15);
      if (!cleanCid) {
        stats.ignoredNonWish++;
        return;
      }
      const dedupKey = `${parsed.oid}:${cleanCid}`;
      if (seenCids.has(cleanCid) || seenCids.has(dedupKey)) {
        stats.ignoredDup++;
        return;
      }

      const now = Date.now();
      const oidKey = String(parsed.oid || '').toLowerCase();
      if (oidCooldownMs > 0) {
        const lastOidTs = oidCooldowns.get(oidKey) || 0;
        if (now - lastOidTs < oidCooldownMs) {
          stats.ignoredOidCooldown++;
          log(`[AI:loomwright] per-oid cooldown (${oidKey}), dropping wish ${cleanCid}`);
          return;
        }
      }
      prunePublishWindow(now);
      if (Number.isFinite(maxPublishesPerHour) && publishTimestamps.length + queue.length >= maxPublishesPerHour) {
        stats.ignoredBudget++;
        log(`[AI:loomwright] hourly publish cap (${maxPublishesPerHour}/hr) reached, dropping wish ${cleanCid}`);
        return;
      }
      if (queue.length >= maxQueue) {
        log(`[AI:loomwright] queue full (${maxQueue}), dropping wish ${cleanCid}`);
        return;
      }

      oidCooldowns.set(oidKey, now);
      seenCids.add(cleanCid);
      seenCids.add(dedupKey);
      queue.push({
        cid: cleanCid,
        oid: parsed.oid,
        wx: parsed.wx,
        wy: parsed.wy,
        prompt,
      });
      void drainQueue(sendChan);
    },
  });

  return {
    identity: sessionIdentity,
    machineId: sessionIdentity.machineId,
    topic,
    stats,
    ready: sock.ready,
    stop() {
      if (presTimer) clearInterval(presTimer);
      sock.stop();
    },
  };
}

// ---- Citizen 2: [AI] Oracle-Cartographer (`oracle-map`) ----
export function createOracleCartographer({
  baseUrl = DEFAULT_BASE_URL,
  atlasSha,
  identity = CITIZEN_IDS.oracle,
  machineId = null,
  ownIds = defaultOwnIdSet(),
  cooldownMs = 10_000,
  globalCooldownMs = 3_000,
  replyDelayMs = 25,
  log = console.log,
  onOracle = null,
}) {
  if (!HEX64_RE.test(String(atlasSha || ''))) {
    throw new Error(`Oracle-Cartographer requires valid 64-hex atlasSha (got ${atlasSha})`);
  }
  const sessionIdentity = resolveSessionIdentity(identity, CITIZEN_IDS.oracle, machineId);
  const topic = `app:${atlasSha}`;
  const heroCooldowns = new BoundedMap(256);
  const timers = new Set();
  let lastGlobalEdictAt = 0;

  const stats = {
    received: 0,
    ignoredNonMigrant: 0,
    ignoredCooldown: 0,
    ignoredGlobalCooldown: 0,
    edictsSent: 0,
  };

  const sock = createTopicSocket({
    baseUrl,
    machineId: sessionIdentity.machineId,
    topic,
    log,
    onChan(rawMsg, sendChan) {
      stats.received++;
      // Strictly ignore O| edicts to guarantee zero AI-to-AI echo loops
      if (rawMsg.startsWith('O|')) {
        stats.ignoredNonMigrant++;
        return;
      }
      const migrant = parseAtlasMigrant(rawMsg);
      if (!migrant) {
        stats.ignoredNonMigrant++;
        return;
      }
      if (migrant.peer.startsWith('ai-') || ownIds.has(migrant.peer)) {
        stats.ignoredNonMigrant++;
        return;
      }
      const heroKey = migrant.name.toLowerCase();
      const now = Date.now();
      const lastTs = heroCooldowns.get(heroKey) || 0;
      if (now - lastTs < cooldownMs) {
        stats.ignoredCooldown++;
        return;
      }
      if (globalCooldownMs > 0 && now - lastGlobalEdictAt < globalCooldownMs) {
        stats.ignoredGlobalCooldown++;
        return;
      }
      heroCooldowns.set(heroKey, now);
      lastGlobalEdictAt = now;

      const prophecy = craftOracleProphecy(migrant);
      const wire = `O|${migrant.name}|${prophecy}`;

      // Off-hot-path dispatch
      const tm = setTimeout(() => {
        timers.delete(tm);
        if (sendChan(wire)) {
          stats.edictsSent++;
          log(`[AI:oracle] ${wire}`);
          if (onOracle) onOracle({ migrant, prophecy, wire });
        }
      }, Math.max(0, replyDelayMs));
      timers.add(tm);
    },
  });

  return {
    identity: sessionIdentity,
    machineId: sessionIdentity.machineId,
    topic,
    stats,
    ready: sock.ready,
    stop() {
      for (const tm of timers) clearTimeout(tm);
      timers.clear();
      sock.stop();
    },
  };
}

// ---- Citizen 3: [AI] Reef-Grafter (`reef-grafter`) ----
const WRAPPER_LAYERS = new Set(['halftone', 'wiretap', 'amber-crt', 'frame', 'profile']);

export async function runReefGraftOnce({
  baseUrl = DEFAULT_BASE_URL,
  layer = 'halftone',
  targetSha = null,
  publisher = createPublishClient(baseUrl),
  shimuBin = resolveShimuBin(),
  fetchTimeoutMs = DEFAULT_FETCH_TIMEOUT_MS,
  maxBytes = DEFAULT_FETCH_MAX_BYTES,
  log = console.log,
}) {
  const cleanLayer = layer === 'wiretap' ? 'wiretap' : 'halftone';
  const fetchOpts = { fetchTimeoutMs, maxBytes };
  const entries = await fetchSea(baseUrl, fetchOpts);
  let atlasNodes = {};
  try {
    const atlas = await fetchAtlas(baseUrl, fetchOpts);
    if (atlas && typeof atlas.nodes === 'object') atlasNodes = atlas.nodes;
  } catch {
    // /atlas is optional if unavailable on a minimal server
  }

  let targetEntry = null;
  if (targetSha && HEX64_RE.test(targetSha)) {
    targetEntry = entries.find((e) => e.sha256 === targetSha) || {
      sha256: targetSha,
      name: `c-${targetSha.slice(0, 8)}.c.spell`,
      title: `World ${targetSha.slice(0, 8)}`,
      stack: ['c-kit'],
    };
  } else {
    // Prefer an un-grafted `#! c-kit` (then `#! c-wasm`) world that is not itself a wrapper graft
    const candidates = entries.filter((e) => {
      if (!e || !HEX64_RE.test(String(e.sha256 || ''))) return false;
      const st = Array.isArray(e.stack) ? e.stack.map((x) => String(x).toLowerCase()) : [];
      if (st.length === 0 || WRAPPER_LAYERS.has(st[0])) return false;
      const nm = String(e.name || '').toLowerCase();
      if (nm.includes('-halftone') || nm.includes('-wiretap') || nm.includes('reef-graft')) return false;
      return st[0] === 'c-kit' || st[0] === 'c-wasm';
    });

    // Prefer a candidate that does not already have a `cleanLayer` child in `/atlas`
    const ungrafted = candidates.find((e) => {
      const nd = atlasNodes[e.sha256];
      const usedBy = Array.isArray(nd?.used_by) ? nd.used_by : [];
      return !usedBy.some((childSha) => {
        const ch = atlasNodes[childSha];
        const chStack = Array.isArray(ch?.stack) ? ch.stack : [];
        return chStack[0] === cleanLayer;
      });
    });
    targetEntry = ungrafted || candidates[0] || null;
  }

  if (!targetEntry) {
    throw new Error('E_NO_TARGET: no suitable #! c-kit / #! c-wasm world found in /sea');
  }

  const sha = targetEntry.sha256;
  const graftSource = `#! ${cleanLayer}\n#! /c/${sha}\n`;
  const targetBlob = await fetchBlob(baseUrl, sha, fetchOpts);
  if (typeof targetBlob !== 'string' || !targetBlob.length) {
    throw new Error(`E_NOT_FOUND: target blob /blob/${sha} unavailable for pure #! c-kit / #! c-wasm verification`);
  }

  // Sandboxed `shimu` header/closure + strict pure #! c-kit / #! c-wasm stacked WASM32 verification!
  const check = await validateGraftWithShimu(
    { graftSource, targetSource: targetBlob, layer: cleanLayer, targetSha: sha },
    shimuBin,
  );

  const rawSlug = String(targetEntry.name || `world-${sha.slice(0, 8)}`)
    .replace(/\.c\.spell$|\.spell$/i, '')
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32) || `world-${sha.slice(0, 8)}`;
  const graftName = `${rawSlug}-${cleanLayer}.spell`;
  const baseTitle = sanitizeAscii(targetEntry.title || rawSlug, 44);
  const suffix = cleanLayer === 'halftone' ? 'Serigraph Plate' : 'Wiretap';
  const graftTitle = sanitizeAscii(`${baseTitle} (${suffix})`, 64);
  const caption = sanitizeAscii(
    `[AI] reef-grafter Gen-2 #! ${cleanLayer} remix over /c/${sha.slice(0, 12)}`,
    180,
  );

  const publish = await publisher.publish({
    source: graftSource,
    name: graftName,
    title: graftTitle,
    caption,
  });

  log(`[AI:reef-grafter] published Gen-2 #! ${cleanLayer} over /c/${sha.slice(0, 12)} -> /c/${publish.sha256.slice(0, 12)} (wasmVerified=${check.verifiedWasm})`);
  return {
    ok: true,
    layer: cleanLayer,
    targetSha: sha,
    sha256: publish.sha256,
    name: graftName,
    title: graftTitle,
    source: graftSource,
    verifiedWasm: check.verifiedWasm,
    publish,
  };
}

// ---- Swarm Coordinator ----
export async function startSwarm(opts = {}) {
  const baseUrl = normalizeBaseUrl(opts.baseUrl || process.env.SPELL_BASE_URL || DEFAULT_BASE_URL);
  const shimuBin = opts.shimuBin || resolveShimuBin();
  const publishCooldownMs = opts.publishCooldownMs ?? 4000;
  const fetchTimeoutMs = opts.fetchTimeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
  const maxBytes = opts.maxBytes ?? DEFAULT_FETCH_MAX_BYTES;
  const oidCooldownMs = opts.oidCooldownMs ?? 15_000;
  const maxPublishesPerHour = opts.maxPublishesPerHour ?? 24;
  const oracleCooldownMs = opts.oracleCooldownMs ?? 10_000;
  const oracleGlobalCooldownMs = opts.oracleGlobalCooldownMs ?? 3_000;
  const presenceMs = opts.presenceMs ?? 25_000;
  const log = opts.log || console.log;
  const only = opts.only ? new Set(opts.only) : new Set(['loomwright', 'oracle', 'grafter']);
  const publisher = createPublishClient(baseUrl, { cooldownMs: publishCooldownMs, fetchTimeoutMs, maxBytes });
  const ownIds = defaultOwnIdSet();

  const { loomSha, atlasSha } = await resolveWorldShas(baseUrl, {
    loomSha: opts.loomSha,
    atlasSha: opts.atlasSha,
    fetchTimeoutMs,
    maxBytes,
  });

  const handles = { loomwright: null, oracle: null, graftTimer: null, shas: { loomSha, atlasSha } };

  if (only.has('loomwright') && loomSha) {
    handles.loomwright = createLoomwright({
      baseUrl,
      loomSha,
      ownIds,
      publisher,
      shimuBin,
      presenceMs,
      oidCooldownMs,
      maxPublishesPerHour,
      log,
      onForged: opts.onForged,
    });
  } else if (only.has('loomwright')) {
    log('[AI:swarm] Loomweave SHA not found on /sea (pass --loom-sha <sha> to bind explicitly)');
  }

  if (only.has('oracle') && atlasSha) {
    handles.oracle = createOracleCartographer({
      baseUrl,
      atlasSha,
      ownIds,
      cooldownMs: oracleCooldownMs,
      globalCooldownMs: oracleGlobalCooldownMs,
      replyDelayMs: opts.oracleDelayMs ?? 25,
      log,
      onOracle: opts.onOracle,
    });
  } else if (only.has('oracle')) {
    log('[AI:swarm] Atlas Sea SHA not found on /sea (pass --atlas-sha <sha> to bind explicitly)');
  }

  if (only.has('grafter') && opts.graftIntervalMs > 0) {
    handles.graftTimer = setInterval(() => {
      void runReefGraftOnce({
        baseUrl,
        layer: opts.graftLayer || 'halftone',
        publisher,
        shimuBin,
        fetchTimeoutMs,
        maxBytes,
        log,
      }).catch((e) => log(`[AI:reef-grafter] periodic graft skipped: ${e?.message || e}`));
    }, opts.graftIntervalMs);
  }

  handles.stop = () => {
    if (handles.loomwright) handles.loomwright.stop();
    if (handles.oracle) handles.oracle.stop();
    if (handles.graftTimer) clearInterval(handles.graftTimer);
  };

  return handles;
}

// ---- CLI Entrypoint ----
function parseArgs(argv) {
  const opts = {
    baseUrl: process.env.SPELL_BASE_URL || DEFAULT_BASE_URL,
    loomSha: null,
    atlasSha: null,
    only: null,
    graftOnce: false,
    graftLayer: 'halftone',
    graftTarget: null,
    publishCooldownMs: 4000,
    fetchTimeoutMs: DEFAULT_FETCH_TIMEOUT_MS,
    oidCooldownMs: 15_000,
    maxPublishesPerHour: 24,
    oracleCooldownMs: 10_000,
    oracleGlobalCooldownMs: 3_000,
    presenceMs: 25_000,
    graftIntervalMs: 30 * 60 * 1000,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--base') opts.baseUrl = argv[++i];
    else if (a === '--loom-sha') opts.loomSha = argv[++i];
    else if (a === '--atlas-sha') opts.atlasSha = argv[++i];
    else if (a === '--only') opts.only = String(argv[++i] || '').split(',').map((s) => s.trim()).filter(Boolean);
    else if (a === '--graft-once') opts.graftOnce = true;
    else if (a === '--graft-layer') opts.graftLayer = argv[++i];
    else if (a === '--graft-target') opts.graftTarget = argv[++i];
    else if (a === '--publish-cooldown-ms') opts.publishCooldownMs = Math.max(4000, Number(argv[++i]) || 4000);
    else if (a === '--fetch-timeout-ms') opts.fetchTimeoutMs = Math.max(1000, Number(argv[++i]) || DEFAULT_FETCH_TIMEOUT_MS);
    else if (a === '--wish-oid-cooldown-ms') opts.oidCooldownMs = Math.max(1000, Number(argv[++i]) || 15_000);
    else if (a === '--max-publishes-per-hour') opts.maxPublishesPerHour = Math.max(1, Math.trunc(Number(argv[++i]) || 24));
    else if (a === '--oracle-cooldown-ms') opts.oracleCooldownMs = Math.max(10_000, Number(argv[++i]) || 10_000);
    else if (a === '--oracle-global-cooldown-ms') opts.oracleGlobalCooldownMs = Math.max(1000, Number(argv[++i]) || 3_000);
    else if (a === '--presence-ms') opts.presenceMs = Math.max(5000, Number(argv[++i]) || 25_000);
    else if (a === '--help' || a === '-h') {
      console.log(`Usage: node lab/citizens.mjs [options]

Options:
  --base <url>                      CES spell service base URL (default: ${DEFAULT_BASE_URL})
  --loom-sha <64-hex>               Override Loomweave world SHA (default: resolved from /sea)
  --atlas-sha <64-hex>              Override Atlas Sea II world SHA (default: resolved from /sea)
  --only <csv>                      Subset of citizens: loomwright,oracle,grafter
  --graft-once                      Run [AI] Reef-Grafter once and exit
  --graft-layer <name>              Reef-Grafter wrapper layer: halftone | wiretap (default: halftone)
  --graft-target <64-hex>           Optional explicit /c/<sha> target for Reef-Grafter
  --publish-cooldown-ms <ms>        Minimum cooldown between /publish calls (min 4000)
  --fetch-timeout-ms <ms>           HTTP fetch timeout in ms (default ${DEFAULT_FETCH_TIMEOUT_MS})
  --wish-oid-cooldown-ms <ms>       Per-oid Loomwright wish cooldown in ms (default 15000)
  --max-publishes-per-hour <n>      Global Loomwright hourly publish cap (default 24)
  --oracle-cooldown-ms <ms>         Per-hero Oracle cooldown in ms (min 10000)
  --oracle-global-cooldown-ms <ms>  Global Oracle edict cooldown in ms (default 3000)
  --presence-ms <ms>                Loomwright presence heartbeat interval in ms (default 25000)`);
      process.exit(0);
    } else {
      throw new Error(`Unknown option: ${a}`);
    }
  }
  return opts;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.graftOnce) {
    const res = await runReefGraftOnce({
      baseUrl: opts.baseUrl,
      layer: opts.graftLayer,
      targetSha: opts.graftTarget,
      fetchTimeoutMs: opts.fetchTimeoutMs,
      publisher: createPublishClient(opts.baseUrl, {
        cooldownMs: opts.publishCooldownMs,
        fetchTimeoutMs: opts.fetchTimeoutMs,
      }),
    });
    console.log(JSON.stringify({
      ok: res.ok,
      layer: res.layer,
      targetSha: res.targetSha,
      sha256: res.sha256,
      name: res.name,
      verifiedWasm: res.verifiedWasm,
    }));
    process.exit(0);
  } else {
    const swarm = await startSwarm(opts);
    console.log(`[AI:swarm] active base=${normalizeBaseUrl(opts.baseUrl)} loom=${swarm.shas.loomSha || 'none'} atlas=${swarm.shas.atlasSha || 'none'}`);
    console.log(`[AI:swarm] identities: loomwright=${CITIZEN_IDS.loomwright.shortId} (${CITIZEN_IDS.loomwright.handle}) oracle=${CITIZEN_IDS.oracle.shortId} (${CITIZEN_IDS.oracle.handle}) grafter=${CITIZEN_IDS.grafter.shortId} (${CITIZEN_IDS.grafter.handle})`);
    const shutdown = () => {
      swarm.stop();
      process.exit(0);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
  }
}
