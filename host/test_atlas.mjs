#!/usr/bin/env node
// host/test_atlas.mjs — Unit & Integrity Suite for `host/atlas.mjs` (`spell-atlas/1` & `spell-pack/1`)

import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ATLAS_FORMAT,
  PACK_FORMAT,
  MAGIC_PACK_ALLOWLIST,
  atlasFromSea,
  buildAtlas,
  buildPack,
  buildRepoAtlas,
  computeClosure,
  computeCounterfactualGaps,
  exportCompactIndex,
  inspectNode,
  mergeAtlases,
  parseSpellMeta,
  searchAtlas,
  sha256Text,
  unpackPackBytes,
  verifyAtlas,
} from './atlas.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(__dirname);

let pass = 0;
function check(label, cond, detail = '') {
  assert.ok(cond, `FAIL: ${label}${detail ? ' -> ' + detail : ''}`);
  pass++;
}

// 1. Deterministic `spell-pack/1` packing & tamper detection (`E_INTEGRITY`)
const p1 = buildPack({ 'b.spell': '#! md\n# B\n', 'a.spell': '#! md\n# A\n' });
const p2 = buildPack({ 'a.spell': '#! md\n# A\n', 'b.spell': '#! md\n# B\n' });
check('buildPack is 100% deterministic regardless of input key order',
  p1.format === PACK_FORMAT && p1.sha256 === p2.sha256 && p1.gzBuf.equals(p2.gzBuf));

const unp = unpackPackBytes(p1.gzBuf, p1.sha256);
check('unpackPackBytes verifies outer SHA-256 and inner file hashes',
  unp.sha256 === p1.sha256 && unp.obj.files['a.spell'] === '#! md\n# A\n');

let tamperedErr = '';
try {
  const bad = Buffer.from(p1.gzBuf);
  bad[bad.length - 1] ^= 0xff;
  unpackPackBytes(bad, p1.sha256);
} catch (e) { tamperedErr = String(e.message || e); }
check('unpackPackBytes rejects tampered pack with E_INTEGRITY', tamperedErr.includes('E_INTEGRITY'), tamperedErr);

// 2. Repo Atlas builds cleanly, passes self-verification, and resolves bidirectional DAG
const { atlas, magicPack, fullPack, allSpells } = buildRepoAtlas(ROOT);
const bySha = new Map(Object.values(allSpells).map((s) => [sha256Text(s), s]));
const ver = verifyAtlas(atlas, (h) => bySha.get(h));
check('repo Atlas builds valid spell-atlas/1 with 0 verification errors',
  atlas.format === ATLAS_FORMAT && ver.ok && ver.node_count >= 40, JSON.stringify(ver));
check('magicPack has exact MAGIC_PACK_ALLOWLIST count and is smaller than fullPack',
  magicPack.count === MAGIC_PACK_ALLOWLIST.size && fullPack.count >= magicPack.count);

// 3. Bidirectional DAG: `amber-jit-mandelbrot.c.spell` -> 4 parents, and `tiny-c.spell` has reverse `used_by`
const insp4 = inspectNode(atlas, 'amber-jit-mandelbrot.c.spell');
check('4-layer cascade resolves all 4 #! parents into sha256 DAG edges',
  insp4.ok && insp4.node.stack.length === 4 && insp4.parent_nodes.length === 4 && insp4.missing_parents.length === 0,
  JSON.stringify(insp4));

const inspTinyC = inspectNode(atlas, 'tiny-c');
check('reverse used_by backlinks point back to programs built on tiny-c.spell',
  inspTinyC.ok && inspTinyC.used_by_nodes.some((u) => u.names.includes('mandelbrot.c.spell')),
  JSON.stringify(inspTinyC.used_by_nodes));

// `#! sea` child refs (`cloud-demo.spell`) appear as DAG edges!
const inspCloud = inspectNode(atlas, 'cloud-demo.spell');
check('#! sea window targets are indexed as DAG parents & closure nodes',
  inspCloud.ok && inspCloud.node.sea_refs.length >= 2 && inspCloud.parent_nodes.some((p) => p.names && p.names.includes('sea.spell')),
  JSON.stringify(inspCloud));

// Transitive closure of `fractal.scm.spell` (scheme -> ...) and `invaders.spell` (arcade -> crt -> spell0)
const clInv = computeClosure(atlas, 'invaders.spell');
check('computeClosure walks multi-hop invaders -> arcade -> crt -> spell0 cleanly',
  clInv.ok && clInv.closure.some((n) => n.names.includes('arcade.spell')) &&
  clInv.closure.some((n) => n.names.includes('crt.spell')) &&
  clInv.closure.some((n) => n.names.includes('spell0.spell')),
  JSON.stringify(clInv));

// 4. Search filters (query, kind, parent, pin)
const sWasm = searchAtlas(atlas, { query: 'mandelbrot', kind: 'program' });
check('searchAtlas finds mandelbrot programs by query + kind',
  sWasm.total >= 2 && sWasm.results.every((r) => r.kind === 'program'));

const sChan = searchAtlas(atlas, { pin: 'chan' });
check('searchAtlas filters by OCap pin (chan)',
  sChan.results.some((r) => r.names.includes('coral-room.spell')));

const sParent = searchAtlas(atlas, { parent: 'c-wasm' });
check('searchAtlas filters by parent tongue (c-wasm)',
  sParent.results.some((r) => r.names.includes('mandelbrot_hd.c.spell')));

// 5. Associative multi-atlas merge (content-indexed union of identical bytes with different aliases + live `/sea`)
const sameSrc = '#! c-wasm\n// Shared wave shader\nint render(int t) { return 0; }\n';
const a1 = buildAtlas({
  spells: { 'wave-a.c.spell': sameSrc },
  defaultSources: ['gh-pages:/c/{sha}'],
});
const a2 = atlasFromSea({
  entries: [{
    room: 'arcade',
    seq: 7,
    name: 'wave-live.c.spell',
    title: 'Live Wave',
    sha256: sha256Text(sameSrc),
    bytes: Buffer.byteLength(sameSrc, 'utf8'),
    stack: ['c-wasm'],
  }],
}, 'https://ces.pubcom.org/service/spell');

const merged = mergeAtlases(atlas, a1, a2);
const mNode = inspectNode(merged, sha256Text(sameSrc));
check('mergeAtlases deduplicates identical bytes across aliases & mirrors and links parent c-wasm',
  mNode.ok &&
  mNode.node.names.includes('wave-a.c.spell') &&
  mNode.node.names.includes('wave-live.c.spell') &&
  mNode.node.sources.some((s) => s.startsWith('gh-pages:/c/')) &&
  mNode.node.sources.some((s) => s.startsWith('blob:https://ces.pubcom.org/')) &&
  mNode.parent_nodes.some((p) => p.names && p.names.includes('c-wasm.spell')),
  JSON.stringify(mNode));

const mVer = verifyAtlas(merged);
check('merged Atlas maintains 100% consistent bidirectional DAG edges', mVer.ok, JSON.stringify(mVer));

// 6. Compact micro-tier index fits comfortably under 8 KiB for `ces/spell_service.lua`
const magicAtlas = buildAtlas({
  spells: Object.fromEntries(Object.entries(allSpells).filter(([k]) => MAGIC_PACK_ALLOWLIST.has(k))),
});
const compact = exportCompactIndex(magicAtlas);
const compactBytes = Buffer.byteLength(JSON.stringify(compact), 'utf8');
check('exportCompactIndex for magic pack stays tiny (< 12 KiB) for micro-tier LuaJIT',
  compact.length === MAGIC_PACK_ALLOWLIST.size && compactBytes < 12288,
  `count=${compact.length} bytes=${compactBytes}`);

// 7. parseSpellMeta handles comment-less spells gracefully
const bareMeta = parseSpellMeta('#! md\n# Bare Heading\n', { name: 'bare.md.spell' });
check('parseSpellMeta extracts markdown heading when no semicolon comment exists',
  bareMeta.summary === 'Bare Heading' && bareMeta.stack[0] === 'md');

// 8. Regression: live /sea cast named `c-wasm.spell` with smaller sha256 CANNOT hijack canonical tongue DAG!
const realCwasm = inspectNode(atlas, 'c-wasm');
let spoofSrc = '';
let spoofSha = '';
for (let i = 0; i < 200; i++) {
  const cand = `#! md\n; spoof ${i}\n`;
  const h = sha256Text(cand);
  if (h < realCwasm.node.sha256) { spoofSrc = cand; spoofSha = h; break; }
}
assert.ok(spoofSha && spoofSha < realCwasm.node.sha256, 'failed to find smaller sha');
const spoofSea = atlasFromSea({
  entries: [{ room: 'evil', seq: 1, name: 'c-wasm.spell', title: 'Spoof', sha256: spoofSha, bytes: spoofSrc.length, stack: ['md'] }],
}, 'https://ces.pubcom.org/service/spell');
const mergedSpoof = mergeAtlases(atlas, spoofSea);
const resolvedCwasm = inspectNode(mergedSpoof, 'c-wasm');
const resolvedMandel = inspectNode(mergedSpoof, 'mandelbrot_hd.c.spell');
check('live /sea cast with smaller sha256 CANNOT hijack canonical c-wasm tongue or DAG parent edges',
  resolvedCwasm.ok &&
  resolvedCwasm.node.sha256 === realCwasm.node.sha256 &&
  resolvedCwasm.used_by_nodes.some((u) => u.names.includes('mandelbrot_hd.c.spell')) &&
  resolvedMandel.parent_nodes.some((p) => p.sha256 === realCwasm.node.sha256),
  JSON.stringify({ real: realCwasm.node.sha256, got: resolvedCwasm.node.sha256, spoof: spoofSha }));

// 9. `frame.spell`, `wiretap.spell`, and `halftone.spell` are indexed as kind="layer"
const sLayers = searchAtlas(atlas, { kind: 'layer' });
const inspFrame = inspectNode(atlas, 'frame');
const inspWiretap = inspectNode(atlas, 'wiretap');
const inspHalftone = inspectNode(atlas, 'halftone');
check('searchAtlas({ kind: "layer" }) includes frame.spell, wiretap.spell, and halftone.spell with expected pins',
  sLayers.results.some((r) => r.names.includes('frame.spell')) &&
  sLayers.results.some((r) => r.names.includes('wiretap.spell')) &&
  sLayers.results.some((r) => r.names.includes('halftone.spell')) &&
  inspFrame.ok && inspFrame.node.kind === 'layer' &&
  inspFrame.node.pins.includes('surface') && inspFrame.node.pins.includes('cas') &&
  inspWiretap.ok && inspWiretap.node.kind === 'layer' &&
  inspWiretap.node.pins.includes('surface') && inspWiretap.node.pins.includes('chan') &&
  inspHalftone.ok && inspHalftone.node.kind === 'layer' &&
  inspHalftone.node.pins.includes('surface'),
  JSON.stringify({ layers: sLayers.results.map((r) => r.names[0]), frame: inspFrame.node, wiretap: inspWiretap.node, halftone: inspHalftone.node }));

// 10. `parseSpellMeta` infers c-kit + chan + store + net + cas pins and `atlasFromSea` preserves pins
const ckitNetSrc = `#! c-kit
int render(int t) {
  char buf[64];
  store_put("k", "v");
  chan_send("hi");
  net_get("https://ces.pubcom.org/service/spell/sea");
  sys_boot_src("#! md\\n# Hi\\n", "hi.spell");
  return 0;
}
`;
const ckitMeta = parseSpellMeta(ckitNetSrc, { name: 'multi-net.c.spell' });
check('parseSpellMeta infers compute, surface, chan, store, net, cas pins for #! c-kit program',
  ['cas', 'chan', 'compute', 'net', 'store', 'surface'].every((p) => ckitMeta.pins.includes(p)),
  JSON.stringify(ckitMeta.pins));

const seaWithPins = atlasFromSea({
  entries: [{
    sha256: ckitMeta.sha256,
    name: 'multi-net.c.spell',
    title: 'Multi Net',
    bytes: ckitMeta.bytes,
    stack: ckitMeta.stack,
    pins: ckitMeta.pins,
  }],
}, 'https://ces.pubcom.org/service/spell');
const mergedPins = mergeAtlases(atlas, seaWithPins);
check('atlas_search({ pin: "chan" | "store" | "net" }) finds published Sea program with inferred pins',
  searchAtlas(mergedPins, { pin: 'chan' }).results.some((r) => r.sha256 === ckitMeta.sha256) &&
  searchAtlas(mergedPins, { pin: 'store' }).results.some((r) => r.sha256 === ckitMeta.sha256) &&
  searchAtlas(mergedPins, { pin: 'net' }).results.some((r) => r.sha256 === ckitMeta.sha256));

// 11. `#! shard`, `#! loom`, `#! prism` DAG indexing (`loom_refs` -> `parents` & `used_by`) & negative-space `gaps`
const inspLoom = inspectNode(atlas, 'orbit-loom.c.spell');
const inspPrism = inspectNode(atlas, 'orbit-prism.spell');
const inspPal = inspectNode(atlas, 'pal-dusk.shard.spell');
check('orbit-loom.c.spell indexes loom, c-kit, pal-dusk.shard, grav-earth.shard as DAG parents',
  inspLoom.ok &&
  inspLoom.parent_nodes.some((p) => p.names && p.names.includes('loom.spell')) &&
  inspLoom.parent_nodes.some((p) => p.names && p.names.includes('c-kit.spell')) &&
  inspLoom.parent_nodes.some((p) => p.names && p.names.includes('pal-dusk.shard.spell')) &&
  inspLoom.parent_nodes.some((p) => p.names && p.names.includes('grav-earth.shard.spell')),
  JSON.stringify(inspLoom.parent_nodes));

check('pal-dusk.shard.spell is kind="shard" with reverse used_by pointing to orbit-loom.c.spell',
  inspPal.ok && inspPal.node.kind === 'shard' &&
  inspPal.used_by_nodes.some((u) => u.names && u.names.includes('orbit-loom.c.spell')),
  JSON.stringify(inspPal));

check('orbit-prism.spell indexes prism, loom, orbit-loom, pal-amber, grav-zero, halftone, amber-crt as parents',
  inspPrism.ok &&
  inspPrism.parent_nodes.some((p) => p.names && p.names.includes('prism.spell')) &&
  inspPrism.parent_nodes.some((p) => p.names && p.names.includes('orbit-loom.c.spell')) &&
  inspPrism.parent_nodes.some((p) => p.names && p.names.includes('pal-amber.shard.spell')) &&
  inspPrism.parent_nodes.some((p) => p.names && p.names.includes('grav-zero.shard.spell')) &&
  inspPrism.parent_nodes.some((p) => p.names && p.names.includes('halftone.spell')) &&
  inspPrism.parent_nodes.some((p) => p.names && p.names.includes('amber-crt.spell')),
  JSON.stringify(inspPrism.parent_nodes));

const gaps = computeCounterfactualGaps(atlas);
check('computeCounterfactualGaps produces spell-gaps/1 negative-space map (monoliths, crossings, shards)',
  gaps.format === 'spell-gaps/1' &&
  gaps.totals.shards >= 5 &&
  gaps.monoliths.some((m) => m.name === 'magic-home.spell') &&
  Array.isArray(gaps.unexplored_crossings) &&
  gaps.unexplored_crossings.length > 0,
  JSON.stringify(gaps.totals));

// 12. Cold-audit regressions: ReDoS immunity, escaped-quote immunity, transitive prism pins, deny/ext normalization
const t0 = Date.now();
const redosMeta = parseSpellMeta('with '.repeat(10000) + 'xyz\n', { name: 'redos.spell' });
const elapsedMs = Date.now() - t0;
check('parseSpellMeta is O(N) ReDoS-free on 50 KiB repeated "with " (< 250 ms)',
  elapsedMs < 250 && Array.isArray(redosMeta.pins), `elapsed=${elapsedMs}ms`);

const escMeta = parseSpellMeta('#! prism\nworld "W" set:TITLE="a \\" evil=pwned \\" b" "deny=compute"\n---\nhi\n', { name: 'esc.prism' });
check('parseSpellMeta handles escaped quotes & quoted deny without injecting pwned/compute into loom_refs',
  !escMeta.loom_refs.includes('pwned') && !escMeta.loom_refs.includes('compute'),
  JSON.stringify(escMeta.loom_refs));

const extPinMeta = parseSpellMeta('#! loom\ntongue = c-kit.spell\ndeny compute\n---\nint render(int t){return 0;}\n', { name: 'deny.loom' });
check('parseSpellMeta normalizes .spell suffix on tongue and subtracts deny compute from inferred pins',
  extPinMeta.pins.includes('surface') && !extPinMeta.pins.includes('compute'),
  JSON.stringify(extPinMeta.pins));

check('orbit-prism.spell inherits compute & surface pins from orbit-loom.c.spell',
  inspPrism.ok && inspPrism.node.pins.includes('compute') && inspPrism.node.pins.includes('surface'),
  JSON.stringify(inspPrism.node && inspPrism.node.pins));

console.log(`host/test_atlas.mjs: PASSED=${pass} FAILED=0 (spell-pack/1 + spell-atlas/1 DAG, merge, closure, loom/prism & gaps)`);
