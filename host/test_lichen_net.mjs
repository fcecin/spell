#!/usr/bin/env node
// ============================================================================
// host/test_lichen_net.mjs — Offline Verification Suite for:
//   1. Same-origin `/c/<64-hex>`, `/k/<64-hex>/<label>`, & `peers` read-only
//      unlock in BOTH `host/runtime_src.js` and `host/desktop.mjs` (fail-closed)
//   2. Signed CES/Lichen head (`CESH1|...`) decoding & SHA-256 verification
//   3. `runDiscover` unified `spell-discovery/1` index (multi-source dedup,
//      SSRF defense, graceful fallback on missing/non-JSON CLI output)
//   4. `runArchive` (`publish`, `ls`, `verify`, `get`, `fund`, `tithe`)
//   5. `wind` (`runWindNew` + `createWindBridge` bidirectional zero-echo bridge)
// ============================================================================

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

import { resolveNetUrl } from './desktop.mjs';
import {
  MAX_FETCH_BYTES,
  MAX_WIND_POLL_EVENTS,
  assertPublicHttpsUrl,
  buildWindWsUrl,
  createSeenRing,
  createWindBridge,
  decodeSignedLichenHead,
  isPrivateOrBlockedIp,
  normalizeServiceUrl,
  parseArchiveHeadRef,
  resolveAndAssertPublicUrl,
  runArchive,
  runDiscover,
  runWindNew,
  sha256Hex,
} from './lichen_net.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(__dirname);

let passed = 0;
let failed = 0;
function check(label, cond, detail) {
  if (cond) {
    passed++;
  } else {
    failed++;
    console.error(`FAIL: ${label}${detail !== undefined ? ' -> ' + String(detail) : ''}`);
  }
}

// Load `host/runtime_src.js` into an isolated VM sandbox (same pattern as test_host.mjs)
function loadRuntimeHost() {
  const shaSrc = fs.readFileSync(path.join(ROOT, 'host', 'sha256.js'), 'utf8');
  const rtSrc = fs.readFileSync(path.join(ROOT, 'host', 'runtime_src.js'), 'utf8');
  const sandbox = {
    console,
    URL,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    Uint32Array,
    Uint8ClampedArray,
    ArrayBuffer,
    Blob,
    Response,
    AbortController,
    setTimeout,
    clearTimeout,
    performance,
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    atob: (s) => Buffer.from(s, 'base64').toString('binary'),
  };
  sandbox.globalThis = sandbox;
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(shaSrc, sandbox, { filename: 'sha256.js' });
  vm.runInContext(rtSrc, sandbox, { filename: 'runtime_src.js' });
  return sandbox.SpellHost;
}

const SpellHost = loadRuntimeHost();
const SHA_A = 'a'.repeat(64);
const PUB_B = '0123456789abcdef'.repeat(4);

// ============================================================================
// 1. Same-Origin `/c/<64-hex>`, `/k/<64-hex>/<label>`, & `peers` Policy Matrix
// ============================================================================
{
  const cesBase = { baseHref: 'https://ces.pubcom.org/service/spell/' };
  const localBase = { baseHref: 'http://127.0.0.1:4319/' };
  const remoteStr = 'https://ces.pubcom.org/service/spell';

  // Allowed GET & HEAD cases across runtime_src.js AND desktop.mjs
  const allowedCases = [
    [`/c/${SHA_A}`, 'GET', `https://ces.pubcom.org/c/${SHA_A}`],
    [`/c/${SHA_A}`, 'HEAD', `https://ces.pubcom.org/c/${SHA_A}`],
    [`https://ces.pubcom.org/c/${SHA_A}`, 'GET', `https://ces.pubcom.org/c/${SHA_A}`],
    [`/k/${PUB_B}/archive-spell`, 'GET', `https://ces.pubcom.org/k/${PUB_B}/archive-spell`],
    [`/k/${PUB_B}/archive-spell`, 'HEAD', `https://ces.pubcom.org/k/${PUB_B}/archive-spell`],
    [`/k/${PUB_B}/profile`, 'GET', `https://ces.pubcom.org/k/${PUB_B}/profile`],
    [`/k/${PUB_B}/Lab_01.v2-head`, 'GET', `https://ces.pubcom.org/k/${PUB_B}/Lab_01.v2-head`],
    [`https://ces.pubcom.org/k/${PUB_B}/archive-spell`, 'GET', `https://ces.pubcom.org/k/${PUB_B}/archive-spell`],
    ['peers', 'GET', 'https://ces.pubcom.org/service/spell/peers'],
    ['peers', 'HEAD', 'https://ces.pubcom.org/service/spell/peers'],
    ['https://ces.pubcom.org/service/spell/peers', 'GET', 'https://ces.pubcom.org/service/spell/peers'],
  ];

  for (const [u, m, expected] of allowedCases) {
    const rRt = SpellHost.resolveNetRequestUrl(u, m, cesBase);
    const rDk = resolveNetUrl(u, m, remoteStr, false);
    check(`runtime_src allows ${m} ${u}`, Boolean(rRt && rRt.sameOrigin && rRt.url === expected), JSON.stringify(rRt));
    check(`desktop allows ${m} ${u}`, rDk === expected, String(rDk));
  }

  // Root-relative `/c/` & `/k/` on localhost dev server resolve to same-origin root
  const rLocC = SpellHost.resolveNetRequestUrl(`/c/${SHA_A}`, 'GET', localBase);
  const rLocK = SpellHost.resolveNetRequestUrl(`/k/${PUB_B}/archive-spell`, 'GET', localBase);
  check('runtime_src allows root-relative /c/ and /k/ on http://127.0.0.1:4319/',
    rLocC?.url === `http://127.0.0.1:4319/c/${SHA_A}` && rLocK?.url === `http://127.0.0.1:4319/k/${PUB_B}/archive-spell`,
    JSON.stringify({ rLocC, rLocK }));

  // Fail-closed rejections: non-GET/HEAD writes, bad hex, traversal, %2e, query smuggling, fragments, file://
  const blockedCases = [
    [`/c/${SHA_A}`, 'POST'],
    [`/c/${SHA_A}`, 'PUT'],
    [`/c/${SHA_A}`, 'DELETE'],
    [`/k/${PUB_B}/archive-spell`, 'POST'],
    [`/k/${PUB_B}/archive-spell`, 'PUT'],
    [`/k/${PUB_B}/archive-spell`, 'DELETE'],
    [`https://ces.pubcom.org/c/${SHA_A}`, 'POST'],
    [`https://ces.pubcom.org/k/${PUB_B}/archive-spell`, 'POST'],
    [`/c/${SHA_A}?x=1`, 'GET'],
    [`/c/${SHA_A}?`, 'GET'],
    [`/c/${SHA_A}#frag`, 'GET'],
    [`https://ces.pubcom.org/c/${SHA_A}?x=1`, 'GET'],
    [`https://ces.pubcom.org/c/${SHA_A}?`, 'GET'],
    [`/k/${PUB_B}/archive-spell?x=1`, 'GET'],
    [`/k/${PUB_B}/archive-spell?`, 'GET'],
    [`/k/${PUB_B}/archive-spell#h`, 'GET'],
    [`https://ces.pubcom.org/k/${PUB_B}/archive-spell?foo=1`, 'GET'],
    ['/c/not-64-hex', 'GET'],
    [`/c/${'A'.repeat(64)}`, 'GET'],
    ['/k/badhex/archive-spell', 'GET'],
    [`/k/${PUB_B}/`, 'GET'],
    [`/k/${PUB_B}/.`, 'GET'],
    [`/k/${PUB_B}/..`, 'GET'],
    [`/k/${PUB_B}/../x`, 'GET'],
    [`/k/${PUB_B}/%2e%2e/x`, 'GET'],
    [`/k/${PUB_B}/%2E/x`, 'GET'],
    [`/k/${PUB_B}/foo..bar`, 'GET'],
    [`/k/${PUB_B}/a/b`, 'GET'],
    [`/k/${PUB_B}/${'a'.repeat(65)}`, 'GET'],
    [`https://ces.pubcom.org/k/${PUB_B}/../x`, 'GET'],
    [`https://ces.pubcom.org/k/${PUB_B}/%2e%2e/x`, 'GET'],
    [`//evil.example/c/${SHA_A}`, 'GET'],
    [`/c/${SHA_A}/extra`, 'GET'],
    ['peers', 'POST'],
    ['/p/cas/' + SHA_A, 'GET'],
    ['/m/deadbeefdeadbeef/cast', 'GET'],
    ['https://raw.githubusercontent.com/a/.\t./b', 'GET'],
    ['https://raw.githubusercontent.com/a\n/b', 'GET'],
    ['https://raw.githubusercontent.com/a\r/b', 'GET'],
    [`/c/${SHA_A}\t`, 'GET'],
    [`/k/${PUB_B}/archive\x00spell`, 'GET'],
    ['peers\x7f', 'GET'],
  ];

  for (const [u, m] of blockedCases) {
    const rRt = SpellHost.resolveNetRequestUrl(u, m, cesBase);
    const rDk = resolveNetUrl(u, m, remoteStr, false);
    check(`runtime_src rejects ${m} ${JSON.stringify(u)}`, rRt === null, JSON.stringify(rRt));
    check(`desktop rejects ${m} ${JSON.stringify(u)}`, rDk === null, String(rDk));
  }

  const normExt = SpellHost.resolveNetRequestUrl('https://RAW.GITHUBUSERCONTENT.COM:443/fcecin/spell/main/README.md', 'GET', cesBase);
  check('runtime_src returns normalized resolved.href for external allowlisted URLs',
    normExt && normExt.sameOrigin === false &&
    normExt.url === 'https://raw.githubusercontent.com/fcecin/spell/main/README.md',
    JSON.stringify(normExt));

  check('runtime_src rejects /c/ on file:// origin',
    SpellHost.resolveNetRequestUrl(`/c/${SHA_A}`, 'GET', { baseHref: 'file:///tmp/index.html' }) === null);
  check('desktop rejects /c/ when offline=true',
    resolveNetUrl(`/c/${SHA_A}`, 'GET', remoteStr, true) === null);
}

// ============================================================================
// 2. Signed CES/Lichen Head (`CESH1|...`) Real Ed25519 Verification & Bounds
// ============================================================================
{
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const rawPubHex = publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('hex');
  const otherKp = crypto.generateKeyPairSync('ed25519');
  const otherPubHex = otherKp.publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('hex');

  const catalogHash = 'b'.repeat(64);
  const innerPayload = JSON.stringify({
    v: 1,
    format: 'lichen-archive/v1',
    name: 'spell',
    catalog_hash: catalogHash,
    entries: 2,
  });
  const payloadBytes = Buffer.from(innerPayload, 'utf8');
  const payloadSha = sha256Hex(payloadBytes);
  const signInput = `CESH1|${rawPubHex}|archive-spell|4|${payloadSha}`;
  const realSig = '00' + crypto.sign(null, Buffer.from(signInput, 'utf8'), privateKey).toString('hex');

  const headObj = {
    v: 1,
    pubkey: rawPubHex,
    label: 'archive-spell',
    seq: 4,
    payload_b64: payloadBytes.toString('base64'),
    sha256: payloadSha,
    sig: realSig,
  };
  const decoded = decodeSignedLichenHead(headObj);
  check('decodeSignedLichenHead verifies REAL Ed25519 CESH1 signature + sha256 and extracts catalog_hash',
    decoded.ok === true &&
    decoded.catalog_hash === catalogHash &&
    decoded.sign_input === signInput,
    JSON.stringify(decoded));

  const forgedSig = decodeSignedLichenHead({ ...headObj, sig: '00' + 'f'.repeat(128) });
  check('decodeSignedLichenHead fails closed with E_BAD_SIG on forged 00 + ff..ff signature',
    forgedSig.ok === false && forgedSig.err.includes('E_BAD_SIG'), JSON.stringify(forgedSig));

  const wrongKey = decodeSignedLichenHead({ ...headObj, pubkey: otherPubHex });
  check('decodeSignedLichenHead fails closed with E_BAD_SIG when pubkey does not match signer',
    wrongKey.ok === false && wrongKey.err.includes('E_BAD_SIG'), JSON.stringify(wrongKey));

  const tamperedSeq = decodeSignedLichenHead({ ...headObj, seq: 5 });
  check('decodeSignedLichenHead fails closed with E_BAD_SIG on modified seq',
    tamperedSeq.ok === false && tamperedSeq.err.includes('E_BAD_SIG'), JSON.stringify(tamperedSeq));

  const tampered = decodeSignedLichenHead({ ...headObj, sha256: 'c'.repeat(64) });
  check('decodeSignedLichenHead fails closed on tampered sha256',
    tampered.ok === false && tampered.err.includes('E_INTEGRITY'), JSON.stringify(tampered));

  const badSig = decodeSignedLichenHead({ ...headObj, sig: 'deadbeef' });
  check('decodeSignedLichenHead fails closed on malformed signature', badSig.ok === false);

  for (const badLabel of ['bad|pipe', 'a..b', '.', '../x', 'UPPER', 'has space', 'ctrl\nchar', 'a'.repeat(33), '']) {
    const r = decodeSignedLichenHead({ ...headObj, label: badLabel });
    check(`decodeSignedLichenHead rejects invalid label ${JSON.stringify(badLabel)}`, r.ok === false, JSON.stringify(r));
  }

  const bigB64 = Buffer.alloc(7000, 0x41).toString('base64'); // > 8192 chars
  const bigRes = decodeSignedLichenHead({ ...headObj, payload_b64: bigB64 });
  check('decodeSignedLichenHead rejects payload_b64 exceeding 8192 chars', bigRes.ok === false, JSON.stringify(bigRes));

  const badB64 = decodeSignedLichenHead({ ...headObj, payload_b64: '!!!not_base64!!!' });
  check('decodeSignedLichenHead rejects invalid base64 characters in payload_b64', badB64.ok === false, JSON.stringify(badB64));

  check('parseArchiveHeadRef parses valid /k/<pub>/archive-<name> and rejects bad refs',
    parseArchiveHeadRef(`/k/${PUB_B}/archive-field`)?.archive === 'field' &&
    parseArchiveHeadRef(`/k/${PUB_B}/../escape`) === null &&
    parseArchiveHeadRef('/k/short/archive-x') === null);

  check('normalizeServiceUrl allows public HTTPS and blocks private/loopback/HTTP SSRF',
    normalizeServiceUrl('https://rock2.pubcom.org/service/spell/') === 'https://rock2.pubcom.org/service/spell' &&
    normalizeServiceUrl('http://rock2.pubcom.org/service/spell') === null &&
    normalizeServiceUrl('https://127.0.0.1/service/spell') === null &&
    normalizeServiceUrl('https://169.254.169.254/latest') === null &&
    normalizeServiceUrl('https://10.0.0.1/spell') === null &&
    normalizeServiceUrl('https://rock2.pubcom.org/\tservice/spell') === null);

  // DNS-resolution SSRF guard (`resolveAndAssertPublicUrl` & `isPrivateOrBlockedIp`)
  const okDns4 = await resolveAndAssertPublicUrl('https://rock2.pubcom.org/service/spell', {
    lookup: async () => [{ address: '93.184.216.34', family: 4 }],
  });
  const okDns6 = await resolveAndAssertPublicUrl('https://rock2.pubcom.org/service/spell', {
    lookup: async () => [{ address: '2606:4700:4700::1111', family: 6 }],
  });
  check('resolveAndAssertPublicUrl allows public IPv4 and public IPv6 DNS results',
    okDns4.ok === true && okDns4.url === 'https://rock2.pubcom.org/service/spell' && okDns6.ok === true,
    JSON.stringify({ okDns4, okDns6 }));

  const rebindIps = [
    '127.0.0.1',
    '10.0.0.1',
    '172.16.0.5',
    '192.168.1.10',
    '169.254.169.254',
    '100.64.0.1',
    '0.0.0.0',
    '224.0.0.1',
    '::1',
    '::',
    'fc00::1',
    'fd12:3456::1',
    'fe80::1',
    'ff02::1',
    '::ffff:127.0.0.1',
    '::ffff:10.0.0.1',
    '::ffff:169.254.169.254',
    '::ffff:7f00:1',
    '64:ff9b::127.0.0.1',
    '2002:7f00:0001::1',
  ];
  for (const ip of rebindIps) {
    const r = await resolveAndAssertPublicUrl('https://rebind.example.org/service/spell', {
      lookup: async () => [{ address: ip }],
    });
    check(`resolveAndAssertPublicUrl blocks DNS-rebinding IP ${ip}`,
      r.ok === false && r.err.includes('E_SSRF') && isPrivateOrBlockedIp(ip) === true,
      JSON.stringify(r));
  }
  const mixedRebind = await resolveAndAssertPublicUrl('https://dual.example.org/service/spell', {
    lookup: async () => [{ address: '93.184.216.34', family: 4 }, { address: '::ffff:127.0.0.1', family: 6 }],
  });
  check('resolveAndAssertPublicUrl rejects if ANY resolved IP in multi-record lookup is private',
    mixedRebind.ok === false && mixedRebind.err.includes('E_SSRF'), JSON.stringify(mixedRebind));

  let assertThrew = false;
  try {
    await assertPublicHttpsUrl('https://rebind.example.org/service/spell', {
      lookup: async () => [{ address: '127.0.0.1', family: 4 }],
    });
  } catch (e) {
    assertThrew = String(e.message).includes('E_SSRF');
  }
  check('assertPublicHttpsUrl throws E_SSRF on private DNS target', assertThrew);
}

// ============================================================================
// 3. Unified `runDiscover` (`spell-discovery/1`, multi-source dedup & fallback)
// ============================================================================
{
  const SHARED_SHA = '1'.repeat(64);
  const ARCH_ONLY_SHA = '2'.repeat(64);
  const PEER_SVC_SHA = '3'.repeat(64);
  const ARCH_PUB = 'd'.repeat(64);
  const SELF_PUB = 'e'.repeat(64);
  const WIND_INV = 'lichen:r1:eyJ2IjoxLCJwIjoicm9vbSIsImMiOiIxMjM0NTY3ODkwYWIifQ';

  const cliCalls = [];
  const mockRunner = async (args) => {
    cliCalls.push(args);
    const key = args.join(' ');
    if (args[1] === 'ces' && args[2] === 'server' && args[3] === 'find') {
      return {
        ok: true,
        code: 0,
        stdout: JSON.stringify({
          ok: true,
          start_servers: ['ces.pubcom.org:53830'],
          candidates: [
            { endpoint: 'ces.pubcom.org:55000', server_key: 'a'.repeat(64), rtt_ms: 120, mutual_degree: 2, hits: 2 },
            { endpoint: 'ces.pubcom.org:57000', server_key: 'b'.repeat(64), rtt_ms: 180, mutual_degree: 2, hits: 1 },
          ],
        }),
        stderr: '',
      };
    }
    if (key === '-x lichen status --json') {
      return {
        ok: true,
        code: 0,
        stdout: JSON.stringify({ ok: true, peer_id: SELF_PUB, short_id: SELF_PUB.slice(0, 12), rocks_ready: 3, commons_tithe_pct: 5, commons_rehost: true }),
        stderr: '',
      };
    }
    if (key === '-x lichen id --json') {
      return {
        ok: true,
        code: 0,
        stdout: JSON.stringify({ ok: true, pubkey: SELF_PUB, short_id: SELF_PUB.slice(0, 12), handle: 'cobalt' }),
        stderr: '',
      };
    }
    if (key === '-x lichen trust list') {
      return {
        ok: true,
        code: 0,
        stdout: JSON.stringify({
          'peer@ces.pubcom.org:53830': { pubkey: ARCH_PUB, endpoint: 'ces.pubcom.org:53830', servers: ['ces.pubcom.org:53830'] },
        }),
        stderr: '',
      };
    }
    if (args[1] === 'lichen' && args[2] === 'archive' && args[3] === 'ls' && args[4] === ARCH_PUB && args[5] === 'field') {
      return {
        ok: true,
        code: 0,
        stdout: JSON.stringify({
          ok: true,
          pubkey: ARCH_PUB,
          archive: 'field',
          catalog_hash: '9'.repeat(64),
          seq: 3,
          count: 2,
          entries: [
            { path: 'whisper.c.spell', hash: SHARED_SHA, size: 14000, token: 'lichen:f1:shared', kind: 'f1', ts: 1700000001 },
            { path: 'wind-harp.c.spell', hash: ARCH_ONLY_SHA, size: 8400, token: 'lichen:f1:harp', kind: 'f1', ts: 1700000002 },
          ],
        }),
        stderr: '',
      };
    }
    if (args[1] === 'lichen' && args[2] === 'archive' && args[3] === 'verify' && args[4] === ARCH_PUB && args[5] === 'field') {
      return {
        ok: true,
        code: 0,
        stdout: JSON.stringify({ ok: true, verified: 2, total: 2, total_bytes: 22400 }),
        stderr: '',
      };
    }
    return { ok: false, code: 1, stdout: '', stderr: 'not found' };
  };

  const fetchedUrls = [];
  const mockFetch = async (url) => {
    fetchedUrls.push(url);
    const okJson = (obj) => ({ ok: true, status: 200, text: async () => JSON.stringify(obj) });
    if (url === 'https://ces.pubcom.org/service/spell/peers') {
      return okJson({
        ok: true,
        rock_peers: [{ address: 'ces.pubcom.org:59000', pubkey: 'f'.repeat(64), reachable: true }],
        peers: [
          { kind: 'service', ref: 'https://rock2.pubcom.org/service/spell', label: 'Rock 2', by: 'ochre', ts: 100 },
          { kind: 'service', ref: 'https://127.0.0.1/evil', label: 'SSRF Trap', by: 'bad', ts: 100 },
          { kind: 'archive', ref: `/k/${ARCH_PUB}/archive-field`, label: 'Field Spells', by: 'arch', ts: 100 },
          { kind: 'wind', ref: WIND_INV, label: 'Dusk Wind', by: 'cobalt', ts: 100 },
        ],
      });
    }
    if (url === 'https://ces.pubcom.org/service/spell/atlas') {
      return okJson({
        format: 'spell-atlas/1',
        nodes: {
          [SHARED_SHA]: { sha256: SHARED_SHA, names: ['whisper.c.spell'], title: 'Whisper in the Wind', bytes: 14000, stack: ['c-kit'], pins: ['surface', 'chan', 'net'], updated_ms: 1700000050000 },
        },
      });
    }
    if (url === 'https://rock2.pubcom.org/service/spell/peers') {
      return okJson({ ok: true, peers: [] });
    }
    if (url === 'https://rock2.pubcom.org/service/spell/atlas') {
      return { ok: false, status: 404, text: async () => 'Not found' };
    }
    if (url === 'https://rock2.pubcom.org/service/spell/sea?latest=1') {
      return okJson({
        ok: true,
        entries: [{ sha256: PEER_SVC_SHA, name: 'peer-only.c.spell', title: 'Peer Only Spell', bytes: 5120, updated_ms: 1700000060000 }],
      });
    }
    return { ok: false, status: 404, text: async () => '' };
  };

  const prevOffline = process.env.SPELL_OFFLINE;
  delete process.env.SPELL_OFFLINE;
  const mockPublicLookup = async () => [{ address: '93.184.216.34', family: 4 }];
  const idx = await runDiscover({
    runner: mockRunner,
    fetchImpl: mockFetch,
    lookup: mockPublicLookup,
    walks: 2,
    steps: 3,
    now: () => 1700000100000,
  });
  if (prevOffline !== undefined) process.env.SPELL_OFFLINE = prevOffline;

  check('runDiscover emits spell-discovery/1 format with rocks from ces-find + rock_peers',
    idx.format === 'spell-discovery/1' &&
    idx.rocks.some((r) => r.endpoint === 'ces.pubcom.org:55000') &&
    idx.rocks.some((r) => r.endpoint === 'ces.pubcom.org:59000'),
    JSON.stringify(idx.rocks));

  check('runDiscover blocks SSRF peer URL (never fetches 127.0.0.1) while querying federated rock2',
    !fetchedUrls.some((u) => u.includes('127.0.0.1')) &&
    fetchedUrls.includes('https://rock2.pubcom.org/service/spell/sea?latest=1'),
    JSON.stringify(fetchedUrls));

  const shared = idx.spells.find((s) => s.sha256 === SHARED_SHA);
  check('runDiscover deduplicates spells by sha256 with multi-source provenance (ces-service + lichen-archive)',
    Boolean(shared && shared.sources.length === 2 &&
      shared.sources.some((s) => s.kind === 'ces-service') &&
      shared.sources.some((s) => s.kind === 'lichen-archive' && s.verified === true)),
    JSON.stringify(shared));

  check('runDiscover merges archive-only and peer-service-only spells + wind room peer',
    idx.spells.length === 3 &&
    idx.archives.length === 1 && idx.archives[0].verified === true &&
    idx.peers.some((p) => p.kind === 'wind' && p.ref === WIND_INV),
    JSON.stringify(idx.counts));

  // Graceful fallback when every CLI subcommand returns non-JSON or errors
  const brokenIdx = await runDiscover({
    runner: async () => ({ ok: false, code: 1, stdout: 'not json at all', stderr: 'offline' }),
    noHttp: true,
    now: () => 1700000200000,
  });
  check('runDiscover degrades gracefully on non-JSON / offline CLI failures without throwing',
    brokenIdx.format === 'spell-discovery/1' && brokenIdx.counts.rocks === 0 && brokenIdx.warnings.length >= 2,
    JSON.stringify(brokenIdx.warnings));

  // AUD12 #15: Hostile `lsData.pubkey = "--state-dir"` MUST NOT be passed to `archive verify`!
  {
    const verifyCalls = [];
    const hostileLsRunner = async (args) => {
      if (args[2] === 'archive' && args[3] === 'ls') {
        return {
          ok: true,
          code: 0,
          stdout: JSON.stringify({
            ok: true,
            pubkey: '--state-dir',
            archive: '--evil',
            entries: [{ path: 'x.spell', hash: SHARED_SHA, size: 10 }],
          }),
          stderr: '',
        };
      }
      if (args[2] === 'archive' && args[3] === 'verify') {
        verifyCalls.push(args);
      }
      return { ok: false, code: 1, stdout: '', stderr: 'nope' };
    };
    const hostileIdx = await runDiscover({
      runner: hostileLsRunner,
      noHttp: true,
      archives: [`${ARCH_PUB}:field`],
      probeTrustedArchives: false,
    });
    check('AUD12 #15: runDiscover rejects hostile lsData.pubkey="--state-dir" before spawning archive verify',
      verifyCalls.length === 0 && hostileIdx.archives.length === 0 &&
      hostileIdx.warnings.some((w) => w.includes('invalid pubkey/archive')),
      JSON.stringify({ verifyCalls, warnings: hostileIdx.warnings }));
  }

  // AUD12 #16: Stream-capped fetchJsonSafe cancels oversized ReadableStream BEFORE OOM + blocks DNS rebinding in runDiscover!
  {
    let chunksRead = 0;
    let streamCancelled = false;
    const oomFetchUrls = [];
    const oomFetch = async (url) => {
      oomFetchUrls.push(url);
      return {
        ok: true,
        status: 200,
        headers: { get: () => null },
        body: {
          getReader() {
            return {
              async read() {
                chunksRead++;
                if (chunksRead > 100) return { done: true, value: undefined };
                return { done: false, value: new Uint8Array(256 * 1024).fill(0x41) };
              },
              async cancel() { streamCancelled = true; },
              releaseLock() {},
            };
          },
        },
        async text() { throw new Error('must not call resp.text() when body.getReader() exists'); },
      };
    };

    const prevOff2 = process.env.SPELL_OFFLINE;
    delete process.env.SPELL_OFFLINE;
    const rebindFetchCalls = [];
    const rebindIdx = await runDiscover({
      runner: async () => ({ ok: false, code: 1, stdout: '', stderr: '' }),
      services: ['https://rebind.pubcom.org/service/spell'],
      lookup: async () => [{ address: '169.254.169.254', family: 4 }],
      fetchImpl: async (u) => { rebindFetchCalls.push(u); return { ok: true, status: 200, text: async () => '{}' }; },
    });
    check('AUD12 #16: runDiscover blocks DNS-rebinding service (169.254.169.254) BEFORE calling fetchImpl',
      rebindFetchCalls.length === 0 && rebindIdx.warnings.some((w) => w.includes('E_SSRF')),
      JSON.stringify({ rebindFetchCalls, warnings: rebindIdx.warnings }));

    await runDiscover({
      runner: async () => ({ ok: false, code: 1, stdout: '', stderr: '' }),
      services: ['https://huge.pubcom.org/service/spell'],
      lookup: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchImpl: oomFetch,
    });
    if (prevOff2 !== undefined) process.env.SPELL_OFFLINE = prevOff2;

    // 3 endpoints (/peers, /atlas, /sea?latest=1), each stops at 5 chunks (5 * 256 KiB = 1.25 MiB > 1 MiB) -> <= 15 total chunks!
    check('AUD12 #16: fetchJsonSafe streams & cancels reader immediately once > MAX_FETCH_BYTES (never OOMs)',
      streamCancelled === true && chunksRead > 0 && chunksRead <= 15 && MAX_FETCH_BYTES === 1024 * 1024,
      JSON.stringify({ streamCancelled, chunksRead, urls: oomFetchUrls }));
  }
}

// ============================================================================
// 4. `runArchive` (`publish`, `ls`, `verify`, `get`, `fund`, `tithe`)
// ============================================================================
{
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'spell-arch-test-'));
  const goodSpell = path.join(tmpDir, 'demo.c.spell');
  const badSpell = path.join(tmpDir, 'bad.txt');
  fs.writeFileSync(goodSpell, '#! c-kit\nint render(int t){return 0;}\n', 'utf8');
  fs.writeFileSync(badSpell, 'no shebang here\n', 'utf8');

  const archCalls = [];
  const archPosts = [];
  const mockArchRunner = async (args) => {
    archCalls.push(args);
    if (args[2] === 'archive' && args[3] === 'put') {
      return {
        ok: true,
        code: 0,
        stdout: JSON.stringify({
          ok: true,
          archive: args[4],
          pubkey: PUB_B,
          entry: args[5],
          token: 'lichen:f1:demo',
          hash: SHA_A,
          size: 36,
          catalog_hash: '8'.repeat(64),
          total_entries: 1,
          seq: 1,
        }),
        stderr: '',
      };
    }
    if (args[2] === 'commons' && args[3] === 'donate') {
      return { ok: true, code: 0, stdout: JSON.stringify({ ok: true, commons_pct: 5, commons_rehost: true }), stderr: '' };
    }
    return { ok: true, code: 0, stdout: JSON.stringify({ ok: true, args }), stderr: '' };
  };
  const mockArchFetch = async (url, init) => {
    archPosts.push({ url, body: JSON.parse(init.body) });
    return { ok: true, status: 200, text: async () => JSON.stringify({ ok: true }) };
  };

  let rejectedNonSpell = false;
  try {
    await runArchive('publish', ['spells', badSpell], { runner: mockArchRunner });
  } catch (e) {
    rejectedNonSpell = String(e.message).includes('#!');
  }
  check('archive publish rejects file missing SPELL/1 #! header', rejectedNonSpell);

  const mockPublicLookup = async () => [{ address: '93.184.216.34', family: 4 }];
  const pubRes = await runArchive('publish', ['spells', goodSpell, '--announce', 'https://ces.pubcom.org/service/spell'], {
    runner: mockArchRunner,
    fetchImpl: mockArchFetch,
    lookup: mockPublicLookup,
  });
  check('archive publish calls lichen archive put, builds /k/<pub>/archive-<name> head & announces to /peers',
    pubRes.ok === true &&
    pubRes.head === `/k/${PUB_B}/archive-spells` &&
    pubRes.ref === `/c/${SHA_A}` &&
    pubRes.announced?.ok === true &&
    archCalls[0].join(' ') === `-x lichen archive put spells demo.c.spell ${goodSpell} --json` &&
    archPosts[0]?.url === 'https://ces.pubcom.org/service/spell/peers' &&
    archPosts[0]?.body?.kind === 'archive',
    JSON.stringify(pubRes));

  await runArchive('ls', ['me', 'spells'], { runner: mockArchRunner });
  await runArchive('verify', ['me', 'spells'], { runner: mockArchRunner });
  await runArchive('get', ['me', 'spells', 'demo.c.spell', '-o', path.join(tmpDir, 'out.spell')], { runner: mockArchRunner });
  await runArchive('fund', ['me', 'spells', '100'], { runner: mockArchRunner });
  const titheRes = await runArchive('tithe', ['5', '--rehost'], { runner: mockArchRunner });
  check('archive ls/verify/get/fund/tithe invoke exact shimu -x lichen arguments',
    archCalls[1].join(' ') === '-x lichen archive ls me spells --json' &&
    archCalls[2].join(' ') === '-x lichen archive verify me spells --json' &&
    archCalls[3].includes('-o') &&
    archCalls[4].join(' ') === '-x lichen archive fund me spells 100 --json' &&
    archCalls[5].join(' ') === '-x lichen commons donate 5 --rehost --json' &&
    titheRes.commons_rehost === true,
    JSON.stringify(archCalls));

  // AUD12 #15: Subprocess CLI `--flag` injection negative matrix (runner MUST NEVER be spawned!)
  {
    const evilFile = path.join(tmpDir, '--evil');
    fs.writeFileSync(evilFile, '#! c-kit\nint render(int t){return 0;}\n', 'utf8');
    let forbiddenSpawns = 0;
    const guardRunner = async (args) => {
      forbiddenSpawns++;
      return { ok: true, code: 0, stdout: JSON.stringify({ ok: true, args }), stderr: '' };
    };
    const badArchiveCases = [
      ['publish', ['--evil', goodSpell]],
      ['publish', ['spells', '--evil']],
      ['publish', ['spells', ' --evil']],
      ['publish', ['spells', './--evil']],
      ['publish', ['spells', evilFile]],
      ['publish', ['spells', goodSpell, '--evil']],
      ['publish', ['spells', goodSpell, ' --evil']],
      ['publish', ['spells', goodSpell, './--evil']],
      ['publish', ['spells', goodSpell, '../escape.spell']],
      ['publish', ['spells', goodSpell, '/abs/path.spell']],
      ['publish', ['spells', goodSpell, 'a\\b.spell']],
      ['ls', ['--state-dir', 'spells']],
      ['ls', [' --state-dir', 'spells']],
      ['ls', ['me', '--evil']],
      ['ls', ['me', ' --evil']],
      ['verify', ['--state-dir', 'spells']],
      ['verify', ['me', '--evil']],
      ['get', ['--state-dir', 'spells', 'demo.c.spell']],
      ['get', ['me', '--evil', 'demo.c.spell']],
      ['get', ['me', 'spells', '--evil']],
      ['get', ['me', 'spells', ' --evil']],
      ['get', ['me', 'spells', './--evil']],
      ['get', ['me', 'spells', '../etc/passwd']],
      ['get', ['me', 'spells', 'demo.c.spell', '-o', '--evil']],
      ['get', ['me', 'spells', 'demo.c.spell', '-o', ' --evil']],
      ['get', ['me', 'spells', 'demo.c.spell', '-o', './--evil']],
      ['get', ['me', 'spells', 'demo.c.spell', '--max-bytes', '--evil']],
      ['get', ['me', 'spells', 'demo.c.spell', '--max-bytes', '-5']],
      ['get', ['me', 'spells', 'demo.c.spell', '--max-bytes', '0']],
      ['fund', ['--state-dir', 'spells', '100']],
      ['fund', ['me', '--evil', '100']],
      ['fund', ['me', 'spells', '--evil']],
      ['fund', ['me', 'spells', '-50']],
      ['fund', ['me', 'spells', ' 100']],
      ['fund', ['me', 'spells', '0']],
      ['fund', ['me', 'spells', '100abc']],
      ['tithe', ['--evil']],
      ['tithe', ['-1']],
      ['tithe', [' 5']],
      ['tithe', ['101']],
      ['tithe', ['5abc']],
    ];
    for (const [sub, subArgs] of badArchiveCases) {
      let threw = false;
      try {
        await runArchive(sub, subArgs, { runner: guardRunner });
      } catch (_) {
        threw = true;
      }
      check(`AUD12 #15: runArchive('${sub}', ${JSON.stringify(subArgs)}) rejected before spawning runner`, threw);
    }
    check('AUD12 #15: zero runner invocations across all 41 hostile CLI argument tests',
      forbiddenSpawns === 0, `forbiddenSpawns=${forbiddenSpawns}`);
  }

  // AUD12 #16: postJsonSafe stream cap & DNS-rebinding rejection on `archive publish --announce`
  {
    let postCancelled = false;
    let postChunks = 0;
    const hugePostFetch = async () => ({
      ok: true,
      status: 200,
      headers: { get: () => null },
      body: {
        getReader() {
          return {
            async read() {
              postChunks++;
              return { done: false, value: new Uint8Array(256 * 1024).fill(0x42) };
            },
            async cancel() { postCancelled = true; },
            releaseLock() {},
          };
        },
      },
      async text() { throw new Error('must not call resp.text()'); },
    });
    const pubHuge = await runArchive('publish', ['spells', goodSpell, '--announce', 'https://ces.pubcom.org/service/spell'], {
      runner: mockArchRunner,
      fetchImpl: hugePostFetch,
      lookup: mockPublicLookup,
    });
    check('AUD12 #16: postJsonSafe stream-caps and cancels oversized --announce response',
      postCancelled === true && postChunks <= 5 && pubHuge.announced?.ok === false,
      JSON.stringify({ postCancelled, postChunks, announced: pubHuge.announced }));

    let announceRebindBlocked = false;
    let postCalledOnRebind = false;
    try {
      await runArchive('publish', ['spells', goodSpell, '--announce', 'https://rebind.pubcom.org/service/spell'], {
        runner: mockArchRunner,
        fetchImpl: async () => { postCalledOnRebind = true; return { ok: true, status: 200, text: async () => '{}' }; },
        lookup: async () => [{ address: '10.0.0.1', family: 4 }],
      });
    } catch (e) {
      announceRebindBlocked = String(e.message).includes('E_SSRF');
    }
    check('AUD12 #16: archive publish --announce blocks DNS-rebinding target (10.0.0.1) with E_SSRF',
      announceRebindBlocked && !postCalledOnRebind);
  }

  fs.rmSync(tmpDir, { recursive: true, force: true });
}

// ============================================================================
// 5. Opaque `lichen room` <-> CES WS `chan` Wind Bridge (Zero Echo-Loop Proof!)
// ============================================================================
{
  const WIND_INV = 'lichen:r1:eyJ2IjoxLCJwIjoicm9vbSIsImMiOiJhYmNkZWYxMjM0NTYifQ';

  const newRes = await runWindNew({
    runner: async (args) => {
      if (args.join(' ') === '-x lichen room new --json') {
        return { ok: true, code: 0, stdout: JSON.stringify({ ok: true, protocol: 'room', code: 'abcdef123456', invite: WIND_INV }), stderr: '' };
      }
      return { ok: false, code: 1, stdout: '', stderr: 'bad' };
    },
  });
  check('wind new mints opaque lichen:r1:... room invite', newRes.ok === true && newRes.invite === WIND_INV);

  const wsUrl = buildWindWsUrl('wss://ces.pubcom.org/service/spell/ws');
  check('buildWindWsUrl attaches 24-hex machine id when ?m= omitted',
    /^wss:\/\/ces\.pubcom\.org\/service\/spell\/ws\?m=[0-9a-f]{24}$/.test(wsUrl), wsUrl);

  // Bounded FIFO seen ring
  const ring = createSeenRing(8);
  for (let i = 0; i < 12; i++) ring.add('k' + i);
  check('createSeenRing bounds memory at capacity (evicts oldest FIFO)',
    ring.size() === 8 && !ring.has('k0') && !ring.has('k3') && ring.has('k4') && ring.has('k11'));

  // Bidirectional bridge with mock WS & mock Lichen room log
  const roomEvents = [
    { seq: 1, ts: 100, author: 'peer1', text: 'W|ochre|lanterns lit by the harbor', decrypt_failed: false },
    { seq: 2, ts: 101, author: 'peer1', text: `S|ochre|/c/${SHA_A}|Loom Weave`, decrypt_failed: false },
  ];
  const postedToLichen = [];
  const sentToWs = [];
  let mockWs = null;

  const bridgeRunner = async (args, opts) => {
    if (args[2] === 'room' && args[4] === 'sync') {
      const since = Number(args[5] || 0);
      const evs = roomEvents.filter((e) => e.seq > since);
      const maxSeq = roomEvents.length ? roomEvents[roomEvents.length - 1].seq : since;
      return { ok: true, code: 0, stdout: JSON.stringify({ ok: true, seq: maxSeq, next_seq: maxSeq, events: evs }), stderr: '' };
    }
    if (args[2] === 'room' && args[4] === 'post') {
      const text = String(opts?.input || '');
      postedToLichen.push(text);
      const nextSeq = roomEvents.length + 1;
      // Simulate Lichen room persisting our posted message so next sync echoes it back!
      roomEvents.push({ seq: nextSeq, ts: 200, author: 'bridge', text, decrypt_failed: false });
      return { ok: true, code: 0, stdout: JSON.stringify({ ok: true, seq: nextSeq }), stderr: '' };
    }
    return { ok: false, code: 1, stdout: '', stderr: 'unexpected' };
  };

  const bridge = createWindBridge({
    invite: WIND_INV,
    wsUrl: 'wss://ces.pubcom.org/service/spell/ws?m=aaaaaaaaaaaaaaaaaaaaaaaa',
    topic: 'wind',
    pollMs: 60000,
    runner: bridgeRunner,
    wsFactory: () => {
      mockWs = {
        readyState: 1,
        send(s) { sentToWs.push(JSON.parse(s)); },
        close() { this.readyState = 3; },
      };
      return mockWs;
    },
  });

  bridge.start();
  // Trigger WS open -> joins topic 'wind' and runs initial Lichen sync!
  mockWs.onopen();
  await new Promise((r) => setTimeout(r, 15));

  const joined = sentToWs.find((m) => m.type === 'chan_join' && m.topic === 'wind');
  const forwardedFromLichen = sentToWs.filter((m) => m.type === 'chan');
  check('wind bridge joins WS topic and forwards Lichen room whispers + spell slips to WS',
    Boolean(joined) &&
    forwardedFromLichen.length === 2 &&
    forwardedFromLichen[0].msg === 'W|ochre|lanterns lit by the harbor' &&
    forwardedFromLichen[1].msg === `S|ochre|/c/${SHA_A}|Loom Weave`,
    JSON.stringify(sentToWs));

  // Echo test 1 (WS -> Lichen): re-injecting a Lichen-originated message via WS MUST be dropped!
  const echoDrop1 = bridge.handleWsPayload(JSON.stringify({
    type: 'chan',
    topic: 'wind',
    msg: 'W|ochre|lanterns lit by the harbor',
  }));
  // Unrelated topic MUST be ignored!
  const wrongTopic = bridge.handleWsPayload(JSON.stringify({
    type: 'chan',
    topic: 'other-topic',
    msg: 'W|stranger|ignored',
  }));
  // Fresh browser whisper via WS MUST be posted to Lichen!
  const freshWsMsg = 'W|indigo|hello from browser glass';
  const freshAccepted = bridge.handleWsPayload(JSON.stringify({
    type: 'chan',
    topic: 'wind',
    msg: freshWsMsg,
  }));
  await new Promise((r) => setTimeout(r, 15));

  check('wind bridge forwards fresh WS whisper to Lichen via stdin and drops echoes & unrelated topics',
    echoDrop1 === false && wrongTopic === false && freshAccepted === true &&
    postedToLichen.length === 1 && postedToLichen[0] === freshWsMsg,
    JSON.stringify({ echoDrop1, wrongTopic, freshAccepted, postedToLichen }));

  // Echo test 2 (Lichen -> WS): polling Lichen now returns seq 3 (our own posted message) -> MUST NOT echo back to WS!
  const sentBeforePoll = sentToWs.length;
  const syncAfterPost = await bridge.pollLichenOnce();
  check('wind bridge suppresses echo-loop when Lichen sync returns bridge-posted message',
    syncAfterPost.ok === true && syncAfterPost.forwarded === 0 &&
    sentToWs.length === sentBeforePoll && bridge.stats.dedupDropped >= 2,
    JSON.stringify({ syncAfterPost, stats: bridge.stats }));

  bridge.stop();

  // AUD12 #17: wind bridge spawn flood token bucket, 64-event backlog burst cap, sinceSeq poisoning, & drainPostQueue .catch
  {
    let clockMs = 1_700_000_000_000;
    const rlPosted = [];
    const rlWsSent = [];
    let rlWs = null;
    let shouldThrowOnPost = false;
    let backlogMode = 'poison';

    const floodEvents = Array.from({ length: 100 }, (_, i) => ({
      seq: i + 1,
      ts: 300 + i,
      author: 'peer',
      text: `W|flood|msg-${i + 1}`,
      decrypt_failed: false,
    }));

    const rlBridge = createWindBridge({
      invite: WIND_INV,
      wsUrl: 'wss://ces.pubcom.org/service/spell/ws?m=bbbbbbbbbbbbbbbbbbbbbbbb',
      topic: 'wind',
      pollMs: 60000,
      maxPostsPerMin: 6,
      now: () => clockMs,
      runner: async (args, opts) => {
        if (args[2] === 'room' && args[4] === 'post') {
          if (shouldThrowOnPost) throw new Error('simulated post crash');
          rlPosted.push(String(opts?.input || ''));
          return { ok: true, code: 0, stdout: JSON.stringify({ ok: true, seq: rlPosted.length }), stderr: '' };
        }
        if (args[2] === 'room' && args[4] === 'sync') {
          const since = Number(args[5] || 0);
          if (backlogMode === 'poison') {
            return {
              ok: true,
              code: 0,
              stdout: JSON.stringify({
                ok: true,
                seq: 9007199254740993,
                next_seq: 1e308,
                events: [
                  { seq: -5, text: 'W|bad|neg' },
                  { seq: 1.5, text: 'W|bad|float' },
                  { seq: null, text: 'W|bad|null' },
                  { seq: '99999', text: 'W|bad|str' },
                  { seq: 1e308, text: 'W|bad|huge' },
                  { seq: 3, text: 'W|good|valid-seq-3' },
                ],
              }),
              stderr: '',
            };
          }
          const evs = floodEvents.filter((e) => e.seq > since);
          return { ok: true, code: 0, stdout: JSON.stringify({ ok: true, seq: 100, next_seq: 100, events: evs }), stderr: '' };
        }
        return { ok: false, code: 1, stdout: '', stderr: 'bad' };
      },
      wsFactory: () => {
        rlWs = {
          readyState: 1,
          send(s) { rlWsSent.push(JSON.parse(s)); },
          close() { this.readyState = 3; },
        };
        return rlWs;
      },
    });

    rlBridge.start();
    rlWs.onopen();
    await new Promise((r) => setTimeout(r, 15));

    // Verify poisoned seq values (negative, float, string, 1e308 / Infinity) did NOT poison sinceSeq!
    check('AUD12 #17: sinceSeq ignores negative/float/string/unsafe-integer seq and advances only to valid safe int 3',
      rlBridge.sinceSeq === 3 &&
      rlWsSent.filter((m) => m.type === 'chan').length === 1 &&
      rlWsSent.find((m) => m.type === 'chan')?.msg === 'W|good|valid-seq-3',
      JSON.stringify({ sinceSeq: rlBridge.sinceSeq, sent: rlWsSent }));

    // Also verify Infinity/NaN opts.sinceSeq constructor guard
    const badInitBridge = createWindBridge({
      invite: WIND_INV,
      sinceSeq: Infinity,
      runner: async () => ({ ok: true, code: 0, stdout: '{}', stderr: '' }),
    });
    check('AUD12 #17: createWindBridge rejects Infinity/NaN initial sinceSeq cleanly (defaults to 0)',
      badInitBridge.sinceSeq === 0);

    // Backlog burst cap: 100 events -> first poll forwards exactly 64, sinceSeq becomes 64; second poll forwards remaining 36!
    backlogMode = 'flood';
    const b1 = await rlBridge.pollLichenOnce();
    const b2 = await rlBridge.pollLichenOnce();
    check('AUD12 #17: pollLichenOnce caps forwarded backlog at MAX_WIND_POLL_EVENTS (64) per poll without losing remainder',
      MAX_WIND_POLL_EVENTS === 64 &&
      b1.ok === true && b1.forwarded === 64 && b1.sinceSeq === 67 &&
      b2.ok === true && b2.forwarded === 33 && b2.sinceSeq === 100,
      JSON.stringify({ b1, b2 }));

    // Token-bucket rate limit on ws -> lichen posts (maxPostsPerMin = 6): 10 rapid posts -> 6 accepted, 4 rate-limited!
    let accepted = 0;
    for (let i = 0; i < 10; i++) {
      if (rlBridge.handleWsPayload(JSON.stringify({ type: 'chan', topic: 'wind', msg: `W|spam|burst-${i}` }))) {
        accepted++;
      }
    }
    await new Promise((r) => setTimeout(r, 20));
    check('AUD12 #17: wind bridge rate-limits ws->lichen spawn flood to 6/min burst (4 dropped)',
      accepted === 6 && rlPosted.length === 6 && rlBridge.stats.rateLimited === 4,
      JSON.stringify({ accepted, posted: rlPosted.length, stats: rlBridge.stats }));

    // Advance mock clock by 10s -> refills exactly 1 token (6 / 60s * 10s = 1)
    clockMs += 10_000;
    const afterRefill = rlBridge.handleWsPayload(JSON.stringify({ type: 'chan', topic: 'wind', msg: 'W|spam|after-10s' }));
    await new Promise((r) => setTimeout(r, 15));
    check('AUD12 #17: wind bridge refills 1 post token after 10s at 6/min rate',
      afterRefill === true && rlPosted.length === 7,
      JSON.stringify({ afterRefill, posted: rlPosted.length }));

    // Verify drainPostQueue().catch(...) prevents UnhandledPromiseRejection when runner throws!
    clockMs += 20_000;
    shouldThrowOnPost = true;
    const errsBefore = rlBridge.stats.errors;
    let unhandledFired = false;
    const onUnhandled = () => { unhandledFired = true; };
    process.once('unhandledRejection', onUnhandled);
    rlBridge.handleWsPayload(JSON.stringify({ type: 'chan', topic: 'wind', msg: 'W|err|throws-runner' }));
    await new Promise((r) => setTimeout(r, 20));
    process.removeListener('unhandledRejection', onUnhandled);
    shouldThrowOnPost = false;
    check('AUD12 #17: drainPostQueue().catch catches runner throw cleanly with zero unhandledRejection',
      !unhandledFired && rlBridge.stats.errors === errsBefore + 1,
      JSON.stringify({ unhandledFired, errsBefore, errsAfter: rlBridge.stats.errors }));

    rlBridge.stop();
  }
}

console.log(`host/test_lichen_net.mjs: PASSED=${passed} FAILED=${failed}`);
if (failed > 0) process.exit(1);
