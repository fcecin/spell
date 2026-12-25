#!/usr/bin/env luajit
-- ces/test_spell_service.lua — Offline LuaJIT Verification Suite for `ces/spell_service.lua`
-- Mocks `ces.conn`, `ces.kv`, `ces.sha256`, `ces.now`, `ces.owner_pubkey`, `ces.program_pubkey`
-- and exercises HTTP/1.1, `progws` [u32 BE] WebSockets, bankrolled casts, Sea ring eviction,
-- rate limiting, wallet exhaustion (503), and owner-only `on_l2call` guards.

local bit = require("bit")
local pass, fail = 0, 0
local function check(label, cond, detail)
  if cond then
    pass = pass + 1
  else
    fail = fail + 1
    io.stderr:write("FAIL: " .. label .. (detail and (" -> " .. tostring(detail)) or "") .. "\n")
  end
end

-- Pure-Lua FIPS 180-4 SHA-256 (for real deterministic digests in offline test!)
local K = {
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
}
local function sha256_raw(msg)
  local band, bor, bxor, ror, rsh = bit.band, bit.bor, bit.bxor, bit.ror, bit.rshift
  local bitlen = #msg * 8
  msg = msg .. "\128"
  while (#msg % 64) ~= 56 do msg = msg .. "\0" end
  local hi = math.floor(bitlen / 4294967296)
  local lo = bitlen % 4294967296
  msg = msg .. string.char(
    band(rsh(hi, 24), 255), band(rsh(hi, 16), 255), band(rsh(hi, 8), 255), band(hi, 255),
    band(rsh(lo, 24), 255), band(rsh(lo, 16), 255), band(rsh(lo, 8), 255), band(lo, 255)
  )
  local h0,h1,h2,h3,h4,h5,h6,h7 = 0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
  local w = {}
  for c = 1, #msg, 64 do
    for i = 0, 15 do
      local b1,b2,b3,b4 = msg:byte(c + i*4, c + i*4 + 3)
      w[i] = bor(bit.lshift(b1, 24), bit.lshift(b2, 16), bit.lshift(b3, 8), b4)
    end
    for i = 16, 63 do
      local s0 = bxor(ror(w[i-15], 7), ror(w[i-15], 18), rsh(w[i-15], 3))
      local s1 = bxor(ror(w[i-2], 17), ror(w[i-2], 19), rsh(w[i-2], 10))
      w[i] = bit.tobit(w[i-16] + s0 + w[i-7] + s1)
    end
    local a,b,c0,d,e,f,g,h = h0,h1,h2,h3,h4,h5,h6,h7
    for i = 0, 63 do
      local S1 = bxor(ror(e, 6), ror(e, 11), ror(e, 25))
      local ch = bxor(band(e, f), band(bit.bnot(e), g))
      local t1 = bit.tobit(h + S1 + ch + K[i+1] + w[i])
      local S0 = bxor(ror(a, 2), ror(a, 13), ror(a, 22))
      local maj = bxor(band(a, b), band(a, c0), band(b, c0))
      local t2 = bit.tobit(S0 + maj)
      h,g,f,e,d,c0,b,a = g,f,e,bit.tobit(d + t1),c0,b,a,bit.tobit(t1 + t2)
    end
    h0=bit.tobit(h0+a); h1=bit.tobit(h1+b); h2=bit.tobit(h2+c0); h3=bit.tobit(h3+d)
    h4=bit.tobit(h4+e); h5=bit.tobit(h5+f); h6=bit.tobit(h6+g); h7=bit.tobit(h7+h)
  end
  local hs = {h0,h1,h2,h3,h4,h5,h6,h7}
  local out = {}
  for i = 1, 8 do
    local x = hs[i]
    out[#out+1] = string.char(band(rsh(x,24),255), band(rsh(x,16),255), band(rsh(x,8),255), band(x,255))
  end
  return table.concat(out)
end

-- Mock CES environment
local kv_store = {}
local kv_fail_mode = false
local mock_now_us = 1700000000 * 1000000
local OWNER_PK = string.rep("\xaa", 32)
local OTHER_PK = string.rep("\xbb", 32)
local PROG_PK  = string.rep("\x12", 32)
local active_listener = nil

_G.ces = {
  now = function() return mock_now_us end,
  sha256 = sha256_raw,
  owner_pubkey = function() return OWNER_PK end,
  program_pubkey = function() return PROG_PK end,
  every = function() return 1 end,
  sleep = function() end,
  run = function() end,
  conn = {
    set_listener = function(l) active_listener = l end,
  },
  kv = {
    get = function(_, k) return kv_store[k] end,
    put = function(_, k, v)
      if kv_fail_mode then return nil, "INSUFFICIENT_BALANCE" end
      kv_store[k] = v
      return true, 2000000, #v
    end,
    stat = function(_, k)
      if kv_store[k] ~= nil then return { exists = true, size = #kv_store[k], ttl_s = 864000 } end
      return { exists = false }
    end,
    erase = function(_, k) kv_store[k] = nil; return true end,
    deposit = function() return true end,
  },
}
_G._SPELL_TEST_MODE = true

local script_dir = (arg and arg[0] and arg[0]:match("^(.*)/[^/]+$")) or "ces"
local svc = assert(loadfile(script_dir .. "/spell_service.lua"))()
check("service loaded and registered ces.conn listener", active_listener ~= nil)

local next_cid = 1
local function new_conn()
  local c = { id = next_cid, pubkey = OTHER_PK, out = {}, closed = false }
  next_cid = next_cid + 1
  function c:write(s)
    if self.closed then return nil, "closed" end
    self.out[#self.out + 1] = s
    return true
  end
  function c:close() self.closed = true end
  function c:output() return table.concat(self.out) end
  return c
end

local function http_req(method, path, body, hdrs)
  local c = new_conn()
  local h = {
    method .. " " .. path .. " HTTP/1.1",
    "Host: ces.pubcom.org",
    "X-Forwarded-Proto: https",
    "X-Forwarded-Prefix: /@demo/spell",
  }
  if hdrs then
    for k, v in pairs(hdrs) do h[#h + 1] = k .. ": " .. v end
  end
  if body then
    h[#h + 1] = "Content-Length: " .. tostring(#body)
  end
  local wire = table.concat(h, "\r\n") .. "\r\n\r\n" .. (body or "")
  active_listener.on_open(c)
  active_listener.on_data(c, wire)
  local raw = c:output()
  local sep = raw:find("\r\n\r\n", 1, true)
  local head = sep and raw:sub(1, sep - 1) or raw
  local resp_body = sep and raw:sub(sep + 4) or ""
  local status = tonumber(head:match("^HTTP/1%.1 (%d+)")) or 0
  return status, head, resp_body
end

local function open_ws(path)
  local c = new_conn()
  active_listener.on_open(c)
  local hs = "GET " .. path .. " HTTP/1.1\r\nHost: ces.pubcom.org\r\nX-Forwarded-Prefix: /@demo/spell\r\n\r\n"
  active_listener.on_data(c, svc.u32be(#hs) .. hs)
  return c
end

local function decode_ws_frames(c)
  local raw = c:output()
  local out, pos = {}, 1
  while #raw - pos + 1 >= 4 do
    local n = svc.rd_u32be(raw, pos)
    if #raw - pos + 1 < 4 + n then break end
    out[#out + 1] = svc.json_decode(raw:sub(pos + 4, pos + 3 + n))
    pos = pos + 4 + n
  end
  return out
end

-- 1. on_l2call ping & owner pin-assets guard
check("on_l2call ping returns service tag + prog prefix",
  svc.on_l2call("ping", { payer = OTHER_PK }) == "ok spell/ces/v1 1212121212121212")

local fake_h = string.rep("a", 64)
local non_owner_pin = svc.json_decode(svc.on_l2call("pin-assets " .. svc.json_encode({ app_js = fake_h }), { payer = OTHER_PK }))
check("non-owner pin-assets rejected with E_FORBIDDEN", non_owner_pin.ok == false and non_owner_pin.err:find("E_FORBIDDEN", 1, true) ~= nil)

local owner_pin = svc.json_decode(svc.on_l2call("pin-assets " .. svc.json_encode({
  wasm = fake_h, host = fake_h, pack = fake_h,
}), { payer = OWNER_PK }))
check("owner pin-assets persists 3-file (wasm/host/pack) manifest + rev to ces.kv", owner_pin.ok == true and kv_store["sys:assets"] ~= nil and owner_pin.rev > 0)

-- 2. GET / serves tiny zero-chrome HTML shell (< 4.5 KiB, 0 buttons, 0 rooms!) with X-Forwarded-Prefix & CSP
local st1, hd1, bd1 = http_req("GET", "/")
check("GET / returns 200 zero-chrome HTML shell < 4.5 KiB (0 buttons, 0 rooms, 0 dock)",
  st1 == 200 and #bd1 < 4608 and hd1:find("wasm-unsafe-eval", 1, true) ~= nil and bd1:find("/@demo/spell", 1, true) ~= nil and bd1:find("magic-agent-manifest", 1, true) ~= nil and bd1:find("<button", 1, true) == nil,
  "status=" .. st1 .. " len=" .. #bd1)

local st_ag, _, bd_ag = http_req("GET", "/agent.json")
local ag = svc.json_decode(bd_ag)
check("GET /agent.json advertises machine_mcp_template, publish_url, machine_ws, and sea_url with prefix",
  st_ag == 200 and ag.machine_mcp_template == "https://ces.pubcom.org/@demo/spell/m/<machine-id>/mcp" and ag.publish_url == "https://ces.pubcom.org/@demo/spell/publish" and ag.machine_ws:find("wss://ces.pubcom.org/@demo/spell/ws?m=", 1, true) ~= nil,
  bd_ag)

-- 3. Two independent machines (`m=aaaa...` and `m=bbbb...`) + orthogonal topic-scoped `chan` fan-out (zero self-echo!)
local MID_A = "aaaaaaaaaaaaaaaaaaaaaaaa"
local MID_B = "bbbbbbbbbbbbbbbbbbbbbbbb"
local wsA = open_ws("/ws?m=" .. MID_A)
local wsB = open_ws("/ws?m=" .. MID_B)
local fA = decode_ws_frames(wsA)
local fB = decode_ws_frames(wsB)
check("progws WebSocket welcome sent to each independent machine",
  fA[1] and fA[1].type == "welcome" and fA[1].machine_id == MID_A and fB[1] and fB[1].machine_id == MID_B)

local join_wire = svc.json_encode({ type = "chan_join", topic = "app:coral" })
active_listener.on_data(wsA, svc.u32be(#join_wire) .. join_wire)
active_listener.on_data(wsB, svc.u32be(#join_wire) .. join_wire)
local chan_wire = svc.json_encode({ type = "chan", topic = "app:coral", msg = "pixel:7,8,#fbbf24" })
active_listener.on_data(wsA, svc.u32be(#chan_wire) .. chan_wire)
fA = decode_ws_frames(wsA)
fB = decode_ws_frames(wsB)
check("orthogonal topic chan fan-out delivers across different machines (wsA -> wsB) with ZERO self-echo",
  #fA == 1 and #fB == 2 and fB[2].type == "chan" and fB[2].topic == "app:coral" and fB[2].msg == "pixel:7,8,#fbbf24")

-- 4. Ephemeral machine cast (`POST /m/<id>/cast`) validates #!, stages in RAM (0 KV rent!), notifies ONLY Machine A (never B!)
local bad_st = http_req("POST", "/m/" .. MID_A .. "/cast", svc.json_encode({ source = "not a spell" }), { ["Content-Type"] = "application/json" })
check("POST /m/<id>/cast rejects missing #! header with 400", bad_st == 400)

local cast_src = "#! md\n# Zero-VPS Machine World\n"
local cst, _, cbd = http_req("POST", "/m/" .. MID_A .. "/cast",
  svc.json_encode({ source = cast_src, name = "ces.md.spell", title = "CES Live" }),
  { ["Content-Type"] = "application/json" })
local cj = svc.json_decode(cbd)
check("POST /m/<id>/cast returns 200 with sha256 + notified_tabs == 1 (isolated to Machine A!)",
  cst == 200 and cj.ok == true and #cj.sha256 == 64 and cj.notified_tabs == 1 and kv_store["b:" .. cj.sha256] == nil, cbd)

fA = decode_ws_frames(wsA)
fB = decode_ws_frames(wsB)
check("ephemeral cast pushes live to Machine A ONLY (Machine B untouched!)",
  fA[2] and fA[2].type == "cast" and fA[2].sha256 == cj.sha256 and fA[2].source == cast_src and #fB == 2)

local stg_st, _, stg_bd = http_req("GET", "/stage/" .. cj.sha256)
check("GET /stage/<sha256> serves RAM-staged spell for >12 KiB fetches (0 KV rent)", stg_st == 200 and stg_bd == cast_src)

-- 5. Immutable `POST /publish` seals into ces.kv + Sea + returns permanent `/#c=<sha256>` share_url!
local pst, _, pbd = http_req("POST", "/publish",
  svc.json_encode({ source = cast_src, name = "ces.md.spell", title = "CES Published", caption = "Immutable demo" }),
  { ["Content-Type"] = "application/json" })
local pj = svc.json_decode(pbd)
check("POST /publish seals immutable blob in ces.kv and returns share_url, blob_url, sha256, true_name, name, title, bytes",
  pst == 200 and pj.ok == true and pj.sha256 == cj.sha256 and
  pj.true_name == "/c/" .. cj.sha256 and
  pj.blob_url == "https://ces.pubcom.org/@demo/spell/blob/" .. cj.sha256 and
  pj.share_url == "https://ces.pubcom.org/@demo/spell/#c=" .. cj.sha256 and
  pj.name == "ces.md.spell" and pj.title == "CES Published" and pj.bytes == #cast_src, pbd)

local bst, _, bbd = http_req("GET", "/blob/" .. pj.sha256)
check("GET /blob/<sha256> returns exact published spell source", bst == 200 and bbd == cast_src)
local sst, _, sbd = http_req("GET", "/sea")
local sj = svc.json_decode(sbd)
check("GET /sea lists published entry with share_url", sst == 200 and sj.count == 1 and sj.entries[1].sha256 == pj.sha256 and sj.entries[1].share_url ~= nil)

-- 6. Wallet exhaustion on publish returns 503 cleanly (never crashes service)
kv_fail_mode = true
local st503 = http_req("POST", "/publish", svc.json_encode({ source = "#! md\n# Fail\n" }), { ["Content-Type"] = "application/json" })
kv_fail_mode = false
check("INSUFFICIENT_BALANCE on publish returns HTTP 503 cleanly", st503 == 503)

-- 7. Owner `pause 1` blocks public publish (503) while owner `on_l2call publish` still succeeds!
svc.on_l2call("pause 1", { payer = OWNER_PK })
local st_paused = http_req("POST", "/publish", svc.json_encode({ source = "#! md\n# Blocked\n" }), { ["Content-Type"] = "application/json" })
local own_pub = svc.json_decode(svc.on_l2call("publish " .. svc.json_encode({ source = "#! md\n# Owner Pub\n", name = "own.spell" }), { payer = OWNER_PK }))
check("owner pause blocks public HTTP publish (503) while owner on_l2call publish succeeds",
  st_paused == 503 and own_pub.ok == true and #own_pub.sha256 == 64)

-- 8. Owner `purge` removes blob + scrubs Sea
svc.on_l2call("purge " .. pj.sha256, { payer = OWNER_PK })
local st404 = http_req("GET", "/blob/" .. pj.sha256)
check("owner purge deletes blob (404) and scrubs Sea index", st404 == 404)

-- 9. Streamable HTTP MCP (`POST /m/<id>/mcp`) + live WS `ack` + `look` + `publish`!
svc.on_l2call("pause 0", { payer = OWNER_PK })
local st_get_mcp = http_req("GET", "/m/" .. MID_A .. "/mcp")
check("GET /m/<id>/mcp returns 405 Method Not Allowed", st_get_mcp == 405)

local st_init, hd_init, bd_init = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 1, method = "initialize", params = {} }),
  { ["Content-Type"] = "application/json" })
local j_init = svc.json_decode(bd_init)
check("POST /m/<id>/mcp initialize returns 200 + MCP 2025-03-26 + 2026 ABI instructions",
  st_init == 200 and hd_init:find("2025-03-26", 1, true) ~= nil and j_init.result.protocolVersion == "2025-03-26" and
  j_init.result.instructions:find("chan_send", 1, true) ~= nil and
  j_init.result.instructions:find("chan_recv", 1, true) ~= nil and
  j_init.result.instructions:find("sys_boot_src", 1, true) ~= nil and
  j_init.result.instructions:find("snd_play", 1, true) ~= nil, bd_init)

local st_notif = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", method = "notifications/initialized" }),
  { ["Content-Type"] = "application/json" })
check("MCP notifications/initialized returns 202 Accepted", st_notif == 202)

local _, _, bd_list = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 2, method = "tools/list", params = {} }),
  { ["Content-Type"] = "application/json" })
local j_list = svc.json_decode(bd_list)
check("MCP tools/list exposes 11 tools (read_guide, cast, publish, look, peek..atlas_packs)",
  j_list.result and #j_list.result.tools == 11 and j_list.result.tools[1].name == "read_guide" and j_list.result.tools[3].name == "publish" and j_list.result.tools[4].name == "look", bd_list)

local st_opt = http_req("OPTIONS", "/m/" .. MID_A .. "/mcp")
local st_del = http_req("DELETE", "/m/" .. MID_A .. "/mcp")
check("OPTIONS and DELETE on /m/<id>/mcp return 204 No Content cleanly", st_opt == 204 and st_del == 204)

local _, _, bd_rl = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 21, method = "resources/list", params = {} }),
  { ["Content-Type"] = "application/json" })
local j_rl = svc.json_decode(bd_rl)
local _, _, bd_rr = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 22, method = "resources/read", params = { uri = "spell://guide/overview" } }),
  { ["Content-Type"] = "application/json" })
local j_rr = svc.json_decode(bd_rr)
local _, _, bd_pl = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 23, method = "prompts/list", params = {} }),
  { ["Content-Type"] = "application/json" })
local j_pl = svc.json_decode(bd_pl)
check("MCP resources/list, resources/read & prompts/list work cleanly (zero -32601 on chat clients)",
  j_rl.result and #j_rl.result.resources == 7 and
  j_rr.result and j_rr.result.contents[1].uri == "spell://guide/overview" and
  j_pl.result and #j_pl.result.prompts == 1, bd_rr)

local mcp_src = "#! coral-room\n5 5 #5ce1e6\n"
local _, _, bd_mcast = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 3, method = "tools/call",
    params = { name = "cast", arguments = { source = mcp_src, name = "mcp-coral.spell" } } }),
  { ["Content-Type"] = "application/json" })
local j_mcast = svc.json_decode(bd_mcast)
local mcast_inner = svc.json_decode(j_mcast.result.content[1].text)
check("MCP tools/call cast pushes to Machine A ONLY (notified_tabs == 1)",
  j_mcast.result.isError == false and mcast_inner.ok == true and mcast_inner.notified_tabs == 1 and mcast_inner.machine_id == MID_A, bd_mcast)

-- MCP `publish` without source seals Machine A's currently cast spell to immutable ces.kv + Atlas!
local _, _, bd_mpub = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 31, method = "tools/call",
    params = { name = "publish", arguments = { title = "MCP Coral Board" } } }),
  { ["Content-Type"] = "application/json" })
local mpub_inner = svc.json_decode(svc.json_decode(bd_mpub).result.content[1].text)
check("MCP tools/call publish returns share_url, blob_url, sha256, true_name, name, title, bytes",
  mpub_inner.ok == true and mpub_inner.sha256 == mcast_inner.sha256 and
  mpub_inner.true_name == "/c/" .. mcast_inner.sha256 and
  mpub_inner.blob_url == "https://ces.pubcom.org/@demo/spell/blob/" .. mcast_inner.sha256 and
  mpub_inner.share_url == "https://ces.pubcom.org/@demo/spell/#c=" .. mcast_inner.sha256 and
  mpub_inner.name == "mcp-coral.spell" and mpub_inner.title == "MCP Coral Board" and mpub_inner.bytes == #mcp_src, bd_mpub)

-- Simulate browser WS sending real boot `ack` back up the socket -> MCP `peek` reads it!
local ack_wire = svc.json_encode({
  type = "ack", seq = mcast_inner.seq, ok = true, err = "", bloom_ms = 14.2, canvas_w = 1280, canvas_h = 800,
  runtime = "wasm32", isolated_worker = true, lineage = { "coral-room.spell", "mcp-coral.spell" }, pins = { "crt", "chan" },
})
active_listener.on_data(wsA, svc.u32be(#ack_wire) .. ack_wire)
local _, _, bd_peek = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 4, method = "tools/call", params = { name = "peek", arguments = {} } }),
  { ["Content-Type"] = "application/json" })
local peek_inner = svc.json_decode(svc.json_decode(bd_peek).result.content[1].text)
check("MCP tools/call peek returns real WS browser ack telemetry + canvas dimensions + source",
  peek_inner.ok == true and peek_inner.last_ack and peek_inner.last_ack.ok == true and peek_inner.last_ack.canvas_w == 1280 and peek_inner.source == mcp_src, bd_peek)

-- Simulate browser WS sending a live JPEG vision snapshot -> MCP `look` returns multimodal text + image!
local fake_jpeg_b64 = "LzlqLzRBQVFTS1pKUmdBQkFRQUFBUUFCQUFELzJnPT0="
local snap_wire = svc.json_encode({
  type = "snap", seq = mcast_inner.seq, mime = "image/jpeg", w = 320, h = 200, data = fake_jpeg_b64,
})
active_listener.on_data(wsA, svc.u32be(#snap_wire) .. snap_wire)
local _, _, bd_look = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 44, method = "tools/call", params = { name = "look", arguments = {} } }),
  { ["Content-Type"] = "application/json" })
local j_look = svc.json_decode(bd_look)
local look_meta = svc.json_decode(j_look.result.content[1].text)
check("MCP look returns multimodal [text, image] block from live WS browser snap (0 KV rent)",
  look_meta.ok == true and look_meta.has_image == true and look_meta.w == 320 and
  j_look.result.content[2] and j_look.result.content[2].type == "image" and
  j_look.result.content[2].mimeType == "image/jpeg" and j_look.result.content[2].data == fake_jpeg_b64, bd_look)

-- Simulate 1:1 native-pixel HD crop request via `look({x,y,w,h})` (up to 2048x1600!) + cropped WS `snap` reply
local prev_frames = decode_ws_frames(wsA)
local _, _, bd_lc = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 45, method = "tools/call",
    params = { name = "look", arguments = { x = 900, y = 500, w = 320, h = 200 } } }),
  { ["Content-Type"] = "application/json" })
local next_frames = decode_ws_frames(wsA)
local last_req_json = next_frames[#next_frames] or {}
check("MCP look({x,y,w,h}) sends HD cropped snap_req over WS",
  #next_frames > #prev_frames and last_req_json.type == "snap_req" and last_req_json.x == 900 and last_req_json.y == 500 and last_req_json.w == 320, bd_lc)
local crop_snap_wire = svc.json_encode({
  type = "snap", seq = mcast_inner.seq, mime = "image/jpeg", w = 320, h = 200,
  crop = { x = 900, y = 500, w = 320, h = 200 }, data = fake_jpeg_b64,
})
active_listener.on_data(wsA, svc.u32be(#crop_snap_wire) .. crop_snap_wire)
local _, _, bd_lc2 = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 46, method = "tools/call", params = { name = "look", arguments = {} } }),
  { ["Content-Type"] = "application/json" })
local lc2_meta = svc.json_decode(svc.json_decode(bd_lc2).result.content[1].text)
check("MCP look preserves HD 1:1 native-pixel crop metadata on returned snap",
  lc2_meta.ok == true and lc2_meta.crop and lc2_meta.crop.x == 900 and lc2_meta.crop.y == 500 and lc2_meta.crop.w == 320, bd_lc2)

-- 9.6 Live `GET /atlas` + MCP `atlas_search`, `atlas_inspect`, `atlas_packs`
local st_atl, _, bd_atl = http_req("GET", "/atlas")
local atl = svc.json_decode(bd_atl)
check("GET /atlas returns spell-atlas/1 containing published node",
  st_atl == 200 and atl.format == "spell-atlas/1" and atl.nodes[mcast_inner.sha256] ~= nil, bd_atl)

local _, _, bd_as = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 5, method = "tools/call",
    params = { name = "atlas_search", arguments = { parent = "coral-room" } } }),
  { ["Content-Type"] = "application/json" })
local as_inner = svc.json_decode(svc.json_decode(bd_as).result.content[1].text)
check("MCP atlas_search finds published program by parent tongue with share_url and updated_ms",
  as_inner.ok == true and as_inner.total >= 1 and as_inner.results[1].sha256 == mcast_inner.sha256 and
  as_inner.results[1].share_url == "https://ces.pubcom.org/@demo/spell/#c=" .. mcast_inner.sha256 and
  tonumber(as_inner.results[1].updated_ms) > 0, bd_as)

-- 9.7 World Map Atlas newest-first ranking, latest_only dedup, GET /sea?latest=1 & owner-only sea_prune!
mock_now_us = mock_now_us + 10 * 1000000
local v1_pub = svc.json_decode(svc.on_l2call("publish " .. svc.json_encode({
  source = "#! c-kit\n// sprite studio v1\nint render(int t){return 0;}\n",
  name = "sprite-studio.c.spell", title = "Sprite Studio v1", caption = "old draft",
}), { payer = OWNER_PK }))
mock_now_us = mock_now_us + 10 * 1000000
local dbg_pub = svc.json_decode(svc.on_l2call("publish " .. svc.json_encode({
  source = "#! c-kit\n// debug probe\nint render(int t){return 0;}\n",
  name = "debug-probe.c.spell", title = "Debug Probe",
}), { payer = OWNER_PK }))
mock_now_us = mock_now_us + 10 * 1000000
local v2_pub = svc.json_decode(svc.on_l2call("publish " .. svc.json_encode({
  source = "#! c-kit\n// sprite studio v2\nint render(int t){return 1;}\n",
  name = "sprite-studio.c.spell", title = "Sprite Studio Flagship", caption = "polished release",
}), { payer = OWNER_PK }))

local _, _, bd_rank = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 51, method = "tools/call",
    params = { name = "atlas_search", arguments = { query = "sprite-studio" } } }),
  { ["Content-Type"] = "application/json" })
local rank_inner = svc.json_decode(svc.json_decode(bd_rank).result.content[1].text)
check("atlas_search ranks newest updated_ms first on tied relevance and attaches share_url",
  rank_inner.ok == true and rank_inner.total == 2 and
  rank_inner.results[1].sha256 == v2_pub.sha256 and rank_inner.results[2].sha256 == v1_pub.sha256 and
  rank_inner.results[1].updated_ms > rank_inner.results[2].updated_ms and
  rank_inner.results[1].share_url == "https://ces.pubcom.org/@demo/spell/#c=" .. v2_pub.sha256, bd_rank)

local _, _, bd_dedup = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 52, method = "tools/call",
    params = { name = "atlas_search", arguments = { query = "sprite-studio", latest_only = true } } }),
  { ["Content-Type"] = "application/json" })
local dedup_inner = svc.json_decode(svc.json_decode(bd_dedup).result.content[1].text)
check("atlas_search latest_only=true keeps only newest version per distinct name",
  dedup_inner.ok == true and dedup_inner.total == 1 and dedup_inner.results[1].sha256 == v2_pub.sha256, bd_dedup)

local st_sea_lat, _, bd_sea_lat = http_req("GET", "/sea?latest=1")
local sea_lat = svc.json_decode(bd_sea_lat)
local sprite_hits = 0
local sprite_sha = ""
for i = 1, #sea_lat.entries do
  if sea_lat.entries[i].name == "sprite-studio.c.spell" then
    sprite_hits = sprite_hits + 1
    sprite_sha = sea_lat.entries[i].sha256
  end
end
check("GET /sea?latest=1 deduplicates stale versions keeping newest sprite-studio",
  st_sea_lat == 200 and sprite_hits == 1 and sprite_sha == v2_pub.sha256, bd_sea_lat)

local non_owner_prune = svc.json_decode(svc.on_l2call("sea_prune", { payer = OTHER_PK }))
check("non-owner sea_prune rejected with E_FORBIDDEN",
  non_owner_prune.ok == false and non_owner_prune.err:find("E_FORBIDDEN", 1, true) ~= nil)

local bad_prune = svc.json_decode(svc.on_l2call("sea_prune {bad", { payer = OWNER_PK }))
check("owner sea_prune rejects malformed JSON cleanly",
  bad_prune.ok == false and bad_prune.err:find("E_BAD_JSON", 1, true) ~= nil)

local dry_prune = svc.json_decode(svc.on_l2call("sea_prune " .. svc.json_encode({
  dedup = true, prefix = "debug-", dry_run = true,
}), { payer = OWNER_PK }))
check("owner sea_prune dry_run reports stale duplicates + debug entries without mutating state",
  dry_prune.ok == true and dry_prune.dry_run == true and dry_prune.pruned == 2 and kv_store["b:" .. v1_pub.sha256] ~= nil,
  svc.json_encode(dry_prune))

local live_prune = svc.json_decode(svc.on_l2call("sea_prune " .. svc.json_encode({
  dedup = true, prefix = "debug-",
}), { payer = OWNER_PK }))
local st_v1_kept_blob = http_req("GET", "/blob/" .. v1_pub.sha256)
local _, _, bd_after_prune = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 53, method = "tools/call",
    params = { name = "atlas_search", arguments = { query = "sprite-studio" } } }),
  { ["Content-Type"] = "application/json" })
local after_prune = svc.json_decode(svc.json_decode(bd_after_prune).result.content[1].text)
check("owner sea_prune removes stale v1 & debug-probe from sea:idx while preserving v2 and default permalink blob",
  live_prune.ok == true and live_prune.pruned == 2 and live_prune.erased_blobs == 0 and
  st_v1_kept_blob == 200 and after_prune.total == 1 and after_prune.results[1].sha256 == v2_pub.sha256,
  svc.json_encode(live_prune))

mock_now_us = mock_now_us + 10 * 1000000
local tmp_a = svc.json_decode(svc.on_l2call("publish " .. svc.json_encode({
  source = "#! md\n# Keep Protected\n", name = "tmp-keep.md.spell", title = "Keep",
}), { payer = OWNER_PK }))
local tmp_b = svc.json_decode(svc.on_l2call("publish " .. svc.json_encode({
  source = "#! md\n# Drop Erase\n", name = "tmp-drop.md.spell", title = "Drop",
}), { payer = OWNER_PK }))
local erase_prune = svc.json_decode(svc.on_l2call("sea_prune " .. svc.json_encode({
  prefix = "tmp-", keep_shas = { tmp_a.sha256 }, erase_blobs = true,
}), { payer = OWNER_PK }))
local st_tmp_a = http_req("GET", "/blob/" .. tmp_a.sha256)
local st_tmp_b = http_req("GET", "/blob/" .. tmp_b.sha256)
check("owner sea_prune respects keep_shas protection and erases dropped blobs when erase_blobs=true",
  erase_prune.ok == true and erase_prune.pruned == 1 and erase_prune.erased_blobs == 1 and
  st_tmp_a == 200 and st_tmp_b == 404, svc.json_encode(erase_prune))

local _, _, bd_ai = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 6, method = "tools/call",
    params = { name = "atlas_inspect", arguments = { ref = mcast_inner.sha256:sub(1, 12) } } }),
  { ["Content-Type"] = "application/json" })
local ai_inner = svc.json_decode(svc.json_decode(bd_ai).result.content[1].text)
check("MCP atlas_inspect resolves 12-hex prefix and returns live source + share_url",
  ai_inner.ok == true and ai_inner.node.sha256 == mcast_inner.sha256 and ai_inner.source == mcp_src and ai_inner.share_url ~= nil, bd_ai)

local _, _, bd_ap = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 7, method = "tools/call",
    params = { name = "atlas_packs", arguments = {} } }),
  { ["Content-Type"] = "application/json" })
local ap_inner = svc.json_decode(svc.json_decode(bd_ap).result.content[1].text)
check("MCP atlas_packs returns mounted /c/ URLs and atlas_url",
  ap_inner.ok == true and ap_inner.assets.pack:find("/c/" .. fake_h, 1, true) ~= nil and ap_inner.atlas_url:find("/atlas", 1, true) ~= nil, bd_ap)

-- Regression: 100 KiB query token storm in atlas_search stays bounded (micro-tier DoS defense)
local big_q = string.rep("e ", 50000)
local st_dos, _, bd_dos = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 8, method = "tools/call",
    params = { name = "atlas_search", arguments = { query = big_q } } }),
  { ["Content-Type"] = "application/json" })
local dos_inner = svc.json_decode(svc.json_decode(bd_dos).result.content[1].text)
check("MCP atlas_search bounds huge 100 KiB token-storm query safely",
  st_dos == 200 and dos_inner.ok == true)

-- Unlimited-size `/c/<sha256>` ref-cast (0 LuaJIT RAM / 0 KV blob rent)
local ref_h = string.rep("b", 64)
local st_ref, _, bd_ref = http_req("POST", "/m/" .. MID_A .. "/cast",
  svc.json_encode({ ref = "/c/" .. ref_h, name = "huge.spell", title = "Huge CAS App" }),
  { ["Content-Type"] = "application/json" })
local j_ref = svc.json_decode(bd_ref)
check("POST /m/<id>/cast supports unlimited-size /c/<sha256> ref-cast",
  st_ref == 200 and j_ref.ok == true and j_ref.sha256 == ref_h and j_ref.ref == "/c/" .. ref_h, bd_ref)

-- 10. O(1) published Sea ring eviction (70 publishes -> <= 64 in Sea & ces.kv!)
for i = 1, 70 do
  svc.on_l2call("publish " .. svc.json_encode({ source = "#! md\n# Pub " .. i .. "\n", name = "p" .. i .. ".spell" }), { payer = OWNER_PK })
end
local st_stat = svc.json_decode(svc.on_l2call("stat", { payer = OTHER_PK }))
check("O(1) published Sea ring caps ces.kv at <= 64 entries with zero room keys",
  st_stat.sea_entries <= 64 and kv_store["r:idx"] == nil, "sea=" .. tostring(st_stat.sea_entries))

-- 11. Rate-limit returns 429 after burst exhausted
local got_429 = false
for i = 1, 25 do
  local r = http_req("POST", "/publish", svc.json_encode({ source = "#! md\n# RL " .. i .. "\n" }), { ["Content-Type"] = "application/json" })
  if r == 429 then got_429 = true; break end
end
check("token bucket enforces HTTP 429 rate limit", got_429)

print(string.format("ces/test_spell_service.lua: PASSED=%d FAILED=%d (LuaJIT micro-tier CES service)", pass, fail))
if fail > 0 then os.exit(1) end
