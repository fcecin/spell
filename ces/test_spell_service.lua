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

-- Mock CES environment (with real coroutine-backed `ces.chan()` + deposit/sleep counters!)
local kv_store = {}
local kv_fail_mode = false
local kv_put_calls = 0
local kv_dep_total = 0
local sleep_calls = 0
local mock_now_us = 1700000000 * 1000000
local OWNER_PK = string.rep("\xaa", 32)
local OTHER_PK = string.rep("\xbb", 32)
local PROG_PK  = string.rep("\x12", 32)
local active_listener = nil

local function make_mock_chan()
  local ch = { queue = {}, closed = false, waiter = nil }
  function ch:send(v)
    if self.closed then return false end
    if self.waiter then
      local co = self.waiter
      self.waiter = nil
      local ok, err = coroutine.resume(co, v)
      if not ok then error(err) end
      return true
    end
    self.queue[#self.queue + 1] = v
    return true
  end
  function ch:recv(timeout_ms)
    if #self.queue > 0 then
      return table.remove(self.queue, 1)
    end
    if self.closed then return nil, "closed" end
    local co = coroutine.running()
    if not co then return nil, "timeout" end
    self.waiter = co
    local val, err = coroutine.yield(self, timeout_ms)
    self.waiter = nil
    return val, err
  end
  function ch:close()
    if self.closed then return end
    self.closed = true
    if self.waiter then
      local co = self.waiter
      self.waiter = nil
      local ok, err = coroutine.resume(co, nil, "closed")
      if not ok then error(err) end
    end
  end
  return ch
end

_G.ces = {
  now = function() return mock_now_us end,
  sha256 = sha256_raw,
  owner_pubkey = function() return OWNER_PK end,
  program_pubkey = function() return PROG_PK end,
  every = function() return 1 end,
  sleep = function() sleep_calls = sleep_calls + 1 end,
  chan = make_mock_chan,
  run = function() end,
  conn = {
    set_listener = function(l) active_listener = l end,
  },
  kv = {
    get = function(_, k) return kv_store[k] end,
    put = function(_, k, v, dep)
      if kv_fail_mode then return nil, "INSUFFICIENT_BALANCE" end
      kv_put_calls = kv_put_calls + 1
      kv_dep_total = kv_dep_total + (tonumber(dep) or 0)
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
check("GET /agent.json advertises machine_mcp_template, publish_url, machine_ws, sea_url, and peers_url with prefix",
  st_ag == 200 and ag.machine_mcp_template == "https://ces.pubcom.org/@demo/spell/m/<machine-id>/mcp" and ag.publish_url == "https://ces.pubcom.org/@demo/spell/publish" and ag.peers_url == "https://ces.pubcom.org/@demo/spell/peers" and ag.machine_ws:find("wss://ces.pubcom.org/@demo/spell/ws?m=", 1, true) ~= nil,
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
check("MCP tools/list exposes 14 tools (read_guide..atlas_packs, machine_state, machine_drive, discover_peers)",
  j_list.result and #j_list.result.tools == 14 and
  j_list.result.tools[1].name == "read_guide" and
  j_list.result.tools[3].name == "publish" and
  j_list.result.tools[4].name == "look" and
  j_list.result.tools[12].name == "machine_state" and
  j_list.result.tools[13].name == "machine_drive" and
  j_list.result.tools[14].name == "discover_peers", bd_list)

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
check("GET /atlas returns spell-atlas/1 containing published node and peers_url",
  st_atl == 200 and atl.format == "spell-atlas/1" and atl.peers_url == "https://ces.pubcom.org/@demo/spell/peers" and atl.nodes[mcast_inner.sha256] ~= nil, bd_atl)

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

-- 10. O(1) published Sea ring eviction (70 unpinned publishes -> <= 64 in Sea & ces.kv!)
for i = 1, 70 do
  svc.on_l2call("publish " .. svc.json_encode({ source = "#! md\n# Pub " .. i .. "\n", name = "p" .. i .. ".spell", pinned = false }), { payer = OWNER_PK })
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

-- 12. Part 1 Security & Abuse Hardening (8 MiB / 50 ms LuaJIT)
;(function()
-- 12a. json_decode hard node cap (> 2048 -> "json too complex")
local ok_2000, err_2000 = svc.json_decode("[" .. string.rep("1,", 1999) .. "1]")
local bad_2050, err_2050 = svc.json_decode("[" .. string.rep("1,", 2049) .. "1]")
check("json_decode enforces hard 2048-node cap (allows 2000, rejects 2050 with 'json too complex')",
  type(ok_2000) == "table" and #ok_2000 == 2000 and bad_2050 == nil and err_2050 == "json too complex",
  tostring(err_2050))

-- 12b. json_esc_str contiguous substring round-trip (quotes, backslashes, tabs, newlines, control chars)
local tr_str = 'hello "world" \\ path\tline1\nline2\r\x01clean-tail'
local tr_dec = svc.json_decode(svc.json_encode({ s = tr_str }))
check("json_esc_str contiguous-slice encoder round-trips cleanly",
  type(tr_dec) == "table" and tr_dec.s == tr_str)

-- 12c. validate_spell rejects non-whitespace C0 control bytes anywhere in spell body (allows \t \n \r)
local ok_ws = svc.validate_spell("#! md\n\t# OK\r\nline\n")
local bad_c0, err_c0 = svc.validate_spell("#! md\n# Line1\nbody\x07bell\n")
local bad_esc, err_esc = svc.validate_spell("#! md\n# Line1\n\x1b[31mred\n")
check("validate_spell rejects C0 control bytes in spell body while permitting \\t/\\n/\\r",
  ok_ws == true and bad_c0 == nil and err_c0:find("E_BAD_HEADER", 1, true) ~= nil and bad_esc == nil and err_esc ~= nil,
  tostring(err_c0))

-- 12d. stage_put total byte cap (MAX_STAGE_BYTES = 1 MiB) evicts oldest entries
local big_chunk = string.rep("x", 200000)
for i = 1, 6 do
  local sh = string.format("%064x", i)
  svc.stage_put(sh, big_chunk)
end
local oldest_sh = string.format("%064x", 1)
local newest_sh = string.format("%064x", 6)
check("stage_put enforces MAX_STAGE_BYTES <= 1 MiB by evicting oldest entries",
  svc.state.stage_bytes <= 1024 * 1024 and svc.state.stage[oldest_sh] == nil and svc.state.stage[newest_sh] == big_chunk,
  "stage_bytes=" .. tostring(svc.state.stage_bytes))

-- 12e. write_http_resp caps tx_backpressure retries (<= 25 retries = 250ms) and closes stalled conn
local bp_conn = { id = 999999, closed = false, writes = 0 }
function bp_conn:write(_) self.writes = self.writes + 1; return nil, "tx_backpressure" end
function bp_conn:close() self.closed = true end
sleep_calls = 0
local bp_ok = svc.write_http_resp(bp_conn, { status = 200, headers = {}, body = "hello" }, false)
check("write_http_resp caps tx_backpressure retries <= 25 (250ms), aborts, and closes conn",
  bp_ok == false and sleep_calls == 25 and bp_conn.closed == true,
  "sleeps=" .. tostring(sleep_calls) .. " closed=" .. tostring(bp_conn.closed))
end)()

;(function()
-- 12f. perform_cast omits ws_msg.source when json_encode(ws_msg) > MAX_WS_FRAME (peer stays open!)
mock_now_us = mock_now_us + 120 * 1000000
local quote_src = "#! md\n" .. string.rep('"', 12200)
local big_extras = {}
for i = 1, 8 do
  big_extras[string.rep("k" .. i, 600)] = "#! md\n# ex " .. i .. "\n"
end
local frames_before_omit = #decode_ws_frames(wsA)
local st_om, _, bd_om = http_req("POST", "/m/" .. MID_A .. "/cast",
  svc.json_encode({ source = quote_src, name = "quotes.md.spell", extra_spells = big_extras }),
  { ["Content-Type"] = "application/json" })
local frames_after_omit = decode_ws_frames(wsA)
local omit_frame = frames_after_omit[#frames_after_omit]
check("perform_cast omits ws_msg.source when encoded WS frame > 32 KiB and keeps peer alive",
  st_om == 200 and not wsA.closed and #frames_after_omit > frames_before_omit and
  omit_frame and omit_frame.type == "cast" and omit_frame.source == nil,
  "status=" .. st_om .. " closed=" .. tostring(wsA.closed))

-- 12g. /atlas serialized JSON cache hits on repeat GET and invalidates on publish / purge / sea_prune
local hits_0 = svc.state.stats.atlas_cache_hits
local st_c1, _, bd_c1 = http_req("GET", "/atlas")
local hits_1 = svc.state.stats.atlas_cache_hits
local st_c2, _, bd_c2 = http_req("GET", "/atlas")
local hits_2 = svc.state.stats.atlas_cache_hits
mock_now_us = mock_now_us + 1000000
local pub_c = svc.json_decode(svc.on_l2call("publish " .. svc.json_encode({
  source = "#! md\n# Cache Bust Test\n", name = "cache-bust.md.spell", title = "Cache Bust",
}), { payer = OWNER_PK }))
local st_c3, _, bd_c3 = http_req("GET", "/atlas")
local hits_3 = svc.state.stats.atlas_cache_hits
local atl_c3 = svc.json_decode(bd_c3)
svc.on_l2call("purge " .. pub_c.sha256, { payer = OWNER_PK })
local st_c4, _, bd_c4 = http_req("GET", "/atlas")
local atl_c4 = svc.json_decode(bd_c4)
check("/atlas cache serves repeat GETs in O(1) and invalidates on publish & purge",
  st_c1 == 200 and st_c2 == 200 and bd_c1 == bd_c2 and
  hits_1 == hits_0 and hits_2 == hits_1 + 1 and hits_3 == hits_2 and
  st_c3 == 200 and atl_c3.nodes[pub_c.sha256] ~= nil and
  st_c4 == 200 and atl_c4.nodes[pub_c.sha256] == nil,
  "hits=" .. hits_0 .. "," .. hits_1 .. "," .. hits_2 .. "," .. hits_3)

-- 12h. Decoupled cast vs publish rate limits, validate-before-consume, duplicate sha zero-charge, daily KV breaker
mock_now_us = mock_now_us + 300 * 1000000
-- Send 30 invalid publish requests -> must NOT consume any publish tokens!
for i = 1, 30 do
  local r_bad = http_req("POST", "/publish", svc.json_encode({ source = "invalid no shebang " .. i }), { ["Content-Type"] = "application/json" })
  assert(r_bad == 400)
end
local pub_dup_src = "#! md\n# Idempotent Dup Test\n"
local st_p1, _, bd_p1 = http_req("POST", "/publish", svc.json_encode({ source = pub_dup_src, name = "dup.md.spell" }), { ["Content-Type"] = "application/json" })
local pj_1 = svc.json_decode(bd_p1)
check("validate-before-consume: 30 invalid publishes consume 0 tokens (valid publish succeeds)", st_p1 == 200 and pj_1.ok == true, bd_p1)

-- Exhaust publish bucket completely, then verify:
-- (1) duplicate sha publish STILL returns 200 with 0 kv:put calls & 0 deposit!
-- (2) ephemeral RAM cast STILL returns 200 (decoupled from publish bucket)!
for i = 1, 20 do
  http_req("POST", "/publish", svc.json_encode({ source = "#! md\n# DrainPub " .. i .. "\n" }), { ["Content-Type"] = "application/json" })
end
local st_pub_empty = http_req("POST", "/publish", svc.json_encode({ source = "#! md\n# NewAfterDrain\n" }), { ["Content-Type"] = "application/json" })
local puts_before_dup, dep_before_dup = kv_put_calls, kv_dep_total
local st_dup_ok, _, bd_dup_ok = http_req("POST", "/publish", svc.json_encode({ source = pub_dup_src, name = "dup.md.spell" }), { ["Content-Type"] = "application/json" })
local dup_j = svc.json_decode(bd_dup_ok)
local st_cast_ok = http_req("POST", "/m/" .. MID_A .. "/cast", svc.json_encode({ source = "#! md\n# Cast While Pub Drained\n" }), { ["Content-Type"] = "application/json" })
check("decoupled cast/publish buckets + duplicate sha charges 0 KV writes/deposits/tokens",
  st_pub_empty == 429 and st_dup_ok == 200 and dup_j.duplicate == true and
  kv_put_calls == puts_before_dup and kv_dep_total == dep_before_dup and st_cast_ok == 200,
  "pub_empty=" .. st_pub_empty .. " dup=" .. st_dup_ok .. " cast=" .. st_cast_ok)

-- Daily KV deposit circuit breaker (`MAX_DAILY_KV_DEPOSITS = 256`)
mock_now_us = mock_now_us + 300 * 1000000
svc.state.kv_dep_count = 256
local st_daily_429, _, bd_daily = http_req("POST", "/publish", svc.json_encode({ source = "#! md\n# Over Daily Breaker\n" }), { ["Content-Type"] = "application/json" })
local st_daily_dup = http_req("POST", "/publish", svc.json_encode({ source = pub_dup_src }), { ["Content-Type"] = "application/json" })
mock_now_us = mock_now_us + 86401 * 1000000
local st_next_day = http_req("POST", "/publish", svc.json_encode({ source = "#! md\n# Next Day OK\n" }), { ["Content-Type"] = "application/json" })
check("daily KV-deposit circuit breaker blocks new public publishes at 256, allows dups, resets next day",
  st_daily_429 == 429 and bd_daily:find("E_DAILY_LIMIT", 1, true) ~= nil and st_daily_dup == 200 and st_next_day == 200,
  "429=" .. st_daily_429 .. " dup=" .. st_daily_dup .. " next=" .. st_next_day)
end)()

;(function()
-- 12i. Multiplayer caps: MAX_TOPICS_PER_WS = 4 (LRU eviction), MAX_CHAN_MSG_BYTES = 2048, chan rate <= 20/s
mock_now_us = mock_now_us + 5 * 1000000
local MID_T1 = "111111111111111111111111"
local MID_T2 = "222222222222222222222222"
local wsT1 = open_ws("/ws?m=" .. MID_T1)
local wsT2 = open_ws("/ws?m=" .. MID_T2)
-- wsT1 joins t1, t2, t3, t4, then t5 -> t1 must be LRU-evicted from wsT1!
for i = 1, 5 do
  local jw = svc.json_encode({ type = "chan_join", topic = "lru-t" .. i })
  active_listener.on_data(wsT1, svc.u32be(#jw) .. jw)
end
-- wsT2 sends on lru-t1 (evicted from wsT1) and lru-t2 (still joined by wsT1)
local f_t1_before = #decode_ws_frames(wsT1)
local m_evicted = svc.json_encode({ type = "chan", topic = "lru-t1", msg = "should-not-arrive" })
local m_kept = svc.json_encode({ type = "chan", topic = "lru-t2", msg = "should-arrive" })
active_listener.on_data(wsT2, svc.u32be(#m_evicted) .. m_evicted)
active_listener.on_data(wsT2, svc.u32be(#m_kept) .. m_kept)
local f_t1_after = decode_ws_frames(wsT1)
check("MAX_TOPICS_PER_WS = 4 LRU-evicts oldest topic (lru-t1 dropped, lru-t2 delivered)",
  #f_t1_after == f_t1_before + 1 and f_t1_after[#f_t1_after].topic == "lru-t2" and f_t1_after[#f_t1_after].msg == "should-arrive",
  "delta=" .. tostring(#f_t1_after - f_t1_before))

-- MAX_CHAN_MSG_BYTES = 2048 drops 2049 B chan msg while relaying 2048 B chan msg
mock_now_us = mock_now_us + 2 * 1000000
local f_sz_before = #decode_ws_frames(wsT1)
local m_big = svc.json_encode({ type = "chan", topic = "lru-t2", msg = string.rep("z", 2049) })
local m_fit = svc.json_encode({ type = "chan", topic = "lru-t2", msg = string.rep("y", 2048) })
active_listener.on_data(wsT2, svc.u32be(#m_big) .. m_big)
active_listener.on_data(wsT2, svc.u32be(#m_fit) .. m_fit)
local f_sz_after = decode_ws_frames(wsT1)
check("MAX_CHAN_MSG_BYTES = 2048 drops 2049 B chan payload and delivers 2048 B payload",
  #f_sz_after == f_sz_before + 1 and #f_sz_after[#f_sz_after].msg == 2048,
  "delta=" .. tostring(#f_sz_after - f_sz_before))

-- Per-socket chan rate <= 20 msg/s
mock_now_us = mock_now_us + 2 * 1000000
local f_rl_before = #decode_ws_frames(wsT1)
for i = 1, 25 do
  local cm = svc.json_encode({ type = "chan", topic = "lru-t2", msg = "m" .. i })
  active_listener.on_data(wsT2, svc.u32be(#cm) .. cm)
end
local f_rl_after = #decode_ws_frames(wsT1)
check("per-socket chan rate caps at <= 20 msg/s (25 sent -> 20 delivered)",
  (f_rl_after - f_rl_before) == 20, "delivered=" .. tostring(f_rl_after - f_rl_before))

active_listener.on_close(wsT1)
active_listener.on_close(wsT2)
end)()

-- 13. Part 2: Single-call `look({x,y,w,h,refresh:true})` with coroutine `ces.chan()`, `seq == 0` blackout fix, & Web-of-Search!
;(function()
-- 13a. Async coroutine `look` with req_id + crop + seq == 0 (after sys_boot while mst.seq > 0!)
local function start_async_http(method, path, body, hdrs)
  local c = new_conn()
  local h = {
    method .. " " .. path .. " HTTP/1.1",
    "Host: ces.pubcom.org",
    "X-Forwarded-Proto: https",
    "X-Forwarded-Prefix: /@demo/spell",
  }
  if hdrs then for k, v in pairs(hdrs) do h[#h + 1] = k .. ": " .. v end end
  if body then h[#h + 1] = "Content-Length: " .. tostring(#body) end
  local wire = table.concat(h, "\r\n") .. "\r\n\r\n" .. (body or "")
  local co = coroutine.create(function()
    active_listener.on_open(c)
    active_listener.on_data(c, wire)
  end)
  local ok_r, err_r = coroutine.resume(co)
  assert(ok_r, tostring(err_r))
  return co, c
end

local prev_wsA_cnt = #decode_ws_frames(wsA)
local co_look, conn_look = start_async_http("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 701, method = "tools/call",
    params = { name = "look", arguments = { x = 100, y = 50, w = 320, h = 200, refresh = true } } }),
  { ["Content-Type"] = "application/json" })
check("single-call look parks on ces.chan() waiting for browser snap", coroutine.status(co_look) == "suspended")

local cur_wsA_frames = decode_ws_frames(wsA)
local req_f = cur_wsA_frames[#cur_wsA_frames]
check("single-call look sent snap_req with nonzero req_id + crop",
  #cur_wsA_frames > prev_wsA_cnt and req_f.type == "snap_req" and (tonumber(req_f.req_id) or 0) > 0 and req_f.x == 100 and req_f.y == 50)

-- Simulate browser sys_boot: ack with seq == 0 + snap with seq == 0 & echoed req_id!
local child_ack = svc.json_encode({
  type = "ack", seq = 0, ok = true, name = "child-boot.c.spell", title = "Child Boot",
  sha256 = mcast_inner.sha256, runtime = "wasm32", isolated_worker = true,
})
active_listener.on_data(wsA, svc.u32be(#child_ack) .. child_ack)

local fresh_b64 = "LzlqLzRBQVFTS1pKUmdBQkFRQUFBUUFCQUFELzJnPT1C"
local child_snap = svc.json_encode({
  type = "snap", seq = 0, req_id = req_f.req_id, mime = "image/jpeg", w = 320, h = 200,
  crop = { x = 100, y = 50, w = 320, h = 200 }, data = fresh_b64,
})
active_listener.on_data(wsA, svc.u32be(#child_snap) .. child_snap)
check("WS snap with seq == 0 + req_id wakes parked look coroutine immediately", coroutine.status(co_look) == "dead")

local look_raw = conn_look:output()
local look_body = look_raw:sub((look_raw:find("\r\n\r\n", 1, true) or 1) + 4)
local look_rpc = svc.json_decode(look_body)
local look_j = svc.json_decode(look_rpc.result.content[1].text)
check("single-call look returns fresh=true, crop_matched=true, seq=0 (no blackout!), and ack.name",
  look_j.ok == true and look_j.has_image == true and look_j.fresh == true and look_j.crop_matched == true and
  look_j.seq == 0 and look_j.current_name == "child-boot.c.spell" and
  look_rpc.result.content[2] and look_rpc.result.content[2].data == fresh_b64, look_body)

-- peek prefers mst.last_ack when mst.last_ack.seq == 0
local _, _, bd_pk0 = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 702, method = "tools/call", params = { name = "peek", arguments = {} } }),
  { ["Content-Type"] = "application/json" })
local pk0 = svc.json_decode(svc.json_decode(bd_pk0).result.content[1].text)
check("peek prefers mst.last_ack when mst.last_ack.seq == 0",
  pk0.ok == true and pk0.seq == 0 and pk0.active_name == "child-boot.c.spell" and pk0.name == "child-boot.c.spell", bd_pk0)

-- Last-tab ws.on_close wakes parked look waiter immediately!
local MID_WAKE = "333333333333333333333333"
local wsWake = open_ws("/ws?m=" .. MID_WAKE)
local co_cl, conn_cl = start_async_http("POST", "/m/" .. MID_WAKE .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 703, method = "tools/call", params = { name = "look", arguments = { refresh = true } } }),
  { ["Content-Type"] = "application/json" })
check("look on wsWake parks on ces.chan()", coroutine.status(co_cl) == "suspended")
active_listener.on_close(wsWake)
check("closing last tab wakes parked look waiter immediately", coroutine.status(co_cl) == "dead")
local cl_raw = conn_cl:output()
local cl_j = svc.json_decode(svc.json_decode(cl_raw:sub((cl_raw:find("\r\n\r\n", 1, true) or 1) + 4)).result.content[1].text)
check("woken look after last-tab close reports fresh=false, connected_tabs=0",
  cl_j.ok == true and cl_j.fresh == false and cl_j.connected_tabs == 0, cl_raw)
end)()

;(function()
-- 13b. Web-of-Search: neutral instructions, schema enums, empty peek pointers, list_tongues.frame, pack layer guide_topic, published pins!
check("initialize.instructions includes net_get/net_post/net_poll and neutral Web-of-Search pointers",
  j_init.result.instructions:find("net_get", 1, true) ~= nil and
  j_init.result.instructions:find("net_post", 1, true) ~= nil and
  j_init.result.instructions:find("net_poll", 1, true) ~= nil and
  j_init.result.instructions:find("Nothing is first class", 1, true) ~= nil, j_init.result.instructions)

local t_rg, t_pk, t_as, t_ms, t_md = j_list.result.tools[1], j_list.result.tools[5], j_list.result.tools[9], j_list.result.tools[12], j_list.result.tools[13]
check("tools/list includes JSON Schema enums on read_guide.topic, peek.detail, atlas_search, machine_state.op, machine_drive",
  type(t_rg.inputSchema.properties.topic.enum) == "table" and #t_rg.inputSchema.properties.topic.enum == 8 and
  type(t_pk.inputSchema.properties.detail.enum) == "table" and #t_pk.inputSchema.properties.detail.enum == 2 and
  type(t_as.inputSchema.properties.kind.enum) == "table" and #t_as.inputSchema.properties.kind.enum == 5 and
  type(t_as.inputSchema.properties.pin.enum) == "table" and #t_as.inputSchema.properties.pin.enum == 9 and
  type(t_ms.inputSchema.properties.op.enum) == "table" and #t_ms.inputSchema.properties.op.enum == 6 and
  t_md.inputSchema.properties.actions.maxItems == 32)

local _, _, bd_lt = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 704, method = "tools/call", params = { name = "list_tongues", arguments = {} } }),
  { ["Content-Type"] = "application/json" })
local lt_j = svc.json_decode(svc.json_decode(bd_lt).result.content[1].text)
local layer_set = {}
for i = 1, #lt_j.composable_layers do layer_set[lt_j.composable_layers[i]] = true end
check("list_tongues.composable_layers includes loom, prism, shard, frame, rio, wiretap, halftone, biti (AUD11-20)",
  layer_set["loom"] and layer_set["prism"] and layer_set["shard"] and layer_set["frame"] and layer_set["rio"] and layer_set["wiretap"] and layer_set["halftone"] and layer_set["biti"], bd_lt)

local st_slim, _, bd_slim = http_req("GET", "/sea?limit=2")
local slim_j = svc.json_decode(bd_slim)
check("GET /sea?limit=2 honors ?limit=N (1..64) while returning total count (AUD11-20)",
  st_slim == 200 and slim_j.ok == true and #slim_j.entries == 2 and slim_j.count >= 3, bd_slim)

local MID_EMPTY = "444444444444444444444444"
local _, _, bd_pke = http_req("POST", "/m/" .. MID_EMPTY .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 705, method = "tools/call", params = { name = "peek", arguments = {} } }),
  { ["Content-Type"] = "application/json" })
local pke = svc.json_decode(svc.json_decode(bd_pke).result.content[1].text)
check("peek on default/empty machine returns active_name, sea_url, atlas_url, hint",
  pke.ok == true and pke.empty == true and pke.active_name == "magic-home.spell" and
  pke.sea_url == "https://ces.pubcom.org/@demo/spell/sea" and
  pke.atlas_url == "https://ces.pubcom.org/@demo/spell/atlas" and
  type(pke.hint) == "string" and #pke.hint > 0, bd_pke)

-- Seed compact pack index with frame.spell + amber-crt.spell + md.spell to test layer search & classic guide_topic mapping
local frame_sha = string.rep("f", 64)
local amber_sha = string.rep("e", 64)
svc.set_pack_index({
  { h = frame_sha, n = "frame.spell", k = "layer", b = 2800, st = {}, p = {}, pins = { "cas", "surface" }, s = "Pure-canvas return frame layer" },
  { h = amber_sha, n = "amber-crt.spell", k = "layer", b = 900, st = {}, p = {}, pins = { "surface" }, s = "IBM P3 amber phosphor" },
})
local _, _, bd_lay = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 706, method = "tools/call", params = { name = "atlas_search", arguments = { kind = "layer" } } }),
  { ["Content-Type"] = "application/json" })
local lay_j = svc.json_decode(svc.json_decode(bd_lay).result.content[1].text)
check("atlas_search({ kind = 'layer' }) finds frame.spell",
  lay_j.ok == true and lay_j.total == 2 and (lay_j.results[1].names[1] == "frame.spell" or lay_j.results[2].names[1] == "frame.spell"), bd_lay)

local _, _, bd_fb_frame = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 707, method = "tools/call", params = { name = "fetch_blob", arguments = { sha256 = frame_sha } } }),
  { ["Content-Type"] = "application/json" })
local fb_frame = svc.json_decode(svc.json_decode(bd_fb_frame).result.content[1].text)
local _, _, bd_ai_frame = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 708, method = "tools/call", params = { name = "atlas_inspect", arguments = { ref = "frame" } } }),
  { ["Content-Type"] = "application/json" })
local ai_frame = svc.json_decode(svc.json_decode(bd_ai_frame).result.content[1].text)
check("fetch_blob and atlas_inspect map pack layer 'frame' to guide_topic='classic'",
  fb_frame.guide_topic == "classic" and ai_frame.guide_topic == "classic", bd_fb_frame .. " / " .. bd_ai_frame)

-- Publish program with chan_send/store_put/net_get -> atlas_search({ pin = "chan" | "store" | "net" }) finds it!
local pin_pub = svc.json_decode(svc.on_l2call("publish " .. svc.json_encode({
  source = "#! c-kit\nint render(int t){ chan_send(\"hi\"); store_put(\"k\",\"v\"); net_get(\"https://ces.pubcom.org/service/spell/sea\"); return 0; }\n",
  name = "pin-demo.c.spell", title = "Pin Demo",
}), { payer = OWNER_PK }))
local function has_pin_hit(pin_name)
  local _, _, bd_p = http_req("POST", "/m/" .. MID_A .. "/mcp",
    svc.json_encode({ jsonrpc = "2.0", id = 709, method = "tools/call", params = { name = "atlas_search", arguments = { pin = pin_name } } }),
    { ["Content-Type"] = "application/json" })
  local pj_p = svc.json_decode(svc.json_decode(bd_p).result.content[1].text)
  for i = 1, #pj_p.results do
    if pj_p.results[i].sha256 == pin_pub.sha256 then return true end
  end
  return false
end
check("atlas_search({ pin = 'chan' | 'store' | 'net' }) finds published program with inferred pins",
  has_pin_hit("chan") and has_pin_hit("store") and has_pin_hit("net"))
end)()

-- 13c. Bidirectional RAM-Only MCP <-> Browser RPC (`machine_state`, `machine_drive`, `peek({detail="casefile"})`, disconnect wakeup, 32 KiB cap)
;(function()
local function start_async_rpc(method, path, body, hdrs)
  local c = new_conn()
  local h = {
    method .. " " .. path .. " HTTP/1.1",
    "Host: ces.pubcom.org",
    "X-Forwarded-Proto: https",
    "X-Forwarded-Prefix: /@demo/spell",
  }
  if hdrs then for k, v in pairs(hdrs) do h[#h + 1] = k .. ": " .. v end end
  if body then h[#h + 1] = "Content-Length: " .. tostring(#body) end
  local wire = table.concat(h, "\r\n") .. "\r\n\r\n" .. (body or "")
  local co = coroutine.create(function()
    active_listener.on_open(c)
    active_listener.on_data(c, wire)
  end)
  local ok_r, err_r = coroutine.resume(co)
  assert(ok_r, tostring(err_r))
  return co, c
end

local function http_body_json(c)
  local raw = c:output()
  local body = raw:sub((raw:find("\r\n\r\n", 1, true) or 1) + 4)
  return svc.json_decode(body), body
end

-- (a) machine_state put/export/import over ces.chan() with ZERO ces.kv writes + read-only __id_pub guard
local kv_puts_before = kv_put_calls
local _, _, bd_ro = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 800, method = "tools/call",
    params = { name = "machine_state", arguments = { op = "put", key = "__id_pub", value = "spoof" } } }),
  { ["Content-Type"] = "application/json" })
local j_ro = svc.json_decode(bd_ro)
check("machine_state rejects put on read-only __id_pub with E_FORBIDDEN",
  j_ro.result.isError == true and j_ro.result.content[1].text:find("E_FORBIDDEN", 1, true) ~= nil, bd_ro)

local frames_before_st = #decode_ws_frames(wsA)
local co_st, conn_st = start_async_rpc("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 801, method = "tools/call",
    params = { name = "machine_state", arguments = { op = "put", key = "pet/alice", value = "pub:abcd" } } }),
  { ["Content-Type"] = "application/json" })
check("machine_state parks coroutine on ces.chan() awaiting browser rpc_res", coroutine.status(co_st) == "suspended")

local ws_st_frames = decode_ws_frames(wsA)
local st_req = ws_st_frames[#ws_st_frames]
check("machine_state emits rpc_req(op='state') with nonzero req_id and args",
  #ws_st_frames > frames_before_st and st_req.type == "rpc_req" and st_req.op == "state" and
  (tonumber(st_req.req_id) or 0) > 0 and st_req.args.op == "put" and st_req.args.key == "pet/alice")

local st_res_wire = svc.json_encode({
  type = "rpc_res", req_id = st_req.req_id, ok = true,
  data = { key = "pet/alice", bytes = 8, total_bytes = 17 },
})
active_listener.on_data(wsA, svc.u32be(#st_res_wire) .. st_res_wire)
check("rpc_res wakes parked machine_state coroutine immediately", coroutine.status(co_st) == "dead")
local st_rpc, st_raw = http_body_json(conn_st)
local st_inner = svc.json_decode(st_rpc.result.content[1].text)
check("machine_state returns ok + data with ZERO ces.kv rent",
  st_rpc.result.isError == false and st_inner.ok == true and st_inner.op == "put" and
  st_inner.data.key == "pet/alice" and kv_put_calls == kv_puts_before, st_raw)

-- (b) machine_drive validates <= 32 actions, executes over RPC, returns Case File + optional fresh image block!
local big_acts = {}
for i = 1, 33 do big_acts[i] = { type = "key", key = "a" } end
local _, _, bd_33 = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 802, method = "tools/call",
    params = { name = "machine_drive", arguments = { actions = big_acts } } }),
  { ["Content-Type"] = "application/json" })
local j_33 = svc.json_decode(bd_33)
check("machine_drive rejects > 32 actions with E_BAD_ARGS",
  j_33.result.isError == true and j_33.result.content[1].text:find("E_BAD_ARGS", 1, true) ~= nil, bd_33)

local co_drv, conn_drv = start_async_rpc("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 803, method = "tools/call",
    params = { name = "machine_drive", arguments = {
      actions = {
        { type = "key", key = "a", mods = 2 },
        { type = "paste", text = "olá" },
        { type = "mouse", action = "click", x = 120, y = 80, button = 1 },
      },
      include_casefile = true,
      include_image = true,
    } } }),
  { ["Content-Type"] = "application/json" })
check("machine_drive parks coroutine on ces.chan()", coroutine.status(co_drv) == "suspended")
local drv_frames = decode_ws_frames(wsA)
local drv_req = drv_frames[#drv_frames]
check("machine_drive sends rpc_req(op='drive') with sanitized actions",
  drv_req.type == "rpc_req" and drv_req.op == "drive" and #drv_req.args.actions == 3 and
  drv_req.args.actions[1].mods == 2 and drv_req.args.actions[2].type == "paste" and drv_req.args.actions[3].x == 120)

local fake_pub = string.rep("c", 64)
local drv_img = "LzlqLzRBQVFTS1pKUmdBQkFRQUFBUUFCQUFELzJnPT1E"
local drv_res_wire = svc.json_encode({
  type = "rpc_res", req_id = drv_req.req_id, ok = true,
  data = { executed = 3, image_captured = true },
  casefile = {
    active_name = "os.c.spell",
    active_sha256 = mcast_inner.sha256,
    lineage = { "c-kit.spell", "os.c.spell" },
    identity = { pub = fake_pub, handle = "id-cccc" },
    store_keys = { { key = "pet/alice", bytes = 8 } },
    last_err = "",
    lkg = { recovered_from = "" },
    viewport = { 1280, 772 },
    tabs = 99,
  },
  snap = { mime = "image/jpeg", w = 320, h = 200, data = drv_img },
})
active_listener.on_data(wsA, svc.u32be(#drv_res_wire) .. drv_res_wire)
check("machine_drive wakes immediately on rpc_res", coroutine.status(co_drv) == "dead")
local drv_rpc, drv_raw = http_body_json(conn_drv)
local drv_inner = svc.json_decode(drv_rpc.result.content[1].text)
check("machine_drive returns executed count, authoritative Case File (tabs=1), and attached JPEG image block",
  drv_rpc.result.isError == false and drv_inner.ok == true and drv_inner.executed == 3 and
  drv_inner.casefile.active_name == "os.c.spell" and drv_inner.casefile.identity.pub == fake_pub and
  drv_inner.casefile.tabs == 1 and drv_inner.has_image == true and
  drv_rpc.result.content[2] and drv_rpc.result.content[2].type == "image" and
  drv_rpc.result.content[2].data == drv_img, drv_raw)

-- (c) peek({ detail = "casefile" }) queries browser live and preserves empty JSON arrays [] cleanly!
local co_cf, conn_cf = start_async_rpc("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 804, method = "tools/call",
    params = { name = "peek", arguments = { detail = "casefile" } } }),
  { ["Content-Type"] = "application/json" })
check("peek({ detail = 'casefile' }) parks on ces.chan() when tab connected", coroutine.status(co_cf) == "suspended")
local cf_req = decode_ws_frames(wsA)[#decode_ws_frames(wsA)]
check("peek({ detail = 'casefile' }) sends rpc_req(op='casefile')",
  cf_req.type == "rpc_req" and cf_req.op == "casefile" and (tonumber(cf_req.req_id) or 0) > 0)

local cf_res_wire = svc.json_encode({
  type = "rpc_res", req_id = cf_req.req_id, ok = true,
  data = {
    active_name = "magic-home.spell",
    active_sha256 = mcast_inner.sha256,
    lineage = { _empty_array = true },
    identity = { pub = fake_pub, handle = "id-cccc" },
    store_keys = { _empty_array = true },
    last_err = "LKG recovered from crashed root deadbeef1234",
    lkg = { recovered_from = string.rep("d", 64) },
    viewport = { 640, 400 },
    tabs = 1,
  },
})
active_listener.on_data(wsA, svc.u32be(#cf_res_wire) .. cf_res_wire)
check("peek({ detail = 'casefile' }) wakes immediately on rpc_res", coroutine.status(co_cf) == "dead")
local cf_rpc, cf_raw = http_body_json(conn_cf)
local cf_text = cf_rpc.result.content[1].text
local cf_inner = svc.json_decode(cf_text)
check("peek({ detail = 'casefile' }) returns exact Case File fields with empty arrays encoded as []",
  cf_inner.ok == true and cf_inner.detail == "casefile" and cf_inner.live == true and
  cf_inner.identity.pub == fake_pub and cf_inner.identity.handle == "id-cccc" and
  cf_inner.lkg.recovered_from == string.rep("d", 64) and
  cf_inner.viewport[1] == 640 and cf_inner.viewport[2] == 400 and cf_inner.tabs == 1 and
  cf_text:find('"store_keys":[]', 1, true) ~= nil and cf_text:find('"lineage":[]', 1, true) ~= nil, cf_text)

-- (d) Last-tab disconnect wakes parked RPC waiter immediately!
local MID_RPC_DISC = "555555555555555555555555"
local wsRpcDisc = open_ws("/ws?m=" .. MID_RPC_DISC)
local co_rd, conn_rd = start_async_rpc("POST", "/m/" .. MID_RPC_DISC .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 805, method = "tools/call",
    params = { name = "machine_state", arguments = { op = "list" } } }),
  { ["Content-Type"] = "application/json" })
check("machine_state on wsRpcDisc parks on ces.chan()", coroutine.status(co_rd) == "suspended")
active_listener.on_close(wsRpcDisc)
check("last-tab disconnect wakes parked RPC waiter immediately", coroutine.status(co_rd) == "dead")
local rd_rpc, rd_raw = http_body_json(conn_rd)
check("woken machine_state after disconnect reports E_DISCONNECTED cleanly",
  rd_rpc.result.isError == true and rd_rpc.result.content[1].text:find("E_DISCONNECTED", 1, true) ~= nil, rd_raw)

-- (e) Oversized rpc_res (> 32 KiB MAX_WS_FRAME) closes abusing WS and wakes parked RPC waiter cleanly!
local MID_RPC_BIG = "666666666666666666666666"
local wsRpcBig = open_ws("/ws?m=" .. MID_RPC_BIG)
local co_rb, conn_rb = start_async_rpc("POST", "/m/" .. MID_RPC_BIG .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 806, method = "tools/call",
    params = { name = "machine_state", arguments = { op = "export" } } }),
  { ["Content-Type"] = "application/json" })
check("machine_state export parks on ces.chan()", coroutine.status(co_rb) == "suspended")
local big_rpc_frame = '{"type":"rpc_res","req_id":1,"ok":true,"data":"' .. string.rep("x", 34000) .. '"}'
active_listener.on_data(wsRpcBig, svc.u32be(#big_rpc_frame) .. big_rpc_frame)
check("oversized >32 KiB rpc_res closes WS and wakes parked RPC waiter immediately without OOM",
  wsRpcBig.closed == true and coroutine.status(co_rb) == "dead")
local rb_rpc = http_body_json(conn_rb)
check("parked RPC returns clean error after oversized rpc_res frame rejection",
  rb_rpc.result.isError == true and rb_rpc.result.content[1].text:find("E_DISCONNECTED", 1, true) ~= nil)
end)()

-- 14. MAX_MACHINES idle-LRU eviction (> 30s idle evicted for newcomer; active machines protected!)
;(function()
active_listener.on_close(wsA)
active_listener.on_close(wsB)
mock_now_us = mock_now_us + 5 * 1000000
local idle_ws = {}
-- Open machine 1 at t0
idle_ws[1] = open_ws("/ws?m=" .. string.format("a%023x", 1))
-- Advance 20s and open machines 2..64 (so at t0+35s, machine 1 is idle 35s > 30s while 2..64 are idle 15s <= 30s!)
mock_now_us = mock_now_us + 20 * 1000000
for i = 2, 64 do
  idle_ws[i] = open_ws("/ws?m=" .. string.format("a%023x", i))
end
mock_now_us = mock_now_us + 15 * 1000000
local newcomer_ok = open_ws("/ws?m=" .. string.format("a%023x", 65))
local nw_frames = decode_ws_frames(newcomer_ok)
-- Now all 64 (machines 2..65) are active within 15s -> machine 66 must be rejected with E_FUEL!
local newcomer_full = open_ws("/ws?m=" .. string.format("a%023x", 66))
local nf_frames = decode_ws_frames(newcomer_full)
check("MAX_MACHINES idle-LRU evicts oldest >30s idle machine for newcomer while protecting active machines",
  idle_ws[1].closed == true and not idle_ws[2].closed and
  nw_frames[1] and nw_frames[1].type == "welcome" and
  newcomer_full.closed == true and nf_frames[1] and nf_frames[1].type == "error",
  "evicted1=" .. tostring(idle_ws[1].closed) .. " nw=" .. tostring(nw_frames[1] and nw_frames[1].type) .. " full=" .. tostring(nf_frames[1] and nf_frames[1].type))
for i = 2, 64 do active_listener.on_close(idle_ws[i]) end
active_listener.on_close(newcomer_ok)
end)()

-- 15. Audit-11 Hardening Suite (AUD11-03, AUD11-10, AUD11-11, AUD11-12, AUD11-14, AUD11-17)
;(function()
-- 15a. AUD11-03 & AUD11-14: render_glass_shell emits default_pack_hash & pack_untrusted; GLASS_CSP drops wildcard wss:/127.0.0.1/localhost & sets frame-ancestors 'none'
local st_g, hd_g, bd_g = http_req("GET", "/")
check("AUD11-03: render_glass_shell emits pack_hash, default_pack_hash & pack_untrusted in __SPELL_PAYLOAD__",
  st_g == 200 and
  bd_g:find("default_pack_hash", 1, true) ~= nil and
  bd_g:find("pack_untrusted", 1, true) ~= nil and
  bd_g:find("pack_hash", 1, true) ~= nil)
check("AUD11-14: GLASS_CSP drops ws://127.0.0.1:*, ws://localhost:*, wildcard wss:, uses wss://<host>, and enforces frame-ancestors 'none' + X-Frame-Options: DENY",
  hd_g:find("frame-ancestors 'none'", 1, true) ~= nil and
  hd_g:find("X-Frame-Options: DENY", 1, true) ~= nil and
  hd_g:find("wss://ces.pubcom.org", 1, true) ~= nil and
  hd_g:find("ws://127.0.0.1:*", 1, true) == nil and
  hd_g:find("ws://localhost:*", 1, true) == nil and
  hd_g:find(" wss: ", 1, true) == nil and
  bd_g:find("ws://127.0.0.1:*", 1, true) == nil and
  bd_g:find("ws://localhost:*", 1, true) == nil and
  bd_g:find(" wss: ", 1, true) == nil, hd_g)

-- 15b. AUD11-12: Host / X-Forwarded-Host sanitization across /, /agent.json, /sea, /atlas, and atlas_http_cache
check("AUD11-12 / AUD11-R4: sanitize_host pins canonical host/loopback and rejects arbitrary domains, bad chars, and multi-colon ports",
  svc.sanitize_host("ces.pubcom.org") == "ces.pubcom.org" and
  svc.sanitize_host("127.0.0.1:8080") == "127.0.0.1:8080" and
  svc.sanitize_host("localhost:4319") == "localhost:4319" and
  svc.sanitize_host("evil.attacker.com") == "ces.pubcom.org" and
  svc.sanitize_host("foo:bar:baz") == "ces.pubcom.org" and
  svc.sanitize_host("ces.pubcom.org:99999") == "ces.pubcom.org" and
  svc.sanitize_host("evil.com/pwn") == "ces.pubcom.org" and
  svc.sanitize_host("evil.com?x=1") == "ces.pubcom.org" and
  svc.sanitize_host("evil.com#frag") == "ces.pubcom.org" and
  svc.sanitize_host("user@evil.com") == "ces.pubcom.org" and
  svc.sanitize_host("evil.com bad") == "ces.pubcom.org" and
  svc.sanitize_host("evil..com") == "ces.pubcom.org" and
  svc.sanitize_host("<script>") == "ces.pubcom.org" and
  svc.sanitize_host("") == "ces.pubcom.org")

local _, _, bd_bad_ag = http_req("GET", "/agent.json", nil, { ["X-Forwarded-Host"] = "evil.com/inject?x=1" })
local bad_ag = svc.json_decode(bd_bad_ag)
local _, _, bd_bad_atl = http_req("GET", "/atlas", nil, { ["X-Forwarded-Host"] = "evil.com@pwn" })
check("AUD11-12: malicious X-Forwarded-Host sanitized to ces.pubcom.org in /agent.json and /atlas",
  bad_ag.service_url == "https://ces.pubcom.org/@demo/spell/" and
  bd_bad_atl:find("evil.com", 1, true) == nil and
  bd_bad_atl:find("https://ces.pubcom.org/@demo/spell", 1, true) ~= nil, bd_bad_ag)

-- 15c. AUD11-10: HTTP header smuggling / invalid Content-Length / Transfer-Encoding rejected with 400 + closed
local function send_raw_http(raw_wire)
  local c = new_conn()
  active_listener.on_open(c)
  active_listener.on_data(c, raw_wire)
  local out = c:output()
  local st = tonumber(out:match("^HTTP/1%.1 (%d+)")) or 0
  return st, c.closed, out
end
local st_te, cl_te = send_raw_http("POST /publish HTTP/1.1\r\nHost: ces.pubcom.org\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
local st_dupcl, cl_dupcl = send_raw_http("POST /publish HTTP/1.1\r\nHost: ces.pubcom.org\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}")
local st_badcl1, cl_badcl1 = send_raw_http("POST /publish HTTP/1.1\r\nHost: ces.pubcom.org\r\nContent-Length: -5\r\n\r\n")
local st_badcl2, cl_badcl2 = send_raw_http("POST /publish HTTP/1.1\r\nHost: ces.pubcom.org\r\nContent-Length: 10abc\r\n\r\n")
local st_badcl3, cl_badcl3 = send_raw_http("POST /publish HTTP/1.1\r\nHost: ces.pubcom.org\r\nContent-Length: 0x10\r\n\r\n")
check("AUD11-10: Transfer-Encoding, duplicate Content-Length, and non-decimal Content-Length rejected with 400 + close",
  st_te == 400 and cl_te and
  st_dupcl == 400 and cl_dupcl and
  st_badcl1 == 400 and cl_badcl1 and
  st_badcl2 == 400 and cl_badcl2 and
  st_badcl3 == 400 and cl_badcl3,
  string.format("te=%d dup=%d neg=%d abc=%d hex=%d", st_te, st_dupcl, st_badcl1, st_badcl2, st_badcl3))

-- 15d. AUD11-10: MAX_TOTAL_BUF evicts largest stalled sockets without killing legitimate incoming HTTP request!
local stalled = {}
local big_partial_body = "POST /publish HTTP/1.1\r\nHost: ces.pubcom.org\r\nContent-Type: application/json\r\nContent-Length: 200000\r\n\r\n" .. string.rep("x", 32768)
for i = 1, 32 do
  local sc = new_conn()
  active_listener.on_open(sc)
  active_listener.on_data(sc, big_partial_body)
  stalled[i] = sc
end
local st_legit, _, bd_legit = http_req("GET", "/agent.json")
local evicted_stalled = 0
for i = 1, 32 do if stalled[i].closed then evicted_stalled = evicted_stalled + 1 end end
check("AUD11-10: 32 stalled partial-body sockets cannot kill legitimate HTTP request (largest stalled buffer evicted)",
  st_legit == 200 and evicted_stalled >= 1 and bd_legit:find('"name":"spell"', 1, true) ~= nil,
  "status=" .. st_legit .. " evicted=" .. evicted_stalled)

-- AUD11-R3: 64x16 KiB attacker sockets cannot cause a legitimate 48 KiB POST to self-evict!
local small_stalled = {}
local body16k = "POST /publish HTTP/1.1\r\nHost: ces.pubcom.org\r\nContent-Type: application/json\r\nContent-Length: 200000\r\n\r\n" .. string.rep("a", 16000)
for i = 1, 64 do
  local sc = new_conn()
  active_listener.on_open(sc)
  active_listener.on_data(sc, body16k)
  small_stalled[i] = sc
end
local legit_big_src = "#! md\n" .. string.rep("x", 42000) .. "\n"
local st_big_cast = http_req("POST", "/m/666666666666666666666666/cast", svc.json_encode({ source = legit_big_src, name = "big.spell" }), { ["Content-Type"] = "application/json" })
local ev_small = 0
for i = 1, 64 do if small_stalled[i].closed then ev_small = ev_small + 1 end end
check("AUD11-R3: 64x16 KiB stalled sockets evict oldest stalled peers instead of self-evicting a legitimate 42 KiB POST",
  st_big_cast == 200 and ev_small >= 1,
  "status=" .. st_big_cast .. " evicted=" .. ev_small)
for i = 1, 64 do if not small_stalled[i].closed then active_listener.on_close(small_stalled[i]) end end

-- 15e. AUD11-10: 5-second strict timeout evicts stalled incomplete HTTP/WS buffers while keeping idle established WS alive!
local ws_est = open_ws("/ws?m=777777777777777777777777")
local stalled_ws = new_conn()
active_listener.on_open(stalled_ws)
-- Send partial WS frame header claiming 100 bytes with only 10 bytes delivered
active_listener.on_data(stalled_ws, svc.u32be(100) .. "partial123")
mock_now_us = mock_now_us + 6 * 1000000
svc.sweep_stale_conns()
local remaining_open_stalled = 0
for i = 1, 32 do if not stalled[i].closed then remaining_open_stalled = remaining_open_stalled + 1 end end
check("AUD11-10: 5s partial-buffer timeout evicts stalled HTTP and partial WS sockets while keeping established WS open",
  remaining_open_stalled == 0 and stalled_ws.closed == true and ws_est.closed == false,
  "rem_http=" .. remaining_open_stalled .. " stalled_ws=" .. tostring(stalled_ws.closed) .. " est_ws=" .. tostring(ws_est.closed))
active_listener.on_close(ws_est)

-- 15f. AUD11-11: Owner-published flagship world is pinned and survives 64+ anonymous publishes; sea_pin pins/unpins; 64 pinned -> 503 E_SEA_FULL!
svc.on_l2call("sea_prune " .. svc.json_encode({ before_ms = now_ms and 9999999999999 or 9999999999999, erase_blobs = true }), { payer = OWNER_PK })
local flagship = svc.json_decode(svc.on_l2call("publish " .. svc.json_encode({
  source = "#! c-kit\n// Flagship Survivor\nint render(int t){return 42;}\n",
  name = "flagship.c.spell", title = "Flagship World",
}), { payer = OWNER_PK }))
check("AUD11-11: owner on_l2call publish marks entry pinned=true", flagship.ok == true and flagship.pinned == true)

-- Flood 68 anonymous public publishes (advancing clock so rate limit refills)
for i = 1, 68 do
  mock_now_us = mock_now_us + 10 * 1000000
  local st_ap = http_req("POST", "/publish", svc.json_encode({
    source = "#! md\n# Anon Flood " .. i .. "\n", name = "anon" .. i .. ".spell",
  }), { ["Content-Type"] = "application/json" })
  assert(st_ap == 200, "anon publish " .. i .. " failed: " .. tostring(st_ap))
end
local st_flag_blob = http_req("GET", "/blob/" .. flagship.sha256)
local _, _, bd_flag_sea = http_req("GET", "/sea")
check("AUD11-11: owner-pinned flagship survives 68 anonymous publishes in both /sea and /blob",
  st_flag_blob == 200 and bd_flag_sea:find(flagship.sha256, 1, true) ~= nil, "blob=" .. st_flag_blob)

-- sea_pin owner guard & pin/unpin toggling
local bad_pin = svc.json_decode(svc.on_l2call("sea_pin " .. svc.json_encode({ sha256 = flagship.sha256, pinned = false }), { payer = OTHER_PK }))
local unpin_ok = svc.json_decode(svc.on_l2call("sea_pin " .. svc.json_encode({ sha256 = flagship.sha256, pinned = false }), { payer = OWNER_PK }))
local repin_ok = svc.json_decode(svc.on_l2call("sea_pin " .. svc.json_encode({ sha256 = flagship.sha256, pinned = true }), { payer = OWNER_PK }))
check("AUD11-11: sea_pin enforces owner guard and toggles pinned flag cleanly",
  bad_pin.ok == false and bad_pin.err:find("E_FORBIDDEN", 1, true) ~= nil and
  unpin_ok.ok == true and unpin_ok.pinned == false and
  repin_ok.ok == true and repin_ok.pinned == true)

-- Fill all 64 slots with pinned owner entries -> anonymous POST /publish returns 503 E_SEA_FULL without touching pinned entries!
for i = 1, 64 do
  local p = svc.json_decode(svc.on_l2call("publish " .. svc.json_encode({
    source = "#! md\n# Pinned Slot " .. i .. "\n", name = "pin" .. i .. ".spell",
  }), { payer = OWNER_PK }))
  assert(p.ok == true and p.pinned == true)
end
mock_now_us = mock_now_us + 60 * 1000000
local st_full, _, bd_full = http_req("POST", "/publish", svc.json_encode({
  source = "#! md\n# Should Refuse\n", name = "refuse.spell",
}), { ["Content-Type"] = "application/json" })
check("AUD11-11: when all 64 Sea slots are pinned, anonymous POST /publish returns 503 E_SEA_FULL cleanly",
  st_full == 503 and bd_full:find("E_SEA_FULL", 1, true) ~= nil, "status=" .. st_full .. " body=" .. bd_full)

-- 15g. AUD11-17: CSWSH Origin check on WS open, topic_join guard when topic full, keepalive ping, & idle-eviction prefers un-acked over active MCP!
local function open_ws_with_headers(path, extra_hdrs)
  local c = new_conn()
  active_listener.on_open(c)
  local lines = { "GET " .. path .. " HTTP/1.1", "Host: ces.pubcom.org" }
  if extra_hdrs then for k, v in pairs(extra_hdrs) do lines[#lines + 1] = k .. ": " .. v end end
  local hs = table.concat(lines, "\r\n") .. "\r\n\r\n"
  active_listener.on_data(c, svc.u32be(#hs) .. hs)
  return c
end
local ws_cswsh = open_ws_with_headers("/ws?m=888888888888888888888888", { Origin = "https://evil.example" })
local f_cswsh = decode_ws_frames(ws_cswsh)
local ws_same_orig = open_ws_with_headers("/ws?m=888888888888888888888888", { Origin = "https://ces.pubcom.org" })
local f_same_orig = decode_ws_frames(ws_same_orig)
local ws_no_orig = open_ws_with_headers("/ws?m=999999999999999999999999", nil)
local f_no_orig = decode_ws_frames(ws_no_orig)
check("AUD11-17: WS CSWSH rejects cross-origin with 403/E_FORBIDDEN while allowing matching Origin and origin-less CLI clients",
  ws_cswsh.closed == true and f_cswsh[1] and f_cswsh[1].status == 403 and
  ws_same_orig.closed == false and f_same_orig[1] and f_same_orig[1].type == "welcome" and
  ws_no_orig.closed == false and f_no_orig[1] and f_no_orig[1].type == "welcome")
active_listener.on_close(ws_same_orig)
active_listener.on_close(ws_no_orig)

-- topic_join guard: fill topic to MAX_PEERS_PER_TOPIC (32), then 33rd peer sends `chan` -> must NOT broadcast to the 32 peers!
local full_peers = {}
for i = 1, 32 do
  local p = open_ws("/ws?m=" .. string.format("b%023x", i))
  local jw = svc.json_encode({ type = "chan_join", topic = "crowded-topic" })
  active_listener.on_data(p, svc.u32be(#jw) .. jw)
  full_peers[i] = p
end
local outsider = open_ws("/ws?m=" .. string.format("b%023x", 33))
local p1_before = #decode_ws_frames(full_peers[1])
local rogue_msg = svc.json_encode({ type = "chan", topic = "crowded-topic", msg = "unjoined-spam" })
active_listener.on_data(outsider, svc.u32be(#rogue_msg) .. rogue_msg)
local p1_after = #decode_ws_frames(full_peers[1])
check("AUD11-17: ws.on_message guards send_to_peers with topic_join() return value (33rd unjoined peer cannot spam full topic)",
  p1_after == p1_before, "before=" .. p1_before .. " after=" .. p1_after)
for i = 1, 32 do active_listener.on_close(full_peers[i]) end
active_listener.on_close(outsider)

-- Idle eviction prefers un-acked/zero-cast idle machines over active MCP machines + `{ type = "ping" }` keeps silent tab alive!
mock_now_us = mock_now_us + 5 * 1000000
local mcp_mid = string.format("c%023x", 1)
local zero_mid = string.format("c%023x", 2)
local ws_mcp = open_ws("/ws?m=" .. mcp_mid)
-- Give ws_mcp real MCP activity (cast + ack)
http_req("POST", "/m/" .. mcp_mid .. "/cast", svc.json_encode({ source = "#! md\n# Active MCP\n" }), { ["Content-Type"] = "application/json" })
local mcp_ack = svc.json_encode({ type = "ack", seq = 1, ok = true, runtime = "wasm32" })
active_listener.on_data(ws_mcp, svc.u32be(#mcp_ack) .. mcp_ack)
-- Advance 5s so ws_mcp is OLDER than ws_zero, then open ws_zero & ws_pinged (both un-acked/zero-cast)
mock_now_us = mock_now_us + 5 * 1000000
local ws_zero = open_ws("/ws?m=" .. zero_mid)
local ws_pinged = open_ws("/ws?m=" .. string.format("c%023x", 3))
-- Advance 25s, send keepalive ping on ws_pinged, and open fresh machines 4..64
mock_now_us = mock_now_us + 25 * 1000000
local ping_wire = svc.json_encode({ type = "ping" })
active_listener.on_data(ws_pinged, svc.u32be(#ping_wire) .. ping_wire)
local others = {}
for i = 4, 64 do
  others[i] = open_ws("/ws?m=" .. string.format("c%023x", i))
end
-- Advance 10s (ws_mcp idle 40s tier-1, ws_zero idle 35s tier-0, ws_pinged & others idle 10s)
mock_now_us = mock_now_us + 10 * 1000000
local ws_new = open_ws("/ws?m=" .. string.format("c%023x", 65))
check("AUD11-17: idle eviction evicts un-acked zero-cast ws_zero BEFORE older active MCP ws_mcp",
  ws_zero.closed == true and ws_mcp.closed == false and ws_pinged.closed == false and ws_new.closed == false,
  "zero=" .. tostring(ws_zero.closed) .. " mcp=" .. tostring(ws_mcp.closed) .. " pinged=" .. tostring(ws_pinged.closed))
-- Next newcomer evicts tier-1 idle ws_mcp while ws_pinged stays alive thanks to ping; 67th is rejected (proving ping kept ws_pinged non-idle!)
local ws_new2 = open_ws("/ws?m=" .. string.format("c%023x", 66))
local ws_new3 = open_ws("/ws?m=" .. string.format("c%023x", 67))
check("AUD11-17: { type = 'ping' } keeps silent tab alive past 30s idle eviction window",
  ws_mcp.closed == true and ws_new2.closed == false and ws_pinged.closed == false and ws_new3.closed == true,
  "mcp=" .. tostring(ws_mcp.closed) .. " pinged=" .. tostring(ws_pinged.closed) .. " new3=" .. tostring(ws_new3.closed))
active_listener.on_close(ws_pinged)
active_listener.on_close(ws_new)
active_listener.on_close(ws_new2)
for i = 4, 64 do active_listener.on_close(others[i]) end
end)()

-- 16. Bounded O(1) Decentralized Peer/Archive/Wind Registry (GET/POST /peers + MCP discover_peers)
;(function()
mock_now_us = mock_now_us + 600 * 1000000
svc.state.kv_dep_count = 0

local st_empty, _, bd_empty = http_req("GET", "/peers")
local j_empty = svc.json_decode(bd_empty)
check("GET /peers initially returns empty array with max_peers == 32",
  st_empty == 200 and j_empty.ok == true and j_empty.count == 0 and j_empty.max_peers == 32 and #j_empty.peers == 0, bd_empty)

local pub_hex = string.rep("c", 64)
local wind_inv = "lichen:r1:eyJ2IjoxLCJwIjoicm9vbSIsImMiOiJhYmNkZWYxMjM0NTYifQ"

-- Valid announces: service, archive, wind
local st_s, _, bd_s = http_req("POST", "/peers", svc.json_encode({
  kind = "service", ref = "https://rock2.pubcom.org/service/spell/", label = "Rock Two", by = "cobalt-1111",
}), { ["Content-Type"] = "application/json" })
local j_s = svc.json_decode(bd_s)
check("POST /peers accepts valid HTTPS public service URL and normalizes trailing slash",
  st_s == 200 and j_s.ok == true and j_s.peer.ref == "https://rock2.pubcom.org/service/spell" and j_s.count == 1, bd_s)

local st_a, _, bd_a = http_req("POST", "/peers", svc.json_encode({
  kind = "archive", ref = "/k/" .. pub_hex .. "/archive-spells", label = "Field Spells", by = "ochre-2222",
}), { ["Content-Type"] = "application/json" })
local j_a = svc.json_decode(bd_a)
check("POST /peers accepts valid /k/<64-hex>/<label> Lichen archive head",
  st_a == 200 and j_a.ok == true and j_a.peer.kind == "archive" and j_a.count == 2, bd_a)

local st_w, _, bd_w = http_req("POST", "/peers", svc.json_encode({
  kind = "wind", ref = wind_inv, label = "Evening Wind", by = "indigo-3333",
}), { ["Content-Type"] = "application/json" })
local j_w = svc.json_decode(bd_w)
check("POST /peers accepts valid opaque lichen:r1:... wind room invite",
  st_w == 200 and j_w.ok == true and j_w.peer.kind == "wind" and j_w.count == 3, bd_w)

-- Exact duplicate charges 0 KV writes / returns duplicate=true
local puts_before = kv_put_calls
local st_dup, _, bd_dup = http_req("POST", "/peers", svc.json_encode({
  kind = "wind", ref = wind_inv, label = "Evening Wind", by = "indigo-3333",
}), { ["Content-Type"] = "application/json" })
local j_dup = svc.json_decode(bd_dup)
check("POST /peers exact duplicate deduplicates cleanly with 0 KV writes",
  st_dup == 200 and j_dup.duplicate == true and j_dup.count == 3 and kv_put_calls == puts_before, bd_dup)

-- Ref update deduplicates by ref (count stays 3)
local st_upd, _, bd_upd = http_req("POST", "/peers", svc.json_encode({
  kind = "wind", ref = wind_inv, label = "Night Wind", by = "indigo-3333",
}), { ["Content-Type"] = "application/json" })
local j_upd = svc.json_decode(bd_upd)
check("POST /peers updates existing ref in place without growing count",
  st_upd == 200 and j_upd.ok == true and j_upd.count == 3 and j_upd.peer.label == "Night Wind", bd_upd)

-- SSRF, bad scheme, traversal, and oversized field rejections (validate-before-consume!)
local bad_peers = {
  { kind = "service", ref = "http://rock2.pubcom.org/service/spell" },
  { kind = "service", ref = "javascript:alert(1)" },
  { kind = "service", ref = "https://127.0.0.1/service/spell" },
  { kind = "service", ref = "https://10.0.0.1/service/spell" },
  { kind = "service", ref = "https://169.254.169.254/latest/meta-data" },
  { kind = "service", ref = "https://172.16.5.1/service/spell" },
  { kind = "service", ref = "https://192.168.1.10/service/spell" },
  { kind = "service", ref = "https://100.64.0.1/service/spell" },
  { kind = "service", ref = "https://localhost/service/spell" },
  { kind = "service", ref = "https://foo.local/service/spell" },
  { kind = "service", ref = "https://[::1]/service/spell" },
  { kind = "service", ref = "https://2130706433/service/spell" },
  { kind = "service", ref = "https://0177.0.0.1/service/spell" },
  { kind = "service", ref = "https://user:pass@rock2.pubcom.org/spell" },
  { kind = "service", ref = "https://rock2.pubcom.org/a/../b" },
  { kind = "service", ref = "https://rock2.pubcom.org/%252e%252e/x" },
  { kind = "service", ref = "https://rock2.pubcom.org/service/%20spell" },
  { kind = "service", ref = "https://rock2.pubcom.org/spell?x=1" },
  { kind = "archive", ref = "/k/short/archive-spells" },
  { kind = "archive", ref = "/k/" .. pub_hex .. "/../escape" },
  { kind = "archive", ref = "/k/" .. pub_hex .. "/%2e%2e/escape" },
  { kind = "archive", ref = "/k/" .. pub_hex .. "/." },
  { kind = "archive", ref = "/k/" .. pub_hex .. "/" .. string.rep("a", 65) },
  { kind = "wind", ref = "lichen:f1:eyJ2IjoxfQ1234567890" },
  { kind = "wind", ref = "lichen:r1:short" },
  { kind = "wind", ref = "lichen:r1:has space inside token!" },
  { kind = "service", ref = "https://rock2.pubcom.org/" .. string.rep("x", 240) },
  { kind = "wind", ref = wind_inv, label = string.rep("L", 65) },
  { kind = "unknown", ref = wind_inv },
}
local all_rejected = true
for i = 1, #bad_peers do
  local rst = http_req("POST", "/peers", svc.json_encode(bad_peers[i]), { ["Content-Type"] = "application/json" })
  if rst ~= 400 then all_rejected = false; io.stderr:write("bad_peer #" .. i .. " got " .. tostring(rst) .. "\n") end
end
check("POST /peers rejects all 29 SSRF, bad-scheme, traversal, double-encoded %, bad-archive, bad-wind & oversized payloads (400)", all_rejected)

-- GET /peers?kind=archive filters cleanly
local st_flt, _, bd_flt = http_req("GET", "/peers?kind=archive")
local j_flt = svc.json_decode(bd_flt)
check("GET /peers?kind=archive returns only archive peers",
  st_flt == 200 and j_flt.count == 1 and j_flt.peers[1].kind == "archive", bd_flt)

-- MCP discover_peers (all + filtered)
local _, _, bd_dp_all = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 901, method = "tools/call",
    params = { name = "discover_peers", arguments = {} } }),
  { ["Content-Type"] = "application/json" })
local dp_all = svc.json_decode(svc.json_decode(bd_dp_all).result.content[1].text)
local _, _, bd_dp_wind = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 902, method = "tools/call",
    params = { name = "discover_peers", arguments = { kind = "wind" } } }),
  { ["Content-Type"] = "application/json" })
local dp_wind = svc.json_decode(svc.json_decode(bd_dp_wind).result.content[1].text)
check("MCP discover_peers returns federated peers and honors kind filter",
  dp_all.ok == true and dp_all.count == 3 and dp_all.peers_url == "https://ces.pubcom.org/@demo/spell/peers" and
  dp_wind.ok == true and dp_wind.count == 1 and dp_wind.peers[1].ref == wind_inv, bd_dp_all)

-- FIFO bounded at MAX_PEERS = 32 (announce 35 distinct services -> count == 32, oldest evicted)
for i = 1, 35 do
  mock_now_us = mock_now_us + 10 * 1000000
  local rst = http_req("POST", "/peers", svc.json_encode({
    kind = "service",
    ref = "https://rock" .. i .. ".example.org/service/spell",
    label = "Rock " .. i,
    by = "peer-" .. i,
  }), { ["Content-Type"] = "application/json" })
  assert(rst == 200, "peer FIFO #" .. i .. " failed: " .. tostring(rst))
end
local st_fifo, _, bd_fifo = http_req("GET", "/peers")
local j_fifo = svc.json_decode(bd_fifo)
local has_rock35, has_rock1 = false, false
for i = 1, #j_fifo.peers do
  if j_fifo.peers[i].ref == "https://rock35.example.org/service/spell" then has_rock35 = true end
  if j_fifo.peers[i].ref == "https://rock1.example.org/service/spell" then has_rock1 = true end
end
check("POST /peers FIFO bounds registry at MAX_PEERS == 32 (retains rock35, evicts oldest rock1)",
  st_fifo == 200 and j_fifo.count == 32 and #j_fifo.peers == 32 and has_rock35 and not has_rock1,
  "count=" .. tostring(j_fifo.count))

-- Rate limit on POST /peers uses its own independent PEER bucket (decoupled from PUBLISH!)
local got_peer_429 = false
for i = 1, 20 do
  local r = http_req("POST", "/peers", svc.json_encode({
    kind = "service", ref = "https://rl" .. i .. ".example.org/spell", label = "RL " .. i,
  }), { ["Content-Type"] = "application/json" })
  if r == 429 then got_peer_429 = true; break end
end
check("POST /peers enforces independent PEER token bucket rate limit (429)", got_peer_429)

-- AUD12 #18: Exhausting POST /peers rate-limit does NOT consume /publish tokens, AND updating existing peers:idx spends 0 daily KV deposits!
-- Reset sea to non-full so /publish can succeed cleanly when testing bucket independence
svc.on_l2call("sea_prune " .. svc.json_encode({ before_ms = 9999999999999, erase_blobs = true }), { payer = OWNER_PK })
local st_pub_while_peers_429 = http_req("POST", "/publish", svc.json_encode({
  source = "#! md\n# Publish Succeeds While Peers Rate-Limited\n", name = "decoupled.spell",
}), { ["Content-Type"] = "application/json" })
check("AUD12 #18: POST /publish succeeds (200) even when POST /peers bucket is exhausted (429)",
  st_pub_while_peers_429 == 200, "status=" .. tostring(st_pub_while_peers_429))

-- Updating existing peers:idx 15 times must NOT increment state.kv_dep_count (0 KV deposit spent on update!)
local dep_count_before = svc.state.kv_dep_count
local dep_raw_before = kv_dep_total
for i = 1, 15 do
  mock_now_us = mock_now_us + 15 * 1000000
  local rst = http_req("POST", "/peers", svc.json_encode({
    kind = "service", ref = "https://upd" .. i .. ".example.org/service/spell", label = "Upd " .. i,
  }), { ["Content-Type"] = "application/json" })
  assert(rst == 200, "peer update #" .. i .. " failed: " .. tostring(rst))
end
check("AUD12 #18: updating existing peers:idx spends 0 KV deposit and does NOT increment daily kv_dep_count",
  svc.state.kv_dep_count == dep_count_before and kv_dep_total == dep_raw_before,
  "dep_cnt=" .. tostring(dep_count_before) .. "->" .. tostring(svc.state.kv_dep_count) .. " raw=" .. tostring(dep_raw_before) .. "->" .. tostring(kv_dep_total))

-- AUD12 #19: Owner peer_announce marks pinned=true, blocks anonymous overwrite (403 E_FORBIDDEN), survives FIFO eviction, & 32 pinned -> 503 E_PEERS_FULL!
local own_peer_ref = "https://flagship-rock.pubcom.org/service/spell"
local own_peer = svc.json_decode(svc.on_l2call("peer_announce " .. svc.json_encode({
  kind = "service", ref = own_peer_ref, label = "Owner Flagship Rock", by = "owner",
}), { payer = OWNER_PK }))
check("AUD12 #19: owner on_l2call peer_announce sets pinned=true",
  own_peer.ok == true and own_peer.peer and own_peer.peer.pinned == true, svc.json_encode(own_peer))

mock_now_us = mock_now_us + 60 * 1000000
local st_ow, _, bd_ow = http_req("POST", "/peers", svc.json_encode({
  kind = "service", ref = own_peer_ref, label = "Hijacked Label", by = "attacker",
}), { ["Content-Type"] = "application/json" })
check("AUD12 #19: anonymous POST /peers overwrite of owner-pinned ref returns 403 E_FORBIDDEN",
  st_ow == 403 and bd_ow:find("E_FORBIDDEN", 1, true) ~= nil, "status=" .. tostring(st_ow) .. " body=" .. bd_ow)

-- Flood 35 anonymous peers -> owner-pinned peer MUST survive FIFO eviction intact!
for i = 1, 35 do
  mock_now_us = mock_now_us + 15 * 1000000
  local rst = http_req("POST", "/peers", svc.json_encode({
    kind = "service", ref = "https://flood" .. i .. ".example.org/spell", label = "Flood " .. i,
  }), { ["Content-Type"] = "application/json" })
  assert(rst == 200, "peer flood #" .. i .. " failed: " .. tostring(rst))
end
local _, _, bd_surv = http_req("GET", "/peers")
local j_surv = svc.json_decode(bd_surv)
local found_pinned = nil
for i = 1, #j_surv.peers do
  if j_surv.peers[i].ref == own_peer_ref then found_pinned = j_surv.peers[i] end
end
check("AUD12 #19: owner-pinned peer survives 35 anonymous peer announcements with original label intact",
  found_pinned ~= nil and found_pinned.label == "Owner Flagship Rock" and found_pinned.pinned == true,
  svc.json_encode(found_pinned))

-- Pin all 32 slots via owner -> anonymous POST /peers returns 503 E_PEERS_FULL without evicting any pinned peer!
for i = 1, 32 do
  local op = svc.json_decode(svc.on_l2call("peer_announce " .. svc.json_encode({
    kind = "service", ref = "https://pinned" .. i .. ".pubcom.org/spell", label = "Pinned " .. i,
  }), { payer = OWNER_PK }))
  assert(op.ok == true and op.peer.pinned == true)
end
mock_now_us = mock_now_us + 60 * 1000000
local st_pfull, _, bd_pfull = http_req("POST", "/peers", svc.json_encode({
  kind = "service", ref = "https://anon-overflow.example.org/spell", label = "Overflow",
}), { ["Content-Type"] = "application/json" })
check("AUD12 #19: when all 32 peer slots are owner-pinned, anonymous POST /peers returns 503 E_PEERS_FULL",
  st_pfull == 503 and bd_pfull:find("E_PEERS_FULL", 1, true) ~= nil, "status=" .. tostring(st_pfull) .. " body=" .. bd_pfull)

-- Free 0-feeQuery live CES topology (`ces.server_info()` + `ces.peers()`) cached 30s in RAM
local rock_peer_calls = 0
local mock_rock_pk = string.rep("\xab", 32)
local mock_self_pk = string.rep("\xcd", 32)
_G.ces.server_info = function()
  return { server_name = "ces.pubcom.org", rpc_port = 53830, pubkey = mock_self_pk }
end
_G.ces.peers = function()
  rock_peer_calls = rock_peer_calls + 1
  return {
    { address = "ces.pubcom.org:55000", pubkey = mock_rock_pk, reachable = true, verified = true },
    { address = "ces.pubcom.org:57000", pubkey = string.rep("\xef", 32), reachable = false, verified = false },
  }
end
mock_now_us = mock_now_us + 60 * 1000000
local st_rp1, _, bd_rp1 = http_req("GET", "/peers")
local j_rp1 = svc.json_decode(bd_rp1)
local st_rp2, _, bd_rp2 = http_req("GET", "/peers")
local j_rp2 = svc.json_decode(bd_rp2)
local calls_within_30s = rock_peer_calls
mock_now_us = mock_now_us + 31 * 1000000
local _, _, bd_dp_rp = http_req("POST", "/m/" .. MID_A .. "/mcp",
  svc.json_encode({ jsonrpc = "2.0", id = 903, method = "tools/call",
    params = { name = "discover_peers", arguments = {} } }),
  { ["Content-Type"] = "application/json" })
local dp_rp = svc.json_decode(svc.json_decode(bd_dp_rp).result.content[1].text)
_G.ces.server_info = nil
_G.ces.peers = nil
check("GET /peers & MCP discover_peers expose 0-feeQuery ces.server_info() + ces.peers() cached 30s in RAM",
  st_rp1 == 200 and st_rp2 == 200 and calls_within_30s == 1 and rock_peer_calls == 2 and
  j_rp1.rock_self and j_rp1.rock_self.server_name == "ces.pubcom.org" and
  j_rp1.rock_peers and #j_rp1.rock_peers == 2 and j_rp1.rock_peers[1].address == "ces.pubcom.org:55000" and
  j_rp1.rock_peers[1].pubkey == string.rep("ab", 32) and j_rp1.rock_peers[1].reachable == true and
  j_rp2.rock_peers and #j_rp2.rock_peers == 2 and
  dp_rp.rock_peers and #dp_rp.rock_peers == 2 and dp_rp.rock_self and dp_rp.rock_self.rpc_port == 53830,
  "calls=" .. calls_within_30s .. "," .. rock_peer_calls .. " body=" .. bd_rp1)
end)()

print(string.format("ces/test_spell_service.lua: PASSED=%d FAILED=%d (LuaJIT micro-tier CES service)", pass, fail))
if fail > 0 then os.exit(1) end
