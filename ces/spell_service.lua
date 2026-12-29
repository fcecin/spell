-- ces/spell_service.lua — Zero-VPS Social Web Service for `spell` on CES (`cesweb`)
--
-- Pure CES user service (zero changes to CES, cesweb, cesdk, or Shimu).
-- Deployable directly via: `shimu -x ces service create spell --code ces/spell_service.lua`
--
-- Architecture (Micro-Tier 8 MiB RAM / 50 ms CPU slice safe):
--   - Three strictly separated immutable `/c/<sha256>` files (`pricePerKb = 0`):
--       1. `wasm` (~316 KiB): raw-deflated `shimu.wasm` (C99/WASM32 floor)
--       2. `host` (~32 KiB gz): pure browser Worker host + 5 kernel `.shimu`
--          files (zero `.spell` programs, zero JS fallback engine, zero UI chrome)
--       3. `pack` (~95 KiB gz): first-class `spell-pack/1` content-addressed
--          bundle of `.spell` files (overridable via `?pack=/c/<sha256>`)
--   - This service stores only the 3-hash manifest and serves a ~2.2 KiB
--     zero-chrome HTML canvas shell (`0` buttons, `0` dock, `0` inspector).
--   - Demultiplexes `cesweb` HTTP/1.1 (`service_proxy.js`) AND `[u32 BE len]`
--     WebSocket frames (`progws.js`, first byte == 0x00) on one `ces.conn` listener.
--   - Stores published immutable programs in bounded O(1) `ces.kv` Sea ring
--     (`<= 64` blobs), serves `/blob/<sha256>`, `/sea`, `/atlas`, `/agent.json`,
--     `POST /publish`, ephemeral RAM-only Machine MCP cables (`POST /m/<id>/mcp`
--     + `WS /ws?m=<id>`), and orthogonal topic-scoped `chan` pub/sub.

local bit = bit

-- ---- Limits (Micro-Tier Safe, Strictly O(1) RAM & O(1) ces.kv Rent) ----
local MAX_CONNS             = 128
local MAX_TOTAL_BUF         = 1024 * 1024
local MAX_HEAD_BYTES        = 16384
local MAX_BODY_BYTES        = 262144      -- 256 KiB max inline HTTP body (unlimited via /c/<sha256> ref cast)
local MAX_SPELL_BYTES       = 196608      -- 192 KiB max single inline spell source (unlimited via /c/<sha256> ref)
local MAX_EXTRA_SPELLS      = 8
local MAX_WS_FRAME          = 32768       -- 32 KiB max WS message (supports 320x200 JPEG vision snap)
local MAX_CHAN_MSG_BYTES    = 2048        -- 2 KiB max multiplayer `chan` message payload
local MAX_SNAP_B64          = 26000       -- ~19.5 KiB max decoded JPEG/WebP live browser snapshot
local MAX_LIVE_SNAPS        = 8           -- Bounded RAM-only vision cache (<= 208 KiB total, 0 KV rent)
local MAX_SNAP_WAITERS      = 16          -- Bounded concurrent single-call `look` waiters (`ces.chan()`)
local SNAP_WAIT_MS          = 1500
local MAX_RPC_WAITERS       = 16          -- Bounded concurrent RAM-only MCP <-> Browser RPC waiters (`ces.chan()`)
local RPC_WAIT_MS           = 2000
local MAX_DRIVE_ACTIONS     = 32          -- Max live input actions per `machine_drive` call
local MAX_MACHINES          = 64          -- max concurrent ephemeral machine cables in RAM (0 KV rent)
local MAX_TABS_PER_MACH     = 4
local MACHINE_IDLE_EVICT_US = 30 * 1000000
local MAX_STAGE_BLOBS       = 16          -- Bounded RAM staging ring for >12 KiB live casts (0 KV rent)
local MAX_STAGE_BYTES       = 1024 * 1024 -- 1 MiB total RAM cap across staged blobs
local MAX_TOPICS            = 64          -- max active orthogonal multiplayer `chan` topics
local MAX_TOPICS_PER_WS     = 4           -- per-socket LRU topic cap
local MAX_PEERS_PER_TOPIC   = 32
local MAX_SEA_RING          = 64          -- Bounded O(1) rent ring in ces.kv for published programs
local MAX_PEERS             = 32          -- Bounded O(1) RAM+KV federated peer/archive/wind registry
local MAX_ROCK_PEERS        = 32          -- Bounded live ces.peers() snapshot cap (0 feeQuery)
local ROCK_PEERS_TTL_US     = 30 * 1000000
local MAX_PEER_REF_BYTES    = 256
local MAX_PEER_LABEL_BYTES  = 64
local MAX_PEER_BY_BYTES     = 64
local HTTP_IDLE_US          = 30 * 1000000
local PARTIAL_BUF_IDLE_US   = 5 * 1000000 -- Strict 5s cap for incomplete HTTP heads/bodies & partial WS frames
local WS_IDLE_US            = 180 * 1000000
local MAX_TX_RETRIES        = 25          -- <= 250 ms backpressure cap per HTTP response
local MAX_JSON_NODES        = 2048
local KEY_DEPOSIT_RAW       = 100000      -- 0.001 cr (~100d @ 1 KiB, bp=1; falls back to 0-dep on low bal)
local CAST_RATE_PER_MIN     = 120         -- Generous global ephemeral RAM cast bucket
local CAST_BURST            = 48
local MACH_CAST_RATE_PER_MIN = 60         -- Generous per-machine ephemeral RAM cast bucket
local MACH_CAST_BURST       = 24
local PUBLISH_RATE_PER_MIN  = 15          -- Separate persistent KV publish bucket
local PUBLISH_BURST         = 12
local PEER_RATE_PER_MIN     = 6           -- Independent peer-announce bucket (decoupled from /publish)
local PEER_BURST            = 6
local MAX_DAILY_KV_DEPOSITS = 256         -- Daily KV-deposit circuit breaker
local WS_MSG_PER_SEC        = 30
local CHAN_MSG_PER_SEC      = 20
local BOOT_H_MAX            = 4096

-- Default 3-file /c/<sha256> manifest (stamped on deploy OR updated live via `pin-assets`)
--SPELL_DEFAULT_ASSETS_BEGIN--
local DEFAULT_ASSETS_REV = 0
local DEFAULT_ASSETS = {
  wasm = "",
  host = "",
  pack = "",
}
--SPELL_DEFAULT_ASSETS_END--

-- Compact (~3.5 KiB) content-indexed pack catalog stamped by `ces/deploy.mjs` (ADR-002)
--SPELL_DEFAULT_PACK_INDEX_BEGIN--
local DEFAULT_PACK_INDEX_JSON = [===[[]]===]
--SPELL_DEFAULT_PACK_INDEX_END--

-- Canonical MCP literacy guide stamped by `ces/deploy.mjs` from `host/guide.mjs`
--SPELL_DEFAULT_GUIDE_BEGIN--
local DEFAULT_GUIDE_JSON = [===[{"overview":"# SPELL/1 Live Glass\nCall cast({source,name}) with #! c-wasm, #! lua-wasm, #! coral-room, or #! tracker; call peek and look to verify and see the live CRT."}]===]
--SPELL_DEFAULT_GUIDE_END--

-- ---- Byte & String Utilities (Zero ReDoS, LuaJIT 5.1 Safe) ----
local function tohex(s)
  if type(s) ~= "string" then return "" end
  local out = {}
  for i = 1, #s do
    out[i] = string.format("%02x", s:byte(i))
  end
  return table.concat(out)
end

local function is_hex64(s)
  if type(s) ~= "string" or #s ~= 64 then return false end
  for i = 1, 64 do
    local b = s:byte(i)
    if not ((b >= 48 and b <= 57) or (b >= 97 and b <= 102)) then return false end
  end
  return true
end

local function is_valid_machine(s)
  if type(s) ~= "string" or #s < 16 or #s > 32 then return false end
  for i = 1, #s do
    local b = s:byte(i)
    if not ((b >= 48 and b <= 57) or (b >= 97 and b <= 102)) then return false end
  end
  return true
end

local function trim(s)
  if type(s) ~= "string" then return "" end
  local a, b = 1, #s
  while a <= b do
    local c = s:byte(a)
    if c == 32 or c == 9 or c == 13 or c == 10 then a = a + 1 else break end
  end
  while b >= a do
    local c = s:byte(b)
    if c == 32 or c == 9 or c == 13 or c == 10 then b = b - 1 else break end
  end
  return s:sub(a, b)
end

local function u32be(n)
  local b1 = bit.band(bit.rshift(n, 24), 255)
  local b2 = bit.band(bit.rshift(n, 16), 255)
  local b3 = bit.band(bit.rshift(n, 8), 255)
  local b4 = bit.band(n, 255)
  return string.char(b1, b2, b3, b4)
end

local function rd_u32be(s, pos)
  local b1, b2, b3, b4 = s:byte(pos, pos + 3)
  return ((b1 * 256 + b2) * 256 + b3) * 256 + b4
end

local function now_us()
  return (ces and ces.now) and ces.now() or 0
end

local function now_ms()
  return math.floor(now_us() / 1000)
end

local function sha256_hex(s)
  local raw = ces.sha256(s)
  if type(raw) == "string" and #raw == 32 then return tohex(raw) end
  return tostring(raw or "")
end

local function get_public_host()
  local cfg_h = (type(sys) == "table" and type(sys.cfg) == "function") and sys:cfg("public_host") or nil
  if type(cfg_h) == "string" and #cfg_h > 0 and #cfg_h <= 128 and cfg_h:match("^[A-Za-z0-9.-]+$") and not cfg_h:find("..", 1, true) then
    return cfg_h:lower()
  end
  return "ces.pubcom.org"
end

local function parse_host_port(raw)
  if type(raw) ~= "string" then return nil, nil end
  if #raw == 0 or #raw > 128 or raw:find("..", 1, true) then return nil, nil end
  local h, p = raw:match("^([A-Za-z0-9.-]+):([0-9]+)$")
  if h then
    if #p > 5 then return nil, nil end
    local pn = tonumber(p)
    if not pn or pn < 1 or pn > 65535 then return nil, nil end
  elseif raw:match("^[A-Za-z0-9.-]+$") then
    h = raw
    p = nil
  else
    return nil, nil
  end
  local first = h:byte(1)
  local last = h:byte(#h)
  if first == 46 or first == 45 or last == 46 or last == 45 then return nil, nil end
  return h:lower(), p
end

local function sanitize_host(raw)
  local canon = get_public_host()
  local h, p = parse_host_port(raw)
  if not h then return canon end
  if h ~= canon and h ~= "127.0.0.1" and h ~= "localhost" then
    return canon
  end
  return p and (h .. ":" .. p) or h
end

local function extract_origin_host(origin)
  if type(origin) ~= "string" then return nil end
  local o = trim(origin)
  if #o == 0 or #o > 256 then return nil end
  local rest = o:match("^https?://(.+)$")
  if not rest then return nil end
  if rest:find("/", 1, true) or rest:find("?", 1, true) or rest:find("#", 1, true) or rest:find("@", 1, true) then
    return nil
  end
  local lo = rest:lower()
  if #lo == 0 or #lo > 128 or lo:find("..", 1, true) then return nil end
  if not lo:match("^[a-z0-9._:%-]+$") then return nil end
  local first = lo:byte(1)
  if first == 46 or first == 45 or first == 58 then return nil end
  return lo
end

local function sanitize_prefix(p)
  if type(p) ~= "string" or #p == 0 then return "" end
  if #p > 128 then return "" end
  local out = {}
  for i = 1, #p do
    local b = p:byte(i)
    if (b >= 48 and b <= 57) or (b >= 65 and b <= 90) or (b >= 97 and b <= 122)
       or b == 47 or b == 45 or b == 95 or b == 46 or b == 64 then
      out[#out + 1] = string.char(b)
    else
      return ""
    end
  end
  local s = table.concat(out)
  while #s > 1 and s:byte(#s) == 47 do s = s:sub(1, #s - 1) end
  if s == "/" then return "" end
  if s:byte(1) ~= 47 then s = "/" .. s end
  return s
end

-- ---- Minimal Strict JSON Encoder / Decoder (Bounded Depth <= 16, Nodes <= 2048) ----
local function json_esc_str(s)
  local out = { '"' }
  local len = #s
  local start = 1
  for i = 1, len do
    local b = s:byte(i)
    if b == 34 or b == 92 or b < 32 then
      if i > start then out[#out + 1] = s:sub(start, i - 1) end
      if b == 34 then out[#out + 1] = '\\"'
      elseif b == 92 then out[#out + 1] = '\\\\'
      elseif b == 8 then out[#out + 1] = '\\b'
      elseif b == 12 then out[#out + 1] = '\\f'
      elseif b == 10 then out[#out + 1] = '\\n'
      elseif b == 13 then out[#out + 1] = '\\r'
      elseif b == 9 then out[#out + 1] = '\\t'
      else out[#out + 1] = string.format('\\u%04x', b) end
      start = i + 1
    end
  end
  if start <= len then out[#out + 1] = s:sub(start, len) end
  out[#out + 1] = '"'
  return table.concat(out)
end

local function is_json_array(t)
  local n = 0
  for k, _ in pairs(t) do
    if type(k) ~= "number" or k < 1 or math.floor(k) ~= k then return false end
    if k > n then n = k end
  end
  for i = 1, n do
    if t[i] == nil then return false end
  end
  return true, n
end

local function json_encode(v, depth)
  depth = (depth or 0) + 1
  if depth > 16 then return "null" end
  local tv = type(v)
  if v == nil then return "null"
  elseif tv == "boolean" then return v and "true" or "false"
  elseif tv == "number" then
    if v ~= v or v == math.huge or v == -math.huge then return "null" end
    if math.floor(v) == v and math.abs(v) < 9007199254740992 then
      return string.format("%.0f", v)
    end
    return tostring(v)
  elseif tv == "string" then
    return json_esc_str(v)
  elseif tv == "table" then
    if v._empty_array then return "[]" end
    local arr, n = is_json_array(v)
    if arr and (n > 0 or v._array) then
      local parts = {}
      for i = 1, n do parts[i] = json_encode(v[i], depth) end
      return "[" .. table.concat(parts, ",") .. "]"
    end
    local keys = {}
    for k, _ in pairs(v) do
      if type(k) == "string" and k ~= "_array" and k ~= "_empty_array" then
        keys[#keys + 1] = k
      end
    end
    table.sort(keys)
    local parts = {}
    for i = 1, #keys do
      local k = keys[i]
      parts[i] = json_esc_str(k) .. ":" .. json_encode(v[k], depth)
    end
    return "{" .. table.concat(parts, ",") .. "}"
  end
  return "null"
end

local function json_decode(s, max_nodes)
  if type(s) ~= "string" then return nil, "not a string" end
  local len, pos = #s, 1
  local node_limit = max_nodes or MAX_JSON_NODES
  local nodes = 0
  local function skip_ws()
    while pos <= len do
      local b = s:byte(pos)
      if b == 32 or b == 9 or b == 10 or b == 13 then pos = pos + 1 else break end
    end
  end
  local parse_val
  local function parse_str()
    pos = pos + 1 -- skip '"'
    local out = {}
    while pos <= len do
      local b = s:byte(pos)
      if b == 34 then pos = pos + 1; return table.concat(out) end
      if b < 32 then return nil, "control char in string" end
      if b == 92 then
        pos = pos + 1
        if pos > len then return nil, "eof in escape" end
        local e = s:byte(pos)
        pos = pos + 1
        if e == 34 then out[#out + 1] = '"'
        elseif e == 92 then out[#out + 1] = '\\'
        elseif e == 47 then out[#out + 1] = '/'
        elseif e == 98 then out[#out + 1] = '\b'
        elseif e == 102 then out[#out + 1] = '\f'
        elseif e == 110 then out[#out + 1] = '\n'
        elseif e == 114 then out[#out + 1] = '\r'
        elseif e == 116 then out[#out + 1] = '\t'
        elseif e == 117 then
          local hx = s:sub(pos, pos + 3)
          local cp = tonumber(hx, 16)
          if not cp or #hx ~= 4 then return nil, "bad \\u escape" end
          pos = pos + 4
          if cp < 128 then
            out[#out + 1] = string.char(cp)
          elseif cp < 2048 then
            out[#out + 1] = string.char(192 + math.floor(cp / 64), 128 + (cp % 64))
          else
            out[#out + 1] = string.char(224 + math.floor(cp / 4096), 128 + (math.floor(cp / 64) % 64), 128 + (cp % 64))
          end
        else
          return nil, "bad escape"
        end
      else
        local start = pos
        while pos <= len do
          local c = s:byte(pos)
          if c == 34 or c == 92 or c < 32 then break end
          pos = pos + 1
        end
        out[#out + 1] = s:sub(start, pos - 1)
      end
    end
    return nil, "unterminated string"
  end

  parse_val = function(depth)
    depth = (depth or 0) + 1
    if depth > 16 then return nil, "json too deep" end
    nodes = nodes + 1
    if nodes > node_limit then return nil, "json too complex" end
    skip_ws()
    if pos > len then return nil, "unexpected eof" end
    local b = s:byte(pos)
    if b == 34 then return parse_str() end
    if b == 123 then -- '{'
      pos = pos + 1
      local obj = {}
      skip_ws()
      if pos <= len and s:byte(pos) == 125 then pos = pos + 1; return obj end
      while pos <= len do
        skip_ws()
        if s:byte(pos) ~= 34 then return nil, "expected string key" end
        local k, ke = parse_str()
        if not k then return nil, ke end
        skip_ws()
        if s:byte(pos) ~= 58 then return nil, "expected ':'" end
        pos = pos + 1
        local v, ve = parse_val(depth)
        if ve then return nil, ve end
        obj[k] = v
        skip_ws()
        local sep = s:byte(pos)
        if sep == 125 then pos = pos + 1; return obj end
        if sep ~= 44 then return nil, "expected ',' or '}'" end
        pos = pos + 1
      end
      return nil, "unterminated object"
    end
    if b == 91 then -- '['
      pos = pos + 1
      local arr = {}
      skip_ws()
      if pos <= len and s:byte(pos) == 93 then pos = pos + 1; return arr end
      while pos <= len do
        local v, ve = parse_val(depth)
        if ve then return nil, ve end
        arr[#arr + 1] = v
        skip_ws()
        local sep = s:byte(pos)
        if sep == 93 then pos = pos + 1; return arr end
        if sep ~= 44 then return nil, "expected ',' or ']'" end
        pos = pos + 1
      end
      return nil, "unterminated array"
    end
    if s:sub(pos, pos + 3) == "true" then pos = pos + 4; return true end
    if s:sub(pos, pos + 4) == "false" then pos = pos + 5; return false end
    if s:sub(pos, pos + 3) == "null" then pos = pos + 4; return nil end
    if b == 45 or (b >= 48 and b <= 57) then
      local start = pos
      if b == 45 then pos = pos + 1 end
      while pos <= len do
        local c = s:byte(pos)
        if (c >= 48 and c <= 57) or c == 46 or c == 101 or c == 69 or c == 43 or c == 45 then
          pos = pos + 1
        else break end
      end
      local num = tonumber(s:sub(start, pos - 1))
      if not num then return nil, "bad number" end
      return num
    end
    return nil, "unexpected char"
  end

  local val, err = parse_val(0)
  if err then return nil, err end
  skip_ws()
  if pos <= len then return nil, "trailing garbage" end
  return val
end

-- ---- Normative SPELL/1 Line-0 Header Validation ----
local function validate_spell(src)
  if type(src) ~= "string" or #src == 0 then
    return nil, "E_BAD_HEADER: spell source must be a non-empty string"
  end
  if #src > MAX_SPELL_BYTES then
    return nil, "E_FUEL: spell source exceeds 192 KiB inline cap (seal to /c/<sha256> and pass ref for unlimited size)"
  end
  if src:find("\0", 1, true) then
    return nil, "E_BAD_HEADER: spell source contains NUL byte"
  end
  if src:sub(1, 2) ~= "#!" then
    return nil, "E_BAD_HEADER: spell source must begin with '#! <ref>'"
  end
  local nl = src:find("\n", 1, true)
  local line0 = nl and src:sub(1, nl - 1) or src
  if #line0 > BOOT_H_MAX then
    return nil, "E_BAD_HEADER: header line exceeds 4096 B"
  end
  if #line0 > 0 and line0:byte(#line0) == 13 then line0 = line0:sub(1, #line0 - 1) end
  for i = 1, #line0 do
    local b = line0:byte(i)
    if (b < 32 and b ~= 9) or b == 127 then
      return nil, "E_BAD_HEADER: control char in line-0 header"
    end
  end
  local rest = trim(line0:sub(3))
  if #rest == 0 then
    return nil, "E_BAD_HEADER: empty '#!' reference"
  end
  for i = 1, #src do
    local b = src:byte(i)
    if b < 32 and b ~= 9 and b ~= 10 and b ~= 13 then
      return nil, "E_BAD_HEADER: forbidden control byte in spell source"
    end
  end
  return true
end

local function extract_stack(src)
  local stack = {}
  local pos, len, lines = 1, #src, 0
  while pos <= len and lines < 8 do
    local nl = src:find("\n", pos, true)
    local ln = trim(nl and src:sub(pos, nl - 1) or src:sub(pos))
    if ln:sub(1, 2) ~= "#!" then break end
    local rest = trim(ln:sub(3))
    if #rest > 0 then
      local sp = rest:find("[ \t]")
      stack[#stack + 1] = sp and rest:sub(1, sp - 1) or rest
    end
    if not nl then break end
    pos = nl + 1
    lines = lines + 1
  end
  return stack
end

local function infer_spell_pins(src, stack)
  local set = {}
  local function has_stack(nm)
    if type(stack) ~= "table" then return false end
    for i = 1, #stack do
      if stack[i] == nm or stack[i] == (nm .. ".spell") then return true end
    end
    return false
  end
  if has_stack("c-kit") or has_stack("c-wasm") or has_stack("lua-wasm") or has_stack("bf-wasm") then
    set.compute = true
    set.surface = true
  end
  if has_stack("coral-room") then
    set.surface = true
    set.chan = true
  end
  if has_stack("frame") or has_stack("amber-crt") or has_stack("profile") or has_stack("tracker")
     or has_stack("arcade") or has_stack("md") or has_stack("basic") or has_stack("logo") then
    set.surface = true
  end
  if src:find("chan_send", 1, true) or src:find("chan_recv", 1, true)
     or src:find('pin "chan"', 1, true) or src:find('pins "chan"', 1, true) then
    set.chan = true
  end
  if src:find("store_get", 1, true) or src:find("store_put", 1, true) or src:find("store_del", 1, true)
     or src:find('pin "store"', 1, true) or src:find('pins "store"', 1, true) then
    set.store = true
  end
  if src:find("net_get", 1, true) or src:find("net_post", 1, true) or src:find("net_poll", 1, true)
     or src:find('pin "net"', 1, true) or src:find('pins "net"', 1, true) then
    set.net = true
  end
  if src:find("sys_boot", 1, true) or src:find("/c/", 1, true)
     or src:find('pin "cas"', 1, true) or src:find('pins "cas"', 1, true) then
    set.cas = true
  end
  if src:find('pin "compute"', 1, true) or src:find('pins "compute"', 1, true) then
    set.compute = true
  end
  if src:find('pin "surface"', 1, true) or src:find('pins "surface"', 1, true) then
    set.surface = true
  end
  local out = {}
  for k in pairs(set) do out[#out + 1] = k end
  table.sort(out)
  return out
end

-- ---- Persistent State (`ces.kv` Published Sea Only) + Ephemeral RAM Machine Cables ----
local kv = ces and ces.kv or nil
local state = {
  assets          = {},
  assets_rev      = DEFAULT_ASSETS_REV,
  sea             = {},          -- newest-first array of published Sea entry tables (<= MAX_SEA_RING)
  peers           = {},          -- newest-first bounded federated peer/archive/wind registry (<= MAX_PEERS)
  sea_rev         = 0,           -- bumped on every publish / purge / prune / asset change for O(1) /atlas cache
  machines        = {},          -- RAM-only machine_id -> { seq, current = meta, last_ack?, cast_tokens, cast_last_us }
  machine_order   = {},          -- newest-first LRU of RAM machine states (<= MAX_MACHINES)
  stage           = {},          -- RAM-only sha256 -> src for live >12 KiB casts (0 KV rent)
  stage_order     = {},          -- newest-first LRU of staged hashes (<= MAX_STAGE_BLOBS)
  stage_bytes     = 0,           -- Total bytes held across `state.stage` (<= MAX_STAGE_BYTES)
  snaps           = {},          -- RAM-only live browser vision snapshots: machine_id -> snap
  snap_order      = {},          -- newest-first LRU machine IDs (<= MAX_LIVE_SNAPS)
  public_paused   = false,
  cast_tokens     = CAST_BURST,
  cast_last_us    = now_us(),
  publish_tokens  = PUBLISH_BURST,
  publish_last_us = now_us(),
  peer_tokens     = PEER_BURST,
  peer_last_us    = now_us(),
  kv_dep_day      = math.floor(now_us() / (86400 * 1000000)),
  kv_dep_count    = 0,
  stats           = { http = 0, casts = 0, publishes = 0, ws_opens = 0, ws_msgs = 0, atlas_cache_hits = 0 },
}

for k, v in pairs(DEFAULT_ASSETS) do state.assets[k] = v end

local function kv_get_json(key)
  if not kv then return nil end
  local raw = kv:get(key)
  if type(raw) ~= "string" or #raw == 0 then return nil end
  local val = json_decode(raw, 8192)
  return val
end

local function key_needs_deposit(key)
  if not kv then return false end
  local st = kv:stat(key)
  if (not st) or (not st.exists) then return true end
  return (st.ttl_s ~= nil and st.ttl_s < 3 * 86400)
end

local function kv_put_safe(key, val_str, deposit)
  if not kv then return true, nil, 0 end
  local st = kv:stat(key)
  local dep = 0
  if (not st) or (not st.exists) then
    dep = deposit or KEY_DEPOSIT_RAW
  elseif st.ttl_s and st.ttl_s < 3 * 86400 then
    dep = deposit or KEY_DEPOSIT_RAW
  end
  local ok, err
  local spent_dep = 0
  if dep > 0 then
    ok, err = kv:put(key, val_str, dep)
    if ok then
      spent_dep = dep
    else
      ok, err = kv:put(key, val_str, 0)
      spent_dep = 0
    end
  else
    ok, err = kv:put(key, val_str)
  end
  return ok, err, spent_dep
end

local function load_state()
  local a = kv_get_json("sys:assets")
  if type(a) == "table" then
    local kv_rev = tonumber(a._rev) or 0
    if kv_rev >= DEFAULT_ASSETS_REV and is_hex64(a.wasm) and is_hex64(a.host) and is_hex64(a.pack) then
      state.assets.wasm = a.wasm
      state.assets.host = a.host
      state.assets.pack = a.pack
      state.assets_rev = kv_rev
    end
  end
  local cfg = kv_get_json("sys:cfg")
  if type(cfg) == "table" then
    state.public_paused = (cfg.public_paused == true)
  end
  local idx = kv_get_json("sea:idx")
  if type(idx) == "table" then
    state.sea = idx
  end
  local pidx = kv_get_json("peers:idx")
  if type(pidx) == "table" then
    state.peers = {}
    for i = 1, math.min(#pidx, MAX_PEERS) do
      if type(pidx[i]) == "table" and type(pidx[i].ref) == "string" and type(pidx[i].kind) == "string" then
        state.peers[#state.peers + 1] = pidx[i]
      end
    end
  end
  state.sea_rev = state.sea_rev + 1
end

local function is_sha_referenced(sha)
  for i = 1, #state.sea do
    if state.sea[i].sha256 == sha then return true end
  end
  return false
end

local function save_sea_index()
  local payload = (#state.sea > 0) and state.sea or { _empty_array = true }
  return kv_put_safe("sea:idx", json_encode(payload), KEY_DEPOSIT_RAW)
end

local function save_peers_index()
  local payload = (#state.peers > 0) and state.peers or { _empty_array = true }
  return kv_put_safe("peers:idx", json_encode(payload), KEY_DEPOSIT_RAW)
end

local function has_ctrl_bytes(s)
  for i = 1, #s do
    local b = s:byte(i)
    if b < 32 or b == 127 then return true end
  end
  return false
end

local function is_public_peer_host(host)
  if type(host) ~= "string" or #host == 0 or #host > 128 then return false end
  local h = host:lower()
  if h:find(":", 1, true) or h:find("[", 1, true) or h:find("]", 1, true) then return false end
  if h:find("..", 1, true) or not h:find(".", 1, true) then return false end
  if not h:match("^[a-z0-9.-]+$") then return false end
  local b1, bn = h:byte(1), h:byte(#h)
  if b1 == 46 or b1 == 45 or bn == 46 or bn == 45 then return false end
  if h == "localhost" or h:sub(-10) == ".localhost" or h:sub(-6) == ".local"
     or h:sub(-9) == ".internal" or h:sub(-10) == ".home.arpa" then
    return false
  end
  -- Reject pure numeric / hex / octal IP notations (e.g. 2130706433, 0x7f000001, 0177.0.0.1)
  local all_num = true
  local segs = {}
  local pos = 1
  while pos <= #h do
    local dot = h:find(".", pos, true)
    local seg = dot and h:sub(pos, dot - 1) or h:sub(pos)
    segs[#segs + 1] = seg
    if not (seg:match("^[0-9]+$") or seg:match("^0x[0-9a-f]+$")) then
      all_num = false
    end
    if not dot then break end
    pos = dot + 1
  end
  if all_num then
    if #segs ~= 4 then return false end
    local oct = {}
    for i = 1, 4 do
      local sg = segs[i]
      if not sg:match("^[0-9]+$") then return false end
      if #sg > 1 and sg:byte(1) == 48 then return false end -- reject octal
      local n = tonumber(sg)
      if not n or n < 0 or n > 255 then return false end
      oct[i] = n
    end
    local a, b, c = oct[1], oct[2], oct[3]
    if a == 0 or a == 10 or a == 127 or a >= 224 then return false end
    if a == 169 and b == 254 then return false end
    if a == 172 and b >= 16 and b <= 31 then return false end
    if a == 192 and b == 168 then return false end
    if a == 100 and b >= 64 and b <= 127 then return false end
    if a == 192 and b == 0 and (c == 0 or c == 2) then return false end
    if a == 198 and (b == 18 or b == 19 or (b == 51 and c == 100)) then return false end
    if a == 203 and b == 0 and c == 113 then return false end
  end
  return true
end

local function validate_peer_entry(body)
  if type(body) ~= "table" then return nil, "E_BAD_JSON: expected JSON object" end
  local kind = trim(tostring(body.kind or "")):lower()
  if kind ~= "service" and kind ~= "archive" and kind ~= "wind" then
    return nil, "E_BAD_PEER: kind must be service, archive, or wind"
  end
  if type(body.ref) ~= "string" then
    return nil, "E_BAD_PEER: ref must be a string"
  end
  local ref = trim(body.ref)
  if #ref == 0 or #ref > MAX_PEER_REF_BYTES then
    return nil, "E_BAD_PEER: ref must be 1..256 bytes"
  end
  if has_ctrl_bytes(ref) or ref:find("[ \t\r\n]") or ref:find("\\", 1, true) then
    return nil, "E_BAD_PEER: illegal whitespace or control bytes in ref"
  end
  local ref_lo = ref:lower()
  if ref_lo:find("..", 1, true) or ref_lo:find("%2e", 1, true)
     or ref_lo:find("%2f", 1, true) or ref_lo:find("%5c", 1, true) then
    return nil, "E_BAD_PEER: path traversal rejected"
  end

  if kind == "service" then
    if ref:sub(1, 8) ~= "https://" then
      return nil, "E_BAD_PEER: service ref must use https://"
    end
    local rest = ref:sub(9)
    if rest:find("?", 1, true) or rest:find("#", 1, true) or rest:find("@", 1, true) then
      return nil, "E_BAD_PEER: service ref must not contain credentials, query, or fragment"
    end
    local slash = rest:find("/", 1, true)
    local authority = slash and rest:sub(1, slash - 1) or rest
    local path_part = slash and rest:sub(slash) or ""
    local host, port = parse_host_port(authority)
    if not host or not is_public_peer_host(host) then
      return nil, "E_BAD_PEER: service host must be a public domain or public IPv4"
    end
    if #path_part > 0 then
      if path_part:find("//", 1, true) or path_part:find("%", 1, true) or not path_part:match("^[A-Za-z0-9/._~@%-]+$") then
        return nil, "E_BAD_PEER: invalid service URL path"
      end
      while #path_part > 1 and path_part:byte(#path_part) == 47 do
        path_part = path_part:sub(1, #path_part - 1)
      end
      if path_part == "/" then path_part = "" end
    end
    ref = "https://" .. host .. (port and (":" .. port) or "") .. path_part
  elseif kind == "archive" then
    if ref:sub(1, 3) ~= "/k/" then
      return nil, "E_BAD_PEER: archive ref must be /k/<64-hex>/<label>"
    end
    local pub = ref:sub(4, 67)
    if not is_hex64(pub) or ref:byte(68) ~= 47 then
      return nil, "E_BAD_PEER: archive ref must be /k/<64-hex>/<label>"
    end
    local lbl = ref:sub(69)
    if #lbl < 1 or #lbl > 64 or lbl == "." or lbl == ".." or not lbl:match("^[A-Za-z0-9._-]+$") then
      return nil, "E_BAD_PEER: invalid archive head label"
    end
  elseif kind == "wind" then
    if ref:sub(1, 10) ~= "lichen:r1:" then
      return nil, "E_BAD_PEER: wind ref must be a lichen:r1:... invite"
    end
    local tok = ref:sub(11)
    if #tok < 16 or not tok:match("^[A-Za-z0-9_-]+$") then
      return nil, "E_BAD_PEER: malformed lichen:r1 invite token"
    end
  end

  local label = ""
  if body.label ~= nil then
    if type(body.label) ~= "string" then return nil, "E_BAD_PEER: label must be a string" end
    label = trim(body.label)
    if #label > MAX_PEER_LABEL_BYTES or has_ctrl_bytes(label) then
      return nil, "E_BAD_PEER: label must be <= 64 printable bytes"
    end
  end

  local by = ""
  if body.by ~= nil then
    if type(body.by) ~= "string" then return nil, "E_BAD_PEER: by must be a string" end
    by = trim(body.by)
    if #by > MAX_PEER_BY_BYTES or has_ctrl_bytes(by) then
      return nil, "E_BAD_PEER: by must be <= 64 printable bytes"
    end
  end

  return { kind = kind, ref = ref, label = label, by = by }, nil
end

local function list_peers(kind_filter)
  local kf = (type(kind_filter) == "string" and #kind_filter > 0) and kind_filter:lower() or nil
  local out = {}
  for i = 1, #state.peers do
    local p = state.peers[i]
    if not kf or p.kind == kf then
      out[#out + 1] = {
        kind = p.kind,
        ref = p.ref,
        label = p.label or "",
        by = p.by or "",
        ts = tonumber(p.ts) or 0,
        pinned = p.pinned == true or nil,
      }
    end
  end
  return out
end

local rock_peers_cache = { ts_us = -1, rock_self = nil, rock_peers = {} }

local function get_live_rock_topology()
  local now = now_us()
  if rock_peers_cache.ts_us >= 0 and (now - rock_peers_cache.ts_us) < ROCK_PEERS_TTL_US then
    return rock_peers_cache.rock_self, rock_peers_cache.rock_peers
  end
  local self_info = nil
  if type(ces) == "table" and type(ces.server_info) == "function" then
    local ok_s, si = pcall(ces.server_info)
    if ok_s and type(si) == "table" then
      local spk = si.pubkey or si.server_pubkey or ""
      if type(spk) == "string" and #spk == 32 then spk = tohex(spk) end
      local sname = trim(tostring(si.server_name or ""))
      if #sname > 128 or has_ctrl_bytes(sname) then sname = "" end
      self_info = {
        server_name = sname,
        rpc_port = tonumber(si.rpc_port) or 0,
        pubkey = (type(spk) == "string" and is_hex64(spk:lower())) and spk:lower() or "",
      }
    end
  end
  local rp = {}
  if type(ces) == "table" and type(ces.peers) == "function" then
    local ok_p, raw_p = pcall(ces.peers)
    if ok_p and type(raw_p) == "table" then
      for i = 1, math.min(#raw_p, MAX_ROCK_PEERS) do
        local p = raw_p[i]
        if type(p) == "table" then
          local addr = trim(tostring(p.address or p.endpoint or ""))
          if #addr > 0 and #addr <= 128 and not has_ctrl_bytes(addr) then
            local pk = p.pubkey or ""
            if type(pk) == "string" and #pk == 32 then pk = tohex(pk) end
            rp[#rp + 1] = {
              address = addr,
              pubkey = (type(pk) == "string" and is_hex64(pk:lower())) and pk:lower() or "",
              reachable = (p.reachable == true),
              verified = (p.verified == true),
            }
          end
        end
      end
    end
  end
  rock_peers_cache.ts_us = now
  rock_peers_cache.rock_self = self_info
  rock_peers_cache.rock_peers = rp
  return self_info, rp
end

local function stage_put(sha, src)
  local prev = state.stage[sha]
  if prev ~= nil then
    state.stage_bytes = math.max(0, state.stage_bytes - #prev)
  end
  state.stage[sha] = src
  state.stage_bytes = state.stage_bytes + #src
  for i = #state.stage_order, 1, -1 do
    if state.stage_order[i] == sha then table.remove(state.stage_order, i) end
  end
  table.insert(state.stage_order, 1, sha)
  while #state.stage_order > MAX_STAGE_BLOBS
     or (state.stage_bytes > MAX_STAGE_BYTES and #state.stage_order > 1) do
    local old = table.remove(state.stage_order)
    if old then
      local osrc = state.stage[old]
      if osrc then state.stage_bytes = math.max(0, state.stage_bytes - #osrc) end
      state.stage[old] = nil
    end
  end
end

local function consume_publish_token()
  local now = now_us()
  local elapsed_s = math.max(0, (now - state.publish_last_us) / 1000000)
  state.publish_last_us = now
  state.publish_tokens = math.min(PUBLISH_BURST, state.publish_tokens + elapsed_s * (PUBLISH_RATE_PER_MIN / 60))
  if state.publish_tokens < 1 then return false end
  state.publish_tokens = state.publish_tokens - 1
  return true
end

local function consume_peer_token()
  local now = now_us()
  local elapsed_s = math.max(0, (now - state.peer_last_us) / 1000000)
  state.peer_last_us = now
  state.peer_tokens = math.min(PEER_BURST, state.peer_tokens + (elapsed_s * PEER_RATE_PER_MIN) / 60)
  if state.peer_tokens < 1 then return false end
  state.peer_tokens = state.peer_tokens - 1
  return true
end

local function find_oldest_unpinned_peer_idx()
  for i = #state.peers, 1, -1 do
    if state.peers[i].pinned ~= true then return i end
  end
  return nil
end

local function check_daily_kv_deposit(is_owner_call)
  local day = math.floor(now_us() / (86400 * 1000000))
  if day ~= state.kv_dep_day then
    state.kv_dep_day = day
    state.kv_dep_count = 0
  end
  if is_owner_call then return true end
  return state.kv_dep_count < MAX_DAILY_KV_DEPOSITS
end

local function record_daily_kv_deposit()
  local day = math.floor(now_us() / (86400 * 1000000))
  if day ~= state.kv_dep_day then
    state.kv_dep_day = day
    state.kv_dep_count = 0
  end
  state.kv_dep_count = state.kv_dep_count + 1
end

local function perform_peer_announce(body, is_owner_call)
  local clean, verr = validate_peer_entry(body)
  if not clean then return nil, 400, verr end
  if state.public_paused and not is_owner_call then
    return nil, 503, "E_PAUSED: public publishing is paused by service owner"
  end

  -- Exact duplicate & pinned-overwrite check (0 tokens, 0 KV writes when denied/unchanged)
  local existing_idx = nil
  for i = 1, #state.peers do
    if state.peers[i].ref == clean.ref then
      existing_idx = i
      break
    end
  end
  if existing_idx then
    local ex = state.peers[existing_idx]
    if ex.pinned == true and not is_owner_call then
      return nil, 403, "E_FORBIDDEN: peer entry is pinned by service owner"
    end
    local want_pinned = is_owner_call and (body.pinned ~= false) or (ex.pinned == true)
    if ex.kind == clean.kind and (ex.label or "") == clean.label and (ex.by or "") == clean.by
       and (ex.pinned == true) == want_pinned then
      return { ok = true, duplicate = true, peer = ex, count = #state.peers }, 200, nil
    end
  end

  if not is_owner_call and not existing_idx and #state.peers >= MAX_PEERS and not find_oldest_unpinned_peer_idx() then
    return nil, 503, "E_PEERS_FULL: all 32 peer slots are pinned"
  end

  if not is_owner_call then
    if key_needs_deposit("peers:idx") and not check_daily_kv_deposit(false) then
      return nil, 429, "E_DAILY_LIMIT: daily public publish deposit budget reached"
    end
    if not consume_peer_token() then
      return nil, 429, "E_RATE_LIMIT: peer announce rate limit exceeded; retry shortly"
    end
  end

  local prev_peers = {}
  for i = 1, #state.peers do prev_peers[i] = state.peers[i] end

  local is_pinned = is_owner_call and (body.pinned ~= false)
  local entry = {
    kind = clean.kind,
    ref = clean.ref,
    label = clean.label,
    by = clean.by,
    ts = now_ms(),
    pinned = is_pinned and true or nil,
  }
  if existing_idx then
    table.remove(state.peers, existing_idx)
  end
  table.insert(state.peers, 1, entry)
  while #state.peers > MAX_PEERS do
    local vidx = find_oldest_unpinned_peer_idx()
    if vidx then
      table.remove(state.peers, vidx)
    else
      table.remove(state.peers)
    end
  end

  local ok_kv, err_kv, spent_dep = save_peers_index()
  if not ok_kv then
    state.peers = prev_peers
    return nil, 503, "E_STORAGE_UNAVAILABLE: " .. tostring(err_kv or "kv put failed")
  end
  if not is_owner_call and (spent_dep or 0) > 0 then
    record_daily_kv_deposit()
  end
  return { ok = true, peer = entry, count = #state.peers }, 200, nil
end

-- ---- Live WebSocket Ephemeral Machine Cables + Orthogonal Multiplayer `chan` Topics ----
local ws_machines = {}   -- machine_id -> { [ws_id] = ws_obj }
local ws_machine_count = 0
local ws_topics = {}     -- topic -> { [ws_id] = ws_obj }
local ws_topic_count = 0

-- Bounded single-call `look` waiters (`ces.chan()`)
local next_snap_req_id = 0
local snap_waiters = {}     -- machine_id -> { [req_id] = { ch = chan, req_id = id, crop = tbl|nil } }
local snap_waiter_count = 0

local function register_snap_waiter(mid, req_id, req_crop)
  if not (ces and ces.chan) then return nil end
  if snap_waiter_count >= MAX_SNAP_WAITERS then return nil end
  local ok, ch = pcall(ces.chan)
  if not ok or not ch then return nil end
  local by_m = snap_waiters[mid]
  if not by_m then
    by_m = {}
    snap_waiters[mid] = by_m
  end
  local w = { ch = ch, req_id = req_id, crop = req_crop }
  by_m[req_id] = w
  snap_waiter_count = snap_waiter_count + 1
  return w
end

local function remove_snap_waiter(mid, req_id)
  local by_m = snap_waiters[mid]
  if not by_m or not by_m[req_id] then return end
  local w = by_m[req_id]
  by_m[req_id] = nil
  snap_waiter_count = math.max(0, snap_waiter_count - 1)
  if next(by_m) == nil then snap_waiters[mid] = nil end
  pcall(w.ch.close, w.ch)
end

local function wake_snap_waiters(mid, snap, req_id)
  local by_m = snap_waiters[mid]
  if not by_m then return end
  if req_id and req_id > 0 and by_m[req_id] then
    local w = by_m[req_id]
    by_m[req_id] = nil
    snap_waiter_count = math.max(0, snap_waiter_count - 1)
    if next(by_m) == nil then snap_waiters[mid] = nil end
    pcall(w.ch.send, w.ch, snap)
    pcall(w.ch.close, w.ch)
    return
  end
  local wake_ids = {}
  for rid, w in pairs(by_m) do
    if (not w.crop and not snap.crop) or (req_id == 0 and not w.crop) then
      wake_ids[#wake_ids + 1] = rid
    end
  end
  for i = 1, #wake_ids do
    local rid = wake_ids[i]
    local w = by_m[rid]
    if w then
      by_m[rid] = nil
      snap_waiter_count = math.max(0, snap_waiter_count - 1)
      pcall(w.ch.send, w.ch, snap)
      pcall(w.ch.close, w.ch)
    end
  end
  if next(by_m) == nil then snap_waiters[mid] = nil end
end

local function close_machine_snap_waiters(mid)
  local by_m = snap_waiters[mid]
  if not by_m then return end
  snap_waiters[mid] = nil
  for _, w in pairs(by_m) do
    snap_waiter_count = math.max(0, snap_waiter_count - 1)
    pcall(w.ch.close, w.ch)
  end
end

-- Bounded RAM-only MCP <-> Browser RPC waiters (`ces.chan()`, 0 KV rent!)
local next_rpc_req_id = 0
local rpc_waiters = {}      -- machine_id -> { [req_id] = { ch = chan, req_id = id, op = op } }
local rpc_waiter_count = 0

local function register_rpc_waiter(mid, req_id, op)
  if not (ces and ces.chan) then return nil end
  if rpc_waiter_count >= MAX_RPC_WAITERS then return nil end
  local ok, ch = pcall(ces.chan)
  if not ok or not ch then return nil end
  local by_m = rpc_waiters[mid]
  if not by_m then
    by_m = {}
    rpc_waiters[mid] = by_m
  end
  local w = { ch = ch, req_id = req_id, op = op }
  by_m[req_id] = w
  rpc_waiter_count = rpc_waiter_count + 1
  return w
end

local function remove_rpc_waiter(mid, req_id)
  local by_m = rpc_waiters[mid]
  if not by_m or not by_m[req_id] then return end
  local w = by_m[req_id]
  by_m[req_id] = nil
  rpc_waiter_count = math.max(0, rpc_waiter_count - 1)
  if next(by_m) == nil then rpc_waiters[mid] = nil end
  pcall(w.ch.close, w.ch)
end

local function wake_rpc_waiter(mid, req_id, res_obj)
  local by_m = rpc_waiters[mid]
  if not by_m or not by_m[req_id] then return false end
  local w = by_m[req_id]
  by_m[req_id] = nil
  rpc_waiter_count = math.max(0, rpc_waiter_count - 1)
  if next(by_m) == nil then rpc_waiters[mid] = nil end
  pcall(w.ch.send, w.ch, res_obj)
  pcall(w.ch.close, w.ch)
  return true
end

local function close_machine_rpc_waiters(mid)
  local by_m = rpc_waiters[mid]
  if not by_m then return end
  rpc_waiters[mid] = nil
  for _, w in pairs(by_m) do
    rpc_waiter_count = math.max(0, rpc_waiter_count - 1)
    pcall(w.ch.close, w.ch)
  end
end

local function count_table(t)
  local n = 0
  for _ in pairs(t) do n = n + 1 end
  return n
end

local function touch_machine(mid)
  local m = state.machines[mid]
  if not m then
    m = { seq = 0, cast_tokens = MACH_CAST_BURST, cast_last_us = now_us() }
    state.machines[mid] = m
  end
  for i = #state.machine_order, 1, -1 do
    if state.machine_order[i] == mid then table.remove(state.machine_order, i) end
  end
  table.insert(state.machine_order, 1, mid)
  while #state.machine_order > MAX_MACHINES do
    local evict_idx = nil
    for i = #state.machine_order, 2, -1 do
      if not ws_machines[state.machine_order[i]] then evict_idx = i; break end
    end
    if not evict_idx then break end
    local old_id = table.remove(state.machine_order, evict_idx)
    state.machines[old_id] = nil
    state.snaps[old_id] = nil
  end
  return m
end

local function consume_cast_tokens(mid)
  local now = now_us()
  local g_elapsed = math.max(0, (now - state.cast_last_us) / 1000000)
  state.cast_last_us = now
  state.cast_tokens = math.min(CAST_BURST, state.cast_tokens + g_elapsed * (CAST_RATE_PER_MIN / 60))

  local m = touch_machine(mid)
  local m_elapsed = math.max(0, (now - (m.cast_last_us or now)) / 1000000)
  m.cast_last_us = now
  m.cast_tokens = math.min(MACH_CAST_BURST, (m.cast_tokens or MACH_CAST_BURST) + m_elapsed * (MACH_CAST_RATE_PER_MIN / 60))

  if state.cast_tokens < 1 or m.cast_tokens < 1 then return false end
  state.cast_tokens = state.cast_tokens - 1
  m.cast_tokens = m.cast_tokens - 1
  return true
end

local function send_to_peers(peers, obj, except_id)
  if not peers then return 0 end
  local payload = json_encode(obj)
  if #payload > MAX_WS_FRAME then return 0 end
  local sent = 0
  local dead = {}
  for id, ws in pairs(peers) do
    if id ~= except_id then
      local ok, err = ws.send(payload)
      if ok then
        sent = sent + 1
      elseif err ~= "tx_backpressure" and err ~= "payload too large" then
        dead[#dead + 1] = ws
      end
    end
  end
  for i = 1, #dead do dead[i].close() end
  return sent
end

local function machine_broadcast(mid, obj, except_id)
  local peers = ws_machines[mid]
  if peers then
    local now = now_us()
    for _, ws in pairs(peers) do ws.last_us = now end
  end
  return send_to_peers(peers, obj, except_id)
end

local function send_to_one_machine_peer(mid, payload)
  local peers = ws_machines[mid]
  if not peers then return false end
  local list = {}
  for _, ws in pairs(peers) do list[#list + 1] = ws end
  table.sort(list, function(a, b) return (a.last_us or 0) > (b.last_us or 0) end)
  local dead = {}
  local sent = false
  local now = now_us()
  for i = 1, #list do
    local ws = list[i]
    ws.last_us = now
    local ok, err = ws.send(payload)
    if ok then
      sent = true
      break
    elseif err ~= "tx_backpressure" and err ~= "payload too large" then
      dead[#dead + 1] = ws
    end
  end
  for i = 1, #dead do dead[i].close() end
  return sent
end

local function call_machine_rpc(mid, op, args)
  local tabs = ws_machines[mid] and count_table(ws_machines[mid]) or 0
  if tabs == 0 then
    return nil, "E_NO_TAB: no live browser tab connected for machine " .. mid
  end
  next_rpc_req_id = next_rpc_req_id + 1
  local req_id = next_rpc_req_id
  local wire = json_encode({
    type = "rpc_req",
    req_id = req_id,
    op = op,
    args = args or {},
  })
  if #wire > MAX_WS_FRAME then
    return nil, "E_PAYLOAD_TOO_LARGE: rpc_req exceeds 32 KiB WS frame cap"
  end
  local waiter = register_rpc_waiter(mid, req_id, op)
  if not waiter then
    return nil, "E_BUSY: max concurrent RPC waiters reached"
  end
  if not send_to_one_machine_peer(mid, wire) then
    remove_rpc_waiter(mid, req_id)
    return nil, "E_DISCONNECTED: failed to send rpc_req to browser tab"
  end
  local res = waiter.ch:recv(RPC_WAIT_MS)
  remove_rpc_waiter(mid, req_id)
  if type(res) ~= "table" then
    local now_tabs = ws_machines[mid] and count_table(ws_machines[mid]) or 0
    if now_tabs == 0 then
      return nil, "E_DISCONNECTED: browser tab disconnected before RPC reply"
    end
    return nil, "E_TIMEOUT: browser tab did not reply within " .. tostring(RPC_WAIT_MS) .. " ms"
  end
  return res, nil
end

local function topic_leave(ws, tp)
  if not ws or not ws.topics or not ws.topics[tp] then return end
  ws.topics[tp] = nil
  if ws.topic_order then
    for i = #ws.topic_order, 1, -1 do
      if ws.topic_order[i] == tp then table.remove(ws.topic_order, i) end
    end
  end
  local peers = ws_topics[tp]
  if peers and peers[ws.id] then
    peers[ws.id] = nil
    if count_table(peers) == 0 then
      ws_topics[tp] = nil
      ws_topic_count = math.max(0, ws_topic_count - 1)
    end
  end
end

local function topic_join(ws, topic)
  topic = tostring(topic or ""):sub(1, 96)
  if #topic == 0 then return false end
  ws.topic_order = ws.topic_order or {}
  if ws.topics[topic] then
    for i = #ws.topic_order, 1, -1 do
      if ws.topic_order[i] == topic then table.remove(ws.topic_order, i) end
    end
    table.insert(ws.topic_order, 1, topic)
    return true
  end
  while #ws.topic_order >= MAX_TOPICS_PER_WS do
    local oldest = ws.topic_order[#ws.topic_order]
    topic_leave(ws, oldest)
  end
  local peers = ws_topics[topic]
  if not peers then
    if ws_topic_count >= MAX_TOPICS then return false end
    peers = {}
    ws_topics[topic] = peers
    ws_topic_count = ws_topic_count + 1
  end
  if count_table(peers) >= MAX_PEERS_PER_TOPIC then return false end
  peers[ws.id] = ws
  ws.topics[topic] = true
  table.insert(ws.topic_order, 1, topic)
  return true
end

local function topic_leave_all(ws)
  if not ws or not ws.topics then return end
  for tp, _ in pairs(ws.topics) do
    local peers = ws_topics[tp]
    if peers and peers[ws.id] then
      peers[ws.id] = nil
      if count_table(peers) == 0 then
        ws_topics[tp] = nil
        ws_topic_count = math.max(0, ws_topic_count - 1)
      end
    end
  end
  ws.topics = {}
  ws.topic_order = {}
end

-- ---- Ephemeral Live Cast to One Machine Cable (0 KV Rent!) ----
local function perform_cast(mid, body, is_owner_call)
  if not is_valid_machine(mid) then
    return nil, 400, "E_BAD_MACHINE: machine_id must be 16..32 lowercase hex chars"
  end
  if not is_owner_call and state.public_paused then
    return nil, 503, "E_PAUSED: public casting is temporarily paused"
  end
  if type(body) ~= "table" then
    return nil, 400, "E_BAD_JSON: expected JSON object"
  end

  local cas_ref = (type(body.ref) == "string" and (body.source == nil or body.source == "")) and trim(body.ref) or ""
  if #cas_ref > 0 then
    local sha_ref = cas_ref:gsub("^/c/", ""):gsub("^blob/", ""):gsub("^stage/", "")
    if not is_hex64(sha_ref) then
      return nil, 400, "E_BAD_HEADER: ref must be /c/<64-hex-sha256>"
    end
    if not is_owner_call and not consume_cast_tokens(mid) then
      return nil, 429, "E_RATE_LIMIT: cast rate limit reached; try again shortly"
    end
    local m = touch_machine(mid)
    local next_seq = (m.seq or 0) + 1
    local name = tostring(body.name or ("c-" .. sha_ref:sub(1, 10) .. ".spell")):sub(1, 64)
    local title = tostring(body.title or name):sub(1, 96)
    local caption = tostring(body.caption or ""):sub(1, 200)
    local ts_ms = now_ms()
    local meta = {
      machine_id = mid,
      seq = next_seq,
      updated_ms = ts_ms,
      name = name,
      title = title,
      caption = caption,
      sha256 = sha_ref,
      true_name = "/c/" .. sha_ref,
      ref = "/c/" .. sha_ref,
      bytes = 0,
      stack = { _empty_array = true },
      extra_spells = {},
    }
    m.seq = next_seq
    m.current = meta
    m.last_ack = nil
    state.snaps[mid] = nil
    state.stats.casts = state.stats.casts + 1
    local notified = machine_broadcast(mid, {
      type = "cast",
      machine_id = mid,
      seq = next_seq,
      sha256 = sha_ref,
      true_name = "/c/" .. sha_ref,
      ref = "/c/" .. sha_ref,
      name = name,
      title = title,
      caption = caption,
    }, nil)
    return {
      ok = true,
      machine_id = mid,
      seq = next_seq,
      sha256 = sha_ref,
      true_name = "/c/" .. sha_ref,
      ref = "/c/" .. sha_ref,
      notified_tabs = notified,
    }, 200
  end

  local src = body.source
  local ok_v, err_v = validate_spell(src)
  if not ok_v then return nil, 400, err_v end

  local validated_extras = {}
  if type(body.extra_spells) == "table" then
    local n_ex = 0
    for ek, ev in pairs(body.extra_spells) do
      n_ex = n_ex + 1
      if n_ex > MAX_EXTRA_SPELLS then
        return nil, 400, "E_FUEL: too many extra_spells (max 8)"
      end
      local esrc = (type(ev) == "table" and ev.source) or ev
      local eok, eerr = validate_spell(esrc)
      if not eok then return nil, 400, eerr end
      validated_extras[tostring(ek)] = esrc
    end
  end

  if not is_owner_call and not consume_cast_tokens(mid) then
    return nil, 429, "E_RATE_LIMIT: cast rate limit reached; try again shortly"
  end

  local extra_sealed = {}
  for ek, esrc in pairs(validated_extras) do
    local esha = sha256_hex(esrc)
    stage_put(esha, esrc)
    extra_sealed[ek] = { sha256 = esha, true_name = "/c/" .. esha, ref = "stage/" .. esha }
  end

  local sha = sha256_hex(src)
  stage_put(sha, src)

  local m = touch_machine(mid)
  local next_seq = (m.seq or 0) + 1
  local stack = extract_stack(src)
  local name = tostring(body.name or "program.spell"):sub(1, 64)
  local title = tostring(body.title or name):sub(1, 96)
  local caption = tostring(body.caption or ""):sub(1, 200)
  local ts_ms = now_ms()

  local meta = {
    machine_id = mid,
    seq = next_seq,
    updated_ms = ts_ms,
    name = name,
    title = title,
    caption = caption,
    sha256 = sha,
    true_name = "/c/" .. sha,
    ref = "stage/" .. sha,
    bytes = #src,
    stack = stack,
    extra_spells = extra_sealed,
  }
  m.seq = next_seq
  m.current = meta
  m.last_ack = nil
  state.snaps[mid] = nil

  state.stats.casts = state.stats.casts + 1
  local ws_msg = {
    type = "cast",
    machine_id = mid,
    seq = next_seq,
    sha256 = sha,
    true_name = "/c/" .. sha,
    ref = "stage/" .. sha,
    name = name,
    title = title,
    caption = caption,
    extra_spells = extra_sealed,
  }
  if #src <= 12288 then
    ws_msg.source = src
    if #json_encode(ws_msg) > MAX_WS_FRAME then
      ws_msg.source = nil
    end
  end
  local notified = machine_broadcast(mid, ws_msg, nil)

  return {
    ok = true,
    machine_id = mid,
    seq = next_seq,
    sha256 = sha,
    true_name = "/c/" .. sha,
    ref = "stage/" .. sha,
    bytes = #src,
    stack = stack,
    notified_tabs = notified,
  }, 200
end

local function find_oldest_unpinned_idx()
  for i = #state.sea, 1, -1 do
    if state.sea[i].pinned ~= true then return i end
  end
  return nil
end

-- ---- Immutable Public Publish (Seals into `ces.kv` + World Map Atlas -> Returns `#c=<sha256>` Share URL!) ----
local function perform_publish(body, origin_base, is_owner_call)
  if not is_owner_call and state.public_paused then
    return nil, 503, "E_PAUSED: public publishing is temporarily paused"
  end
  if type(body) ~= "table" then
    return nil, 400, "E_BAD_JSON: expected JSON object"
  end

  local src = body.source
  local ok_v, err_v = validate_spell(src)
  if not ok_v then return nil, 400, err_v end

  local sha = sha256_hex(src)
  local existing_entry = nil
  for i = 1, #state.sea do
    if state.sea[i].sha256 == sha then
      existing_entry = state.sea[i]
      break
    end
  end
  local kv_st = kv and kv:stat("b:" .. sha) or nil
  local already_in_kv = (kv_st ~= nil and kv_st.exists == true)

  -- Duplicate sha already present in Sea + KV: return idempotently with 0 token & 0 KV deposit cost!
  if existing_entry and (not kv or already_in_kv) then
    if is_owner_call and body.pinned ~= false and existing_entry.pinned ~= true then
      existing_entry.pinned = true
      state.sea_rev = state.sea_rev + 1
      save_sea_index()
    end
    return {
      ok = true,
      duplicate = true,
      pinned = existing_entry.pinned == true,
      sha256 = sha,
      true_name = "/c/" .. sha,
      ref = "blob/" .. sha,
      blob_url = origin_base .. "/blob/" .. sha,
      share_url = origin_base .. "/#c=" .. sha,
      name = existing_entry.name or tostring(body.name or "program.spell"):sub(1, 64),
      title = existing_entry.title or tostring(body.title or existing_entry.name or "program.spell"):sub(1, 96),
      bytes = existing_entry.bytes or #src,
      updated_ms = existing_entry.updated_ms or now_ms(),
      stack = existing_entry.stack or extract_stack(src),
    }, 200
  end

  if not is_owner_call and not existing_entry and #state.sea >= MAX_SEA_RING and not find_oldest_unpinned_idx() then
    return nil, 503, "E_SEA_FULL: all 64 sea slots are pinned"
  end

  if not is_owner_call then
    if not already_in_kv and not check_daily_kv_deposit(false) then
      return nil, 429, "E_DAILY_LIMIT: daily publish KV deposit limit reached; try again later"
    end
    if not consume_publish_token() then
      return nil, 429, "E_RATE_LIMIT: publish rate limit reached; try again shortly"
    end
  end

  if not already_in_kv then
    local pok, perr = kv_put_safe("b:" .. sha, src, KEY_DEPOSIT_RAW)
    if not pok then
      return nil, 503, "E_FUEL: service storage unavailable (" .. tostring(perr) .. ")"
    end
    record_daily_kv_deposit()
  end

  local stack = extract_stack(src)
  local pins = infer_spell_pins(src, stack)
  local name = tostring(body.name or "program.spell"):sub(1, 64)
  local title = tostring(body.title or name):sub(1, 96)
  local caption = tostring(body.caption or ""):sub(1, 200)
  local ts_ms = now_ms()
  local prev_pinned = existing_entry and existing_entry.pinned == true
  local is_pinned = prev_pinned or (is_owner_call and body.pinned ~= false)

  -- Deduplicate existing entry with same sha256 before prepending newest-first
  for i = #state.sea, 1, -1 do
    if state.sea[i].sha256 == sha then table.remove(state.sea, i) end
  end
  table.insert(state.sea, 1, {
    updated_ms = ts_ms,
    name = name,
    title = title,
    caption = caption,
    sha256 = sha,
    true_name = "/c/" .. sha,
    ref = "blob/" .. sha,
    bytes = #src,
    stack = stack,
    pins = (#pins > 0) and pins or { _empty_array = true },
    pinned = is_pinned and true or nil,
  })
  while #state.sea > MAX_SEA_RING do
    local vidx = find_oldest_unpinned_idx()
    local old
    if vidx then
      old = table.remove(state.sea, vidx)
    else
      old = table.remove(state.sea)
    end
    if old and old.sha256 and kv and not is_sha_referenced(old.sha256) then
      pcall(kv.erase, kv, "b:" .. old.sha256)
    end
  end
  state.sea_rev = state.sea_rev + 1
  save_sea_index()
  state.stats.publishes = state.stats.publishes + 1

  return {
    ok = true,
    pinned = is_pinned,
    sha256 = sha,
    true_name = "/c/" .. sha,
    ref = "blob/" .. sha,
    blob_url = origin_base .. "/blob/" .. sha,
    share_url = origin_base .. "/#c=" .. sha,
    name = name,
    title = title,
    bytes = #src,
    updated_ms = ts_ms,
    stack = stack,
    pins = (#pins > 0) and pins or { _empty_array = true },
  }, 200
end

-- ---- ~3 KiB Magic Glass Remote Boot Shell (Loads Runtime from `/c/<sha256>`) ----
-- Note: 'unsafe-inline' is retained in script-src/style-src for the inline CAS loader and runtime-injected H.app_css/H.app_js;
-- wildcard wss:/ws://127.0.0.1:*/ws://localhost:* are removed and frame-ancestors 'none' is enforced on HTTP responses.
local function build_glass_csp(proto, host, for_header)
  local safe_host = sanitize_host(host)
  local ws_origin = ((proto == "http") and "ws://" or "wss://") .. safe_host
  local parts = {
    "default-src 'none'",
    "script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' blob:",
    "worker-src blob:",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "connect-src 'self' " .. ws_origin .. " https://raw.githubusercontent.com https://fcecin.github.io https://ces.pubcom.org",
    "base-uri 'none'",
    "object-src 'none'",
    "form-action 'none'",
  }
  if for_header then
    parts[#parts + 1] = "frame-ancestors 'none'"
  end
  return table.concat(parts, "; ")
end

local function render_glass_shell(prefix, origin_base, proto, host)
  local meta_csp = build_glass_csp(proto, host, false)
  local cfg_json = json_encode({
    base = prefix,
    assets = state.assets,
  }):gsub("<", "\\u003c")

  local agent_json = json_encode({
    spec = "SPELL/1 (1.0-rc.1)",
    service_url = origin_base .. "/",
    mcp_template = origin_base .. "/m/<machine-id>/mcp",
    mcp_transport = "streamable-http",
    publish_url = origin_base .. "/publish",
    atlas_url = origin_base .. "/atlas",
    sea_url = origin_base .. "/sea",
    peers_url = origin_base .. "/peers",
    agent_url = origin_base .. "/agent.json",
    pack = "/c/" .. tostring(state.assets.pack or ""),
  }):gsub("<", "\\u003c")

  return [[<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="]] .. meta_csp .. [[">
<title>spell</title>
<style>html,body{margin:0;width:100%;height:100%;background:#0b0c0e;overflow:hidden}</style>
</head>
<body>
<script type="application/json" id="magic-agent-manifest">]] .. agent_json .. [[</script>
<div class="stage"><div class="glass-shell" id="glass-shell"><canvas id="crt-canvas" width="640" height="400" tabindex="0" aria-label="spell" style="touch-action:none"></canvas></div><div class="cloud-stage" id="cloud-stage"></div></div>
<script>
(async()=>{
const CFG=]] .. cfg_json .. [[,A=CFG.assets||{};
const qsP=(new URLSearchParams(location.search).get('pack')||'').replace(/^\/c\//,'');
const packHash=/^[0-9a-f]{64}$/.test(qsP)?qsP:A.pack;
if(!A.wasm||!A.host||!packHash){console.error('E_ASSETS: missing /c/ hashes');return;}
const hex=(b)=>Array.from(new Uint8Array(b),(x)=>x.toString(16).padStart(2,'0')).join('');
const u8ToB64=(u)=>{let s='';for(let i=0;i<u.length;i+=8192)s+=String.fromCharCode.apply(null,u.subarray(i,i+8192));return btoa(s);};
async function getCasBuf(h){
let r=await fetch('/c/'+h);
if(r.status===400)r=await fetch('/p/cas/'+h);
if(!r.ok)throw new Error('E_NOT_FOUND: /c/'+h);
const b=await r.arrayBuffer();
if(crypto&&crypto.subtle&&hex(await crypto.subtle.digest('SHA-256',b))!==h)throw new Error('E_INTEGRITY: /c/'+h);
return b;
}
async function decJson(buf){
const u8=new Uint8Array(buf),max=16<<20;let ch=[u8];
if(u8[0]===31&&u8[1]===139){
const rd=new Blob([u8]).stream().pipeThrough(new DecompressionStream('gzip')).getReader();
ch=[];let tot=0,r;
while(!(r=await rd.read()).done){if((tot+=r.value.byteLength)>max){rd.cancel().catch(()=>{});throw new Error('E_FUEL');}ch.push(r.value);}
}else if(u8.byteLength>max)throw new Error('E_FUEL');
return JSON.parse(await new Blob(ch).text());
}
try{
const[wasmBuf,hostBuf,packBuf]=await Promise.all([getCasBuf(A.wasm),getCasBuf(A.host),getCasBuf(packHash)]);
const[H,P]=await Promise.all([decJson(hostBuf),decJson(packBuf)]);
if(!P||P.format!=='spell-pack/1'||!P.files||typeof P.files!=='object'||Array.isArray(P.files))throw new Error('E_BAD_PACK');
const st=document.createElement('style');st.textContent=H.app_css;document.head.appendChild(st);
const addTxt=(id,txt)=>{const s=document.createElement('script');s.type='text/plain';s.id=id;s.textContent=txt;document.body.appendChild(s);};
const runJs=(txt)=>{const s=document.createElement('script');s.textContent=txt;document.body.appendChild(s);};
if(H.wasm_host)addTxt('shimu-wasm-host-src',H.wasm_host);
addTxt('spell-sha256-src',H.sha256);addTxt('spell-worker-src',H.worker);
runJs(H.sha256);runJs(H.runtime);
window.__SPELL_REMOTE__={base:CFG.base,pack:'/c/'+packHash};
window.__SPELL_PAYLOAD__=Object.assign({},H.kernel,{spells:P.files,hashes:P.hashes||{},pack_hash:packHash,default_pack_hash:A.pack,pack_untrusted:packHash!==A.pack});
window.__SPELL_WASM_B64__=u8ToB64(new Uint8Array(wasmBuf));
runJs(H.app_js);
}catch(e){console.error('[spell boot]',String(e&&e.message||e));}
})();
</script>
</body>
</html>]]
end

-- ---- HTTP Router ----
local function make_resp(status, ctype, body, extra_hdrs)
  local hdrs = {
    ["Content-Type"] = ctype,
    ["X-Content-Type-Options"] = "nosniff",
    ["Referrer-Policy"] = "no-referrer",
  }
  if extra_hdrs then
    for k, v in pairs(extra_hdrs) do hdrs[k] = v end
  end
  return { status = status, headers = hdrs, body = body or "" }
end

local function json_resp(status, tbl, extra_hdrs)
  return make_resp(status, "application/json; charset=utf-8", json_encode(tbl), extra_hdrs)
end

local function parse_query(qs)
  local out = {}
  if type(qs) ~= "string" or #qs == 0 then return out end
  local pos, len = 1, #qs
  while pos <= len do
    local amp = qs:find("&", pos, true)
    local part = amp and qs:sub(pos, amp - 1) or qs:sub(pos)
    local eq = part:find("=", 1, true)
    if eq then
      out[part:sub(1, eq - 1)] = part:sub(eq + 1)
    elseif #part > 0 then
      out[part] = ""
    end
    if not amp then break end
    pos = amp + 1
  end
  return out
end

-- ---- Live Content-Indexed `spell-atlas/1` Builder (Pack Index + Live `state.sea`) ----
local PACK_INDEX_CACHE = nil
local function get_pack_index()
  if PACK_INDEX_CACHE ~= nil then return PACK_INDEX_CACHE end
  local parsed = json_decode(DEFAULT_PACK_INDEX_JSON, 8192)
  PACK_INDEX_CACHE = (type(parsed) == "table") and parsed or {}
  return PACK_INDEX_CACHE
end

local atlas_http_cache = { rev = -1, origin = "", cas = "", json = nil }

local function list_contains(arr, val)
  for i = 1, #arr do if arr[i] == val then return true end end
  return false
end

local function list_add_uniq(arr, val)
  if val and #val > 0 and not list_contains(arr, val) then arr[#arr + 1] = val end
end

local function to_json_arr(arr)
  if #arr == 0 then return { _empty_array = true } end
  return arr
end

local function build_live_atlas(origin_base, cas_origin)
  local pack_idx = get_pack_index()
  local pack_hash = tostring(state.assets.pack or "")
  local pack_src = (#pack_hash == 64) and ("pack:" .. cas_origin .. "/c/" .. pack_hash) or "pack:default"
  local nodes = {}
  local name_to_sha = {}
  local sea_rank = {}

  local function register_name(nm, sha)
    if type(nm) ~= "string" or #nm == 0 then return end
    if not name_to_sha[nm] then name_to_sha[nm] = sha end
    if nm:sub(-6) == ".spell" then
      local bare = nm:sub(1, #nm - 6)
      if #bare > 0 and not name_to_sha[bare] then name_to_sha[bare] = sha end
    end
  end

  -- 1. Seed from stamped compact `spell-pack/1` index
  for i = 1, #pack_idx do
    local e = pack_idx[i]
    if type(e) == "table" and is_hex64(e.h) then
      local sha = e.h
      local nd = nodes[sha]
      if not nd then
        local st_arr = {}
        if type(e.st) == "table" then for j = 1, #e.st do st_arr[j] = tostring(e.st[j]) end end
        local pin_arr = {}
        if type(e.pins) == "table" then for j = 1, #e.pins do pin_arr[j] = tostring(e.pins[j]) end end
        local raw_p = {}
        if type(e.p) == "table" then for j = 1, #e.p do raw_p[j] = tostring(e.p[j]) end end
        nd = {
          sha256 = sha,
          names = {},
          kind = tostring(e.k or "tongue"),
          bytes = tonumber(e.b) or 0,
          stack = st_arr,
          _raw_parents = raw_p,
          parents = {},
          used_by = {},
          pins = pin_arr,
          summary = tostring(e.s or ""),
          sources = { pack_src },
        }
        nodes[sha] = nd
      end
      if type(e.n) == "string" and #e.n > 0 then
        list_add_uniq(nd.names, e.n)
        register_name(e.n, sha)
      end
    end
  end

  -- 2. Merge live working-memory Sea ring entries (deduplicated strictly by sha256)
  for i = 1, #state.sea do
    local e = state.sea[i]
    if type(e) == "table" and is_hex64(e.sha256) then
      local sha = e.sha256
      local nm = tostring(e.name or ("c-" .. sha:sub(1, 10) .. ".spell"))
      local bsrc = "blob:" .. origin_base .. "/blob/" .. sha
      local ts = tonumber(e.updated_ms) or 0
      if not sea_rank[sha] or i < sea_rank[sha] then sea_rank[sha] = i end
      local st_arr = {}
      if type(e.stack) == "table" and not e.stack._empty_array then
        for j = 1, #e.stack do st_arr[j] = tostring(e.stack[j]) end
      end
      local pin_arr = {}
      if type(e.pins) == "table" and not e.pins._empty_array then
        for j = 1, #e.pins do list_add_uniq(pin_arr, tostring(e.pins[j])) end
      else
        local inferred = infer_spell_pins("", st_arr)
        for j = 1, #inferred do list_add_uniq(pin_arr, inferred[j]) end
      end
      local nd = nodes[sha]
      if not nd then
        nd = {
          sha256 = sha,
          names = { nm },
          kind = "program",
          bytes = tonumber(e.bytes) or 0,
          stack = st_arr,
          _raw_parents = {},
          parents = {},
          used_by = {},
          pins = pin_arr,
          updated_ms = ts,
          summary = (type(e.title) == "string" and #e.title > 0)
            and ((type(e.caption) == "string" and #e.caption > 0) and (e.title .. " — " .. e.caption) or e.title)
            or ("#! " .. table.concat(st_arr, " -> ")),
          sources = { bsrc },
        }
        nodes[sha] = nd
      else
        list_add_uniq(nd.names, nm)
        list_add_uniq(nd.sources, bsrc)
        for j = 1, #pin_arr do list_add_uniq(nd.pins, pin_arr[j]) end
        if ts > (tonumber(nd.updated_ms) or 0) then nd.updated_ms = ts end
      end
      register_name(nm, sha)
    end
  end

  -- 3. Resolve forward `parents` and compute reverse `used_by` DAG edges
  for sha, nd in pairs(nodes) do
    local refs = {}
    for j = 1, #nd.stack do refs[#refs + 1] = nd.stack[j] end
    for j = 1, #nd._raw_parents do refs[#refs + 1] = nd._raw_parents[j] end
    for j = 1, #refs do
      local ref = trim(tostring(refs[j] or ""))
      if #ref > 0 then
        local target = ref
        if target:sub(1, 3) == "/c/" and is_hex64(target:sub(4)) then
          target = target:sub(4)
        elseif not is_hex64(target) then
          local hit = name_to_sha[target] or name_to_sha[target .. ".spell"]
          if hit then target = hit end
        end
        if target ~= sha and not list_contains(nd.parents, target) then
          nd.parents[#nd.parents + 1] = target
          if nodes[target] then
            list_add_uniq(nodes[target].used_by, sha)
          end
        end
      end
    end
    nd._raw_parents = nil
  end

  -- Finalize empty arrays so JSON encoder emits `[]` instead of `{}`
  for _, nd in pairs(nodes) do
    table.sort(nd.names)
    table.sort(nd.used_by)
    table.sort(nd.pins)
    table.sort(nd.sources)
    nd.names = to_json_arr(nd.names)
    nd.stack = to_json_arr(nd.stack)
    nd.parents = to_json_arr(nd.parents)
    nd.used_by = to_json_arr(nd.used_by)
    nd.pins = to_json_arr(nd.pins)
    nd.sources = to_json_arr(nd.sources)
  end

  local packs = {}
  if is_hex64(pack_hash) then
    packs[1] = {
      name = "magic",
      ref = "/c/" .. pack_hash,
      sha256 = pack_hash,
      url = cas_origin .. "/c/" .. pack_hash,
      count = #pack_idx,
    }
  end

  return {
    format = "spell-atlas/1",
    peers_url = origin_base .. "/peers",
    packs = to_json_arr(packs),
    mirrors = {
      { kind = "ces", base = cas_origin },
      { kind = "ces-service", base = origin_base },
    },
    nodes = nodes,
  }, name_to_sha, sea_rank
end

local function list_sea_entries(origin_base, lim, latest_only)
  local order = {}
  for i = 1, #state.sea do order[i] = i end
  table.sort(order, function(ia, ib)
    local ta = tonumber(state.sea[ia].updated_ms) or 0
    local tb = tonumber(state.sea[ib].updated_ms) or 0
    if ta ~= tb then return ta > tb end
    return ia < ib
  end)

  local entries = {}
  local seen = latest_only and {} or nil
  local dedup_total = 0
  for _, idx in ipairs(order) do
    local e = state.sea[idx]
    local skip = false
    if seen then
      local nk = tostring(e.name or e.sha256 or ""):lower()
      if #nk > 0 then
        if seen[nk] then skip = true else seen[nk] = true end
      end
    end
    if not skip then
      dedup_total = dedup_total + 1
      if not lim or #entries < lim then
        local row = {}
        for k, v in pairs(e) do row[k] = v end
        if is_hex64(e.sha256) then
          row.share_url = origin_base .. "/#c=" .. e.sha256
          row.blob_url = origin_base .. "/blob/" .. e.sha256
        end
        entries[#entries + 1] = row
      end
    end
  end
  return to_json_arr(entries), (latest_only and dedup_total or #state.sea)
end

local function resolve_atlas_node(atlas, ref, name_to_sha)
  local raw = trim(tostring(ref or "")):sub(1, 256)
  if #raw == 0 then return nil end
  local clean = raw:gsub("^/c/", ""):gsub("^blob/", "")
  local nodes = atlas.nodes
  if is_hex64(clean) and nodes[clean] then return nodes[clean] end
  if #clean >= 8 and #clean < 64 and clean:match("^[0-9a-f]+$") then
    local hit, count = nil, 0
    for h, nd in pairs(nodes) do
      if h:sub(1, #clean) == clean then hit = nd; count = count + 1 end
    end
    if count == 1 then return hit end
  end
  local with_ext = (raw:sub(-6) == ".spell") and raw or (raw .. ".spell")
  -- Deterministic pack-first lookup (prevents live room casts from hijacking canonical tongue names!)
  if type(name_to_sha) == "table" then
    local sha = name_to_sha[raw] or name_to_sha[with_ext]
    if sha and nodes[sha] then return nodes[sha] end
  end
  for _, nd in pairs(nodes) do
    if type(nd.names) == "table" and not nd.names._empty_array then
      for i = 1, #nd.names do
        local nm = nd.names[i]
        if nm == raw or nm == with_ext or (nm:sub(-6) == ".spell" and nm:sub(1, #nm - 6) == raw) then
          return nd
        end
      end
    end
  end
  return nil
end

local function search_live_atlas(atlas, args, name_to_sha, origin_base, sea_rank)
  local q = trim(tostring(args.query or "")):sub(1, 256):lower()
  local k_filt = trim(tostring(args.kind or "")):sub(1, 64):lower()
  local p_filt = trim(tostring(args.parent or "")):sub(1, 128):lower()
  local p_filt_bare = p_filt:gsub("%.spell$", "")
  local pin_filt = trim(tostring(args.pin or "")):sub(1, 64):lower()
  local latest_only = (args.latest_only == true)
  local lim = math.min(100, math.max(1, math.floor(tonumber(args.limit) or 30)))
  local share_base = (type(origin_base) == "string" and #origin_base > 0) and origin_base or ""

  local parent_sha = ""
  if #p_filt > 0 then
    local pn = resolve_atlas_node(atlas, p_filt, name_to_sha)
    if pn then parent_sha = pn.sha256 end
  end

  local superseded = nil
  if latest_only then
    local best_by_key = {}
    for sha, nd in pairs(atlas.nodes) do
      local nm1 = (type(nd.names) == "table" and not nd.names._empty_array and nd.names[1]) or ""
      if #nm1 > 0 then
        local key = tostring(nd.kind or "program"):lower() .. ":" .. nm1:lower()
        local ts = tonumber(nd.updated_ms) or 0
        local sr = (sea_rank and sea_rank[sha]) or 999999
        local prev = best_by_key[key]
        if not prev
           or ts > prev.ts
           or (ts == prev.ts and sr < prev.sr)
           or (ts == prev.ts and sr == prev.sr and sha < prev.sha) then
          best_by_key[key] = { sha = sha, ts = ts, sr = sr }
        end
      end
    end
    superseded = {}
    for sha, nd in pairs(atlas.nodes) do
      local nm1 = (type(nd.names) == "table" and not nd.names._empty_array and nd.names[1]) or ""
      if #nm1 > 0 then
        local key = tostring(nd.kind or "program"):lower() .. ":" .. nm1:lower()
        local best = best_by_key[key]
        if best and best.sha ~= sha then superseded[sha] = true end
      end
    end
  end

  local tokens = {}
  if #q > 0 then
    for tok in q:gmatch("%S+") do
      tokens[#tokens + 1] = tok
      if #tokens >= 16 then break end
    end
  end

  local matches = {}
  for sha, nd in pairs(atlas.nodes) do
    local ok = not (superseded and superseded[sha])
    if ok and #k_filt > 0 and tostring(nd.kind or ""):lower() ~= k_filt then ok = false end
    if ok and #pin_filt > 0 then
      local found_pin = false
      if not nd.pins._empty_array then
        for i = 1, #nd.pins do
          if tostring(nd.pins[i]):lower() == pin_filt then found_pin = true; break end
        end
      end
      if not found_pin then ok = false end
    end
    if ok and #p_filt > 0 then
      local hit_p = false
      if not nd.parents._empty_array then
        for i = 1, #nd.parents do
          local pv = tostring(nd.parents[i]):lower()
          if (parent_sha ~= "" and pv == parent_sha) or pv == p_filt then hit_p = true; break end
        end
      end
      if not hit_p and not nd.stack._empty_array then
        for i = 1, #nd.stack do
          local sv = tostring(nd.stack[i]):lower()
          if sv == p_filt or (sv .. ".spell") == p_filt or sv == p_filt_bare then
            hit_p = true; break
          end
        end
      end
      if not hit_p then ok = false end
    end

    local score = 10
    if ok and #tokens > 0 then
      local parts = { sha, tostring(nd.kind or ""), tostring(nd.summary or "") }
      if not nd.names._empty_array then for i = 1, #nd.names do parts[#parts + 1] = nd.names[i] end end
      if not nd.stack._empty_array then for i = 1, #nd.stack do parts[#parts + 1] = nd.stack[i] end end
      if not nd.pins._empty_array then for i = 1, #nd.pins do parts[#parts + 1] = nd.pins[i] end end
      local hay = table.concat(parts, " "):lower()
      for i = 1, #tokens do
        if not hay:find(tokens[i], 1, true) then ok = false; break end
      end
      if ok then
        if sha:sub(1, #q) == q then score = 100
        elseif not nd.names._empty_array and (nd.names[1]:lower() == q or nd.names[1]:lower() == q .. ".spell") then score = 100
        elseif not nd.names._empty_array and nd.names[1]:lower():find(q, 1, true) then score = 60
        else score = 20 end
      end
    end

    if ok then
      local ucnt = nd.used_by._empty_array and 0 or #nd.used_by
      local ts = tonumber(nd.updated_ms) or 0
      local sr = (sea_rank and sea_rank[sha]) or 999999
      matches[#matches + 1] = {
        score = score,
        updated_ms = ts,
        sea_rank = sr,
        name_key = (not nd.names._empty_array and nd.names[1]) or sha,
        sha256 = sha,
        entry = {
          sha256 = sha,
          true_name = "/c/" .. sha,
          share_url = share_base .. "/#c=" .. sha,
          updated_ms = ts,
          names = nd.names,
          kind = nd.kind,
          bytes = nd.bytes,
          stack = nd.stack,
          pins = nd.pins,
          used_by_count = ucnt,
          summary = nd.summary,
          sources = nd.sources,
        },
      }
    end
  end

  table.sort(matches, function(a, b)
    if a.score ~= b.score then return a.score > b.score end
    if a.updated_ms ~= b.updated_ms then return a.updated_ms > b.updated_ms end
    if a.sea_rank ~= b.sea_rank then return a.sea_rank < b.sea_rank end
    if a.name_key ~= b.name_key then return a.name_key < b.name_key end
    return a.sha256 < b.sha256
  end)

  local results = {}
  for i = 1, math.min(#matches, lim) do results[i] = matches[i].entry end
  return { ok = true, total = #matches, results = to_json_arr(results) }
end

-- ---- Streamable HTTP MCP (2025-03-26) Over `cesweb` -> Live Browser WS Room ----
local MCP_PROTOCOL_VERSION = "2025-03-26"

local GUIDE_CACHE = nil
local function get_guide_map()
  if GUIDE_CACHE ~= nil then return GUIDE_CACHE end
  local parsed = json_decode(DEFAULT_GUIDE_JSON, 8192)
  GUIDE_CACHE = (type(parsed) == "table") and parsed or {}
  return GUIDE_CACHE
end

local CLASSIC_GUIDE_MAP = {
  ["loom"] = "classic",
  ["prism"] = "classic",
  ["shard"] = "classic",
  ["frame"] = "classic",
  ["amber-crt"] = "classic",
  ["profile"] = "classic",
  ["wasm-jit"] = "classic",
  ["sea"] = "classic",
  ["basic"] = "classic",
  ["logo"] = "classic",
  ["md"] = "classic",
  ["csv-sheet"] = "classic",
}

local function guide_topic_for_name(nm)
  local bare = tostring(nm or ""):gsub("%.spell$", "")
  local gmap = get_guide_map()
  if type(gmap[bare]) == "string" then return bare end
  if CLASSIC_GUIDE_MAP[bare] then return CLASSIC_GUIDE_MAP[bare] end
  if bare == "c-kit" or bare == "c-wasm" or bare == "lua-wasm" or bare == "coral-room" or bare == "tracker" then
    return bare
  end
  return nil
end

local GUIDE_ORDER = { "overview", "c-kit", "c-wasm", "lua-wasm", "coral-room", "tracker", "classic" }
local MCP_RESOURCES = {
  { uri = "spell://guide/overview", name = "SPELL/1 Overview & Vision Loop", description = "Production software guide: read_guide, cast, peek telemetry, and live browser CRT vision via look.", mimeType = "text/markdown" },
  { uri = "spell://guide/c-kit", name = "c-kit 60 FPS App & Game Stdlib", description = "Recommended C99->WASM32 stdlib (up to 1M px / dynamic viewport): 5x7 font with descenders, 2D/gradient/round-rect UI, store_*, sys_boot/sys_boot_src, chan_send/chan_recv multiplayer, and multi-wave WebAudio snd_play.", mimeType = "text/markdown" },
  { uri = "spell://guide/c-wasm", name = "c-wasm 60 FPS C99->WASM32 Guide", description = "Raw integer-only C99 ABI (fb[1048576]), keycodes, on_char, on_mouse, snd_play/snd_beep, chan_send/chan_recv, store_*, sys_boot/sys_boot_src, unsupported traps, and verified example.", mimeType = "text/markdown" },
  { uri = "spell://guide/lua-wasm", name = "lua-wasm 60 FPS Integer Lua Guide", description = "Integer Lua->WASM32 syntax, fb[256000], array(), rgba(), and verified example.", mimeType = "text/markdown" },
  { uri = "spell://guide/coral-room", name = "coral-room Multiplayer Pixel Canvas", description = "Live multi-tab collaborative 40x20 pixel board format.", mimeType = "text/markdown" },
  { uri = "spell://guide/tracker", name = "tracker 4-Channel Chiptune Sequencer", description = "Plain-text 16-step WebAudio synthesizer grid format.", mimeType = "text/markdown" },
  { uri = "spell://guide/classic", name = "Classic Tongues & #! Layers", description = "amber-crt, profile, basic, logo, md, csv-sheet, and multi-window #! sea.", mimeType = "text/markdown" },
}
local MCP_PROMPTS = {
  {
    name = "create-world",
    description = "Start a closed-loop visual SPELL/1 creation session (reads guide, casts to live browser, inspects telemetry, and looks at the rendered CRT).",
    arguments = {
      { name = "idea", description = "What interactive 60 FPS visual, game, synth, or multiplayer board to build", required = true },
    },
  },
}

local function store_machine_snap(mid, snap)
  state.snaps[mid] = snap
  for i = #state.snap_order, 1, -1 do
    if state.snap_order[i] == mid then table.remove(state.snap_order, i) end
  end
  table.insert(state.snap_order, 1, mid)
  while #state.snap_order > MAX_LIVE_SNAPS do
    local old = table.remove(state.snap_order)
    if old then state.snaps[old] = nil end
  end
end

local function is_valid_b64(s)
  if type(s) ~= "string" or #s < 16 or #s > MAX_SNAP_B64 then return false end
  return s:match("^[A-Za-z0-9+/=]+$") ~= nil
end

local MCP_TOOLS = {
  {
    name = "read_guide",
    description = "Read exact SPELL/1 dialect ABIs, compiler rules, dynamic viewport resolution, persistent disk (store_get/store_put/store_del), sys_boot/sys_boot_src, zero-room multiplayer chan_send/chan_recv, async HTTPS net_get/net_post/net_poll, multi-wave WebAudio snd_play, and runnable examples BEFORE your first cast. Start with topic='c-kit'.",
    inputSchema = {
      type = "object",
      properties = {
        topic = {
          type = "string",
          enum = { "overview", "c-kit", "c-wasm", "lua-wasm", "coral-room", "tracker", "classic", "all" },
          description = "Guide topic to read (start with 'c-kit' for 60 FPS WASM32 programs).",
        },
      },
    },
  },
  {
    name = "cast",
    description = "Validate a SPELL/1 program (#! <tongue>, up to 192 KiB inline) OR load an immutable /c/<sha256> via ref directly onto this user's private live browser machine (ephemeral 0-KV-rent cable; persisted in the user's browser IndexedDB). Call publish when ready to mint a permanent shareable #c=<sha256> URL.",
    inputSchema = {
      type = "object",
      properties = {
        source = { type = "string", description = "Plain-text .spell file starting with #! <tongue> (max 192 KiB; omit if using ref)." },
        ref = { type = "string", description = "Optional immutable /c/<64-hex-sha256> reference to boot onto the machine." },
        name = { type = "string", description = "Short filename, e.g. wave.c.spell." },
        title = { type = "string", description = "Short label for this program." },
        caption = { type = "string", description = "Optional 1-line description." },
        extra_spells = { type = "object", description = "Optional map of helper filename -> source text (max 8)." },
      },
    },
  },
  {
    name = "publish",
    description = "Seal a SPELL/1 program (or this machine's currently cast program if source is omitted) to immutable content-addressed storage and the World Map Atlas, returning a permanent read-only share_url (https://.../#c=<sha256>) that anyone can open or fork.",
    inputSchema = {
      type = "object",
      properties = {
        source = { type = "string", description = "Optional .spell source to publish (defaults to this machine's currently cast source)." },
        name = { type = "string", description = "Short filename, e.g. sketch.c.spell." },
        title = { type = "string", description = "Human-readable title." },
        caption = { type = "string", description = "Short description for the World Map Atlas." },
      },
    },
  },
  {
    name = "look",
    description = "COMPUTER VISION: View the live rendered screenshot (JPEG image + WASM32 telemetry) captured directly from the user's connected browser machine. Pass refresh=true (or optional x,y,w,h with refresh=true) to capture and return a fresh frame or crisp 1:1 native-pixel zoom crop (up to 2048x1600 HD canvases) in a single call.",
    inputSchema = {
      type = "object",
      properties = {
        refresh = { type = "boolean", description = "If true, requests and waits for a fresh frame from the connected browser tab in this same call." },
        x = { type = "number", description = "Optional 1:1 native-pixel crop left edge (0..2032)." },
        y = { type = "number", description = "Optional 1:1 native-pixel crop top edge (0..1584)." },
        w = { type = "number", description = "Optional crop width (16..2048; <=320 gives exact 1:1 pixels)." },
        h = { type = "number", description = "Optional crop height (16..1600; <=200 gives exact 1:1 pixels)." },
      },
    },
  },
  {
    name = "peek",
    description = "Inspect this machine's active program, connected browser tab count, real WASM32 Worker boot/error ack telemetry, canvas dimensions, and source (or web-of-search orientation pointers when empty). Pass detail='casefile' to fetch one compact deterministic Case File snapshot live from the browser, or include_image=true to also attach the live screenshot.",
    inputSchema = {
      type = "object",
      properties = {
        detail = {
          type = "string",
          enum = { "default", "casefile" },
          description = "Use 'casefile' to fetch a deterministic live Case File (active_name, active_sha256, lineage, identity, store_keys, last_err, lkg, viewport, tabs).",
        },
        include_image = { type = "boolean", description = "If true and a live browser snapshot exists, attach it as an MCP image block." },
      },
    },
  },
  {
    name = "sea",
    description = "List recently published immutable programs in this service's bounded Sea catalog (newest first, with share_url).",
    inputSchema = {
      type = "object",
      properties = {
        limit = { type = "number", description = "Maximum entries to return (1..64, default 20)." },
        latest_only = { type = "boolean", description = "If true, keep only the newest published entry per distinct filename." },
      },
    },
  },
  {
    name = "fetch_blob",
    description = "Read the raw .spell source stored under a 64-hex SHA-256 (published immutable blob or staged program).",
    inputSchema = {
      type = "object",
      properties = {
        sha256 = { type = "string", description = "64-hex lowercase SHA-256 (or /c/<sha256>)." },
      },
      required = { "sha256" },
    },
  },
  {
    name = "list_tongues",
    description = "List built-in SPELL/1 languages, 60 FPS WASM32 compilers (#! c-kit, #! c-wasm, #! lua-wasm), composable layers (including #! frame), OCap pins, and mounted pack URL.",
    inputSchema = {
      type = "object",
      properties = {},
    },
  },
  {
    name = "atlas_search",
    description = "Search the content-indexed spell-atlas/1 World Map (mounted pack + published immutable programs, tongues, and layers) by query, kind, parent tongue, or OCap pin. Results rank by relevance then newest updated_ms descending and include direct share_url.",
    inputSchema = {
      type = "object",
      properties = {
        query = { type = "string", description = "Space-separated search tokens (name, hash prefix, summary, or tongue)." },
        kind = {
          type = "string",
          enum = { "tongue", "layer", "shard", "program", "catalog" },
          description = "Optional node kind filter.",
        },
        parent = { type = "string", description = "Optional parent tongue name or sha256 (e.g. c-kit, c-wasm, coral-room)." },
        pin = {
          type = "string",
          enum = { "surface", "crt", "compute", "chan", "cas", "store", "net", "clock", "proc" },
          description = "Optional OCap pin filter.",
        },
        latest_only = { type = "boolean", description = "If true, keep only the newest published version for each distinct name (hides superseded older builds)." },
        limit = { type = "number", description = "Max results (1..100, default 30)." },
      },
    },
  },
  {
    name = "atlas_inspect",
    description = "Inspect a node in the spell-atlas/1 World Map by name or /c/<sha256>: returns metadata, #! parents, reverse used_by backlinks, share_url, sourcing URLs, and published source.",
    inputSchema = {
      type = "object",
      properties = {
        ref = { type = "string", description = "Logical name (e.g. c-kit, frame), 64-hex sha256, /c/<sha256>, or >=8-char hex prefix." },
      },
      required = { "ref" },
    },
  },
  {
    name = "atlas_packs",
    description = "List the mounted immutable /c/<sha256> runtime & spell-pack/1 URLs, live /atlas endpoint, and sourcing mirrors.",
    inputSchema = {
      type = "object",
      properties = {},
    },
  },
  {
    name = "machine_state",
    description = "Read, write, snapshot (export), or hydrate (import) the connected browser machine's persistent IndexedDB key-value store (workspace files, Petnames, settings) over RAM-only WebSocket RPC (0 server KV rent). __id_pub is read-only.",
    inputSchema = {
      type = "object",
      properties = {
        op = {
          type = "string",
          enum = { "list", "get", "put", "del", "export", "import" },
          description = "Store operation: list keys with byte sizes, get/put/del a key, export full KV bundle, or import a bundle onto this terminal.",
        },
        key = { type = "string", description = "Key name for get, put, or del (1..128 chars; __id_pub is read-only)." },
        value = { type = "string", description = "String value for put (<= 4095 bytes)." },
        bundle = { type = "object", description = "Map of key -> string value for import (total store <= 64 KiB, single value <= 4095 B)." },
      },
      required = { "op" },
    },
  },
  {
    name = "machine_drive",
    description = "Drive the live running browser OS/program with bounded keyboard, text, paste, and mouse actions (1..32 actions per call) without rebooting it, returning the resulting Case File and optional fresh JPEG screenshot.",
    inputSchema = {
      type = "object",
      properties = {
        actions = {
          type = "array",
          maxItems = 32,
          description = "Ordered list of 1..32 live input actions (key, text, paste, or mouse).",
          items = {
            type = "object",
            properties = {
              type = { type = "string", enum = { "key", "text", "paste", "mouse" } },
              key = { type = "string", description = "Key name for type='key' (e.g. 'enter', 'escape', 'up', 'a')." },
              text = { type = "string", description = "Text payload for type='text' or 'paste', or optional character text for 'key'." },
              action = { type = "string", enum = { "down", "up", "press", "move", "click" }, description = "Sub-action for key (down|up|press) or mouse (down|up|move|click)." },
              x = { type = "number", description = "Canvas X coordinate for mouse." },
              y = { type = "number", description = "Canvas Y coordinate for mouse." },
              button = { type = "number", description = "Mouse button (1=left, 2=middle, 3=right; default 1)." },
              mods = { type = "number", description = "Modifier bitmask (1=Shift, 2=Ctrl, 4=Alt, 8=Meta)." },
            },
            required = { "type" },
          },
        },
        include_casefile = { type = "boolean", description = "Include deterministic Case File snapshot in reply (default true)." },
        include_image = { type = "boolean", description = "If true, capture and attach a fresh JPEG screenshot after executing actions." },
      },
      required = { "actions" },
    },
  },
  {
    name = "discover_peers",
    description = "List federated peer spell services, signed Lichen /k/<pub>/archive-* catalogs, and opaque lichen:r1:... wind rooms registered on this rock (read-only).",
    inputSchema = {
      type = "object",
      properties = {
        kind = {
          type = "string",
          enum = { "service", "archive", "wind" },
          description = "Optional filter by peer kind (service, archive, or wind).",
        },
      },
    },
  },
}

local function sanitize_str_list(v, max_items, max_len)
  local out = {}
  if type(v) ~= "table" then return { _empty_array = true } end
  local n = 0
  for i = 1, #v do
    if n >= max_items then break end
    if type(v[i]) == "string" then
      n = n + 1
      out[n] = v[i]:sub(1, max_len)
    end
  end
  if n == 0 then return { _empty_array = true } end
  return out
end

local function sanitize_casefile(raw, tabs, fallback_name, fallback_sha, fallback_ack)
  local cf = (type(raw) == "table") and raw or {}
  local id_in = (type(cf.identity) == "table") and cf.identity or {}
  local lkg_in = (type(cf.lkg) == "table") and cf.lkg or {}
  local sk_out = {}
  if type(cf.store_keys) == "table" then
    for i = 1, math.min(#cf.store_keys, 256) do
      local item = cf.store_keys[i]
      if type(item) == "table" and type(item.key) == "string" then
        sk_out[#sk_out + 1] = {
          key = item.key:sub(1, 128),
          bytes = math.max(0, math.floor(tonumber(item.bytes) or 0)),
        }
      end
    end
  end
  local vp = { 0, 0 }
  if type(cf.viewport) == "table" and tonumber(cf.viewport[1]) and tonumber(cf.viewport[2]) then
    vp = { math.max(0, math.floor(tonumber(cf.viewport[1]) or 0)), math.max(0, math.floor(tonumber(cf.viewport[2]) or 0)) }
  elseif fallback_ack and tonumber(fallback_ack.canvas_w) and tonumber(fallback_ack.canvas_h) then
    vp = { math.floor(tonumber(fallback_ack.canvas_w) or 0), math.floor(tonumber(fallback_ack.canvas_h) or 0) }
  end
  local lin = (type(cf.lineage) == "table") and sanitize_str_list(cf.lineage, 16, 64)
    or ((fallback_ack and type(fallback_ack.lineage) == "table") and sanitize_str_list(fallback_ack.lineage, 16, 64) or { _empty_array = true })
  return {
    active_name = (type(cf.active_name) == "string" and #cf.active_name > 0) and cf.active_name:sub(1, 64) or (fallback_name or "magic-home.spell"),
    active_sha256 = is_hex64(cf.active_sha256) and cf.active_sha256 or (is_hex64(fallback_sha) and fallback_sha or ""),
    lineage = lin,
    identity = {
      pub = is_hex64(id_in.pub) and id_in.pub or "",
      handle = (type(id_in.handle) == "string") and id_in.handle:sub(1, 64) or "",
    },
    store_keys = to_json_arr(sk_out),
    last_err = (type(cf.last_err) == "string") and cf.last_err:sub(1, 512) or ((fallback_ack and type(fallback_ack.err) == "string") and fallback_ack.err:sub(1, 512) or ""),
    lkg = {
      recovered_from = (type(lkg_in.recovered_from) == "string") and lkg_in.recovered_from:sub(1, 64) or "",
    },
    viewport = vp,
    tabs = math.max(0, math.floor(tonumber(tabs) or 0)),
  }
end

local function sanitize_state_reply(op, raw)
  if type(raw) ~= "table" then return raw end
  local out = {}
  for k, v in pairs(raw) do out[k] = v end
  if op == "list" then
    local ks = {}
    if type(raw.keys) == "table" then
      for i = 1, math.min(#raw.keys, 256) do
        local item = raw.keys[i]
        if type(item) == "table" and type(item.key) == "string" then
          ks[#ks + 1] = { key = item.key:sub(1, 128), bytes = math.max(0, math.floor(tonumber(item.bytes) or 0)) }
        end
      end
    end
    out.keys = to_json_arr(ks)
  elseif op == "import" then
    if type(raw.skipped) == "table" then
      out.skipped = sanitize_str_list(raw.skipped, 64, 128)
    else
      out.skipped = { _empty_array = true }
    end
  end
  return out
end

local function sanitize_rpc_snap(raw_snap)
  if type(raw_snap) ~= "table" then return nil end
  local mime = tostring(raw_snap.mime or "")
  if (mime ~= "image/jpeg" and mime ~= "image/png" and mime ~= "image/webp") or not is_valid_b64(raw_snap.data) then
    return nil
  end
  return {
    seq = math.max(0, math.floor(tonumber(raw_snap.seq) or 0)),
    req_id = 0,
    mime = mime,
    w = math.max(16, math.min(640, math.floor(tonumber(raw_snap.w) or 320))),
    h = math.max(16, math.min(400, math.floor(tonumber(raw_snap.h) or 200))),
    crop = nil,
    data = raw_snap.data,
    ts_ms = now_ms(),
  }
end

local function mcp_json_resp(status, tbl)
  return json_resp(status, tbl, {
    ["Cache-Control"] = "no-store",
    ["Mcp-Protocol-Version"] = MCP_PROTOCOL_VERSION,
  })
end

local function mcp_tool_result(id, payload, is_err, image_snap)
  local content = { { type = "text", text = (type(payload) == "string") and payload or json_encode(payload) } }
  if type(image_snap) == "table" and type(image_snap.data) == "string" and #image_snap.data > 0 then
    content[2] = { type = "image", data = image_snap.data, mimeType = image_snap.mime or "image/jpeg" }
  end
  return mcp_json_resp(200, {
    jsonrpc = "2.0",
    id = id,
    result = {
      content = content,
      isError = is_err == true,
    },
  })
end

local function mcp_error(id, code, msg)
  return mcp_json_resp(200, {
    jsonrpc = "2.0",
    id = id,
    error = { code = code, message = tostring(msg) },
  })
end

local function handle_mcp_request(req, machine_id, origin_base, cas_origin)
  local ct = (req.headers["content-type"] or ""):lower()
  if not ct:find("application/json", 1, true) then
    return json_resp(415, { ok = false, err = "E_UNSUPPORTED_MEDIA: require Content-Type: application/json" })
  end
  local rpc, perr = json_decode(req.body or "")
  if type(rpc) ~= "table" or type(rpc.method) ~= "string" then
    return mcp_error(nil, -32700, "Parse error: " .. tostring(perr or "expected JSON-RPC object"))
  end
  local id = rpc.id
  local m = rpc.method
  local params = type(rpc.params) == "table" and rpc.params or {}

  if id == nil then
    return make_resp(202, "text/plain; charset=utf-8", "", {
      ["Cache-Control"] = "no-store",
      ["Mcp-Protocol-Version"] = MCP_PROTOCOL_VERSION,
    })
  end

  if m == "initialize" then
    return mcp_json_resp(200, {
      jsonrpc = "2.0",
      id = id,
      result = {
        protocolVersion = MCP_PROTOCOL_VERSION,
        capabilities = {
          tools = { listChanged = false },
          resources = { listChanged = false },
          prompts = { listChanged = false },
        },
        serverInfo = { name = "spell", version = "0.4.0" },
        instructions = "Personal SPELL/1 WASM32 machine '" .. machine_id .. "' (" .. origin_base .. "/). Nothing is first class: every program, tongue, and composable layer is an equal immutable /c/<sha256> node in the web of search. Browse the World Map via atlas_search({latest_only:true}), sea({latest_only:true}), or atlas_inspect({ref}), and call read_guide({topic:'c-kit'}) before writing code. Runtime primitives: up to 1,048,576 px (or dynamic viewport frame_w()==0), persistent browser store_get/store_put/store_del (plus sovereign __id_pub/__id_handle), self-bootstrapping sys_boot('/c/<sha256>') & sys_boot_src(src, name), zero-room multiplayer chan_send/chan_recv (app:<sha256>), async HTTPS net_get/net_post/net_poll, keyboard on_char, and multi-wave WebAudio snd_play(hz, ms, wave, vol). Cast via cast({source}) or cast({ref:'/c/<sha256>'}), verify telemetry with peek or peek({detail:'casefile'}), read/write/export/import browser IndexedDB state via machine_state, drive live input without reboot via machine_drive, inspect the live canvas in a single call via look({refresh:true}) (or look({x,y,w,h,refresh:true}) for 1:1 native-pixel crops), and call publish to mint an immutable #c=<sha256> share link.",
      },
    })
  elseif m == "ping" then
    return mcp_json_resp(200, { jsonrpc = "2.0", id = id, result = {} })
  elseif m == "tools/list" then
    return mcp_json_resp(200, { jsonrpc = "2.0", id = id, result = { tools = MCP_TOOLS } })
  elseif m == "resources/list" then
    return mcp_json_resp(200, { jsonrpc = "2.0", id = id, result = { resources = MCP_RESOURCES } })
  elseif m == "resources/read" then
    local uri = trim(tostring(params.uri or ""))
    local key = uri:match("^spell://guide/([a-z0-9%-]+)$")
    local gmap = get_guide_map()
    if not key or type(gmap[key]) ~= "string" then
      return mcp_error(id, -32002, "Resource not found: " .. uri)
    end
    return mcp_json_resp(200, {
      jsonrpc = "2.0",
      id = id,
      result = {
        contents = { { uri = uri, mimeType = "text/markdown", text = gmap[key] } },
      },
    })
  elseif m == "prompts/list" then
    return mcp_json_resp(200, { jsonrpc = "2.0", id = id, result = { prompts = MCP_PROMPTS } })
  elseif m == "prompts/get" then
    local pname = tostring(params.name or "")
    if pname ~= "create-world" then
      return mcp_error(id, -32602, "Unknown prompt: " .. pname)
    end
    local pargs = type(params.arguments) == "table" and params.arguments or {}
    local idea = tostring(pargs.idea or "an interactive 60 FPS desktop tool"):sub(1, 512)
    return mcp_json_resp(200, {
      jsonrpc = "2.0",
      id = id,
      result = {
        description = "Build, visually inspect, and publish a live SPELL/1 program on this machine.",
        messages = {
          {
            role = "user",
            content = {
              type = "text",
              text = "Build this live on the user's SPELL/1 WASM32 machine: " .. idea .. ". Call read_guide({topic:'c-kit'}) first (supports 640x400 up to 1280x800 or dynamic native viewport frame_w()==0, persistent store_get/store_put, sys_boot/sys_boot_src, zero-room multiplayer chan_send/chan_recv, on_char, multi-wave snd_play), cast it, inspect with peek and look, polish until sharp, and call publish to mint a permanent #c=<sha256> share link.",
            },
          },
        },
      },
    })
  elseif m == "tools/call" then
    local tname = tostring(params.name or "")
    local args = type(params.arguments) == "table" and params.arguments or {}
    if tname == "read_guide" then
      local topic = trim(tostring(args.topic or "overview")):sub(1, 32):lower()
      local gmap = get_guide_map()
      if topic == "all" then
        local parts = {}
        for i = 1, #GUIDE_ORDER do
          local k = GUIDE_ORDER[i]
          if type(gmap[k]) == "string" then parts[#parts + 1] = gmap[k] end
        end
        return mcp_tool_result(id, table.concat(parts, "\n\n---\n\n"), false)
      elseif type(gmap[topic]) == "string" then
        return mcp_tool_result(id, gmap[topic], false)
      else
        return mcp_tool_result(id, { ok = false, err = "Unknown topic '" .. topic .. "'. Valid: overview, c-kit, c-wasm, lua-wasm, coral-room, tracker, classic, all" }, true)
      end
    elseif tname == "look" then
      local initial_tabs = ws_machines[machine_id] and count_table(ws_machines[machine_id]) or 0
      local cw = math.floor(tonumber(args.w) or 0)
      local ch = math.floor(tonumber(args.h) or 0)
      local has_crop = (cw > 0 and ch > 0)
      local req_crop = nil
      local req_msg = { type = "snap_req", ts_ms = now_ms() }
      if has_crop then
        req_crop = {
          x = math.max(0, math.min(2032, math.floor(tonumber(args.x) or 0))),
          y = math.max(0, math.min(1584, math.floor(tonumber(args.y) or 0))),
          w = math.max(16, math.min(2048, cw)),
          h = math.max(16, math.min(1600, ch)),
        }
        req_msg.x = req_crop.x
        req_msg.y = req_crop.y
        req_msg.w = req_crop.w
        req_msg.h = req_crop.h
      end

      local existing_snap = state.snaps[machine_id]
      local want_fresh = (args.refresh == true) or has_crop or (existing_snap == nil)
      local refresh_sent = false
      local fresh = false
      local req_id = 0
      local snap = existing_snap

      if want_fresh and initial_tabs > 0 then
        next_snap_req_id = next_snap_req_id + 1
        req_id = next_snap_req_id
        req_msg.req_id = req_id
        local waiter = register_snap_waiter(machine_id, req_id, req_crop)
        machine_broadcast(machine_id, req_msg, nil)
        refresh_sent = true
        if waiter then
          local got_snap = waiter.ch:recv(SNAP_WAIT_MS)
          remove_snap_waiter(machine_id, req_id)
          if type(got_snap) == "table" then
            snap = got_snap
            fresh = true
          else
            snap = state.snaps[machine_id]
            fresh = (snap ~= nil and snap.req_id == req_id)
          end
        else
          snap = state.snaps[machine_id]
          fresh = (snap ~= nil and snap.req_id == req_id)
        end
      end

      local tabs = ws_machines[machine_id] and count_table(ws_machines[machine_id]) or 0
      local mst = state.machines[machine_id]
      local active_name = "magic-home.spell"
      if mst and mst.last_ack and mst.last_ack.seq == 0 and mst.last_ack.name then
        active_name = mst.last_ack.name
      elseif mst and mst.current and mst.current.name then
        active_name = mst.current.name
      elseif mst and mst.last_ack and mst.last_ack.name then
        active_name = mst.last_ack.name
      end

      local crop_matched = false
      if snap then
        if has_crop then
          if snap.crop then
            crop_matched = (fresh and snap.req_id == req_id)
              or (snap.crop.x == req_crop.x and snap.crop.y == req_crop.y
                  and snap.crop.w == req_crop.w and snap.crop.h == req_crop.h)
          end
        else
          crop_matched = (snap.crop == nil)
        end
      end

      if not snap then
        return mcp_tool_result(id, {
          ok = true,
          has_image = false,
          fresh = false,
          crop_matched = false,
          machine_id = machine_id,
          connected_tabs = tabs,
          refresh_requested = refresh_sent,
          current_name = active_name,
          note = tabs > 0
            and "Browser tab connected; snapshot not received within timeout. Retry look({refresh:true}) once the program finishes booting."
            or ("No live browser tab connected for machine " .. machine_id .. " — open " .. origin_base .. "/"),
          last_ack = mst and mst.last_ack or nil,
        }, false)
      end
      local meta = {
        ok = true,
        has_image = true,
        fresh = fresh,
        crop_matched = crop_matched,
        machine_id = machine_id,
        connected_tabs = tabs,
        seq = snap.seq,
        w = snap.w,
        h = snap.h,
        mime = snap.mime,
        crop = snap.crop,
        age_ms = math.max(0, now_ms() - (snap.ts_ms or 0)),
        refresh_requested = refresh_sent,
        current_name = active_name,
        last_ack = mst and mst.last_ack or nil,
      }
      return mcp_tool_result(id, meta, false, snap)
    elseif tname == "cast" then
      local res, _, cerr = perform_cast(machine_id, args, false)
      if not res then return mcp_tool_result(id, { ok = false, err = cerr }, true) end
      return mcp_tool_result(id, res, false)
    elseif tname == "publish" then
      local pub_args = {}
      for k, v in pairs(args) do pub_args[k] = v end
      if type(pub_args.source) ~= "string" or #pub_args.source == 0 then
        local mst = state.machines[machine_id]
        local cur_sha = (mst and mst.current and mst.current.sha256) or (mst and mst.last_ack and mst.last_ack.sha256) or ""
        local staged = (#cur_sha == 64) and (state.stage[cur_sha] or (kv and kv:get("b:" .. cur_sha))) or nil
        if type(staged) ~= "string" or #staged == 0 then
          return mcp_tool_result(id, { ok = false, err = "E_NOT_FOUND: pass source or cast a program onto this machine first" }, true)
        end
        pub_args.source = staged
        if not pub_args.name and mst and mst.current then pub_args.name = mst.current.name end
        if not pub_args.title and mst and mst.current then pub_args.title = mst.current.title end
        if not pub_args.caption and mst and mst.current then pub_args.caption = mst.current.caption end
      end
      local res, _, perr = perform_publish(pub_args, origin_base, false)
      if not res then return mcp_tool_result(id, { ok = false, err = perr }, true) end
      return mcp_tool_result(id, res, false)
    elseif tname == "peek" then
      local mst = state.machines[machine_id]
      local tabs = ws_machines[machine_id] and count_table(ws_machines[machine_id]) or 0
      local snap = (args.include_image == true) and state.snaps[machine_id] or nil
      if args.detail == "casefile" then
        local fb_name = (mst and mst.last_ack and mst.last_ack.seq == 0 and mst.last_ack.name)
          or (mst and mst.current and mst.current.name)
          or (mst and mst.last_ack and mst.last_ack.name)
          or "magic-home.spell"
        local fb_sha = (mst and mst.last_ack and mst.last_ack.seq == 0 and mst.last_ack.sha256)
          or (mst and mst.current and mst.current.sha256)
          or (mst and mst.last_ack and mst.last_ack.sha256)
          or ""
        local live = false
        local rpc_err = nil
        local raw_cf = nil
        if tabs > 0 then
          local rpc_res, rerr = call_machine_rpc(machine_id, "casefile", {})
          if rpc_res and rpc_res.ok then
            raw_cf = type(rpc_res.data) == "table" and rpc_res.data or rpc_res.casefile
            live = true
          else
            rpc_err = (rpc_res and rpc_res.error) or rerr
          end
        end
        local now_tabs = ws_machines[machine_id] and count_table(ws_machines[machine_id]) or 0
        local cf = sanitize_casefile(raw_cf, now_tabs, fb_name, fb_sha, mst and mst.last_ack or nil)
        cf.ok = true
        cf.machine_id = machine_id
        cf.detail = "casefile"
        cf.live = live
        if rpc_err then cf.rpc_error = tostring(rpc_err):sub(1, 256) end
        return mcp_tool_result(id, cf, false, snap)
      end
      local is_default = (not mst) or (not mst.current and (not mst.last_ack or not mst.last_ack.name or mst.last_ack.name == "magic-home.spell"))
      if is_default then
        return mcp_tool_result(id, {
          ok = true,
          empty = true,
          machine_id = machine_id,
          active_name = "magic-home.spell",
          connected_tabs = tabs,
          has_image = state.snaps[machine_id] ~= nil,
          sea_url = origin_base .. "/sea",
          atlas_url = origin_base .. "/atlas",
          hint = "Machine is on its default cartridge. Call atlas_search({latest_only:true}) or sea({latest_only:true}) to browse published programs, read_guide({topic:'c-kit'}) before casting, or cast({source|ref}) to boot a program live.",
          last_ack = (mst and mst.last_ack) or nil,
        }, false, snap)
      end
      local out = {}
      local prefer_ack = (mst.last_ack ~= nil and mst.last_ack.seq == 0 and (mst.last_ack.name ~= nil or mst.last_ack.sha256 ~= nil))
      if mst.current and not prefer_ack then
        for k, v in pairs(mst.current) do out[k] = v end
      elseif mst.last_ack then
        if mst.last_ack.name then out.name = mst.last_ack.name end
        if mst.last_ack.title then out.title = mst.last_ack.title end
        if mst.last_ack.sha256 then
          out.sha256 = mst.last_ack.sha256
          out.true_name = "/c/" .. mst.last_ack.sha256
        end
        out.seq = mst.last_ack.seq
      end
      out.ok = true
      out.empty = false
      out.machine_id = machine_id
      out.active_name = out.name or (mst.last_ack and mst.last_ack.name) or "magic-home.spell"
      out.connected_tabs = tabs
      out.has_image = state.snaps[machine_id] ~= nil
      if mst.last_ack then out.last_ack = mst.last_ack end
      local cur_sha = (prefer_ack and mst.last_ack.sha256)
        or (mst.current and mst.current.sha256)
        or (mst.last_ack and mst.last_ack.sha256) or ""
      if is_hex64(cur_sha) then
        local raw = state.stage[cur_sha] or (kv and kv:get("b:" .. cur_sha)) or nil
        if type(raw) == "string" then out.source = raw end
      end
      return mcp_tool_result(id, out, false, snap)
    elseif tname == "sea" then
      local lim = math.min(MAX_SEA_RING, math.max(1, math.floor(tonumber(args.limit) or 20)))
      local entries, cnt = list_sea_entries(origin_base, lim, args.latest_only == true)
      return mcp_tool_result(id, { ok = true, count = cnt, entries = entries }, false)
    elseif tname == "fetch_blob" then
      local sha = tostring(args.sha256 or ""):gsub("^/c/", ""):gsub("^blob/", ""):gsub("^stage/", "")
      if not is_hex64(sha) then
        return mcp_tool_result(id, { ok = false, err = "E_BAD_HEADER: expected 64-hex sha256" }, true)
      end
      local raw = (kv and kv:get("b:" .. sha)) or state.stage[sha] or nil
      if type(raw) ~= "string" then
        local pack_idx = get_pack_index()
        for i = 1, #pack_idx do
          local pe = pack_idx[i]
          if type(pe) == "table" and pe.h == sha then
            local gtopic = guide_topic_for_name(pe.n)
            local pack_h = tostring(state.assets.pack or "")
            local hint = gtopic
              and ("Call read_guide({topic:'" .. gtopic .. "'}) for its complete ABI and examples.")
              or "Call read_guide({topic:'overview'}) or fetch the immutable spell-pack/1 bundle at pack_url."
            return mcp_tool_result(id, {
              ok = false,
              err = "E_IN_PACK: '" .. tostring(pe.n or sha) .. "' is bundled in the immutable spell-pack/1 (not in KV). " .. hint,
              name = pe.n,
              guide_topic = gtopic,
              pack_url = (#pack_h == 64) and (cas_origin .. "/c/" .. pack_h) or "",
            }, true)
          end
        end
        return mcp_tool_result(id, { ok = false, err = "E_NOT_FOUND" }, true)
      end
      return mcp_tool_result(id, {
        ok = true, sha256 = sha, true_name = "/c/" .. sha,
        share_url = origin_base .. "/#c=" .. sha, bytes = #raw, source = raw,
      }, false)
    elseif tname == "list_tongues" then
      local pack_h = tostring(state.assets.pack or "")
      return mcp_tool_result(id, {
        ok = true,
        spec = "SPELL/1 (1.0-rc.1)",
        machine_id = machine_id,
        mcp_url = origin_base .. "/m/" .. machine_id .. "/mcp",
        atlas_url = origin_base .. "/atlas",
        pack_url = (#pack_h == 64) and (cas_origin .. "/c/" .. pack_h) or "",
        fast_aot_tongues = { "c-kit", "c-wasm", "lua-wasm", "bf-wasm" },
        multiplayer_tongues = { "coral-room", "sea" },
        composable_layers = { "loom", "prism", "shard", "frame", "rio", "wiretap", "halftone", "biti", "amber-crt", "profile", "wasm-jit", "interp", "alias", "sea" },
        pins = { "surface", "compute", "chan", "cas", "store", "net", "clock", "proc" },
        c_kit_hint = "RECOMMENDED: Start with `#! c-kit` (C99->WASM32 up to 1,048,576 px: 640x400 default, 1280x720/1280x800, or dynamic native viewport frame_w()==0, plus 95-glyph 5x7 font with descenders, 2D/gradient/round-rect/alpha, buttons/sliders, on_char, multi-wave WebAudio snd_play/snd_beep, zero-room multiplayer chan_send/chan_recv, async HTTPS net_get/net_post/net_poll, persistent store_get/store_put/store_del, and sys_boot/sys_boot_src). Call read_guide({topic:'c-kit'}).",
        c_wasm_hint = "Raw pixel shader mode: `#! c-wasm` with `int render(int t)` writing `fb[y*W+x]` (W*H <= 1048576).",
        coral_room_hint = "Start with `#! coral-room` followed by `x y #rrggbb` lines (0..39, 0..19) for live multi-tab WebSocket pixel canvas synced automatically by app SHA-256.",
      }, false)
    elseif tname == "atlas_search" then
      local atlas, name_to_sha, sea_rank = build_live_atlas(origin_base, cas_origin)
      return mcp_tool_result(id, search_live_atlas(atlas, args, name_to_sha, origin_base, sea_rank), false)
    elseif tname == "atlas_inspect" then
      local atlas, name_to_sha = build_live_atlas(origin_base, cas_origin)
      local nd = resolve_atlas_node(atlas, args.ref, name_to_sha)
      if not nd then
        return mcp_tool_result(id, { ok = false, err = "E_NOT_FOUND: " .. tostring(args.ref or "") }, true)
      end
      local function sum_list(arr)
        local out = {}
        if type(arr) == "table" and not arr._empty_array then
          for i = 1, #arr do
            local tid = arr[i]
            local tn = atlas.nodes[tid]
            if tn then
              out[#out + 1] = { sha256 = tn.sha256, true_name = "/c/" .. tn.sha256, names = tn.names, kind = tn.kind, summary = tn.summary }
            else
              out[#out + 1] = { ref = tid, unresolved = true }
            end
          end
        end
        return to_json_arr(out)
      end
      local pack_h = tostring(state.assets.pack or "")
      local out = {
        ok = true,
        node = nd,
        true_name = "/c/" .. nd.sha256,
        share_url = origin_base .. "/#c=" .. nd.sha256,
        parent_nodes = sum_list(nd.parents),
        used_by_nodes = sum_list(nd.used_by),
        pack_url = (#pack_h == 64) and (cas_origin .. "/c/" .. pack_h) or "",
      }
      local raw = (kv and kv:get("b:" .. nd.sha256)) or state.stage[nd.sha256] or nil
      if type(raw) == "string" then
        out.source = raw
      else
        local nm1 = (type(nd.names) == "table" and not nd.names._empty_array) and tostring(nd.names[1] or "") or ""
        local gtopic = guide_topic_for_name(nm1)
        if gtopic then
          out.guide_topic = gtopic
          out.note = "Bundled in immutable spell-pack/1; call read_guide({topic:'" .. gtopic .. "'}) for full ABI & signatures."
        end
      end
      return mcp_tool_result(id, out, false)
    elseif tname == "atlas_packs" then
      local pack_idx = get_pack_index()
      return mcp_tool_result(id, {
        ok = true,
        format = "spell-atlas/1",
        atlas_url = origin_base .. "/atlas",
        assets = {
          wasm = is_hex64(state.assets.wasm) and (cas_origin .. "/c/" .. state.assets.wasm) or "",
          host = is_hex64(state.assets.host) and (cas_origin .. "/c/" .. state.assets.host) or "",
          pack = is_hex64(state.assets.pack) and (cas_origin .. "/c/" .. state.assets.pack) or "",
        },
        pack_entries = #pack_idx,
        live_sea_entries = #state.sea,
        mirrors = {
          { kind = "ces", base = cas_origin },
          { kind = "ces-service", base = origin_base },
        },
      }, false)
    elseif tname == "machine_state" then
      local op = trim(tostring(args.op or "")):lower()
      if op ~= "list" and op ~= "get" and op ~= "put" and op ~= "del" and op ~= "export" and op ~= "import" then
        return mcp_tool_result(id, { ok = false, err = "E_BAD_ARGS: op must be list|get|put|del|export|import" }, true)
      end
      local rpc_args = { op = op }
      if op == "get" or op == "put" or op == "del" then
        if type(args.key) ~= "string" or #args.key == 0 or #args.key > 128 then
          return mcp_tool_result(id, { ok = false, err = "E_BAD_ARGS: key must be a 1..128 byte string" }, true)
        end
        if (op == "put" or op == "del") and args.key == "__id_pub" then
          return mcp_tool_result(id, { ok = false, err = "E_FORBIDDEN: __id_pub is read-only" }, true)
        end
        rpc_args.key = args.key
      end
      if op == "put" then
        if type(args.value) ~= "string" then
          return mcp_tool_result(id, { ok = false, err = "E_BAD_ARGS: value must be a string" }, true)
        end
        if #args.value > 4095 then
          return mcp_tool_result(id, { ok = false, err = "E_PAYLOAD_TOO_LARGE: value exceeds 4095 byte limit" }, true)
        end
        rpc_args.value = args.value
      elseif op == "import" then
        if type(args.bundle) ~= "table" then
          return mcp_tool_result(id, { ok = false, err = "E_BAD_ARGS: bundle must be a JSON object of key -> string" }, true)
        end
        local clean_bundle = {}
        local b_bytes = 0
        for bk, bv in pairs(args.bundle) do
          if type(bk) ~= "string" or #bk == 0 or #bk > 128 or type(bv) ~= "string" then
            return mcp_tool_result(id, { ok = false, err = "E_BAD_ARGS: bundle entries must map 1..128 B string keys to string values" }, true)
          end
          if #bv > 4095 then
            return mcp_tool_result(id, { ok = false, err = "E_PAYLOAD_TOO_LARGE: bundle value for '" .. bk .. "' exceeds 4095 B" }, true)
          end
          b_bytes = b_bytes + #bk + #bv
          if b_bytes > 65536 then
            return mcp_tool_result(id, { ok = false, err = "E_FUEL: import bundle exceeds 64 KiB store cap" }, true)
          end
          clean_bundle[bk] = bv
        end
        rpc_args.bundle = clean_bundle
      end
      local res, rerr = call_machine_rpc(machine_id, "state", rpc_args)
      if not res then
        return mcp_tool_result(id, { ok = false, machine_id = machine_id, err = rerr }, true)
      end
      if res.ok ~= true then
        return mcp_tool_result(id, { ok = false, machine_id = machine_id, err = tostring(res.error or "E_RPC_FAILED") }, true)
      end
      return mcp_tool_result(id, {
        ok = true,
        machine_id = machine_id,
        op = op,
        data = sanitize_state_reply(op, res.data),
      }, false)
    elseif tname == "machine_drive" then
      local acts = args.actions
      if type(acts) ~= "table" or #acts < 1 or #acts > MAX_DRIVE_ACTIONS then
        return mcp_tool_result(id, { ok = false, err = "E_BAD_ARGS: actions must be an array of 1.." .. tostring(MAX_DRIVE_ACTIONS) .. " actions" }, true)
      end
      local clean_acts = {}
      for i = 1, #acts do
        local a = acts[i]
        if type(a) ~= "table" then
          return mcp_tool_result(id, { ok = false, err = "E_BAD_ARGS: each action must be an object" }, true)
        end
        local atype = tostring(a.type or "")
        if atype == "key" then
          local kact = tostring(a.action or "press")
          if kact ~= "down" and kact ~= "up" and kact ~= "press" then kact = "press" end
          clean_acts[i] = {
            type = "key",
            key = tostring(a.key or ""):sub(1, 32),
            text = (type(a.text) == "string") and a.text:sub(1, 16) or nil,
            action = kact,
            mods = bit.band(math.floor(tonumber(a.mods) or 0), 15),
          }
        elseif atype == "text" then
          clean_acts[i] = { type = "text", text = tostring(a.text or ""):sub(1, 512) }
        elseif atype == "paste" then
          clean_acts[i] = { type = "paste", text = tostring(a.text or ""):sub(1, 4096) }
        elseif atype == "mouse" then
          local mact = tostring(a.action or "click")
          if mact ~= "down" and mact ~= "up" and mact ~= "move" and mact ~= "click" then mact = "click" end
          clean_acts[i] = {
            type = "mouse",
            action = mact,
            x = math.max(0, math.min(4096, math.floor(tonumber(a.x) or 0))),
            y = math.max(0, math.min(4096, math.floor(tonumber(a.y) or 0))),
            button = math.max(1, math.min(3, math.floor(tonumber(a.button) or 1))),
            mods = bit.band(math.floor(tonumber(a.mods) or 0), 15),
          }
        else
          return mcp_tool_result(id, { ok = false, err = "E_BAD_ARGS: action.type must be key|text|paste|mouse" }, true)
        end
      end
      local inc_cf = (args.include_casefile ~= false)
      local inc_img = (args.include_image == true)
      local res, rerr = call_machine_rpc(machine_id, "drive", {
        actions = clean_acts,
        include_casefile = inc_cf,
        include_image = inc_img,
      })
      if not res then
        return mcp_tool_result(id, { ok = false, machine_id = machine_id, err = rerr }, true)
      end
      if res.ok ~= true then
        return mcp_tool_result(id, { ok = false, machine_id = machine_id, err = tostring(res.error or "E_RPC_FAILED") }, true)
      end
      local now_tabs = ws_machines[machine_id] and count_table(ws_machines[machine_id]) or 0
      local mst = state.machines[machine_id]
      local out = {
        ok = true,
        machine_id = machine_id,
        executed = (type(res.data) == "table" and tonumber(res.data.executed)) or #clean_acts,
      }
      if inc_cf then
        local raw_cf = (type(res.casefile) == "table") and res.casefile
          or (type(res.data) == "table" and type(res.data.casefile) == "table" and res.data.casefile)
          or nil
        out.casefile = sanitize_casefile(raw_cf, now_tabs,
          (mst and mst.current and mst.current.name) or "magic-home.spell",
          (mst and mst.current and mst.current.sha256) or "",
          mst and mst.last_ack or nil)
      end
      local img_snap = nil
      if inc_img then
        local inline_snap = sanitize_rpc_snap(res.snap)
        if inline_snap then
          store_machine_snap(machine_id, inline_snap)
          img_snap = inline_snap
        elseif type(res.data) ~= "table" or res.data.image_captured ~= false then
          img_snap = state.snaps[machine_id]
        end
        out.has_image = img_snap ~= nil
      end
      return mcp_tool_result(id, out, false, img_snap)
    elseif tname == "discover_peers" then
      local kf = trim(tostring(args.kind or "")):lower()
      if #kf > 0 and kf ~= "service" and kf ~= "archive" and kf ~= "wind" then
        return mcp_tool_result(id, { ok = false, err = "E_BAD_ARGS: kind must be service, archive, or wind" }, true)
      end
      local list = list_peers(kf)
      local rock_self, rock_peers = get_live_rock_topology()
      local out = {
        ok = true,
        peers_url = origin_base .. "/peers",
        count = #list,
        max_peers = MAX_PEERS,
        peers = to_json_arr(list),
        rock_peers = to_json_arr(rock_peers),
      }
      if rock_self then out.rock_self = rock_self end
      return mcp_tool_result(id, out, false)
    end
    return mcp_error(id, -32601, "Unknown tool: " .. tname)
  end

  return mcp_error(id, -32601, "Method not found: " .. m)
end

local function handle_http_request(req)
  state.stats.http = state.stats.http + 1
  local method = req.method
  local path = req.path or "/"
  local prefix = sanitize_prefix(req.headers["x-forwarded-prefix"] or "")
  local host = sanitize_host(req.headers["x-forwarded-host"] or req.headers["host"])
  local proto = (req.headers["x-forwarded-proto"] == "http") and "http" or "https"
  local cas_origin = proto .. "://" .. host
  local origin_base = cas_origin .. prefix

  if (method == "GET" or method == "HEAD") and (path == "/" or path == "/index.html") then
    return make_resp(200, "text/html; charset=utf-8", render_glass_shell(prefix, origin_base, proto, host), {
      ["Content-Security-Policy"] = build_glass_csp(proto, host, true),
      ["X-Frame-Options"] = "DENY",
      ["Cache-Control"] = "no-store",
    })
  end

  -- Private Ephemeral Machine MCP Cable (`POST /m/<machine-id>/mcp`)
  if path:sub(1, 3) == "/m/" then
    local rest = path:sub(4)
    local slash = rest:find("/", 1, true)
    local mid = slash and rest:sub(1, slash - 1) or rest
    local tail = slash and rest:sub(slash) or ""
    if not is_valid_machine(mid) then
      return json_resp(400, { ok = false, err = "E_BAD_MACHINE: machine_id must be 16..32 lowercase hex chars" })
    end
    if tail == "/mcp" then
      if method == "POST" then return handle_mcp_request(req, mid, origin_base, cas_origin) end
      if method == "OPTIONS" or method == "DELETE" then
        return make_resp(204, "text/plain; charset=utf-8", "", { ["Allow"] = "POST, OPTIONS, DELETE", ["Mcp-Protocol-Version"] = MCP_PROTOCOL_VERSION })
      end
      return make_resp(405, "text/plain; charset=utf-8", "Method Not Allowed: POST JSON-RPC 2.0 to /m/" .. mid .. "/mcp", { ["Allow"] = "POST, OPTIONS, DELETE" })
    end
    if method == "POST" and tail == "/cast" then
      local ct = (req.headers["content-type"] or ""):lower()
      if not ct:find("application/json", 1, true) then
        return json_resp(415, { ok = false, err = "E_UNSUPPORTED_MEDIA: require Content-Type: application/json" })
      end
      local parsed, perr = json_decode(req.body or "")
      if not parsed then return json_resp(400, { ok = false, err = "E_BAD_JSON: " .. tostring(perr) }) end
      local res, status, err = perform_cast(mid, parsed, false)
      if not res then return json_resp(status or 400, { ok = false, err = err }) end
      return json_resp(200, res)
    end
  end

  if (method == "GET" or method == "HEAD") and path == "/agent.json" then
    local pack_h = tostring(state.assets.pack or "")
    return json_resp(200, {
      name = "spell",
      spec = "SPELL/1 (1.0-rc.1)",
      service_url = origin_base .. "/",
      machine_mcp_template = origin_base .. "/m/<machine-id>/mcp",
      mcp_transport = "streamable-http",
      publish_url = origin_base .. "/publish",
      machine_ws = (proto == "https" and "wss://" or "ws://") .. host .. prefix .. "/ws?m=<machine-id>",
      sea_url = origin_base .. "/sea",
      atlas_url = origin_base .. "/atlas",
      peers_url = origin_base .. "/peers",
      pack_url = (#pack_h == 64) and (cas_origin .. "/c/" .. pack_h) or "",
      blob_prefix = origin_base .. "/blob/",
      cas_prefix = cas_origin .. "/c/",
      public_publishing = not state.public_paused,
      max_spell_bytes = MAX_SPELL_BYTES,
      active_machines = ws_machine_count,
      active_topics = ws_topic_count,
      sea_entries = #state.sea,
      peer_count = #state.peers,
      honest_scope = "Zero-VPS phantom-localhost WASM32 SPELL/1 machine + ephemeral private MCP cable (/m/<id>/mcp) + immutable content-addressed publishing (/#c=<sha256> & spell-atlas/1) + orthogonal multiplayer chan.",
    }, { ["Cache-Control"] = "no-store" })
  end

  if (method == "GET" or method == "HEAD") and path == "/atlas" then
    if atlas_http_cache.rev == state.sea_rev
       and atlas_http_cache.origin == origin_base
       and atlas_http_cache.cas == cas_origin
       and atlas_http_cache.json ~= nil then
      state.stats.atlas_cache_hits = state.stats.atlas_cache_hits + 1
    else
      local atlas = build_live_atlas(origin_base, cas_origin)
      atlas_http_cache.rev = state.sea_rev
      atlas_http_cache.origin = origin_base
      atlas_http_cache.cas = cas_origin
      atlas_http_cache.json = json_encode(atlas)
    end
    return make_resp(200, "application/json; charset=utf-8", atlas_http_cache.json, { ["Cache-Control"] = "no-store" })
  end

  if (method == "GET" or method == "HEAD") and path == "/sea" then
    local q = parse_query(req.query)
    local latest_only = (q.latest == "1" or q.latest == "true" or q.latest_only == "1" or q.latest_only == "true" or q.dedup == "1" or q.dedup == "true")
    local lim = nil
    if q.limit ~= nil and #q.limit > 0 then
      local n = tonumber(q.limit)
      if n then lim = math.min(MAX_SEA_RING, math.max(1, math.floor(n))) end
    end
    local entries, cnt = list_sea_entries(origin_base, lim, latest_only)
    return json_resp(200, { ok = true, count = cnt, entries = entries }, { ["Cache-Control"] = "no-store" })
  end

  if (method == "GET" or method == "HEAD") and path:sub(1, 6) == "/blob/" then
    local sha = path:sub(7)
    if not is_hex64(sha) then
      return make_resp(400, "text/plain; charset=utf-8", "E_BAD_HEADER")
    end
    local raw = kv and kv:get("b:" .. sha) or nil
    if type(raw) ~= "string" then
      return make_resp(404, "text/plain; charset=utf-8", "E_NOT_FOUND")
    end
    return make_resp(200, "text/plain; charset=utf-8", raw, {
      ["Cache-Control"] = "public, max-age=31536000, immutable",
    })
  end

  if (method == "GET" or method == "HEAD") and path:sub(1, 7) == "/stage/" then
    local sha = path:sub(8)
    if not is_hex64(sha) then
      return make_resp(400, "text/plain; charset=utf-8", "E_BAD_HEADER")
    end
    local raw = state.stage[sha] or (kv and kv:get("b:" .. sha)) or nil
    if type(raw) ~= "string" then
      return make_resp(404, "text/plain; charset=utf-8", "E_NOT_FOUND")
    end
    return make_resp(200, "text/plain; charset=utf-8", raw, {
      ["Cache-Control"] = "no-store",
    })
  end

  if (method == "GET" or method == "HEAD") and path == "/peers" then
    local q = parse_query(req.query)
    local kf = trim(tostring(q.kind or "")):lower()
    if #kf > 0 and kf ~= "service" and kf ~= "archive" and kf ~= "wind" then
      return json_resp(400, { ok = false, err = "E_BAD_ARGS: kind must be service, archive, or wind" })
    end
    local list = list_peers(kf)
    local rock_self, rock_peers = get_live_rock_topology()
    local payload = {
      ok = true,
      count = #list,
      max_peers = MAX_PEERS,
      peers = to_json_arr(list),
      rock_peers = to_json_arr(rock_peers),
    }
    if rock_self then payload.rock_self = rock_self end
    return json_resp(200, payload, { ["Cache-Control"] = "no-store" })
  end

  if method == "POST" and path == "/peers" then
    local ct = (req.headers["content-type"] or ""):lower()
    if not ct:find("application/json", 1, true) then
      return json_resp(415, { ok = false, err = "E_UNSUPPORTED_MEDIA: require Content-Type: application/json" })
    end
    local parsed, perr = json_decode(req.body or "")
    if not parsed then
      return json_resp(400, { ok = false, err = "E_BAD_JSON: " .. tostring(perr) })
    end
    local res, status, err = perform_peer_announce(parsed, false)
    if not res then
      return json_resp(status or 400, { ok = false, err = err })
    end
    return json_resp(200, res)
  end

  if method == "POST" and path == "/publish" then
    local ct = (req.headers["content-type"] or ""):lower()
    if not ct:find("application/json", 1, true) then
      return json_resp(415, { ok = false, err = "E_UNSUPPORTED_MEDIA: require Content-Type: application/json" })
    end
    local parsed, perr = json_decode(req.body or "")
    if not parsed then
      return json_resp(400, { ok = false, err = "E_BAD_JSON: " .. tostring(perr) })
    end
    local res, status, err = perform_publish(parsed, origin_base, false)
    if not res then
      return json_resp(status or 400, { ok = false, err = err })
    end
    return json_resp(200, res)
  end

  return make_resp(404, "text/plain; charset=utf-8", "Not found")
end

-- ---- WebSocket Handler (`progws.js` Over `ces.conn`: Ephemeral Machine Cable + Topic `chan`) ----
local function handle_ws_open(ws)
  state.stats.ws_opens = state.stats.ws_opens + 1
  local raw_origin = ws.headers and ws.headers["origin"] or ""
  if type(raw_origin) == "string" and #trim(raw_origin) > 0 then
    local expected_host = sanitize_host(ws.headers and (ws.headers["x-forwarded-host"] or ws.headers["host"])):lower()
    local origin_host = extract_origin_host(raw_origin)
    if not origin_host or origin_host ~= expected_host then
      ws.send(json_encode({ type = "error", status = 403, err = "E_FORBIDDEN: cross-origin WebSocket denied" }))
      ws.close()
      return
    end
  end
  local q = parse_query(ws.query)
  local mid = q.m or ""
  if not is_valid_machine(mid) then
    ws.send(json_encode({ type = "error", err = "E_BAD_MACHINE" }))
    ws.close()
    return
  end
  local peers = ws_machines[mid]
  if not peers then
    if ws_machine_count >= MAX_MACHINES then
      local now = now_us()
      local evict_mid, evict_tier, oldest_us = nil, nil, nil
      for cmid, cpeers in pairs(ws_machines) do
        local mach_last = 0
        for _, cws in pairs(cpeers) do
          local lu = cws.last_us or 0
          if lu > mach_last then mach_last = lu end
        end
        if (now - mach_last) > MACHINE_IDLE_EVICT_US then
          local mst = state.machines[cmid]
          local is_active_mcp = (mst ~= nil) and (((mst.seq or 0) > 0) or (mst.last_ack ~= nil))
          local tier = is_active_mcp and 1 or 0
          if not evict_mid or tier < evict_tier or (tier == evict_tier and mach_last < oldest_us) then
            evict_mid = cmid
            evict_tier = tier
            oldest_us = mach_last
          end
        end
      end
      if evict_mid then
        local victim_peers = ws_machines[evict_mid]
        local to_close = {}
        if victim_peers then
          for _, vws in pairs(victim_peers) do to_close[#to_close + 1] = vws end
        end
        for i = 1, #to_close do to_close[i].close() end
      end
    end
    if ws_machine_count >= MAX_MACHINES then
      ws.send(json_encode({ type = "error", err = "E_FUEL: max active machines reached" }))
      ws.close()
      return
    end
    peers = {}
    ws_machines[mid] = peers
    ws_machine_count = ws_machine_count + 1
  end
  if count_table(peers) >= MAX_TABS_PER_MACH then
    ws.send(json_encode({ type = "error", err = "E_FUEL: max tabs per machine reached" }))
    ws.close()
    return
  end
  ws.machine_id = mid
  ws.topics = {}
  ws.topic_order = {}
  ws.last_us = now_us()
  peers[ws.id] = ws

  ws.send(json_encode({
    type = "welcome",
    machine_id = mid,
    connected_tabs = count_table(peers),
  }))

  local win_sec = math.floor(now_us() / 1000000)
  local win_cnt = 0
  local chan_sec = win_sec
  local chan_cnt = 0

  ws.on_message = function(payload)
    if type(payload) ~= "string" or #payload == 0 or #payload > MAX_WS_FRAME then return end
    local now = now_us()
    ws.last_us = now
    local sec = math.floor(now / 1000000)
    if sec ~= win_sec then win_sec = sec; win_cnt = 0 end
    win_cnt = win_cnt + 1
    if win_cnt > WS_MSG_PER_SEC then return end

    local msg = json_decode(payload)
    if type(msg) ~= "table" then return end
    if msg.type == "ping" then
      return
    elseif msg.type == "chan_join" and type(msg.topic) == "string" then
      topic_join(ws, msg.topic)
    elseif msg.type == "chan" and type(msg.msg) == "string" then
      if #msg.msg > MAX_CHAN_MSG_BYTES then return end
      if sec ~= chan_sec then chan_sec = sec; chan_cnt = 0 end
      chan_cnt = chan_cnt + 1
      if chan_cnt > CHAN_MSG_PER_SEC then return end
      state.stats.ws_msgs = state.stats.ws_msgs + 1
      local topic = type(msg.topic) == "string" and msg.topic:sub(1, 96) or ""
      if #topic > 0 and topic_join(ws, topic) then
        send_to_peers(ws_topics[topic], {
          type = "chan",
          topic = topic,
          msg = msg.msg:sub(1, MAX_CHAN_MSG_BYTES),
        }, ws.id)
      end
    elseif msg.type == "ack" then
      local mst = touch_machine(mid)
      local seq = math.floor(tonumber(msg.seq) or 0)
      if seq == 0 or seq == mst.seq then
        mst.last_ack = {
          seq = seq,
          ok = msg.ok == true,
          err = type(msg.err) == "string" and msg.err:sub(1, 512) or "",
          name = type(msg.name) == "string" and msg.name:sub(1, 64) or nil,
          title = type(msg.title) == "string" and msg.title:sub(1, 96) or nil,
          sha256 = is_hex64(msg.sha256) and msg.sha256 or nil,
          canvas_w = tonumber(msg.canvas_w) or nil,
          canvas_h = tonumber(msg.canvas_h) or nil,
          bloom_ms = tonumber(msg.bloom_ms) or 0,
          tick_ms = tonumber(msg.tick_ms) or 0,
          fps = type(msg.fps) == "string" and msg.fps:sub(1, 96) or "",
          runtime = type(msg.runtime) == "string" and msg.runtime:sub(1, 32) or "",
          isolated_worker = msg.isolated_worker == true,
          wasm_bytes = math.floor(tonumber(msg.wasm_bytes) or 0),
          lineage = sanitize_str_list(msg.lineage, 16, 64),
          pins = sanitize_str_list(msg.pins, 16, 32),
          ts_ms = now_ms(),
        }
      end
    elseif msg.type == "snap" then
      local mime = tostring(msg.mime or "")
      if (mime == "image/jpeg" or mime == "image/png" or mime == "image/webp") and is_valid_b64(msg.data) then
        local w = math.max(16, math.min(640, math.floor(tonumber(msg.w) or 320)))
        local h = math.max(16, math.min(400, math.floor(tonumber(msg.h) or 200)))
        local seq = math.max(0, math.floor(tonumber(msg.seq) or 0))
        local mst = state.machines[mid]
        local cur_seq = (mst and mst.seq) or 0
        if seq == 0 or seq == cur_seq or cur_seq == 0 then
          local snap_req_id = math.max(0, math.floor(tonumber(msg.req_id) or 0))
          local scrop = nil
          if type(msg.crop) == "table" and tonumber(msg.crop.w) and tonumber(msg.crop.h) then
            scrop = {
              x = math.max(0, math.min(2048, math.floor(tonumber(msg.crop.x) or 0))),
              y = math.max(0, math.min(1600, math.floor(tonumber(msg.crop.y) or 0))),
              w = math.max(16, math.min(2048, math.floor(tonumber(msg.crop.w) or 0))),
              h = math.max(16, math.min(1600, math.floor(tonumber(msg.crop.h) or 0))),
            }
          end
          local snap_obj = {
            seq = seq,
            req_id = snap_req_id,
            mime = mime,
            w = w,
            h = h,
            crop = scrop,
            data = msg.data,
            ts_ms = now_ms(),
          }
          store_machine_snap(mid, snap_obj)
          wake_snap_waiters(mid, snap_obj, snap_req_id)
        end
      end
    elseif msg.type == "rpc_res" then
      local rid = math.floor(tonumber(msg.req_id) or 0)
      if rid > 0 and rpc_waiters[mid] and rpc_waiters[mid][rid] then
        local res_obj = {
          req_id = rid,
          ok = msg.ok == true,
          data = msg.data,
          casefile = (type(msg.casefile) == "table") and msg.casefile or nil,
          snap = (type(msg.snap) == "table") and msg.snap or nil,
          error = (type(msg.error) == "string") and msg.error:sub(1, 512) or nil,
        }
        wake_rpc_waiter(mid, rid, res_obj)
      end
    end
  end

  ws.on_close = function()
    topic_leave_all(ws)
    local cur = ws_machines[mid]
    if cur and cur[ws.id] then
      cur[ws.id] = nil
      if count_table(cur) == 0 then
        ws_machines[mid] = nil
        ws_machine_count = math.max(0, ws_machine_count - 1)
        close_machine_snap_waiters(mid)
        close_machine_rpc_waiters(mid)
      end
    end
  end
end

-- ---- Minimal `ces.conn` HTTP/1.1 + `progws` Multiplexer ----
local REASON = {
  [200] = "OK", [202] = "Accepted", [204] = "No Content", [304] = "Not Modified", [400] = "Bad Request",
  [403] = "Forbidden", [404] = "Not Found", [405] = "Method Not Allowed",
  [413] = "Payload Too Large", [415] = "Unsupported Media Type",
  [429] = "Too Many Requests", [500] = "Internal Server Error", [503] = "Service Unavailable",
}

local function parse_http_head(head)
  local first_end = head:find("\r\n", 1, true)
  local req_line = first_end and head:sub(1, first_end - 1) or head
  local sp1 = req_line:find(" ", 1, true)
  if not sp1 then return nil end
  local sp2 = req_line:find(" ", sp1 + 1, true)
  if not sp2 then return nil end
  local method = req_line:sub(1, sp1 - 1)
  local target = req_line:sub(sp1 + 1, sp2 - 1)
  local qpos = target:find("?", 1, true)
  local path = qpos and target:sub(1, qpos - 1) or target
  local query = qpos and target:sub(qpos + 1) or ""
  local headers = {}
  local seen_cl = false
  if first_end then
    local pos = first_end + 2
    while pos <= #head do
      local nl = head:find("\r\n", pos, true)
      local ln = nl and head:sub(pos, nl - 1) or head:sub(pos)
      local col = ln:find(":", 1, true)
      if col and col > 1 then
        local k = trim(ln:sub(1, col - 1)):lower()
        local v = trim(ln:sub(col + 1))
        if k == "transfer-encoding" then
          return nil, "transfer-encoding not supported"
        end
        if k == "content-length" then
          if seen_cl then
            return nil, "duplicate content-length"
          end
          seen_cl = true
        end
        headers[k] = v
      end
      if not nl then break end
      pos = nl + 2
    end
  end
  return { method = method, path = path, query = query, headers = headers }
end

local close_conn

local function write_http_resp(conn, resp, is_head)
  local status = resp.status or 200
  local body = resp.body or ""
  local lines = { "HTTP/1.1 " .. tostring(status) .. " " .. (REASON[status] or "OK") }
  local hdrs = resp.headers or {}
  for k, v in pairs(hdrs) do
    lines[#lines + 1] = k .. ": " .. tostring(v)
  end
  lines[#lines + 1] = "Content-Length: " .. tostring(#body)
  lines[#lines + 1] = "Connection: close"
  local head_wire = table.concat(lines, "\r\n") .. "\r\n\r\n"
  local retries = 0
  local function write_part(s)
    local pos, len = 1, #s
    while pos <= len do
      local chunk = (pos == 1 and len <= 32768) and s or s:sub(pos, pos + 32767)
      local ok, err = conn:write(chunk)
      if not ok then
        if err == "tx_backpressure" and ces and ces.sleep then
          retries = retries + 1
          if retries > MAX_TX_RETRIES then
            close_conn(conn)
            return false
          end
          ces.sleep(10)
        else
          close_conn(conn)
          return false
        end
      else
        pos = pos + #chunk
      end
    end
    return true
  end
  if not write_part(head_wire) then return false end
  if not is_head and #body > 0 then
    if not write_part(body) then return false end
  end
  return true
end

local conns = {}
local conn_count = 0
local total_buf_bytes = 0

local function set_buf_bytes(st, n)
  if n < 0 then n = 0 end
  total_buf_bytes = math.max(0, total_buf_bytes + (n - st.buf_bytes))
  st.buf_bytes = n
  if n > 0 then
    if not st.buf_since_us then st.buf_since_us = now_us() end
  else
    st.buf_since_us = nil
  end
end

local function evict_largest_buffers(current_st)
  while total_buf_bytes > MAX_TOTAL_BUF do
    local victim_conn = nil
    local victim_since = math.huge
    local victim_bytes = -1
    -- First evict OTHER stalled sockets by oldest buf_since_us (tie-breaking on largest buffer)
    -- so many small attacker sockets cannot self-evict a legitimate large POST.
    for _, cst in pairs(conns) do
      if cst ~= current_st and not cst.closed then
        local b = cst.buf_bytes or 0
        if b > 0 then
          local bs = cst.buf_since_us or cst.last_us or 0
          if bs < victim_since or (bs == victim_since and b > victim_bytes) then
            victim_since = bs
            victim_bytes = b
            victim_conn = cst.conn
          end
        end
      end
    end
    if not victim_conn then
      if current_st and not current_st.closed and (current_st.buf_bytes or 0) > 0 then
        victim_conn = current_st.conn
      else
        break
      end
    end
    close_conn(victim_conn)
  end
end

local function cleanup_conn(id)
  local st = conns[id]
  if not st then return end
  conns[id] = nil
  conn_count = math.max(0, conn_count - 1)
  set_buf_bytes(st, 0)
  st.closed = true
  if st.ws and not st.ws_closed then
    st.ws_closed = true
    if st.ws.on_close then pcall(st.ws.on_close) end
  end
end

close_conn = function(conn)
  cleanup_conn(conn.id)
  pcall(conn.close, conn)
end

local function make_ws(conn, hs)
  local ws = {
    id = conn.id,
    pubkey = conn.pubkey,
    path = (hs and hs.path) or "/ws",
    query = (hs and hs.query) or "",
    headers = (hs and hs.headers) or {},
    on_message = nil,
    on_close = nil,
  }
  function ws.send(msg)
    local st = conns[conn.id]
    if not st or st.closed then return nil, "closed" end
    msg = tostring(msg)
    if #msg > MAX_WS_FRAME then return nil, "payload too large" end
    local ok, err = conn:write(u32be(#msg) .. msg)
    if not ok then
      if err ~= "tx_backpressure" then close_conn(conn) end
      return nil, err
    end
    return true
  end
  function ws.close() close_conn(conn) end
  return ws
end

local function on_http_data(st, conn, data)
  st.buf = (st.buf or "") .. data
  set_buf_bytes(st, #st.buf)
  if total_buf_bytes > MAX_TOTAL_BUF then
    evict_largest_buffers(st)
    if st.closed then return end
  end
  if not st.req then
    if #st.buf > MAX_HEAD_BYTES and not st.buf:find("\r\n\r\n", 1, true) then
      write_http_resp(conn, make_resp(413, "text/plain", "Header too large"), false)
      close_conn(conn)
      return
    end
    local sep = st.buf:find("\r\n\r\n", 1, true)
    if not sep then return end
    local req = parse_http_head(st.buf:sub(1, sep - 1))
    if not req then
      write_http_resp(conn, make_resp(400, "text/plain", "Bad Request"), false)
      close_conn(conn)
      return
    end
    local raw_cl = req.headers["content-length"]
    local cl = 0
    if raw_cl ~= nil then
      if not raw_cl:match("^%d+$") then
        write_http_resp(conn, make_resp(400, "text/plain", "Bad Request"), false)
        close_conn(conn)
        return
      end
      cl = tonumber(raw_cl) or -1
    end
    if cl < 0 or cl > MAX_BODY_BYTES then
      write_http_resp(conn, json_resp(413, { ok = false, err = "E_PAYLOAD_TOO_LARGE: exceeds 256 KiB limit" }), false)
      close_conn(conn)
      return
    end
    st.req = req
    st.need_body = cl
    st.buf = st.buf:sub(sep + 4)
    set_buf_bytes(st, #st.buf)
  end
  if #st.buf < st.need_body then return end
  st.req.body = st.buf:sub(1, st.need_body)
  st.buf = nil
  set_buf_bytes(st, 0)
  st.done = true
  local ok, resp = pcall(handle_http_request, st.req)
  if st.closed then return end
  if not ok then resp = make_resp(500, "text/plain", "Internal Server Error") end
  write_http_resp(conn, resp, st.req.method == "HEAD")
  close_conn(conn)
end

local function on_ws_data(st, conn, data)
  st.buf = (st.buf or "") .. data
  set_buf_bytes(st, #st.buf)
  if total_buf_bytes > MAX_TOTAL_BUF then
    evict_largest_buffers(st)
    if st.closed then return end
  end
  local pos = 1
  local blen = #st.buf
  local frames = 0
  while blen - pos + 1 >= 4 do
    local flen = rd_u32be(st.buf, pos)
    if flen > MAX_WS_FRAME then close_conn(conn); return end
    if blen - pos + 1 < 4 + flen then break end
    frames = frames + 1
    if frames > 64 then close_conn(conn); return end
    local payload = st.buf:sub(pos + 4, pos + 3 + flen)
    pos = pos + 4 + flen
    if not st.ws then
      local sep = payload:find("\r\n\r\n", 1, true)
      local hs = parse_http_head(sep and payload:sub(1, sep - 1) or payload)
      if not hs then close_conn(conn); return end
      st.ws = make_ws(conn, hs)
      pcall(handle_ws_open, st.ws)
    elseif st.ws.on_message then
      pcall(st.ws.on_message, payload)
    end
    if st.closed then return end
  end
  st.buf = (pos <= blen) and st.buf:sub(pos) or ""
  set_buf_bytes(st, #st.buf)
end

-- ---- Paid / Signed RPC Plane (`on_l2call`) ----
local function is_owner(info)
  return type(info) == "table" and info.payer ~= nil and ces.owner_pubkey and info.payer == ces.owner_pubkey()
end

local function split_first(s)
  local sp = s:find(" ", 1, true)
  if not sp then return s, "" end
  return s:sub(1, sp - 1), trim(s:sub(sp + 1))
end

local function handle_l2call(memo, info)
  if type(memo) ~= "string" then return json_encode({ ok = false, err = "bad_memo" }) end
  local cmd, rest = split_first(trim(memo))
  if cmd == "ping" then
    local pk = ces.program_pubkey and tohex(ces.program_pubkey()):sub(1, 16) or "0000000000000000"
    return "ok spell/ces/v1 " .. pk
  elseif cmd == "stat" then
    return json_encode({
      ok = true,
      service = "spell",
      spec = "SPELL/1",
      public_paused = state.public_paused,
      active_machines = ws_machine_count,
      active_topics = ws_topic_count,
      conns = conn_count,
      sea_entries = #state.sea,
      peer_count = #state.peers,
      assets_pinned = (is_hex64(state.assets.wasm) and is_hex64(state.assets.host) and is_hex64(state.assets.pack)),
      assets = state.assets,
      stats = state.stats,
    })
  elseif cmd == "sea" then
    local entries = #state.sea > 0 and state.sea or { _empty_array = true }
    return json_encode({ ok = true, count = #state.sea, entries = entries })
  end

  -- Owner-only administration & signed zero-rate-limit publishing
  if not is_owner(info) then
    return json_encode({ ok = false, err = "E_FORBIDDEN: owner signature required" })
  end

  if cmd == "pin-assets" then
    local tbl, err = json_decode(rest)
    if type(tbl) ~= "table" then return json_encode({ ok = false, err = "E_BAD_JSON: " .. tostring(err) }) end
    if is_hex64(tbl.wasm) then state.assets.wasm = tbl.wasm end
    if is_hex64(tbl.host) then state.assets.host = tbl.host end
    if is_hex64(tbl.pack) then state.assets.pack = tbl.pack end
    state.assets_rev = math.max(state.assets_rev + 1, now_ms())
    state.sea_rev = state.sea_rev + 1
    local save_tbl = {
      wasm = state.assets.wasm,
      host = state.assets.host,
      pack = state.assets.pack,
      _rev = state.assets_rev,
    }
    kv_put_safe("sys:assets", json_encode(save_tbl), KEY_DEPOSIT_RAW * 2)
    return json_encode({ ok = true, rev = state.assets_rev, assets = state.assets })
  elseif cmd == "publish" then
    local parsed, perr = json_decode(rest)
    if not parsed then return json_encode({ ok = false, err = "E_BAD_JSON: " .. tostring(perr) }) end
    local res, _, cerr = perform_publish(parsed, "", true)
    if not res then return json_encode({ ok = false, err = cerr }) end
    return json_encode(res)
  elseif cmd == "sea_pin" then
    local parsed, perr = json_decode(rest)
    if type(parsed) ~= "table" then
      return json_encode({ ok = false, err = "E_BAD_JSON: " .. tostring(perr) })
    end
    local sha = tostring(parsed.sha256 or ""):gsub("^/c/", "")
    if not is_hex64(sha) then
      return json_encode({ ok = false, err = "E_BAD_HEADER: sha256 must be 64 lowercase hex chars" })
    end
    if type(parsed.pinned) ~= "boolean" then
      return json_encode({ ok = false, err = "E_BAD_ARGS: pinned must be boolean" })
    end
    local hit = nil
    for i = 1, #state.sea do
      if state.sea[i].sha256 == sha then hit = state.sea[i]; break end
    end
    if not hit then
      return json_encode({ ok = false, err = "E_NOT_FOUND" })
    end
    hit.pinned = parsed.pinned and true or nil
    state.sea_rev = state.sea_rev + 1
    save_sea_index()
    return json_encode({ ok = true, sha256 = sha, pinned = parsed.pinned })
  elseif cmd == "purge" then
    local sha = trim(rest)
    if not is_hex64(sha) then return json_encode({ ok = false, err = "E_BAD_HEADER" }) end
    if kv then pcall(kv.erase, kv, "b:" .. sha) end
    local next_sea = {}
    for i = 1, #state.sea do
      if state.sea[i].sha256 ~= sha then next_sea[#next_sea + 1] = state.sea[i] end
    end
    state.sea = next_sea
    state.sea_rev = state.sea_rev + 1
    save_sea_index()
    return json_encode({ ok = true, purged = sha })
  elseif cmd == "sea_prune" then
    local opts = {}
    if #rest > 0 then
      local parsed, perr = json_decode(rest)
      if type(parsed) ~= "table" then
        return json_encode({ ok = false, err = "E_BAD_JSON: " .. tostring(perr) })
      end
      opts = parsed
    end
    local has_explicit = (type(opts.shas) == "table" and #opts.shas > 0)
      or (type(opts.names) == "table" and #opts.names > 0)
      or (type(opts.prefix) == "string" and #opts.prefix > 0)
      or (tonumber(opts.before_ms) ~= nil)
    local do_dedup = (opts.dedup == true) or (opts.dedup == nil and not has_explicit)
    local erase_blobs = (opts.erase_blobs == true)
    local dry_run = (opts.dry_run == true)
    local before_ms = tonumber(opts.before_ms)
    local prefix_lo = (type(opts.prefix) == "string" and #opts.prefix > 0) and opts.prefix:lower() or nil

    local keep_set = {}
    if type(opts.keep_shas) == "table" then
      for i = 1, #opts.keep_shas do
        local h = tostring(opts.keep_shas[i] or ""):gsub("^/c/", "")
        if is_hex64(h) then keep_set[h] = true end
      end
    end
    local drop_shas = {}
    if type(opts.shas) == "table" then
      for i = 1, #opts.shas do
        local h = tostring(opts.shas[i] or ""):gsub("^/c/", "")
        if is_hex64(h) then drop_shas[h] = true end
      end
    end
    local drop_names = {}
    if type(opts.names) == "table" then
      for i = 1, #opts.names do
        local nm = tostring(opts.names[i] or ""):lower()
        if #nm > 0 then drop_names[nm] = true end
      end
    end

    local order = {}
    for i = 1, #state.sea do order[i] = i end
    table.sort(order, function(ia, ib)
      local ta = tonumber(state.sea[ia].updated_ms) or 0
      local tb = tonumber(state.sea[ib].updated_ms) or 0
      if ta ~= tb then return ta > tb end
      return ia < ib
    end)

    local seen_names = {}
    local next_sea = {}
    local pruned_shas = {}
    for _, idx in ipairs(order) do
      local e = state.sea[idx]
      local sha = tostring(e.sha256 or "")
      local nm_lo = tostring(e.name or ""):lower()
      local ts = tonumber(e.updated_ms) or 0
      local drop = false
      if not keep_set[sha] then
        if drop_shas[sha] then drop = true
        elseif #nm_lo > 0 and drop_names[nm_lo] then drop = true
        elseif prefix_lo and #nm_lo >= #prefix_lo and nm_lo:sub(1, #prefix_lo) == prefix_lo then drop = true
        elseif before_ms and ts < before_ms then drop = true
        elseif do_dedup and #nm_lo > 0 and seen_names[nm_lo] then drop = true
        end
      end
      if drop then
        pruned_shas[#pruned_shas + 1] = sha
      else
        if #nm_lo > 0 then seen_names[nm_lo] = true end
        next_sea[#next_sea + 1] = e
      end
    end

    local erased_blobs = 0
    if not dry_run then
      state.sea = next_sea
      state.sea_rev = state.sea_rev + 1
      if erase_blobs and kv then
        for i = 1, #pruned_shas do
          local psha = pruned_shas[i]
          if is_hex64(psha) and not is_sha_referenced(psha) then
            pcall(kv.erase, kv, "b:" .. psha)
            erased_blobs = erased_blobs + 1
          end
        end
      end
      save_sea_index()
    end
    return json_encode({
      ok = true,
      dry_run = dry_run,
      pruned = #pruned_shas,
      kept = #next_sea,
      erased_blobs = erased_blobs,
      pruned_shas = to_json_arr(pruned_shas),
    })
  elseif cmd == "pause" then
    state.public_paused = (trim(rest) == "1" or trim(rest) == "true")
    kv_put_safe("sys:cfg", json_encode({ public_paused = state.public_paused }), KEY_DEPOSIT_RAW)
    return json_encode({ ok = true, public_paused = state.public_paused })
  elseif cmd == "peer_announce" then
    local parsed, perr = json_decode(rest)
    if not parsed then return json_encode({ ok = false, err = "E_BAD_JSON: " .. tostring(perr) }) end
    local res, _, cerr = perform_peer_announce(parsed, true)
    if not res then return json_encode({ ok = false, err = cerr }) end
    return json_encode(res)
  end

  return json_encode({ ok = false, err = "unknown_cmd" })
end

-- ---- Periodic + On-Wake Rent Upkeep (Per CES store.md: timers reset on 10m idle sleep!) ----
local function keep_keys()
  if not kv then return end
  local watch = { "sys:assets", "sys:cfg", "sea:idx", "peers:idx" }
  for i = 1, #watch do
    local st = kv:stat(watch[i])
    if st and st.exists and st.ttl_s and st.ttl_s < 5 * 86400 then
      pcall(kv.deposit, kv, watch[i], KEY_DEPOSIT_RAW)
    end
  end
end

-- ---- Bootstrap Service Listener ----
load_state()
if ces and ces.spawn then ces.spawn(keep_keys) end

local listener = {
  on_open = function(conn)
    if conn_count >= MAX_CONNS then pcall(conn.close, conn); return end
    conn_count = conn_count + 1
    conns[conn.id] = { conn = conn, buf_bytes = 0, last_us = now_us(), done = false, closed = false }
  end,
  on_data = function(conn, data)
    local st = conns[conn.id]
    if not st then
      if conn_count >= MAX_CONNS then pcall(conn.close, conn); return end
      conn_count = conn_count + 1
      st = { conn = conn, buf_bytes = 0, last_us = now_us(), done = false, closed = false }
      conns[conn.id] = st
    end
    if st.done or st.closed or not data or #data == 0 then return end
    st.last_us = now_us()
    if not st.mode then
      st.mode = (data:byte(1) == 0) and "ws" or "http"
    end
    if st.mode == "http" then on_http_data(st, conn, data) else on_ws_data(st, conn, data) end
  end,
  on_close = function(conn) cleanup_conn(conn.id) end,
}

if ces and ces.conn and ces.conn.set_listener then
  ces.conn.set_listener(listener)
end

local function sweep_stale_conns()
  local now = now_us()
  local stale = {}
  for _, st in pairs(conns) do
    local is_partial = (st.mode ~= "ws") or (not st.ws) or ((st.buf_bytes or 0) > 0)
    if is_partial then
      local since = st.buf_since_us or st.last_us or 0
      if (now - since) >= PARTIAL_BUF_IDLE_US then
        stale[#stale + 1] = st.conn
      end
    elseif (now - (st.last_us or 0)) >= WS_IDLE_US then
      stale[#stale + 1] = st.conn
    end
  end
  for i = 1, #stale do close_conn(stale[i]) end
end

if ces and ces.every then
  ces.every(5000, sweep_stale_conns)
  ces.every(86400000, keep_keys)
end

function on_l2call(memo, info)
  return handle_l2call(memo, info)
end

function on_sleep()
  save_sea_index()
  save_peers_index()
end

if _G._SPELL_TEST_MODE then
  return {
    listener = listener,
    on_l2call = on_l2call,
    on_sleep = on_sleep,
    state = state,
    u32be = u32be,
    rd_u32be = rd_u32be,
    json_encode = json_encode,
    json_decode = json_decode,
    validate_spell = validate_spell,
    sanitize_host = sanitize_host,
    stage_put = stage_put,
    write_http_resp = write_http_resp,
    sweep_stale_conns = sweep_stale_conns,
    set_pack_index = function(idx)
      PACK_INDEX_CACHE = idx
      state.sea_rev = state.sea_rev + 1
    end,
  }
end

ces.run()
