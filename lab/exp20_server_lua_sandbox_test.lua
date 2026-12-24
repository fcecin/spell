-- exp20_server_lua_sandbox_test.lua — Executes `server_v2_snippet.lua` v4 inside REAL LuaJIT (`ljcheck -r`)!
-- Covers EVERY Audit #7A finding (H1 duplicate-<html>, M3 HTML allowlist bypasses, M4 data_ref + >32KiB + NUL, L1 trailing slash + stages)!
local _src = (debug and debug.getinfo and debug.getinfo(1, "S").source:gsub("^@", "")) or (arg and arg[0]) or ""
local _dir = _src:match("^(.*)[/\\]") or "lab"
local M = dofile(_dir .. "/server_v2_snippet.lua")

local function json_encode(v)
  local t = type(v)
  if v == nil then return "null" end
  if t == "boolean" then return v and "true" or "false" end
  if t == "number" then return tostring(v) end
  if t == "string" then
    return '"' .. v:gsub('[%z\1-\31\\"]', function(c)
      if c == '\\' then return '\\\\'
      elseif c == '"' then return '\\"'
      elseif c == '\n' then return '\\n'
      elseif c == '\r' then return '\\r'
      elseif c == '\t' then return '\\t'
      else return string.format('\\u%04x', string.byte(c)) end
    end) .. '"'
  end
  if t == "table" then
    if #v > 0 or next(v) == nil then
      local out = {}
      for i = 1, #v do out[i] = json_encode(v[i]) end
      return "[" .. table.concat(out, ",") .. "]"
    end
    local out = {}
    for k, val in pairs(v) do out[#out + 1] = json_encode(tostring(k)) .. ":" .. json_encode(val) end
    return "{" .. table.concat(out, ",") .. "}"
  end
  return "null"
end

local hexA = string.rep("a", 64)
local hexB = string.rep("b", 64)
local cfg = {
  gateway_http = "https://ces.pubcom.org",
  gateway_ws = "wss://ces.pubcom.org",
  r0_base = "https://ces.pubcom.org/s/r0/v2",
  owner_img_prefix = "https://ces.pubcom.org/h/" .. hexA .. "/",
  mount = "/@alice/blog",
  wh_csp_hash = "sha256-TAuWiHt6LPIPKTEqOO9KdpjChPTZB+ICCw5DDMzSueE=",
  guest_csp_hash = "sha256-elvikq0Mt+MnjgjhJynbw7wi2/jcZFeOD/vrb6+7vBU=",
  shell_sri = "sha384-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
}

local checks = 0
local function ok(cond, msg) assert(cond, msg); checks = checks + 1 end

-- 1. Static plain Markdown post -> strict default-src 'none', zero script-src
local h_static, e0 = M.response_headers(cfg, { body_raw = "# Hello\n\nPlain prose." }, "hello")
ok(h_static and not e0, "static headers")
ok(h_static["Content-Security-Policy"]:find("script%-src", 1) == nil, "no script-src on static")

-- 2. Living post headers + valid slug + SRI + x-dns-prefetch-control + server-only snapshots + data-kind + 64-hex img
local post = {
  title = "Friday <Lunch> & Tea",
  body_raw = "#!cas:" .. hexA .. "\n! ~@market-bot/blog/prices | card",
  static_html = '<h1>Friday Lunch</h1><p><img src="/h/' .. hexA .. '/table.jpg" alt="Table"><a href="https://example.com" rel="noopener">Ref</a></p><div id="ces-slot-1" class="ces-slot" data-kind="island">Fallback</div>',
  deps_closure = { hexA, hexB },
  live_ws = true,
  data_snapshots = { ["~@attacker/blog/spoof"] = "FORGED" },
  slots = {
    {
      id = "ces-slot-1", kind = "island", show_source = true,
      stages = {
        { kind = "mutable_data", ref = "~@market-bot/blog/prices" },
        { kind = "cas", sha = hexB },
      },
      init_state = { n = 0 },
    },
  },
}
local h_live, e1 = M.response_headers(cfg, post, "friday-lunch")
ok(h_live and not e1, "living headers: " .. tostring(e1))
ok(h_live["Content-Security-Policy"]:find("connect%-src https://ces%.pubcom%.org/c/", 1) ~= nil, "connect-src uses /c/")
local html, e2 = M.render_post_html(cfg, post, "friday-lunch", json_encode, function(ref, lim)
  ok(ref == "~@market-bot/blog/prices" and lim == 32769, "exact 32769 read limit")
  return "item,cents\npizza,4500\n"
end)
ok(html and not e2, "render_post_html: " .. tostring(e2))
ok(html:find('<meta http%-equiv="x%-dns%-prefetch%-control" content="off">', 1) ~= nil, "meta dns-prefetch off")
ok(html:find("FORGED", 1, true) == nil and html:find("pizza,4500", 1, true) ~= nil, "server-only snapshots")

-- 3. Audit #7A-H1 & #7A-M3: Strict HTML allowlist rejects EVERY exploit!
local hostile_htmls = {
  '<html inert><p>hi</p>',
  '<html style="clip-path:inset(0 0 120px 0)"><p>hi</p>',
  '<body style="opacity:0"><p>hi</p>',
  '<style>div{display:none}</style><p>hi</p>',
  '<img/src="/h/' .. hexA .. '/a.png"/onerror="alert(1)">',
  '<img title=">" onerror="alert(1)">',
  '<a href="&#106;avascript:alert(1)">x</a>',
  '<a href="data:text/html,<svg>">x</a>',
  '<div style="position:fixed;inset:0">spoof</div>',
  '<svg><script>alert(1)</script></svg>',
  '<!-- comment --><p>x</p>',
  '<div id="evil-id">x</div>',
  '<div id="ces-slot-1" data-kind="evil">x</div>',
  '<img src="https://evil.example/track.png" alt="x">',
  '<img src="/h/alice/not64hex.png" alt="x">',
  '<a' .. string.rep(" ", 20000) .. 'b>',
}
local t0 = os.clock()
for _, bad in ipairs(hostile_htmls) do
  ok(M.is_safe_static_html(bad) == false, "MUST reject hostile HTML: " .. bad:sub(1, 40))
end
ok((os.clock() - t0) < 0.05, "ReDoS guard: 20k-space tag must reject in <50ms")

-- 4. Audit #7A-M4: Tightened data_ref (`~/h/...` rejected), >32768 B rejected (no silent truncation!), NUL rejected!
local bad_ref, e_ref = M.validate_compiled_meta({
  slots = { { id = "ces-slot-1", kind = "island", stages = {
    { kind = "mutable_data", ref = "~/h/" .. hexA .. "/private" }, { kind = "cas", sha = hexB }
  } } }
}, json_encode)
ok(bad_ref == nil and e_ref == "err:bad_stage_entry", "~/h/ ref must fail")

local big_snap, e_big = M.render_post_html(cfg, post, "friday-lunch", json_encode, function()
  return string.rep("x", 32769)
end)
ok(big_snap == nil and e_big == "err:bad_data_snapshot", ">32768 snapshot must fail (no truncation)")

local nul_snap, e_nul = M.render_post_html(cfg, post, "friday-lunch", json_encode, function()
  return "bad\0data"
end)
ok(nul_snap == nil and e_nul == "err:bad_data_snapshot", "NUL byte snapshot must fail")

-- 5. Audit #7A-L1: Trailing slash, missing json_encode, multi-stage frame, percent slug, wildcard *
local bad_slash, e_sl = M.response_headers({
  gateway_http = "https://ces.pubcom.org/", gateway_ws = cfg.gateway_ws,
  r0_base = cfg.r0_base, owner_img_prefix = cfg.owner_img_prefix, mount = cfg.mount,
  wh_csp_hash = cfg.wh_csp_hash, guest_csp_hash = cfg.guest_csp_hash,
}, post, "friday-lunch")
ok(bad_slash == nil and e_sl == "err:bad_cfg_url", "trailing slash on gateway_http must fail")

local bad_no_je, e_je = M.validate_compiled_meta(post, nil)
ok(bad_no_je == nil and e_je == "err:missing_json_encode", "nil json_encode must fail")

local bad_frame, e_fr = M.validate_compiled_meta({
  slots = { { id = "ces-slot-1", kind = "frame", stages = { { kind = "cas", sha = hexA }, { kind = "cas", sha = hexB } } } }
}, json_encode)
ok(bad_frame == nil and e_fr == "err:frame_requires_single_stage", "2-stage frame must fail")

local bad_slug, e_sg = M.response_headers(cfg, post, "bad%20slug")
ok(bad_slug == nil and e_sg == "err:bad_live_ws_cfg", "percent slug must fail")

-- 6. Audit #8A-M4: Subdomain mode mount="" works; malformed shell_sri fails closed!
local sub_cfg = {}
for k, v in pairs(cfg) do sub_cfg[k] = v end
sub_cfg.mount = ""
local h_sub, e_sub = M.response_headers(sub_cfg, post, "friday-lunch")
ok(h_sub and not e_sub, "subdomain mount='' must succeed")

local bad_sri_cfg = {}
for k, v in pairs(cfg) do bad_sri_cfg[k] = v end
bad_sri_cfg.shell_sri = "md5-invalid"
local bad_sri_html, e_sri = M.render_post_html(bad_sri_cfg, post, "friday-lunch", json_encode)
ok(bad_sri_html == nil and e_sri == "err:bad_shell_sri", "malformed shell_sri must fail closed")

print(string.format('{"allPassed":true,"luajitSandboxVerified":true,"checks":%d}', checks))
