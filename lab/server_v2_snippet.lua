-- experiments/server_v2_snippet.lua — Hardened v4 (Post-Cold Audits #5A, #5C, #6A, #7A)
-- Closes EVERY Audit #7A finding (H1, M3, M4, L1):
--  * Strict HTML tag/attribute allowlist validator (`is_safe_static_html`): blocks `<html inert>`, `<body style=...>`,
--    `<img/src=x/onerror=...>`, `<img title=">" onerror=...>`, entity-encoded `javascript:`, `data:text/html`, and ALL `style=`/`on*=`!
--  * Tightened `is_safe_data_ref`: strictly `~@handle/app/path` (rejects `~/h/...`, `..`, `%`); `resolve_data_ref` reads
--    `MAX_DATA_BYTES + 1` and rejects `> 32 KiB` (zero silent truncation!) and rejects NUL bytes!
--  * Strict origin-only `gateway_http`/`gateway_ws` (no paths, no trailing `/`), no trailing `/` on `r0_base`/`mount`,
--    mandatory `type(json_encode) == "function"`, `#sl.stages == 1` for `frame`/`world`, and full `cfg` validation in `render_post_html`!

local M = {}

local MAX_DEPS = 32
local MAX_SLOTS = 16
local MAX_STAGES = 8
local MAX_DATA_SOURCES = 4
local MAX_DATA_BYTES = 32768
local MAX_INIT_STATE_BYTES = 32768

local SAFE_TAGS = {
  h1=true, h2=true, h3=true, h4=true, h5=true, h6=true, p=true, div=true, span=true,
  ul=true, ol=true, li=true, pre=true, code=true, blockquote=true, strong=true, em=true,
  a=true, img=true, figure=true, figcaption=true, hr=true, br=true, table=true, thead=true,
  tbody=true, tr=true, th=true, td=true, small=true, dl=true, dt=true, dd=true,
}
local SAFE_ATTRS = {
  id=true, class=true, href=true, src=true, alt=true, title=true, rel=true,
  colspan=true, rowspan=true, ["data-kind"]=true,
}

local function is_hex64(s)
  return type(s) == "string" and #s == 64 and s:match("^[0-9a-f]+$") ~= nil
end

local function is_valid_slug(s)
  return type(s) == "string" and #s >= 1 and #s <= 128 and s:match("^[a-zA-Z0-9_-]+$") ~= nil
end

-- Origin-only HTTP(S) base (no path, no trailing `/`, no wildcards/commas/control chars)
local function is_safe_http_origin(s)
  if type(s) ~= "string" or #s < 8 or #s > 128 then return false end
  if s:match("[%s;,\"'<>%*%?#%c%%]") ~= nil then return false end
  return s:match("^https?://[a-zA-Z0-9.%-:%[%]]+$") ~= nil
end

-- Origin-only WS(S) base (no path, no trailing `/`)
local function is_safe_ws_origin(s)
  if type(s) ~= "string" or #s < 6 or #s > 128 then return false end
  if s:match("[%s;,\"'<>%*%?#%c%%]") ~= nil then return false end
  return s:match("^wss?://[a-zA-Z0-9.%-:%[%]]+$") ~= nil
end

-- HTTP(S) prefix with optional path (no `..`, no trailing `/` unless allow_trailing_slash)
local function is_safe_http_prefix(s, allow_trailing_slash)
  if type(s) ~= "string" or #s < 8 or #s > 256 then return false end
  if s:find("..", 1, true) or s:match("[%s;,\"'<>%*%?#%c%%]") ~= nil then return false end
  if not allow_trailing_slash and s:sub(-1) == "/" then return false end
  return s:match("^https?://[a-zA-Z0-9.%-:%[%]]+[a-zA-Z0-9._/%-]*$") ~= nil
end

local function is_safe_mount(s)
  if type(s) ~= "string" or #s > 128 then return false end
  if s == "" then return true end -- Wildcard subdomain mode (`cesweb/src/url.js:126` mountPrefix == "")
  if #s < 2 or s:sub(1, 1) ~= "/" or s:sub(-1) == "/" or s:find("..", 1, true) or s:find("//", 1, true) then return false end
  if s:match("[%s;,\"'<>%%?%c]") ~= nil then return false end
  return s:match("^/[a-zA-Z0-9_@.%-/]+$") ~= nil
end

local function is_safe_csp_hash(s)
  return type(s) == "string" and s:match("^sha256%-[A-Za-z0-9+/=]+$") ~= nil and #s <= 64
end

-- Strictly public cross-service `~@handle/app/path` (rejects `~/h/...`, `..`, `%`, control chars!)
local function is_safe_data_ref(s)
  if type(s) ~= "string" or #s < 6 or #s > 160 then return false end
  if s:find("..", 1, true) or s:find("//", 1, true) or s:match("[%s%c\"'<>%%]") ~= nil then return false end
  return s:match("^~@[a-zA-Z0-9_%-]+/[a-zA-Z0-9_%-]+/[a-zA-Z0-9_./%-]+$") ~= nil
end

local function is_living_cell(body_raw)
  return type(body_raw) == "string" and body_raw:sub(1, 2) == "#!"
end

function M.escape_html(s)
  if type(s) ~= "string" then return "" end
  return (s:gsub("&", "&amp;"):gsub("<", "&lt;"):gsub(">", "&gt;"):gsub('"', "&quot;"):gsub("'", "&#39;"))
end

-- O(N) backward trim using strict HTML5 ASCII whitespace (` `, `\t`, `\r`, `\n`, `\f`; excludes `\x0b`!)
local function trim_trailing_ascii_ws(s)
  local e = #s
  while e >= 1 do
    local b = s:byte(e)
    if b == 32 or b == 9 or b == 10 or b == 13 or b == 12 then e = e - 1 else break end
  end
  return s:sub(1, e)
end

-- Strict allowlist HTML validator for compile-time static prose snapshots (Audit #7A-H1/M3, #8A-H1, #8C-C1/L2)
-- O(N) guaranteed: rejects leading whitespace after `<`, caps individual tag length <= 2048 B (0 backtracking ReDoS!),
-- rejects non-allowlisted tags, unquoted/malformed attrs, `style=`/`on*=`/`inert`, `>` in attr values, entities in URLs,
-- and restricts `img src` strictly to `/h/<64-hex>/` (matching `cesweb/src/url.js:269`!).
function M.is_safe_static_html(html)
  if html == nil then return true end
  if type(html) ~= "string" or #html > 262144 then return false end
  if html:find("%z") then return false end
  local i, n = 1, #html
  while i <= n do
    local lt = html:find("<", i, true)
    if not lt then break end
    -- Disallow HTML comments / declarations / processing instructions (`<!--`, `<!`, `<?`) and leading whitespace (`< p>`)
    local nxt = html:byte(lt + 1)
    if not nxt or nxt == 33 or nxt == 63 or nxt == 32 or nxt == 9 or nxt == 10 or nxt == 13 or nxt == 12 or nxt == 11 then
      return false
    end
    local gt = html:find(">", lt + 1, true)
    if not gt or (gt - lt) > 2048 then return false end
    local inner = html:sub(lt + 1, gt - 1)
    -- Reject nested `<` or unclosed quotes inside tag (stops `<img title=">" onerror=...>`)
    if inner:find("<", 1, true) then return false end
    local trimmed = trim_trailing_ascii_ws(inner)
    if trimmed:sub(1, 1) == "/" then
      local ctag = trimmed:sub(2):lower()
      if not SAFE_TAGS[ctag] then return false end
    else
      if trimmed:sub(-1) == "/" then trimmed = trim_trailing_ascii_ws(trimmed:sub(1, -2)) end
      local tag, rest = trimmed:match("^([a-zA-Z0-9]+)(.*)$")
      if not tag or not SAFE_TAGS[tag:lower()] then return false end
      local pos = 1
      local rlen = #rest
      while pos <= rlen do
        local ws = rest:match("^[ \t\r\n\f]+", pos)
        if not ws then return false end -- Rejects `<img/src=x/onerror=...>` & vertical tab `\x0b`!
        pos = pos + #ws
        if pos > rlen then break end
        local aname, val, after = rest:match('^([a-zA-Z0-9%-]+)="([^"]*)"()', pos)
        if not aname then return false end -- Require double-quoted attribute values ONLY
        local al = aname:lower()
        if not SAFE_ATTRS[al] then return false end
        if al == "href" or al == "src" then
          -- Reject HTML entities (stops `&#106;avascript:`), `..`, whitespace, control chars
          if val:find("&", 1, true) or val:find("..", 1, true) or val:match("[%s%c]") then return false end
          if al == "href" then
            local hh = val:match("^/h/([0-9a-f]+)/")
            if not (val:match("^https?://") or val:match("^#") or (hh and #hh == 64)) then return false end
          else
            -- `img src`: strictly owner 64-hex `/h/<64-hex>/` (matching `cesweb/src/url.js:269` & ADR-0010!)
            local sh = val:match("^/h/([0-9a-f]+)/")
            if not (sh and #sh == 64) then return false end
          end
        elseif al == "id" then
          if not val:match("^ces%-slot%-[a-zA-Z0-9_%-]+$") then return false end
        elseif al == "class" then
          if not val:match("^[a-zA-Z0-9_%- ]+$") then return false end
        elseif al == "data-kind" then
          if val ~= "island" and val ~= "frame" and val ~= "world" then return false end
        elseif al == "colspan" or al == "rowspan" then
          local num = tonumber(val)
          if not num or num < 1 or num > 32 or num ~= math.floor(num) then return false end
        end
        pos = after
      end
    end
    i = gt + 1
  end
  return true
end

function M.validate_compiled_meta(meta, json_encode)
  if type(meta) ~= "table" then return nil, "err:bad_meta" end
  if type(json_encode) ~= "function" then return nil, "err:missing_json_encode" end

  local deps = {}
  local raw_deps = meta.deps_closure
  if raw_deps ~= nil then
    if type(raw_deps) ~= "table" then return nil, "err:bad_deps_type" end
    if #raw_deps > MAX_DEPS then return nil, "err:too_many_deps" end
    for i = 1, #raw_deps do
      local h = raw_deps[i]
      if not is_hex64(h) then return nil, "err:bad_dep_hex" end
      deps[i] = h
    end
  end

  local slots = {}
  local seen_ids = {}
  local declared_refs = {}
  local declared_ref_count = 0
  local raw_slots = meta.slots
  if raw_slots ~= nil then
    if type(raw_slots) ~= "table" then return nil, "err:bad_slots_type" end
    if #raw_slots > MAX_SLOTS then return nil, "err:too_many_slots" end
    for i = 1, #raw_slots do
      local sl = raw_slots[i]
      if type(sl) ~= "table" or type(sl.id) ~= "string" or not sl.id:match("^ces%-slot%-[a-zA-Z0-9_%-]+$") or #sl.id > 73 then
        return nil, "err:bad_slot_id"
      end
      if seen_ids[sl.id] then return nil, "err:dup_slot_id" end
      seen_ids[sl.id] = true
      if sl.kind ~= "island" and sl.kind ~= "frame" and sl.kind ~= "world" then
        return nil, "err:bad_slot_kind"
      end
      if type(sl.stages) ~= "table" or #sl.stages < 1 or #sl.stages > MAX_STAGES then
        return nil, "err:bad_slot_stages"
      end
      if (sl.kind == "frame" or sl.kind == "world") and #sl.stages ~= 1 then
        return nil, "err:frame_requires_single_stage"
      end
      local stages = {}
      for j = 1, #sl.stages do
        local st = sl.stages[j]
        if type(st) ~= "table" then return nil, "err:bad_stage" end
        if st.kind == "cas" and is_hex64(st.sha) then
          stages[j] = { kind = "cas", sha = st.sha }
        elseif st.kind == "mutable_data" and is_safe_data_ref(st.ref) then
          if (sl.kind == "frame" or sl.kind == "world") or j ~= 1 or #sl.stages < 2 then
            return nil, "err:mutable_data_disallowed_here"
          end
          if not declared_refs[st.ref] then
            declared_ref_count = declared_ref_count + 1
            if declared_ref_count > MAX_DATA_SOURCES then return nil, "err:too_many_data_sources" end
            declared_refs[st.ref] = true
          end
          stages[j] = { kind = "mutable_data", ref = st.ref }
        else
          return nil, "err:bad_stage_entry"
        end
      end
      if sl.init_state ~= nil then
        local enc = json_encode(sl.init_state)
        if type(enc) ~= "string" or #enc > MAX_INIT_STATE_BYTES then return nil, "err:init_state_too_large" end
      end
      slots[i] = { id = sl.id, kind = sl.kind, show_source = (sl.show_source == true), stages = stages, init_state = sl.init_state }
    end
  end

  return { deps_closure = deps, slots = slots, declared_refs = declared_refs, live_ws = (meta.live_ws == true) }
end

function M.response_headers(cfg, post, slug)
  if not is_safe_http_origin(cfg.gateway_http)
     or not is_safe_http_prefix(cfg.r0_base, false)
     or not is_safe_http_prefix(cfg.owner_img_prefix, true) then
    return nil, "err:bad_cfg_url"
  end
  local base = {
    ["Content-Type"] = "text/html; charset=utf-8",
    ["X-Content-Type-Options"] = "nosniff",
    ["Referrer-Policy"] = "no-referrer",
    ["X-DNS-Prefetch-Control"] = "off",
    ["X-Frame-Options"] = "DENY",
  }

  if not is_living_cell(post.body_raw) then
    base["Content-Security-Policy"] = table.concat({
      "default-src 'none'",
      "style-src 'unsafe-inline'",
      "img-src " .. cfg.owner_img_prefix .. " data:",
      "base-uri 'none'",
      "form-action 'none'",
      "frame-ancestors 'none'",
    }, "; ")
    return base
  end

  if not is_safe_csp_hash(cfg.wh_csp_hash) or not is_safe_csp_hash(cfg.guest_csp_hash) then
    return nil, "err:bad_csp_hash"
  end

  local connect_parts = { cfg.gateway_http .. "/c/" }
  if post.live_ws == true then
    if not is_valid_slug(slug) or not is_safe_ws_origin(cfg.gateway_ws) or not is_safe_mount(cfg.mount) then
      return nil, "err:bad_live_ws_cfg"
    end
    connect_parts[#connect_parts + 1] = cfg.gateway_ws .. cfg.mount .. "/live/" .. slug
  end

  base["Content-Security-Policy"] = table.concat({
    "sandbox allow-scripts allow-downloads",
    "default-src 'none'",
    "script-src " .. cfg.r0_base .. "/shell.js '" .. cfg.wh_csp_hash .. "' '" .. cfg.guest_csp_hash .. "' 'unsafe-eval' blob:",
    "style-src 'unsafe-inline'",
    "img-src " .. cfg.owner_img_prefix .. " data: blob:",
    "connect-src " .. table.concat(connect_parts, " "),
    "worker-src blob:",
    "frame-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  }, "; ")
  return base
end

function M.escape_script_json(json_str)
  return (json_str:gsub("<", "\\u003c"):gsub(">", "\\u003e"):gsub("&", "\\u0026"))
end

-- `resolve_data_ref(ref, max_plus_one)` reads up to `MAX_DATA_BYTES + 1` (32769 B) via zero-price `ces.file_read`;
-- any payload > 32768 B or containing NUL bytes is rejected cleanly (zero silent truncation!).
function M.render_post_html(cfg, post, slug, json_encode, resolve_data_ref)
  if not is_safe_http_origin(cfg.gateway_http) or not is_safe_http_prefix(cfg.r0_base, false) then
    return nil, "err:bad_cfg_url"
  end
  if not M.is_safe_static_html(post.static_html) then return nil, "err:unsafe_static_html" end
  local head_extra = ""
  if is_living_cell(post.body_raw) then
    local valid, err = M.validate_compiled_meta(post, json_encode)
    if not valid then return nil, err end
    if valid.live_ws and (not is_valid_slug(slug) or not is_safe_ws_origin(cfg.gateway_ws) or not is_safe_mount(cfg.mount)) then
      return nil, "err:bad_live_ws_cfg"
    end
    local snaps = {}
    if resolve_data_ref then
      for ref, _ in pairs(valid.declared_refs) do
        local bytes = resolve_data_ref(ref, MAX_DATA_BYTES + 1)
        if type(bytes) == "string" then
          if #bytes > MAX_DATA_BYTES or bytes:find("%z") then return nil, "err:bad_data_snapshot" end
          snaps[ref] = bytes
        end
      end
    end
    local manifest = {
      kernel = "ces-kernel/2",
      gatewayBase = cfg.gateway_http,
      liveWs = valid.live_ws and (cfg.gateway_ws .. cfg.mount .. "/live/" .. slug) or nil,
      deps_closure = valid.deps_closure,
      slots = valid.slots,
      data_snapshots = snaps,
    }
    local sri_attr = ""
    if cfg.shell_sri ~= nil then
      if type(cfg.shell_sri) ~= "string" or not cfg.shell_sri:match("^sha384%-[A-Za-z0-9+/=]+$") or #cfg.shell_sri > 128 then
        return nil, "err:bad_shell_sri"
      end
      sri_attr = ' crossorigin="anonymous" integrity="' .. cfg.shell_sri .. '"'
    end
    head_extra = '<script type="application/json" id="ces-manifest">'
      .. M.escape_script_json(json_encode(manifest))
      .. '</script><script defer src="' .. M.escape_html(cfg.r0_base) .. '/shell.js"' .. sri_attr .. '></script>'
  end

  return '<!doctype html><html><head><meta charset="utf-8">'
    .. '<meta http-equiv="x-dns-prefetch-control" content="off"><title>'
    .. M.escape_html(post.title or "Post")
    .. "</title>" .. head_extra .. "</head><body><article>"
    .. (post.static_html or "")
    .. "</article></body></html>"
end

return M
