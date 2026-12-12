-- Ordinary windows stay inside Hyprland. A delegated key captures one focus epoch.
local RT = assert(os.getenv("XDG_RUNTIME_DIR"))
local BIN = os.getenv("HYPR_NAV_BIN") or "/run/current-system/sw/bin/hypr-nav"
local DIRS = { left = true, right = true, up = true, down = true }

_G.__hn_gen = _G.__hn_gen or 0
if not _G.__hn_hooked then
  hl.on("window.active", function() _G.__hn_gen = _G.__hn_gen + 1 end)
  _G.__hn_hooked = true
end

local function address(w)
  local hex = tostring(w and w.address or ""):match("^%s*0?[xX]?([0-9a-fA-F]+)%s*$")
  return hex and ("0x" .. hex:lower())
end

-- On Linux a socket gives ENXIO. Only ENOENT proves absence. Open read/write
-- so even a stray FIFO cannot block the compositor waiting for a writer.
local function present(path)
  local f, _, err = io.open(path, "r+")
  if f then f:close() end
  return err ~= 2
end

local function container(w, closing)
  if not w or not w.pid or w.pid <= 0 then return end
  local nav = string.format("%s/nav-%d.sock", RT, w.pid)
  if present(nav) then return { "nav", nav } end
  -- A normal Kitty with a missing control socket must never lose its whole window.
  if present(string.format("%s/kitty-%d", RT, w.pid)) or (closing and w.class == "kitty") then
    return { "kitty", tostring(w.pid), w.class or "", w.xdg_tag or "" }
  end
end

local function move(from, dir)
  hl.dispatch(hl.dsp.focus({ direction = dir }))
  local w = hl.get_active_window()
  if w and address(w) ~= from then return w, container(w) end
end

local function close(addr)
  hl.dispatch(hl.dsp.window.close({ window = "address:" .. addr }))
end

function hn_current(addr, epoch)
  if addr and epoch == _G.__hn_gen and address(hl.get_active_window()) == addr then return "done" end
  return "refuse\tstale"
end

function hn_cas_focus(addr, epoch, dir)
  if not DIRS[dir] or hn_current(addr, epoch) ~= "done" then return "refuse\tstale" end
  local _, cap = move(addr, dir)
  return cap and ("enter\t" .. table.concat(cap, "\t")) or "done"
end

function hn_cas_close(addr, epoch)
  if hn_current(addr, epoch) ~= "done" then return "refuse\tstale" end
  close(addr)
  return "done"
end

local function handle(key)
  local w = hl.get_active_window()
  local cap = container(w, key == "close")
  local op = "nav"
  if key == "close" then
    if not cap and address(w) then close(address(w)) end
    op = "close"
  elseif DIRS[key] and not cap then
    w, cap = move(address(w), key)
    op = "enter"
  end
  if not cap then return end
  local args = op == "close" and { op } or { op, key }
  args[#args + 1] = assert(address(w))
  args[#args + 1] = tostring(_G.__hn_gen)
  for _, field in ipairs(cap) do
    assert(not field:find("[\t\r\n]"), "invalid container identity")
    args[#args + 1] = field
  end
  return args
end

-- The CLI already has a worker. Return its work so it observes the final outcome.
function hn_cli(key)
  if key ~= "close" and not DIRS[key] then return "refuse\tbad key" end
  local args = handle(key)
  return args and ("route\t" .. table.concat(args, "\t")) or "done"
end

local function bind(key)
  assert(key == "close" or DIRS[key])
  return function()
    local args = handle(key)
    if not args then return end
    local function quote(s) return "'" .. s:gsub("'", "'\\''") .. "'" end
    for i, arg in ipairs(args) do args[i] = quote(arg) end
    hl.exec_cmd(quote(BIN) .. " --from-hypr " .. table.concat(args, " "))
  end
end

return { nav = bind, close = bind("close") }
