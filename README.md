# hypr-nav

Use the same four directions and close key across Hyprland, Kitty splits, Neovim, local or remote Herdr sessions, and applications with a nav-v1 socket.

## Setup

Install the release binary as `bin/hypr-nav` and both files in `share/hypr-nav/`. Load the Lua file from Hyprland and bind the keys you want.

```lua
local nav = dofile("/path/to/share/hypr-nav/hypr-nav.lua")
for key, dir in pairs({ h = "left", j = "down", k = "up", l = "right" }) do
    hl.bind("SUPER + " .. key, nav.nav(dir))
end
hl.bind("SUPER + C", nav.close)
```

The default binding worker is `/run/current-system/sw/bin/hypr-nav`. Set `HYPR_NAV_BIN` before loading the Lua file to override it. Enable Kitty's socket-only remote control with `listen_on unix:${XDG_RUNTIME_DIR}/kitty`. The binary finds the adjacent kitten automatically or uses `HYPR_NAV_KITTEN`. Install the binary on each remote Herdr host too. By default the worker uses noninteractive SSH. `HYPR_NAV_SSH` selects a wrapper that accepts host, session, operation and optional direction.

The equivalent CLI is `hypr-nav <left|right|up|down|close>`. It waits for delegated work and returns a failure status on refusal or missing acknowledgement.

## Routing

Ordinary windows stay in the compositor. A delegated key gets one short-lived worker, a 1.5 second local I/O budget and a nesting limit of 16. No resident service is required.

- Navigate from the innermost layer out. After crossing into another container, enter from the near edge and stop at the first layer that moves.
- Neovim passes close to its parent. Herdr closes a selected pane only when another pane remains. On its last pane, closing the enclosing Kitty pane detaches the client and leaves the session alive.
- Only a confirmed pass permits fallback. Replies from missing, stale or ambiguous targets stop the request. The compositor checks the original address and focus epoch. Kitty checks the pane and foreground job. Herdr checks that the inspected pane still owns focus and sends its explicit ID.
- A lost reply may follow a committed action. The worker never retries that action or closes the parent on uncertainty. Herdr exposes separate snapshot and close calls. Hypr Nav serializes competing closes on the session directory. Other clients can still change the session between calls.

## nav-v1

An application can listen on `$XDG_RUNTIME_DIR/nav-<pid>.sock`. Each connection carries one newline-terminated request and reply. Requests are `nav DIR`, `enter DIR` or `close`. Reply with `done`, `pass` (no effect) or `refuse<TAB>REASON`. Missing sockets at discovery denote ordinary applications. A selected endpoint that disappears is an error. The standard Kitty class also refuses close if its socket is missing.

Optional nesting uses tab-separated reply fields. `enter<TAB>nav<TAB>PATH` sends entry to a destination. `delegate<TAB>TOKEN<TAB>nav<TAB>PATH` asks the child first on navigation or close. Only a child pass triggers `step_nav DIR TOKEN` or `step_close TOKEN` on the original endpoint. Use a nonempty token without whitespace and reject it if the target has changed.

## Checks

`bash scripts/verify.sh` runs formatting, Clippy, release tests and Lean. The tests require Linux, Python 3.11+, Neovim and TLC. The script can obtain TLC and Lean through Nix. Use `--herdr` for disposable Herdr, Neovim and OpenSSH instances and `--desktop` from a Wayland session for nested Hyprland and Kitty. Both flags can be combined.

`tests/protocol.py` checks the binary's actual requests, including forbidden fallbacks. `model/HyprNav.tla` explores two workers, two stable Herdr pane IDs, intervening focus changes, separate reads and writes, and lost replies. Only the two workers remove panes in this model. `proofs/HyprNav.lean` proves the first decisive reply wins and bounds the effects of arbitrary finite paths, assuming each adapter obeys its contract. Neither specification proves the external applications correct.

## License

MIT
