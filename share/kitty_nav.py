"""Resolve and act on a Kitty pane inside the Kitty event loop."""
import os

from kittens.tui.handler import result_handler
from kitty.fast_data_types import current_focused_os_window_id

EDGE = {"left": "left", "right": "right", "up": "top", "down": "bottom"}
NEAR = {"left": "right", "right": "left", "up": "bottom", "down": "top"}


def herdr(argv):
    """Only interactive attaches are layers. One-shot Herdr commands are ordinary jobs."""
    args = iter(argv[1:])
    opts = {}
    for arg in args:
        if arg == "--handoff":
            continue
        if arg == "session":
            match list(args):
                case ["attach", name] if "--remote" not in opts:
                    return ("herdr", opts.get("--session", name))
                case _:
                    return
        key, eq, value = arg.partition("=")
        if key not in ("--session", "--remote", "--remote-keybindings"):
            return
        opts[key] = value if eq else next(args, "")
        if not opts[key]:
            raise ValueError("missing Herdr argument")
    session = opts.get("--session", "default")
    return ("remote", opts["--remote"], session) if "--remote" in opts else ("herdr", session)


def classify(pid, argv, cwd):
    path = f"{os.environ['XDG_RUNTIME_DIR']}/nav-{pid}.sock"
    try:
        os.lstat(path)
        return "nav", path
    except FileNotFoundError:
        pass
    if not argv:
        raise ValueError("unknown foreground")
    name = os.path.basename(argv[0])
    if name == "herdr":
        return herdr(argv)
    if name == "nvim":
        return "nvim", str(pid), cwd or os.readlink(f"/proc/{pid}/cwd"), *argv


def foreground(w):
    group = os.tcgetpgrp(w.child.child_fd)
    if group <= 0:
        raise ValueError("no foreground process group")
    try:
        with open(f"/proc/{group}/cmdline", "rb") as f:
            cmd = f.read().rstrip(b"\0")
    except FileNotFoundError:
        cmd = b""
    if cmd:
        cap = classify(group, cmd.decode().split("\0"), None)
    else:
        # A pipeline can outlive its leader. Only this case needs a process scan.
        procs = w.child.foreground_processes
        if not procs:
            raise ValueError("unknown foreground")
        caps = [classify(p["pid"], p["cmdline"], p["cwd"]) for p in procs]
        layers = [c for c in caps if c]
        if len(layers) > 1:
            raise ValueError("ambiguous foreground")
        cap = layers[0] if layers else None
    if cap and any(c in field for field in cap for c in "\r\n\t"):
        raise ValueError("invalid foreground identity")
    return group, "\t".join(cap or ())


def active_tab(boss, wm_class, tag):
    matches = [tm for tm in boss.os_window_map.values()
               if tm and tm.wm_class == wm_class and (not tag or tm.wm_name == tag)]
    if len(matches) > 1:
        focused = current_focused_os_window_id()
        matches = [tm for tm in matches if tm.os_window_id == focused]
    if len(matches) != 1 or not (tab := matches[0].active_tab) or not tab.active_window:
        raise ValueError("no unique active Kitty pane")
    return tab


def enter(tab, w, direction):
    seen, gid = {w.id}, None
    while groups := tab.current_layout.neighbors_for_any_window(w, tab.windows).get(NEAR[direction]):
        gid = tab.most_recent_group(groups)
        w = tab.windows.active_window_in_group_id(gid)
        if not w or w.id in seen:
            raise ValueError("invalid Kitty layout")
        seen.add(w.id)
    if gid is not None:
        tab.windows.set_active_group(gid)
        return "done"
    _, cap = foreground(w)
    return "enter\t" + cap if cap else "pass"


def move(tab, direction):
    gid = tab.neighboring_group_id(EDGE[direction])
    if gid is None:
        return "pass"
    tab.windows.set_active_group(gid)
    _, cap = foreground(tab.active_window)
    return "enter\t" + cap if cap else "done"


def main(args):
    pass


@result_handler(no_ui=True)
def handle_result(args, answer, target_window_id, boss):
    try:
        _, op, *params, wm_class, tag = args
        tab = active_tab(boss, wm_class, tag)
        w = tab.active_window
        if op == "enter":
            return enter(tab, w, params[0])
        group, cap = foreground(w)
        # A pane ID is unique in this Kitty process. Bind its foreground and
        # capability too, so a changed job cannot inherit a previous job's pass.
        token = f"{w.id}:{group}:{cap.encode().hex()}"
        if op in ("nav", "prepare_close"):
            if cap:
                return f"delegate\t{token}\t{cap}"
            return "ready\t" + token if op == "prepare_close" else move(tab, params[0])
        if params[-1] != token:
            return "refuse\tKitty target changed"
        if op == "step_nav":
            return move(tab, params[0])
        if op == "step_close":
            boss.close_windows_no_confirm([w])
            return "done"
        return "refuse\tunknown operation"
    except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
        return f"refuse\t{error}"
