"""Optional real backends. All commands address sockets in disposable directories."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import shlex
import shutil
import socket
import subprocess as sp
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "target/release/hypr-nav"


@contextmanager
def lab():
    with tempfile.TemporaryDirectory(prefix="hn-", dir="/tmp") as name:
        t = Path(name)
        env = dict(PATH=os.environ["PATH"], TERM="xterm-256color", LANG="C.UTF-8", SHELL=shutil.which("bash"))
        for key in ("HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
            path = t / key.split("_")[1] if key.startswith("XDG") else t / key
            path.mkdir(mode=0o700)
            env[key] = str(path)
        os.mkfifo(t / "ready")
        with os.fdopen(os.open(t / "ready", os.O_RDWR), "rb", buffering=0) as ready:
            yield t, env, ready


def line(stream):
    if not select.select([stream], [], [], 8)[0]:
        raise TimeoutError("missing startup or completion event")
    data = stream.readline()
    assert data, "fixture exited"
    return data.decode().strip()


@contextmanager
def process(t, env, args):
    output = sp.PIPE if args[0] == "herdr" else sp.DEVNULL
    with sp.Popen(args, cwd=t, env=env, stdin=sp.DEVNULL, stdout=output, stderr=sp.STDOUT) as p:
        try:
            yield p
        finally:
            p.terminate()
            try:
                p.wait(timeout=3)
            except sp.TimeoutExpired:
                p.kill()


def exchange(path, data, *, eof=False):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(4)
        s.connect(str(path))
        s.sendall(data.encode())
        with s.makefile("rb") as f:
            return (f.read() if eof else f.readline()).decode().rstrip("\n")


@contextmanager
def ssh(t, env):
    # Run sshd in inetd mode over private pipes. No open port or external host.
    for key in ("host", "user"):
        sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", t / key], env=env, check=True)
    (t / "server").write_text(f"""HostKey {t}/host
AuthorizedKeysFile {t}/user.pub
StrictModes no
PermitUserRC no
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowTcpForwarding no
""")
    (t / "known").write_text("lab " + (t / "host.pub").read_text())
    master = t / "master"
    opts = ["ssh", "-F", "/dev/null", "-T", "-i", str(t / "user")]
    for option in [f"ProxyCommand={shutil.which('sshd')} -i -e -f {t}/server", "BatchMode=yes",
                   "IdentitiesOnly=yes", f"UserKnownHostsFile={t}/known", "StrictHostKeyChecking=yes",
                   "ControlMaster=auto", f"ControlPath={master}", "ControlPersist=10s"]:
        opts.extend(["-o", option])
    remote = shlex.join(["env", *(f"{k}={v}" for k, v in env.items() if k.startswith("XDG_")),
                         str(BIN), "--herdr", "lab"])
    wrapper = t / "ssh-client"
    wrapper.write_text(f"""#!/bin/sh
set -eu
test "$1" = lab && test "$2" = lab || exit 2
shift 2
exec {shlex.join(opts)} lab {shlex.quote(remote)} "$@"
""")
    wrapper.chmod(0o700)
    try:
        yield env | dict(HYPR_NAV_SSH=str(wrapper))
    finally:
        if master.exists():
            sp.run(["ssh", "-F", "/dev/null", "-S", master, "-O", "exit", "lab"], timeout=4, check=True)


def herdr():
    with lab() as (t, env, ready), process(t, env, ["herdr", "--session", "lab", "server"]) as p:
        assert "server running" in line(p.stdout)
        path = t / "CONFIG/herdr/sessions/lab/herdr.sock"

        def rpc(method, **params):
            request = json.dumps(dict(id="test", method=method, params=params)) + "\n"
            return json.loads(exchange(path, request))["result"]

        def focus():
            return rpc("session.snapshot")["snapshot"]["focused_pane_id"]

        rpc("workspace.create", name="test", cwd=str(t))
        first = focus()
        second = rpc("pane.split", direction="right", cwd=str(t))["pane"]["pane_id"]
        editor = t / "nvim"
        cmd = shlex.join([shutil.which("nvim"), "-u", "NONE", "--listen", str(editor), "-c", "vsplit",
                          "-c", "wincmd l", "-c", f'call writefile(["ready"], "{t}/ready")'])
        rpc("pane.send_text", pane_id=second, text=cmd + "\r")
        assert line(ready) == "ready"
        rpc("pane.focus", pane_id=first)

        with ssh(t, env) as remote:
            for direction, pane, split in [("right", second, b"1"), ("right", second, b"2"),
                                          ("left", second, b"1"), ("left", first, b"1")]:
                sp.run([BIN, "--from-hypr", "nav", direction, "0x1", "0", "remote", "lab", "lab"],
                       env=remote, check=True, timeout=4)
                n = sp.check_output(["nvim", "--server", editor, "--remote-expr", "winnr()"],
                                    stderr=sp.STDOUT, env=env, timeout=4)
                assert n.strip() == split and focus() == pane
            sp.run([BIN, "--from-hypr", "close", "0x1", "0", "remote", "lab", "lab"],
                   env=remote, check=True, timeout=4)
            assert (t / "master").is_socket()
        assert sp.check_output([BIN, "--herdr", "lab", "close"], env=env, timeout=4) == b"pass\n"
        assert [p["pane_id"] for p in rpc("session.snapshot")["snapshot"]["panes"]] == [second]
        rpc("server.stop")
        p.wait(timeout=4)
    print("Herdr, Neovim and OpenSSH passed")


def desktop():
    parent = Path(os.environ["XDG_RUNTIME_DIR"]) / os.environ["WAYLAND_DISPLAY"]
    assert parent.is_socket()
    with lab() as (t, env, ready):
        rt = Path(env["XDG_RUNTIME_DIR"])
        worker = t / "worker"
        worker.write_text(f"#!/bin/sh\n{shlex.quote(str(BIN))} \"$@\"\necho rc=$? > {t}/ready\n")
        worker.chmod(0o700)
        env.update(WAYLAND_DISPLAY=str(parent), HYPR_NAV_BIN=str(worker),
                   HYPR_NAV_KITTEN=str(ROOT / "share/kitty_nav.py"),
                   HYPRLAND_NO_SD_NOTIFY="1", HYPRLAND_NO_SD_VARS="1", HYPRLAND_NO_SD_TARGET="1",
                   AQ_NO_KMS_REQUIREMENT="1", AQ_NO_MODIFIERS="1")
        config = t / "test.lua"
        config.write_text('''
hl.monitor({output="WAYLAND-1", mode="1280x720@60", position="0x0", scale=1})
hl.config({general={layout="dwindle"}, animations={enabled=false},
           misc={disable_hyprland_logo=true, disable_splash_rendering=true, disable_autoreload=true}})
_G.nav = dofile("''' + str(ROOT / "share/hypr-nav.lua") + '''")
local function event(s)
  local f = assert(io.open("''' + str(t / "ready") + '''", "w"))
  f:write(s, "\\n")
  f:close()
end
hl.on("hyprland.start", function()
  event(os.getenv("HYPRLAND_INSTANCE_SIGNATURE") .. " " .. os.getenv("WAYLAND_DISPLAY"))
end)
hl.on("window.open", function() event("open") end)
hl.on("window.close", function() event("close") end)
''')
        with process(t, env, ["Hyprland", "--config", config]):
            sig, display = line(ready).split()
            assert (rt / display).is_socket() and (rt / display).resolve() != parent.resolve()
            env.update(HYPRLAND_INSTANCE_SIGNATURE=sig, WAYLAND_DISPLAY=display)

            def lua(expr):
                return exchange(rt / "hypr" / sig / ".socket.sock", "repl " + expr, eof=True)

            def key(*args, ok=True):
                p = sp.run([BIN, *args], env=env, capture_output=True, timeout=4)
                assert p.returncode == (0 if ok else 1), (args, p.stderr)

            def bind(direction):
                lua(f'nav.nav("{direction}")(); return "ok"')
                assert line(ready) == "rc=0"

            base = ["kitty", "--config", "NONE", "-o", "confirm_os_window_close=0",
                    "-o", "linux_display_server=wayland"]
            kitty = [*base, "-o", "allow_remote_control=socket-only", "-o", f"listen_on=unix:{rt}/kitty",
                     "-o", "enabled_layouts=splits", "--class", "kitty", "--os-window-tag", "same",
                     "sh", "-c", f"echo child > {t}/ready; exec cat"]
            with process(t, env, kitty) as k:
                assert {line(ready), line(ready)} == {"open", "child"}
                path = rt / f"kitty-{k.pid}"

                def control(*args):
                    return sp.check_output(["kitten", "@", "--to", f"unix:{path}", *args], env=env, timeout=5)

                def active():
                    return [w["id"] for osw in json.loads(control("ls")) for tab in osw["tabs"]
                            for w in tab["windows"] if w["is_active"]]

                old = lua('return hn_cli("close")').split("\t")
                assert old[0] == "route" and old[-1] == "same"
                control("launch", "--type=os-window", "--os-window-class=kitty", "cat")
                assert line(ready) == "open"
                key("--from-hypr", *old[1:], ok=False)
                assert len(active()) == 2
                key("close")
                assert line(ready) == "close"
                assert active() == [1]
                watcher = t / "watcher.py"
                watcher.write_text(f"""def on_close(boss, window, data):
    with open("{t}/ready", "w") as f:
        print("pane", window.id, file=f)
""")
                for layout, back, forward in (("hsplit", "up", "down"), ("vsplit", "left", "right")):
                    new = int(control("launch", "--type=window", f"--location={layout}", "--watcher", watcher,
                                      "sh", "-c", f"echo child > {t}/ready; exec cat"))
                    assert line(ready) == "child"
                    bind(back)
                    assert active() == [1]
                    key(forward)
                    assert active() == [new]
                    if layout == "hsplit":
                        key("close")
                        assert line(ready) == f"pane {new}"
                        assert active() == [1]

                # A regular window enters Kitty on its near edge. A focus round
                # trip invalidates the captured epoch, even at the same address.
                with process(t, env, [*base, "--class", "plain", "cat"]) as plain:
                    assert line(ready) == "open"
                    addr = lua("return hl.get_active_window().address")
                    gen = lua("return _G.__hn_gen")
                    control("focus-window", "--match", "id:1")
                    lua(f'hl.dispatch(hl.dsp.focus({{window="address:{addr}"}})); return "ok"')
                    bind("left")
                    assert active() == [new]
                    key("right")
                    assert lua("return hl.get_active_window().address") == addr
                    assert lua(f'return hn_cas_close("{addr}", {gen})') == "refuse\tstale"
                    lua('nav.close(); return "ok"')
                    assert line(ready) == "close"
                    plain.wait(timeout=4)
                path.unlink()
                key("close", ok=False)
                assert lua('return hl.get_active_window().class') == "kitty"
    print("Nested Hyprland and Kitty passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--herdr", action="store_true")
    parser.add_argument("--desktop", action="store_true")
    options = parser.parse_args()
    if options.herdr:
        herdr()
    if options.desktop:
        desktop()
