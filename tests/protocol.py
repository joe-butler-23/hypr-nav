"""Run the real binary. Each script specifies the complete allowed IPC trace."""
import itertools
import json
import os
from pathlib import Path
import resource
import runpy
import select
import shutil
import socket
import subprocess as sp
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

BIN = Path(sys.argv.pop(1)).resolve()
ROOT = Path(__file__).resolve().parents[1]
CAS = b'repl return hn_cas_close("0x1", 7)'
CURRENT = b'repl return hn_current("0x1", 7)'
CHECK = ("hypr", CURRENT, b"done")
PREFIX, END = b"\x1bP@kitty-cmd", b"\x1b\\"


def window(cap, *op):
    return ["--from-hypr", *(op or ["close"]), "0x1", "7", *cap]


class Protocol(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.env = dict(PATH=os.environ["PATH"], HOME=str(self.root), XDG_RUNTIME_DIR=str(self.root),
                        HYPRLAND_INSTANCE_SIGNATURE="test", HERDR_SOCKET_PATH=str(self.root / "herdr"))
        self.listeners = {}
        self.listen("hypr/test/.socket.sock", "hypr")
        self.listen("nav-42.sock", "app")
        self.nav = ["nav", str(self.root / "nav-42.sock")]

    def listen(self, path, name):
        addr = self.root / path
        addr.parent.mkdir(parents=True, exist_ok=True)
        s = self.enterContext(socket.socket(socket.AF_UNIX))
        s.bind(str(addr))
        s.listen(1)
        self.listeners[name] = s

    def run_key(self, args, trace=(), *, ok=True, **env):
        with sp.Popen([BIN, *args], env=self.env | env, cwd=self.root,
                      stdout=sp.PIPE, stderr=sp.PIPE) as p:
            fd = os.pidfd_open(p.pid)
            try:
                for name, request, reply in trace:
                    ready = select.select([fd, *self.listeners.values()], [], [], 4)[0]
                    self.assertEqual(ready, [self.listeners[name]], (args, name, request, ready))
                    with self.listeners[name].accept()[0] as c:
                        c.settimeout(2)
                        if name in ("kitty", "nvim"):
                            data = c.recv(65536)
                            while (not data.endswith(END) if name == "kitty" else request not in data):
                                chunk = c.recv(65536)
                                self.assertTrue(chunk)
                                data += chunk
                        elif name == "hypr":
                            data = c.recv(len(request), socket.MSG_WAITALL)
                        else:
                            with c.makefile("rb") as stream:
                                data = stream.readline(65536)
                        if name == "herdr":
                            self.assertEqual(json.loads(data), dict(id="hypr-nav", method=request[0], params=request[1]))
                        elif name == "kitty":
                            self.assertTrue(data.startswith(PREFIX) and data.endswith(END))
                            self.assertEqual(json.loads(data[len(PREFIX):-len(END)])["payload"]["args"],
                                             [*request, "kitty", ""])
                            reply = PREFIX + json.dumps(dict(ok=True, data=reply)).encode() + END
                        elif name != "nvim":
                            self.assertEqual(data, request)
                        if callable(reply):
                            reply = reply()
                        if reply is None:  # Peer keeps the connection open.
                            p.wait(timeout=3)
                        else:
                            c.sendall(reply)
                out, err = p.communicate(timeout=3)
                self.assertEqual(p.returncode, 0 if ok else 1, (args, out, err))
                for name, s in self.listeners.items():
                    self.assertFalse(select.select([s], [], [], 0)[0], f"unexpected fallback to {name}")
                return out
            finally:
                os.close(fd)
                if p.returncode is None:
                    p.kill()

    def test_only_complete_pass_permits_fallback(self):
        self.run_key(window(self.nav), [("hypr", CURRENT, b"refuse\tstale")], ok=False)
        for frame in (b"", b"pass", b"pass\npass\n", b"pass \n", b"\xff\n", b"refuse\tlost\n",
                      b"enter\tnav\tbad\n", b"delegate\t\tnav\tbad\n"):
            self.run_key(window(self.nav), [CHECK, ("app", b"close\n", frame)], ok=False)
        self.run_key(window(self.nav), [CHECK, ("app", b"close\n", b"done\n")])
        self.run_key(window(self.nav), [CHECK, ("app", b"close\n", b"pass\n"), ("hypr", CAS, b"done")])
        self.run_key(window(self.nav), [CHECK, ("app", b"close\n", b"pass\n"), ("hypr", CAS, b"refuse\tstale")], ok=False)
        self.run_key(window(["nav", "gone"]), [CHECK], ok=False)
        self.run_key(window(["kitty", "1", "kitty", ""]), ok=False)

    def test_first_nonpass_wins(self):
        self.listen("inner", "child")
        self.listen("leaf", "leaf")
        for op, outcomes in itertools.product(("close", "nav up"), itertools.product(("pass", "done", "refuse"), repeat=3)):
            verb = op.encode() + b"\n"
            trace = [CHECK] if op == "close" else []
            trace.append(("app", verb, b"delegate\tA\tnav\tinner\n"))
            trace.append(("child", verb, b"delegate\tB\tnav\tleaf\n"))
            for (who, req), result in zip([("leaf", verb), ("child", b"step_" + verb[:-1] + b" B\n"),
                                           ("app", b"step_" + verb[:-1] + b" A\n")], outcomes):
                if who == "app" and op == "close":
                    trace.append(CHECK)
                trace.append((who, req, (result + "\n").encode()))
                if result != "pass":
                    break
            else:
                target = CAS if op == "close" else b'repl return hn_cas_focus("0x1", 7, "up")'
                trace.append(("hypr", target, b"done"))
            self.run_key(window(self.nav, *op.split()), trace, ok=result != "refuse")

    def test_entry_cannot_restart_navigation(self):
        self.listen("next", "next")
        for answer in (b"done\n", b"pass\n", b"refuse\n"):
            self.run_key(window(self.nav, "nav", "left"),
                         [("app", b"nav left\n", b"enter\tnav\tnext\n"), ("next", b"enter left\n", answer)],
                         ok=answer != b"refuse\n")
        self.run_key(window(self.nav, "enter", "up"),
                     [("app", b"enter up\n", b"enter\tnav\tnav-42.sock\n")] * 16, ok=False)

    def test_kitty_close_requires_both_guards(self):
        self.listen("kitty-3", "kitty")
        prepare = ("kitty", ["prepare_close"], "ready\t23")
        step = ("kitty", ["step_close", "23"], "done")
        cli = ("hypr", b'repl return hn_cli("close")', b"route\tclose\t0x1\t7\tkitty\t3\tkitty\t\n")
        self.run_key(["close"], [cli, prepare, CHECK, step])
        self.run_key(["close"], [cli, prepare, ("hypr", CURRENT, b"refuse\tstale")], ok=False)
        for initial in ("pass", "delegate\t23\tnav\tmissing"):
            trace = [cli, ("kitty", ["prepare_close"], initial)]
            self.run_key(["close"], trace + ([CHECK] if initial != "pass" else []), ok=False)
        self.run_key(["close"], [cli, prepare, CHECK, (*step[:2], "pass")], ok=False)
        delayed = ("kitty", ["prepare_close"], "delegate\t23\tnav\tnav-42.sock")
        self.run_key(["close"], [cli, delayed, CHECK, ("app", b"close\n", b"pass\n"),
                                 ("hypr", CURRENT, b"refuse\tstale")], ok=False)

    def test_herdr_close_identity_and_last_pane(self):
        self.listen("herdr", "herdr")
        def rpc(method, params, kind, **body):
            answer = dict(id="hypr-nav", result=dict(type=kind, **body))
            return "herdr", (method, params), json.dumps(answer).encode() + b"\n"
        def read(info):
            return rpc("pane.process_info", {}, "pane_process_info", process_info=info)
        def snapshot(focus, *panes):
            return rpc("session.snapshot", {}, "session_snapshot",
                       snapshot=dict(focused_pane_id=focus, panes=panes))
        info = dict(pane_id="A", foreground_processes=[dict(pid=42, name="app", argv=["app"])])
        a, b = dict(pane_id="A", focused=True), dict(pane_id="B", focused=False)
        args = window(["herdr", "default"])
        delegated = [read(info), ("app", b"close\n", b"pass\n")]
        self.run_key(args, delegated + [read(dict(info, foreground_processes=[dict(pid=43, name="new")]))], ok=False)
        base = delegated + [read(info)]
        close = rpc("pane.close", {"pane_id": "A"}, "ok")
        self.run_key(args, [read(info), ("app", b"close\n", b"done\n")])
        self.run_key(args, base + [snapshot("A", a), ("hypr", CAS, b"done")])
        self.run_key(args, base + [snapshot("A", b, a), close])
        # A lost acknowledgement is compatible with a committed close.
        self.run_key(args, base + [snapshot("A", b, a), (*close[:2], b"")], ok=False)
        for broken in ({}, dict(pane_id="A"), dict(info, foreground_processes=[{}])):
            self.run_key(args, [read(broken)], ok=False)
        self.run_key(args, [(*read(info)[:2], read(info)[2].replace(b"hypr-nav", b"other"))], ok=False)
        for snap in (snapshot("A"), snapshot("A", b), snapshot("A", a, a), snapshot("A", a, dict(pane_id="X")),
                     snapshot("A", a, dict(b, focused=True)), snapshot("B", dict(a, focused=False), dict(b, focused=True))):
            self.run_key(args, base + [snap], ok=False)
        def race():
            self.run_key(args, ok=False)
            return b"pass\n"
        self.run_key(args, [read(info), ("app", b"close\n", race), read(info), snapshot("A", a, b), close])

    def test_nvim_frames_and_close(self):
        self.listen("nvim", "nvim")
        cap = ["nvim", "2", str(self.root), "nvim", "--listen=nvim"]
        notice, done = b"\x93\x02\xa1x\x90", b"\x94\x01\x00\xc0\x01"
        for reply in (notice * 2 + done, done[:-1], b"\x94\x01\x02\xc0\x00", b"\x94\x01\x00\x01\xc0"):
            self.run_key(window(cap, "nav", "down"), [("nvim", b"wincmd j", reply)], ok=reply.endswith(done))
        self.run_key(window(cap), [("hypr", CAS, b"done")])

    def test_neovim(self):
        addr = self.root / "editor"
        with sp.Popen(["nvim", "-u", "NONE", "-i", "NONE", "--headless", "--listen", addr, "-c", "vsplit",
                       "-c", "lua vim.api.nvim_open_win(0,false,{relative='editor',width=5,height=2,row=0,col=0})",
                       "-c", "autocmd WinEnter * call rpcnotify(0, 'moved')",
                       "-c", "lua io.stdout:write('ready');io.stdout:flush()"], cwd=self.root,
                      env=self.env, stdout=sp.PIPE, stderr=sp.DEVNULL) as p:
            try:
                self.assertTrue(select.select([p.stdout], [], [], 5)[0])
                self.assertEqual(p.stdout.read(5), b"ready")
                cap = ["nvim", str(p.pid), str(self.root), "nvim", "--listen", str(addr)]
                for op, target in [(("nav", "right"), b"2"), (("enter", "right"), b"1")]:
                    self.run_key(window(cap, *op))
                    v = sp.run(["nvim", "--server", addr, "--remote-expr", "winnr()"], check=True,
                               env=self.env, capture_output=True, timeout=4)
                    self.assertEqual((v.stdout + v.stderr).strip(), target)
                self.run_key(window(cap, "nav", "left"), [("hypr", b'repl return hn_cas_focus("0x1", 7, "left")', b"done")])
            finally:
                p.terminate()
                p.wait(timeout=4)

    def test_stalled_transports(self):
        def cpu_seconds():
            usage = resource.getrusage(resource.RUSAGE_CHILDREN)
            return usage.ru_utime + usage.ru_stime

        # A busy loop can honour a deadline while consuming an entire core.
        budget_ms = 200
        start = cpu_seconds()
        self.run_key(window(self.nav), [CHECK, ("app", b"close\n", None)],
                     ok=False, HYPR_NAV_MS=str(budget_ms))
        self.assertLess(cpu_seconds() - start, budget_ms / 1000 / 2)

        with socket.socket(socket.AF_UNIX) as full, socket.socket(socket.AF_UNIX) as client:
            full.bind(str(self.root / "full"))
            full.listen(0)
            client.connect(full.getsockname())
            self.run_key(window(["nav", "full"]), [CHECK], ok=False)
        ssh = self.root / "ssh"
        fifo = self.root / "blocked"
        os.mkfifo(fifo)
        # Release the reader on test teardown even if the worker fails to reap SSH.
        self.enterContext(fifo.open("r+b", buffering=0))
        for script in ("echo done", "printf pass", "echo pass; exit 1", "echo pass; exec >&-; read x < blocked"):
            ssh.write_text(f"#!{shutil.which('sh')}\n{script}\n")
            ssh.chmod(0o700)
            self.run_key(window(["remote", "host", "lab"]), ok=script == "echo done",
                         HYPR_NAV_SSH=str(ssh), HYPR_NAV_MS="250")

    def test_kitten(self):
        imports = {"kittens.tui.handler": SimpleNamespace(result_handler=lambda **opts: lambda f: f),
                   "kitty.fast_data_types": SimpleNamespace(current_focused_os_window_id=lambda: 0)}
        with patch.dict(sys.modules, imports):
            module = runpy.run_path(str(ROOT / "share/kitty_nav.py"))
        herdr = module["herdr"]
        self.assertEqual(herdr(["herdr", "--remote", "host", "--session=lab"]), ("remote", "host", "lab"))
        self.assertEqual(herdr(["herdr", "--remote=host", "--remote-keybindings", "local"]),
                         ("remote", "host", "default"))
        self.assertEqual(herdr(["herdr", "session", "attach", "lab"]), ("herdr", "lab"))
        self.assertIsNone(herdr(["herdr", "pane", "list"]))

        pane = SimpleNamespace(id=9)
        tm = SimpleNamespace(active_tab=SimpleNamespace(active_window=pane), wm_class="kitty", wm_name="a")
        closed = []
        boss = SimpleNamespace(os_window_map={1: tm}, close_windows_no_confirm=closed.extend)
        handle = module["handle_result"]

        def call(*op):
            return handle(["kitten", *op, "kitty", "a"], None, 0, boss)

        with patch.dict(handle.__globals__, {"foreground": lambda w: (10, "")}):
            ready, token = call("prepare_close").split("\t")
            self.assertEqual(ready, "ready")
            for changed in [(11, ""), (10, "herdr\tlab")]:
                with patch.dict(handle.__globals__, {"foreground": lambda w: changed}):
                    self.assertTrue(call("step_close", token).startswith("refuse"))
            pane.id += 1
            self.assertTrue(call("step_close", token).startswith("refuse"))
            pane.id -= 1
            self.assertFalse(closed)
            self.assertEqual(call("step_close", token), "done")
            self.assertEqual(closed, [pane])

    def test_cli(self):
        for args in (["h"], ["--herdr", "..", "close"], window(["remote", "-bad", "s"]),
                     window(["herdr", "a/b"]), ["--from-hypr", "close", '"', "0", *self.nav]):
            self.run_key(args, ok=False)


if __name__ == "__main__":
    unittest.main()
