#![forbid(unsafe_code)]

//! The first layer to act wins. Only a confirmed, effect-free Pass permits fallback.
mod herdr;
mod nvim;
mod transport;

use serde_json::{Value, json};
use std::env;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;
use transport::Deadline;

type Result<T> = std::result::Result<T, String>;
type Route = Result<End>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    Done,
    Pass,
}
use End::{Done, Pass};

#[derive(Clone, Copy)]
enum Dir {
    Left,
    Right,
    Up,
    Down,
}

impl Dir {
    fn parse(s: &str) -> Option<Self> {
        [Self::Left, Self::Right, Self::Up, Self::Down]
            .into_iter()
            .find(|d| d.name() == s)
    }
    fn name(self) -> &'static str {
        ["left", "right", "up", "down"][self as usize]
    }
    fn opposite(self) -> Self {
        [Self::Right, Self::Left, Self::Down, Self::Up][self as usize]
    }
}

#[derive(Clone, Copy)]
enum Op {
    Nav(Dir),
    Enter(Dir),
    Close,
}
use Op::*;

impl Op {
    fn parse<'a>(args: &'a [&'a str]) -> Result<(Self, &'a [&'a str])> {
        match args {
            ["nav", d, rest @ ..] => Ok((Nav(Dir::parse(d).ok_or("bad direction")?), rest)),
            ["enter", d, rest @ ..] => Ok((Enter(Dir::parse(d).ok_or("bad direction")?), rest)),
            ["close", rest @ ..] => Ok((Close, rest)),
            _ => Err("invalid operation".into()),
        }
    }
    fn args(self) -> Vec<&'static str> {
        match self {
            Nav(d) => vec!["nav", d.name()],
            Enter(d) => vec!["enter", d.name()],
            Close => vec!["close"],
        }
    }
}

fn env_path(key: &str) -> Option<PathBuf> {
    env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}
fn runtime() -> Result<PathBuf> {
    env_path("XDG_RUNTIME_DIR").ok_or_else(|| "XDG_RUNTIME_DIR is unset".into())
}

fn ident(s: &str) -> bool {
    !matches!(s, "" | "." | "..")
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn pid(s: &str) -> Result<u32> {
    s.parse()
        .ok()
        .filter(|n| *n > 0)
        .ok_or("invalid pid".into())
}

fn line(bytes: Vec<u8>) -> Result<String> {
    let mut s = String::from_utf8(bytes).map_err(|_| "non-UTF8 response")?;
    if s.ends_with('\r') {
        s.pop();
    }
    if s.is_empty() || s.contains(['\r', '\n', '\0']) {
        return Err("invalid response frame".into());
    }
    Ok(s)
}

fn terminal(msg: &str) -> Route {
    match msg {
        "done" => Ok(Done),
        "pass" => Ok(Pass),
        "refuse" => Err("request refused".into()),
        _ => Err(msg
            .strip_prefix("refuse\t")
            .or_else(|| msg.strip_prefix("refuse "))
            .unwrap_or("invalid terminal reply")
            .to_owned()),
    }
}

#[derive(Clone, Copy)]
struct Router {
    deadline: Deadline,
    depth: u8,
}

#[derive(Clone, Copy)]
struct Source<'a> {
    address: &'a str,
    epoch: u64,
}

/// Only these endpoints can yield a continuation. Herdr owns its own typed pane ID.
enum Endpoint<'a> {
    Socket(&'a Path),
    Kitty {
        pid: u32,
        class: &'a str,
        tag: &'a str,
    },
}

impl Endpoint<'_> {
    fn call<'a>(&'a self, dl: Deadline, mut args: Vec<&'a str>) -> Result<String> {
        match self {
            Self::Socket(path) => {
                let req = args.join(" ") + "\n";
                let raw = dl
                    .send(path, req.as_bytes())
                    .and_then(|s| s.frame(b"\n"))
                    .map_err(|e| format!("nav socket {}: {e}", path.display()))?;
                line(raw)
            }
            Self::Kitty { pid, class, tag } => {
                const PREFIX: &[u8] = b"\x1bP@kitty-cmd";
                const END: &[u8] = b"\x1b\\";
                args.extend([*class, *tag]);
                let body = json!({"cmd":"kitten","version":[0,49,0],
                    "payload":{"kitten":kitten(),"args":args}})
                .to_string();
                let req = [PREFIX, body.as_bytes(), END].concat();
                let sock = runtime()?.join(format!("kitty-{pid}"));
                let raw = dl
                    .send(&sock, &req)
                    .and_then(|s| s.frame(END))
                    .map_err(|e| format!("kitty: {e}"))?;
                let mut v: Value = raw
                    .strip_prefix(PREFIX)
                    .and_then(|b| serde_json::from_slice(b).ok())
                    .ok_or("invalid Kitty reply")?;
                if v["ok"] != true {
                    return Err(format!("kitty: {}", v["error"]));
                }
                let Value::String(data) = v["data"].take() else {
                    return Err("missing kitten result".into());
                };
                line(data.into_bytes())
            }
        }
    }
}

fn kitten() -> PathBuf {
    env_path("HYPR_NAV_KITTEN")
        .or_else(|| {
            let exe = env::current_exe().ok()?;
            let path = exe.parent()?.parent()?.join("share/hypr-nav/kitty_nav.py");
            path.is_file().then_some(path)
        })
        .unwrap_or_else(|| {
            PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/share/kitty_nav.py"))
        })
}

impl Router {
    fn hypr(self, expr: &str) -> Result<String> {
        let sig = env_path("HYPRLAND_INSTANCE_SIGNATURE")
            .ok_or("HYPRLAND_INSTANCE_SIGNATURE is unset")?;
        let sock = runtime()?.join("hypr").join(sig).join(".socket.sock");
        let mut raw = self
            .deadline
            .send(&sock, format!("repl return {expr}").as_bytes())
            .and_then(|s| s.frame(b""))
            .map_err(|e| format!("compositor: {e}"))?;
        // A trailing tab is an empty Kitty tag.
        if raw.last() == Some(&b'\n') {
            raw.pop();
        }
        line(raw)
    }

    fn current(self, source: Source) -> Result<()> {
        let msg = self.hypr(&format!(
            "hn_current(\"{}\", {})",
            source.address, source.epoch
        ))?;
        if msg != "done" {
            return Err("source changed before close".into());
        }
        Ok(())
    }

    fn dispatch_window(self, args: &[&str]) -> Result<()> {
        let (op, rest) = Op::parse(args)?;
        let [address, epoch, cap @ ..] = rest else {
            return Err("missing compositor target".into());
        };
        if !address
            .strip_prefix("0x")
            .is_some_and(|a| !a.is_empty() && a.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err("invalid window address".into());
        }
        let epoch = epoch.parse().map_err(|_| "bad focus epoch")?;
        let source = Source { address, epoch };
        if self.route(cap, op, Some(source))? == Pass {
            match op {
                Enter(_) => (),
                Nav(dir) => {
                    let msg = self.hypr(&format!(
                        "hn_cas_focus(\"{address}\", {epoch}, \"{}\")",
                        dir.name()
                    ))?;
                    if self.finish(&msg, op)? != Done {
                        return Err("unhandled focus".into());
                    }
                }
                Close => {
                    let msg = self.hypr(&format!("hn_cas_close(\"{address}\", {epoch})"))?;
                    if terminal(&msg)? != Done {
                        return Err("unhandled close".into());
                    }
                }
            }
        }
        Ok(())
    }

    fn route(mut self, cap: &[&str], op: Op, source: Option<Source>) -> Route {
        self.depth = self.depth.checked_sub(1).ok_or("nesting limit exceeded")?;
        let endpoint = match cap {
            ["kitty", p, class, tag] => Endpoint::Kitty {
                pid: pid(p)?,
                class,
                tag,
            },
            ["nav", path] if !path.is_empty() => Endpoint::Socket(Path::new(path)),
            ["herdr", s] if ident(s) => return herdr::act(self, s, op),
            ["remote", h, s] if ident(h) && ident(s) => return self.remote(h, s, op),
            ["nvim", p, cwd, argv @ ..] => return nvim::act(self.deadline, pid(p)?, cwd, argv, op),
            _ => return Err("invalid container identity".into()),
        };
        let guard = || match (op, source) {
            (Close, Some(src)) => self.current(src),
            _ => Ok(()),
        };
        let kitty_close = matches!((&endpoint, op), (Endpoint::Kitty { .. }, Close));
        // "close" was destructive in earlier kittens. An incompatible helper
        // must reject preparation before it has a chance to act.
        let request = if kitty_close {
            vec!["prepare_close"]
        } else {
            // A custom endpoint may act on its very first request.
            guard()?;
            op.args()
        };
        let reply = endpoint.call(self.deadline, request)?;
        let parts: Vec<_> = reply.split('\t').collect();
        let (token, child) = match parts.as_slice() {
            ["delegate", token, child @ ..] if !matches!(op, Enter(_)) => (*token, Some(child)),
            ["ready", token] if kitty_close => (*token, None),
            ["done" | "pass"] if kitty_close => return Err("unprepared Kitty close".into()),
            _ => return self.finish(&reply, op),
        };
        if token.is_empty() || token.contains(char::is_whitespace) {
            return Err("invalid continuation token".into());
        }
        if let Some(child) = child {
            if kitty_close {
                guard()?;
            }
            if self.route(child, op, None)? == Done {
                return Ok(Done);
            }
        }
        // A pass can arrive much later (for example over SSH).
        guard()?;
        let args = match op {
            Nav(d) => vec!["step_nav", d.name(), token],
            Close => vec!["step_close", token],
            Enter(_) => unreachable!(),
        };
        let msg = endpoint.call(self.deadline, args)?;
        if kitty_close && msg == "pass" {
            return Err("Kitty cannot pass close".into());
        }
        self.finish(&msg, op)
    }

    fn finish(self, msg: &str, op: Op) -> Route {
        if let Some(next) = msg.strip_prefix("enter\t") {
            let args = next.split('\t').collect::<Vec<_>>();
            match op {
                Nav(d) => {
                    self.route(&args, Enter(d), None)?;
                    Ok(Done)
                }
                Enter(d) => self.route(&args, Enter(d), None),
                Close => Err("unexpected entry on close".into()),
            }
        } else {
            terminal(msg)
        }
    }

    fn remote(self, host: &str, session: &str, op: Op) -> Route {
        let budget = self
            .deadline
            .remaining()
            .map_err(|e| e.to_string())?
            .as_millis()
            .to_string();
        let depth = self.depth.to_string();
        let mut cmd = if let Some(custom) = env_path("HYPR_NAV_SSH") {
            let mut cmd = Command::new(custom);
            cmd.env("HYPR_NAV_MS", &budget)
                .env("HYPR_NAV_DEPTH", &depth)
                .args([host, session]);
            cmd
        } else {
            let mut cmd = Command::new("ssh");
            cmd.args([
                "-o",
                "BatchMode=yes",
                "-T",
                host,
                "env",
                &format!("HYPR_NAV_MS={budget}"),
                &format!("HYPR_NAV_DEPTH={depth}"),
                "hypr-nav",
                "--herdr",
                session,
            ]);
            cmd
        };
        let mut raw = self
            .deadline
            .child(cmd.args(op.args()))
            .map_err(|e| format!("remote result unknown: {e}"))?;
        if raw.pop() != Some(b'\n') {
            return Err("incomplete SSH reply".into());
        }
        terminal(&line(raw)?)
    }
}

fn dispatch(args: &[&str]) -> Result<()> {
    const USAGE: &str = "usage: hypr-nav <left|right|up|down|close>";
    let limit = |key, max: u64| {
        env::var(key)
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(max)
            .min(max)
    };
    let r = Router {
        deadline: Deadline::new(Duration::from_millis(limit("HYPR_NAV_MS", 1500))),
        depth: limit("HYPR_NAV_DEPTH", 16) as u8,
    };
    match args {
        ["--herdr", s, rest @ ..] if ident(s) => {
            let (op, []) = Op::parse(rest)? else {
                return Err("bad remote operation".into());
            };
            match r.route(&["herdr", s], op, None) {
                Ok(Done) => println!("done"),
                Ok(Pass) => println!("pass"),
                Err(e) => println!("refuse\t{}", e.replace(['\t', '\r', '\n'], " ")),
            }
            Ok(())
        }
        ["--from-hypr", rest @ ..] => r.dispatch_window(rest),
        [a] if *a == "close" || Dir::parse(a).is_some() => {
            let msg = r.hypr(&format!("hn_cli(\"{a}\")"))?;
            if msg == "done" {
                Ok(())
            } else if let Some(request) = msg.strip_prefix("route\t") {
                r.dispatch_window(&request.split('\t').collect::<Vec<_>>())
            } else {
                Err(format!("compositor: {msg}"))
            }
        }
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args().skip(1).collect();
    if let Err(err) = dispatch(&args.iter().map(String::as_str).collect::<Vec<_>>()) {
        let line = format!("hypr-nav {}: {err}", args.join(" ")).replace(['\r', '\n'], " ");
        eprintln!("{line}");
        if let Ok(sock) = UnixDatagram::unbound()
            && sock.set_nonblocking(true).is_ok()
        {
            let _ = sock.send_to(
                format!("SYSLOG_IDENTIFIER=hypr-nav\nPRIORITY=3\nMESSAGE={line}\n").as_bytes(),
                "/run/systemd/journal/socket",
            );
        }
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
