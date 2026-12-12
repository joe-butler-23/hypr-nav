use super::*;
use std::collections::HashSet;
use std::fs::File;

struct Session {
    path: PathBuf,
    router: Router,
}

impl Session {
    fn call(&self, method: &str, params: Value, kind: &str) -> Result<Value> {
        let req = format!(
            "{}\n",
            json!({"id":"hypr-nav","method":method,"params":params})
        );
        let raw = self
            .router
            .deadline
            .send(&self.path, req.as_bytes())
            .and_then(|s| s.frame(b"\n"))
            .map_err(|e| format!("herdr {method}: {e}"))?;
        let mut v: Value =
            serde_json::from_slice(&raw).map_err(|e| format!("herdr {method}: {e}"))?;
        if v["id"] != "hypr-nav" || !v["error"].is_null() || v["result"]["type"] != kind {
            return Err(format!(
                "herdr {method}: invalid reply or error: {}",
                v["error"]
            ));
        }
        Ok(v["result"].take())
    }
}

fn socket(name: &str) -> Result<PathBuf> {
    if name == "default"
        && let Some(path) = env_path("HERDR_SOCKET_PATH")
    {
        return Ok(path);
    }
    let mut dir = env_path("XDG_CONFIG_HOME")
        .or_else(|| env_path("HOME").map(|p| p.join(".config")))
        .ok_or("no Herdr config directory")?
        .join("herdr");
    if name != "default" {
        dir = dir.join("sessions").join(name);
    }
    Ok(dir.join("herdr.sock"))
}

fn id(pane: &Value) -> Result<&str> {
    pane["pane_id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or("missing Herdr pane ID".into())
}

// Every pane is accounted for once and the *original* pane still owns focus.
fn panes<'a>(layout: &'a Value, source: &str) -> Result<&'a [Value]> {
    let panes = layout["panes"].as_array().ok_or("missing Herdr panes")?;
    let mut seen = HashSet::new();
    for pane in panes {
        let p = id(pane)?;
        if !seen.insert(p) || pane["focused"] != (p == source) {
            return Err("inconsistent Herdr panes".into());
        }
    }
    if layout["focused_pane_id"] != source || !seen.contains(source) {
        return Err("Herdr focus changed".into());
    }
    Ok(panes)
}

fn boundary(rect: &Value, side: Dir) -> Result<u64> {
    let (axis, extent) = match side {
        Dir::Left | Dir::Right => ("x", "width"),
        Dir::Up | Dir::Down => ("y", "height"),
    };
    let start = rect[axis].as_u64().ok_or("bad Herdr coordinate")?;
    match side {
        Dir::Left | Dir::Up => Ok(start),
        _ => start
            .checked_add(rect[extent].as_u64().ok_or("bad Herdr extent")?)
            .ok_or("Herdr coordinate overflow".into()),
    }
}

impl Session {
    fn process(&self, params: Value) -> Result<Value> {
        Ok(self.call("pane.process_info", params, "pane_process_info")?["process_info"].take())
    }

    fn enter_pane(&self, target: &str, dir: Dir) -> Route {
        let info = self.process(json!({"pane_id":target}))?;
        if id(&info)? != target {
            return Err("Herdr entry changed".into());
        }
        self.foreground(&info, Enter(dir))
    }

    fn foreground(&self, info: &Value, op: Op) -> Route {
        let procs = info["foreground_processes"]
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or("missing Herdr foreground")?;
        let rt = runtime()?;
        let mut socket = None;
        let mut editor = None;
        for p in procs {
            let pid = p["pid"]
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .filter(|v| *v > 0)
                .ok_or("bad foreground PID")?;
            let path = rt.join(format!("nav-{pid}.sock"));
            let present = match path.symlink_metadata() {
                Ok(_) => true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(e) => return Err(e.to_string()),
            };
            if present && socket.replace(path).is_some() {
                return Err("ambiguous foreground sockets".into());
            }
            let name = p["name"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or("unknown foreground process")?;
            let is_nvim = name == "nvim"
                || p["argv"][0]
                    .as_str()
                    .is_some_and(|a| a.rsplit('/').next() == Some("nvim"));
            if is_nvim && editor.replace((pid, p)).is_some() {
                return Err("ambiguous editors".into());
            }
        }
        if let Some(path) = socket {
            let end =
                self.router
                    .route(&["nav", path.to_str().ok_or("bad socket path")?], op, None)?;
            if matches!(op, Close)
                && end == Pass
                && (self.process(json!({}))? != *info || !path.exists())
            {
                return Err("Herdr foreground changed".into());
            }
            return Ok(end);
        }
        if let Some((pid, p)) = editor
            && !matches!(op, Close)
        {
            let argv = p["argv"]
                .as_array()
                .ok_or("missing nvim argv")?
                .iter()
                .map(|a| a.as_str().ok_or("bad nvim argument"))
                .collect::<std::result::Result<Vec<_>, _>>()?;
            return nvim::act(
                self.router.deadline,
                pid,
                p["cwd"].as_str().unwrap_or_default(),
                &argv,
                op,
            );
        }
        Ok(Pass)
    }

    fn enter(&self, dir: Dir) -> Route {
        let result = self.call("pane.edges", json!({}), "pane_edges")?;
        let edges = &result["edges"];
        let current = id(edges)?;
        let layout = &edges["layout"];
        let side = dir.opposite();
        if !edges[side.name()].as_bool().ok_or("missing edge")?
            && !layout["zoomed"].as_bool().ok_or("missing zoom state")?
        {
            let edge = boundary(&layout["area"], side)?;
            for pane in panes(layout, current)? {
                if boundary(&pane["rect"], side)? == edge {
                    let dst = id(pane)?;
                    let res = self.call("pane.focus", json!({"pane_id":dst}), "pane_info")?;
                    if id(&res["pane"])? != dst {
                        return Err("unexpected Herdr focus".into());
                    }
                    return Ok(Done);
                }
            }
            return Err("missing Herdr edge pane".into());
        }
        self.enter_pane(current, dir)
    }

    // Herdr has separate snapshot and close RPCs. Cooperating local and SSH
    // callers must hold this lock from the first observation through the reply.
    fn lock(&self) -> Result<File> {
        let dir =
            File::open(self.path.parent().ok_or("bad session path")?).map_err(|e| e.to_string())?;
        dir.try_lock()
            .map_err(|e| format!("Herdr close busy: {e}"))?;
        Ok(dir)
    }
}

pub(super) fn act(router: Router, name: &str, op: Op) -> Route {
    let s = Session {
        path: socket(name)?,
        router,
    };
    if let Enter(dir) = op {
        return s.enter(dir);
    }
    let _guard = matches!(op, Close).then(|| s.lock()).transpose()?;
    let info = s.process(json!({}))?;
    let source = id(&info)?;
    let child = s.foreground(&info, op)?;
    if child == Done {
        return Ok(child);
    }
    match op {
        Close => {
            let result = s.call("session.snapshot", json!({}), "session_snapshot")?;
            if panes(&result["snapshot"], source)?.len() == 1 {
                return Ok(Pass);
            }
            s.call("pane.close", json!({"pane_id":source}), "ok")?;
            Ok(Done)
        }
        Nav(dir) => {
            let res = s.call(
                "pane.focus_direction",
                json!({"pane_id":source,"direction":dir.name()}),
                "pane_focus_direction",
            )?;
            let f = &res["focus"];
            if f["source_pane_id"] != source {
                return Err("Herdr navigation changed".into());
            }
            match f["changed"].as_bool() {
                Some(true) => {
                    let dest = f["focused_pane_id"]
                        .as_str()
                        .filter(|p| !p.is_empty() && *p != source)
                        .ok_or("missing Herdr destination")?;
                    s.enter_pane(dest, dir)?;
                    Ok(Done)
                }
                Some(false) if f["reason"] == "no_neighbor" && f["focused_pane_id"] == source => {
                    Ok(Pass)
                }
                _ => Err("invalid Herdr focus result".into()),
            }
        }
        Enter(_) => unreachable!(),
    }
}
