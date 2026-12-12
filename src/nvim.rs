use super::*;
use rmpv::Value as Msg;
use std::io::BufReader;

fn socket(pid: u32, cwd: &str, argv: &[&str]) -> Result<PathBuf> {
    let mut args = argv.iter().skip(1);
    while let Some(&arg) = args.next() {
        if arg == "--" {
            break;
        }
        let path = if arg == "--listen" {
            Some(*args.next().ok_or("missing --listen address")?)
        } else {
            arg.strip_prefix("--listen=")
        };
        if let Some(path) = path {
            if !Path::new(path).is_absolute() && cwd.is_empty() {
                return Err("missing Neovim cwd".into());
            }
            return Ok(Path::new(cwd).join(path));
        }
    }
    let rt = runtime()?;
    let direct = rt.join(format!("nvim.{pid}.0"));
    if direct.exists() {
        return Ok(direct);
    }
    // An embedded editor can own the RPC socket in a child process.
    let kids =
        std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).unwrap_or_default();
    let mut matches = kids
        .split_whitespace()
        .map(|p| rt.join(format!("nvim.{p}.0")))
        .filter(|p| p.exists());
    match (matches.next(), matches.next()) {
        (Some(path), None) => Ok(path),
        _ => Err("no unique Neovim socket".into()),
    }
}

pub(super) fn act(dl: Deadline, pid: u32, cwd: &str, argv: &[&str], op: Op) -> Route {
    let (count, dir) = match op {
        Close => return Ok(Pass),
        Nav(d) => ("", d),
        Enter(d) => ("999", d.opposite()),
    };
    let k = ['h', 'l', 'k', 'j'][dir as usize];
    // Decide before wincmd. Autocommands and command output cannot turn a move into a pass.
    let expr = format!("winnr() == winnr('{count}{k}') ? 0 : [execute('{count}wincmd {k}'), 1][1]");
    let msg = Msg::Array(vec![
        0.into(),
        0.into(),
        "nvim_eval".into(),
        Msg::Array(vec![expr.into()]),
    ]);
    let mut bytes = Vec::new();
    rmpv::encode::write_value(&mut bytes, &msg).map_err(|e| e.to_string())?;
    let channel = dl
        .send(&socket(pid, cwd, argv)?, &bytes)
        .map_err(|e| format!("nvim: {e}"))?;
    let mut input = BufReader::new(channel);
    loop {
        let value = rmpv::decode::read_value_with_max_depth(&mut input, 64)
            .map_err(|e| format!("nvim: {e}"))?;
        match value.as_array().map(Vec::as_slice) {
            Some([kind, Msg::String(_), Msg::Array(_)]) if kind.as_u64() == Some(2) => continue,
            Some([kind, id, Msg::Nil, result])
                if kind.as_u64() == Some(1) && id.as_u64() == Some(0) =>
            {
                return match result.as_u64() {
                    Some(0) => Ok(Pass),
                    Some(1) => Ok(Done),
                    _ => Err("unexpected Neovim result".into()),
                };
            }
            _ => return Err("invalid Neovim RPC response".into()),
        }
    }
}
