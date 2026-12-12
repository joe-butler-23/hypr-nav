use std::process::Command;

#[test]
fn protocol() {
    let status = Command::new("python3")
        .args(["-IB", "tests/protocol.py", env!("CARGO_BIN_EXE_hypr-nav")])
        .status()
        .expect("python3");
    assert!(status.success());
}

#[test]
fn concurrent_close() {
    let mut command = if std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .any(|d| d.join("tlc").is_file())
    {
        Command::new("tlc")
    } else {
        let mut nix = Command::new("nix");
        nix.args(["shell", "nixpkgs#tlaplus", "--command", "tlc"]);
        nix
    };
    let temp = std::env::temp_dir().join(format!("hypr-nav-tlc-{}", std::process::id()));
    std::fs::create_dir(&temp).unwrap();
    let out = command
        .current_dir("model")
        .env(
            "JAVA_TOOL_OPTIONS",
            format!("-Djava.io.tmpdir={}", temp.display()),
        )
        .arg("-metadir")
        .arg(temp.join("states"))
        .arg("HyprNav.tla")
        .output()
        .expect("TLC");
    std::fs::remove_dir_all(temp).unwrap();
    let log = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && log.contains("No error has been found"),
        "{log}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
