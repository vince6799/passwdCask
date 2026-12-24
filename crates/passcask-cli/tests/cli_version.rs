use std::process::Command;

#[test]
fn version_flag_prints_binary_name_and_version() {
    let bin = env!("CARGO_BIN_EXE_passcask");
    let out = Command::new(bin)
        .arg("--version")
        .output()
        .expect("spawn passcask");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("passcask"),
        "unexpected version output: {stdout}"
    );
    assert!(
        stdout.contains(env!("CARGO_PKG_VERSION")),
        "missing crate version: {stdout}"
    );
}

#[test]
fn help_lists_usage() {
    let bin = env!("CARGO_BIN_EXE_passcask");
    let out = Command::new(bin)
        .arg("--help")
        .output()
        .expect("spawn passcask");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Usage:"),
        "unexpected help output: {stdout}"
    );
}
