//! What the release and the gate are made to do: the platforms built
//! (ADR 0004) and the installers' dependencies (ADR 0015).

use std::fs;

fn read(path: &str) -> String {
    fs::read_to_string(format!("{}/{path}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// The release builds agent-cli's five platforms, Linux on musl and Windows
/// on msvc, and the gate checks the Windows build with clippy, as there is
/// no Windows host to run the tests on.
#[test]
fn the_release_builds_five_platforms_and_the_gate_checks_the_windows_build() {
    let release = read("packaging/release.sh");
    for said in [
        r#"MAC_TARGETS="aarch64-apple-darwin x86_64-apple-darwin""#,
        r#"PLATFORMS="linux-arm64 linux-x86_64 windows-x86_64""#,
        "linux-arm64) echo aarch64-unknown-linux-musl ;;",
        "linux-x86_64) echo x86_64-unknown-linux-musl ;;",
        "windows-x86_64) echo x86_64-pc-windows-msvc ;;",
    ] {
        assert!(release.contains(said), "release.sh lacks {said:?}");
    }
    let gate = read("gate.sh");
    assert!(
        gate.lines().any(|l| l.starts_with("cargo clippy")
            && l.contains("--all-targets")
            && l.contains("--target x86_64-pc-windows-msvc")
            && l.contains("-D warnings")),
        "gate.sh does not check the Windows build with clippy"
    );
}

/// optokens reaches 1Password with no other program: neither the formula nor
/// the Scoop manifest depends on one.
#[test]
fn neither_the_formula_nor_the_scoop_manifest_depends_on_a_program() {
    let release = read("packaging/release.sh");
    for dependency in ["depends_on", "\"depends\"", "\"suggest\""] {
        assert!(
            !release.contains(dependency),
            "release.sh writes {dependency:?} into an installer"
        );
    }
}
