//! Opt-in behavioral comparisons with a pinned upstream bubblewrap binary.
//!
//! Run with:
//! `BWRAP_REFERENCE=/path/to/bwrap cargo test --test differential -- --ignored`
//!
//! The reference must be from the bubblewrap series this suite is written
//! against (see `EXPECTED_BWRAP_SERIES`). Pointing it at a distro package of a
//! different series produces mismatches that are version differences, not
//! pipe-wrap defects, so the version is checked and reported up front.

use std::os::fd::{FromRawFd, IntoRawFd};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

fn pipe_wrap() -> PathBuf {
    std::env::var_os("CARGO_BIN_EXE_pipe-wrap")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/debug/pipe-wrap"))
}

/// bubblewrap series these expectations are written against; pipe-wrap declares
/// compatibility with 0.11.x.
const EXPECTED_BWRAP_SERIES: &str = "0.11";

fn upstream() -> PathBuf {
    let path = std::env::var_os("BWRAP_REFERENCE")
        .map(PathBuf::from)
        .expect("BWRAP_REFERENCE must point to a pinned upstream bubblewrap binary");
    require_expected_version(&path);
    path
}

/// Reject a reference from another series. A distro package is the obvious thing
/// to reach for (Ubuntu 24.04 ships 0.9.0), and several of these comparisons then
/// fail on documented behaviour changes rather than on defects — which reads as
/// pipe-wrap being broken. Fail with the reason instead. An `eprintln!` warning
/// is not enough here: libtest captures it, so it never reaches the operator.
///
/// Set `BWRAP_REFERENCE_ANY_VERSION=1` to compare against another series anyway.
fn require_expected_version(path: &Path) {
    if std::env::var_os("BWRAP_REFERENCE_ANY_VERSION").is_some() {
        return;
    }
    let reported = Command::new(path)
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let matches_series = reported
        .split_whitespace()
        .last()
        .is_some_and(|n| n.starts_with(EXPECTED_BWRAP_SERIES));
    assert!(
        matches_series,
        "BWRAP_REFERENCE reports \"{reported}\" but this suite is written against \
         bubblewrap {EXPECTED_BWRAP_SERIES}.x; differences against another series are \
         usually version behaviour changes, not pipe-wrap defects. Point it at a \
         {EXPECTED_BWRAP_SERIES}.x build, or set BWRAP_REFERENCE_ANY_VERSION=1 to \
         compare anyway."
    );
}

fn run(program: PathBuf, args: &[&str]) -> Output {
    Command::new(program).args(args).output().unwrap()
}

#[derive(Debug, PartialEq, Eq)]
struct Signature {
    code: Option<i32>,
    signal: Option<i32>,
    stdout: Vec<u8>,
}

fn signature(output: &Output) -> Signature {
    Signature {
        code: output.status.code(),
        signal: output.status.signal(),
        stdout: output.stdout.clone(),
    }
}

fn assert_parity(args: &[&str]) {
    let expected = run(upstream(), args);
    let actual = run(pipe_wrap(), args);
    assert_eq!(signature(&actual), signature(&expected), "args={args:?}");
}

#[test]
#[ignore = "requires BWRAP_REFERENCE pointing to pinned upstream bubblewrap"]
fn command_lifecycle_parity() {
    for args in [
        &["--ro-bind", "/", "/", "--", "/bin/sh", "-c", "exit 23"][..],
        &[
            "--ro-bind",
            "/",
            "/",
            "--",
            "/bin/sh",
            "-c",
            "kill -TERM $$",
        ][..],
        &[
            "--ro-bind",
            "/",
            "/",
            "--unshare-pid",
            "--proc",
            "/proc",
            "--",
            "/bin/sh",
            "-c",
            "exit 37",
        ][..],
    ] {
        assert_parity(args);
    }
}

#[test]
#[ignore = "requires BWRAP_REFERENCE pointing to pinned upstream bubblewrap"]
fn pid1_orphan_lifecycle_parity() {
    assert_parity(&[
        "--ro-bind",
        "/",
        "/",
        "--unshare-pid",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--",
        "/bin/sh",
        "-c",
        "(sleep 0.05; printf orphan-finished) & exit 29",
    ]);
}

#[test]
#[ignore = "requires BWRAP_REFERENCE pointing to pinned upstream bubblewrap"]
fn environment_argv_and_cwd_parity() {
    assert_parity(&[
        "--ro-bind",
        "/",
        "/",
        "--clearenv",
        "--setenv",
        "PW_TEST",
        "value",
        "--argv0",
        "custom-zero",
        "--chdir",
        "/tmp",
        "--",
        "/bin/sh",
        "-c",
        "printf '%s:%s:%s' \"$0\" \"$PW_TEST\" \"$PWD\"",
    ]);
}

#[test]
#[ignore = "requires BWRAP_REFERENCE pointing to pinned upstream bubblewrap"]
fn filesystem_operation_parity() {
    for args in [
        &[
            "--ro-bind",
            "/",
            "/",
            "--tmpfs",
            "/tmp",
            "--dir",
            "/tmp/created",
            "--symlink",
            "created",
            "/tmp/link",
            "--",
            "/bin/sh",
            "-c",
            "test -d /tmp/created -a -L /tmp/link && printf ok",
        ][..],
        &[
            "--ro-bind",
            "/",
            "/",
            "--ro-bind-try",
            "/definitely/missing/pipe-wrap-source",
            "/tmp/missing",
            "--",
            "/bin/sh",
            "-c",
            "test ! -e /tmp/missing && printf skipped",
        ][..],
    ] {
        assert_parity(args);
    }
}

#[test]
#[ignore = "requires BWRAP_REFERENCE pointing to pinned upstream bubblewrap"]
fn overlay_failure_contract_parity() {
    for args in [
        &[
            "--ro-bind",
            "/",
            "/",
            "--tmp-overlay",
            "/tmp/overlay",
            "--",
            "/bin/true",
        ][..],
        &[
            "--ro-bind",
            "/",
            "/",
            "--overlay-src",
            "/tmp",
            "--ro-overlay",
            "/tmp/overlay",
            "--",
            "/bin/true",
        ][..],
        &[
            "--ro-bind",
            "/",
            "/",
            "--overlay-src",
            "/definitely/missing/pipe-wrap-lower",
            "--tmp-overlay",
            "/tmp/overlay",
            "--",
            "/bin/true",
        ][..],
        &[
            "--ro-bind",
            "/",
            "/",
            "--overlay-src",
            "/tmp",
            "--",
            "/bin/true",
        ][..],
    ] {
        assert_parity(args);
    }
}

fn run_overlay_order(program: PathBuf) -> Signature {
    let base = std::env::temp_dir().join(format!(
        "pipe-wrap-overlay-order-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let lower_one = base.join("lower one");
    let lower_two = base.join("lower two");
    std::fs::create_dir_all(&lower_one).unwrap();
    std::fs::create_dir_all(&lower_two).unwrap();
    std::fs::write(lower_one.join("value"), "one").unwrap();
    std::fs::write(lower_two.join("value"), "two").unwrap();
    let output = Command::new(program)
        .args([
            "--ro-bind",
            "/",
            "/",
            "--overlay-src",
            lower_one.to_str().unwrap(),
            "--overlay-src",
            lower_two.to_str().unwrap(),
            "--ro-overlay",
            "/tmp/overlay order",
            "--",
            "/bin/cat",
            "/tmp/overlay order/value",
        ])
        .output()
        .unwrap();
    std::fs::remove_dir_all(base).unwrap();
    signature(&output)
}

#[test]
#[ignore = "requires BWRAP_REFERENCE pointing to pinned upstream bubblewrap"]
fn overlay_layer_order_and_spaces_parity() {
    assert_eq!(
        run_overlay_order(pipe_wrap()),
        run_overlay_order(upstream())
    );
}

#[test]
#[ignore = "requires BWRAP_REFERENCE pointing to pinned upstream bubblewrap"]
fn namespace_try_success_parity() {
    for option in ["--unshare-user-try", "--unshare-cgroup-try"] {
        assert_parity(&[
            "--ro-bind",
            "/",
            "/",
            option,
            "--",
            "/bin/sh",
            "-c",
            "printf ok",
        ]);
    }
}

#[test]
#[ignore = "requires BWRAP_REFERENCE pointing to pinned upstream bubblewrap"]
fn capability_set_parity() {
    const PROBE: &str = r"sed -n '/^Cap\(Eff\|Prm\|Inh\|Amb\|Bnd\):/p' /proc/self/status";
    for cap_args in [
        &["--cap-drop", "ALL"][..],
        &["--cap-add", "CAP_CHOWN", "--cap-drop", "CAP_CHOWN"][..],
        &["--cap-drop", "ALL", "--cap-add", "CAP_CHOWN"][..],
    ] {
        let mut args = vec!["--ro-bind", "/", "/"];
        args.extend_from_slice(cap_args);
        args.extend(["--", "/bin/sh", "-c", PROBE]);
        assert_parity(&args);
    }
}

fn run_fd_leak_probe(program: PathBuf) -> Signature {
    let file = std::fs::File::open("/dev/null").unwrap();
    let fd = std::os::fd::IntoRawFd::into_raw_fd(file);
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
    }
    let output = Command::new(program)
        .args([
            "--ro-bind",
            "/",
            "/",
            "--",
            "/bin/sh",
            "-c",
            &format!("test ! -e /proc/self/fd/{fd} && printf closed"),
        ])
        .output()
        .unwrap();
    unsafe { libc::close(fd) };
    signature(&output)
}

#[test]
#[ignore = "requires BWRAP_REFERENCE pointing to pinned upstream bubblewrap"]
fn unrelated_fd_does_not_leak() {
    assert_eq!(
        run_fd_leak_probe(pipe_wrap()),
        run_fd_leak_probe(upstream())
    );
}

fn make_inheritable(fd: i32) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        assert!(flags >= 0);
        assert_eq!(libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC), 0);
    }
}

fn run_wrong_direction_fd(program: PathBuf, option: &str, dest: Option<&str>) -> Signature {
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let fd = if matches!(option, "--info-fd" | "--json-status-fd") {
        fds[0]
    } else {
        fds[1]
    };
    let unused_fd = if fd == fds[0] { fds[1] } else { fds[0] };
    unsafe {
        let flags = libc::fcntl(unused_fd, libc::F_GETFD);
        assert!(flags >= 0);
        assert_eq!(
            libc::fcntl(unused_fd, libc::F_SETFD, flags | libc::FD_CLOEXEC),
            0
        );
    }
    make_inheritable(fd);
    let fd_arg = fd.to_string();
    let mut args = vec!["--ro-bind", "/", "/", option, &fd_arg];
    if let Some(dest) = dest {
        args.push(dest);
    }
    args.extend(["--", "/bin/true"]);
    let mut child = Command::new(program)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let result = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Signature {
                code: status.code(),
                signal: status.signal(),
                stdout: Vec::new(),
            };
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let _ = child.wait();
            break Signature {
                code: None,
                signal: Some(libc::SIGKILL),
                stdout: b"timeout".to_vec(),
            };
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    unsafe {
        libc::close(fds[0]);
        libc::close(fds[1]);
    }
    result
}

fn run_exact_fd_alias(program: PathBuf) -> Signature {
    let file = std::fs::File::open("/dev/null").unwrap();
    let fd = file.into_raw_fd();
    make_inheritable(fd);
    let fd_arg = fd.to_string();
    let output = Command::new(program)
        .args([
            "--ro-bind",
            "/",
            "/",
            "--sync-fd",
            &fd_arg,
            "--block-fd",
            &fd_arg,
            "--",
            "/bin/true",
        ])
        .output()
        .unwrap();
    unsafe { libc::close(fd) };
    signature(&output)
}

#[test]
#[ignore = "requires BWRAP_REFERENCE pointing to pinned upstream bubblewrap"]
fn wrong_direction_fd_parity() {
    for (option, dest) in [
        ("--info-fd", None),
        ("--json-status-fd", None),
        ("--file", Some("/wrong-direction")),
        ("--bind-data", Some("/wrong-direction")),
        ("--ro-bind-data", Some("/wrong-direction")),
        ("--seccomp", None),
    ] {
        assert_eq!(
            run_wrong_direction_fd(pipe_wrap(), option, dest),
            run_wrong_direction_fd(upstream(), option, dest),
            "option={option}"
        );
    }
}

#[test]
#[ignore = "requires BWRAP_REFERENCE pointing to pinned upstream bubblewrap"]
fn exact_fd_alias_parity() {
    assert_eq!(
        run_exact_fd_alias(pipe_wrap()),
        run_exact_fd_alias(upstream())
    );
}

fn run_with_status_fd(program: PathBuf) -> (Signature, Vec<String>) {
    run_status_case(program, &["/bin/sh", "-c", "exit 11"])
}

fn run_status_case(program: PathBuf, command: &[&str]) -> (Signature, Vec<String>) {
    run_status_args(program, &[], command)
}

fn run_status_args(
    program: PathBuf,
    setup_args: &[&str],
    command: &[&str],
) -> (Signature, Vec<String>) {
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let (read_fd, write_fd) = (fds[0], fds[1]);
    make_inheritable(write_fd);
    let fd_arg = write_fd.to_string();
    let mut args = vec!["--ro-bind", "/", "/", "--json-status-fd", &fd_arg];
    args.extend_from_slice(setup_args);
    args.push("--");
    args.extend_from_slice(command);
    let output = Command::new(program).args(args).output().unwrap();
    unsafe { libc::close(write_fd) };
    let mut file = unsafe { std::fs::File::from_raw_fd(read_fd) };
    let mut body = String::new();
    std::io::Read::read_to_string(&mut file, &mut body).unwrap();
    let normalized = body.lines().map(normalize_status_line).collect::<Vec<_>>();
    (signature(&output), normalized)
}

fn normalize_status_line(line: &str) -> String {
    if line.contains("\"child-pid\"") {
        return "ready".to_string();
    }
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
#[ignore = "requires BWRAP_REFERENCE pointing to pinned upstream bubblewrap"]
fn json_status_contract_parity() {
    assert_eq!(
        run_with_status_fd(pipe_wrap()),
        run_with_status_fd(upstream())
    );
}

#[test]
#[ignore = "requires BWRAP_REFERENCE pointing to pinned upstream bubblewrap"]
fn json_status_exec_failure_parity() {
    assert_eq!(
        run_status_case(pipe_wrap(), &["/definitely/missing/pipe-wrap-command"]),
        run_status_case(upstream(), &["/definitely/missing/pipe-wrap-command"])
    );
}

#[test]
#[ignore = "requires BWRAP_REFERENCE pointing to pinned upstream bubblewrap"]
fn json_status_setup_failure_parity() {
    assert_eq!(
        run_status_args(
            pipe_wrap(),
            &["--bind", "/definitely/missing/pipe-wrap-source", "/missing"],
            &["/bin/true"],
        ),
        run_status_args(
            upstream(),
            &["--bind", "/definitely/missing/pipe-wrap-source", "/missing"],
            &["/bin/true"],
        )
    );
}
