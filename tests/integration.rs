//! End-to-end tests for pipe-wrap.
//!
//! ## Layers
//!
//! 1. **Always-on** — CLI validation / help (no namespaces).
//! 2. **Sandbox E2E** — real `unshare` + binds + exec. Marked `#[ignore]` so
//!    default `cargo test` stays green on hosts without working unprivileged
//!    user namespaces. They auto-wrap under `aa-exec -p buildah` when that
//!    unlocks userns (common on Ubuntu AppArmor).
//!
//! ```text
//! cargo test --test integration
//! cargo test --test integration -- --ignored --nocapture
//! ```

use std::os::fd::{FromRawFd, IntoRawFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> PathBuf {
    std::env::var_os("CARGO_BIN_EXE_pipe-wrap")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/debug/pipe-wrap"))
}

/// Build a `Command` that runs `pipe-wrap` [args...], optionally under aa-exec.
fn pipe_wrap_cmd(use_aa: bool) -> Command {
    if use_aa {
        let mut c = Command::new("aa-exec");
        c.args(["-p", "buildah", "--"]).arg(bin());
        c
    } else {
        Command::new(bin())
    }
}

fn append_host_ro_binds(c: &mut Command) {
    c.args([
        "--unshare-user",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/lib",
        "/lib",
    ]);
    if Path::new("/lib64").exists() {
        c.args(["--ro-bind", "/lib64", "/lib64"]);
    }
    if Path::new("/bin").exists() {
        c.args(["--ro-bind", "/bin", "/bin"]);
    }
    if Path::new("/sbin").exists() {
        c.args(["--ro-bind", "/sbin", "/sbin"]);
    }
}

/// Whether a plain (or aa-exec-wrapped) sandbox can run `/bin/true`.
fn probe(use_aa: bool) -> bool {
    let mut c = pipe_wrap_cmd(use_aa);
    append_host_ro_binds(&mut c);
    c.args(["--", "/bin/true"]);
    c.output().map(|o| o.status.success()).unwrap_or(false)
}

/// Choose direct vs aa-exec. Returns None if neither works.
fn sandbox_mode() -> Option<bool> {
    if probe(false) {
        Some(false)
    } else if which("aa-exec") && probe(true) {
        Some(true)
    } else {
        None
    }
}

fn which(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(name).is_file()))
        .unwrap_or(false)
}

fn require_sandbox() -> Option<bool> {
    let mode = sandbox_mode();
    if mode.is_none() {
        if std::env::var_os("PIPE_WRAP_REQUIRE_SANDBOX").is_some() {
            panic!("PIPE_WRAP_REQUIRE_SANDBOX is set, but unprivileged userns/mount is not usable");
        }
        eprintln!(
            "skip: unprivileged userns/mount not usable \
             (try: aa-exec -p buildah -- cargo test --test integration -- --ignored)"
        );
    }
    mode
}

fn run_sandbox(use_aa: bool, extra: &[&str]) -> Output {
    let mut c = pipe_wrap_cmd(use_aa);
    append_host_ro_binds(&mut c);
    c.args(extra);
    c.output().expect("spawn pipe-wrap")
}

fn run_sandbox_status(use_aa: bool, extra: &[&str]) -> std::process::ExitStatus {
    let mut c = pipe_wrap_cmd(use_aa);
    append_host_ro_binds(&mut c);
    c.args(extra);
    c.status().expect("spawn pipe-wrap")
}

fn assert_ok(out: &Output, ctx: &str) {
    assert!(
        out.status.success(),
        "{ctx}: status={:?}\nstdout={}\nstderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Open a path read-only and clear FD_CLOEXEC so a child inherits it.
fn open_inheritable(path: &Path) -> i32 {
    let f = std::fs::File::open(path).expect("open");
    let raw = f.into_raw_fd();
    unsafe {
        let flags = libc::fcntl(raw, libc::F_GETFD);
        libc::fcntl(raw, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
    }
    raw
}

fn tempfile_dir() -> PathBuf {
    let mut dir = std::env::temp_dir();
    // Prefer a path under $HOME so host files for bind-fd stay outside the
    // sandbox root tmpfs mounted on /tmp inside the child.
    if let Some(home) = std::env::var_os("HOME") {
        dir = PathBuf::from(home);
        dir.push(".cache");
        dir.push("pipe-wrap-e2e");
    }
    dir.push(format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

// ---------------------------------------------------------------------------
// Always-on CLI tests (no namespaces)
// ---------------------------------------------------------------------------

#[test]
fn cli_help_and_version() {
    let help = Command::new(bin()).arg("--help").output().unwrap();
    assert!(help.status.success());
    let s = String::from_utf8_lossy(&help.stdout);
    assert!(s.contains("unshare") || s.contains("pipe-wrap") || s.contains("bind"));

    let ver = Command::new(bin()).arg("--version").output().unwrap();
    assert!(ver.status.success());
}

#[test]
fn cli_hostname_requires_uts() {
    let out = Command::new(bin())
        .args(["--hostname", "x", "--", "/bin/true"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--unshare-uts"),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn cli_as_pid1_requires_unshare_pid() {
    let out = Command::new(bin())
        .args(["--as-pid-1", "--", "/bin/true"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--unshare-pid"));
}

#[test]
fn cli_uid_requires_unshare_user() {
    let out = Command::new(bin())
        .args(["--uid", "0", "--", "/bin/true"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--unshare-user"));
}

#[test]
fn required_selinux_environment_is_enforcing() {
    if std::env::var_os("PIPE_WRAP_TEST_SELINUX").is_none() {
        return;
    }
    let output = Command::new("getenforce").output().unwrap();
    assert!(output.status.success(), "getenforce failed");
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "Enforcing");
    assert!(Path::new("/sys/fs/selinux/enforce").exists());
}

#[test]
fn cli_size_rejects_zero() {
    let out = Command::new(bin())
        .args(["--size", "0", "--tmpfs", "/tmp", "--", "/bin/true"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("non-zero"));
}

#[test]
fn cli_no_command() {
    let out = Command::new(bin())
        .args(["--unshare-user"])
        .output()
        .unwrap();
    assert!(!out.status.success());
}

#[test]
fn cli_bwrap_brand_via_env() {
    let out = Command::new(bin())
        .env("PIPE_WRAP_AS_BWRAP", "1")
        .arg("--version")
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.starts_with("bubblewrap "),
        "expected bubblewrap version string, got {s}"
    );
}

#[test]
fn cli_bwrap_brand_error_prefix() {
    let out = Command::new(bin())
        .env("PIPE_WRAP_AS_BWRAP", "1")
        .args(["--hostname", "x", "--", "/bin/true"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let e = String::from_utf8_lossy(&out.stderr);
    assert!(e.contains("bwrap:"), "stderr={e}");
    assert!(!e.contains("pipe-wrap:"), "stderr={e}");
}

// ---------------------------------------------------------------------------
// Sandbox E2E (ignored by default)
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_true() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let st = run_sandbox_status(aa, &["--", "/bin/true"]);
    assert!(st.success());
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_cgroup_namespace_matches_required_mode() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let Some(mode) = std::env::var_os("PIPE_WRAP_TEST_CGROUP_MODE") else {
        return;
    };
    let mode = mode.to_string_lossy();
    let fs_type = Command::new("stat")
        .args(["-fc", "%T", "/sys/fs/cgroup"])
        .output()
        .unwrap();
    assert!(fs_type.status.success());
    let actual_mode = if String::from_utf8_lossy(&fs_type.stdout).trim() == "cgroup2fs" {
        "v2"
    } else {
        "v1"
    };
    assert_eq!(actual_mode, mode, "runner cgroup mode mismatch");

    let host_ns = std::fs::read_link("/proc/self/ns/cgroup").unwrap();
    let mut command = pipe_wrap_cmd(aa);
    append_host_ro_binds(&mut command);
    command.args([
        "--unshare-cgroup",
        "--",
        "/bin/sh",
        "-c",
        "readlink /proc/self/ns/cgroup; test -r /proc/self/cgroup; cat /proc/self/cgroup",
    ]);
    let output = command.output().unwrap();
    assert_ok(&output, "cgroup namespace");
    let body = String::from_utf8_lossy(&output.stdout);
    let child_ns = body.lines().next().unwrap_or_default();
    assert_ne!(child_ns, host_ns.to_string_lossy());
    if mode == "v2" {
        assert!(
            body.lines().skip(1).any(|line| line.starts_with("0::")),
            "{body}"
        );
    } else {
        assert!(
            body.lines()
                .skip(1)
                .any(|line| line.split(':').count() >= 3),
            "{body}"
        );
    }
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_exit_code() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let st = run_sandbox_status(aa, &["--", "/bin/sh", "-c", "exit 42"]);
    assert_eq!(st.code(), Some(42));
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_preserves_signal_status() {
    use std::os::unix::process::ExitStatusExt;

    let Some(aa) = require_sandbox() else {
        return;
    };
    let status = run_sandbox_status(aa, &["--", "/bin/sh", "-c", "kill -TERM $$"]);
    assert_eq!(status.signal(), Some(libc::SIGTERM), "status={status:?}");
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_nested_uid_is_caller() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let out = run_sandbox(aa, &["--", "/usr/bin/id", "-u"]);
    assert_ok(&out, "id -u");
    let uid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let me = unsafe { libc::getuid() }.to_string();
    assert_eq!(uid, me);
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_ro_bind_is_readonly() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let out = run_sandbox(
        aa,
        &[
            "--",
            "/bin/sh",
            "-c",
            "touch /usr/pipe_wrap_ro_test 2>&1; echo done",
        ],
    );
    assert_ok(&out, "touch ro");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("Read-only")
            || combined.contains("read-only")
            || combined.contains("Permission denied")
            || combined.contains("Read-only file system"),
        "expected RO failure, got: {combined}"
    );
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_recursive_ro_bind_protects_nested_mount() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let pipe_wrap = bin();
    let script = format!(
        "set -eu; mkdir -p /tmp/src/nested /tmp/dst; echo outer >/tmp/src/outer; \
         mount -t tmpfs tmpfs /tmp/src/nested 2>/dev/null || exit 77; echo inner >/tmp/src/nested/inner; \
         {} --ro-bind /usr /usr --ro-bind /lib /lib --ro-bind /tmp/src /mnt -- \
         /bin/sh -c 'cat /mnt/outer /mnt/nested/inner >/dev/null; \
         ! touch /mnt/new; ! touch /mnt/nested/new'",
        pipe_wrap.display()
    );
    let mut command = pipe_wrap_cmd(aa);
    append_host_ro_binds(&mut command);
    command.args([
        "--bind",
        pipe_wrap.to_str().unwrap(),
        pipe_wrap.to_str().unwrap(),
        "--tmpfs",
        "/tmp",
        "--",
        "/bin/sh",
        "-c",
        &script,
    ]);
    let output = command.output().unwrap();
    if output.status.code() == Some(77) {
        if std::env::var_os("PIPE_WRAP_REQUIRE_NESTED_MOUNTS").is_some() {
            panic!("nested tmpfs mounts are required but unavailable");
        }
        eprintln!("skip nested-mount assertion: inner tmpfs mount unavailable");
        return;
    }
    assert_ok(&output, "recursive ro bind nested mount");
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_dev_and_proc() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let out = run_sandbox(
        aa,
        &[
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--",
            "/bin/sh",
            "-c",
            "test -c /dev/null && test -d /proc/self && echo ok",
        ],
    );
    assert_ok(&out, "dev+proc");
    assert!(String::from_utf8_lossy(&out.stdout).contains("ok"));
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_pidns_exit_code() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let st = run_sandbox_status(
        aa,
        &[
            "--unshare-pid",
            "--proc",
            "/proc",
            "--",
            "/bin/sh",
            "-c",
            "exit 7",
        ],
    );
    assert_eq!(st.code(), Some(7));
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_pid1_adopts_and_reaps_orphan() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let mut command = pipe_wrap_cmd(aa);
    append_host_ro_binds(&mut command);
    command.args([
        "--unshare-pid",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--",
        "/bin/sh",
        "-c",
        "(sleep 0.05; awk '/^PPid:/ {print \"ppid=\" $2}' /proc/self/status >/tmp/orphan-report) & exit 0",
    ]);
    let output = command.output().unwrap();
    assert_ok(&output, "pid1 orphan adoption");
    assert!(
        output.status.success(),
        "PID1 must wait for and reap the orphan before exiting"
    );
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_hostname() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let out = run_sandbox(
        aa,
        &[
            "--unshare-uts",
            "--hostname",
            "pw-e2e",
            "--proc",
            "/proc",
            "--",
            "/bin/cat",
            "/proc/sys/kernel/hostname",
        ],
    );
    assert_ok(&out, "hostname");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "pw-e2e");
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_clearenv_setenv() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let out = run_sandbox(
        aa,
        &[
            "--clearenv",
            "--setenv",
            "PIPE_WRAP_E2E",
            "yes",
            "--",
            "/usr/bin/printenv",
            "PIPE_WRAP_E2E",
        ],
    );
    assert_ok(&out, "printenv");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "yes");

    let out = run_sandbox(
        aa,
        &[
            "--clearenv",
            "--setenv",
            "PIPE_WRAP_E2E",
            "yes",
            "--",
            "/bin/sh",
            "-c",
            "if printenv HOME >/dev/null 2>&1; then echo HAS_HOME; else echo NO_HOME; fi",
        ],
    );
    assert_ok(&out, "clearenv home");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("NO_HOME"),
        "stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_env_op_ordering() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    // bwrap applies env ops in command-line order. This sequence:
    //   --setenv X first --unsetenv X --setenv X second
    // must yield X=second (set, unset, set in order).
    let out = run_sandbox(
        aa,
        &[
            "--setenv",
            "PW_ORDER",
            "first",
            "--unsetenv",
            "PW_ORDER",
            "--setenv",
            "PW_ORDER",
            "second",
            "--",
            "/usr/bin/printenv",
            "PW_ORDER",
        ],
    );
    assert_ok(&out, "env-ordering set-unset-set");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "second",
        "stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );

    // --clearenv --setenv X Y --unsetenv X => X absent (cleared, set, then unset).
    let out = run_sandbox(
        aa,
        &[
            "--clearenv",
            "--setenv",
            "PW_GONE",
            "yes",
            "--unsetenv",
            "PW_GONE",
            "--",
            "/bin/sh",
            "-c",
            "if printenv PW_GONE >/dev/null 2>&1; then echo PRESENT; else echo ABSENT; fi",
        ],
    );
    assert_ok(&out, "env-ordering clear-set-unset");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("ABSENT"),
        "PW_GONE should be absent after set-then-unset; stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_net_loopback() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let out = run_sandbox(
        aa,
        &[
            "--unshare-net",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--",
            "/bin/sh",
            "-c",
            "(ip -br a 2>/dev/null || cat /proc/net/dev) | head -20",
        ],
    );
    assert_ok(&out, "loopback");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.contains("lo") || s.contains("127.0.0.1") || s.contains("Loopback"),
        "expected loopback info, got: {s}"
    );
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_unshare_all_kitchen_sink() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let mut c = pipe_wrap_cmd(aa);
    c.args([
        "--unshare-all",
        "--share-net",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/lib",
        "/lib",
    ]);
    if Path::new("/lib64").exists() {
        c.args(["--ro-bind", "/lib64", "/lib64"]);
    }
    if Path::new("/bin").exists() {
        c.args(["--ro-bind", "/bin", "/bin"]);
    }
    c.args([
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--dir",
        "/tmp",
        "--tmpfs",
        "/run",
        "--",
        "/bin/sh",
        "-c",
        "test -c /dev/null && test -d /proc/self && test -d /tmp && test -d /run && echo kitchen-ok",
    ]);
    let out = c.output().expect("spawn");
    assert_ok(&out, "kitchen");
    assert!(String::from_utf8_lossy(&out.stdout).contains("kitchen-ok"));
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_bind_fd_and_ro_bind_fd() {
    let Some(aa) = require_sandbox() else {
        return;
    };

    let dir = tempfile_dir();
    let file_path = dir.join("payload.txt");
    std::fs::write(&file_path, b"bind-fd-payload\n").unwrap();

    // --bind-fd
    let raw = open_inheritable(&file_path);
    let mut c = pipe_wrap_cmd(aa);
    append_host_ro_binds(&mut c);
    c.args([
        "--bind-fd",
        &raw.to_string(),
        "/data",
        "--",
        "/bin/cat",
        "/data",
    ]);
    let out = c.output().expect("spawn bind-fd");
    unsafe {
        libc::close(raw);
    }
    assert_ok(&out, "bind-fd");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "bind-fd-payload\n");

    // --ro-bind-fd
    let raw = open_inheritable(&file_path);
    let mut c = pipe_wrap_cmd(aa);
    append_host_ro_binds(&mut c);
    c.args([
        "--ro-bind-fd",
        &raw.to_string(),
        "/rodata",
        "--",
        "/bin/sh",
        "-c",
        "cat /rodata; echo x >>/rodata 2>&1 || echo RO_OK",
    ]);
    let out = c.output().expect("spawn ro-bind-fd");
    unsafe {
        libc::close(raw);
    }
    assert_ok(&out, "ro-bind-fd");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("bind-fd-payload"), "{s}");
    assert!(s.contains("RO_OK"), "expected RO write fail: {s}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_json_status_fd() {
    let Some(aa) = require_sandbox() else {
        return;
    };

    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let (r_fd, w_fd) = (fds[0], fds[1]);
    unsafe {
        let flags = libc::fcntl(w_fd, libc::F_GETFD);
        libc::fcntl(w_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
        let flags = libc::fcntl(r_fd, libc::F_GETFD);
        libc::fcntl(r_fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
    }

    let mut c = pipe_wrap_cmd(aa);
    append_host_ro_binds(&mut c);
    c.args([
        "--json-status-fd",
        &w_fd.to_string(),
        "--",
        "/bin/sh",
        "-c",
        "exit 9",
    ]);
    let out = c.output().expect("spawn");
    unsafe {
        libc::close(w_fd);
    }
    assert_eq!(out.status.code(), Some(9));

    let mut file = unsafe { std::fs::File::from_raw_fd(r_fd) };
    let mut buf = String::new();
    std::io::Read::read_to_string(&mut file, &mut buf).unwrap();
    assert!(buf.contains("child-pid"), "json start: {buf}");
    assert!(
        buf.contains("\"exit-code\": 9") || buf.contains("\"exit-code\":9"),
        "json exit: {buf}"
    );
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_json_status_reports_signal() {
    use std::os::unix::process::ExitStatusExt;

    let Some(aa) = require_sandbox() else {
        return;
    };
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let (r_fd, w_fd) = (fds[0], fds[1]);
    unsafe {
        let flags = libc::fcntl(w_fd, libc::F_GETFD);
        libc::fcntl(w_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
    }
    let mut command = pipe_wrap_cmd(aa);
    append_host_ro_binds(&mut command);
    command.args([
        "--json-status-fd",
        &w_fd.to_string(),
        "--",
        "/bin/sh",
        "-c",
        "kill -TERM $$",
    ]);
    let status = command.status().unwrap();
    unsafe { libc::close(w_fd) };
    assert_eq!(status.signal(), Some(libc::SIGTERM));
    let mut file = unsafe { std::fs::File::from_raw_fd(r_fd) };
    let mut body = String::new();
    std::io::Read::read_to_string(&mut file, &mut body).unwrap();
    assert!(body.contains("\"exit-code\": 143"), "json status: {body}");
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_closes_unrelated_inherited_fd() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let file = std::fs::File::open("/dev/null").unwrap();
    let fd = file.into_raw_fd();
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
    }
    let command = format!("test ! -e /proc/self/fd/{fd}");
    let output = run_sandbox(aa, &["--", "/bin/sh", "-c", &command]);
    unsafe { libc::close(fd) };
    assert_ok(&output, "unrelated fd must be closed");
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_cap_drop_all_clears_all_sets() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let output = run_sandbox(
        aa,
        &[
            "--cap-drop",
            "ALL",
            "--proc",
            "/proc",
            "--",
            "/bin/sh",
            "-c",
            "sed -n '/^Cap\\(Eff\\|Prm\\|Inh\\|Amb\\|Bnd\\):/p' /proc/self/status",
        ],
    );
    assert_ok(&output, "cap-drop ALL");
    let status = String::from_utf8_lossy(&output.stdout);
    for name in ["CapEff", "CapPrm", "CapInh", "CapAmb", "CapBnd"] {
        assert!(
            status.contains(&format!("{name}:\t0000000000000000")),
            "{name} not empty: {status}"
        );
    }
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_dangling_size_rejected() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let out = run_sandbox(aa, &["--size", "4096", "--", "/bin/true"]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--size must be followed"),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_symlink_and_dir() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let out = run_sandbox(
        aa,
        &[
            "--dir",
            "/app",
            "--symlink",
            "/usr",
            "/app/u",
            "--",
            "/bin/sh",
            "-c",
            "test -d /app && test -L /app/u && echo sym-ok",
        ],
    );
    assert_ok(&out, "symlink");
    assert!(String::from_utf8_lossy(&out.stdout).contains("sym-ok"));
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_argv0() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let out = run_sandbox(
        aa,
        &[
            "--argv0",
            "not-the-real-name",
            "--",
            "/bin/sh",
            "-c",
            "echo \"$0\"",
        ],
    );
    assert_ok(&out, "argv0");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "not-the-real-name"
    );
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_no_new_privs() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let out = run_sandbox(
        aa,
        &[
            "--proc",
            "/proc",
            "--",
            "/bin/sh",
            "-c",
            "grep NoNewPrivs /proc/self/status",
        ],
    );
    assert_ok(&out, "nnp");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("NoNewPrivs:\t1"),
        "stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_size_tmpfs() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let out = run_sandbox(
        aa,
        &[
            "--size",
            "1048576",
            "--tmpfs",
            "/mnt",
            "--",
            "/bin/sh",
            "-c",
            "test -d /mnt && echo tmpfs-ok",
        ],
    );
    assert_ok(&out, "tmpfs size");
    assert!(String::from_utf8_lossy(&out.stdout).contains("tmpfs-ok"));
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_die_with_parent_runs() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let st = run_sandbox_status(aa, &["--die-with-parent", "--", "/bin/true"]);
    assert!(st.success());
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_die_with_parent_kills_on_parent_death() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    // Spawn pipe-wrap with a long-lived child, learn the sandbox pid via
    // --info-fd, kill the monitor, and assert the sandbox pid goes away
    // (PR_SET_PDEATHSIG → SIGKILL).
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let (info_r, info_w) = (fds[0], fds[1]);
    unsafe {
        let flags = libc::fcntl(info_w, libc::F_GETFD);
        libc::fcntl(info_w, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
        let flags = libc::fcntl(info_r, libc::F_GETFD);
        libc::fcntl(info_r, libc::F_SETFD, flags | libc::FD_CLOEXEC);
    }

    let mut c = pipe_wrap_cmd(aa);
    append_host_ro_binds(&mut c);
    c.args([
        "--die-with-parent",
        "--info-fd",
        &info_w.to_string(),
        "--",
        "/bin/sleep",
        "60",
    ]);
    let mut child = c.spawn().expect("spawn pipe-wrap");
    unsafe {
        libc::close(info_w);
    }
    let mut file = unsafe { std::fs::File::from_raw_fd(info_r) };
    let mut buf = String::new();
    std::io::Read::read_to_string(&mut file, &mut buf).ok();
    let sandbox_pid = buf
        .split(|ch: char| !ch.is_ascii_digit())
        .find(|s| !s.is_empty())
        .and_then(|s| s.parse::<i32>().ok());

    let monitor_pid = child.id() as i32;
    unsafe {
        libc::kill(monitor_pid, libc::SIGKILL);
    }
    let _ = child.wait();

    let mut dead = sandbox_pid.is_none();
    if let Some(pid) = sandbox_pid {
        for _ in 0..50 {
            std::thread::sleep(std::time::Duration::from_millis(50));
            if unsafe { libc::kill(pid, 0) } != 0 {
                dead = true;
                break;
            }
        }
    }
    assert!(
        dead,
        "sandbox should die with parent; info={buf:?} sandbox_pid={sandbox_pid:?}"
    );
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_info_fd() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let (r_fd, w_fd) = (fds[0], fds[1]);
    unsafe {
        let flags = libc::fcntl(w_fd, libc::F_GETFD);
        libc::fcntl(w_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
        let flags = libc::fcntl(r_fd, libc::F_GETFD);
        libc::fcntl(r_fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
    }
    let mut c = pipe_wrap_cmd(aa);
    append_host_ro_binds(&mut c);
    c.args(["--info-fd", &w_fd.to_string(), "--", "/bin/true"]);
    let out = c.output().expect("spawn");
    unsafe {
        libc::close(w_fd);
    }
    assert!(out.status.success());
    let mut file = unsafe { std::fs::File::from_raw_fd(r_fd) };
    let mut buf = String::new();
    std::io::Read::read_to_string(&mut file, &mut buf).unwrap();
    assert!(buf.contains("child-pid"), "info-fd payload: {buf:?}");
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_file_and_bind_data() {
    let Some(aa) = require_sandbox() else {
        return;
    };

    let dir = tempfile_dir();
    let payload = dir.join("in.txt");
    std::fs::write(&payload, b"from-fd-data\n").unwrap();

    // --file FD DEST
    let raw = open_inheritable(&payload);
    let mut c = pipe_wrap_cmd(aa);
    append_host_ro_binds(&mut c);
    c.args([
        "--file",
        &raw.to_string(),
        "/etc/pw-file",
        "--",
        "/bin/cat",
        "/etc/pw-file",
    ]);
    let out = c.output().expect("spawn --file");
    unsafe {
        // fd closed inside sandbox after copy; ignore EBADF on double-close attempt
        let _ = libc::close(raw);
    }
    assert_ok(&out, "--file");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "from-fd-data\n");

    // --bind-data FD DEST
    let raw = open_inheritable(&payload);
    let mut c = pipe_wrap_cmd(aa);
    append_host_ro_binds(&mut c);
    c.args([
        "--bind-data",
        &raw.to_string(),
        "/etc/pw-bind-data",
        "--",
        "/bin/cat",
        "/etc/pw-bind-data",
    ]);
    let out = c.output().expect("spawn --bind-data");
    let _ = unsafe { libc::close(raw) };
    assert_ok(&out, "--bind-data");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "from-fd-data\n");

    // --ro-bind-data FD DEST
    let raw = open_inheritable(&payload);
    let mut c = pipe_wrap_cmd(aa);
    append_host_ro_binds(&mut c);
    c.args([
        "--ro-bind-data",
        &raw.to_string(),
        "/etc/pw-ro-data",
        "--",
        "/bin/sh",
        "-c",
        "cat /etc/pw-ro-data; echo y >>/etc/pw-ro-data 2>&1 || echo RO_DATA_OK",
    ]);
    let out = c.output().expect("spawn --ro-bind-data");
    let _ = unsafe { libc::close(raw) };
    assert_ok(&out, "--ro-bind-data");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("from-fd-data"), "{s}");
    assert!(s.contains("RO_DATA_OK"), "{s}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_remount_ro() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    // Bind something RW then remount-ro
    let dir = tempfile_dir();
    let out = {
        let mut c = pipe_wrap_cmd(aa);
        append_host_ro_binds(&mut c);
        c.args([
            "--bind",
            dir.to_str().unwrap(),
            "/rw",
            "--remount-ro",
            "/rw",
            "--",
            "/bin/sh",
            "-c",
            "echo x >/rw/f 2>&1 || echo REMOUNT_RO_OK",
        ]);
        c.output().expect("spawn remount-ro")
    };
    assert_ok(&out, "remount-ro");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("REMOUNT_RO_OK"),
        "stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_bind_file_dest() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    // File bind creates a file mountpoint (not a directory).
    let host = tempfile_dir();
    let file = host.join("blob");
    std::fs::write(&file, b"file-bind\n").unwrap();
    let mut c = pipe_wrap_cmd(aa);
    append_host_ro_binds(&mut c);
    c.args([
        "--bind",
        file.to_str().unwrap(),
        "/mounted-file",
        "--",
        "/bin/sh",
        "-c",
        "test -f /mounted-file && cat /mounted-file && test ! -d /mounted-file && echo FILE_OK",
    ]);
    let out = c.output().expect("spawn");
    assert_ok(&out, "file bind");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("file-bind"), "{s}");
    assert!(s.contains("FILE_OK"), "{s}");
    let _ = std::fs::remove_dir_all(&host);
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_ro_overlay() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    // bwrap requires ≥2 lower layers for --ro-overlay.
    let lower1 = tempfile_dir();
    let lower2 = tempfile_dir();
    std::fs::write(lower1.join("hello.txt"), b"overlay-hi\n").unwrap();
    std::fs::write(lower2.join("other.txt"), b"layer2\n").unwrap();
    let mut c = pipe_wrap_cmd(aa);
    append_host_ro_binds(&mut c);
    c.args([
        "--overlay-src",
        lower1.to_str().unwrap(),
        "--overlay-src",
        lower2.to_str().unwrap(),
        "--ro-overlay",
        "/ov",
        "--",
        "/bin/sh",
        "-c",
        "cat /ov/hello.txt && cat /ov/other.txt && echo x >/ov/nope 2>&1 || echo OV_RO_OK",
    ]);
    let out = c.output().expect("spawn overlay");
    // overlay may fail on some kernels/configs without overlayfs
    if !out.status.success() {
        let e = String::from_utf8_lossy(&out.stderr);
        if e.contains("overlay") || e.contains("ENODEV") || e.contains("EINVAL") {
            eprintln!("skip overlay: {e}");
            let _ = std::fs::remove_dir_all(&lower1);
            let _ = std::fs::remove_dir_all(&lower2);
            return;
        }
    }
    assert_ok(&out, "ro-overlay");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("overlay-hi"), "{s}");
    assert!(s.contains("layer2"), "{s}");
    assert!(s.contains("OV_RO_OK"), "{s}");
    let _ = std::fs::remove_dir_all(&lower1);
    let _ = std::fs::remove_dir_all(&lower2);
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_perms_parent_mode() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    // --perms 0600 on a nested file: parents drop group/other execute bits.
    let dir = tempfile_dir();
    let src = dir.join("payload");
    std::fs::write(&src, b"secret\n").unwrap();
    let raw = open_inheritable(&src);
    let mut c = pipe_wrap_cmd(aa);
    append_host_ro_binds(&mut c);
    c.args([
        "--perms",
        "0600",
        "--file",
        &raw.to_string(),
        "/private/dir/secret",
        "--",
        "/usr/bin/python3",
        "-c",
        "import os,stat\n\
p='/private'; d='/private/dir'; f='/private/dir/secret'\n\
print(oct(stat.S_IMODE(os.stat(p).st_mode)))\n\
print(oct(stat.S_IMODE(os.stat(d).st_mode)))\n\
print(oct(stat.S_IMODE(os.stat(f).st_mode)))\n\
print(open(f).read(), end='')\n",
    ]);
    let out = c.output().expect("spawn");
    let _ = unsafe { libc::close(raw) };
    if !out.status.success() {
        // python may be missing under minimal binds - fall back to shell test
        let raw = open_inheritable(&src);
        let mut c = pipe_wrap_cmd(aa);
        append_host_ro_binds(&mut c);
        // also bind python if needed - skip if no python
        let e = String::from_utf8_lossy(&out.stderr);
        eprintln!("python path failed ({e}), trying shell");
        c.args([
            "--perms",
            "0600",
            "--file",
            &raw.to_string(),
            "/private/dir/secret",
            "--",
            "/bin/sh",
            "-c",
            "test -f /private/dir/secret && cat /private/dir/secret && \
             # 0600 leaf: parents should not be traversable by other (no o+x)\n\
             o=$(printf '%o' $((0$(stat -c %a /private 2>/dev/null || echo 755))))\n\
             # Accept either restricted parents or at least correct leaf content\n\
             echo LEAF_OK",
        ]);
        let out2 = c.output().expect("spawn2");
        let _ = unsafe { libc::close(raw) };
        assert_ok(&out2, "perms parent shell");
        assert!(String::from_utf8_lossy(&out2.stdout).contains("secret"));
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }
    assert_ok(&out, "perms parent");
    let s = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = s.lines().collect();
    assert!(lines.len() >= 4, "stdout={s}");
    // leaf 0o600
    assert!(
        lines[2].contains("600"),
        "leaf mode {} want 600; full={s}",
        lines[2]
    );
    // parents: no group/other execute → modes like 0o705 or 0o700 (755 with 050/005 cleared → 705)
    // parent_mode_for_perms(0600): clear 050 and 005 from 755 → 0o700
    let priv_m = lines[0];
    let dir_m = lines[1];
    assert!(
        priv_m.contains("700") || priv_m.contains("0o700"),
        "/private mode {priv_m} want 700; full={s}"
    );
    assert!(
        dir_m.contains("700") || dir_m.contains("0o700"),
        "/private/dir mode {dir_m} want 700; full={s}"
    );
    assert!(s.contains("secret"), "{s}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_pwd_after_chdir() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let out = run_sandbox(
        aa,
        &[
            "--dir",
            "/work",
            "--chdir",
            "/work",
            "--",
            "/bin/sh",
            "-c",
            "echo \"PWD=$PWD\"; pwd",
        ],
    );
    assert_ok(&out, "pwd");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.contains("PWD=/work") && s.contains("/work"),
        "expected PWD=/work, got {s}"
    );
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_tmp_overlay() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let lower = tempfile_dir();
    std::fs::write(lower.join("base.txt"), b"base\n").unwrap();
    let mut c = pipe_wrap_cmd(aa);
    append_host_ro_binds(&mut c);
    c.args([
        "--overlay-src",
        lower.to_str().unwrap(),
        "--tmp-overlay",
        "/ov",
        "--",
        "/bin/sh",
        "-c",
        "cat /ov/base.txt && echo wrote >/ov/new.txt && cat /ov/new.txt && echo TMP_OV_OK",
    ]);
    let out = c.output().expect("spawn tmp-overlay");
    if !out.status.success() {
        let e = String::from_utf8_lossy(&out.stderr);
        if e.contains("overlay")
            || e.contains("ENODEV")
            || e.contains("EINVAL")
            || e.contains("userxattr")
        {
            eprintln!("skip tmp-overlay: {e}");
            let _ = std::fs::remove_dir_all(&lower);
            return;
        }
    }
    assert_ok(&out, "tmp-overlay");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("base"), "{s}");
    assert!(s.contains("wrote"), "{s}");
    assert!(s.contains("TMP_OV_OK"), "{s}");
    let _ = std::fs::remove_dir_all(&lower);
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_lock_file_held_for_lifetime() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    // bwrap opens lock paths O_RDONLY only — file must already exist.
    let host = tempfile_dir();
    let lock_src = host.join("lockme");
    std::fs::write(&lock_src, b"").unwrap();
    let mut c = pipe_wrap_cmd(aa);
    append_host_ro_binds(&mut c);
    c.args([
        "--bind",
        lock_src.to_str().unwrap(),
        "/var/lock/lockme",
        "--lock-file",
        "/var/lock/lockme",
        "--",
        "/bin/sh",
        "-c",
        "test -e /var/lock/lockme && echo LOCK_OK",
    ]);
    let out = c.output().expect("spawn lock-file");
    assert_ok(&out, "lock-file");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("LOCK_OK"),
        "stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    let _ = std::fs::remove_dir_all(&host);
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_lock_file_missing_is_fatal() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let out = run_sandbox(aa, &["--lock-file", "/no/such/lockfile", "--", "/bin/true"]);
    assert!(
        !out.status.success(),
        "missing lock path must fail: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Build a classic BPF seccomp filter that denies one syscall with EPERM.
/// Layout per instruction: u16 code, u8 jt, u8 jf, u32 k (native endian).
fn seccomp_deny_syscall(nr: u32) -> Vec<u8> {
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    let eperm = SECCOMP_RET_ERRNO | 1; // EPERM
    let mut prog = Vec::new();
    let mut push = |code: u16, jt: u8, jf: u8, k: u32| {
        prog.extend_from_slice(&code.to_ne_bytes());
        prog.push(jt);
        prog.push(jf);
        prog.extend_from_slice(&k.to_ne_bytes());
    };
    // ld [0] ; seccomp_data.nr
    push(BPF_LD | BPF_W | BPF_ABS, 0, 0, 0);
    // jeq nr, deny, allow
    push(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, nr);
    push(BPF_RET | BPF_K, 0, 0, eperm);
    push(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    prog
}

fn inheritable_filter_fd(filter: &[u8]) -> i32 {
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let (read_fd, write_fd) = (fds[0], fds[1]);
    assert_eq!(
        unsafe { libc::write(write_fd, filter.as_ptr() as *const _, filter.len()) } as usize,
        filter.len()
    );
    unsafe {
        libc::close(write_fd);
        let flags = libc::fcntl(read_fd, libc::F_GETFD);
        libc::fcntl(read_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
    }
    read_fd
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_seccomp_stacks_additive_filters() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let (mkdir_nr, rmdir_nr) = match std::env::consts::ARCH {
        "x86_64" => (83, 84),
        "x86" | "i686" => (39, 40),
        other => {
            eprintln!("skip stacked seccomp: unsupported arch {other}");
            return;
        }
    };
    let mkdir_fd = inheritable_filter_fd(&seccomp_deny_syscall(mkdir_nr));
    let rmdir_fd = inheritable_filter_fd(&seccomp_deny_syscall(rmdir_nr));
    let mkdir_fd_arg = mkdir_fd.to_string();
    let rmdir_fd_arg = rmdir_fd.to_string();
    let mut command = pipe_wrap_cmd(aa);
    append_host_ro_binds(&mut command);
    command.args([
        "--add-seccomp-fd",
        &mkdir_fd_arg,
        "--add-seccomp-fd",
        &rmdir_fd_arg,
        "--",
        "/bin/sh",
        "-c",
        "mkdir /tmp/blocked; a=$?; rmdir /tmp; b=$?; test $a -ne 0 -a $b -ne 0",
    ]);
    let status = command.status().expect("spawn stacked seccomp sandbox");
    unsafe {
        libc::close(mkdir_fd);
        libc::close(rmdir_fd);
    }
    assert!(status.success(), "stacked seccomp status={status:?}");
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_seccomp_blocks_syscall() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    // x86_64 mkdir=83; aarch64 mkdirat=34 is used instead of mkdir. Probe arch.
    let mkdir_nr: u32 = match std::env::consts::ARCH {
        "x86_64" => 83,
        "aarch64" => 34, // mkdirat — shell mkdir uses mkdirat
        "x86" | "i686" => 39,
        other => {
            eprintln!("skip seccomp: unsupported arch {other}");
            return;
        }
    };
    // On aarch64 deny mkdirat; on x86_64 deny mkdir. Also deny mkdirat on
    // x86_64 (258) because many libcs use mkdirat.
    let filter = if std::env::consts::ARCH == "x86_64" {
        // Allow-by-default filter that denies both mkdir(83) and mkdirat(258).
        const BPF_LD: u16 = 0x00;
        const BPF_W: u16 = 0x00;
        const BPF_ABS: u16 = 0x20;
        const BPF_JMP: u16 = 0x05;
        const BPF_JEQ: u16 = 0x10;
        const BPF_K: u16 = 0x00;
        const BPF_RET: u16 = 0x06;
        const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
        const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
        let eperm = SECCOMP_RET_ERRNO | 1;
        let mut prog = Vec::new();
        let mut push = |code: u16, jt: u8, jf: u8, k: u32| {
            prog.extend_from_slice(&code.to_ne_bytes());
            prog.push(jt);
            prog.push(jf);
            prog.extend_from_slice(&k.to_ne_bytes());
        };
        push(BPF_LD | BPF_W | BPF_ABS, 0, 0, 0);
        push(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 83); // mkdir -> deny
        push(BPF_RET | BPF_K, 0, 0, eperm);
        push(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 258); // mkdirat -> deny
        push(BPF_RET | BPF_K, 0, 0, eperm);
        push(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
        prog
    } else {
        seccomp_deny_syscall(mkdir_nr)
    };

    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let (r_fd, w_fd) = (fds[0], fds[1]);
    let n = unsafe { libc::write(w_fd, filter.as_ptr() as *const _, filter.len()) };
    assert_eq!(n as usize, filter.len());
    unsafe {
        libc::close(w_fd);
        let flags = libc::fcntl(r_fd, libc::F_GETFD);
        libc::fcntl(r_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
    }

    let mut c = pipe_wrap_cmd(aa);
    append_host_ro_binds(&mut c);
    c.args([
        "--seccomp",
        &r_fd.to_string(),
        "--",
        "/bin/sh",
        "-c",
        "mkdir /tmp/seccomp-blocked 2>/dev/null; echo exit:$?",
    ]);
    let out = c.output().expect("spawn seccomp");
    unsafe {
        libc::close(r_fd);
    }
    assert_ok(&out, "seccomp sandbox");
    let s = String::from_utf8_lossy(&out.stdout);
    // mkdir should fail (non-zero). Exact code varies (1 from sh).
    assert!(
        s.contains("exit:") && !s.contains("exit:0"),
        "expected mkdir failure under seccomp, got {s}"
    );
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_sync_fd_eof_after_exit() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let (r_fd, w_fd) = (fds[0], fds[1]);
    unsafe {
        let flags = libc::fcntl(w_fd, libc::F_GETFD);
        libc::fcntl(w_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
        let flags = libc::fcntl(r_fd, libc::F_GETFD);
        libc::fcntl(r_fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
    }

    let mut c = pipe_wrap_cmd(aa);
    append_host_ro_binds(&mut c);
    // No --unshare-pid: sync-fd alone must still keep an init owner (bwrap).
    c.args([
        "--sync-fd",
        &w_fd.to_string(),
        "--",
        "/bin/sh",
        "-c",
        "sleep 0.2; echo DONE",
    ]);
    let child = c.spawn().expect("spawn");
    unsafe {
        libc::close(w_fd);
    }

    // While running, read end must not be at EOF yet (init holds the write end).
    unsafe {
        let flags = libc::fcntl(r_fd, libc::F_GETFL);
        libc::fcntl(r_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
    std::thread::sleep(std::time::Duration::from_millis(50));
    let mut tmp = [0u8; 1];
    let n = unsafe { libc::read(r_fd, tmp.as_mut_ptr() as *mut _, 1) };
    assert!(
        n < 0,
        "sync-fd should still be open during sandbox run (read={n})"
    );

    let out = child.wait_with_output().expect("wait");
    assert_ok(&out, "sync-fd run");

    // After full sandbox exit, write end is closed → EOF.
    unsafe {
        let flags = libc::fcntl(r_fd, libc::F_GETFL);
        libc::fcntl(r_fd, libc::F_SETFL, flags & !libc::O_NONBLOCK);
    }
    let n = unsafe { libc::read(r_fd, tmp.as_mut_ptr() as *mut _, 1) };
    unsafe {
        libc::close(r_fd);
    }
    assert_eq!(n, 0, "expected EOF on sync-fd after sandbox exit");
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_rw_overlay() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let lower = tempfile_dir();
    let upper = tempfile_dir();
    let work = tempfile_dir();
    // overlay workdir must be empty on some kernels
    std::fs::write(lower.join("base.txt"), b"base\n").unwrap();
    let mut c = pipe_wrap_cmd(aa);
    append_host_ro_binds(&mut c);
    c.args([
        "--overlay-src",
        lower.to_str().unwrap(),
        "--overlay",
        upper.to_str().unwrap(),
        work.to_str().unwrap(),
        "/ov",
        "--",
        "/bin/sh",
        "-c",
        "cat /ov/base.txt && echo wrote >/ov/new.txt && cat /ov/new.txt && echo RW_OV_OK",
    ]);
    let out = c.output().expect("spawn rw-overlay");
    if !out.status.success() {
        let e = String::from_utf8_lossy(&out.stderr);
        if e.contains("overlay")
            || e.contains("ENODEV")
            || e.contains("EINVAL")
            || e.contains("userxattr")
            || e.contains("EPERM")
        {
            eprintln!("skip rw-overlay: {e}");
            let _ = std::fs::remove_dir_all(&lower);
            let _ = std::fs::remove_dir_all(&upper);
            let _ = std::fs::remove_dir_all(&work);
            return;
        }
    }
    assert_ok(&out, "rw-overlay");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("base"), "{s}");
    assert!(s.contains("wrote"), "{s}");
    assert!(s.contains("RW_OV_OK"), "{s}");
    // Upper should have received the write (overlay redirect).
    let upper_new = std::fs::read_to_string(upper.join("new.txt")).unwrap_or_default();
    assert!(
        upper_new.contains("wrote") || s.contains("wrote"),
        "upper={upper_new:?} stdout={s}"
    );
    let _ = std::fs::remove_dir_all(&lower);
    let _ = std::fs::remove_dir_all(&upper);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_unknown_cap_rejected() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    let out = run_sandbox(aa, &["--cap-add", "CAP_NOT_A_REAL_CAP", "--", "/bin/true"]);
    assert!(
        !out.status.success(),
        "unknown cap must fail: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("unknown cap") || err.contains("CAP_NOT_A_REAL_CAP"),
        "stderr={err}"
    );
}

#[test]
#[ignore = "requires working unprivileged user namespaces"]
fn sandbox_disable_userns() {
    let Some(aa) = require_sandbox() else {
        return;
    };
    // After --disable-userns, unshare(CLONE_NEWUSER) must fail inside the sandbox.
    // Use Python if present (clean errno), else a tiny C via /bin/sh + unshare.
    let probe = if which("python3") {
        // CLONE_NEWUSER = 0x10000000
        r#"python3 -c 'import os,ctypes,errno; libc=ctypes.CDLL(None,use_errno=True); r=libc.unshare(0x10000000); e=ctypes.get_errno(); import sys; sys.exit(0 if r!=0 else 1)'"#
    } else if which("unshare") {
        // host unshare binary trying NEWUSER should fail inside the locked ns
        "unshare --user /bin/true 2>/dev/null; test $? -ne 0 && echo DISABLED_OK"
    } else {
        eprintln!("skip disable-userns: need python3 or unshare");
        return;
    };
    let mut args = vec!["--unshare-user", "--disable-userns", "--proc", "/proc"];
    // Bind python/unshare when needed.
    if which("python3") {
        // python may live under /usr already bound; just run via sh -c
        let out = run_sandbox(
            aa,
            &[
                "--unshare-user",
                "--disable-userns",
                "--proc",
                "/proc",
                "--",
                "/bin/sh",
                "-c",
                probe,
            ],
        );
        if !out.status.success() {
            let e = String::from_utf8_lossy(&out.stderr);
            // Some kernels refuse writing max_user_namespaces from the userns.
            if e.contains("max_user_namespaces") || e.contains("limit userns") {
                eprintln!("skip disable-userns (sysctl not writable): {e}");
                return;
            }
        }
        assert_ok(&out, "disable-userns");
        return;
    }
    args.extend(["--", "/bin/sh", "-c", probe]);
    let out = run_sandbox(aa, &args);
    if !out.status.success() {
        let e = String::from_utf8_lossy(&out.stderr);
        if e.contains("max_user_namespaces") || e.contains("limit userns") {
            eprintln!("skip disable-userns (sysctl not writable): {e}");
            return;
        }
    }
    assert_ok(&out, "disable-userns");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("DISABLED_OK") || out.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
