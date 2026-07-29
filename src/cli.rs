#![allow(dead_code)]

//! Command-line parsing for pipe-wrap.
//!
//! Mirrors bubblewrap's operation flags. Each flag maps to an [`Op`]
//! that the sandbox runner executes, in order, before exec'ing the
//! target command.

use std::path::PathBuf;

/// A single sandbox-setup operation, executed in declaration order.
#[derive(Debug, Clone)]
pub enum Op {
    /// `--ro-bind SOURCE DEST` — read-only bind mount.
    RoBind { src: PathBuf, dest: PathBuf },
    /// `--ro-bind-try SOURCE DEST` — read-only bind, non-fatal if source missing.
    RoBindTry { src: PathBuf, dest: PathBuf },
    /// `--bind SOURCE DEST` — read-write bind mount.
    Bind { src: PathBuf, dest: PathBuf },
    /// `--bind-try SOURCE DEST` — read-write bind, non-fatal if source missing.
    BindTry { src: PathBuf, dest: PathBuf },
    /// `--dev-bind SOURCE DEST` — bind mount allowing device nodes.
    DevBind { src: PathBuf, dest: PathBuf },
    /// `--dev-bind-try SOURCE DEST` — dev bind, non-fatal if source missing.
    DevBindTry { src: PathBuf, dest: PathBuf },
    /// `--tmpfs DEST` — mount a fresh tmpfs at DEST.
    Tmpfs { dest: PathBuf, size: Option<u64> },
    /// `--proc DEST` — mount a fresh procfs at DEST.
    Proc { dest: PathBuf },
    /// `--dev DEST` — mount a fresh devtmpfs at DEST (with basic nodes).
    Dev { dest: PathBuf },
    /// `--mqueue DEST` — mount a fresh mqueue at DEST.
    Mqueue { dest: PathBuf },
    /// `--dir DEST` — create a directory inside the sandbox.
    Dir { dest: PathBuf, perms: Option<u32> },
    /// `--file FD DEST` — copy contents of FD to a file at DEST.
    File { fd: i32, dest: PathBuf },
    /// `--bind-data FD DEST` — create a file from FD data, bind-mount it at DEST.
    BindData { fd: i32, dest: PathBuf },
    /// `--ro-bind-data FD DEST` — create a file from FD data, ro bind-mount at DEST.
    RoBindData { fd: i32, dest: PathBuf },
    /// `--chmod OCTAL PATH` — change permissions of an existing path.
    Chmod { perms: u32, path: PathBuf },
    /// `--symlink SOURCE DEST` — create a symlink DEST -> SOURCE.
    Symlink { src: PathBuf, dest: PathBuf },
    /// `--setenv VAR VALUE` — set an environment variable.
    SetEnv { key: String, value: String },
    /// `--unsetenv VAR` — remove an environment variable.
    UnsetEnv { key: String },
    /// `--chdir DIR` — change working directory before exec.
    Chdir { dir: PathBuf },
    /// `--die-with-parent` — ensure the sandbox dies when the parent does.
    DieWithParent,
    /// `--unshare-all` — unshare all namespaces.
    UnshareAll,
    /// `--unshare-user` — unshare the user namespace.
    UnshareUser,
    /// `--unshare-user-try` — unshare user namespace if possible, else skip.
    UnshareUserTry,
    /// `--unshare-pid` — unshare the pid namespace.
    UnsharePid,
    /// `--unshare-net` — unshare the network namespace.
    UnshareNet,
    /// `--unshare-ipc` — unshare the ipc namespace.
    UnshareIpc,
    /// `--unshare-uts` — unshare the uts namespace.
    UnshareUts,
    /// `--unshare-cgroup` — unshare the cgroup namespace.
    UnshareCgroup,
    /// `--unshare-cgroup-try` — unshare cgroup namespace if possible, else skip.
    UnshareCgroupTry,
    /// `--share-net` — keep sharing the network namespace (default).
    ShareNet,
    /// `--new-session` — create a new terminal session (setsid).
    NewSession,
    /// `--clearenv` — clear all environment variables before exec.
    Clearenv,
    /// `--cap-drop CAP` — drop a Linux capability.
    CapDrop { cap: String },
    /// `--cap-add CAP` — add a Linux capability.
    CapAdd { cap: String },
    /// `--hostname NAME` — set the hostname in a UTS namespace.
    Hostname { name: String },
    /// `--remount-ro DEST` — remount a path read-only.
    RemountRo { dest: PathBuf },
    /// `--bind-fd FD DEST` — bind-mount the file at fd onto DEST.
    BindFd { fd: i32, dest: PathBuf },
    /// `--ro-bind-fd FD DEST` — bind-mount the file at fd onto DEST read-only.
    RoBindFd { fd: i32, dest: PathBuf },
    /// `--argv0 VALUE` — set argv[0] to VALUE before exec.
    Argv0 { value: String },
    /// `--uid UID` — run the sandboxed command as this uid.
    Uid { uid: u32 },
    /// `--gid GID` — run the sandboxed command as this gid.
    Gid { gid: u32 },
    /// `--as-pid-1` — run the command as PID 1 inside the sandbox.
    AsPid1,
    /// `--sync-fd FD` — keep this fd open for the lifetime of the sandbox.
    SyncFd { fd: i32 },
    /// `--block-fd FD` — block until a byte is read from FD before setup.
    BlockFd { fd: i32 },
    /// `--userns FD` — use an existing user namespace via setns.
    Userns { fd: i32 },
    /// `--userns2 FD` — switch into this user namespace after setup.
    Userns2 { fd: i32 },
    /// `--pidns FD` — use an existing pid namespace via setns.
    Pidns { fd: i32 },
    /// `--seccomp FD` — apply a single seccomp filter program from FD (not repeatable with --add-seccomp-fd).
    Seccomp { fd: i32 },
    /// `--add-seccomp-fd FD` — apply an additional seccomp filter (repeatable).
    AddSeccomp { fd: i32 },
    /// `--size BYTES` — size modifier for the next --tmpfs.
    Size { bytes: u64 },
    /// `--perms PERMS` — perms modifier for the next file-creating op.
    Perms { perms: u32 },
    /// `--disable-userns` — prevent the sandbox from creating further user namespaces.
    DisableUserns,
    /// `--args FD` — parse NUL-separated arguments from FD.
    Args { fd: i32 },
    /// `--level-prefix` — prefix diagnostics with syslog severity levels.
    LevelPrefix,
    /// `--overlay UPPER WORKDIR DEST` — RW overlay; requires prior --overlay-src.
    Overlay {
        upper: PathBuf,
        work: PathBuf,
        dest: PathBuf,
    },
    /// `--overlay-src SRC` — add an additional lower layer for the next overlay.
    OverlaySrc { src: PathBuf },
    /// `--tmp-overlay DEST` — mount a tmpfs-backed overlay at DEST.
    TmpOverlay { dest: PathBuf },
    /// `--ro-overlay DEST` — mount a read-only overlay at DEST.
    RoOverlay { dest: PathBuf },
    /// `--lock-file DEST` — hold a file open inside the sandbox to prevent deletion.
    LockFile { dest: PathBuf },
    /// `--info-fd FD` — write sandbox info as a JSON object (child-pid + namespace inodes).
    InfoFd { fd: i32 },
    /// `--json-status-fd FD` — write sandbox status as JSON when ready (and on exit).
    JsonStatusFd { fd: i32 },
    /// `--userns-block-fd FD` — parent blocks reading one byte (helper finished userns setup).
    UsernsBlockFd { fd: i32 },
    /// `--assert-userns-disabled` — assert that user namespace creation is already disabled.
    AssertUsernsDisabled,
    /// `--exec-label LABEL` — set the SELinux exec label (errors if SELinux is not enabled).
    ExecLabel { label: String },
    /// `--file-label LABEL` — set the SELinux file label for created files (errors if SELinux is not enabled).
    FileLabel { label: String },
    /// `--not-a-security-boundary` — soft-fail some setup steps instead of aborting.
    NotASecurityBoundary,
}

/// Fully parsed configuration ready to run.
#[derive(Debug, Clone)]
pub struct Config {
    /// Operations to perform, in order.
    pub ops: Vec<Op>,
    /// The command to exec, with its arguments.
    pub command: Vec<String>,
    /// Whether --level-prefix was given.
    pub level_prefix: bool,
    /// Whether --not-a-security-boundary was given.
    pub not_a_security_boundary: bool,
}

#[derive(Debug)]
pub enum Parsed {
    Run(Config),
    Help(String),
    Version,
}

#[derive(Debug)]
pub enum ParseError {
    Usage(String),
}

/// Program name for diagnostics (set by main from argv0 / PIPE_WRAP_AS_BWRAP).
pub fn prog_name() -> String {
    std::env::var("PIPE_WRAP_BRAND")
        .or_else(|_| std::env::var("PIPE_WRAP_AS_BWRAP").map(|_| "bwrap".into()))
        .unwrap_or_else(|_| "pipe-wrap".into())
}

fn help_text() -> String {
    let p = prog_name();
    let body = r#"General options:
  --help                     Show this help
  --version                  Show version
  --args FD                  Parse NUL-separated args from FD
  --argv0 VALUE              Set argv[0] to VALUE before running
  --level-prefix             Prefix diagnostics with severity level

Sandbox options:
  --ro-bind SOURCE DEST      Bind SOURCE to DEST read-only
  --ro-bind-try SOURCE DEST  Like --ro-bind, non-fatal if source missing
  --bind SOURCE DEST         Bind SOURCE to DEST read-write
  --bind-try SOURCE DEST     Like --bind, non-fatal if source missing
  --dev-bind SOURCE DEST     Bind SOURCE to DEST, allow devices
  --dev-bind-try SOURCE DEST Like --dev-bind, non-fatal if source missing
  --tmpfs DEST               Mount new tmpfs at DEST
  --proc DEST                Mount new procfs at DEST
  --dev DEST                 Mount new devtmpfs at DEST
  --mqueue DEST              Mount new mqueue at DEST
  --dir DEST                 Create directory DEST
  --file FD DEST             Copy FD contents to file at DEST
  --bind-data FD DEST        Create file from FD, bind-mount at DEST
  --ro-bind-data FD DEST     Create file from FD, ro bind-mount at DEST
  --symlink SOURCE DEST      Create symlink DEST -> SOURCE
  --remount-ro DEST          Remount DEST read-only
  --bind-fd FD DEST          Bind-mount open fd onto DEST
  --ro-bind-fd FD DEST       Bind-mount open fd read-only onto DEST
  --chmod OCTAL PATH         Change permissions of existing PATH
  --size BYTES               Size for the next --tmpfs
  --perms OCTAL              Permissions for the next file-creating op

Environment:
  --setenv VAR VALUE         Set an environment variable
  --unsetenv VAR             Unset an environment variable
  --clearenv                 Clear all environment variables (keeps PWD)

Execution:
  --chdir DIR                Change to DIR before exec
  --new-session              Create a new terminal session (setsid)
  --die-with-parent          Kill sandbox when parent exits
  --argv0 VALUE              Set argv[0] to VALUE
  --uid UID                  Run as this uid inside the sandbox
  --gid GID                  Run as this gid inside the sandbox
  --as-pid-1                 Run the command as PID 1

Namespaces:
  --unshare-all              Unshare all namespaces
  --unshare-user             Unshare user namespace
  --unshare-user-try         Unshare user namespace if possible
  --unshare-pid              Unshare pid namespace
  --unshare-net              Unshare network namespace
  --unshare-ipc              Unshare ipc namespace
  --unshare-uts              Unshare uts namespace
  --unshare-cgroup           Unshare cgroup namespace
  --unshare-cgroup-try       Unshare cgroup namespace if possible
  --share-net                Keep sharing network namespace
  --userns FD                Use existing user namespace from FD
  --userns2 FD               Switch into this user namespace after setup
  --pidns FD                 Use existing pid namespace from FD
  --disable-userns           Prevent sandbox from creating further user namespaces
  --assert-userns-disabled   Assert userns creation is already disabled

Synchronization & security:
  --sync-fd FD               Keep FD open for the lifetime of the sandbox
  --block-fd FD              Block until byte read from FD before setup
  --userns-block-fd FD       Parent blocks until a byte is readable (helper finished userns)
  --seccomp FD               Apply seccomp filter from FD (not with --add-seccomp-fd)
  --add-seccomp-fd FD        Apply additional seccomp filter (repeatable)
  --info-fd FD               Write sandbox info as JSON (child-pid + namespace inodes)
  --json-status-fd FD        Write sandbox status as JSON when ready (and on exit)
  --not-a-security-boundary  Soft-fail some setup steps instead of aborting

Overlays:
  --overlay UPPER WORK DEST  RW overlay (requires prior --overlay-src)
  --overlay-src SRC          Add lower layer for the next overlay
  --tmp-overlay DEST         Mount tmpfs-backed overlay at DEST
  --ro-overlay DEST          Mount read-only overlay at DEST

Files:
  --lock-file DEST           Hold file open to prevent deletion
  --exec-label LABEL         Set SELinux exec label
  --file-label LABEL         Set SELinux file label for created files

Capabilities:
  --cap-drop CAP             Drop capability CAP
  --cap-add CAP              Add capability CAP

Other:
  --hostname NAME            Set hostname (requires --unshare-uts)
"#;
    format!(
        "{p} - run a command in a sandbox (bubblewrap-compatible)\n\nusage: {p} [OPTION...] COMMAND [ARGS...]\n\n{body}"
    )
}

/// Flags that take a single path argument.
fn one_path(args: &[String], i: &mut usize, name: &str) -> Result<PathBuf, ParseError> {
    *i += 1;
    if *i >= args.len() {
        return Err(ParseError::Usage(format!("{name} requires an argument")));
    }
    Ok(PathBuf::from(&args[*i]))
}

/// Flags that take two path arguments (source, dest).
fn two_paths(args: &[String], i: &mut usize, name: &str) -> Result<(PathBuf, PathBuf), ParseError> {
    *i += 1;
    if *i + 1 >= args.len() {
        return Err(ParseError::Usage(format!("{name} requires two arguments")));
    }
    let src = PathBuf::from(&args[*i]);
    *i += 1;
    let dest = PathBuf::from(&args[*i]);
    Ok((src, dest))
}

fn one_string(args: &[String], i: &mut usize, name: &str) -> Result<String, ParseError> {
    *i += 1;
    if *i >= args.len() {
        return Err(ParseError::Usage(format!("{name} requires an argument")));
    }
    Ok(args[*i].clone())
}

fn two_strings(args: &[String], i: &mut usize, name: &str) -> Result<(String, String), ParseError> {
    *i += 1;
    if *i + 1 >= args.len() {
        return Err(ParseError::Usage(format!("{name} requires two arguments")));
    }
    let a = args[*i].clone();
    *i += 1;
    let b = args[*i].clone();
    Ok((a, b))
}

/// Parse a single integer argument (for --uid, --gid, --size, --perms, fds).
fn one_int<T: std::str::FromStr>(
    args: &[String],
    i: &mut usize,
    name: &str,
) -> Result<T, ParseError>
where
    <T as std::str::FromStr>::Err: std::fmt::Display,
{
    let s = one_string(args, i, name)?;
    s.parse::<T>()
        .map_err(|e| ParseError::Usage(format!("{name}: invalid value '{s}': {e}")))
}

/// Parse `--file DEST FD` — path then fd.
fn path_then_fd(args: &[String], i: &mut usize, name: &str) -> Result<(PathBuf, i32), ParseError> {
    *i += 1;
    if *i + 1 >= args.len() {
        return Err(ParseError::Usage(format!("{name} requires two arguments")));
    }
    let dest = PathBuf::from(&args[*i]);
    *i += 1;
    let fd: i32 = args[*i]
        .parse()
        .map_err(|_| ParseError::Usage(format!("{name}: invalid fd '{}'", args[*i])))?;
    Ok((dest, fd))
}

/// Parse `--bind-data FD DEST` — fd then path.
fn fd_then_path(args: &[String], i: &mut usize, name: &str) -> Result<(i32, PathBuf), ParseError> {
    *i += 1;
    if *i + 1 >= args.len() {
        return Err(ParseError::Usage(format!("{name} requires two arguments")));
    }
    let fd: i32 = args[*i]
        .parse()
        .map_err(|_| ParseError::Usage(format!("{name}: invalid fd '{}'", args[*i])))?;
    *i += 1;
    let dest = PathBuf::from(&args[*i]);
    Ok((fd, dest))
}

/// Parse three path arguments (upper, work, dest) for --overlay.
fn three_paths(
    args: &[String],
    i: &mut usize,
    name: &str,
) -> Result<(PathBuf, PathBuf, PathBuf), ParseError> {
    *i += 1;
    if *i + 2 >= args.len() {
        return Err(ParseError::Usage(format!(
            "{name} requires three arguments"
        )));
    }
    let a = PathBuf::from(&args[*i]);
    *i += 1;
    let b = PathBuf::from(&args[*i]);
    *i += 1;
    let c = PathBuf::from(&args[*i]);
    Ok((a, b, c))
}

/// Parse `--chmod OCTAL PATH`.
fn octal_then_path(
    args: &[String],
    i: &mut usize,
    name: &str,
) -> Result<(u32, PathBuf), ParseError> {
    *i += 1;
    if *i + 1 >= args.len() {
        return Err(ParseError::Usage(format!("{name} requires two arguments")));
    }
    let s = &args[*i];
    let perms = u32::from_str_radix(s.trim_start_matches("0o"), 8)
        .map_err(|_| ParseError::Usage(format!("{name}: invalid octal '{s}'")))?;
    *i += 1;
    let path = PathBuf::from(&args[*i]);
    Ok((perms, path))
}

/// Read NUL-separated arguments from a file descriptor.
///
/// Each argument is terminated by a NUL byte. Empty arguments are preserved,
/// and non-UTF-8 input is rejected instead of being silently discarded.
pub fn read_args_from_fd(fd: i32) -> Result<Vec<String>, ParseError> {
    // Read all data from the fd using raw libc calls so we don't take
    // ownership of the fd (which would close it on drop).
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut _, buf.len()) };
        if n < 0 {
            let e = nix::errno::Errno::last();
            if e == nix::errno::Errno::EINTR {
                continue;
            }
            return Err(ParseError::Usage("--args: read failed".to_string()));
        }
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n as usize]);
    }

    parse_args_bytes(&data)
}

fn parse_args_bytes(data: &[u8]) -> Result<Vec<String>, ParseError> {
    let mut result = Vec::new();
    let mut fields = data.split(|byte| *byte == 0).peekable();
    while let Some(field) = fields.next() {
        // A final NUL terminator produces one synthetic trailing field, not an
        // extra argument. Interior empty fields are real empty arguments.
        if field.is_empty() && fields.peek().is_none() && data.last() == Some(&0) {
            break;
        }
        let arg = std::str::from_utf8(field)
            .map_err(|_| ParseError::Usage("--args: argument is not valid UTF-8".into()))?;
        result.push(arg.to_string());
    }
    Ok(result)
}

/// Expand all `--args FD` directives in the argument list by reading
/// NUL-separated args from the given fds and splicing them in place.
///
/// Nested `--args` inside an expanded FD are expanded too (bwrap recursive
/// `parse_args_recurse`), with a depth cap against cycles.
pub fn expand_args(args: &[String]) -> Result<Vec<String>, ParseError> {
    expand_args_depth(args, 0)
}

const MAX_ARGS_DEPTH: usize = 32;

fn expand_args_depth(args: &[String], depth: usize) -> Result<Vec<String>, ParseError> {
    if depth > MAX_ARGS_DEPTH {
        return Err(ParseError::Usage(
            "--args nesting too deep (possible cycle)".into(),
        ));
    }
    let mut expanded: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--args" {
            if i + 1 >= args.len() {
                return Err(ParseError::Usage("--args requires an argument".to_string()));
            }
            let fd: i32 = args[i + 1]
                .parse()
                .map_err(|_| ParseError::Usage(format!("--args: invalid fd '{}'", args[i + 1])))?;
            let extra = read_args_from_fd(fd)?;
            // Recurse so nested --args FD inside the payload are expanded.
            let nested = expand_args_depth(&extra, depth + 1)?;
            expanded.extend(nested);
            i += 2;
        } else {
            expanded.push(args[i].clone());
            i += 1;
        }
    }
    Ok(expanded)
}

pub fn parse(args: &[String]) -> Result<Parsed, ParseError> {
    let expanded = expand_args(args)?;
    parse_with_level(&expanded, false)
}

/// Parse arguments with an inherited `level_prefix` setting (used when
/// re-parsing args from an `--args FD` source).
pub fn parse_with_level(
    args: &[String],
    level_prefix_inherited: bool,
) -> Result<Parsed, ParseError> {
    // Skip argv[0].
    let mut i = 1;
    let mut ops = Vec::new();
    let mut level_prefix = level_prefix_inherited;
    let mut not_a_security_boundary = false;
    let mut saw_seccomp = false;
    let mut saw_add_seccomp = false;

    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "--help" | "-h" => return Ok(Parsed::Help(help_text())),
            "--version" => return Ok(Parsed::Version),
            "--level-prefix" => {
                level_prefix = true;
                ops.push(Op::LevelPrefix);
            }
            "--args" => {
                let fd: i32 = one_int(args, &mut i, arg)?;
                ops.push(Op::Args { fd });
            }
            "--disable-userns" => {
                ops.push(Op::DisableUserns);
            }
            "--not-a-security-boundary" => {
                not_a_security_boundary = true;
                ops.push(Op::NotASecurityBoundary);
            }
            "--ro-bind" => {
                let (src, dest) = two_paths(args, &mut i, arg)?;
                ops.push(Op::RoBind { src, dest });
            }
            "--ro-bind-try" => {
                let (src, dest) = two_paths(args, &mut i, arg)?;
                ops.push(Op::RoBindTry { src, dest });
            }
            "--bind" => {
                let (src, dest) = two_paths(args, &mut i, arg)?;
                ops.push(Op::Bind { src, dest });
            }
            "--bind-try" => {
                let (src, dest) = two_paths(args, &mut i, arg)?;
                ops.push(Op::BindTry { src, dest });
            }
            "--dev-bind" => {
                let (src, dest) = two_paths(args, &mut i, arg)?;
                ops.push(Op::DevBind { src, dest });
            }
            "--dev-bind-try" => {
                let (src, dest) = two_paths(args, &mut i, arg)?;
                ops.push(Op::DevBindTry { src, dest });
            }
            "--tmpfs" => {
                let dest = one_path(args, &mut i, arg)?;
                ops.push(Op::Tmpfs { dest, size: None });
            }
            "--proc" => {
                let dest = one_path(args, &mut i, arg)?;
                ops.push(Op::Proc { dest });
            }
            "--dev" => {
                let dest = one_path(args, &mut i, arg)?;
                ops.push(Op::Dev { dest });
            }
            "--mqueue" => {
                let dest = one_path(args, &mut i, arg)?;
                ops.push(Op::Mqueue { dest });
            }
            "--dir" => {
                let dest = one_path(args, &mut i, arg)?;
                ops.push(Op::Dir { dest, perms: None });
            }
            "--file" => {
                // bwrap: --file FD DEST
                let (fd, dest) = fd_then_path(args, &mut i, arg)?;
                ops.push(Op::File { fd, dest });
            }
            "--bind-data" => {
                let (fd, dest) = fd_then_path(args, &mut i, arg)?;
                ops.push(Op::BindData { fd, dest });
            }
            "--ro-bind-data" => {
                let (fd, dest) = fd_then_path(args, &mut i, arg)?;
                ops.push(Op::RoBindData { fd, dest });
            }
            "--symlink" => {
                let (src, dest) = two_paths(args, &mut i, arg)?;
                ops.push(Op::Symlink { src, dest });
            }
            "--remount-ro" => {
                let dest = one_path(args, &mut i, arg)?;
                ops.push(Op::RemountRo { dest });
            }
            "--bind-fd" => {
                let (fd, dest) = fd_then_path(args, &mut i, arg)?;
                ops.push(Op::BindFd { fd, dest });
            }
            "--ro-bind-fd" => {
                let (fd, dest) = fd_then_path(args, &mut i, arg)?;
                ops.push(Op::RoBindFd { fd, dest });
            }
            "--chmod" => {
                let (perms, path) = octal_then_path(args, &mut i, arg)?;
                ops.push(Op::Chmod { perms, path });
            }
            "--size" => {
                let bytes: u64 = one_int(args, &mut i, arg)?;
                if bytes == 0 {
                    return Err(ParseError::Usage(
                        "--size takes a non-zero number of bytes".into(),
                    ));
                }
                // Match bwrap MAX_TMPFS_BYTES (half the address space).
                if bytes > (u64::MAX / 2) {
                    return Err(ParseError::Usage(format!(
                        "--size (for tmpfs) is limited to {} bytes",
                        u64::MAX / 2
                    )));
                }
                ops.push(Op::Size { bytes });
            }
            "--perms" => {
                let s = one_string(args, &mut i, arg)?;
                let perms = u32::from_str_radix(s.trim_start_matches("0o"), 8)
                    .map_err(|_| ParseError::Usage(format!("--perms: invalid octal '{s}'")))?;
                ops.push(Op::Perms { perms });
            }
            "--setenv" => {
                let (key, value) = two_strings(args, &mut i, arg)?;
                ops.push(Op::SetEnv { key, value });
            }
            "--unsetenv" => {
                let key = one_string(args, &mut i, arg)?;
                ops.push(Op::UnsetEnv { key });
            }
            "--clearenv" => ops.push(Op::Clearenv),
            "--chdir" => {
                let dir = one_path(args, &mut i, arg)?;
                ops.push(Op::Chdir { dir });
            }
            "--new-session" => ops.push(Op::NewSession),
            "--die-with-parent" => ops.push(Op::DieWithParent),
            "--unshare-all" => ops.push(Op::UnshareAll),
            "--unshare-user" => ops.push(Op::UnshareUser),
            "--unshare-user-try" => ops.push(Op::UnshareUserTry),
            "--unshare-pid" => ops.push(Op::UnsharePid),
            "--unshare-net" => ops.push(Op::UnshareNet),
            "--unshare-ipc" => ops.push(Op::UnshareIpc),
            "--unshare-uts" => ops.push(Op::UnshareUts),
            "--unshare-cgroup" => ops.push(Op::UnshareCgroup),
            "--unshare-cgroup-try" => ops.push(Op::UnshareCgroupTry),
            "--share-net" => ops.push(Op::ShareNet),
            "--cap-drop" => {
                let cap = one_string(args, &mut i, arg)?;
                ops.push(Op::CapDrop { cap });
            }
            "--cap-add" => {
                let cap = one_string(args, &mut i, arg)?;
                ops.push(Op::CapAdd { cap });
            }
            "--hostname" => {
                let name = one_string(args, &mut i, arg)?;
                ops.push(Op::Hostname { name });
            }
            "--argv0" => {
                let value = one_string(args, &mut i, arg)?;
                ops.push(Op::Argv0 { value });
            }
            "--uid" => {
                let uid: u32 = one_int(args, &mut i, arg)?;
                ops.push(Op::Uid { uid });
            }
            "--gid" => {
                let gid: u32 = one_int(args, &mut i, arg)?;
                ops.push(Op::Gid { gid });
            }
            "--as-pid-1" => ops.push(Op::AsPid1),
            "--sync-fd" => {
                let fd: i32 = one_int(args, &mut i, arg)?;
                ops.push(Op::SyncFd { fd });
            }
            "--block-fd" => {
                let fd: i32 = one_int(args, &mut i, arg)?;
                ops.push(Op::BlockFd { fd });
            }
            "--userns" => {
                let fd: i32 = one_int(args, &mut i, arg)?;
                ops.push(Op::Userns { fd });
            }
            "--userns2" => {
                let fd: i32 = one_int(args, &mut i, arg)?;
                ops.push(Op::Userns2 { fd });
            }
            "--pidns" => {
                let fd: i32 = one_int(args, &mut i, arg)?;
                ops.push(Op::Pidns { fd });
            }
            "--seccomp" => {
                if saw_add_seccomp {
                    return Err(ParseError::Usage(
                        "--seccomp cannot be combined with --add-seccomp-fd".into(),
                    ));
                }
                // bwrap: --seccomp is not repeatable; last occurrence wins.
                if saw_seccomp {
                    warn_only_last(level_prefix, "--seccomp");
                }
                saw_seccomp = true;
                let fd: i32 = one_int(args, &mut i, arg)?;
                ops.retain(|o| !matches!(o, Op::Seccomp { .. }));
                ops.push(Op::Seccomp { fd });
            }
            "--add-seccomp-fd" => {
                if saw_seccomp {
                    return Err(ParseError::Usage(
                        "--add-seccomp-fd cannot be combined with --seccomp".into(),
                    ));
                }
                saw_add_seccomp = true;
                let fd: i32 = one_int(args, &mut i, arg)?;
                ops.push(Op::AddSeccomp { fd });
            }
            "--overlay" => {
                // bwrap: --overlay UPPER WORKDIR DEST (requires prior --overlay-src)
                let (upper, work, dest) = three_paths(args, &mut i, arg)?;
                ops.push(Op::Overlay { upper, work, dest });
            }
            "--overlay-src" => {
                let src = one_path(args, &mut i, arg)?;
                ops.push(Op::OverlaySrc { src });
            }
            "--tmp-overlay" => {
                let dest = one_path(args, &mut i, arg)?;
                ops.push(Op::TmpOverlay { dest });
            }
            "--ro-overlay" => {
                let dest = one_path(args, &mut i, arg)?;
                ops.push(Op::RoOverlay { dest });
            }
            "--lock-file" => {
                let dest = one_path(args, &mut i, arg)?;
                ops.push(Op::LockFile { dest });
            }
            "--info-fd" => {
                let fd: i32 = one_int(args, &mut i, arg)?;
                ops.push(Op::InfoFd { fd });
            }
            "--json-status-fd" => {
                let fd: i32 = one_int(args, &mut i, arg)?;
                ops.push(Op::JsonStatusFd { fd });
            }
            "--userns-block-fd" => {
                let fd: i32 = one_int(args, &mut i, arg)?;
                ops.push(Op::UsernsBlockFd { fd });
            }
            "--assert-userns-disabled" => ops.push(Op::AssertUsernsDisabled),
            "--exec-label" => {
                let label = one_string(args, &mut i, arg)?;
                ops.push(Op::ExecLabel { label });
            }
            "--file-label" => {
                let label = one_string(args, &mut i, arg)?;
                ops.push(Op::FileLabel { label });
            }
            // End of options: the rest is the command.
            "--" => {
                i += 1;
                break;
            }
            other if other.starts_with("--") => {
                return Err(ParseError::Usage(format!("unknown option '{other}'")));
            }
            _ => break, // First non-option arg begins the command.
        }
        i += 1;
    }

    let command: Vec<String> = args[i..].to_vec();
    if command.is_empty() {
        return Err(ParseError::Usage("no command specified".to_string()));
    }

    // Cross-option validation matching bubblewrap's post-parse checks.
    validate_option_combos(&ops, level_prefix)?;

    Ok(Parsed::Run(Config {
        ops,
        command,
        level_prefix,
        not_a_security_boundary,
    }))
}

/// Warn when an option that only keeps its last value is repeated (bwrap
/// `warn_only_last_option`). Printed to stderr; parsing continues.
fn warn_only_last(level_prefix: bool, name: &str) {
    if level_prefix {
        eprintln!(
            "<4>{}: Only the last {name} option will take effect",
            prog_name()
        );
    } else {
        eprintln!(
            "{}: Only the last {name} option will take effect",
            prog_name()
        );
    }
}

/// Enforce bwrap-compatible option combinations and emit last-wins warnings.
fn validate_option_combos(ops: &[Op], level_prefix: bool) -> Result<(), ParseError> {
    let mut unshare_user = false;
    let mut unshare_user_try = false;
    let mut unshare_pid = false;
    let mut unshare_uts = false;
    let mut unshare_all = false;
    let mut has_userns = false;
    let mut has_hostname = false;
    let mut has_as_pid_1 = false;
    let mut has_uid = false;
    let mut has_gid = false;
    let mut has_share_net = false;
    let mut has_lock_file = false;
    let mut has_disable_userns = false;
    let mut has_userns_block_fd = false;

    // Last-wins counters.
    let mut n_chdir = 0usize;
    let mut n_hostname = 0usize;
    let mut n_uid = 0usize;
    let mut n_gid = 0usize;
    let mut n_sync_fd = 0usize;
    let mut n_block_fd = 0usize;
    let mut n_userns_block_fd = 0usize;
    let mut n_info_fd = 0usize;
    let mut n_json_status_fd = 0usize;
    let mut n_userns = 0usize;
    let mut n_userns2 = 0usize;
    let mut n_pidns = 0usize;
    let mut n_exec_label = 0usize;
    let mut n_file_label = 0usize;
    let mut n_argv0 = 0usize;
    let mut n_seccomp = 0usize;

    for op in ops {
        match op {
            Op::UnshareAll => {
                unshare_all = true;
                unshare_user = true;
                unshare_user_try = true;
                unshare_pid = true;
                unshare_uts = true;
            }
            Op::UnshareUser => unshare_user = true,
            Op::UnshareUserTry => {
                unshare_user = true;
                unshare_user_try = true;
            }
            Op::UnsharePid => unshare_pid = true,
            Op::UnshareUts => unshare_uts = true,
            Op::Userns { .. } => {
                has_userns = true;
                n_userns += 1;
            }
            Op::Userns2 { .. } => n_userns2 += 1,
            Op::Pidns { .. } => n_pidns += 1,
            Op::Hostname { .. } => {
                has_hostname = true;
                n_hostname += 1;
            }
            Op::AsPid1 => has_as_pid_1 = true,
            Op::Uid { .. } => {
                has_uid = true;
                n_uid += 1;
            }
            Op::Gid { .. } => {
                has_gid = true;
                n_gid += 1;
            }
            Op::Chdir { .. } => n_chdir += 1,
            Op::SyncFd { .. } => n_sync_fd += 1,
            Op::BlockFd { .. } => n_block_fd += 1,
            Op::UsernsBlockFd { .. } => {
                has_userns_block_fd = true;
                n_userns_block_fd += 1;
            }
            Op::DisableUserns => has_disable_userns = true,
            Op::InfoFd { .. } => n_info_fd += 1,
            Op::JsonStatusFd { .. } => n_json_status_fd += 1,
            Op::ExecLabel { .. } => n_exec_label += 1,
            Op::FileLabel { .. } => n_file_label += 1,
            Op::Argv0 { .. } => n_argv0 += 1,
            Op::Seccomp { .. } => n_seccomp += 1,
            Op::ShareNet => has_share_net = true,
            Op::LockFile { .. } => has_lock_file = true,
            _ => {}
        }
    }

    let _ = unshare_user_try;

    if has_hostname && !unshare_uts {
        return Err(ParseError::Usage(
            "Specifying --hostname requires --unshare-uts".into(),
        ));
    }
    if has_as_pid_1 && !unshare_pid {
        return Err(ParseError::Usage(
            "Specifying --as-pid-1 requires --unshare-pid".into(),
        ));
    }
    if has_as_pid_1 && has_lock_file {
        return Err(ParseError::Usage(
            "Specifying --as-pid-1 and --lock-file is not permitted".into(),
        ));
    }
    if has_share_net && !unshare_all {
        // bwrap: --share-net can only combine with --unshare-all
        return Err(ParseError::Usage(
            "--share-net is only valid with --unshare-all".into(),
        ));
    }
    if has_uid && !unshare_user && !has_userns {
        return Err(ParseError::Usage(
            "Specifying --uid requires --unshare-user or --userns".into(),
        ));
    }
    if has_gid && !unshare_user && !has_userns {
        return Err(ParseError::Usage(
            "Specifying --gid requires --unshare-user or --userns".into(),
        ));
    }
    // bwrap: --userns cannot combine with --unshare-user / --unshare-user-try
    if has_userns && unshare_user {
        return Err(ParseError::Usage(
            "--userns cannot be combined with --unshare-user or --unshare-user-try".into(),
        ));
    }
    // bwrap: --disable-userns requires --unshare-user
    if has_disable_userns && !unshare_user {
        return Err(ParseError::Usage(
            "--disable-userns requires --unshare-user".into(),
        ));
    }
    if has_disable_userns && has_userns_block_fd {
        return Err(ParseError::Usage(
            "--disable-userns is not compatible with --userns-block-fd".into(),
        ));
    }

    let warn = |n: usize, name: &str| {
        if n > 1 {
            warn_only_last(level_prefix, name);
        }
    };
    warn(n_chdir, "--chdir");
    warn(n_hostname, "--hostname");
    warn(n_uid, "--uid");
    warn(n_gid, "--gid");
    warn(n_sync_fd, "--sync-fd");
    warn(n_block_fd, "--block-fd");
    warn(n_userns_block_fd, "--userns-block-fd");
    warn(n_info_fd, "--info-fd");
    warn(n_json_status_fd, "--json-status-fd");
    warn(n_userns, "--userns");
    warn(n_userns2, "--userns2");
    warn(n_pidns, "--pidns");
    warn(n_exec_label, "--exec-label");
    warn(n_file_label, "--file-label");
    warn(n_argv0, "--argv0");
    warn(n_seccomp, "--seccomp");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(parts: &[&str]) -> Vec<String> {
        // Always append a dummy command so parsing succeeds.
        std::iter::once("pipe-wrap")
            .chain(parts.iter().copied())
            .chain(std::iter::once("--"))
            .chain(std::iter::once("/bin/true"))
            .map(String::from)
            .collect()
    }

    fn ops_of(parsed: Parsed) -> Vec<Op> {
        match parsed {
            Parsed::Run(c) => c.ops,
            _ => panic!("expected Run, got help/version"),
        }
    }

    #[test]
    fn parses_ro_bind() {
        let p = parse(&args(&["--ro-bind", "/host", "/sandbox"])).unwrap();
        let o = ops_of(p);
        assert!(matches!(o[0], Op::RoBind { .. }));
    }

    #[test]
    fn parses_bind_try() {
        let p = parse(&args(&["--bind-try", "/maybe", "/dest"])).unwrap();
        assert!(matches!(ops_of(p)[0], Op::BindTry { .. }));
    }

    #[test]
    fn parses_dev_bind_try() {
        let p = parse(&args(&["--dev-bind-try", "/dev", "/dev"])).unwrap();
        assert!(matches!(ops_of(p)[0], Op::DevBindTry { .. }));
    }

    #[test]
    fn parses_size_and_tmpfs() {
        let p = parse(&args(&["--size", "1048576", "--tmpfs", "/tmp"])).unwrap();
        let o = ops_of(p);
        assert!(matches!(o[0], Op::Size { bytes: 1048576 }));
        match &o[1] {
            Op::Tmpfs { dest, size } => {
                assert_eq!(dest, &PathBuf::from("/tmp"));
                assert_eq!(*size, None);
            }
            _ => panic!("expected Tmpfs"),
        }
    }

    #[test]
    fn size_rejects_zero() {
        let err = parse(&args(&["--size", "0", "--tmpfs", "/tmp", "/bin/true"])).unwrap_err();
        let ParseError::Usage(msg) = err;
        assert!(msg.contains("non-zero"), "{msg}");
    }

    #[test]
    fn size_rejects_too_large() {
        let huge = u64::MAX.to_string();
        let err = parse(&args(&["--size", &huge, "--tmpfs", "/tmp", "/bin/true"])).unwrap_err();
        let ParseError::Usage(msg) = err;
        assert!(msg.contains("limited"), "{msg}");
    }

    #[test]
    fn share_net_requires_unshare_all() {
        let err = parse(&args(&["--share-net"])).unwrap_err();
        let ParseError::Usage(msg) = err;
        assert!(msg.contains("--unshare-all"), "{msg}");
    }

    #[test]
    fn share_net_with_unshare_all_ok() {
        assert!(parse(&args(&["--unshare-all", "--share-net"])).is_ok());
    }

    #[test]
    fn as_pid1_with_lock_file_rejected() {
        let err = parse(&args(&[
            "--unshare-pid",
            "--as-pid-1",
            "--lock-file",
            "/tmp/x",
        ]))
        .unwrap_err();
        let ParseError::Usage(msg) = err;
        assert!(msg.contains("--lock-file"), "{msg}");
    }

    #[test]
    fn parses_perms_and_dir() {
        let p = parse(&args(&["--perms", "0o755", "--dir", "/work"])).unwrap();
        let o = ops_of(p);
        assert!(matches!(o[0], Op::Perms { perms: 0o755 }));
        // At parse time, Dir has perms=None; the modifier is applied later
        // during apply_ops.
        assert!(matches!(&o[1], Op::Dir { dest, perms: None } if dest == &PathBuf::from("/work")));
    }

    #[test]
    fn parses_file() {
        // bwrap: --file FD DEST
        let p = parse(&args(&["--file", "3", "/dest"])).unwrap();
        assert!(
            matches!(&ops_of(p)[0], Op::File { fd: 3, dest } if dest == &PathBuf::from("/dest"))
        );
    }

    #[test]
    fn parses_bind_data() {
        let p = parse(&args(&["--bind-data", "3", "/dest"])).unwrap();
        assert!(
            matches!(&ops_of(p)[0], Op::BindData { fd: 3, dest } if dest == &PathBuf::from("/dest"))
        );
    }

    #[test]
    fn parses_ro_bind_data() {
        let p = parse(&args(&["--ro-bind-data", "5", "/dest"])).unwrap();
        assert!(
            matches!(&ops_of(p)[0], Op::RoBindData { fd: 5, dest } if dest == &PathBuf::from("/dest"))
        );
    }

    #[test]
    fn parses_mqueue() {
        let p = parse(&args(&["--mqueue", "/dev/mqueue"])).unwrap();
        assert!(
            matches!(&ops_of(p)[0], Op::Mqueue { dest } if dest == &PathBuf::from("/dev/mqueue"))
        );
    }

    #[test]
    fn parses_argv0() {
        let p = parse(&args(&["--argv0", "myname"])).unwrap();
        assert!(matches!(&ops_of(p)[0], Op::Argv0 { value } if value == "myname"));
    }

    #[test]
    fn parses_uid_gid() {
        let p = parse(&args(&["--unshare-user", "--uid", "1000", "--gid", "1000"])).unwrap();
        let o = ops_of(p);
        assert!(matches!(o[1], Op::Uid { uid: 1000 }));
        assert!(matches!(o[2], Op::Gid { gid: 1000 }));
    }

    #[test]
    fn parses_as_pid_1() {
        let p = parse(&args(&["--unshare-pid", "--as-pid-1"])).unwrap();
        let o = ops_of(p);
        assert!(matches!(o[0], Op::UnsharePid));
        assert!(matches!(o[1], Op::AsPid1));
    }

    #[test]
    fn parses_sync_fd() {
        let p = parse(&args(&["--sync-fd", "5"])).unwrap();
        assert!(matches!(ops_of(p)[0], Op::SyncFd { fd: 5 }));
    }

    #[test]
    fn parses_block_fd() {
        let p = parse(&args(&["--block-fd", "4"])).unwrap();
        assert!(matches!(ops_of(p)[0], Op::BlockFd { fd: 4 }));
    }

    #[test]
    fn parses_userns_and_pidns() {
        let p = parse(&args(&["--userns", "3", "--pidns", "4", "--userns2", "5"])).unwrap();
        let o = ops_of(p);
        assert!(matches!(o[0], Op::Userns { fd: 3 }));
        assert!(matches!(o[1], Op::Pidns { fd: 4 }));
        assert!(matches!(o[2], Op::Userns2 { fd: 5 }));
    }

    #[test]
    fn rejects_userns_with_unshare_user() {
        let err = parse(&args(&["--unshare-user", "--userns", "3"])).unwrap_err();
        let ParseError::Usage(msg) = err;
        assert!(msg.contains("--userns cannot be combined"), "{msg}");
    }

    #[test]
    fn rejects_userns_with_unshare_all() {
        let err = parse(&args(&["--unshare-all", "--userns", "3"])).unwrap_err();
        let ParseError::Usage(msg) = err;
        assert!(msg.contains("--userns cannot be combined"), "{msg}");
    }

    #[test]
    fn disable_userns_requires_unshare_user() {
        let err = parse(&args(&["--disable-userns"])).unwrap_err();
        let ParseError::Usage(msg) = err;
        assert!(
            msg.contains("--disable-userns requires --unshare-user"),
            "{msg}"
        );
    }

    #[test]
    fn disable_userns_with_unshare_user_ok() {
        assert!(parse(&args(&["--unshare-user", "--disable-userns"])).is_ok());
    }

    #[test]
    fn disable_userns_incompatible_with_userns_block_fd() {
        let err = parse(&args(&[
            "--unshare-user",
            "--disable-userns",
            "--userns-block-fd",
            "3",
        ]))
        .unwrap_err();
        let ParseError::Usage(msg) = err;
        assert!(msg.contains("--userns-block-fd"), "{msg}");
    }

    #[test]
    fn parses_seccomp() {
        let p = parse(&args(&["--seccomp", "7"])).unwrap();
        assert!(matches!(ops_of(p)[0], Op::Seccomp { fd: 7 }));
    }

    #[test]
    fn parses_unshare_user_try() {
        let p = parse(&args(&["--unshare-user-try"])).unwrap();
        assert!(matches!(ops_of(p)[0], Op::UnshareUserTry));
    }

    #[test]
    fn parses_unshare_cgroup_try() {
        let p = parse(&args(&["--unshare-cgroup-try"])).unwrap();
        assert!(matches!(ops_of(p)[0], Op::UnshareCgroupTry));
    }

    #[test]
    fn parses_unshare_all() {
        let p = parse(&args(&["--unshare-all"])).unwrap();
        assert!(matches!(ops_of(p)[0], Op::UnshareAll));
    }

    #[test]
    fn parses_command_after_double_dash() {
        let p = parse(&args(&["--", "/bin/echo", "hi"])).unwrap();
        match p {
            Parsed::Run(c) => {
                // The helper appends "-- /bin/true", so the first "--" ends
                // options and the rest is the command.
                assert_eq!(c.command[0], "/bin/echo");
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parses_command_without_double_dash() {
        let a: Vec<String> = std::iter::once("pipe-wrap")
            .chain(["/bin/echo", "hi"].iter().copied())
            .map(String::from)
            .collect();
        let p = parse(&a).unwrap();
        match p {
            Parsed::Run(c) => {
                assert_eq!(c.command, vec!["/bin/echo", "hi"]);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn rejects_no_command() {
        let a: Vec<String> = std::iter::once("pipe-wrap").map(String::from).collect();
        assert!(matches!(parse(&a), Err(ParseError::Usage(_))));
    }

    #[test]
    fn rejects_unknown_option() {
        assert!(matches!(
            parse(&args(&["--bogus", "echo"])),
            Err(ParseError::Usage(_))
        ));
    }

    #[test]
    fn rejects_missing_arg() {
        let a: Vec<String> = std::iter::once("pipe-wrap")
            .chain(["--ro-bind", "/usr"].iter().copied())
            .map(String::from)
            .collect();
        assert!(matches!(parse(&a), Err(ParseError::Usage(_))));
    }

    #[test]
    fn help_returns_help() {
        assert!(matches!(parse(&args(&["--help"])), Ok(Parsed::Help(_))));
    }

    #[test]
    fn version_returns_version() {
        assert!(matches!(parse(&args(&["--version"])), Ok(Parsed::Version)));
    }

    #[test]
    fn parses_setenv_unsetenv_clearenv() {
        let p = parse(&args(&[
            "--clearenv",
            "--setenv",
            "PATH",
            "/bin",
            "--unsetenv",
            "HOME",
        ]))
        .unwrap();
        let o = ops_of(p);
        assert!(matches!(o[0], Op::Clearenv));
        assert!(matches!(&o[1], Op::SetEnv { key, value } if key == "PATH" && value == "/bin"));
        assert!(matches!(&o[2], Op::UnsetEnv { key } if key == "HOME"));
    }

    #[test]
    fn parses_hostname_and_chdir() {
        let p = parse(&args(&[
            "--unshare-uts",
            "--hostname",
            "sandbox",
            "--chdir",
            "/work",
        ]))
        .unwrap();
        let o = ops_of(p);
        assert!(matches!(o[0], Op::UnshareUts));
        assert!(matches!(&o[1], Op::Hostname { name } if name == "sandbox"));
        assert!(matches!(&o[2], Op::Chdir { dir } if dir == &PathBuf::from("/work")));
    }

    #[test]
    fn hostname_requires_unshare_uts() {
        let err = parse(&args(&["--hostname", "x", "/bin/true"])).unwrap_err();
        let ParseError::Usage(msg) = err;
        assert!(msg.contains("--unshare-uts"), "{msg}");
    }

    #[test]
    fn hostname_with_unshare_uts_ok() {
        let p = parse(&args(&["--unshare-uts", "--hostname", "x"])).unwrap();
        let o = ops_of(p);
        assert!(o.iter().any(|op| matches!(op, Op::Hostname { .. })));
        assert!(o.iter().any(|op| matches!(op, Op::UnshareUts)));
    }

    #[test]
    fn as_pid1_requires_unshare_pid() {
        let err = parse(&args(&["--as-pid-1"])).unwrap_err();
        let ParseError::Usage(msg) = err;
        assert!(msg.contains("--unshare-pid"), "{msg}");
    }

    #[test]
    fn uid_requires_unshare_user() {
        let err = parse(&args(&["--uid", "0"])).unwrap_err();
        let ParseError::Usage(msg) = err;
        assert!(msg.contains("--unshare-user"), "{msg}");
    }

    #[test]
    fn uid_with_unshare_user_ok() {
        assert!(parse(&args(&["--unshare-user", "--uid", "0"])).is_ok());
    }

    #[test]
    fn parses_die_with_parent_and_new_session() {
        let p = parse(&args(&["--die-with-parent", "--new-session"])).unwrap();
        let o = ops_of(p);
        assert!(matches!(o[0], Op::DieWithParent));
        assert!(matches!(o[1], Op::NewSession));
    }

    #[test]
    fn parses_cap_drop_and_add() {
        let p = parse(&args(&[
            "--cap-drop",
            "CAP_NET_ADMIN",
            "--cap-add",
            "CAP_SYS_ADMIN",
        ]))
        .unwrap();
        let o = ops_of(p);
        assert!(matches!(&o[0], Op::CapDrop { cap } if cap == "CAP_NET_ADMIN"));
        assert!(matches!(&o[1], Op::CapAdd { cap } if cap == "CAP_SYS_ADMIN"));
    }

    #[test]
    fn parses_symlink_and_remount_ro() {
        let p = parse(&args(&[
            "--symlink",
            "/proc/self/fd",
            "/dev/fd",
            "--remount-ro",
            "/usr",
        ]))
        .unwrap();
        let o = ops_of(p);
        assert!(
            matches!(&o[0], Op::Symlink { src, dest } if src == &PathBuf::from("/proc/self/fd") && dest == &PathBuf::from("/dev/fd"))
        );
        assert!(matches!(&o[1], Op::RemountRo { dest } if dest == &PathBuf::from("/usr")));
    }

    #[test]
    fn parses_disable_userns() {
        let p = parse(&args(&["--unshare-user", "--disable-userns"])).unwrap();
        let o = ops_of(p);
        assert!(matches!(o[0], Op::UnshareUser));
        assert!(matches!(o[1], Op::DisableUserns));
    }

    #[test]
    fn parses_level_prefix() {
        let p = parse(&args(&["--level-prefix"])).unwrap();
        match p {
            Parsed::Run(c) => assert!(c.level_prefix),
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn args_fd_is_handled_by_expand_not_parser() {
        // --args is expanded before parsing, so it never becomes an Op.
        // Verify that expand_args handles it (tested in expand_args_splices_fd_args).
        // Here we just verify --args without a valid fd fails gracefully.
        let a: Vec<String> = vec!["pipe-wrap".into(), "--args".into(), "/bin/true".into()];
        assert!(parse(&a).is_err());
    }

    #[test]
    fn args_byte_parser_survives_deterministic_mutations() {
        let seeds: &[&[u8]] = &[
            b"",
            b"\0",
            b"--tmpfs\0/tmp\0",
            b"a\0\0b",
            b"unterminated",
            b"valid\0\xff\0",
        ];
        for seed in seeds {
            for index in 0..=seed.len() {
                let mut input = seed.to_vec();
                input.insert(index, (index as u8).wrapping_mul(31));
                let _ = parse_args_bytes(&input);
                if index < seed.len() {
                    let mut flipped = seed.to_vec();
                    flipped[index] ^= 0xff;
                    let _ = parse_args_bytes(&flipped);
                }
            }
        }
    }

    #[test]
    fn valid_args_byte_parser_round_trips_fields() {
        for count in 1..64usize {
            let fields = (0..count).map(|i| format!("arg-{i}")).collect::<Vec<_>>();
            let mut bytes = fields.join("\0").into_bytes();
            if !fields.is_empty() {
                bytes.push(0);
            }
            assert_eq!(parse_args_bytes(&bytes).unwrap(), fields);
        }
    }

    #[test]
    fn read_args_from_fd_parses_nul_separated() {
        // Create a memfd with NUL-separated args.
        let data = b"--tmpfs\0/tmp\0--ro-bind\0/usr\0/usr\0";
        let fd = unsafe { libc::memfd_create(c"test_args".as_ptr(), 0) };
        assert!(fd >= 0);
        unsafe {
            libc::write(fd, data.as_ptr() as *const _, data.len());
            libc::lseek(fd, 0, libc::SEEK_SET);
        }
        let result = read_args_from_fd(fd).unwrap();
        unsafe { libc::close(fd) };
        assert_eq!(result, vec!["--tmpfs", "/tmp", "--ro-bind", "/usr", "/usr"]);
    }

    #[test]
    fn read_args_from_fd_preserves_empty_arguments() {
        let data = b"/bin/printf\0%s|%s\0\0last";
        let fd = unsafe { libc::memfd_create(c"test_empty_args".as_ptr(), 0) };
        assert!(fd >= 0);
        unsafe {
            libc::write(fd, data.as_ptr() as *const _, data.len());
            libc::lseek(fd, 0, libc::SEEK_SET);
        }
        let result = read_args_from_fd(fd).unwrap();
        unsafe { libc::close(fd) };
        assert_eq!(result, vec!["/bin/printf", "%s|%s", "", "last"]);
    }

    #[test]
    fn read_args_from_fd_rejects_non_utf8() {
        let data = b"valid\0\xff\0";
        let fd = unsafe { libc::memfd_create(c"test_bad_args".as_ptr(), 0) };
        assert!(fd >= 0);
        unsafe {
            libc::write(fd, data.as_ptr() as *const _, data.len());
            libc::lseek(fd, 0, libc::SEEK_SET);
        }
        let err = read_args_from_fd(fd).unwrap_err();
        unsafe { libc::close(fd) };
        assert!(matches!(err, ParseError::Usage(message) if message.contains("UTF-8")));
    }

    #[test]
    fn expand_args_splices_fd_args() {
        let data = b"--tmpfs\0/tmp\0";
        let fd = unsafe { libc::memfd_create(c"test_expand".as_ptr(), 0) };
        assert!(fd >= 0);
        unsafe {
            libc::write(fd, data.as_ptr() as *const _, data.len());
            libc::lseek(fd, 0, libc::SEEK_SET);
        }
        let input: Vec<String> = vec![
            "pipe-wrap".into(),
            "--args".into(),
            fd.to_string(),
            "/bin/true".into(),
        ];
        let expanded = expand_args(&input).unwrap();
        unsafe { libc::close(fd) };
        assert_eq!(expanded, vec!["pipe-wrap", "--tmpfs", "/tmp", "/bin/true"]);
    }
    #[test]
    fn expands_nested_args_fd() {
        // outer FD contains: --args <inner_fd>
        // inner FD contains: --tmpfs /nested
        let (r_inner, w_inner) = {
            let mut fds = [0i32; 2];
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            (fds[0], fds[1])
        };
        let inner = "--tmpfs\0/nested\0".to_string();
        unsafe {
            libc::write(w_inner, inner.as_ptr() as *const _, inner.len());
            libc::close(w_inner);
        }
        let (r_outer, w_outer) = {
            let mut fds = [0i32; 2];
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            (fds[0], fds[1])
        };
        let outer = format!("--args\0{}\0", r_inner);
        unsafe {
            libc::write(w_outer, outer.as_ptr() as *const _, outer.len());
            libc::close(w_outer);
        }
        let input = vec![
            "pipe-wrap".into(),
            "--args".into(),
            r_outer.to_string(),
            "/bin/true".into(),
        ];
        let expanded = expand_args(&input).unwrap();
        unsafe {
            libc::close(r_inner);
            libc::close(r_outer);
        }
        assert_eq!(
            expanded,
            vec!["pipe-wrap", "--tmpfs", "/nested", "/bin/true"]
        );
    }

    #[test]
    fn parses_overlay() {
        // bwrap: --overlay UPPER WORK DEST
        let p = parse(&args(&["--overlay", "/upper", "/work", "/dest"])).unwrap();
        assert!(matches!(
            &ops_of(p)[0],
            Op::Overlay { upper, work, dest }
                if upper == &PathBuf::from("/upper")
                    && work == &PathBuf::from("/work")
                    && dest == &PathBuf::from("/dest")
        ));
    }

    #[test]
    fn parses_overlay_src() {
        let p = parse(&args(&[
            "--overlay-src",
            "/lower1",
            "--overlay-src",
            "/lower2",
            "--overlay",
            "/upper",
            "/work",
            "/dest",
        ]))
        .unwrap();
        let o = ops_of(p);
        assert!(matches!(&o[0], Op::OverlaySrc { src } if src == &PathBuf::from("/lower1")));
        assert!(matches!(&o[1], Op::OverlaySrc { src } if src == &PathBuf::from("/lower2")));
        assert!(matches!(
            &o[2],
            Op::Overlay { upper, work, dest }
                if upper == &PathBuf::from("/upper")
                    && work == &PathBuf::from("/work")
                    && dest == &PathBuf::from("/dest")
        ));
    }

    #[test]
    fn parses_chmod() {
        let p = parse(&args(&["--chmod", "0644", "/etc/hosts"])).unwrap();
        assert!(matches!(
            &ops_of(p)[0],
            Op::Chmod { perms: 0o644, path } if path == &PathBuf::from("/etc/hosts")
        ));
    }

    #[test]
    fn parses_ro_bind_fd() {
        let p = parse(&args(&["--ro-bind-fd", "9", "/mnt"])).unwrap();
        assert!(matches!(
            &ops_of(p)[0],
            Op::RoBindFd { fd: 9, dest } if dest == &PathBuf::from("/mnt")
        ));
    }

    #[test]
    fn parses_add_seccomp_fd() {
        let p = parse(&args(&["--add-seccomp-fd", "4", "--add-seccomp-fd", "5"])).unwrap();
        let o = ops_of(p);
        assert!(matches!(o[0], Op::AddSeccomp { fd: 4 }));
        assert!(matches!(o[1], Op::AddSeccomp { fd: 5 }));
    }

    #[test]
    fn rejects_seccomp_with_add_seccomp() {
        let err = parse(&args(&["--seccomp", "3", "--add-seccomp-fd", "4"])).unwrap_err();
        match err {
            ParseError::Usage(msg) => assert!(msg.contains("cannot be combined")),
        }
    }

    #[test]
    fn parses_not_a_security_boundary() {
        let p = parse(&args(&["--not-a-security-boundary"])).unwrap();
        match p {
            Parsed::Run(c) => {
                assert!(c.not_a_security_boundary);
                assert!(matches!(c.ops[0], Op::NotASecurityBoundary));
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn parses_tmp_overlay() {
        let p = parse(&args(&["--tmp-overlay", "/dest"])).unwrap();
        assert!(
            matches!(&ops_of(p)[0], Op::TmpOverlay { dest } if dest == &PathBuf::from("/dest"))
        );
    }

    #[test]
    fn parses_ro_overlay() {
        let p = parse(&args(&["--ro-overlay", "/dest"])).unwrap();
        assert!(matches!(&ops_of(p)[0], Op::RoOverlay { dest } if dest == &PathBuf::from("/dest")));
    }

    #[test]
    fn parses_lock_file() {
        let p = parse(&args(&["--lock-file", "/var/lock/test"])).unwrap();
        assert!(
            matches!(&ops_of(p)[0], Op::LockFile { dest } if dest == &PathBuf::from("/var/lock/test"))
        );
    }

    #[test]
    fn parses_info_fd() {
        let p = parse(&args(&["--info-fd", "5"])).unwrap();
        assert!(matches!(ops_of(p)[0], Op::InfoFd { fd: 5 }));
    }

    #[test]
    fn parses_json_status_fd() {
        let p = parse(&args(&["--json-status-fd", "6"])).unwrap();
        assert!(matches!(ops_of(p)[0], Op::JsonStatusFd { fd: 6 }));
    }

    #[test]
    fn parses_userns_block_fd() {
        let p = parse(&args(&["--userns-block-fd", "7"])).unwrap();
        assert!(matches!(ops_of(p)[0], Op::UsernsBlockFd { fd: 7 }));
    }

    #[test]
    fn parses_assert_userns_disabled() {
        let p = parse(&args(&["--assert-userns-disabled"])).unwrap();
        assert!(matches!(ops_of(p)[0], Op::AssertUsernsDisabled));
    }

    #[test]
    fn parses_exec_label() {
        let p = parse(&args(&["--exec-label", "system_u:system_r:container_t"])).unwrap();
        assert!(
            matches!(&ops_of(p)[0], Op::ExecLabel { label } if label == "system_u:system_r:container_t")
        );
    }

    #[test]
    fn parses_file_label() {
        let p = parse(&args(&[
            "--file-label",
            "system_u:object_r:container_file_t",
        ]))
        .unwrap();
        assert!(
            matches!(&ops_of(p)[0], Op::FileLabel { label } if label == "system_u:object_r:container_file_t")
        );
    }

    #[test]
    fn parses_multiple_seccomp_last_wins() {
        let p = parse(&args(&["--seccomp", "3", "--seccomp", "4"])).unwrap();
        let o = ops_of(p);
        // Only the last --seccomp is kept (bwrap warn_only_last).
        assert_eq!(
            o.iter()
                .filter(|op| matches!(op, Op::Seccomp { .. }))
                .count(),
            1
        );
        assert!(matches!(o[0], Op::Seccomp { fd: 4 }));
    }

    #[test]
    fn parses_multiple_add_seccomp_fds() {
        let p = parse(&args(&["--add-seccomp-fd", "3", "--add-seccomp-fd", "4"])).unwrap();
        let o = ops_of(p);
        assert!(matches!(o[0], Op::AddSeccomp { fd: 3 }));
        assert!(matches!(o[1], Op::AddSeccomp { fd: 4 }));
    }
}

#[cfg(test)]
mod cap_tests {
    use crate::ops::cap_from_name;

    #[test]
    fn resolves_known_caps() {
        assert_eq!(cap_from_name("CAP_NET_ADMIN"), Some(12));
        assert_eq!(cap_from_name("CAP_SYS_ADMIN"), Some(21));
        assert_eq!(cap_from_name("cap_net_raw"), Some(13)); // case-insensitive
        assert_eq!(cap_from_name("CAP_CHOWN"), Some(0));
        assert_eq!(cap_from_name("CAP_BPF"), Some(39));
    }

    #[test]
    fn rejects_unknown_caps() {
        assert_eq!(cap_from_name("CAP_NONEXISTENT"), None);
        assert_eq!(cap_from_name(""), None);
    }
}
