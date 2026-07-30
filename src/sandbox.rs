//! Sandbox orchestration: unshare namespaces, apply operations, exec the target.
//!
//! The high-level flow mirrors bubblewrap:
//!   1. Fork a child that will become the sandboxed process.
//!   2. In the child: unshare the requested namespaces, set up an
//!      intermediate "workdir" root, apply bind/tmpfs/proc/dev mounts
//!      relative to it, pivot_root into it, drop privileges/caps,
//!      then exec the target command.
//!   3. In the parent: wait for the child and report its exit status.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{ForkResult, fork, sethostname};

use crate::cli::{Config, Op};
use crate::ops;

/// Errors surfaced from the sandbox runner.
pub type Error = Box<dyn std::error::Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunOutcome {
    Exited(u8),
    Signaled(i32),
}

impl RunOutcome {
    fn status_code(self) -> u8 {
        match self {
            Self::Exited(code) => code,
            Self::Signaled(signal) => 128u8.saturating_add(signal as u8),
        }
    }
}

fn validate_user_fds(config: &Config) -> Result<(), Error> {
    for op in &config.ops {
        let (name, fd) = match op {
            Op::File { fd, .. } => ("--file", *fd),
            Op::BindData { fd, .. } => ("--bind-data", *fd),
            Op::RoBindData { fd, .. } => ("--ro-bind-data", *fd),
            Op::BindFd { fd, .. } => ("--bind-fd", *fd),
            Op::RoBindFd { fd, .. } => ("--ro-bind-fd", *fd),
            Op::SyncFd { fd } => ("--sync-fd", *fd),
            Op::BlockFd { fd } => ("--block-fd", *fd),
            Op::Userns { fd } => ("--userns", *fd),
            Op::Userns2 { fd } => ("--userns2", *fd),
            Op::Pidns { fd } => ("--pidns", *fd),
            Op::Seccomp { fd } => ("--seccomp", *fd),
            Op::AddSeccomp { fd } => ("--add-seccomp-fd", *fd),
            Op::InfoFd { fd } => ("--info-fd", *fd),
            Op::JsonStatusFd { fd } => ("--json-status-fd", *fd),
            Op::UsernsBlockFd { fd } => ("--userns-block-fd", *fd),
            _ => continue,
        };
        if fd < 0 || unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
            return Err(format!("{name}: invalid file descriptor {fd}").into());
        }
    }
    Ok(())
}

/// Run the sandbox described by `config` and return the child's exit code.
pub fn run(config: Config) -> Result<RunOutcome, Error> {
    validate_user_fds(&config)?;
    // Resolve which namespaces to unshare. `--unshare-all` expands to
    // the full set; individual flags add to it; `--share-net` removes net.
    let mut ns = NamespaceSet::default();
    let mut user_try = false;
    let mut cgroup_try = false;
    for op in &config.ops {
        match op {
            Op::UnshareAll => {
                ns = NamespaceSet::all();
                user_try = true;
                cgroup_try = true;
            }
            Op::UnshareUser => ns.user = true,
            Op::UnshareUserTry => {
                ns.user = true;
                user_try = true;
            }
            Op::UnsharePid => ns.pid = true,
            Op::UnshareNet => ns.net = true,
            Op::UnshareIpc => ns.ipc = true,
            Op::UnshareUts => ns.uts = true,
            Op::UnshareCgroup => ns.cgroup = true,
            Op::UnshareCgroupTry => {
                ns.cgroup = true;
                cgroup_try = true;
            }
            Op::ShareNet => ns.net = false,
            _ => {}
        }
    }

    // If nothing is explicitly requested, default to unshare-all (like bwrap
    // when invoked with mounts but no explicit unshare). We still require at
    // least a user namespace so non-root users can mount.
    if !ns.any() {
        ns.user = true;
        ns.mount = true;
    }
    // Bind/tmpfs/proc/dev operations require a private mount namespace.
    let needs_mount_ns = config.ops.iter().any(|o| {
        matches!(
            o,
            Op::RoBind { .. }
                | Op::RoBindTry { .. }
                | Op::Bind { .. }
                | Op::BindTry { .. }
                | Op::DevBind { .. }
                | Op::DevBindTry { .. }
                | Op::Tmpfs { .. }
                | Op::Proc { .. }
                | Op::Dev { .. }
                | Op::Mqueue { .. }
                | Op::RemountRo { .. }
                | Op::BindFd { .. }
                | Op::RoBindFd { .. }
                | Op::BindData { .. }
                | Op::RoBindData { .. }
                | Op::File { .. }
                | Op::Overlay { .. }
                | Op::TmpOverlay { .. }
                | Op::RoOverlay { .. }
                | Op::Chmod { .. }
        )
    });
    if needs_mount_ns {
        ns.mount = true;
    }

    // bwrap DWIM: non-root always gets a user namespace unless --userns FD is used
    // ("We have to do this if we weren't root, so let's just DWIM").
    let has_userns_fd = config.ops.iter().any(|o| matches!(o, Op::Userns { .. }));
    if nix::unistd::getuid().as_raw() != 0 && !has_userns_fd {
        ns.user = true;
    }

    let env = build_env(&config);
    let die_with_parent = config.ops.iter().any(|o| matches!(o, Op::DieWithParent));
    let new_session = config.ops.iter().any(|o| matches!(o, Op::NewSession));
    let as_pid_1 = config.ops.iter().any(|o| matches!(o, Op::AsPid1));
    let chdir = config.ops.iter().find_map(|o| match o {
        Op::Chdir { dir } => Some(dir.clone()),
        _ => None,
    });
    let hostname = config.ops.iter().find_map(|o| match o {
        Op::Hostname { name } => Some(name.clone()),
        _ => None,
    });
    let argv0 = config.ops.iter().find_map(|o| match o {
        Op::Argv0 { value } => Some(value.clone()),
        _ => None,
    });
    let sandbox_uid = config.ops.iter().find_map(|o| match o {
        Op::Uid { uid } => Some(*uid),
        _ => None,
    });
    let sandbox_gid = config.ops.iter().find_map(|o| match o {
        Op::Gid { gid } => Some(*gid),
        _ => None,
    });
    let sync_fd = config.ops.iter().find_map(|o| match o {
        Op::SyncFd { fd } => Some(*fd),
        _ => None,
    });
    let block_fd = config.ops.iter().find_map(|o| match o {
        Op::BlockFd { fd } => Some(*fd),
        _ => None,
    });
    let userns_fd = config.ops.iter().find_map(|o| match o {
        Op::Userns { fd } => Some(*fd),
        _ => None,
    });
    let userns2_fd = config.ops.iter().find_map(|o| match o {
        Op::Userns2 { fd } => Some(*fd),
        _ => None,
    });
    let pidns_fd = config.ops.iter().find_map(|o| match o {
        Op::Pidns { fd } => Some(*fd),
        _ => None,
    });
    let seccomp_fds: Vec<i32> = config
        .ops
        .iter()
        .filter_map(|o| match o {
            Op::Seccomp { fd } | Op::AddSeccomp { fd } => Some(*fd),
            _ => None,
        })
        .collect();
    let disable_userns = config.ops.iter().any(|o| matches!(o, Op::DisableUserns));
    let assert_userns_disabled = config
        .ops
        .iter()
        .any(|o| matches!(o, Op::AssertUsernsDisabled));
    let info_fd = config.ops.iter().find_map(|o| match o {
        Op::InfoFd { fd } => Some(*fd),
        _ => None,
    });
    let json_status_fd = config.ops.iter().find_map(|o| match o {
        Op::JsonStatusFd { fd } => Some(*fd),
        _ => None,
    });
    let userns_block_fd = config.ops.iter().find_map(|o| match o {
        Op::UsernsBlockFd { fd } => Some(*fd),
        _ => None,
    });
    let lock_files: Vec<PathBuf> = config
        .ops
        .iter()
        .filter_map(|o| match o {
            Op::LockFile { dest } => Some(dest.clone()),
            _ => None,
        })
        .collect();
    // Preserve declaration order of --cap-add/--cap-drop (bwrap requested_caps).
    let cap_ops: Vec<(bool, String)> = config
        .ops
        .iter()
        .filter_map(|o| match o {
            Op::CapAdd { cap } => Some((true, cap.clone())),
            Op::CapDrop { cap } => Some((false, cap.clone())),
            _ => None,
        })
        .collect();
    let exec_label = config.ops.iter().find_map(|o| match o {
        Op::ExecLabel { label } => Some(label.clone()),
        _ => None,
    });
    let file_label = config.ops.iter().find_map(|o| match o {
        Op::FileLabel { label } => Some(label.clone()),
        _ => None,
    });
    let soft_fail = config.not_a_security_boundary;
    let level_prefix = config.level_prefix;

    // bubblewrap mounts its root tmpfs on /tmp and builds newroot underneath
    // inside the child. We do the same (path is only a marker until the child
    // mounts tmpfs over base_path and creates newroot).

    // Bidirectional sync channel (pipe is one-way; bwrap uses eventfd).
    // Child signals "unshared", parent writes maps, then signals "continue".
    let mut sv = [0i32; 2];
    let ret = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    };
    nix::errno::Errno::result(ret)?;
    let parent_sync = sv[0];
    let child_sync = sv[1];

    // setup-finished pipe for --json-status-fd exit reporting (bwrap).
    // Child writes 1 byte just before exec; parent uses it to decide whether
    // a non-zero exit was a setup failure or a real command exit.
    let mut setup_pipe = [-1i32; 2];
    let setup_finished_rx = if json_status_fd.is_some() {
        let ret = unsafe { libc::pipe2(setup_pipe.as_mut_ptr(), libc::O_CLOEXEC) };
        nix::errno::Errno::result(ret)?;
        Some(setup_pipe[0])
    } else {
        None
    };
    let setup_finished_tx = if json_status_fd.is_some() {
        Some(setup_pipe[1])
    } else {
        None
    };

    let parent_uid = nix::unistd::getuid();
    let parent_gid = nix::unistd::getgid();

    // bwrap: never gain privileges across exec (also required for seccomp).
    ops::set_no_new_privs().map_err(|e| format!("PR_SET_NO_NEW_PRIVS: {e}"))?;

    // Ensure SIGCHLD is SIG_DFL so the parent monitor/signalfd path works even
    // if our invoker ignored SIGCHLD.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = libc::SIG_DFL;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGCHLD, &sa, std::ptr::null_mut());
    }

    // Capture controlling tty *before* fork/setsid so --dev can bind /dev/console.
    let host_tty = ops::host_tty_dev();

    // First-level userns always maps to 0 so mount/devpts setup has privs.
    // A nested userns (below) remaps to the requested --uid/--gid afterwards.
    let outer_sandbox_uid = 0u32;
    let outer_sandbox_gid = 0u32;

    // eventfd for pid1 -> parent exit status (bwrap monitor_child path).
    // Intermediate init: pid ns (reap), lock-files, or --sync-fd (bwrap keeps
    // the fd on pid1 for the sandbox lifetime so EOF tracks the whole tree).
    let need_init = !as_pid_1 && (ns.pid || !lock_files.is_empty() || sync_fd.is_some());
    let (event_fd_parent, event_fd_child) = if need_init {
        let fd = ops::eventfd(true).map_err(|e| format!("eventfd: {e}"))?;
        (Some(fd), Some(fd))
    } else {
        (None, None)
    };

    // --pidns: intermediate-pid socket so parent reports the real sandbox pid
    // after setns/fork, not the first clone child (bwrap create_pid_socketpair).
    let (pid_sock_parent, pid_sock_child) = if pidns_fd.is_some() {
        ops::set_child_subreaper().map_err(|e| format!("PR_SET_CHILD_SUBREAPER: {e}"))?;
        let (p, c) = ops::create_pid_socketpair().map_err(|e| format!("pid socketpair: {e}"))?;
        (Some(p), Some(c))
    } else {
        (None, None)
    };

    // bwrap: join an existing userns *before* clone so the child is born with
    // privileges in that namespace.
    if let Some(fd) = userns_fd {
        ops::setns(fd, libc::CLONE_NEWUSER).map_err(|e| format!("setns userns (parent): {e}"))?;
    }

    // Build clone flags (bwrap raw_clone). Child is created already inside
    // these namespaces — no separate unshare in the child for them.
    let mut clone_flags: libc::c_ulong = libc::SIGCHLD as libc::c_ulong;
    let mut cloned_user = false;
    let mut cloned_pid = false;
    if userns_fd.is_none() && ns.user {
        clone_flags |= libc::CLONE_NEWUSER as libc::c_ulong;
        cloned_user = true;
    }
    if ns.mount {
        clone_flags |= libc::CLONE_NEWNS as libc::c_ulong;
    }
    if ns.pid && pidns_fd.is_none() {
        clone_flags |= libc::CLONE_NEWPID as libc::c_ulong;
        cloned_pid = true;
    }
    if ns.net {
        clone_flags |= libc::CLONE_NEWNET as libc::c_ulong;
    }
    if ns.ipc {
        clone_flags |= libc::CLONE_NEWIPC as libc::c_ulong;
    }
    if ns.uts {
        clone_flags |= libc::CLONE_NEWUTS as libc::c_ulong;
    }
    if ns.cgroup && !cgroup_try {
        clone_flags |= libc::CLONE_NEWCGROUP as libc::c_ulong;
    } else if ns.cgroup && cgroup_try {
        // Only add if the kernel exposes the ns.
        if Path::new("/proc/self/ns/cgroup").exists() {
            clone_flags |= libc::CLONE_NEWCGROUP as libc::c_ulong;
        }
    }

    let (child_pid, successful_flags) = clone_with_try_fallback(
        clone_flags,
        cloned_user && user_try,
        ns.cgroup && cgroup_try,
        ops::raw_clone,
    )
    .map_err(|e| {
        format!(
            "clone namespaces: {e} (kernel may disallow unprivileged userns; \
             see AppArmor userns restriction or run as root)"
        )
    })?;
    cloned_user = successful_flags & libc::CLONE_NEWUSER as libc::c_ulong != 0;

    if child_pid != 0 {
        // ---- Parent (monitor) ----
        let mut child = nix::unistd::Pid::from_raw(child_pid);
        // Close the child's ends in the parent.
        unsafe { libc::close(child_sync) };
        if let Some(tx) = setup_finished_tx {
            unsafe { libc::close(tx) };
        }
        if let Some(fd) = pid_sock_child {
            unsafe { libc::close(fd) };
        }

        if die_with_parent {
            set_death_signal();
        }

        // --userns2: bwrap switches the *launcher* (parent) into the second
        // user namespace right after clone, before dropping launcher privs.
        // The child inherits it via clone; it is NOT a child-side setns.
        if let Some(fd) = userns2_fd {
            ops::setns(fd, libc::CLONE_NEWUSER)
                .map_err(|e| format!("Setting userns2 failed: {e}"))?;
        }

        // Wait for the child to signal it has unshared the user ns
        // (or is ready if no userns was requested).
        let mut buf = [0u8; 1];
        let n = unsafe { libc::read(parent_sync, buf.as_mut_ptr() as *mut _, 1) };
        if n > 0 && cloned_user {
            // Outer map: sandbox 0 -> caller. map_root unused here (outer is 0).
            write_child_maps(
                child,
                parent_uid,
                parent_gid,
                outer_sandbox_uid,
                outer_sandbox_gid,
                false,
            )?;
        }

        // --userns-block-fd: external helper signals when *it* has finished
        // setting up the userns (parent blocks here before releasing child).
        if let Some(fd) = userns_block_fd {
            let mut b = [0u8; 1];
            let n = unsafe { libc::read(fd, b.as_mut_ptr() as *mut _, 1) };
            unsafe { libc::close(fd) };
            if n < 0 {
                return Err(format!(
                    "userns-block-fd: failed to read: {}",
                    std::io::Error::last_os_error()
                )
                .into());
            }
        }

        // Signal the child to continue (maps done / ready). Child may then
        // finish pidns entry and send the real pid on the pid socket.
        let one = [1u8; 1];
        unsafe { libc::write(parent_sync, one.as_ptr() as *const _, 1) };
        unsafe { libc::close(parent_sync) };

        // --pidns: replace clone child with the real sandbox pid (SCM_CREDENTIALS).
        // Read after releasing the child so it can run setns/fork/send.
        if let Some(sock) = pid_sock_parent {
            match ops::read_pid_from_socket(sock) {
                Ok(real_pid) => {
                    child = nix::unistd::Pid::from_raw(real_pid);
                }
                Err(e) => {
                    return Err(format!("pidns: read real pid: {e}").into());
                }
            }
            unsafe { libc::close(sock) };
        }

        // --info-fd / --json-status-fd after we know the real child-pid.
        if let Some(fd) = info_fd {
            write_parent_info_fd(fd, child.as_raw(), false, true)?;
        }
        if let Some(fd) = json_status_fd {
            write_parent_info_fd(fd, child.as_raw(), true, false)?;
        }

        // Prefer the bwrap-style monitor when we have an eventfd from pid1
        // (reports the *command* exit, not the init wrapper's).
        let code = if let Some(efd) = event_fd_parent {
            monitor_child(child, efd, setup_finished_rx, json_status_fd)?
        } else {
            let outcome = loop {
                match waitpid(child, None) {
                    Ok(WaitStatus::Exited(_, c)) => break RunOutcome::Exited(c as u8),
                    Ok(WaitStatus::Signaled(_, sig, _)) => {
                        break RunOutcome::Signaled(sig as i32);
                    }
                    Ok(_) => continue,
                    Err(nix::Error::EINTR) => continue,
                    Err(e) => return Err(format!("waitpid failed: {e}").into()),
                }
            };
            if let (Some(jfd), Some(sfd)) = (json_status_fd, setup_finished_rx) {
                report_json_exit(jfd, sfd, outcome.status_code())?;
            } else if let Some(sfd) = setup_finished_rx {
                unsafe { libc::close(sfd) };
            }
            outcome
        };

        return Ok(code);
    }

    // ---- Child (clone returned 0) ----
    // Close the parent's end in the child.
    unsafe { libc::close(parent_sync) };
    if let Some(fd) = pid_sock_parent {
        unsafe { libc::close(fd) };
    }

    // Parent keeps setup_finished_rx; child gets the write end.
    if let Some(rx) = setup_finished_rx {
        unsafe { libc::close(rx) };
    }

    // Clone already entered the namespaces; child must not unshare again.
    // Keep mount/pid/net flags so setup (pivot, loopback, init) still runs.
    let ns_for_child = NamespaceSet {
        user: false, // maps already written / parent setns
        pid: ns.pid, // init wrapper when not --as-pid-1
        net: ns.net, // loopback_setup
        ipc: false,
        uts: false, // hostname uses option, not this flag
        cgroup: false,
        mount: ns.mount, // pivot_root + apply_ops
    };
    if let Err(e) = child_main(
        &config,
        ns_for_child,
        /* user_try */ false,
        /* cgroup_try */ false,
        env,
        die_with_parent,
        new_session,
        as_pid_1,
        chdir.as_deref(),
        hostname.as_deref(),
        argv0.as_deref(),
        sandbox_uid,
        sandbox_gid,
        parent_uid.as_raw(),
        parent_gid.as_raw(),
        sync_fd,
        block_fd,
        userns_fd,
        /* userns2_fd moved to parent */ None,
        pidns_fd,
        &seccomp_fds,
        disable_userns,
        assert_userns_disabled,
        info_fd,
        json_status_fd,
        userns_block_fd,
        &lock_files,
        &cap_ops,
        exec_label.as_deref(),
        file_label.as_deref(),
        soft_fail,
        level_prefix,
        child_sync,
        setup_finished_tx,
        host_tty.as_deref(),
        event_fd_child,
        cloned_pid,
        userns_fd.is_some() || cloned_user,
        pid_sock_child,
    ) {
        diag(level_prefix, 3, &format!("child setup failed: {e}"));
        std::process::exit(1);
    }
    // child_main ends in exec; if we reach here, exec failed.
    std::process::exit(127);
}

#[derive(Debug, Clone, Copy, Default)]
struct NamespaceSet {
    user: bool,
    pid: bool,
    net: bool,
    ipc: bool,
    uts: bool,
    cgroup: bool,
    mount: bool,
}

impl NamespaceSet {
    fn all() -> Self {
        Self {
            user: true,
            pid: true,
            net: true,
            ipc: true,
            uts: true,
            cgroup: true,
            mount: true,
        }
    }
    fn any(&self) -> bool {
        self.user || self.pid || self.net || self.ipc || self.uts || self.cgroup || self.mount
    }
}

fn clone_with_try_fallback<F>(
    initial_flags: libc::c_ulong,
    user_try: bool,
    cgroup_try: bool,
    mut clone_fn: F,
) -> Result<(libc::pid_t, libc::c_ulong), nix::Error>
where
    F: FnMut(libc::c_ulong) -> Result<libc::pid_t, nix::Error>,
{
    let user_flag = libc::CLONE_NEWUSER as libc::c_ulong;
    let cgroup_flag = libc::CLONE_NEWCGROUP as libc::c_ulong;
    let optional =
        (if user_try { user_flag } else { 0 }) | (if cgroup_try { cgroup_flag } else { 0 });
    let mut attempts = vec![initial_flags];
    if optional & user_flag != 0 {
        attempts.push(initial_flags & !user_flag);
    }
    if optional & cgroup_flag != 0 {
        attempts.push(initial_flags & !cgroup_flag);
    }
    if optional == user_flag | cgroup_flag {
        attempts.push(initial_flags & !optional);
    }
    attempts.dedup();

    let mut last_error = nix::Error::EINVAL;
    for flags in attempts {
        match clone_fn(flags) {
            Ok(pid) => return Ok((pid, flags)),
            Err(error) if error == nix::Error::EPERM || error == nix::Error::EINVAL => {
                last_error = error;
            }
            Err(error) => return Err(error),
        }
    }
    Err(last_error)
}

fn unshare_newpid_or_err() -> Result<(), Error> {
    let ret = unsafe { libc::unshare(libc::CLONE_NEWPID) };
    if ret < 0 {
        Err(format!("unshare pid: {}", std::io::Error::last_os_error()).into())
    } else {
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn child_main(
    config_in: &Config,
    ns: NamespaceSet,
    user_try: bool,
    cgroup_try: bool,
    env: Vec<(CString, CString)>,
    die_with_parent: bool,
    new_session: bool,
    as_pid_1: bool,
    chdir: Option<&Path>,
    hostname: Option<&str>,
    argv0: Option<&str>,
    sandbox_uid: Option<u32>,
    sandbox_gid: Option<u32>,
    real_uid: u32,
    real_gid: u32,
    sync_fd: Option<i32>,
    block_fd: Option<i32>,
    userns_fd: Option<i32>,
    _userns2_fd: Option<i32>,
    pidns_fd: Option<i32>,
    seccomp_fds: &[i32],
    disable_userns: bool,
    assert_userns_disabled: bool,
    info_fd: Option<i32>,
    json_status_fd: Option<i32>,
    userns_block_fd: Option<i32>,
    lock_files: &[PathBuf],
    cap_ops: &[(bool, String)],
    exec_label: Option<&str>,
    file_label: Option<&str>,
    soft_fail: bool,
    level_prefix: bool,
    sync_pipe: i32,
    setup_finished_tx: Option<i32>,
    host_tty: Option<&Path>,
    event_fd: Option<i32>,
    pid_from_clone: bool,
    already_in_userns: bool,
    pid_sock: Option<i32>,
) -> Result<(), Error> {
    if die_with_parent {
        set_death_signal();
    }

    // Keep a handle to the host /proc across pivot_root so nested userns
    // map writes (and other proc-based setup) still work without a sandbox
    // procfs mount. Mirrors bubblewrap's global proc_fd.
    let host_proc_fd = ops::open_proc_fd().map_err(|e| format!("open /proc: {e}"))?;

    // Namespaces were entered at clone() time (bwrap raw_clone). Only
    // remaining setns targets and the parent map handshake run here.
    let _ = (user_try, cgroup_try); // handled in parent clone flags

    // Parent may already have setns'd into --userns before clone.
    let got_user_ns = already_in_userns;
    if !got_user_ns && let Some(fd) = userns_fd {
        ops::setns(fd, libc::CLONE_NEWUSER).map_err(|e| format!("setns userns: {e}"))?;
    }

    // Handshake with parent first so uid/gid maps exist (needed for caps
    // before further unshare/setns in some configurations).
    {
        let one = [1u8; 1];
        unsafe { libc::write(sync_pipe, one.as_ptr() as *const _, 1) };
        let mut buf = [0u8; 1];
        let n = unsafe { libc::read(sync_pipe, buf.as_mut_ptr() as *mut _, 1) };
        if n <= 0 {
            return Err("parent died before finishing namespace setup".into());
        }
    }
    unsafe { libc::close(sync_pipe) };

    // --pidns: join existing pid ns, optionally nest NEWPID, fork to enter.
    // Parent reads the real pid via SCM_CREDENTIALS after releasing us above.
    if let Some(fd) = pidns_fd {
        ops::setns(fd, libc::CLONE_NEWPID).map_err(|e| format!("setns pidns: {e}"))?;
    }
    if pidns_fd.is_some() && ns.pid {
        unshare_newpid_or_err()?;
    }
    if (ns.pid || pidns_fd.is_some()) && !pid_from_clone {
        match unsafe { fork() }? {
            ForkResult::Parent { child } => {
                if let Some(sock) = pid_sock {
                    unsafe { libc::close(sock) };
                }
                loop {
                    match waitpid(child, None) {
                        Ok(WaitStatus::Exited(_, code)) => std::process::exit(code),
                        Ok(WaitStatus::Signaled(_, sig, _)) => std::process::exit(128 + sig as i32),
                        Ok(_) => continue,
                        Err(nix::Error::EINTR) => continue,
                        Err(e) => {
                            eprintln!("{}: pidns intermediate wait: {e}", prog());
                            std::process::exit(1);
                        }
                    }
                }
            }
            ForkResult::Child => {}
        }
    }
    if let Some(sock) = pid_sock {
        let _ = ops::send_pid_on_socket(sock);
        unsafe { libc::close(sock) };
    }
    let _ = pid_from_clone;

    // Bring up loopback when we own a fresh net ns (bwrap's loopback_setup).
    // bwrap runs loopback_setup inside setup_newroot (after mounts); we run it
    // before mounts since it only touches the net ns, not the mount tree.
    if ns.net
        && let Err(e) = ops::loopback_setup()
    {
        let msg = netns_err("loopback setup", e);
        if soft_fail {
            diag(level_prefix, 4, &msg);
        } else {
            return Err(msg.into());
        }
    }

    // SELinux labels: bwrap die_unless_label_valid — error if SELinux is off
    // when a label is requested; otherwise apply file-create context before mounts.
    if let Some(label) = file_label {
        if let Err(e) = ops::validate_selinux_label(label) {
            if soft_fail {
                diag(level_prefix, 4, &format!("file-label: {e}"));
            } else if e == nix::Error::ENOTSUP {
                return Err("labeling not supported on this system".into());
            } else {
                return Err(format!("invalid label {label}: {e}").into());
            }
        } else if let Err(e) = ops::set_file_create_label(label) {
            if soft_fail {
                diag(level_prefix, 4, &format!("file-label: {e}"));
            } else {
                return Err(format!("file-label: {e}").into());
            }
        }
    }
    if let Some(label) = exec_label
        && let Err(e) = ops::validate_selinux_label(label)
    {
        if soft_fail {
            diag(level_prefix, 4, &format!("exec-label: {e}"));
        } else if e == nix::Error::ENOTSUP {
            return Err("labeling not supported on this system".into());
        } else {
            return Err(format!("invalid label {label}: {e}").into());
        }
    }

    // Resolve bind/overlay source symlinks *before* we mount a tmpfs over
    // /tmp (which would hide any sources under /tmp). Mirrors bwrap's
    // resolve_symlinks_in_ops timing.
    let config = resolve_bind_sources(config_in)?;

    // Make mounts slave so we still receive host mounts but don't propagate
    // our changes back — matches bubblewrap's MS_SLAVE|MS_REC step.
    if ns.mount {
        nix::mount::mount(
            None::<&str>,
            "/",
            None::<&str>,
            nix::mount::MsFlags::MS_SLAVE | nix::mount::MsFlags::MS_REC,
            None::<&str>,
        )
        .map_err(|e| mount_err("make mounts slave", e))?;

        // Root tmpfs on /tmp (bwrap base_path), then newroot/oldroot dance.
        ops::mount_tmpfs(Path::new("/tmp")).map_err(|e| mount_err("mount root tmpfs", e))?;
        ops::chdir(Path::new("/tmp")).map_err(|e| format!("chdir /tmp: {e}"))?;

        let newroot = Path::new("/tmp/newroot");
        let oldroot = Path::new("/tmp/oldroot");
        ops::mkdir_p(newroot).map_err(|e| format!("mkdir newroot: {e}"))?;
        // Bind newroot to itself so it is a mount point (required by pivot_root).
        ops::bind_mount(
            newroot,
            newroot,
            nix::mount::MsFlags::MS_BIND | nix::mount::MsFlags::MS_REC,
        )
        .map_err(|e| format!("bind newroot: {e}"))?;
        ops::mkdir_p(oldroot).map_err(|e| format!("mkdir oldroot: {e}"))?;

        // bwrap pre-creates tmp-overlay-upper-N / tmp-overlay-work-N on the
        // root tmpfs before pivot so --tmp-overlay has private upper/work.
        let tmp_overlay_count = config
            .ops
            .iter()
            .filter(|o| matches!(o, Op::TmpOverlay { .. }))
            .count();
        for i in 0..tmp_overlay_count {
            ops::mkdir_p(&Path::new("/tmp").join(format!("tmp-overlay-upper-{i}")))
                .map_err(|e| format!("tmp-overlay-upper-{i}: {e}"))?;
            ops::mkdir_p(&Path::new("/tmp").join(format!("tmp-overlay-work-{i}")))
                .map_err(|e| format!("tmp-overlay-work-{i}: {e}"))?;
        }

        // First pivot *before* applying ops (bwrap setup_newroot order):
        // host filesystem becomes /oldroot, empty tree is /newroot.
        ops::pivot_root_to(Path::new("/tmp"), oldroot).map_err(|e| format!("pivot_root: {e}"))?;
        ops::chdir(Path::new("/")).map_err(|e| format!("chdir /: {e}"))?;

        // Apply mounts with sources under /oldroot and dests under /newroot.
        apply_ops(
            &config,
            Path::new("/newroot"),
            Some(Path::new("/oldroot")),
            ns.pid || pidns_fd.is_some(),
            host_tty,
            file_label,
        )?;

        // Detach the old host root so nothing from outside remains reachable.
        nix::mount::mount(
            Some("oldroot"),
            "oldroot",
            None::<&str>,
            nix::mount::MsFlags::MS_REC | nix::mount::MsFlags::MS_PRIVATE,
            None::<&str>,
        )
        .map_err(|e| format!("oldroot private: {e}"))?;
        nix::mount::umount2("oldroot", nix::mount::MntFlags::MNT_DETACH)
            .map_err(|e| format!("umount oldroot: {e}"))?;

        // Second pivot (bwrap): make /newroot the real `/`.
        ops::pivot_root_newroot_dot().map_err(|e| format!("pivot_root newroot: {e}"))?;
    } else {
        // No mount ns: ops against the live root; no oldroot prefix.
        apply_ops(
            &config,
            Path::new("/"),
            None,
            ns.pid || pidns_fd.is_some(),
            host_tty,
            file_label,
        )?;
    }

    // bwrap child setup order: mounts/pivot → block-fd → hostname → setsid
    // → nested-userns/disable → caps → seccomp → chdir → exec. We run
    // block-fd, hostname and setsid here (after setup_newroot) to match.
    if let Some(fd) = block_fd {
        let mut buf = [0u8; 1];
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut _, 1) };
        if n <= 0 {
            return Err("block-fd: failed to read".into());
        }
    }

    if let Some(name) = hostname {
        sethostname(name).map_err(|e| format!("sethostname: {e}"))?;
    }

    if new_session {
        ops::new_session().map_err(|e| format!("setsid: {e}"))?;
    }

    // Nested user namespace (bwrap second-level userns) must run BEFORE
    // drop_all_caps — creating a userns requires CAP_SYS_ADMIN.
    // Setup ran as userns root (uid 0 mapped to the caller). Before exec we
    // optionally enter a nested userns to:
    //   * map the requested --uid/--gid (default: caller's real ids)
    //   * lock out further userns creation when --disable-userns is set
    let want_uid = sandbox_uid.unwrap_or(real_uid);
    let want_gid = sandbox_gid.unwrap_or(real_gid);
    // bwrap `opt_needs_devpts`: --dev needs userns root during setup so
    // devpts can mount. Outer uid_map is always 0 for that. After setup we
    // nest back to the caller's real uid/gid (or explicit --uid/--gid), and
    // also nest when --disable-userns must lock further unshare.
    // Nested remap only when *we* created the outer userns via clone(NEWUSER).
    // Joining `--userns FD` must not nest (maps/identity belong to that ns).
    // `already_in_userns` is also true for --userns (parent setns before clone),
    // so still require userns_fd.is_none(). Same for --userns-block-fd (external
    // helper owns the map handshake).
    let need_nested = already_in_userns
        && userns_fd.is_none()
        && userns_block_fd.is_none()
        && (disable_userns || want_uid != 0 || want_gid != 0);

    if need_nested {
        if disable_userns {
            ops::limit_userns_sysctl().map_err(|e| format!("limit userns: {e}"))?;
        }
        // Outer userns has us as 0; nested map: want_uid -> 0 (outer).
        ops::enter_nested_userns(host_proc_fd, want_uid, want_gid, 0, 0)
            .map_err(|e| format!("nested userns: {e}"))?;
    }

    if (disable_userns || assert_userns_disabled) && ops::unshare_user().is_ok() {
        return Err("creation of new user namespaces was not disabled as requested".into());
    }

    // Apply --cap-add/--cap-drop as a requested-caps bitmask (bwrap model).
    // Empty list => drop everything. Unknown names are fatal (bwrap die).
    {
        for (_add, name) in cap_ops {
            if !name.eq_ignore_ascii_case("ALL") && ops::cap_from_name(name).is_none() {
                return Err(format!("unknown cap: {name}").into());
            }
        }
        let refs: Vec<(bool, &str)> = cap_ops
            .iter()
            .map(|(add, name)| (*add, name.as_str()))
            .collect();
        if let Err(e) = ops::apply_cap_ops(&refs) {
            if soft_fail {
                diag(level_prefix, 4, &format!("capabilities: {e}"));
            } else {
                return Err(format!("capabilities: {e}").into());
            }
        }
    }

    // Apply seccomp filters if requested (--seccomp and/or --add-seccomp-fd).
    // apply_seccomp sets NO_NEW_PRIVS; set it here too when no filters given
    // so the sandboxed process never gains privileges on exec.
    if seccomp_fds.is_empty() {
        let _ = ops::set_no_new_privs();
    }
    for fd in seccomp_fds {
        ops::apply_seccomp(*fd).map_err(|e| format!("seccomp: {e}"))?;
    }

    // Change directory if requested (now relative to the new root).
    let cwd_for_pwd: PathBuf = if let Some(dir) = chdir {
        ops::chdir(dir).map_err(|e| format!("chdir: {e}"))?;
        dir.to_path_buf()
    } else {
        // Default to / inside the new root.
        ops::chdir(Path::new("/")).ok();
        PathBuf::from("/")
    };

    // --lock-file is owned by the init process (bwrap do_init), not the
    // exec'd command. Opening happens in run_with_init so close_extra_fds
    // cannot drop the lock fds before they are held.

    // If we did not take the nested-userns path, still honour explicit
    // --uid/--gid via setresuid inside the current userns.
    if !need_nested {
        match (sandbox_uid, sandbox_gid) {
            (Some(uid), Some(gid)) => {
                ops::setresuid(uid, gid).map_err(|e| format!("setresuid/gid: {e}"))?;
            }
            (Some(uid), None) => {
                ops::setresuid(uid, want_gid).map_err(|e| format!("setresuid: {e}"))?;
            }
            (None, Some(gid)) => {
                ops::setresuid(want_uid, gid).map_err(|e| format!("setresgid: {e}"))?;
            }
            (None, None) => {}
        }
    }

    // Apply environment, then set PWD to the post-chdir cwd (bwrap xsetenv PWD).
    apply_env(&env)?;
    if let Some(pwd) = cwd_for_pwd.to_str() {
        unsafe { std::env::set_var("PWD", pwd) };
    }

    // SELinux exec label (best-effort; applied just before exec).
    if let Some(label) = exec_label {
        match ops::set_exec_label(label) {
            Ok(_) => {}
            Err(e) if soft_fail => diag(level_prefix, 4, &format!("exec-label: {e}")),
            Err(e) => return Err(format!("exec-label: {e}").into()),
        }
    }

    // --info-fd / --json-status-fd / --userns-block-fd are handled in the parent.
    let _ = (info_fd, json_status_fd, userns_block_fd);

    // --sync-fd: keep open for the lifetime of the sandbox (EOF on exit).
    let _sync_keep_open = sync_fd;

    // Tell the parent setup completed (bwrap setup_finished_pipe).
    if let Some(fd) = setup_finished_tx {
        let one = [1u8; 1];
        let _ = unsafe { libc::write(fd, one.as_ptr() as *const _, 1) };
    }

    // Host proc fd is no longer needed past nested-userns setup.
    unsafe { libc::close(host_proc_fd) };

    // Close everything except stdio, sync-fd, setup-finished, eventfd.
    // Lock fds are opened later in init (after this sweep).
    let mut keep = Vec::new();
    if let Some(fd) = sync_fd {
        keep.push(fd);
    }
    if let Some(fd) = setup_finished_tx {
        keep.push(fd);
    }
    if let Some(fd) = event_fd {
        keep.push(fd);
    }
    close_extra_fds(&keep);

    // Intermediate init when: pid ns (reap zombies), lock-files, or --sync-fd
    // (bwrap do_init owns those for the sandbox lifetime). --as-pid-1 forbids locks.
    let need_init = !as_pid_1 && (ns.pid || !lock_files.is_empty() || sync_fd.is_some());
    if need_init {
        run_with_init(&config.command, argv0, event_fd, lock_files, sync_fd)
    } else {
        if let Some(fd) = event_fd {
            unsafe { libc::close(fd) };
        }
        exec_command(&config.command, argv0)
    }
}

/// Emit a diagnostic line, optionally prefixed with a syslog-style level.
fn prog() -> String {
    crate::cli::prog_name()
}

fn diag(level_prefix: bool, level: u8, msg: &str) {
    if level_prefix {
        eprintln!("<{level}>{}: {msg}", prog());
    } else {
        eprintln!("{}: {msg}", prog());
    }
}

/// Run the target command with a PID 1 init wrapper.
///
/// The init process (PID 1 in the sandbox) forks PID 2 which execs the
/// actual command. Init reaps zombies, holds `--lock-file` / `--sync-fd`
/// (bwrap `do_init`), reports the command exit code via `event_fd`, then exits.
fn run_with_init(
    command: &[String],
    argv0: Option<&str>,
    event_fd: Option<i32>,
    lock_files: &[PathBuf],
    sync_fd: Option<i32>,
) -> Result<(), Error> {
    match unsafe { fork() }? {
        ForkResult::Parent { child } => {
            // We are PID 1 (init). Take lock files here so they outlive the
            // command process and survive close_extra_fds in the setup path.
            // --sync-fd stays open on init (closed only when the sandbox ends).
            let _sync_owner = sync_fd;
            let mut lock_fds: Vec<i32> = Vec::new();
            for lf in lock_files {
                let path = if lf.is_absolute() {
                    lf.clone()
                } else {
                    Path::new("/").join(lf)
                };
                let fd = ops::lock_file(&path)
                    .map_err(|e| format!("Unable to lock file {}: {e}", path.display()))?;
                lock_fds.push(fd);
            }

            let mut outcome = RunOutcome::Exited(0);
            loop {
                match waitpid(None, None) {
                    Ok(WaitStatus::Exited(pid, code)) => {
                        if pid == child {
                            outcome = RunOutcome::Exited(code as u8);
                            continue;
                        }
                    }
                    Ok(WaitStatus::Signaled(pid, sig, _)) => {
                        if pid == child {
                            outcome = RunOutcome::Signaled(sig as i32);
                            continue;
                        }
                    }
                    Ok(WaitStatus::StillAlive) => continue,
                    Err(nix::Error::ECHILD) => break,
                    Err(nix::Error::EINTR) => continue,
                    Err(e) => {
                        eprintln!("{}: init waitpid: {e}", prog());
                        break;
                    }
                    _ => continue,
                }
            }
            // Drop locks before exit (bwrap closes lock fds at end of do_init).
            for fd in lock_fds {
                unsafe { libc::close(fd) };
            }
            if let Some(fd) = sync_fd {
                unsafe { libc::close(fd) };
            }
            // Tell the outer monitor the real command status (low 8 bits).
            if let Some(fd) = event_fd {
                let _ = ops::eventfd_write(fd, encode_event_outcome(outcome));
                unsafe { libc::close(fd) };
            }
            std::process::exit(outcome.status_code().into());
        }
        ForkResult::Child => {
            // We are the sandboxed command. Locks + sync-fd stay with init
            // (bwrap closes opt_sync_fd on the non-as-pid-1 exec path).
            if let Some(fd) = event_fd {
                unsafe { libc::close(fd) };
            }
            if let Some(fd) = sync_fd {
                unsafe { libc::close(fd) };
            }
            exec_command(command, argv0)?;
            std::process::exit(127);
        }
    }
}

/// Resolve bind/overlay source paths to their realpath, matching bubblewrap's
/// `resolve_symlinks_in_ops`. Must run before the root tmpfs covers `/tmp`.
fn resolve_bind_sources(config: &Config) -> Result<Config, Error> {
    let mut out = config.clone();
    for op in &mut out.ops {
        match op {
            Op::RoBind { src, .. } | Op::Bind { src, .. } | Op::DevBind { src, .. } => {
                *src =
                    ops::resolve_path(src, false).map_err(|e| format!("resolve {src:?}: {e}"))?;
            }
            Op::RoBindTry { src, .. } | Op::BindTry { src, .. } | Op::DevBindTry { src, .. } => {
                *src = ops::resolve_path(src, true).map_err(|e| format!("resolve {src:?}: {e}"))?;
            }
            Op::OverlaySrc { src } => {
                *src =
                    ops::resolve_path(src, false).map_err(|e| format!("resolve {src:?}: {e}"))?;
            }
            Op::Overlay { upper, work, .. } => {
                *upper = ops::resolve_path(upper, false)
                    .map_err(|e| format!("resolve {upper:?}: {e}"))?;
                *work =
                    ops::resolve_path(work, false).map_err(|e| format!("resolve {work:?}: {e}"))?;
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Apply all mount/dir/symlink operations (bwrap `setup_newroot`).
///
/// * `newroot` — destination prefix (`/newroot` after first pivot, or `/`)
/// * `oldroot` — when `Some`, host bind sources are read from this prefix
///   (bwrap `get_oldroot_path`); destinations still go under `newroot`
///   (`get_newroot_path`).
fn apply_ops(
    config: &Config,
    newroot: &Path,
    oldroot: Option<&Path>,
    unshare_pid: bool,
    host_tty: Option<&Path>,
    file_label: Option<&str>,
) -> Result<(), Error> {
    let mut pending_size: Option<u64> = None;
    let mut pending_perms: Option<u32> = None;
    let mut overlay_srcs: Vec<PathBuf> = Vec::new();
    let mut tmp_overlay_idx: usize = 0;
    let soft = config.not_a_security_boundary;
    let lp = config.level_prefix;

    // Destination path inside the sandbox tree.
    let dest_of = |dest: &Path| -> PathBuf { newroot.join(strip_root(dest)) };
    // Host source path, optionally via /oldroot after pivot.
    let src_of = |src: &Path| -> PathBuf {
        match oldroot {
            Some(old) if src.is_absolute() => old.join(strip_root(src)),
            _ => src.to_path_buf(),
        }
    };

    // Sources were already realpath'd in resolve_bind_sources (before the
    // root tmpfs was mounted over /tmp). After pivot those absolute paths
    // are reached through /oldroot.
    for op in &config.ops {
        match op {
            Op::Size { bytes } => pending_size = Some(*bytes),
            Op::Perms { perms } => pending_perms = Some(*perms),
            Op::OverlaySrc { src } => {
                overlay_srcs.push(src_of(src));
            }

            Op::RoBind { src, dest } => {
                let src = src_of(src);
                let dest = dest_of(dest);
                ops::ro_bind_mount_opts(&src, &dest, soft)
                    .map_err(|e| format!("ro-bind {src:?}: {e}"))?;
            }
            Op::RoBindTry { src, dest } => {
                let src = src_of(src);
                let dest = dest_of(dest);
                if let Err(e) = ops::ro_bind_mount_opts(&src, &dest, soft) {
                    if !src.exists() {
                        diag(
                            lp,
                            4,
                            &format!("ro-bind-try: source {src:?} missing, skipping"),
                        );
                    } else if soft {
                        diag(lp, 4, &format!("ro-bind-try {src:?}: {e}"));
                    } else {
                        return Err(format!("ro-bind-try {src:?}: {e}").into());
                    }
                }
            }
            Op::Bind { src, dest } => {
                let src = src_of(src);
                let dest = dest_of(dest);
                ops::bind_mount(
                    &src,
                    &dest,
                    nix::mount::MsFlags::MS_BIND | nix::mount::MsFlags::MS_REC,
                )
                .map_err(|e| format!("bind {src:?}: {e}"))?;
            }
            Op::BindTry { src, dest } => {
                let src = src_of(src);
                let dest = dest_of(dest);
                if let Err(e) = ops::bind_mount(
                    &src,
                    &dest,
                    nix::mount::MsFlags::MS_BIND | nix::mount::MsFlags::MS_REC,
                ) {
                    if !src.exists() {
                        diag(
                            lp,
                            4,
                            &format!("bind-try: source {src:?} missing, skipping"),
                        );
                    } else if soft {
                        diag(lp, 4, &format!("bind-try {src:?}: {e}"));
                    } else {
                        return Err(format!("bind-try {src:?}: {e}").into());
                    }
                }
            }
            Op::DevBind { src, dest } => {
                let src = src_of(src);
                let dest = dest_of(dest);
                ops::dev_bind_mount_opts(&src, &dest, soft)
                    .map_err(|e| format!("dev-bind {src:?}: {e}"))?;
            }
            Op::DevBindTry { src, dest } => {
                let src = src_of(src);
                let dest = dest_of(dest);
                if let Err(e) = ops::dev_bind_mount_opts(&src, &dest, soft) {
                    if !src.exists() {
                        diag(
                            lp,
                            4,
                            &format!("dev-bind-try: source {src:?} missing, skipping"),
                        );
                    } else if soft {
                        diag(lp, 4, &format!("dev-bind-try {src:?}: {e}"));
                    } else {
                        return Err(format!("dev-bind-try {src:?}: {e}").into());
                    }
                }
            }
            Op::Tmpfs { dest, size } => {
                let dest = dest_of(dest);
                let sz = size.or(pending_size.take());
                let mode = pending_perms.take().unwrap_or(0o755);
                ops::mount_tmpfs_full(&dest, sz, mode, file_label)
                    .map_err(|e| format!("tmpfs {dest:?}: {e}"))?;
            }
            Op::Proc { dest } => {
                let dest = dest_of(dest);
                let host_proc = oldroot.map(|o| o.join("proc"));
                ops::mount_proc(&dest, unshare_pid, host_proc.as_deref())
                    .map_err(|e| format!("proc {dest:?}: {e}"))?;
            }
            Op::Dev { dest } => {
                let dest = dest_of(dest);
                let dev_src = oldroot.map(|o| o.join("dev"));
                let tty = host_tty.map(|t| match oldroot {
                    Some(old) if t.is_absolute() => old.join(strip_root(t)),
                    _ => t.to_path_buf(),
                });
                ops::mount_dev_with_console(&dest, tty.as_deref(), dev_src.as_deref())
                    .map_err(|e| format!("dev {dest:?}: {e}"))?;
            }
            Op::Mqueue { dest } => {
                let dest = dest_of(dest);
                ops::mount_mqueue(&dest).map_err(|e| format!("mqueue {dest:?}: {e}"))?;
            }
            Op::Dir { dest, perms } => {
                let dest = dest_of(dest);
                let p = perms.or(pending_perms.take()).unwrap_or(0o755);
                ops::mkdir_with_perms(&dest, p).map_err(|e| format!("dir {dest:?}: {e}"))?;
            }
            Op::File { fd, dest } => {
                let dest = dest_of(dest);
                let mode = pending_perms.take().unwrap_or(0o644);
                ops::make_file_from_fd_with_mode(&dest, *fd, mode)
                    .map_err(|e| format!("file {dest:?}: {e}"))?;
                // bwrap close_ops_fd: take ownership of setup FDs.
                unsafe { libc::close(*fd) };
            }
            Op::BindData { fd, dest } => {
                let dest = dest_of(dest);
                let mode = pending_perms.take().unwrap_or(0o644);
                // Write payload beside dest, bind (non-recursive — file), unlink.
                let tmp = dest.with_extension("pw-bind-data");
                ops::make_file_from_fd_with_mode(&tmp, *fd, mode)
                    .map_err(|e| format!("bind-data prepare {dest:?}: {e}"))?;
                ops::bind_mount(&tmp, &dest, nix::mount::MsFlags::MS_BIND)
                    .map_err(|e| format!("bind-data {dest:?}: {e}"))?;
                let _ = nix::unistd::unlink(&tmp);
                unsafe { libc::close(*fd) };
            }
            Op::RoBindData { fd, dest } => {
                let dest = dest_of(dest);
                let mode = pending_perms.take().unwrap_or(0o644);
                let tmp = dest.with_extension("pw-ro-bind-data");
                ops::make_file_from_fd_with_mode(&tmp, *fd, mode)
                    .map_err(|e| format!("ro-bind-data prepare {dest:?}: {e}"))?;
                // Non-recursive bind + RO remount (ro_bind_mount uses MS_REC which
                // is wrong for a plain file payload).
                ops::bind_mount(&tmp, &dest, nix::mount::MsFlags::MS_BIND)
                    .map_err(|e| format!("ro-bind-data bind {dest:?}: {e}"))?;
                ops::remount_ro(&dest)
                    .map_err(|e| format!("ro-bind-data remount-ro {dest:?}: {e}"))?;
                let _ = nix::unistd::unlink(&tmp);
                unsafe { libc::close(*fd) };
            }
            Op::Symlink { src, dest } => {
                let dest = dest_of(dest);
                ops::make_symlink(src, &dest).map_err(|e| format!("symlink {dest:?}: {e}"))?;
            }
            Op::RemountRo { dest } => {
                let dest = dest_of(dest);
                ops::remount_ro(&dest).map_err(|e| format!("remount-ro {dest:?}: {e}"))?;
            }
            Op::BindFd { fd, dest } => {
                let dest = dest_of(dest);
                let src = resolve_bind_fd(*fd, oldroot)?;
                // File/dir bind via fd: never MS_REC on the fd symlink itself.
                ops::bind_mount(&src, &dest, nix::mount::MsFlags::MS_BIND)
                    .map_err(|e| format!("bind-fd {dest:?}: {e}"))?;
                unsafe { libc::close(*fd) };
            }
            Op::RoBindFd { fd, dest } => {
                let dest = dest_of(dest);
                let src = resolve_bind_fd(*fd, oldroot)?;
                // Non-recursive: fd targets are often files; MS_REC yields EINVAL.
                ops::bind_mount(&src, &dest, nix::mount::MsFlags::MS_BIND)
                    .map_err(|e| format!("ro-bind-fd bind {dest:?}: {e}"))?;
                ops::remount_ro(&dest)
                    .map_err(|e| format!("ro-bind-fd remount-ro {dest:?}: {e}"))?;
                unsafe { libc::close(*fd) };
            }
            Op::Chmod { perms, path } => {
                let path = dest_of(path);
                ops::chmod(&path, *perms).map_err(|e| format!("chmod {path:?}: {e}"))?;
            }
            Op::Overlay { upper, work, dest } => {
                if overlay_srcs.is_empty() {
                    return Err("--overlay requires at least one --overlay-src".into());
                }
                let dest = dest_of(dest);
                let upper = src_of(upper);
                let work = src_of(work);
                let lowers: Vec<&Path> = overlay_srcs.iter().map(|p| p.as_path()).collect();
                ops::mount_overlay_rw(&dest, &lowers, &upper, &work)
                    .map_err(|e| format!("overlay {dest:?}: {e}"))?;
                overlay_srcs.clear();
            }
            Op::TmpOverlay { dest } => {
                if overlay_srcs.is_empty() {
                    return Err("--tmp-overlay requires at least one --overlay-src".into());
                }
                let dest = dest_of(dest);
                let lowers: Vec<&Path> = overlay_srcs.iter().map(|p| p.as_path()).collect();
                // After pivot_root(/tmp, oldroot), pre-created dirs are at /.
                let tmp_base = Path::new("/");
                ops::mount_tmp_overlay(&dest, &lowers, tmp_base, tmp_overlay_idx)
                    .map_err(|e| format!("tmp-overlay {dest:?}: {e}"))?;
                tmp_overlay_idx += 1;
                overlay_srcs.clear();
            }
            Op::RoOverlay { dest } => {
                // bwrap: --ro-overlay needs ≥2 lower layers
                if overlay_srcs.len() < 2 {
                    return Err("--ro-overlay requires at least two --overlay-src".into());
                }
                let dest = dest_of(dest);
                let lowers: Vec<&Path> = overlay_srcs.iter().map(|p| p.as_path()).collect();
                ops::mount_overlay_ro(&dest, &lowers)
                    .map_err(|e| format!("ro-overlay {dest:?}: {e}"))?;
                overlay_srcs.clear();
            }
            // Non-mount ops are handled elsewhere.
            _ => {}
        }
    }
    if !overlay_srcs.is_empty() {
        return Err(
            "--overlay-src must be followed by --overlay, --tmp-overlay, or --ro-overlay".into(),
        );
    }
    // bwrap rejects dangling modifiers after the last consuming op.
    if pending_size.is_some() {
        return Err("--size must be followed by --tmpfs".into());
    }
    if pending_perms.is_some() {
        return Err("--perms must be followed by an option that creates a file".into());
    }
    Ok(())
}

/// Strip a leading `/` from a path so it can be joined under the workdir.
fn strip_root(p: &Path) -> PathBuf {
    p.strip_prefix("/").unwrap_or(p).to_path_buf()
}

/// Resolve `--bind-fd` / `--ro-bind-fd` to a path mountable after the first pivot.
///
/// Directly binding `/proc/self/fd/N` (or `/oldroot/proc/self/fd/N`) often fails
/// with EINVAL. Instead read the fd symlink and, when `oldroot` is set, prefix
/// absolute host targets with `/oldroot` so they remain reachable.
fn resolve_bind_fd(fd: i32, oldroot: Option<&Path>) -> Result<PathBuf, Error> {
    let link_path = match oldroot {
        Some(old) => old.join(format!("proc/self/fd/{fd}")),
        None => PathBuf::from(format!("/proc/self/fd/{fd}")),
    };
    let target = std::fs::read_link(&link_path)
        .map_err(|e| format!("bind-fd: read_link {link_path:?}: {e}"))?;
    if target.is_absolute() {
        Ok(match oldroot {
            Some(old) => old.join(strip_root(&target)),
            None => target,
        })
    } else {
        // Relative targets (rare) are used as-is.
        Ok(target)
    }
}

/// Build the final environment vector from --setenv/--unsetenv/--clearenv.
///
/// bwrap applies env ops in command-line order: a `--clearenv` clears at the
/// point it appears, and later `--setenv`/`--unsetenv` apply after it. We
/// preserve that ordering by walking `config.ops` once and mutating a single
/// map in sequence.
fn build_env(config: &Config) -> Vec<(CString, CString)> {
    // Start from the current environment; each --clearenv resets to {PWD}.
    let mut env_map: std::collections::HashMap<String, String> = std::env::vars().collect();
    for op in &config.ops {
        match op {
            Op::Clearenv => {
                // bwrap --clearenv keeps PWD.
                env_map.clear();
                if let Ok(pwd) = std::env::var("PWD") {
                    env_map.insert("PWD".to_string(), pwd);
                }
            }
            Op::SetEnv { key, value } => {
                env_map.insert(key.clone(), value.clone());
            }
            Op::UnsetEnv { key } => {
                env_map.remove(key);
            }
            _ => {}
        }
    }

    env_map
        .into_iter()
        .filter_map(|(k, v)| {
            let kc = CString::new(k).ok()?;
            let vc = CString::new(v).ok()?;
            Some((kc, vc))
        })
        .collect()
}

fn apply_env(env: &[(CString, CString)]) -> Result<(), Error> {
    // Clear everything not in our list, then set our list. These are
    // unsafe in edition 2024 because they mutate the process environment,
    // which is fine here since we're about to exec.
    for (k, _) in std::env::vars_os() {
        unsafe { std::env::remove_var(k) };
    }
    for (k, v) in env {
        unsafe {
            std::env::set_var(
                std::ffi::OsStr::from_bytes(k.as_bytes()),
                std::ffi::OsStr::from_bytes(v.as_bytes()),
            );
        }
    }
    Ok(())
}

fn exec_command(command: &[String], argv0: Option<&str>) -> Result<(), Error> {
    let program = &command[0];
    let prog_c = CString::new(program.as_str()).map_err(|e| format!("bad program name: {e}"))?;

    // Build argv. If --argv0 was given, use it as argv[0] but still look
    // up the program by its original path.
    let argv_c: Vec<CString> = if let Some(a0) = argv0 {
        let mut v = Vec::with_capacity(command.len());
        v.push(CString::new(a0).unwrap());
        for s in &command[1..] {
            v.push(CString::new(s.as_str()).unwrap());
        }
        v
    } else {
        command
            .iter()
            .map(|s| CString::new(s.as_str()).unwrap())
            .collect()
    };

    let env_c: Vec<CString> = std::env::vars_os()
        .filter_map(|(k, v)| {
            let mut bytes = k.as_bytes().to_vec();
            bytes.push(b'=');
            bytes.extend_from_slice(v.as_bytes());
            CString::new(bytes).ok()
        })
        .collect();

    nix::unistd::execvpe(&prog_c, &argv_c, &env_c).map_err(|e| format!("exec {program}: {e}"))?;
    Ok(())
}

/// Write uid_map/gid_map for `child` after it has unshared a user namespace.
///
/// Mirrors bubblewrap's `write_uid_gid_map` (map_root=false path):
/// - deny setgroups first (required for unprivileged gid_map writes)
/// - map `sandbox_uid`/`sandbox_gid` onto the parent's real uid/gid
fn write_child_maps(
    child: nix::unistd::Pid,
    parent_uid: nix::unistd::Uid,
    parent_gid: nix::unistd::Gid,
    sandbox_uid: u32,
    sandbox_gid: u32,
    map_root: bool,
) -> Result<(), Error> {
    let pid = child.as_raw();
    let setgroups = format!("/proc/{pid}/setgroups");
    // Ignore ENOENT for ancient kernels without setgroups.
    match std::fs::write(&setgroups, "deny\n") {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(
                "permission denied writing setgroups: unprivileged user namespaces may be restricted                  (check kernel.apparmor_restrict_unprivileged_userns or run as root)"
                    .into(),
            );
        }
        Err(e) => return Err(format!("write {setgroups}: {e}").into()),
    }

    // bwrap write_uid_gid_map: when map_root and sandbox uid is non-zero while
    // parent is non-root, also map overflowuid -> 0 so a root identity exists
    // in the ns (needed for some privileged setup). Unprivileged writers may
    // only map their own uid — map_root is only valid for privileged parents.
    let uid_body = if map_root && parent_uid.as_raw() != 0 && sandbox_uid != 0 {
        let ov = ops::overflow_uid();
        format!("0 {ov} 1\n{sandbox_uid} {} 1\n", parent_uid.as_raw())
    } else {
        format!("{sandbox_uid} {} 1\n", parent_uid.as_raw())
    };
    let gid_body = if map_root && parent_gid.as_raw() != 0 && sandbox_gid != 0 {
        let ov = ops::overflow_gid();
        format!("0 {ov} 1\n{sandbox_gid} {} 1\n", parent_gid.as_raw())
    } else {
        format!("{sandbox_gid} {} 1\n", parent_gid.as_raw())
    };

    let uid_map = format!("/proc/{pid}/uid_map");
    std::fs::write(&uid_map, uid_body).map_err(|e| format!("write {uid_map}: {e}"))?;
    let gid_map = format!("/proc/{pid}/gid_map");
    std::fs::write(&gid_map, gid_body).map_err(|e| format!("write {gid_map}: {e}"))?;
    Ok(())
}

/// Parent-side --info-fd / --json-status-fd writer (bwrap dumps child-pid + ns ids).
/// When `close_after` is true the fd is closed (info-fd). json-status-fd stays
/// open so the exit event can be written later.
fn write_parent_info_fd(
    fd: i32,
    child_pid: i32,
    json: bool,
    close_after: bool,
) -> Result<(), Error> {
    let mut body = if json {
        format!("{{ \"child-pid\": {child_pid}")
    } else {
        format!("{{\n    \"child-pid\": {child_pid}")
    };
    for name in ["cgroup", "ipc", "mnt", "net", "pid", "uts"] {
        if let Some(id) = read_ns_inode(child_pid, name) {
            if json {
                body.push_str(&format!(", \"{name}-namespace\": {id}"));
            } else {
                body.push_str(&format!(",\n    \"{name}-namespace\": {id}"));
            }
        }
    }
    if json {
        body.push_str(" }\n");
    } else {
        body.push_str("\n}\n");
    }
    write_all_fd(fd, body.as_bytes()).map_err(|e| format!("info-fd/json-status-fd write: {e}"))?;
    if close_after {
        unsafe { libc::close(fd) };
    }
    Ok(())
}

fn read_ns_inode(pid: i32, name: &str) -> Option<u64> {
    let path = format!("/proc/{pid}/ns/{name}");
    std::fs::metadata(path).ok().map(|m| {
        use std::os::unix::fs::MetadataExt;
        m.ino()
    })
}

/// Report child exit on --json-status-fd (bwrap `report_child_exit_status`).
/// Only emit if setup-finished pipe delivered exactly one byte.
fn report_json_exit(json_fd: i32, setup_fd: i32, code: u8) -> Result<(), Error> {
    let mut data = [0u8; 2];
    let n = unsafe { libc::read(setup_fd, data.as_mut_ptr() as *mut _, data.len()) };
    unsafe { libc::close(setup_fd) };
    if n < 0 {
        unsafe { libc::close(json_fd) };
        return Err(format!(
            "json-status setup read: {}",
            std::io::Error::last_os_error()
        )
        .into());
    }
    if n != 1 {
        unsafe { libc::close(json_fd) };
        return Ok(());
    }
    let body = format!("{{ \"exit-code\": {code} }}\n");
    let result = write_all_fd(json_fd, body.as_bytes())
        .map_err(|e| format!("json-status-fd exit write: {e}"));
    unsafe { libc::close(json_fd) };
    result.map_err(Into::into)
}

fn write_all_fd(fd: i32, bytes: &[u8]) -> Result<(), String> {
    let mut written = 0usize;
    while written < bytes.len() {
        let n = unsafe {
            libc::write(
                fd,
                bytes[written..].as_ptr() as *const _,
                bytes.len() - written,
            )
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        if n == 0 {
            return Err("short write".into());
        }
        written += n as usize;
    }
    Ok(())
}

/// Appended when a failure is most likely Ubuntu's AppArmor userns restriction.
const USERNS_HINT: &str = "If AppArmor is restricting unprivileged user namespaces \
     (kernel.apparmor_restrict_unprivileged_userns=1), install the bundled profile \
     (see README) or run as root.";

/// Translate mount-related errors into actionable messages.
fn mount_err(what: &str, e: impl std::fmt::Display) -> Error {
    let msg = e.to_string();
    if msg.contains("EACCES") || msg.contains("Permission denied") || msg.contains("EPERM") {
        format!("{what}: {e}. {USERNS_HINT}").into()
    } else {
        format!("{what}: {e}").into()
    }
}

/// Same, for net-namespace setup. Under the kernel's `unprivileged_userns`
/// AppArmor profile CAP_NET_ADMIN is denied, and configuring loopback then
/// surfaces as EIO rather than EPERM — so match that here without loosening
/// `mount_err`, where EIO can be a genuine I/O error.
fn netns_err(what: &str, e: impl std::fmt::Display) -> String {
    let msg = e.to_string();
    if msg.contains("EIO")
        || msg.contains("Input/output error")
        || msg.contains("EACCES")
        || msg.contains("Permission denied")
        || msg.contains("EPERM")
    {
        format!("{what}: {e}. {USERNS_HINT}")
    } else {
        format!("{what}: {e}")
    }
}

/// Close all fds > 2 except those listed in `keep`.
fn close_extra_fds(keep: &[i32]) {
    let upper = if let Ok(dir) = std::fs::read_dir("/proc/self/fd") {
        let mut max = 32i32;
        for ent in dir.flatten() {
            if let Ok(n) = ent.file_name().to_string_lossy().parse::<i32>()
                && n > max
            {
                max = n;
            }
        }
        max
    } else {
        1024
    };
    for fd in 3..=upper {
        if keep.contains(&fd) {
            continue;
        }
        unsafe { libc::close(fd) };
    }
}

/// Parent-side monitor matching bwrap `monitor_child`.
///
/// Uses `signalfd(SIGCHLD)` + `poll` on the eventfd (command exit from pid1)
/// and the signalfd (intermediate child / setup death). Prefers the eventfd
/// status when present so callers see the sandboxed command's exit code.
fn monitor_child(
    child: nix::unistd::Pid,
    event_fd: i32,
    setup_finished_fd: Option<i32>,
    json_status_fd: Option<i32>,
) -> Result<RunOutcome, Error> {
    // Block SIGCHLD so it is delivered via signalfd, not as an async signal.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGCHLD);
        if libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
            return Err(format!("sigprocmask: {}", std::io::Error::last_os_error()).into());
        }
    }

    let signal_fd = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGCHLD);
        libc::signalfd(-1, &set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK)
    };
    if signal_fd < 0 {
        return Err(format!("signalfd: {}", std::io::Error::last_os_error()).into());
    }

    let mut outcome_from_event: Option<RunOutcome> = None;
    let mut outcome_from_wait: Option<RunOutcome> = None;

    loop {
        // poll(eventfd, signalfd)
        let mut fds = [
            libc::pollfd {
                fd: event_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: signal_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let pr = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if pr < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            unsafe {
                libc::close(signal_fd);
                libc::close(event_fd);
            }
            return Err(format!("poll: {err}").into());
        }

        // Always prefer eventfd (pid1 reported the real command status).
        if fds[0].revents != 0 {
            match ops::eventfd_read(event_fd) {
                Ok(Some(val)) => {
                    outcome_from_event = Some(decode_event_outcome(val));
                }
                Ok(None) => {}
                Err(e) => {
                    // EAGAIN is fine on edge trigger races.
                    if e != nix::Error::EAGAIN {
                        // ignore other read errors; fall through to waitpid
                    }
                }
            }
        }

        if fds[1].revents != 0 {
            // Drain signalfd (layout varies by libc; just read into a byte buf).
            let mut buf = [0u8; 128];
            loop {
                let n = unsafe { libc::read(signal_fd, buf.as_mut_ptr() as *mut _, buf.len()) };
                if n < 0 {
                    let err = nix::errno::Errno::last();
                    if err == nix::Error::EAGAIN || err == nix::Error::EWOULDBLOCK {
                        break;
                    }
                    if err == nix::Error::EINTR {
                        continue;
                    }
                    break;
                }
                if n == 0 {
                    break;
                }
            }

            // Reap any exited children (may compress multiple SIGCHLDs).
            loop {
                match waitpid(None, Some(nix::sys::wait::WaitPidFlag::WNOHANG)) {
                    Ok(WaitStatus::Exited(pid, c)) => {
                        if pid == child {
                            outcome_from_wait = Some(RunOutcome::Exited(c as u8));
                        }
                    }
                    Ok(WaitStatus::Signaled(pid, sig, _)) => {
                        if pid == child {
                            outcome_from_wait = Some(RunOutcome::Signaled(sig as i32));
                        }
                    }
                    Ok(WaitStatus::StillAlive) => break,
                    Ok(_) => continue,
                    Err(nix::Error::ECHILD) => break,
                    Err(nix::Error::EINTR) => continue,
                    Err(_) => break,
                }
            }
        }

        if outcome_from_event.is_some() || outcome_from_wait.is_some() {
            // PID1 publishes the command status before it exits. After reaping
            // PID1, a blocking read therefore has a deterministic producer
            // boundary and avoids a scheduler-dependent grace period.
            if outcome_from_event.is_none() && outcome_from_wait.is_some() {
                match ops::eventfd_read(event_fd) {
                    Ok(Some(val)) => outcome_from_event = Some(decode_event_outcome(val)),
                    Ok(None) => {}
                    Err(nix::Error::EAGAIN) => {}
                    Err(e) => return Err(format!("eventfd read: {e}").into()),
                }
            }
            break;
        }
    }

    unsafe {
        libc::close(signal_fd);
        libc::close(event_fd);
    }

    let outcome = outcome_from_event
        .or(outcome_from_wait)
        .unwrap_or(RunOutcome::Exited(255));

    if let (Some(jfd), Some(sfd)) = (json_status_fd, setup_finished_fd) {
        report_json_exit(jfd, sfd, outcome.status_code())?;
    } else if let Some(sfd) = setup_finished_fd {
        unsafe { libc::close(sfd) };
    }

    Ok(outcome)
}

const EVENT_SIGNAL_FLAG: u64 = 1 << 32;

fn encode_event_outcome(outcome: RunOutcome) -> u64 {
    match outcome {
        RunOutcome::Exited(code) => code as u64,
        RunOutcome::Signaled(signal) => EVENT_SIGNAL_FLAG | signal as u64,
    }
}

fn decode_event_outcome(value: u64) -> RunOutcome {
    if value & EVENT_SIGNAL_FLAG != 0 {
        RunOutcome::Signaled((value & 0xff) as i32)
    } else {
        RunOutcome::Exited((value & 0xff) as u8)
    }
}

/// Arrange for the current process to receive SIGKILL when its parent dies
/// (bubblewrap uses SIGKILL via PR_SET_PDEATHSIG).
///
/// After arming the signal, re-check that the parent is still alive to close
/// the classic PDEATHSIG race (parent exits between fork and prctl).
fn set_death_signal() {
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::SIGKILL as libc::c_ulong,
            0,
            0,
            0,
        )
    };
    if rc != 0 {
        eprintln!(
            "{}: prctl(PR_SET_PDEATHSIG): {}",
            prog(),
            std::io::Error::last_os_error()
        );
        std::process::exit(1);
    }
    // Race: parent may have already died before the prctl took effect.
    if unsafe { libc::getppid() } == 1 {
        let _ = unsafe { libc::raise(libc::SIGKILL) };
        std::process::exit(128 + libc::SIGKILL);
    }
}

#[cfg(test)]
mod outcome_tests {
    use super::{
        RunOutcome, clone_with_try_fallback, decode_event_outcome, encode_event_outcome,
        report_json_exit, validate_user_fds,
    };
    use crate::cli::Config;

    #[test]
    fn event_outcome_round_trips_exit_and_signal() {
        for outcome in [RunOutcome::Exited(42), RunOutcome::Signaled(libc::SIGTERM)] {
            assert_eq!(decode_event_outcome(encode_event_outcome(outcome)), outcome);
        }
    }

    #[test]
    fn clone_try_fallback_removes_optional_flags_only() {
        let user = libc::CLONE_NEWUSER as libc::c_ulong;
        let cgroup = libc::CLONE_NEWCGROUP as libc::c_ulong;
        let mount = libc::CLONE_NEWNS as libc::c_ulong;
        let initial = user | cgroup | mount;
        let mut seen = Vec::new();
        let result = clone_with_try_fallback(initial, true, true, |flags| {
            seen.push(flags);
            if flags & (user | cgroup) == 0 {
                Ok(123)
            } else {
                Err(nix::Error::EPERM)
            }
        })
        .unwrap();
        assert_eq!(result, (123, mount));
        assert_eq!(
            seen,
            vec![initial, initial & !user, initial & !cgroup, mount]
        );
    }

    #[test]
    fn clone_try_fallback_does_not_hide_unexpected_errors() {
        let user = libc::CLONE_NEWUSER as libc::c_ulong;
        let mut calls = 0;
        let error = clone_with_try_fallback(user, true, false, |_| {
            calls += 1;
            Err(nix::Error::ENOMEM)
        })
        .unwrap_err();
        assert_eq!(error, nix::Error::ENOMEM);
        assert_eq!(calls, 1);
    }

    #[test]
    fn clone_without_try_never_retries() {
        let user = libc::CLONE_NEWUSER as libc::c_ulong;
        let mut calls = 0;
        let error = clone_with_try_fallback(user, false, false, |_| {
            calls += 1;
            Err(nix::Error::EPERM)
        })
        .unwrap_err();
        assert_eq!(error, nix::Error::EPERM);
        assert_eq!(calls, 1);
    }

    #[test]
    fn closed_user_fd_is_rejected_before_setup() {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        let config = Config {
            ops: vec![crate::cli::Op::InfoFd { fd: fds[1] }],
            command: vec!["/bin/true".into()],
            not_a_security_boundary: false,
            level_prefix: false,
        };
        assert!(validate_user_fds(&config).is_err());
    }

    #[test]
    fn json_exit_write_failure_is_reported() {
        let mut status_pipe = [0i32; 2];
        let mut setup_pipe = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(status_pipe.as_mut_ptr()) }, 0);
        assert_eq!(unsafe { libc::pipe(setup_pipe.as_mut_ptr()) }, 0);
        unsafe {
            libc::close(status_pipe[0]);
            assert_eq!(libc::write(setup_pipe[1], [1u8].as_ptr().cast(), 1), 1);
            libc::close(setup_pipe[1]);
        }
        let old = unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
        let result = report_json_exit(status_pipe[1], setup_pipe[0], 7);
        unsafe { libc::signal(libc::SIGPIPE, old) };
        assert!(result.is_err());
    }

    #[test]
    fn json_exit_requires_setup_sentinel() {
        let mut status_pipe = [0i32; 2];
        let mut setup_pipe = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(status_pipe.as_mut_ptr()) }, 0);
        assert_eq!(unsafe { libc::pipe(setup_pipe.as_mut_ptr()) }, 0);
        unsafe { libc::close(setup_pipe[1]) };
        assert!(report_json_exit(status_pipe[1], setup_pipe[0], 7).is_ok());
        let mut byte = [0u8; 1];
        assert_eq!(
            unsafe { libc::read(status_pipe[0], byte.as_mut_ptr().cast(), 1) },
            0
        );
        unsafe { libc::close(status_pipe[0]) };
    }
}
