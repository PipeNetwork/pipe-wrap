#![allow(dead_code)]

//! Low-level syscall operations used to construct the sandbox.
//!
//! These are thin wrappers over the `nix`/`libc` interfaces, returning
//! `nix::Result` (aliased here as `Result`). The sandbox module sequences
//! them according to the parsed [`crate::cli::Op`] list.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use nix::errno::Errno;
use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::sys::stat::{Mode, mknod};
use nix::unistd::{Uid, symlinkat};

/// Kernel `MS_SILENT` (not always exposed by nix). Suppresses mount printk noise.
const MS_SILENT: MsFlags = MsFlags::from_bits_truncate(0x8000);

/// Kernel `MS_MGC_VAL` — legacy mount magic; bwrap still ORs this on overlays.
const MS_MGC_VAL: MsFlags = MsFlags::from_bits_truncate(0xC0ED_0000);

#[inline]
fn silent(flags: MsFlags) -> MsFlags {
    flags | MS_SILENT
}

#[inline]
fn overlay_flags(extra: MsFlags) -> MsFlags {
    silent(MS_MGC_VAL | extra)
}

pub type Result<T> = std::result::Result<T, nix::Error>;

/// Convert a `Path` to a `CString`, failing on interior NULs.
fn c(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| nix::Error::EINVAL)
}

/// Create a directory, creating parents as needed (like `mkdir -p`).
pub fn mkdir_p(path: &Path) -> Result<()> {
    mkdir_p_with_mode(path, 0o755)
}

/// Create a directory tree with the given mode for newly created parents.
///
/// When `mode` has group/other bits zeroed (as bwrap does when `--perms`
/// restricts them), newly-created parents inherit that restriction.
pub fn mkdir_p_with_mode(path: &Path, mode: u32) -> Result<()> {
    use std::path::Component;
    let mut acc = std::path::PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => acc.push(p.as_os_str()),
            Component::RootDir => acc.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                acc.pop();
            }
            Component::Normal(p) => acc.push(p),
        }
        if acc.as_os_str().is_empty() {
            continue;
        }
        // Best-effort mkdir; ignore EEXIST.
        match nix::unistd::mkdir(&acc, Mode::from_bits_truncate(mode)) {
            Ok(()) => {}
            Err(Errno::EEXIST) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Bind-mount `src` onto `dest` with the given flags.
///
/// Callers should pass `MS_BIND | MS_REC` for directory binds (bubblewrap
/// always binds recursively so covered host mounts cannot be escaped).
pub fn bind_mount(src: &Path, dest: &Path, flags: MsFlags) -> Result<()> {
    // Ensure the destination exists so the mount succeeds.
    ensure_bind_dest(src, dest)?;
    mount(Some(src), dest, None::<&str>, silent(flags), None::<&str>)
}

/// Ensure `dest` exists with the right type for a bind of `src`.
///
/// Matches bwrap `ensure_dir` / `ensure_file`:
/// - directory bind → dest must be a directory (mkdir parents as needed)
/// - file bind → dest must be a non-directory (create empty file if missing)
/// - wrong type → `ENOTDIR` / fail rather than silently mounting over a dir
fn ensure_bind_dest(src: &Path, dest: &Path) -> Result<()> {
    if src.is_dir() {
        ensure_dir(dest, 0o755)
    } else {
        ensure_file(dest, 0o444)
    }
}

/// bwrap `ensure_dir`: dest must exist as a directory (follow symlinks via stat).
pub fn ensure_dir(path: &Path, mode: u32) -> Result<()> {
    match std::fs::metadata(path) {
        Ok(meta) => {
            if meta.is_dir() {
                Ok(())
            } else {
                Err(Errno::ENOTDIR)
            }
        }
        Err(_) => {
            // Missing (or dangling symlink target): create directory tree.
            mkdir_p_with_mode(path, mode)
        }
    }
}

/// bwrap `ensure_file`: any non-directory is acceptable as a file bind point.
/// Creates an empty regular file (mode typically 0444) when missing.
pub fn ensure_file(path: &Path, mode: u32) -> Result<()> {
    match std::fs::metadata(path) {
        Ok(meta) => {
            if meta.is_dir() {
                Err(Errno::EISDIR)
            } else {
                Ok(())
            }
        }
        Err(_) => {
            if let Some(parent) = path.parent() {
                // Parents for file bind points are directories at 0755 (bwrap).
                mkdir_p_with_mode(parent, 0o755)?;
            }
            // Create leaf file; ignore EEXIST races.
            match nix::fcntl::open(
                path,
                nix::fcntl::OFlag::O_CREAT | nix::fcntl::OFlag::O_WRONLY,
                Mode::from_bits_truncate(mode),
            ) {
                Ok(fd) => {
                    let _ = nix::unistd::close(fd);
                    Ok(())
                }
                Err(Errno::EEXIST) => Ok(()),
                Err(e) => Err(e),
            }
        }
    }
}

/// Read-only recursive bind mount: bind, then RO-remount dest + all submounts.
///
/// Mirrors bubblewrap's bind-mount.c. `fail_open` is bwrap `BIND_FAIL_OPEN`
/// (`--not-a-security-boundary`): submount remount errors are ignored.
pub fn ro_bind_mount(src: &Path, dest: &Path) -> Result<()> {
    ro_bind_mount_opts(src, dest, false)
}

/// Like [`ro_bind_mount`] with explicit `fail_open` (BIND_FAIL_OPEN).
pub fn ro_bind_mount_opts(src: &Path, dest: &Path, fail_open: bool) -> Result<()> {
    bind_mount(src, dest, MsFlags::MS_BIND | MsFlags::MS_REC)?;
    remount_tree(
        dest,
        MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        true,
        fail_open,
    )
}

/// Device-capable recursive bind (keeps device nodes usable; still NOSUID).
pub fn dev_bind_mount(src: &Path, dest: &Path) -> Result<()> {
    dev_bind_mount_opts(src, dest, false)
}

/// Like [`dev_bind_mount`] with explicit `fail_open`.
pub fn dev_bind_mount_opts(src: &Path, dest: &Path, fail_open: bool) -> Result<()> {
    bind_mount(src, dest, MsFlags::MS_BIND | MsFlags::MS_REC)?;
    remount_tree(dest, MsFlags::MS_NOSUID, true, fail_open)
}

/// Remount an existing mount read-only (non-recursive; matches `--remount-ro`).
pub fn remount_ro(dest: &Path) -> Result<()> {
    let flags = MsFlags::MS_BIND | MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY;
    mount(
        None::<&str>,
        dest,
        None::<&str>,
        silent(flags),
        None::<&str>,
    )
}

/// Remount `dest` (and optionally every submount under it) with extra flags.
///
/// `fail_open` matches bwrap BIND_FAIL_OPEN: top-level remount always fails
/// hard; submount errors are ignored only when `fail_open` is true (or the
/// kernel returns EACCES, which bwrap always ignores for submounts).
fn remount_tree(dest: &Path, extra: MsFlags, recursive: bool, fail_open: bool) -> Result<()> {
    let resolved = std::fs::canonicalize(dest).unwrap_or_else(|_| dest.to_path_buf());
    let resolved_str = resolved.to_string_lossy().into_owned();

    let top_flags = MsFlags::MS_BIND | MsFlags::MS_REMOUNT | extra;
    mount(
        None::<&str>,
        &resolved,
        None::<&str>,
        silent(top_flags),
        None::<&str>,
    )?;

    if !recursive {
        return Ok(());
    }

    let info = match std::fs::read_to_string("/proc/self/mountinfo") {
        Ok(s) => s,
        Err(_) => return Ok(()),
    };

    let mut submounts: Vec<String> = Vec::new();
    for line in info.lines() {
        // mountinfo field 5 (0-based index 4) is the mountpoint. Paths may
        // contain octal escapes like \040 for space — decode them.
        let Some(mp) = mountinfo_mountpoint(line) else {
            continue;
        };
        if mp == resolved_str {
            continue;
        }
        let is_sub = if resolved_str == "/" {
            mp.starts_with('/') && mp != "/"
        } else {
            mp.starts_with(&resolved_str) && mp.as_bytes().get(resolved_str.len()) == Some(&b'/')
        };
        if is_sub {
            submounts.push(mp);
        }
    }

    // Deepest first.
    submounts.sort_by_key(|s| usize::MAX - s.len());
    for mp in submounts {
        let flags = MsFlags::MS_BIND | MsFlags::MS_REMOUNT | extra;
        if let Err(e) = mount(
            None::<&str>,
            Path::new(&mp),
            None::<&str>,
            silent(flags),
            None::<&str>,
        ) {
            // bwrap: EACCES on submount is always ignored (inaccessible).
            if e == Errno::EACCES {
                continue;
            }
            if fail_open {
                continue;
            }
            return Err(e);
        }
    }
    Ok(())
}

/// Extract and unescape the mountpoint (field 5) from a mountinfo line.
fn mountinfo_mountpoint(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let mut field = 0usize;
    let mut i = 0usize;
    let mut start = 0usize;
    while i < bytes.len() {
        if bytes[i] == b' ' {
            if field == 4 {
                return Some(unescape_mountinfo(&line[start..i]));
            }
            field += 1;
            i += 1;
            start = i;
            continue;
        }
        i += 1;
    }
    if field == 4 {
        return Some(unescape_mountinfo(&line[start..]));
    }
    None
}

fn unescape_mountinfo(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1].is_ascii_digit() {
            let n0 = b[i + 1].wrapping_sub(b'0') as u32;
            let n1 = b[i + 2].wrapping_sub(b'0') as u32;
            let n2 = b[i + 3].wrapping_sub(b'0') as u32;
            if n0 <= 7 && n1 <= 7 && n2 <= 7 {
                out.push(char::from_u32((n0 << 6) | (n1 << 3) | n2).unwrap_or('?'));
                i += 4;
                continue;
            }
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

/// Mount a fresh tmpfs at `dest` with optional size limit.
pub fn mount_tmpfs(dest: &Path) -> Result<()> {
    mount_tmpfs_with(dest, None)
}

/// Mount a fresh tmpfs at `dest` with optional size and mode.
pub fn mount_tmpfs_with(dest: &Path, size: Option<u64>) -> Result<()> {
    mount_tmpfs_full(dest, size, 0o755, None)
}

/// Mount a fresh tmpfs at `dest` with size, permission mode, and optional
/// SELinux mount context (bwrap `label_mount`).
pub fn mount_tmpfs_full(
    dest: &Path,
    size: Option<u64>,
    mode: u32,
    selinux_context: Option<&str>,
) -> Result<()> {
    mkdir_p_with_mode(dest, mode)?;
    let mut opts = format!("mode={mode:04o}");
    if let Some(bytes) = size {
        validate_tmpfs_size(bytes)?;
        opts.push_str(&format!(",size={bytes}"));
    }
    // bwrap label_mount: append context="..." when --file-label is set.
    if let Some(ctx) = selinux_context
        && selinux_enabled()
        && !ctx.is_empty()
    {
        // Escape double-quotes in the label for the mount option parser.
        let escaped = ctx.replace('\\', "\\\\").replace('"', "\\\"");
        opts.push_str(&format!(",context=\"{escaped}\""));
    }
    let opts_c = CString::new(opts).map_err(|_| nix::Error::EINVAL)?;
    mount(
        Some("tmpfs"),
        dest,
        Some("tmpfs"),
        silent(MsFlags::MS_NOSUID | MsFlags::MS_NODEV),
        Some(opts_c.as_c_str()),
    )
}

/// Mount a fresh mqueue at `dest`.
pub fn mount_mqueue(dest: &Path) -> Result<()> {
    mkdir_p(dest)?;
    mount(
        Some("mqueue"),
        dest,
        Some("mqueue"),
        silent(MsFlags::empty()),
        None::<&str>,
    )
}

/// Mount procfs at `dest`.
///
/// When the sandbox has its own PID namespace (`unshare_pid`), mount a fresh
/// procfs. Otherwise bind-mount the host's proc (from `host_proc`, default
/// `/proc`, or `/oldroot/proc` after pivot) like bubblewrap.
pub fn mount_proc(dest: &Path, unshare_pid: bool, host_proc: Option<&Path>) -> Result<()> {
    mkdir_p(dest)?;
    if unshare_pid {
        mount(
            Some("proc"),
            dest,
            Some("proc"),
            silent(MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC | MsFlags::MS_NODEV),
            None::<&str>,
        )?;
    } else {
        // Share the host pid ns — bind the host procfs (bwrap: oldroot/proc).
        let host = host_proc.unwrap_or(Path::new("/proc"));
        bind_mount(host, dest, MsFlags::MS_BIND | MsFlags::MS_REC)?;
    }

    // Cover sensitive /proc subtrees that can be writable for root in a
    // userns (bwrap cover_proc_dirs). Remount RO in place when writable.
    cover_proc_dirs(dest)?;
    Ok(())
}

/// Remount sensitive `/proc` subdirs read-only when they are writable.
///
/// Matches bubblewrap's `cover_proc_dirs[] = { sys, sysrq-trigger, irq, bus }`.
fn cover_proc_dirs(proc_dest: &Path) -> Result<()> {
    for name in ["sys", "sysrq-trigger", "irq", "bus"] {
        let subdir = proc_dest.join(name);
        // access(W_OK): skip if already RO, missing, or on a RO fs.
        let cstr = match c(&subdir) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let writable = unsafe { libc::access(cstr.as_ptr(), libc::W_OK) == 0 };
        if !writable {
            continue;
        }
        // Bind-mount the dir onto itself then remount RO (bwrap BIND_READONLY).
        // fail_open=true matches soft-fail for stubborn submounts.
        let _ = ro_bind_mount_opts(&subdir, &subdir, true);
    }
    Ok(())
}

/// Mount a fresh tmpfs-backed /dev at `dest` and populate basic device nodes.
///
/// Device numbers match the Linux defaults used by bubblewrap:
///   null=1:3, zero=1:5, full=1:7, random=1:8, urandom=1:9, tty=5:0
///
/// When `host_tty` is `Some`, also create `/dev/console` as a device bind of
/// that host tty (bwrap binds the pre-sandbox `ttyname(1)` path).
pub fn mount_dev(dest: &Path) -> Result<()> {
    mount_dev_with_console(dest, None, None)
}

/// Like [`mount_dev`] with optional console tty and host `/dev` directory.
///
/// `host_dev` is typically `/oldroot/dev` after the first pivot (bwrap), or
/// `/dev` when running without a mount namespace.
pub fn mount_dev_with_console(
    dest: &Path,
    host_tty: Option<&Path>,
    host_dev: Option<&Path>,
) -> Result<()> {
    mkdir_p(dest)?;
    mount(
        Some("tmpfs"),
        dest,
        Some("tmpfs"),
        silent(MsFlags::MS_NOSUID | MsFlags::MS_STRICTATIME),
        Some("mode=0755"),
    )?;
    let dir_mode = Mode::from_bits_truncate(0o755);
    let dev_mode = Mode::from_bits_truncate(0o666);
    let host_dev = host_dev.unwrap_or(Path::new("/dev"));

    // Prefer bind-mounting host device nodes (bwrap style via /oldroot/dev).
    // Fall back to mknod when the host node is unavailable.
    let mk =
        |maj: u64, min: u64| -> nix::sys::stat::dev_t { libc::makedev(maj as _, min as _) as _ };
    let devnodes: &[(&str, u64, u64)] = &[
        ("null", 1, 3),
        ("zero", 1, 5),
        ("full", 1, 7),
        ("random", 1, 8),
        ("urandom", 1, 9),
        ("tty", 5, 0),
    ];
    for (name, maj, min) in devnodes {
        let node_dest = dest.join(name);
        let host = host_dev.join(name);
        // Create a placeholder file then bind the host node over it.
        let _ = nix::fcntl::open(
            &node_dest,
            nix::fcntl::OFlag::O_CREAT | nix::fcntl::OFlag::O_WRONLY,
            Mode::from_bits_truncate(0o444),
        );
        if host.exists() && bind_mount(&host, &node_dest, MsFlags::MS_BIND).is_ok() {
            continue;
        }
        // Fallback: create the node directly (needs CAP_MKNOD).
        let _ = nix::unistd::unlink(&node_dest);
        mknod(
            &node_dest,
            nix::sys::stat::SFlag::S_IFCHR,
            dev_mode,
            mk(*maj, *min),
        )?;
    }

    // /dev/console — bind the caller's controlling tty when known (bwrap).
    if let Some(tty) = host_tty {
        let console = dest.join("console");
        let _ = nix::fcntl::open(
            &console,
            nix::fcntl::OFlag::O_CREAT | nix::fcntl::OFlag::O_WRONLY,
            Mode::from_bits_truncate(0o444),
        );
        if tty.exists() {
            let _ = bind_mount(tty, &console, MsFlags::MS_BIND);
        }
    }

    // /dev/pts — try mounting devpts; fall back to empty dir.
    let pts = dest.join("pts");
    nix::unistd::mkdir(&pts, dir_mode)?;
    let _ = mount(
        Some("devpts"),
        &pts,
        Some("devpts"),
        silent(MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC),
        Some("newinstance,ptmxmode=0666,mode=620"),
    );
    // /dev/ptmx -> pts/ptmx
    let _ = make_symlink(Path::new("pts/ptmx"), &dest.join("ptmx"));

    // /dev/shm directory (bwrap uses 0755; apps often remount a tmpfs here)
    let shm = dest.join("shm");
    nix::unistd::mkdir(&shm, Mode::from_bits_truncate(0o755))?;

    // Standard symlinks: /dev/fd -> /proc/self/fd, etc.
    make_symlink(Path::new("/proc/self/fd"), &dest.join("fd"))?;
    make_symlink(Path::new("/proc/self/fd/0"), &dest.join("stdin"))?;
    make_symlink(Path::new("/proc/self/fd/1"), &dest.join("stdout"))?;
    make_symlink(Path::new("/proc/self/fd/2"), &dest.join("stderr"))?;
    // Legacy /dev/core -> /proc/kcore (nspawn/docker/bwrap all do this).
    let _ = make_symlink(Path::new("/proc/kcore"), &dest.join("core"));

    Ok(())
}

/// Create a symlink `dest` -> `src`.
///
/// Matches bubblewrap: if `dest` already exists as a symlink to the same
/// target, succeed; if it exists as a non-symlink or a different symlink,
/// fail rather than silently replacing it.
pub fn make_symlink(src: &Path, dest: &Path) -> Result<()> {
    if let Some(parent) = dest.parent() {
        mkdir_p(parent)?;
    }
    let src_c = c(src)?;
    let dest_c = c(dest)?;
    match symlinkat(src_c.as_c_str(), None, dest_c.as_c_str()) {
        Ok(()) => Ok(()),
        Err(Errno::EEXIST) => match std::fs::read_link(dest) {
            Ok(existing) if existing.as_os_str() == src.as_os_str() => Ok(()),
            Ok(_) => Err(Errno::EEXIST),
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => Err(Errno::EEXIST),
            Err(e) => Err(Errno::from_raw(e.raw_os_error().unwrap_or(libc::EEXIST))),
        },
        Err(e) => Err(e),
    }
}

/// `pivot_root(new_root, put_old)` — first stage of the bwrap root dance.
pub fn pivot_root_to(new_root: &Path, put_old: &Path) -> Result<()> {
    let new_root_c = c(new_root)?;
    let put_old_c = c(put_old)?;
    let ret = unsafe {
        libc::syscall(
            libc::SYS_pivot_root,
            new_root_c.as_ptr(),
            put_old_c.as_ptr(),
        )
    };
    nix::errno::Errno::result(ret)?;
    Ok(())
}

/// Second-stage pivot used by bubblewrap: after `/newroot` holds the final
/// tree and the old host root has been detached, make `/newroot` into `/`
/// via `pivot_root(".", ".")` from inside it.
pub fn pivot_root_newroot_dot() -> Result<()> {
    let oldrootfd = nix::fcntl::open(
        "/",
        nix::fcntl::OFlag::O_DIRECTORY | nix::fcntl::OFlag::O_RDONLY,
        Mode::empty(),
    )?;
    chdir(Path::new("/newroot"))?;

    // pivot_root(".", ".") — works even though put_old == new_root.
    let dot = c(Path::new("."))?;
    let ret = unsafe { libc::syscall(libc::SYS_pivot_root, dot.as_ptr(), dot.as_ptr()) };
    nix::errno::Errno::result(ret)?;

    // fchdir back to the previous root and unmount it.
    let r = unsafe { libc::fchdir(oldrootfd) };
    nix::errno::Errno::result(r)?;
    umount2(".", MntFlags::MNT_DETACH)?;
    chdir(Path::new("/"))?;
    let _ = unsafe { libc::close(oldrootfd) };
    Ok(())
}

/// Convenience: pivot into `new_root`, parking the old root at `oldroot`, then detach.
pub fn pivot_root(new_root: &Path) -> Result<()> {
    let put_old = new_root.join("oldroot");
    mkdir_p(&put_old)?;
    bind_mount(new_root, new_root, MsFlags::MS_BIND | MsFlags::MS_REC)?;
    pivot_root_to(new_root, &put_old)?;
    chdir(Path::new("/"))?;
    umount2("/oldroot", MntFlags::MNT_DETACH)?;
    Ok(())
}

/// Drop all capabilities from the bounding set and process cap sets.
pub fn drop_all_caps() -> Result<()> {
    apply_cap_bits([0, 0], kernel_last_cap(), true)
}

/// Set the hostname via the UTS namespace.
pub fn set_hostname(name: &str) -> Result<()> {
    let cstr = CString::new(name).map_err(|_| nix::Error::EINVAL)?;
    let ret = unsafe { libc::sethostname(cstr.as_ptr(), cstr.as_bytes().len()) };
    nix::errno::Errno::result(ret)?;
    Ok(())
}

/// Create a new session (setsid).
pub fn new_session() -> Result<()> {
    nix::unistd::setsid().map(|_| ())
}

/// Change working directory.
pub fn chdir(path: &Path) -> Result<()> {
    nix::unistd::chdir(path)
}

/// Check whether a path exists.
pub fn path_exists(path: &Path) -> bool {
    std::path::Path::new(path).exists()
}

/// Resolve symlinks in a path (like bwrap `realpath` on bind sources).
/// Returns the original path if resolution fails and `allow_missing` is set
/// with ENOENT; otherwise propagates the error.
pub fn resolve_path(path: &Path, allow_missing: bool) -> Result<std::path::PathBuf> {
    match std::fs::canonicalize(path) {
        Ok(p) => Ok(p),
        Err(e) if allow_missing && e.kind() == std::io::ErrorKind::NotFound => {
            Ok(path.to_path_buf())
        }
        Err(e) => Err(Errno::from_raw(e.raw_os_error().unwrap_or(libc::ENOENT))),
    }
}

/// Best-effort `ttyname(1)` for the controlling terminal (host path).
pub fn host_tty_dev() -> Option<std::path::PathBuf> {
    // ttyname_r(STDOUT_FILENO)
    // libc::c_char is i8 on x86_64 but u8 on aarch64; declare the buffer in
    // c_char so the call is portable to both.
    let mut buf = vec![0 as libc::c_char; 512];
    let rc = unsafe { libc::ttyname_r(1, buf.as_mut_ptr(), buf.len()) };
    if rc != 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let bytes: Vec<u8> = buf[..len].iter().map(|&c| c as u8).collect();
    let s = std::str::from_utf8(&bytes).ok()?;
    if s.is_empty() {
        None
    } else {
        Some(std::path::PathBuf::from(s))
    }
}

/// Create an eventfd (CLOEXEC, nonblocking optional).
pub fn eventfd(nonblock: bool) -> Result<i32> {
    let mut flags = libc::EFD_CLOEXEC;
    if nonblock {
        flags |= libc::EFD_NONBLOCK;
    }
    let fd = unsafe { libc::eventfd(0, flags) };
    if fd < 0 { Err(Errno::last()) } else { Ok(fd) }
}

/// Write a 64-bit value to an eventfd (used by pid1 init to report exit).
pub fn eventfd_write(fd: i32, val: u64) -> Result<()> {
    let bytes = val.to_ne_bytes();
    let n = unsafe { libc::write(fd, bytes.as_ptr() as *const _, 8) };
    if n == 8 { Ok(()) } else { Err(Errno::last()) }
}

/// Read a 64-bit value from an eventfd if available (nonblocking-friendly).
pub fn eventfd_read(fd: i32) -> Result<Option<u64>> {
    let mut bytes = [0u8; 8];
    let n = unsafe { libc::read(fd, bytes.as_mut_ptr() as *mut _, 8) };
    if n == 8 {
        Ok(Some(u64::from_ne_bytes(bytes)))
    } else if n < 0 {
        let e = Errno::last();
        if e == Errno::EAGAIN || e == Errno::EWOULDBLOCK {
            Ok(None)
        } else {
            Err(e)
        }
    } else {
        Ok(None)
    }
}

/// Change permissions of an existing path (`--chmod OCTAL PATH`).
///
/// bwrap uses `NO_CREATE_DEST`: the path must already exist (no mkdir).
pub fn chmod(path: &Path, mode: u32) -> Result<()> {
    // Fail with ENOENT if missing — do not create parents or the leaf.
    if !path.exists() {
        return Err(Errno::ENOENT);
    }
    let c = c(path)?;
    let ret = unsafe { libc::chmod(c.as_ptr(), mode) };
    nix::errno::Errno::result(ret).map(|_| ())
}

/// Validate a SELinux label like bwrap `die_unless_label_valid`.
///
/// - If SELinux is enabled: reject empty labels and labels containing NUL/newline.
/// - If SELinux is not enabled: error (bwrap: "labeling not supported on this system").
pub fn validate_selinux_label(label: &str) -> Result<()> {
    if !selinux_enabled() {
        return Err(Errno::ENOTSUP);
    }
    if label.is_empty() || label.contains('\0') || label.contains('\n') {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// Parent directory mode for a create op with leaf `perms` (bwrap setup_newroot).
///
/// If the leaf omits group/other access bits, parents drop the corresponding
/// execute bits so the tree is not more open than the leaf.
pub fn parent_mode_for_perms(perms: u32) -> u32 {
    let mut parent_mode = 0o755u32;
    if perms & 0o070 == 0 {
        parent_mode &= !0o050;
    }
    if perms & 0o007 == 0 {
        parent_mode &= !0o005;
    }
    parent_mode
}

/// Create a regular file at `dest` with the given mode and copy `fd` into it.
pub fn make_file_from_fd_with_mode(dest: &Path, fd: i32, mode: u32) -> Result<()> {
    if let Some(parent) = dest.parent() {
        mkdir_p_with_mode(parent, parent_mode_for_perms(mode))?;
    }
    let dst = nix::fcntl::open(
        dest,
        nix::fcntl::OFlag::O_CREAT | nix::fcntl::OFlag::O_WRONLY | nix::fcntl::OFlag::O_TRUNC,
        Mode::from_bits_truncate(mode),
    )?;
    copy_fd_to_fd(fd, dst)?;
    nix::unistd::close(dst).ok();
    // Ensure mode sticks even if umask interfered.
    chmod(dest, mode)?;
    Ok(())
}

/// SELinux file-create context (`setfscreatecon` equivalent).
///
/// Writes the label plus a trailing NUL (kernel/SELinux convention). Returns
/// `Ok(true)` if a write succeeded, `Ok(false)` if SELinux is not enabled,
/// and `Err` only when SELinux is enabled but the write failed.
pub fn set_file_create_label(label: &str) -> Result<bool> {
    if !selinux_enabled() {
        return Ok(false);
    }
    write_selinux_attr(&["fscreate"], label)
}

/// SELinux exec context (`setexeccon` equivalent). See [`set_file_create_label`].
pub fn set_exec_label(label: &str) -> Result<bool> {
    if !selinux_enabled() {
        return Ok(false);
    }
    write_selinux_attr(&["exec"], label)
}

fn write_selinux_attr(attrs: &[&str], label: &str) -> Result<bool> {
    // Kernel attr interfaces expect a NUL-terminated context string.
    let mut bytes = label.as_bytes().to_vec();
    if !bytes.ends_with(&[0]) {
        bytes.push(0);
    }
    let bases = ["/proc/thread-self/attr", "/proc/self/attr"];
    let mut last_err = None;
    for base in bases {
        for attr in attrs {
            let path = format!("{base}/{attr}");
            match std::fs::write(&path, &bytes) {
                Ok(()) => return Ok(true),
                Err(e) => last_err = Some(e),
            }
        }
    }
    if let Some(e) = last_err {
        Err(Errno::from_raw(e.raw_os_error().unwrap_or(libc::EIO)))
    } else {
        Ok(false)
    }
}

/// Get the current effective uid.
pub fn geteuid() -> Uid {
    nix::unistd::geteuid()
}

/// Create a regular file at `dest` and copy the contents of `fd` into it.
pub fn make_file_from_fd(dest: &Path, fd: i32) -> Result<()> {
    make_file_from_fd_with_mode(dest, fd, 0o644)
}

/// Copy all data from `src_fd` to `dst_fd`.
pub fn copy_fd_to_fd(src_fd: i32, dst_fd: i32) -> Result<()> {
    use nix::unistd::lseek;
    // Rewind source to beginning.
    lseek(src_fd, 0, nix::unistd::Whence::SeekSet).ok();
    let mut buf = [0u8; 65536];
    loop {
        let n = nix::unistd::read(src_fd, &mut buf)?;
        if n == 0 {
            break;
        }
        let mut written = 0;
        while written < n {
            let w =
                unsafe { libc::write(dst_fd, buf[written..n].as_ptr() as *const _, n - written) };
            if w < 0 {
                let e = Errno::last();
                // Retry on EINTR (signal delivered mid-write).
                if e == Errno::EINTR {
                    continue;
                }
                return Err(e);
            }
            written += w as usize;
        }
    }
    Ok(())
}

/// Create a file at `dest` from the data in `fd`, then bind-mount it at `dest`.
pub fn bind_data(fd: i32, dest: &Path, read_only: bool) -> Result<()> {
    // Write the fd data to a temp file, then bind-mount it.
    let tmp = dest.with_extension("pipewrap-data");
    if let Some(parent) = dest.parent() {
        mkdir_p(parent)?;
    }
    make_file_from_fd(&tmp, fd)?;
    if read_only {
        ro_bind_mount(&tmp, dest)?;
    } else {
        bind_mount(&tmp, dest, MsFlags::MS_BIND)?;
    }
    // Clean up the temp file (it's now hidden behind the bind mount).
    let _ = nix::unistd::unlink(&tmp);
    Ok(())
}

/// Set the real, effective, and saved uid/gid to the given values.
/// Used to drop privileges inside the sandbox after setup is complete.
pub fn setresuid(uid: u32, gid: u32) -> Result<()> {
    // Order matters: set gid first, then uid.
    let ret = unsafe { libc::setresgid(gid, gid, gid) };
    nix::errno::Errno::result(ret)?;
    let ret = unsafe { libc::setresuid(uid, uid, uid) };
    nix::errno::Errno::result(ret)?;
    Ok(())
}

/// Enter an existing namespace via setns(2). `fd` is an open namespace fd,
/// `ns_type` is the CLONE_NEW* flag for the namespace type.
pub fn setns(fd: i32, ns_type: i32) -> Result<()> {
    let ret = unsafe { libc::setns(fd, ns_type) };
    nix::errno::Errno::result(ret)?;
    Ok(())
}

/// Bubblewrap `raw_clone`: create a child already inside the requested
/// namespaces (`CLONE_NEW*` | `SIGCHLD`). Returns 0 in the child and the
/// child's pid in the parent. `child_stack` null means the child shares the
/// parent's stack copy-on-write (same as fork).
///
/// On s390/cris the clone argument order is reversed; we only target
/// architectures where flags come first (x86_64, aarch64, …).
pub fn raw_clone(flags: libc::c_ulong) -> Result<i32> {
    // syscall(SYS_clone, flags, child_stack=NULL, …) — remaining args unused
    // when not using CLONE_*IDLETASK / TLS variants.
    let ret = unsafe { libc::syscall(libc::SYS_clone, flags, std::ptr::null::<()>()) };
    if ret < 0 {
        Err(Errno::last())
    } else {
        Ok(ret as i32)
    }
}

/// Create a SEQPACKET socketpair with SO_PASSCRED for pidns intermediate-pid
/// reporting (bwrap `create_pid_socketpair`).
///
/// Returns `(parent_end, child_end)`. Parent reads; child sends.
pub fn create_pid_socketpair() -> Result<(i32, i32)> {
    let mut sv = [0i32; 2];
    let ret = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    };
    if ret < 0 {
        return Err(Errno::last());
    }
    let enable: libc::c_int = 1;
    let r = unsafe {
        libc::setsockopt(
            sv[0],
            libc::SOL_SOCKET,
            libc::SO_PASSCRED,
            &enable as *const _ as *const _,
            std::mem::size_of_val(&enable) as libc::socklen_t,
        )
    };
    if r < 0 {
        let e = Errno::last();
        unsafe {
            libc::close(sv[0]);
            libc::close(sv[1]);
        }
        return Err(e);
    }
    Ok((sv[0], sv[1]))
}

/// Send current pid/uid/gid credentials over `sock` (bwrap `send_pid_on_socket`).
pub fn send_pid_on_socket(sock: i32) -> Result<()> {
    let mut buf = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut _,
        iov_len: 1,
    };
    let control_len =
        unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::ucred>() as u32) } as usize;
    let mut control = vec![0u8; control_len];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr() as *mut _;
    msg.msg_controllen = control_len as _;

    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    if cmsg.is_null() {
        return Err(Errno::EINVAL);
    }
    unsafe {
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_CREDENTIALS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::ucred>() as u32) as _;
        let cred = libc::ucred {
            pid: libc::getpid(),
            uid: libc::geteuid(),
            gid: libc::getegid(),
        };
        std::ptr::copy_nonoverlapping(
            &cred as *const _ as *const u8,
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<libc::ucred>(),
        );
    }
    let n = unsafe { libc::sendmsg(sock, &msg, 0) };
    if n < 0 { Err(Errno::last()) } else { Ok(()) }
}

/// Receive a translated pid from `sock` (bwrap `read_pid_from_socket`).
pub fn read_pid_from_socket(sock: i32) -> Result<i32> {
    let mut buf = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut _,
        iov_len: 1,
    };
    let control_len =
        unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::ucred>() as u32) } as usize;
    let mut control = vec![0u8; control_len];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr() as *mut _;
    msg.msg_controllen = control_len as _;

    let n = unsafe { libc::recvmsg(sock, &mut msg, 0) };
    if n < 0 {
        return Err(Errno::last());
    }
    if msg.msg_controllen == 0 {
        return Err(Errno::EINVAL);
    }
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !cmsg.is_null() {
        unsafe {
            let hdr = &*cmsg;
            let payload_len = hdr.cmsg_len as usize - libc::CMSG_LEN(0) as usize;
            if hdr.cmsg_level == libc::SOL_SOCKET
                && hdr.cmsg_type == libc::SCM_CREDENTIALS
                && payload_len == std::mem::size_of::<libc::ucred>()
            {
                let mut cred: libc::ucred = std::mem::zeroed();
                std::ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(cmsg) as *const u8,
                    &mut cred as *mut _ as *mut u8,
                    std::mem::size_of::<libc::ucred>(),
                );
                return Ok(cred.pid);
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    Err(Errno::ENOENT)
}

/// Become a child subreaper so grandchildren can be waited on (bwrap --pidns).
pub fn set_child_subreaper() -> Result<()> {
    let ret = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
    nix::errno::Errno::result(ret).map(|_| ())
}

/// Read `/proc/sys/kernel/overflowuid` (default 65534).
pub fn overflow_uid() -> u32 {
    std::fs::read_to_string("/proc/sys/kernel/overflowuid")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(65534)
}

/// Read `/proc/sys/kernel/overflowgid` (default 65534).
pub fn overflow_gid() -> u32 {
    std::fs::read_to_string("/proc/sys/kernel/overflowgid")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(65534)
}

/// Whether SELinux appears enabled (`/sys/fs/selinux` or `/selinux`).
pub fn selinux_enabled() -> bool {
    Path::new("/sys/fs/selinux/enforce").exists() || Path::new("/selinux/enforce").exists()
}

/// Never gain privileges across exec (bwrap sets this early).
/// Required before unprivileged seccomp filters can be installed.
pub fn set_no_new_privs() -> Result<()> {
    let ret = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    nix::errno::Errno::result(ret).map(|_| ())
}

/// Apply a seccomp filter program read from `fd`.
/// The data must be a multiple of 8 bytes (one `sock_filter` per 8 bytes).
/// Ensures `PR_SET_NO_NEW_PRIVS` first (required for non-root seccomp).
pub fn apply_seccomp(fd: i32) -> Result<()> {
    use std::io::Read;
    use std::os::fd::FromRawFd;

    // NO_NEW_PRIVS is mandatory for SECCOMP_MODE_FILTER without CAP_SYS_ADMIN.
    set_no_new_privs()?;

    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut data = Vec::new();
    file.read_to_end(&mut data)
        .map_err(|e| nix::Error::from_raw(e.raw_os_error().unwrap_or(libc::EINVAL)))?;
    // Don't close fd via File drop — caller may still reference it; but bwrap
    // takes ownership. Closing is fine.
    drop(file);

    if data.is_empty() || data.len() % std::mem::size_of::<libc::sock_filter>() != 0 {
        return Err(nix::Error::EINVAL);
    }
    if data.len() / std::mem::size_of::<libc::sock_filter>() > u16::MAX as usize {
        return Err(nix::Error::EINVAL);
    }

    let prog = libc::sock_fprog {
        len: (data.len() / std::mem::size_of::<libc::sock_filter>()) as u16,
        filter: data.as_mut_ptr() as *mut libc::sock_filter,
    };
    let ret = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &prog as *const _,
        )
    };
    nix::errno::Errno::result(ret).map(|_| ())
}

/// Create a directory with specific permissions.
///
/// Parents use [`parent_mode_for_perms`]; the leaf is chmod'd to `perms`.
pub fn mkdir_with_perms(dest: &Path, perms: u32) -> Result<()> {
    if let Some(parent) = dest.parent()
        && parent != Path::new("")
        && parent != Path::new("/")
    {
        mkdir_p_with_mode(parent, parent_mode_for_perms(perms))?;
    }
    // Create leaf (or no-op if it exists as a dir).
    match nix::unistd::mkdir(dest, Mode::from_bits_truncate(perms)) {
        Ok(()) => {}
        Err(Errno::EEXIST) => {}
        Err(e) => return Err(e),
    }
    let c = c(dest)?;
    let ret = unsafe { libc::chmod(c.as_ptr(), perms) };
    nix::errno::Errno::result(ret).map(|_| ())
}

/// Linux capability numbers. The `libc` crate doesn't expose these as
/// constants, so we define them here using their canonical numeric values
/// from `<linux/capability.h>`.
#[allow(non_upper_case_globals)]
mod cap_numbers {
    pub const CAP_CHOWN: i32 = 0;
    pub const CAP_DAC_OVERRIDE: i32 = 1;
    pub const CAP_DAC_READ_SEARCH: i32 = 2;
    pub const CAP_FOWNER: i32 = 3;
    pub const CAP_FSETID: i32 = 4;
    pub const CAP_KILL: i32 = 5;
    pub const CAP_SETGID: i32 = 6;
    pub const CAP_SETUID: i32 = 7;
    pub const CAP_SETPCAP: i32 = 8;
    pub const CAP_LINUX_IMMUTABLE: i32 = 9;
    pub const CAP_NET_BIND_SERVICE: i32 = 10;
    pub const CAP_NET_BROADCAST: i32 = 11;
    pub const CAP_NET_ADMIN: i32 = 12;
    pub const CAP_NET_RAW: i32 = 13;
    pub const CAP_IPC_LOCK: i32 = 14;
    pub const CAP_IPC_OWNER: i32 = 15;
    pub const CAP_SYS_MODULE: i32 = 16;
    pub const CAP_SYS_RAWIO: i32 = 17;
    pub const CAP_SYS_CHROOT: i32 = 18;
    pub const CAP_SYS_PTRACE: i32 = 19;
    pub const CAP_SYS_PACCT: i32 = 20;
    pub const CAP_SYS_ADMIN: i32 = 21;
    pub const CAP_SYS_BOOT: i32 = 22;
    pub const CAP_SYS_NICE: i32 = 23;
    pub const CAP_SYS_RESOURCE: i32 = 24;
    pub const CAP_SYS_TIME: i32 = 25;
    pub const CAP_SYS_TTY_CONFIG: i32 = 26;
    pub const CAP_MKNOD: i32 = 27;
    pub const CAP_LEASE: i32 = 28;
    pub const CAP_AUDIT_WRITE: i32 = 29;
    pub const CAP_AUDIT_CONTROL: i32 = 30;
    pub const CAP_SETFCAP: i32 = 31;
    pub const CAP_MAC_OVERRIDE: i32 = 32;
    pub const CAP_MAC_ADMIN: i32 = 33;
    pub const CAP_SYSLOG: i32 = 34;
    pub const CAP_WAKE_ALARM: i32 = 35;
    pub const CAP_BLOCK_SUSPEND: i32 = 36;
    pub const CAP_AUDIT_READ: i32 = 37;
    pub const CAP_PERFMON: i32 = 38;
    pub const CAP_BPF: i32 = 39;
    pub const CAP_CHECKPOINT_RESTORE: i32 = 40;
}

/// Resolve a capability name (e.g. `CAP_NET_ADMIN` or `NET_ADMIN`) to its number.
pub fn cap_from_name(name: &str) -> Option<i32> {
    use cap_numbers::*;
    let mut upper = name.to_uppercase();
    if !upper.starts_with("CAP_") {
        upper = format!("CAP_{upper}");
    }
    let caps = [
        ("CAP_CHOWN", CAP_CHOWN),
        ("CAP_DAC_OVERRIDE", CAP_DAC_OVERRIDE),
        ("CAP_DAC_READ_SEARCH", CAP_DAC_READ_SEARCH),
        ("CAP_FOWNER", CAP_FOWNER),
        ("CAP_FSETID", CAP_FSETID),
        ("CAP_KILL", CAP_KILL),
        ("CAP_SETGID", CAP_SETGID),
        ("CAP_SETUID", CAP_SETUID),
        ("CAP_SETPCAP", CAP_SETPCAP),
        ("CAP_LINUX_IMMUTABLE", CAP_LINUX_IMMUTABLE),
        ("CAP_NET_BIND_SERVICE", CAP_NET_BIND_SERVICE),
        ("CAP_NET_BROADCAST", CAP_NET_BROADCAST),
        ("CAP_NET_ADMIN", CAP_NET_ADMIN),
        ("CAP_NET_RAW", CAP_NET_RAW),
        ("CAP_IPC_LOCK", CAP_IPC_LOCK),
        ("CAP_IPC_OWNER", CAP_IPC_OWNER),
        ("CAP_SYS_MODULE", CAP_SYS_MODULE),
        ("CAP_SYS_RAWIO", CAP_SYS_RAWIO),
        ("CAP_SYS_CHROOT", CAP_SYS_CHROOT),
        ("CAP_SYS_PTRACE", CAP_SYS_PTRACE),
        ("CAP_SYS_PACCT", CAP_SYS_PACCT),
        ("CAP_SYS_ADMIN", CAP_SYS_ADMIN),
        ("CAP_SYS_BOOT", CAP_SYS_BOOT),
        ("CAP_SYS_NICE", CAP_SYS_NICE),
        ("CAP_SYS_RESOURCE", CAP_SYS_RESOURCE),
        ("CAP_SYS_TIME", CAP_SYS_TIME),
        ("CAP_SYS_TTY_CONFIG", CAP_SYS_TTY_CONFIG),
        ("CAP_MKNOD", CAP_MKNOD),
        ("CAP_LEASE", CAP_LEASE),
        ("CAP_AUDIT_WRITE", CAP_AUDIT_WRITE),
        ("CAP_AUDIT_CONTROL", CAP_AUDIT_CONTROL),
        ("CAP_SETFCAP", CAP_SETFCAP),
        ("CAP_MAC_OVERRIDE", CAP_MAC_OVERRIDE),
        ("CAP_MAC_ADMIN", CAP_MAC_ADMIN),
        ("CAP_SYSLOG", CAP_SYSLOG),
        ("CAP_WAKE_ALARM", CAP_WAKE_ALARM),
        ("CAP_BLOCK_SUSPEND", CAP_BLOCK_SUSPEND),
        ("CAP_AUDIT_READ", CAP_AUDIT_READ),
        ("CAP_PERFMON", CAP_PERFMON),
        ("CAP_BPF", CAP_BPF),
        ("CAP_CHECKPOINT_RESTORE", CAP_CHECKPOINT_RESTORE),
    ];
    caps.iter()
        .find(|(n, _)| *n == upper.as_str())
        .map(|(_, v)| *v)
}

#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const LINUX_CAPABILITY_VERSION_3: u32 = 0x20080522;

/// Apply an ordered list of `--cap-add`/`--cap-drop` ops (bwrap semantics).
///
/// Each entry is `(is_add, name)`. Mask starts at 0; `ALL` sets/clears all bits;
/// individual names set/clear one bit. Then capset + ambient + bounding set
/// are updated to match.
pub fn apply_cap_ops(ops: &[(bool, &str)]) -> Result<()> {
    if ops.is_empty() {
        return drop_all_caps();
    }
    let last_cap = kernel_last_cap();
    let bits = cap_bits_for_ops(ops, last_cap)?;
    apply_cap_bits(bits, last_cap, true)
}

fn kernel_last_cap() -> i32 {
    std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .filter(|cap: &i32| (0..64).contains(cap))
        .unwrap_or(cap_numbers::CAP_CHECKPOINT_RESTORE)
}

fn supported_cap_bits(last_cap: i32) -> [u32; 2] {
    let mut bits = [0u32, 0u32];
    for cap in 0..=last_cap.clamp(0, 63) {
        bits[(cap / 32) as usize] |= 1u32 << (cap % 32);
    }
    bits
}

fn cap_bits_for_ops(ops: &[(bool, &str)], last_cap: i32) -> Result<[u32; 2]> {
    let supported = supported_cap_bits(last_cap);
    let mut bits = [0u32, 0u32];
    for (is_add, name) in ops {
        if name.eq_ignore_ascii_case("ALL") {
            bits = if *is_add { supported } else { [0, 0] };
            continue;
        }
        let Some(cap) = cap_from_name(name) else {
            return Err(Errno::EINVAL);
        };
        if cap > last_cap {
            return Err(Errno::EINVAL);
        }
        let word = (cap / 32) as usize;
        let mask = 1u32 << (cap % 32);
        if *is_add {
            bits[word] |= mask;
        } else {
            bits[word] &= !mask;
        }
    }
    Ok(bits)
}

fn apply_cap_bits(bits: [u32; 2], last_cap: i32, drop_bounding: bool) -> Result<()> {
    if drop_bounding {
        for cap in 0..=last_cap.clamp(0, 63) as usize {
            let word = cap / 32;
            let mask = 1u32 << (cap % 32);
            let keep = word < 2 && (bits[word] & mask) != 0;
            if !keep {
                let ret = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap as u64, 0, 0, 0) };
                if ret != 0 {
                    return Err(Errno::last());
                }
            }
        }
    }

    let hdr = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [
        CapUserData {
            effective: bits[0],
            permitted: bits[0],
            inheritable: bits[0],
        },
        CapUserData {
            effective: bits[1],
            permitted: bits[1],
            inheritable: bits[1],
        },
    ];
    let ret = unsafe {
        libc::syscall(
            libc::SYS_capset,
            &hdr as *const _,
            data.as_ptr() as *const _,
        )
    };
    if ret < 0 {
        return Err(Errno::last());
    }

    // Ambient: clear all, then raise requested. PR_CAP_AMBIENT=47, CLEAR_ALL=4, RAISE=2
    if unsafe { libc::prctl(47, 4, 0, 0, 0) } != 0 {
        return Err(Errno::last());
    }
    for cap in 0..=last_cap.clamp(0, 63) {
        let word = (cap / 32) as usize;
        let mask = 1u32 << (cap % 32);
        if word < 2
            && (bits[word] & mask) != 0
            && unsafe { libc::prctl(47, 2, cap as u64, 0, 0) } != 0
        {
            return Err(Errno::last());
        }
    }
    let _ = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) };
    Ok(())
}

/// Drop a single capability (legacy helper).
pub fn cap_drop(cap: i32) -> Result<()> {
    let last_cap = kernel_last_cap();
    let mut bits = supported_cap_bits(last_cap);
    let word = (cap / 32) as usize;
    let mask = 1u32 << (cap % 32);
    if word < 2 {
        bits[word] &= !mask;
    }
    apply_cap_bits(bits, last_cap, true)
}

/// Add a single capability onto an otherwise-empty set (legacy helper).
pub fn cap_add(cap: i32) -> Result<()> {
    let last_cap = kernel_last_cap();
    let mut bits = [0u32, 0u32];
    let word = (cap / 32) as usize;
    let mask = 1u32 << (cap % 32);
    if word < 2 {
        bits[word] |= mask;
    }
    apply_cap_bits(bits, last_cap, true)
}

/// Limit further user-namespace creation by setting max_user_namespaces=1.
/// Caller is expected to enter a nested userns afterwards (see
/// `enter_nested_userns`) so the sandboxed process cannot undo the sysctl.
///
/// Matches bwrap: failure to open/write the sysctl is fatal (the flag must
/// actually lock the sandbox down).
pub fn limit_userns_sysctl() -> Result<()> {
    match std::fs::write("/proc/sys/user/max_user_namespaces", "1") {
        Ok(()) => Ok(()),
        Err(e) => match e.raw_os_error() {
            Some(code) => Err(Errno::from_raw(code)),
            None => Err(Errno::EIO),
        },
    }
}

/// Prevent the current process from creating further user namespaces.
/// Sets max_user_namespaces=1 then enters a nested user namespace.
pub fn disable_userns() -> Result<()> {
    limit_userns_sysctl()?;
    unshare_user()?;
    Ok(())
}

/// Enter a nested user namespace and write identity maps from inside.
///
/// Used after privileged setup so the sandbox can run as a non-root uid
/// while setup ran as userns root, and/or to lock out further userns
/// creation (`--disable-userns`). `sandbox_uid`/`sandbox_gid` are the
/// desired ids *inside* the nested ns; `parent_uid`/`parent_gid` are the
/// ids in the current (outer) userns that they map to.
/// Enter a nested user namespace and write identity maps via `proc_fd`.
///
/// `proc_fd` must be an `O_PATH` (or plain) fd for the *host* `/proc`, kept
/// open across `pivot_root` — after pivot the sandbox may not have procfs
/// mounted yet, so `/proc/self/uid_map` would not exist.
pub fn enter_nested_userns(
    proc_fd: i32,
    sandbox_uid: u32,
    sandbox_gid: u32,
    parent_uid: u32,
    parent_gid: u32,
) -> Result<()> {
    unshare_user()?;
    // Inside a nested userns the process can write its own maps through the
    // still-open host proc fd: openat(proc_fd, "self/uid_map", ...).
    write_proc_self(proc_fd, "setgroups", b"deny\n").ok();
    write_proc_self(
        proc_fd,
        "uid_map",
        format!("{sandbox_uid} {parent_uid} 1\n").as_bytes(),
    )?;
    write_proc_self(
        proc_fd,
        "gid_map",
        format!("{sandbox_gid} {parent_gid} 1\n").as_bytes(),
    )?;
    Ok(())
}

fn write_proc_self(proc_fd: i32, name: &str, data: &[u8]) -> Result<()> {
    let path = format!("self/{name}");
    let c_path = CString::new(path).map_err(|_| Errno::EINVAL)?;
    let fd = unsafe { libc::openat(proc_fd, c_path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(Errno::last());
    }
    let mut written = 0usize;
    while written < data.len() {
        let n = unsafe {
            libc::write(
                fd,
                data[written..].as_ptr() as *const _,
                data.len() - written,
            )
        };
        if n < 0 {
            let e = Errno::last();
            // Retry on EINTR (signal delivered mid-write).
            if e == Errno::EINTR {
                continue;
            }
            unsafe { libc::close(fd) };
            return Err(e);
        }
        if n == 0 {
            unsafe { libc::close(fd) };
            return Err(Errno::EIO);
        }
        written += n as usize;
    }
    unsafe { libc::close(fd) };
    Ok(())
}

/// Open `/proc` with O_PATH so it remains usable after pivot_root.
pub fn open_proc_fd() -> Result<i32> {
    let path = CString::new("/proc").map_err(|_| Errno::EINVAL)?;
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(Errno::last());
        }
        return Ok(fd);
    }
    Ok(fd)
}

/// Unshare just the user namespace.
pub fn unshare_user() -> Result<()> {
    nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWUSER)
}

/// Escape a Linux path for use in overlay mount options.
fn escape_mount_opt(path: &Path) -> Vec<u8> {
    let bytes = path.as_os_str().as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    for &byte in bytes {
        match byte {
            b'\\' | b':' | b',' => {
                out.push(b'\\');
                out.push(byte);
            }
            _ => out.push(byte),
        }
    }
    out
}

fn overlay_options(lower_layers: &[&Path], upper_work: Option<(&Path, &Path)>) -> Result<CString> {
    let mut opts = b"lowerdir=".to_vec();
    for (index, lower) in lower_layers.iter().enumerate() {
        if index != 0 {
            opts.push(b':');
        }
        opts.extend(escape_mount_opt(lower));
    }
    if let Some((upper, work)) = upper_work {
        opts.extend(b",upperdir=");
        opts.extend(escape_mount_opt(upper));
        opts.extend(b",workdir=");
        opts.extend(escape_mount_opt(work));
    }
    opts.extend(b",userxattr");
    CString::new(opts).map_err(|_| nix::Error::EINVAL)
}

/// Mount a read-write overlay at `dest`.
///
/// `lower_layers` are stacked left-to-right as overlay expects (rightmost
/// is topmost lower). `upper` and `work` are host paths used as upperdir
/// and workdir (matching bwrap `--overlay UPPER WORK DEST`).
pub fn mount_overlay_rw(
    dest: &Path,
    lower_layers: &[&Path],
    upper: &Path,
    work: &Path,
) -> Result<()> {
    if lower_layers.is_empty() {
        return Err(nix::Error::EINVAL);
    }
    mkdir_p(dest)?;
    mkdir_p(upper)?;
    mkdir_p(work)?;
    let opts_c = overlay_options(lower_layers, Some((upper, work)))?;
    mount(
        Some("overlay"),
        dest,
        Some("overlay"),
        overlay_flags(MsFlags::MS_NOSUID | MsFlags::MS_NODEV),
        Some(opts_c.as_c_str()),
    )
}

/// Mount a read-only overlay (lowerdir only) at `dest`.
pub fn mount_overlay_ro(dest: &Path, lower_layers: &[&Path]) -> Result<()> {
    mkdir_p(dest)?;
    if lower_layers.is_empty() {
        return Err(nix::Error::EINVAL);
    }
    let opts_c = overlay_options(lower_layers, None)?;
    mount(
        Some("overlay"),
        dest,
        Some("overlay"),
        overlay_flags(MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_RDONLY),
        Some(opts_c.as_c_str()),
    )
}

/// Mount a tmpfs-backed RW overlay at `dest` over the given lower layers.
///
/// `tmp_index` selects bwrap-style dirs `tmp-overlay-upper-N` /
/// `tmp-overlay-work-N` under `tmp_base` (typically `/tmp` on the root tmpfs
/// after the first pivot, matching bubblewrap's pre-created uppers).
pub fn mount_tmp_overlay(
    dest: &Path,
    lower_layers: &[&Path],
    tmp_base: &Path,
    tmp_index: usize,
) -> Result<()> {
    mkdir_p(dest)?;
    if lower_layers.is_empty() {
        return Err(nix::Error::EINVAL);
    }
    let upper = tmp_base.join(format!("tmp-overlay-upper-{tmp_index}"));
    let work = tmp_base.join(format!("tmp-overlay-work-{tmp_index}"));
    mkdir_p(&upper)?;
    mkdir_p(&work)?;
    mount_overlay_rw(dest, lower_layers, &upper, &work)
}

/// Open an existing file, take a whole-file read lock (`F_RDLCK`), return the fd.
///
/// Matches bubblewrap's `--lock-file` / `do_init`: `O_RDONLY|O_CLOEXEC` only
/// (no create). The path must already exist in the sandbox (use `--dir`/`--file`
/// /binds first). The lock is held on init for the sandbox lifetime.
pub fn lock_file(path: &Path) -> Result<i32> {
    let fd = nix::fcntl::open(
        path,
        nix::fcntl::OFlag::O_RDONLY | nix::fcntl::OFlag::O_CLOEXEC,
        Mode::empty(),
    )?;
    // bwrap uses F_SETLK with F_RDLCK over the whole file (l_len = 0).
    let mut fl: libc::flock = unsafe { std::mem::zeroed() };
    fl.l_type = libc::F_RDLCK as i16;
    fl.l_whence = libc::SEEK_SET as i16;
    fl.l_start = 0;
    fl.l_len = 0;
    let ret = unsafe { libc::fcntl(fd, libc::F_SETLK, &fl as *const _) };
    if ret < 0 {
        let err = Errno::last();
        let _ = nix::unistd::close(fd);
        return Err(err);
    }
    Ok(fd)
}

/// Bubblewrap limits tmpfs `--size` to half the address space to avoid
/// hitting arbitrary kernel limits (`MAX_TMPFS_BYTES`).
pub const MAX_TMPFS_BYTES: u64 = u64::MAX / 2;

/// Validate a `--size` argument: must be non-zero and ≤ [`MAX_TMPFS_BYTES`].
pub fn validate_tmpfs_size(bytes: u64) -> Result<()> {
    if bytes == 0 {
        return Err(Errno::EINVAL);
    }
    if bytes > MAX_TMPFS_BYTES {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// Check whether user namespace creation is disabled for the current
/// process by reading /proc/sys/user/max_user_namespaces.
pub fn userns_disabled() -> bool {
    std::fs::read_to_string("/proc/sys/user/max_user_namespaces")
        .map(|s| s.trim() == "0")
        .unwrap_or(false)
}

/// Write a JSON status object to an fd. Used for --json-status-fd.
pub fn write_json_status_fd(fd: i32, status: &str) -> Result<()> {
    let data = format!("{status}\n");
    let mut written = 0usize;
    while written < data.len() {
        let n = unsafe {
            libc::write(
                fd,
                data[written..].as_ptr() as *const _,
                data.len() - written,
            )
        };
        if n < 0 {
            let e = Errno::last();
            if e == Errno::EINTR {
                continue;
            }
            return Err(e);
        }
        written += n as usize;
    }
    Ok(())
}

/// Bring up the loopback interface in a freshly-created net namespace.
///
/// Ports bubblewrap's `loopback_setup`: RTM_NEWADDR for 127.0.0.1/8 on `lo`,
/// then RTM_NEWLINK to set IFF_UP.
pub fn loopback_setup() -> Result<()> {
    use std::mem;

    let lo = CString::new("lo").unwrap();
    let if_index = unsafe { libc::if_nametoindex(lo.as_ptr()) } as i32;
    if if_index <= 0 {
        return Err(Errno::last());
    }

    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(Errno::last());
    }

    let mut src: libc::sockaddr_nl = unsafe { mem::zeroed() };
    src.nl_family = libc::AF_NETLINK as _;
    src.nl_pid = unsafe { libc::getpid() } as u32;
    let br = unsafe {
        libc::bind(
            fd,
            &src as *const _ as *const libc::sockaddr,
            mem::size_of_val(&src) as _,
        )
    };
    if br < 0 {
        let e = Errno::last();
        unsafe { libc::close(fd) };
        return Err(e);
    }

    // ---- RTM_NEWADDR: 127.0.0.1/8 on lo ----
    #[repr(C)]
    struct NlMsg {
        header: libc::nlmsghdr,
        body: libc::ifaddrmsg,
        // two RTA attributes follow in the buffer below
    }
    // Use a flat buffer for the netlink message.
    let mut buf = [0u8; 256];
    let seq1 = 1u32;
    {
        let hdr = unsafe { &mut *(buf.as_mut_ptr() as *mut libc::nlmsghdr) };
        let addr_msg_len = mem::size_of::<libc::ifaddrmsg>();
        // NLMSG_LENGTH(size) = NLMSG_ALIGN(NLMSG_HDRLEN + size)
        let nlmsg_len = mem::size_of::<libc::nlmsghdr>() + addr_msg_len;
        hdr.nlmsg_len = nlmsg_len as u32;
        hdr.nlmsg_type = libc::RTM_NEWADDR;
        hdr.nlmsg_flags =
            (libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_EXCL) as u16;
        hdr.nlmsg_seq = seq1;
        hdr.nlmsg_pid = unsafe { libc::getpid() } as u32;

        let ifa = unsafe {
            &mut *(buf.as_mut_ptr().add(mem::size_of::<libc::nlmsghdr>()) as *mut libc::ifaddrmsg)
        };
        ifa.ifa_family = libc::AF_INET as u8;
        ifa.ifa_prefixlen = 8;
        ifa.ifa_flags = libc::IFA_F_PERMANENT as u8;
        ifa.ifa_scope = libc::RT_SCOPE_HOST;
        ifa.ifa_index = if_index as u32;

        // Align and append IFA_LOCAL + IFA_ADDRESS RTAs with 127.0.0.1
        let mut offset = align4(nlmsg_len);
        let ip = libc::htonl(libc::INADDR_LOOPBACK);

        for rta_type in [libc::IFA_LOCAL, libc::IFA_ADDRESS] {
            let rta_len = 4 + 4; // hdr + in_addr
            let rta = unsafe { &mut *(buf.as_mut_ptr().add(offset) as *mut libc::rtattr) };
            rta.rta_len = rta_len as u16;
            rta.rta_type = rta_type;
            unsafe {
                std::ptr::copy_nonoverlapping(
                    &ip as *const u32 as *const u8,
                    buf.as_mut_ptr().add(offset + 4),
                    4,
                );
            }
            offset += align4(rta_len);
            hdr.nlmsg_len = offset as u32;
        }

        if rtnl_talk(fd, &buf[..offset], seq1).is_err() {
            unsafe { libc::close(fd) };
            return Err(Errno::EIO);
        }
    }

    // ---- RTM_NEWLINK: set IFF_UP ----
    let seq2 = 2u32;
    {
        buf = [0u8; 256];
        let hdr = unsafe { &mut *(buf.as_mut_ptr() as *mut libc::nlmsghdr) };
        let body_len = mem::size_of::<libc::ifinfomsg>();
        let nlmsg_len = mem::size_of::<libc::nlmsghdr>() + body_len;
        hdr.nlmsg_len = nlmsg_len as u32;
        hdr.nlmsg_type = libc::RTM_NEWLINK;
        hdr.nlmsg_flags = (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16;
        hdr.nlmsg_seq = seq2;
        hdr.nlmsg_pid = unsafe { libc::getpid() } as u32;

        let ifi = unsafe {
            &mut *(buf.as_mut_ptr().add(mem::size_of::<libc::nlmsghdr>()) as *mut libc::ifinfomsg)
        };
        ifi.ifi_family = libc::AF_UNSPEC as u8;
        ifi.ifi_type = 0;
        ifi.ifi_index = if_index;
        ifi.ifi_flags = libc::IFF_UP as u32;
        ifi.ifi_change = libc::IFF_UP as u32;

        if rtnl_talk(fd, &buf[..nlmsg_len], seq2).is_err() {
            unsafe { libc::close(fd) };
            return Err(Errno::EIO);
        }
    }

    unsafe { libc::close(fd) };
    Ok(())
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn rtnl_talk(fd: i32, msg: &[u8], seq: u32) -> Result<()> {
    let mut dst: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    dst.nl_family = libc::AF_NETLINK as _;
    let sent = unsafe {
        libc::sendto(
            fd,
            msg.as_ptr() as *const _,
            msg.len(),
            0,
            &dst as *const _ as *const libc::sockaddr,
            std::mem::size_of_val(&dst) as _,
        )
    };
    if sent < 0 {
        return Err(Errno::last());
    }

    let mut buf = [0u8; 1024];
    loop {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut _, buf.len(), 0) };
        if n < 0 {
            let e = Errno::last();
            if e == Errno::EINTR {
                continue;
            }
            return Err(e);
        }
        let mut offset = 0usize;
        let n = n as usize;
        while offset + std::mem::size_of::<libc::nlmsghdr>() <= n {
            let hdr = unsafe { &*(buf.as_ptr().add(offset) as *const libc::nlmsghdr) };
            if hdr.nlmsg_seq != seq {
                return Err(Errno::EIO);
            }
            if hdr.nlmsg_type == libc::NLMSG_ERROR as u16 {
                // payload is nlmsgerr
                let err_ptr = unsafe {
                    &*(buf
                        .as_ptr()
                        .add(offset + std::mem::size_of::<libc::nlmsghdr>())
                        as *const libc::nlmsgerr)
                };
                if err_ptr.error == 0 {
                    return Ok(());
                }
                return Err(Errno::from_raw(-err_ptr.error));
            }
            if hdr.nlmsg_type == libc::NLMSG_DONE as u16 {
                return Ok(());
            }
            offset += align4(hdr.nlmsg_len as usize);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{apply_seccomp, cap_bits_for_ops, overlay_options, supported_cap_bits};
    use nix::errno::Errno;
    use std::os::fd::IntoRawFd;
    use std::os::unix::ffi::OsStrExt;

    #[test]
    fn capability_all_is_limited_to_kernel_range() {
        assert_eq!(supported_cap_bits(0), [1, 0]);
        assert_eq!(supported_cap_bits(31), [u32::MAX, 0]);
        assert_eq!(supported_cap_bits(32), [u32::MAX, 1]);
        assert_eq!(supported_cap_bits(40), [u32::MAX, 0x1ff]);
    }

    #[test]
    fn capability_ops_preserve_order() {
        let bits = cap_bits_for_ops(
            &[(true, "ALL"), (false, "CAP_NET_RAW"), (true, "CAP_NET_RAW")],
            40,
        )
        .unwrap();
        assert_ne!(bits[0] & (1 << 13), 0);

        let bits = cap_bits_for_ops(&[(true, "CAP_NET_RAW"), (false, "ALL")], 40).unwrap();
        assert_eq!(bits, [0, 0]);
    }

    #[test]
    fn capability_above_kernel_range_is_rejected() {
        assert_eq!(
            cap_bits_for_ops(&[(true, "CAP_CHECKPOINT_RESTORE")], 39),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn overlay_options_preserve_non_utf8_and_escape_separators() {
        let lower = std::path::Path::new(std::ffi::OsStr::from_bytes(b"/lower\xff,:\\x"));
        let upper = std::path::Path::new("/upper,one");
        let work = std::path::Path::new("/work:one");
        let options = overlay_options(&[lower], Some((upper, work))).unwrap();
        assert_eq!(
            options.as_bytes(),
            b"lowerdir=/lower\xff\\,\\:\\\\x,upperdir=/upper\\,one,workdir=/work\\:one,userxattr"
        );
    }

    #[test]
    fn seccomp_rejects_empty_and_truncated_programs() {
        for data in [&[][..], &[0u8; 7][..], &[0u8; 9][..]] {
            let file = tempfile_file(data);
            let fd = file.into_raw_fd();
            assert_eq!(apply_seccomp(fd), Err(Errno::EINVAL));
        }
    }

    fn tempfile_file(data: &[u8]) -> std::fs::File {
        use std::io::{Seek, Write};

        let mut path = std::env::temp_dir();
        path.push(format!("pipe-wrap-seccomp-{}", std::process::id()));
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        std::fs::remove_file(path).unwrap();
        file.write_all(data).unwrap();
        file.rewind().unwrap();
        file
    }
}
