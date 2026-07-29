//! pipe-wrap: a Rust reimplementation of bubblewrap (`bwrap`).
//!
//! When the executable is named `bwrap` (or `PIPE_WRAP_AS_BWRAP` is set),
//! messages and `--version` use bwrap-compatible branding for drop-in use.

mod cli;
mod ops;
mod sandbox;

const BWRAP_COMPAT_VERSION: &str = "0.11.x";

use std::path::Path;
use std::process::ExitCode;

/// Resolve process brand from env and argv0, then publish `PIPE_WRAP_BRAND`
/// for cli/sandbox diagnostics.
fn init_brand() -> &'static str {
    let name = if std::env::var_os("PIPE_WRAP_AS_BWRAP").is_some() {
        "bwrap".to_string()
    } else {
        std::env::args()
            .next()
            .as_ref()
            .map(Path::new)
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .map(|n| {
                if n == "bwrap" || n.starts_with("bwrap.") {
                    "bwrap".to_string()
                } else {
                    "pipe-wrap".to_string()
                }
            })
            .unwrap_or_else(|| "pipe-wrap".to_string())
    };
    // SAFETY: single-threaded startup; cli::prog_name reads this later.
    unsafe {
        std::env::set_var("PIPE_WRAP_BRAND", &name);
    }
    // Leak a stable &'static str for this process.
    Box::leak(name.into_boxed_str())
}

fn main() -> ExitCode {
    let brand = init_brand();

    let args: Vec<String> = std::env::args().collect();
    match cli::parse(&args) {
        Ok(cli::Parsed::Help(text)) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Ok(cli::Parsed::Version) => {
            // bwrap prints "bubblewrap x.y.z" (PACKAGE_STRING). We track the
            // upstream version we're compatible with so version-gating works.
            if brand == "bwrap" {
                println!("bubblewrap {BWRAP_COMPAT_VERSION}");
            } else {
                println!(
                    "pipe-wrap {} (bubblewrap-compatible)",
                    env!("CARGO_PKG_VERSION")
                );
            }
            ExitCode::SUCCESS
        }
        Ok(cli::Parsed::Run(config)) => {
            let level_prefix = config.level_prefix;
            match sandbox::run(config) {
                Ok(sandbox::RunOutcome::Exited(code)) => ExitCode::from(code),
                Ok(sandbox::RunOutcome::Signaled(signal)) => terminate_with_signal(signal),
                Err(e) => {
                    if level_prefix {
                        eprintln!("<3>{brand}: {e}");
                    } else {
                        eprintln!("{brand}: {e}");
                    }
                    ExitCode::from(1)
                }
            }
        }
        Err(cli::ParseError::Usage(msg)) => {
            eprintln!("{brand}: {msg}");
            eprintln!("Try '{brand} --help' for more information.");
            ExitCode::from(1)
        }
    }
}

fn terminate_with_signal(signal: i32) -> ExitCode {
    unsafe {
        libc::signal(signal, libc::SIG_DFL);
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, signal);
        libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        libc::raise(signal);
    }
    ExitCode::from(128u8.saturating_add(signal as u8))
}
