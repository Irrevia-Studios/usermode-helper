// Copyright (c) 2026 Irrevia Studios
// SPDX-License-Identifier: BlueOak-1.0.0 OR MIT

//! Restore the default Linux `SIGPIPE` disposition immediately before handoff.

#![deny(unsafe_code)]
#![forbid(unsafe_op_in_unsafe_fn)]

use std::io;

use libc::{SIG_DFL, SIG_ERR, SIGPIPE, signal};

#[cfg(not(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu")))]
compile_error!("sigpipe-default requires x86_64-unknown-linux-gnu");

/// Restore the process-wide default disposition for `SIGPIPE`.
///
/// # Errors
///
/// Returns the OS error if glibc reports `SIG_ERR`.
#[inline]
#[expect(
    clippy::implicit_return,
    reason = "Return the result of checking the glibc error sentinel"
)]
pub fn restore() -> io::Result<()> {
    #[expect(
        unsafe_code,
        reason = "The fixed-operand glibc call is reviewed in SAFETY.md"
    )]
    // SAFETY: SIGPIPE is a valid signal and SIG_DFL is the glibc disposition
    // sentinel. The call receives no Rust memory or callback.
    let previous = unsafe { signal(SIGPIPE, SIG_DFL) };
    if previous == SIG_ERR {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
