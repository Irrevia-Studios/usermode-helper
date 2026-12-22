// Copyright (c) 2026 Irrevia Studios
// SPDX-License-Identifier: BlueOak-1.0.0 OR MIT

//! Verify the process-wide change in an isolated child process.

#![forbid(unsafe_code, unsafe_op_in_unsafe_fn)]
#![allow(
    clippy::implicit_return,
    clippy::question_mark_used,
    reason = "Keep the assertion path and fixture errors local to the test"
)]

use std::{env, fs, io, process::Command};

/// On Linux x86-64, bit 12 represents signal 13.
const SIGPIPE_BIT: u64 = 0x1000;

#[test]
#[expect(
    clippy::tests_outside_test_module,
    reason = "Cargo compiles this integration target only as a test harness"
)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Process setup errors propagate and assertions report signal failures"
)]
fn restores_default_in_child() -> io::Result<()> {
    const CHILD: &str = "SIGPIPE_DEFAULT_TEST_CHILD";
    if env::var_os(CHILD).is_none() {
        let result = Command::new(env::current_exe()?)
            .args(["--exact", "restores_default_in_child"])
            .env(CHILD, "1")
            .output()?;
        assert!(
            result.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        return Ok(());
    }

    let before = fs::read_to_string("/proc/thread-self/status")?;
    assert_eq!(
        signal_mask(&before, "SigIgn:\t")? & SIGPIPE_BIT,
        SIGPIPE_BIT
    );
    sigpipe_default::restore()?;
    let after = fs::read_to_string("/proc/thread-self/status")?;
    assert_eq!(signal_mask(&after, "SigIgn:\t")? & SIGPIPE_BIT, 0);
    assert_eq!(signal_mask(&after, "SigCgt:\t")? & SIGPIPE_BIT, 0);
    Ok(())
}

/// Read the kernel's hexadecimal signal bitmask from the selected status field.
fn signal_mask(status: &str, field: &str) -> io::Result<u64> {
    let mask = status
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .ok_or(io::ErrorKind::InvalidData)?;
    u64::from_str_radix(mask, 16).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}
