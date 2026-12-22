// Copyright (c) 2026 Irrevia Studios
// SPDX-License-Identifier: BlueOak-1.0.0 OR MIT

//! Dispatch supported Linux kernel helper requests.

#![forbid(unsafe_code, unsafe_op_in_unsafe_fn)]
#![allow(
    clippy::implicit_return,
    clippy::question_mark_used,
    clippy::single_call_fn,
    clippy::std_instead_of_alloc,
    reason = "Use standard-library types and named, expression-oriented validation steps"
)]

mod confinement;
mod environment;
mod executable;
mod policy;
mod request;

use core::iter::once;
use std::{env, ffi::CString, io, process::ExitCode};

use nix::unistd::{geteuid, getuid};

use executable::FilePurpose;
use request::{Helper, MAX_ARGUMENTS};

#[cfg(not(all(target_arch = "x86_64", target_os = "linux", target_env = "gnu")))]
compile_error!("build the helper for x86_64-unknown-linux-gnu");

/// Exit status for an unsupported path or argument list.
const INVALID_ARGUMENTS: u8 = 2;

/// Exit status for an unavailable helper or ELF loader.
const UNAVAILABLE: u8 = 127;

/// Exit status for a request that passed argument validation but could not be executed.
const CANNOT_EXECUTE: u8 = 126;

/// Convert the handoff result into the dispatcher's exit status.
fn main() -> ExitCode {
    match dispatch() {
        Ok(()) => ExitCode::SUCCESS,
        Err(status) => ExitCode::from(status),
    }
}

/// Validate a kernel request and execute the checked file in the current process.
fn dispatch() -> Result<(), u8> {
    let mut argv = env::args_os();
    if !(1..=MAX_ARGUMENTS.saturating_add(1)).contains(&argv.len()) {
        return Err(INVALID_ARGUMENTS);
    }
    let requested = argv
        .next()
        .filter(|path| !path.is_empty())
        .ok_or(INVALID_ARGUMENTS)?;
    let helper = Helper::from_path(&requested).ok_or(INVALID_ARGUMENTS)?;
    let arguments = argv.collect::<Vec<_>>();
    if !helper.accepts(&arguments) {
        return Err(INVALID_ARGUMENTS);
    }
    if !getuid().is_root() || !geteuid().is_root() {
        return Err(CANNOT_EXECUTE);
    }
    environment::validate_startup(helper).map_err(|error| {
        if error.kind() == io::ErrorKind::InvalidData {
            INVALID_ARGUMENTS
        } else {
            CANNOT_EXECUTE
        }
    })?;
    if env::var_os(environment::DISPATCHED).is_some() {
        return Err(CANNOT_EXECUTE);
    }

    let recovery_root = if matches!(helper, Helper::NfsClientTracking) {
        policy::recovery_root().map_err(|_error| CANNOT_EXECUTE)?
    } else {
        String::new()
    };
    let environment = environment::checked(helper, &arguments, env::vars_os(), &recovery_root)
        .map_err(|_error| INVALID_ARGUMENTS)?;
    let contract = policy::contract(helper).map_err(|_error| CANNOT_EXECUTE)?;
    let file = executable::open_verified(&requested, FilePurpose::Executable)
        .map_err(|error| execution_status(&error))?;
    let child_arguments = once(requested)
        .chain(arguments)
        .map(|argument| CString::new(argument.into_encoded_bytes()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_invalid_string| INVALID_ARGUMENTS)?;
    confinement::prepare(&contract, &file).map_err(|_error| CANNOT_EXECUTE)?;

    executable::handoff(&file, &child_arguments, &environment)
        .map_err(|error| execution_status(&error))
}

/// Distinguish a missing executable or loader from a refused or failed handoff.
fn execution_status(error: &io::Error) -> u8 {
    if error.kind() == io::ErrorKind::NotFound {
        UNAVAILABLE
    } else {
        CANNOT_EXECUTE
    }
}
