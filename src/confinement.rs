// Copyright (c) 2026 Irrevia Studios
// SPDX-License-Identifier: BlueOak-1.0.0 OR MIT

//! Require enforcing kernel confinement and remove unneeded capabilities before handoff.

use std::{
    collections::HashSet,
    fs::{File, OpenOptions},
    io::{self, ErrorKind, Read as _, Write as _},
};

use caps::{CapSet, Capability};
use nix::sys::prctl::set_mdwe_refuse_exec_gain;
#[cfg(feature = "apparmor")]
use nix::sys::prctl::set_no_new_privs;
#[cfg(feature = "apparmor")]
use nix::sys::statfs::SYSFS_MAGIC;
use nix::sys::statfs::{FsType, PROC_SUPER_MAGIC, SELINUX_MAGIC, fstatfs};
use xattr::FileExt as _;

use crate::policy::{Backend, Contract};

/// Bound reads from kernel security interfaces.
const KERNEL_LIMIT: u64 = 4096;
/// Returned in `access` decisions for a permissive `SELinux` domain.
const SELINUX_PERMISSIVE: u32 = 1;
/// `CAP_CHECKPOINT_RESTORE` is the last capability covered by the pinned bindings.
const KNOWN_LAST_CAP: u32 = 40;

/// Restrict executable mappings, arm confinement, and preserve only approved capabilities.
#[expect(
    clippy::pattern_type_mismatch,
    reason = "Borrow the backend configuration for the transition"
)]
pub fn prepare(contract: &Contract, executable: &File) -> io::Result<()> {
    set_mdwe_refuse_exec_gain()?;
    match &contract.backend {
        Backend::Selinux(domain) => {
            prepare_selinux(executable, domain)?;
            minimize(&contract.capabilities)
        }
        #[cfg(feature = "apparmor")]
        Backend::AppArmor => {
            minimize(&contract.capabilities)?;
            enter_apparmor(contract.profile)
        }
    }
}

/// Compute the native policy transition, require its enforcing domain, and pin it for the exec.
fn prepare_selinux(executable: &File, expected: &str) -> io::Result<()> {
    if read_text(open_kernel(
        "/sys/fs/selinux/enforce",
        SELINUX_MAGIC,
        false,
    )?)?
    .trim()
        != "1"
    {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let source_text = read_text(open_kernel(
        "/proc/thread-self/attr/selinux/current",
        PROC_SUPER_MAGIC,
        false,
    )?)?;
    let source = context(&source_text)?;
    let label = executable
        .get_xattr("security.selinux")?
        .ok_or(ErrorKind::PermissionDenied)?;
    let label_text =
        String::from_utf8(label).map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
    let target = context(&label_text)?;
    let class_text = read_text(open_kernel(
        "/sys/fs/selinux/class/process/index",
        SELINUX_MAGIC,
        false,
    )?)?;
    let class = class_text
        .trim()
        .parse::<u16>()
        .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
    let computed = transaction(
        "/sys/fs/selinux/create",
        &format!("{source} {target} {class}"),
    )?;
    let destination = context(&computed)?;
    if !transition_allowed(source, destination, expected)
        || !domain_enforces(source, class)?
        || !domain_enforces(destination, class)?
    {
        return Err(ErrorKind::PermissionDenied.into());
    }

    // The kernel refuses an explicit transition when NNP or a nosuid mount blocks it.
    // With a purely automatic transition it can retain the dispatcher's SID instead.
    let mut attribute = OpenOptions::new()
        .write(true)
        .open("/proc/thread-self/attr/selinux/exec")?;
    if fstatfs(&attribute)?.filesystem_type() != PROC_SUPER_MAGIC {
        return Err(ErrorKind::PermissionDenied.into());
    }
    write_exact_transaction(&mut attribute, destination.as_bytes())
}

/// Require a distinct policy type, even if a role or MLS component changes.
fn transition_allowed(source: &str, destination: &str, expected: &str) -> bool {
    let from_type = source.split(':').nth(2);
    let to_type = destination.split(':').nth(2);
    to_type == Some(expected) && from_type.is_some_and(|kind| kind != expected)
}

/// Validate a context before passing it to the selinuxfs whitespace-delimited protocol.
fn context(text: &str) -> io::Result<&str> {
    let value = text.trim_end_matches(['\n', '\0']);
    if value.len() > 1024
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        || value
            .split(':')
            .take(3)
            .filter(|part| !part.is_empty())
            .count()
            != 3
    {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(value)
}

/// Global enforcing mode does not override a per-domain permissive declaration.
fn domain_enforces(label: &str, class: u16) -> io::Result<bool> {
    let decision = transaction(
        "/sys/fs/selinux/access",
        &format!("{label} {label} {class} 0"),
    )?;
    let flag_text = decision
        .split_ascii_whitespace()
        .nth(5)
        .ok_or(ErrorKind::InvalidData)?;
    let flags = u32::from_str_radix(flag_text, 16)
        .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
    Ok(flags & SELINUX_PERMISSIVE == 0)
}

/// Apply a second `AppArmor` policy without replacing an existing restriction.
#[cfg(feature = "apparmor")]
fn enter_apparmor(profile: &str) -> io::Result<()> {
    const ATTRIBUTE: &str = "/proc/thread-self/attr/apparmor/current";
    const GLOBAL_MODE: &str = "/sys/module/apparmor/parameters/mode";
    if read_text(open_kernel(GLOBAL_MODE, SYSFS_MAGIC, false)?)?.trim() != "enforce" {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let reader = open_kernel(ATTRIBUTE, PROC_SUPER_MAGIC, false)?;
    let mut writer = OpenOptions::new().write(true).open(ATTRIBUTE)?;
    if fstatfs(&writer)?.filesystem_type() != PROC_SUPER_MAGIC {
        return Err(ErrorKind::PermissionDenied.into());
    }
    write_exact_transaction(&mut writer, format!("stack {profile}").as_bytes())?;
    let current = read_text(reader)?;
    if !current
        .trim_end_matches(['\n', '\0'])
        .strip_suffix(" (enforce)")
        .is_some_and(|stack| stack.split("//&").any(|label| label == profile))
    {
        return Err(ErrorKind::PermissionDenied.into());
    }
    set_no_new_privs()?;
    Ok(())
}

/// Lower the bounding, effective, permitted, inheritable and ambient sets in the dispatcher thread.
fn minimize(approved: &HashSet<Capability>) -> io::Result<()> {
    let last_text = read_text(open_kernel(
        "/proc/sys/kernel/cap_last_cap",
        PROC_SUPER_MAGIC,
        false,
    )?)?;
    let last = last_text
        .trim()
        .parse::<u32>()
        .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
    if last > KNOWN_LAST_CAP {
        return Err(ErrorKind::Unsupported.into());
    }
    let read = |set| caps::read(None, set).map_err(io::Error::other);
    let bounding = read(CapSet::Bounding)?;
    let permitted = read(CapSet::Permitted)?;
    let effective = read(CapSet::Effective)?;
    let keep = approved
        .intersection(&permitted)
        .copied()
        .filter(|capability| bounding.contains(capability) && effective.contains(capability))
        .collect::<HashSet<_>>();

    caps::clear(None, CapSet::Ambient).map_err(io::Error::other)?;
    caps::clear(None, CapSet::Inheritable).map_err(io::Error::other)?;
    for capability in bounding.difference(&keep) {
        caps::drop(None, CapSet::Bounding, *capability).map_err(io::Error::other)?;
    }
    caps::set(None, CapSet::Effective, &keep).map_err(io::Error::other)?;
    caps::set(None, CapSet::Permitted, &keep).map_err(io::Error::other)?;
    if read(CapSet::Bounding)? != keep
        || read(CapSet::Effective)? != keep
        || read(CapSet::Permitted)? != keep
        || !read(CapSet::Inheritable)?.is_empty()
        || !read(CapSet::Ambient)?.is_empty()
    {
        return Err(ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

/// Keep a transaction's query and result on the same genuine selinuxfs descriptor.
fn transaction(path: &str, command: &str) -> io::Result<String> {
    let mut file = open_kernel(path, SELINUX_MAGIC, true)?;
    write_exact_transaction(&mut file, command.as_bytes())?;
    read_text(file)
}

/// Check the filesystem on the opened object before relying on kernel-supplied data.
fn open_kernel(path: &str, filesystem: FsType, write: bool) -> io::Result<File> {
    let file = OpenOptions::new().read(true).write(write).open(path)?;
    if fstatfs(&file)?.filesystem_type() != filesystem {
        return Err(ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}

/// Kernel transaction interfaces expect a complete request in a single write.
fn write_exact_transaction(file: &mut File, bytes: &[u8]) -> io::Result<()> {
    if file.write(bytes)? != bytes.len() {
        return Err(ErrorKind::WriteZero.into());
    }
    Ok(())
}

/// Read a bounded kernel attribute or transaction result.
fn read_text(file: File) -> io::Result<String> {
    let mut result = String::new();
    let count = file
        .take(KERNEL_LIMIT.saturating_add(1))
        .read_to_string(&mut result)?;
    if u64::try_from(count).map_or(true, |bytes| bytes > KERNEL_LIMIT) {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(result)
}

#[cfg(test)]
#[expect(
    clippy::assertions_on_result_states,
    reason = "The test checks acceptance and refusal without unwrap"
)]
mod tests {
    use super::{context, transition_allowed};

    #[test]
    fn requires_the_expected_distinct_selinux_type() {
        let source = "system_u:system_r:umh_t:s0";
        assert!(transition_allowed(
            source,
            "system_u:system_r:kmod_t:s0",
            "kmod_t"
        ));
        assert!(!transition_allowed(source, source, "umh_t"));
        assert!(!transition_allowed(
            source,
            "system_u:system_r:unconfined_t:s0",
            "kmod_t"
        ));
        assert!(context("system_u:system_r:kmod_t:s0\0").is_ok());
        assert!(context("system_u:system_r:kmod_t:s0 forged").is_err());
    }
}
