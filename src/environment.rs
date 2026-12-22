// Copyright (c) 2026 Irrevia Studios
// SPDX-License-Identifier: BlueOak-1.0.0 OR MIT

//! Validate and preserve only the environment the kernel caller is expected to supply.

use core::{
    iter::once,
    net::{Ipv4Addr, Ipv6Addr},
};
use std::{
    collections::{BTreeMap, HashSet},
    ffi::{CString, OsStr, OsString},
    fs::File,
    io::{self, ErrorKind, Read as _},
};

use nix::sys::statfs::{PROC_SUPER_MAGIC, fstatfs};

use crate::request::{Helper, number};

/// Environment key marking a handoff to prevent recursive dispatch.
pub const DISPATCHED: &str = "USERMODE_HELPER_DISPATCHED";

/// The x86-64 Linux exec limit for argument and environment strings combined.
const STARTUP_LIMIT: u64 = 0x60_0000;

/// Check the initial Linux environment records that libc may omit from its view.
pub fn validate_startup(helper: Helper) -> io::Result<()> {
    let file = File::open("/proc/thread-self/environ")?;
    if fstatfs(&file)?.filesystem_type() != PROC_SUPER_MAGIC {
        return Err(ErrorKind::PermissionDenied.into());
    }
    let mut contents = Vec::new();
    let count = file
        .take(STARTUP_LIMIT.saturating_add(1))
        .read_to_end(&mut contents)?;
    if u64::try_from(count).map_or(true, |size| size > STARTUP_LIMIT) {
        return Err(ErrorKind::InvalidData.into());
    }
    validate_records(helper, &contents)
}

/// Require complete NUL-terminated records with distinct, nonempty names.
fn validate_records(helper: Helper, contents: &[u8]) -> io::Result<()> {
    if contents.is_empty() {
        return Ok(());
    }
    let payload = contents.strip_suffix(b"\0").ok_or(ErrorKind::InvalidData)?;
    // The in-kernel DRBD callbacks emit two empty trailing peer fields when an
    // address is unavailable. The libc environment iterator omits these fields.
    let records = if matches!(helper, Helper::Drbd) {
        payload.strip_suffix(b"\0\0").unwrap_or(payload)
    } else {
        payload
    };
    let mut names = HashSet::new();
    for record in records.split(|byte| *byte == 0) {
        let mut fields = record.splitn(2, |byte| *byte == b'=');
        match (fields.next(), fields.next()) {
            (Some(name), Some(_)) if !name.is_empty() && names.insert(name) => (),
            _ => return Err(ErrorKind::InvalidData.into()),
        }
    }
    Ok(())
}

/// Validate caller-specific entries as a set before forwarding original bytes.
pub fn checked<I>(
    helper: Helper,
    arguments: &[OsString],
    variables: I,
    recovery_root: &str,
) -> io::Result<Vec<CString>>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let mut retained = BTreeMap::new();
    let action = arguments
        .first()
        .map(OsString::as_os_str)
        .and_then(OsStr::to_str);
    for (name, value) in variables {
        let bytes = value.as_encoded_bytes();
        let keep = match (helper, name.as_encoded_bytes()) {
            (_, b"HOME") => bytes == b"/",
            (_, b"TERM") => bytes == b"linux",
            (_, b"PATH") => matches!(
                bytes,
                b"/sbin:/bin:/usr/sbin:/usr/bin" | b"/sbin:/usr/sbin:/bin:/usr/bin"
            ),
            (Helper::Drbd, b"DRBD_PEER_AF" | b"DRBD_PEER_ADDRESS") => true,
            (
                Helper::NfsClientTracking,
                b"NFSDCLTRACK_CLIENT_HAS_SESSION"
                | b"NFSDCLTRACK_GRACE_START"
                | b"NFSDCLTRACK_LEGACY_RECDIR"
                | b"NFSDCLTRACK_LEGACY_TOPDIR",
            ) => {
                if !valid_tracking_value(action, name.as_encoded_bytes(), &value, recovery_root) {
                    return Err(ErrorKind::InvalidData.into());
                }
                true
            }
            _ => false,
        };
        if keep && retained.insert(name, value).is_some() {
            return Err(ErrorKind::InvalidData.into());
        }
    }
    if matches!(helper, Helper::Drbd) && !valid_peer(&retained) {
        return Err(ErrorKind::InvalidData.into());
    }

    once(Ok(c"USERMODE_HELPER_DISPATCHED=1".to_owned()))
        .chain(retained.into_iter().map(|(mut name, value)| {
            name.push("=");
            name.push(value);
            CString::new(name.into_encoded_bytes())
                .map_err(|error| io::Error::new(ErrorKind::InvalidData, error))
        }))
        .collect()
}

/// The DRBD kernel provides both peer fields together when an address is known.
fn valid_peer(retained: &BTreeMap<OsString, OsString>) -> bool {
    let supplied_family = retained.get(OsStr::new("DRBD_PEER_AF"));
    let supplied_address = retained.get(OsStr::new("DRBD_PEER_ADDRESS"));
    match (supplied_family, supplied_address) {
        (None, None) => true,
        (Some(family), Some(address)) => match family.as_encoded_bytes() {
            b"ipv4" | b"ssocks" => address
                .to_str()
                .is_some_and(|text| text.len() <= 15 && text.parse::<Ipv4Addr>().is_ok()),
            b"ipv6" => address
                .to_str()
                .is_some_and(|text| text.len() <= 39 && text.parse::<Ipv6Addr>().is_ok()),
            _ => false,
        },
        _ => false,
    }
}

/// Permit the fields emitted for each NFS tracking action and bound legacy paths.
fn valid_tracking_value(action: Option<&str>, name: &[u8], value: &OsStr, root: &str) -> bool {
    match (action, name) {
        (Some("create" | "check"), b"NFSDCLTRACK_CLIENT_HAS_SESSION") => {
            matches!(value.as_encoded_bytes(), b"Y" | b"N")
        }
        (Some("init" | "create"), b"NFSDCLTRACK_GRACE_START") => {
            value.len() <= 20 && number::<i64>(value.as_encoded_bytes()).is_some()
        }
        (Some("gracedone"), b"NFSDCLTRACK_LEGACY_TOPDIR") => value == root,
        (Some("check"), b"NFSDCLTRACK_LEGACY_RECDIR") => value.to_str().is_some_and(|text| {
            text.rsplit_once('/').is_some_and(|(parent, child)| {
                parent == root
                    && child.len() == 32
                    && child.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
        }),
        _ => false,
    }
}

#[cfg(test)]
#[expect(
    clippy::assertions_on_result_states,
    reason = "Tests assert explicit acceptance and refusal outcomes"
)]
mod tests {
    use std::ffi::{CString, OsString};

    use crate::request::Helper;

    use super::{checked, validate_records};

    #[test]
    fn validates_initial_environment_records() {
        let cases: &[(Helper, &[u8], bool)] = &[
            (Helper::Modprobe, b"", true),
            (Helper::Modprobe, b"HOME=/\0X=value=more\0", true),
            (Helper::Modprobe, b"HOME=/\0broken\0", false),
            (Helper::Modprobe, b"=value\0", false),
            (Helper::Modprobe, b"X=1\0X=2\0", false),
            (Helper::Modprobe, b"HOME=/", false),
            (Helper::Modprobe, b"HOME=/\0\0\0", false),
            (Helper::Drbd, b"HOME=/\0\0\0", true),
            (Helper::Drbd, b"HOME=/\0\0", false),
            (Helper::Drbd, b"HOME=/\0\0\0\0", false),
        ];
        for &(helper, records, expected) in cases {
            assert_eq!(validate_records(helper, records).is_ok(), expected);
        }
    }

    #[test]
    fn validates_peer_pairs() {
        let variables = |family: &str, address: &str| {
            [
                (OsString::from("DRBD_PEER_AF"), OsString::from(family)),
                (OsString::from("DRBD_PEER_ADDRESS"), OsString::from(address)),
            ]
        };
        assert!(checked(Helper::Drbd, &[], variables("ipv4", "192.0.2.4"), "").is_ok());
        assert!(checked(Helper::Drbd, &[], variables("ipv6", "2001:db8::4"), "").is_ok());
        assert!(checked(Helper::Drbd, &[], variables("ssocks", "192.0.2.4"), "").is_ok());
        assert!(checked(Helper::Drbd, &[], variables("ipv4", "2001:db8::4"), "").is_err());
        assert!(checked(Helper::Drbd, &[], variables("other", "192.0.2.4"), "").is_err());
        assert!(
            checked(
                Helper::Drbd,
                &[],
                variables("ipv4", "192.0.2.4").into_iter().take(1),
                ""
            )
            .is_err()
        );
        assert!(
            checked(
                Helper::Drbd,
                &[],
                variables("ipv4", "192.0.2.4")
                    .into_iter()
                    .chain(variables("ipv4", "192.0.2.4")),
                ""
            )
            .is_err()
        );
    }

    #[test]
    fn validates_tracking_values_per_action() {
        let check = |action: &str, name: &str, value: &str| {
            checked(
                Helper::NfsClientTracking,
                &[OsString::from(action)],
                [(OsString::from(name), OsString::from(value))],
                "/var/lib/nfs/v4recovery",
            )
        };
        assert!(check("create", "NFSDCLTRACK_CLIENT_HAS_SESSION", "Y").is_ok());
        assert!(check("create", "NFSDCLTRACK_CLIENT_HAS_SESSION", "Yes").is_err());
        assert!(check("init", "NFSDCLTRACK_GRACE_START", "-12").is_ok());
        assert!(check("init", "NFSDCLTRACK_GRACE_START", "9223372036854775808").is_err());
        assert!(check("remove", "NFSDCLTRACK_GRACE_START", "42").is_err());
        assert!(check("gracedone", "NFSDCLTRACK_LEGACY_TOPDIR", "/etc").is_err());
        assert!(
            check(
                "gracedone",
                "NFSDCLTRACK_LEGACY_TOPDIR",
                "/var/lib/nfs/v4recovery"
            )
            .is_ok()
        );
        assert!(
            check(
                "check",
                "NFSDCLTRACK_LEGACY_RECDIR",
                "/var/lib/nfs/v4recovery/0123456789abcdef0123456789abcdef"
            )
            .is_ok()
        );
        assert!(
            check(
                "check",
                "NFSDCLTRACK_LEGACY_RECDIR",
                "/var/lib/nfs/v4recovery/../0123456789abcdef0123456789abcdef"
            )
            .is_err()
        );
    }

    #[test]
    fn drops_unrelated_variables() {
        let variables = [
            (
                OsString::from("LD_PRELOAD"),
                OsString::from("/tmp/plugin.so"),
            ),
            (OsString::from("PATH"), OsString::from("/tmp")),
            (OsString::from("TERM"), OsString::from("linux")),
        ];
        assert!(
            checked(Helper::Modprobe, &[], variables, "").is_ok_and(|environment| environment
                .iter()
                .map(CString::as_c_str)
                .eq([c"USERMODE_HELPER_DISPATCHED=1", c"TERM=linux"]))
        );
    }
}
