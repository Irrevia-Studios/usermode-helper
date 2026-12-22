// Copyright (c) 2026 Irrevia Studios
// SPDX-License-Identifier: BlueOak-1.0.0 OR MIT

//! Argument and environment contracts for the supported kernel callers.

use core::{
    net::{IpAddr, Ipv6Addr},
    str::{self, FromStr},
};
use std::ffi::{OsStr, OsString};

/// The largest supported argument list, excluding the requested path.
pub const MAX_ARGUMENTS: usize = 10;

/// Value accepted when a systemd pipe request has no pidfd.
const NO_PIDFD: i32 = -1;

/// A kernel caller whose executable path and arguments are understood.
#[derive(Clone, Copy)]
pub enum Helper {
    /// Userspace spanning tree control.
    BridgeStp,
    /// DRBD device or connection callback.
    Drbd,
    /// Kernel module lookup.
    Modprobe,
    /// NFS hostname cache lookup.
    NfsCacheGetent,
    /// NFS server client tracking.
    NfsClientTracking,
    /// NFS server layout recall failure.
    NfsRecallFailed,
    /// OCFS2 heartbeat group teardown.
    Ocfs2Heartbeat,
    /// Orderly poweroff.
    Poweroff,
    /// Orderly reboot.
    Reboot,
    /// Key instantiation upcall.
    RequestKey,
    /// systemd core pipe handler.
    SystemdCoredump,
    /// TOMOYO policy initialization.
    TomoyoInit,
}

#[expect(
    clippy::arbitrary_source_item_ordering,
    reason = "Methods follow the order of path selection, argument validation and environment filtering"
)]
impl Helper {
    /// Select a helper from an exact absolute path in the kernel's `argv[0]`.
    pub fn from_path(path: &OsStr) -> Option<Self> {
        let (directory, name) = path.to_str()?.rsplit_once('/')?;
        match (directory, name) {
            ("/usr/lib/systemd" | "/lib/systemd", "systemd-coredump") => {
                Some(Self::SystemdCoredump)
            }
            ("/sbin" | "/usr/sbin" | "/usr/bin", "request-key") => Some(Self::RequestKey),
            ("/sbin" | "/usr/sbin" | "/usr/bin", "poweroff") => Some(Self::Poweroff),
            ("/sbin" | "/usr/sbin" | "/usr/bin", "reboot") => Some(Self::Reboot),
            ("/sbin" | "/usr/sbin" | "/usr/bin", "bridge-stp") => Some(Self::BridgeStp),
            ("/sbin" | "/usr/sbin" | "/usr/bin", "ocfs2_hb_ctl") => Some(Self::Ocfs2Heartbeat),
            ("/sbin" | "/usr/sbin" | "/usr/bin", "drbdadm") => Some(Self::Drbd),
            ("/sbin" | "/usr/sbin" | "/usr/bin", "nfs_cache_getent") => Some(Self::NfsCacheGetent),
            ("/sbin" | "/usr/sbin" | "/usr/bin", "nfsdcltrack") => Some(Self::NfsClientTracking),
            ("/sbin" | "/usr/sbin" | "/usr/bin", "nfsd-recall-failed") => {
                Some(Self::NfsRecallFailed)
            }
            ("/sbin" | "/usr/sbin" | "/usr/bin", "tomoyo-init") => Some(Self::TomoyoInit),
            ("/sbin" | "/usr/sbin" | "/usr/bin", "modprobe") => Some(Self::Modprobe),
            _ => None,
        }
    }

    /// Validate the upstream caller's argument shape and positional values.
    #[expect(
        clippy::pattern_type_mismatch,
        reason = "Byte-slice patterns show the kernel's literal argument vectors"
    )]
    pub fn accepts(self, arguments: &[OsString]) -> bool {
        let bytes = arguments
            .iter()
            .map(|argument| argument.as_encoded_bytes())
            .collect::<Vec<_>>();
        match (self, bytes.as_slice()) {
            (Self::Poweroff | Self::Reboot | Self::TomoyoInit, [])
            | (Self::NfsClientTracking, [b"init"]) => true,
            (Self::RequestKey, [b"create", key, uid, gid, thread, process, session]) => {
                number::<i32>(key).is_some_and(i32::is_positive)
                    && number::<i32>(uid).is_some()
                    && number::<i32>(gid).is_some()
                    && [thread, process, session].iter().all(|keyring| {
                        number::<i32>(keyring).is_some_and(|serial| !serial.is_negative())
                    })
            }
            (Self::BridgeStp, [interface, b"start" | b"stop"]) => {
                positional(interface, 15) && !interface.contains(&b':')
            }
            (Self::Ocfs2Heartbeat, [b"-K", b"-u", uuid]) => uuid.len() == 32 && is_hex(uuid),
            (Self::Drbd, [event, resource]) => drbd_callback(event, resource),
            (Self::NfsCacheGetent, [b"dns_resolve", hostname]) => positional(hostname, 255),
            (Self::NfsClientTracking, [b"create" | b"remove" | b"check", client]) => {
                client.len() <= 2048 && client.len().is_multiple_of(2) && is_hex(client)
            }
            (Self::NfsClientTracking, [b"gracedone", timestamp]) => {
                number::<i64>(timestamp).is_some()
            }
            (Self::NfsRecallFailed, [address, superblock]) => {
                client_address(address)
                    && !superblock.is_empty()
                    && superblock.len() <= 31
                    && !superblock.starts_with(b"-")
                    && !superblock.iter().any(u8::is_ascii_control)
            }
            (Self::Modprobe, [b"-q", b"--", module]) => module_name(module),
            (
                Self::SystemdCoredump,
                [
                    pid,
                    uid,
                    gid,
                    signal,
                    timestamp,
                    limit,
                    hostname,
                    extra @ ..,
                ],
            ) => {
                number::<i32>(pid).is_some_and(i32::is_positive)
                    && number::<u32>(uid).is_some()
                    && number::<u32>(gid).is_some()
                    && number::<u8>(signal)
                        .is_some_and(|signal_number| (1..=64).contains(&signal_number))
                    && number::<i64>(timestamp).is_some()
                    && number::<u64>(limit).is_some()
                    && hostname.len() <= 64
                    && match extra {
                        [] | [b"0" | b"1" | b"2"] => true,
                        [b"0" | b"1" | b"2", pidfd, thread @ ..] => {
                            (pidfd.is_empty()
                                || number::<i32>(pidfd).is_some_and(|fd| fd >= NO_PIDFD))
                                && match thread {
                                    [] => true,
                                    [tid] => number::<i32>(tid).is_some_and(i32::is_positive),
                                    _ => false,
                                }
                        }
                        _ => false,
                    }
            }
            _ => false,
        }
    }

    /// Name of the enforcing `AppArmor` profile for this kernel request.
    pub const fn profile(self) -> &'static str {
        match self {
            Self::BridgeStp => "usermode-helper.bridge-stp",
            Self::Drbd => "usermode-helper.drbdadm",
            Self::Modprobe => "usermode-helper.modprobe",
            Self::NfsCacheGetent => "usermode-helper.nfs_cache_getent",
            Self::NfsClientTracking => "usermode-helper.nfsdcltrack",
            Self::NfsRecallFailed => "usermode-helper.nfsd-recall-failed",
            Self::Ocfs2Heartbeat => "usermode-helper.ocfs2_hb_ctl",
            Self::Poweroff => "usermode-helper.poweroff",
            Self::Reboot => "usermode-helper.reboot",
            Self::RequestKey => "usermode-helper.request-key",
            Self::SystemdCoredump => "usermode-helper.systemd-coredump",
            Self::TomoyoInit => "usermode-helper.tomoyo-init",
        }
    }
}

/// Check a module name or alias as emitted by kernel module requests.
fn module_name(bytes: &[u8]) -> bool {
    positional(bytes, 55)
        && bytes.iter().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(*byte, b'-' | b'_' | b'.' | b':' | b'(' | b')' | b',' | b'+')
        })
}

/// Parse the canonical decimal spelling emitted by the kernel's formatters.
pub fn number<T>(bytes: &[u8]) -> Option<T>
where
    T: FromStr,
{
    let digits = bytes.strip_prefix(b"-").unwrap_or(bytes);
    if digits.is_empty()
        || (digits.starts_with(b"0") && bytes != b"0")
        || !digits.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    str::from_utf8(bytes).ok()?.parse().ok()
}

/// Check a bounded operand for command options, path separators and whitespace.
fn positional(bytes: &[u8], max_bytes: usize) -> bool {
    !bytes.is_empty()
        && bytes.len() <= max_bytes
        && !bytes.starts_with(b"-")
        && !matches!(bytes, b"." | b"..")
        && bytes
            .iter()
            .all(|byte| *byte != b'/' && !byte.is_ascii_whitespace() && !byte.is_ascii_control())
}

/// Check a nonempty hexadecimal identifier.
fn is_hex(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(u8::is_ascii_hexdigit)
}

/// Device notifications use minor numbers and fencing callbacks use resource names.
fn drbd_callback(event: &[u8], resource: &[u8]) -> bool {
    match event {
        b"fence-peer" | b"unfence-peer" => positional(resource, 255),
        b"before-resync-source"
        | b"before-resync-target"
        | b"after-resync-target"
        | b"initial-split-brain"
        | b"local-io-error"
        | b"out-of-sync"
        | b"pri-lost"
        | b"pri-lost-after-sb"
        | b"pri-on-incon-degr"
        | b"split-brain" => resource
            .strip_prefix(b"minor-")
            .and_then(number::<u32>)
            .is_some(),
        _ => false,
    }
}

/// `rpc_ntop` emits an IPv4 address or an IPv6 address with an optional numeric scope.
fn client_address(address: &[u8]) -> bool {
    let Ok(text) = str::from_utf8(address) else {
        return false;
    };
    match text.split_once('%') {
        Some((ip, scope)) => {
            ip.parse::<Ipv6Addr>().is_ok() && number::<u32>(scope.as_bytes()).is_some()
        }
        None => text.parse::<IpAddr>().is_ok(),
    }
}

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "A malformed fixture propagates its error and a matcher failure reports an assertion"
)]
mod tests {
    //! Exercise the request policy without executing a system helper.

    use std::{
        ffi::{OsStr, OsString},
        io::{self, ErrorKind},
        os::unix::ffi::OsStringExt as _,
    };

    use super::Helper;

    #[test]
    fn fuzzes_kernel_formatted_argument_vectors() -> io::Result<()> {
        const ROUNDS: u32 = 4096;
        const COREDUMP_NUMERIC_FIELDS: [usize; 8] = [0, 1, 2, 3, 4, 5, 8, 9];
        let mut state: u32 = 0x49c7_8e21;
        for round in 0..ROUNDS {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let signed = i64::from(state).saturating_sub(0x8000_0000);
            let signed_id = i32::try_from(signed)
                .map_err(|_error| ErrorKind::InvalidInput)?
                .to_string();
            let seconds = i64::from(state)
                .wrapping_mul(0x1_0000_0000)
                .wrapping_add(i64::from(round))
                .to_string();
            let id = (state & 0x3fff_ffff).saturating_add(1).to_string();
            let user = state.to_string();
            let slot = usize::try_from(round).map_err(|_error| ErrorKind::InvalidInput)?;
            let coredump_field = *COREDUMP_NUMERIC_FIELDS
                .get(slot.wrapping_rem(COREDUMP_NUMERIC_FIELDS.len()))
                .ok_or(ErrorKind::InvalidInput)?;
            let cases = [
                (
                    "/sbin/request-key",
                    vec!["create", &id, &signed_id, &signed_id, "0", "0", &id],
                    slot.wrapping_rem(6).saturating_add(1),
                ),
                ("/sbin/nfsdcltrack", vec!["gracedone", &seconds], 1),
                (
                    "/usr/lib/systemd/systemd-coredump",
                    vec![
                        &id,
                        &user,
                        &user,
                        "11",
                        &seconds,
                        "18446744073709551615",
                        "host",
                        "1",
                        "3",
                        &id,
                    ],
                    coredump_field,
                ),
            ];
            for (path, vector, index) in cases {
                let helper = Helper::from_path(OsStr::new(path)).ok_or(ErrorKind::InvalidInput)?;
                let numeric = vector.get(index).ok_or(ErrorKind::InvalidInput)?;
                let mut arguments = vector
                    .iter()
                    .copied()
                    .map(OsString::from)
                    .collect::<Vec<_>>();
                assert!(helper.accepts(&arguments));
                for mutated in [
                    format!("+{numeric}"),
                    format!("0{numeric}"),
                    String::from("-0"),
                    format!("{numeric} "),
                    String::from("18446744073709551616"),
                ] {
                    *arguments.get_mut(index).ok_or(ErrorKind::InvalidInput)? = mutated.into();
                    assert!(!helper.accepts(&arguments));
                }
                let low = u8::try_from(state & 0xff).map_err(|_error| ErrorKind::InvalidInput)?;
                let corrupted = vec![low, 0xff];
                *arguments.get_mut(index).ok_or(ErrorKind::InvalidInput)? =
                    OsString::from_vec(corrupted);
                assert!(!helper.accepts(&arguments));
                *arguments.get_mut(index).ok_or(ErrorKind::InvalidInput)? = (*numeric).into();
                arguments.insert(0, "unexpected".into());
                assert!(!helper.accepts(&arguments));
                arguments.clear();
                assert!(!helper.accepts(&arguments));
            }
        }
        Ok(())
    }

    #[test]
    fn accepts_kernel_requests() {
        let cases: &[(&str, &[&str])] = &[
            (
                "/sbin/request-key",
                &["create", "4", "1000", "1000", "0", "0", "7"],
            ),
            ("/sbin/poweroff", &[]),
            ("/sbin/reboot", &[]),
            ("/usr/sbin/bridge-stp", &["br0", "start"]),
            (
                "/sbin/ocfs2_hb_ctl",
                &["-K", "-u", "0123456789ABCDEF0123456789ABCDEF"],
            ),
            ("/sbin/drbdadm", &["before-resync-source", "minor-1"]),
            ("/sbin/drbdadm", &["fence-peer", "volume-1"]),
            ("/sbin/nfs_cache_getent", &["dns_resolve", "nfs.example"]),
            ("/sbin/nfsdcltrack", &["check", "0123"]),
            ("/sbin/nfsd-recall-failed", &["fe80::1%4", "pool/dataset"]),
            ("/usr/bin/tomoyo-init", &[]),
            ("/sbin/modprobe", &["-q", "--", "fs-ext4"]),
            (
                "/sbin/modprobe",
                &["-q", "--", "crypto-authenc(hmac(sha256),cbc(aes))"],
            ),
            (
                "/lib/systemd/systemd-coredump",
                &["2", "1000", "1000", "11", "42", "0", "host"],
            ),
            (
                "/usr/lib/systemd/systemd-coredump",
                &[
                    "2",
                    "1000",
                    "1000",
                    "11",
                    "42",
                    "18446744073709551615",
                    "host",
                    "1",
                    "3",
                ],
            ),
            (
                "/usr/lib/systemd/systemd-coredump",
                &["2", "1000", "1000", "11", "42", "0", "host", "1", "", "19"],
            ),
        ];
        for &(path, arguments) in cases {
            let os_arguments = arguments
                .iter()
                .copied()
                .map(OsString::from)
                .collect::<Vec<_>>();
            assert!(
                Helper::from_path(OsStr::new(path))
                    .is_some_and(|helper| helper.accepts(&os_arguments))
            );
        }
    }

    #[test]
    fn rejects_unsupported_paths_and_arguments() {
        for path in [
            "modprobe",
            "/bin/sh",
            "/tmp/modprobe",
            "/sbin/../sbin/modprobe",
        ] {
            assert!(Helper::from_path(OsStr::new(path)).is_none());
        }
        let cases: &[(Helper, &[&str])] = &[
            (Helper::Poweroff, &["-f"]),
            (Helper::BridgeStp, &["--help", "start"]),
            (Helper::Drbd, &["down", "minor-1"]),
            (Helper::NfsClientTracking, &["check", "abc"]),
            (Helper::Modprobe, &["-q", "--", "/tmp/module.ko"]),
            (Helper::Modprobe, &["-q", "--", "module;other"]),
            (
                Helper::SystemdCoredump,
                &["2", "1000", "1000", "65", "42", "0", "host"],
            ),
            (
                Helper::SystemdCoredump,
                &["2", "1000", "1000", "11", "42", "0", "host", "1", "3", "0"],
            ),
            (
                Helper::SystemdCoredump,
                &[
                    "2", "1000", "1000", "11", "42", "0", "host", "1", "3", "19", "extra",
                ],
            ),
        ];
        for &(helper, arguments) in cases {
            let os_arguments = arguments
                .iter()
                .copied()
                .map(OsString::from)
                .collect::<Vec<_>>();
            assert!(!helper.accepts(&os_arguments));
        }
    }
}
