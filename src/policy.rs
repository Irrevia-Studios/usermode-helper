// Copyright (c) 2026 Irrevia Studios
// SPDX-License-Identifier: BlueOak-1.0.0 OR MIT

//! Read bounded configuration from root-managed policy files.

use std::{
    collections::HashSet,
    ffi::OsStr,
    io::{self, ErrorKind, Read as _},
};

use caps::Capability;

use crate::{
    executable::{FilePurpose, open_verified},
    request::Helper,
};

/// Optional override of the kernel's default legacy recovery directory.
const NFS_RECOVERY_ROOT: &str = "/etc/usermode-helper/nfs-legacy-root";
/// The default in Linux `fs/nfsd/nfs4recover.c`.
const DEFAULT_RECOVERY_ROOT: &str = "/var/lib/nfs/v4recovery";
/// Maximum bytes accepted from one policy file.
const POLICY_LIMIT: u64 = 0x1_0000;

/// Mandatory enforcing kernel policy selected for a helper.
pub enum Backend {
    /// Stack the helper's named `AppArmor` profile.
    #[cfg(feature = "apparmor")]
    AppArmor,
    /// The type expected from the provider's automatic `SELinux` transition.
    Selinux(String),
}

/// Deployment-specific authority for a single provider operation.
pub struct Contract {
    /// The kernel policy that must confine the provider and its descendants.
    pub backend: Backend,
    /// The capability ceiling for this provider.
    pub capabilities: HashSet<Capability>,
    /// The fixed `AppArmor` policy name for this provider.
    #[cfg(feature = "apparmor")]
    pub profile: &'static str,
}

/// Read the explicit confinement and capability contract for a validated request.
pub fn contract(helper: Helper) -> io::Result<Contract> {
    let path = format!("/etc/usermode-helper/contracts/{}", helper.profile());
    parse_contract(&read_policy(&path)?, helper)
}

/// Parse the required backend line followed by zero or more exact capability names.
fn parse_contract(contents: &str, helper: Helper) -> io::Result<Contract> {
    let mut entries = contents
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let backend = match entries.next() {
        Some(line) if line.starts_with("selinux ") => {
            let domain = line
                .strip_prefix("selinux ")
                .ok_or(ErrorKind::InvalidData)?;
            if domain.is_empty()
                || !domain
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            {
                return Err(ErrorKind::InvalidData.into());
            }
            Backend::Selinux(domain.to_owned())
        }
        #[cfg(feature = "apparmor")]
        Some("apparmor") => Backend::AppArmor,
        _ => return Err(ErrorKind::InvalidData.into()),
    };
    let mut capabilities = HashSet::new();
    for name in entries {
        let capability = name
            .parse::<Capability>()
            .map_err(|_error| ErrorKind::InvalidData)?;
        if capability.to_string() != name
            || !capability_allowed(helper, capability)
            || !capabilities.insert(capability)
        {
            return Err(ErrorKind::InvalidData.into());
        }
    }
    Ok(Contract {
        backend,
        capabilities,
        #[cfg(feature = "apparmor")]
        profile: helper.profile(),
    })
}

/// Keep policy-management powers out of every provider and bound module and reboot powers to their own routes.
const fn capability_allowed(helper: Helper, capability: Capability) -> bool {
    if matches!(helper, Helper::Modprobe) {
        return matches!(capability, Capability::CAP_SYS_MODULE);
    }
    !matches!(
        capability,
        Capability::CAP_SETPCAP
            | Capability::CAP_MAC_ADMIN
            | Capability::CAP_MAC_OVERRIDE
            | Capability::CAP_SYS_MODULE
    ) && (!matches!(capability, Capability::CAP_SYS_BOOT)
        || matches!(helper, Helper::Poweroff | Helper::Reboot))
}

/// Read the only directory from which NFS legacy paths may be supplied.
pub fn recovery_root() -> io::Result<String> {
    match read_policy(NFS_RECOVERY_ROOT) {
        Ok(contents) => {
            let root = contents.trim();
            if root.len() > 4062
                || !root.strip_prefix('/').is_some_and(|tail| {
                    tail.split('/').all(|part| {
                        !part.is_empty()
                            && !matches!(part, "." | "..")
                            && !part.bytes().any(|byte| byte.is_ascii_control())
                    })
                })
            {
                return Err(ErrorKind::InvalidData.into());
            }
            Ok(root.to_owned())
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(DEFAULT_RECOVERY_ROOT.to_owned()),
        Err(error) => Err(error),
    }
}

/// Resolve and read a policy by descriptor, bounding the read before parsing.
fn read_policy(path: &str) -> io::Result<String> {
    let file = open_verified(OsStr::new(path), FilePurpose::Policy)?;
    let mut contents = String::new();
    let count = file
        .take(POLICY_LIMIT.saturating_add(1))
        .read_to_string(&mut contents)?;
    if u64::try_from(count).map_or(true, |bytes| bytes > POLICY_LIMIT) {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(contents)
}

#[cfg(test)]
#[expect(
    clippy::assertions_on_result_states,
    reason = "Tests assert acceptance and refusal of complete policy inputs"
)]
mod tests {
    use crate::request::Helper;

    use super::parse_contract;

    #[test]
    fn limits_contract_capabilities() {
        assert!(parse_contract("selinux kmod_t\nCAP_SYS_MODULE\n", Helper::Modprobe).is_ok());
        assert!(parse_contract("selinux kmod_t\nCAP_SYS_ADMIN\n", Helper::Modprobe).is_err());
        assert!(parse_contract("selinux bridge_t\nCAP_SYS_MODULE\n", Helper::BridgeStp).is_err());
        assert!(parse_contract("selinux bridge_t\nCAP_MAC_ADMIN\n", Helper::BridgeStp).is_err());
        assert!(parse_contract("selinux bridge_t\nCAP_NET_ADMIN\n", Helper::BridgeStp).is_ok());
        assert!(parse_contract("selinux reboot_t\nCAP_SYS_BOOT\n", Helper::Reboot).is_ok());
        assert!(parse_contract("selinux reboot_t\nCAP_SYS_BOOT\n", Helper::RequestKey).is_err());
        assert!(parse_contract("selinux request_key_t\n", Helper::RequestKey).is_ok());
        assert!(parse_contract("\n", Helper::RequestKey).is_err());
    }
}
