# Configure provider confinement

A provider is the executable that handles one kind of kernel request.
Enable a provider by installing its executable, loading its enforcing
SELinux or AppArmor policy, and installing its contract. The contract
names the policy and caps the Linux capabilities the provider can keep.

## Install a contract

Choose a file from [the sample contracts](../examples/contracts/). Each
file is named `usermode-helper.<helper>`, using the executable basename
even when the kernel requests a different path alias. The first active
line is either `selinux TYPE` or `apparmor`. Put each required capability
on its own line using the kernel's uppercase `CAP_*` name. Blank lines and
lines beginning with `#` are ignored.

For SELinux, replace the site type in a sample with the type the provider
will actually enter. The `modprobe` example below already uses the
`kmod_t` type. Install that contract as root from the repository root.

```sh
install -d -o root -g root -m 0755 /etc/usermode-helper/contracts
install -o root -g root -m 0644 examples/contracts/usermode-helper.modprobe \
  /etc/usermode-helper/contracts/usermode-helper.modprobe
```

The contract and all its ancestors must be root-owned. Directories and
contract files must deny writes to groups and other users. An empty
capability list leaves the provider with an empty capability ceiling.

The dispatcher clears the ambient and inheritable sets. It bounds the
effective, permitted, and bounding sets by both the contract and the
capabilities it already holds. `modprobe` can retain only
`CAP_SYS_MODULE`. `CAP_SYS_BOOT` is reserved for `poweroff` and `reboot`.
The dispatcher reserves `CAP_SETPCAP`, `CAP_MAC_ADMIN`, and
`CAP_MAC_OVERRIDE` from provider contracts.

## Set up SELinux

The [sample module](../examples/selinux/usermode_helper.te) shows the
`modprobe` handoff under the SELinux reference policy. It uses the base
policy's `kernel_t`, `kmod_exec_t`, and `kmod_t` types. Its rules put the
dispatcher in `usermode_helper_t` and give it the two SELinux queries needed
to compute and check the transition. The base policy governs the provider.

Check the provider's executable label before adapting the example. Run on
the target using the path the kernel requests.

```sh
provider=$(readlink -f /sbin/modprobe)
ls -Z "$provider"
matchpathcon -V "$provider"
```

The example uses `kmod_exec_t`. If the host uses a different entrypoint
type, use that type and its corresponding provider domain in the module
and contract. Use `sesearch --type_transition -t kmod_exec_t -c process`
to inspect existing rules.

From the repository root, compile the module with `checkmodule` and
`semodule_package`.

```sh
checkmodule -M -m -o usermode_helper.mod examples/selinux/usermode_helper.te
semodule_package -o usermode_helper.pp -m usermode_helper.mod
```

On the target, after installing the dispatcher and contract, load the
module and label the paths as root.

```sh
semodule -i usermode_helper.pp
semanage fcontext -a -t usermode_helper_exec_t '/usr/local/libexec/usermode-helper'
semanage fcontext -a -t usermode_helper_config_t '/etc/usermode-helper(/.*)?'
restorecon -v /usr/local/libexec/usermode-helper
restorecon -Rv /etc/usermode-helper
sesearch --type_transition -s usermode_helper_t -t kmod_exec_t -c process
```

Run SELinux in enforcing mode for both the dispatcher and the provider
domain. The dispatcher uses the executable's SELinux label to compute the
automatic transition. It requires the distinct provider type named in the
contract and sets that exact exec context. Give each site provider domain
the file, device, IPC, and child-execution rules its operation needs.
Keep child programs in the provider domain or transition them to another
domain with the required restrictions.

When the launcher already has `no_new_privs`, the base policy can allow
these transitions with the `nnp_nosuid_transition` policy capability and
the `process2 nnp_transition` rules in the module. Use an executable mount
that permits the transition. A `nosuid` mount can require a separate
`nosuid_transition` permission. [SELinux exec transition implementation](https://github.com/Irrevia-Studios/linux/blob/d6fafaa1ad9ba102ff00ed41148879fbc1eb8b53/security/selinux/hooks.c)

## Set up AppArmor

Build with `--apparmor`. Use `apparmor` as the first active line in the
contract and load the matching enforcing profile. The dispatcher stacks
the profile, checks its active name, and sets `no_new_privs`.

For `modprobe`, start with the [sample profile](../examples/apparmor/usermode-helper.modprobe).
Replace `/usr/bin/kmod` with the resolved provider path if it differs on
the host. Keep the profile name `usermode-helper.modprobe`. Load the profile
as root from the repository root and check that AppArmor reports it as
enforcing.

```sh
apparmor_parser -r examples/apparmor/usermode-helper.modprobe
aa-status
```

The `rix` rule gives a named executable read and inherited execute
permissions. If an operation needs a native child program, add that
program's exact path with `rix` and its required data paths. This keeps the
child under the stacked policy.

## Provider setup

- Use a native `modprobe` with its normal alias and dependency resolution.
  Check the effective configuration with `modprobe --showconfig`. On a
  shell-free host, remove `install` directives that would run a shell and
  express module dependencies with `softdep` where applicable.
- For `request-key`, choose native handlers in the keyutils configuration
  and allow their execution in the provider policy.
- For DRBD, leave shell-driven callback handlers disabled on a shell-free
  host. If a callback needs to launch a handler, use a native provider that
  executes it directly with an argument vector.
- Install native entry points for `bridge-stp`, `nfs_cache_getent`, and
  `nfsd-recall-failed` when those routes are enabled. The programs implement
  the site's spanning tree, hostname cache, or fencing operation.
- When poweroff and reboot go through systemd, authorize the corresponding
  D-Bus operations in policy. If a native provider issues the reboot syscall
  itself, add `CAP_SYS_BOOT` to its contract and allow the operation in its
  policy.

The dispatcher enables MDWE before checking and applying the provider policy. It
blocks writable executable mappings and execute permission upgrades on
existing mappings. The restriction applies to the provider and its
children. A missing contract, inactive policy, failed transition, or
rejected MDWE operation stops the handoff.

The dispatcher checks every path component for root ownership, follows up
to 40 trusted symlinks, and checks the final file's inode and ELF header.
It uses the checked descriptor to execute the file. Immediately before
exec, it resets SIGPIPE so the provider starts with the default disposition.
[SIGPIPE wrapper](../crates/sigpipe-default/SAFETY.md)
