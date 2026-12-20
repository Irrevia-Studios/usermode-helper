# Accepted Linux kernel requests

Linux passes the originally requested helper path as `argv[0]` to the
dispatcher. The path must match a listed spelling. The dispatcher validates
the arguments before it looks up the provider.

| Requested executable | Arguments after `argv[0]` |
| --- | --- |
| `/sbin/request-key` | `create KEY UID GID THREAD_KEYRING PROCESS_KEYRING SESSION_KEYRING` |
| `/sbin/poweroff`, `/sbin/reboot` | None. |
| `/sbin/bridge-stp` | An interface name followed by `start` or `stop`. |
| `/sbin/ocfs2_hb_ctl` | `-K -u UUID`, with a 32-digit hexadecimal UUID. |
| `/sbin/drbdadm` | A supported DRBD event followed by its minor number or resource name. |
| `/sbin/nfs_cache_getent` | `dns_resolve HOSTNAME`. |
| `/sbin/nfsdcltrack` | `init`, `create CLIENT`, `check CLIENT`, `remove CLIENT`, or `gracedone SECONDS`. Client IDs use hexadecimal pairs. |
| `/sbin/nfsd-recall-failed` | A client IP address and a filesystem identifier. |
| `/usr/bin/tomoyo-init` | None. |
| `/sbin/modprobe` | `-q -- MODULE`, where `MODULE` is a module name or alias. |
| `/usr/lib/systemd/systemd-coredump`, `/lib/systemd/systemd-coredump` | PID, UID, GID, signal, timestamp, core size limit, and hostname. A dump mode may follow, then a PID file descriptor and an initial-namespace thread ID. |

All names in the table except `systemd-coredump` are also accepted under
`/sbin`, `/usr/sbin`, and `/usr/bin`. The dispatcher opens the exact path
the kernel supplied. Those aliases cover common merged-`/usr` layouts.
For coredumps, use the helper path in the configured pipe form of
`kernel.core_pattern`. A systemd coredump socket receives the crash directly
from the kernel. [systemd coredump handling](https://www.freedesktop.org/software/systemd/man/262/systemd-coredump.html)

Decimal fields must fit the kernel's field type and use its canonical
spelling. Empty argument vectors, extra arguments, unsupported option
spellings, and malformed positional values are rejected.
[Argument matcher](../src/request.rs)

## Environment at handoff

The dispatcher reads the initial entries through
`/proc/thread-self/environ` and rejects malformed or duplicate names.
It passes only supported values from the environment visible through libc.
`HOME=/`, `TERM=linux`, and the kernel's standard `PATH` orders are allowed.
The dispatcher adds `USERMODE_HELPER_DISPATCHED=1` to prevent recursion.

- DRBD callbacks supply `DRBD_PEER_AF` and `DRBD_PEER_ADDRESS` together when
  the peer address is known. The dispatcher matches the address to the
  family. It accepts the two empty trailing slots the kernel leaves when no
  address is available.
- NFS client tracking accepts `Y` or `N` for a session flag and signed
  64-bit decimal grace timestamps for the actions that use them. A legacy
  recovery path must match `/var/lib/nfs/v4recovery` or a single
  32-hex-digit child, according to the action. Put the kernel's alternate
  canonical absolute recovery root on one line in the root-managed
  `/etc/usermode-helper/nfs-legacy-root` file when the host uses a different
  location.

[Environment matcher](../src/environment.rs)
