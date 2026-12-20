# Sources

## Kernel

- Linux usermode helper startup and wait semantics. [Linux 6.12 source](https://github.com/torvalds/linux/blob/v6.12/kernel/umh.c)
- Linux 7.3.10 release archive, SHA-256
  `42d0e97a7573f377b98f372b69a71c4e7551c9694937917134f076d4961030a1`.
  [Release archive](https://cdn.kernel.org/pub/linux/kernel/v7.x/linux-7.3.10.tar.xz)
- Irrevia Linux source at `d6fafaa1ad9ba102ff00ed41148879fbc1eb8b53`.
  [Source tree](https://github.com/Irrevia-Studios/linux/tree/d6fafaa1ad9ba102ff00ed41148879fbc1eb8b53)
- The Linux descriptor-based exec interface. [execveat(2)](https://man7.org/linux/man-pages/man2/execveat.2.html)

## Providers

| Provider | Interface reference |
| --- | --- |
| `request-key` | [keyutils request-key source](https://git.kernel.org/pub/scm/linux/kernel/git/dhowells/keyutils.git/tree/request-key.c) |
| `poweroff` and `reboot` via systemd | [systemctl source](https://github.com/systemd/systemd/blob/v262.2/src/systemctl/systemctl-start-unit.c) |
| `poweroff` and `reboot` via SysVinit | [halt source](https://github.com/slicer69/sysvinit/blob/3.15/src/halt.c) |
| `bridge-stp` | [mstpd bridge helper example](https://github.com/mstpd/mstpd/blob/2e747d80ad48ffd32ec2f918b48a7c7a3916253b/bridge-stp.in) |
| `ocfs2_hb_ctl` | [OCFS2 tools source](https://github.com/markfasheh/ocfs2-tools/blob/master/ocfs2_hb_ctl/ocfs2_hb_ctl.c) |
| `drbdadm` | [DRBD utilities source](https://github.com/LINBIT/drbd-utils/blob/v9.27.0/user/v9/drbdadm_main.c) |
| `nfs_cache_getent` | [Linux NFS cache helper example](https://github.com/Irrevia-Studios/linux/blob/d6fafaa1ad9ba102ff00ed41148879fbc1eb8b53/Documentation/admin-guide/nfs/nfs-client.rst) |
| `nfsdcltrack` | [NFS utilities client tracking source](https://git.kernel.org/pub/scm/linux/kernel/git/rw/nfs-utils.git/tree/utils/nfsdcltrack/nfsdcltrack.c) |
| `nfsd-recall-failed` | [Linux pNFS fencing example](https://github.com/Irrevia-Studios/linux/blob/d6fafaa1ad9ba102ff00ed41148879fbc1eb8b53/Documentation/admin-guide/nfs/pnfs-block-server.rst) |
| `tomoyo-init` | [TOMOYO tools source archive](https://sourceforge.net/projects/tomoyo/files/tomoyo-tools/) |
| `modprobe` | [kmod modprobe source](https://github.com/kmod-project/kmod/blob/v34.2/tools/modprobe.c) |
| `systemd-coredump` | [systemd coredump documentation](https://systemd.io/COREDUMP/) |

## Compilation and patches

- Rust and LLVM artifacts and their digests.
  [Pinned toolchain](reference/irralloc_dist/packaging/official-toolchain.json)
- Upstream policies for toolchains, licenses, and integration.
  [irralloc reference revision](reference/irralloc_dist/SOURCE.md)
- The pinned dependency repositories and crate revisions.
  [Dependency provenance](vendor/PROVENANCE.json)
- The glibc implementation used by the SIGPIPE wrapper.
  [glibc signal source](https://raw.githubusercontent.com/bminor/glibc/glibc-2.41/sysdeps/posix/signal.c)
