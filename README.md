# Linux usermode helper

The dispatcher handles requests from the Linux kernel to run userspace
programs such as `modprobe` and `request-key`. It checks the request, opens
the named executable, and applies the provider's security policy before
replacing itself with that executable. The provider receives the original
arguments and standard input.

## Configure it

Use an x86-64 GNU/Linux system with glibc 2.36 or later and a kernel with
memory-deny-write-execute (MDWE) support. Upstream Linux includes MDWE from
6.3. The dispatcher needs procfs mounted before the kernel invokes it.

1. Install the dispatcher as a root-owned executable. From a source checkout,
   build it first and run the following as root.

   ```sh
   install -D -o root -g root -m 0755 \
     target/x86_64-unknown-linux-gnu/release/usermode-helper \
     /usr/local/libexec/usermode-helper
   ```

2. Set the kernel configuration to use that executable.

   ```text
   CONFIG_STATIC_USERMODEHELPER=y
   CONFIG_STATIC_USERMODEHELPER_PATH="/usr/local/libexec/usermode-helper"
   ```

3. Install the native executable and an enforcing policy for each helper you
   enable. Install the matching contract under
   `/etc/usermode-helper/contracts/`. Start with the
   [configuration guide](docs/confinement.md), which includes a SELinux
   module for `modprobe` and a contract for each supported helper.

See the [accepted paths and arguments](docs/requests.md) before changing
kernel helper settings or choosing a provider.

## Build and test it

Use the pinned Rust and LLVM toolchains in the [build guide](docs/build.md).
From the repository root, build with `python3 build.py`. For AppArmor support,
build with `python3 build.py --apparmor`.

Run `cargo test --frozen --workspace --all-features` to exercise the
[bundled tests](docs/verification.md).

## Operational limits

The dispatcher requires real and effective UID 0. A helper must resolve to a
native x86-64 ELF executable through root-owned path components. For
shell-free systems, select providers and hooks that execute directly.
See [provider setup](docs/confinement.md#provider-setup) for examples.

| Exit status | Meaning |
| --- | --- |
| `2` | The dispatcher rejected the path, arguments, or environment. |
| `126` | A permission, confinement, or execution check refused the handoff. |
| `127` | The executable or its loader was unavailable. |

With `UMH_WAIT_PROC`, the kernel caller can observe the exit status. With
`UMH_WAIT_EXEC`, the kernel waits for its exec of the dispatcher. A failure
when the dispatcher subsequently execs a provider appears as a process exit.
[Linux usermode helper implementation](https://github.com/torvalds/linux/blob/v7.3/kernel/umh.c)

See [SOURCES.md](SOURCES.md) for kernel and provider references.

## License

Choose the [Blue Oak Model License 1.0.0](LICENSE-BlueOak-1.0.0) or
[MIT](LICENSE-MIT) for project-authored code and documentation. Imported
material and vendored crates carry their own license terms and notices.
The binary bundle includes the Rust runtime notices under `licenses/`.
