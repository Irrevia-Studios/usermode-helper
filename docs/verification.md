# Run the checks

Use the Rust components selected by `rust-toolchain.toml`. Run these from
the repository root.

```sh
cargo fmt --all --check
cargo clippy --frozen --workspace --all-targets --all-features --no-deps -- -F warnings
cargo test --frozen --workspace --all-features
```

## What the bundled tests exercise

| Test source | What it checks |
| --- | --- |
| [Request parsing](../src/request.rs) | Accepts supported kernel arguments and rejects unsupported paths, options, and decimal spellings. The seeded mutation test changes numeric fields and argument lists for request-key, NFS tracking, and systemd coredump. |
| [Environment filtering](../src/environment.rs) | Checks environment record structure, duplicate names, DRBD address and family pairs, NFS field bounds, and removal of unrelated variables. |
| [Executable opening](../src/executable.rs) | Checks ownership, writable modes, symlink limits and loops, dot-dot paths, trailing slashes, inode replacement, and special files. |
| [Contracts](../src/policy.rs) | Checks capability ceilings and backend parsing for representative contracts. |
| [SELinux transition rule](../src/confinement.rs) | Checks that the computed target type matches the contract and differs from the dispatcher type. |
| [SIGPIPE reset](../crates/sigpipe-default/tests/disposition.rs) | Starts a child and reads its Linux signal masks to check that the wrapper restores the default disposition. |

## Inspect the built executable

After the [release build](build.md), run these commands from the repository
root. Use `bin/usermode-helper` for the prebuilt archive.

```sh
helper=target/x86_64-unknown-linux-gnu/release/usermode-helper
readelf -lW "$helper"
readelf -dW "$helper"
readelf -VW "$helper"
```

`INTERP` identifies the loader. `NEEDED` lists shared libraries, and
`readelf -V` shows their required symbol versions. Use the
[configuration guide](confinement.md) to check the policy selected for the
host's providers.
