# Build the dispatcher

Build from the repository root on x86-64 GNU/Linux. Put official Clang and
LLD 23.1.8 on `PATH`. The toolchain file selects Rust and Cargo 1.100.1 with
matching Rust source, Rustfmt, and Clippy. The build script verifies the
tool and Rust source pins, uses Cargo's frozen package graph, and builds
the Rust standard library with the same CFI settings as the dispatcher.

```sh
python3 build.py
```

Build with `--apparmor` to enable the additional policy backend. The built
executable is `target/x86_64-unknown-linux-gnu/release/usermode-helper`.
In the binary bundle, it is `bin/usermode-helper`.

## Select a build profile

| Option | Effect |
| --- | --- |
| `CONFIG_RUST_UB_CHECKS=true` | Enables optimized Rust UB and initialization checks and retains panic messages. |
| `CONFIG_IRREVIA=true` | Adds SafeStack and leaves runtime symbols to the Irrevia libc. Build against the Irrevia sysroot for deployment. |
| `CONFIG_IRREVIA=true python3 build.py --host-safestack-runtime` | Links the pinned Clang SafeStack runtime for a host build. |
| `CONFIG_POLLY=false` | Turns off the optional Polly passes in the final link. |
| `USERMODE_HELPER_LAYOUT_SEED` | Reuses a printed layout seed. The value is an unsigned 64-bit decimal. |

The production link uses full link-time optimization in LLD and type-based
CFI, with position-independent code, stack protection, CET, and eager
binding. Production panics abort immediately. LLD strips the executable and
discards its compiler and linker identification section.
[Build flags](../build.py)

See [verification](verification.md) for checks you can run from this checkout.
