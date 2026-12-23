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
| `CONFIG_IRREVIA=true` | Builds for x86-64-v3 or newer and takes SafeStack support from the Irrevia libc. |
| `CONFIG_IRREVIA=true python3 build.py --host-safestack-runtime` | Links the pinned Clang SafeStack runtime for a host build. |
| `CONFIG_POLLY=false` | Turns off the optional Polly passes in the final link. |
| `USERMODE_HELPER_LAYOUT_SEED` | Reuses a printed layout seed. The value is an unsigned 64-bit decimal. |

The production link uses full link-time optimization in LLD and type-based
CFI, with position-independent code, stack protection, CET, and eager
binding. The [register-clearing linker](../zero_call_used_regs.py) applies
LLVM's `zero-call-used-regs=used` attribute to every function definition in
the optimized full-LTO module and checks the final module before installing
the linked executable.
Production panics abort immediately. LLD strips the executable and discards
its compiler and linker identification section.
[Build flags](../build.py)

## Build for Irrevia

The [Irrevia ebuild](../usermode-helper-9999.ebuild) installs the executable
at `/usr/libexec/usermode-helper`. Use that path for
`CONFIG_STATIC_USERMODEHELPER_PATH`. Install `libirralloc.so` in the private
Irrevia runtime directory used for the libc link. The dispatcher imports the
allocator's C symbols, and the linker verifies that the allocator is the first
`DT_NEEDED` entry, followed by the private libc. The build uses the hardened
libc's startup object, interpreter and SafeStack TLS, along with LLVM libunwind
for unwinding. The link includes `crtmdweinherit.o` and `crttrustedlibs.o`. These
objects request inheritable MDWE and private default library lookup from
the ELF interpreter before program initialization. The dispatcher retains
its runtime confinement checks. The link excludes compiler runtime
objects and libraries.

Keep the startup objects' LGPL 2.1 notices and linking exceptions with
binary distributions. Distribute or offer the exact corresponding
object sources, headers, and rebuild instructions under those terms.
The Rust source licenses stay unchanged.
The packaged LLVM and Rust tools must match the pinned versions.

| Setting | Effect |
| --- | --- |
| `CARGO_BUILD_TARGET` or `RUST_TARGET` | Selects a Rust target or target specification file in the ebuild. |
| `LLVM_TARGET` | Selects the ebuild's Clang target. The default comes from `CHOST`. |
| `RUSTFLAGS` or `CARGO_ENCODED_RUSTFLAGS` | Supplies target CPU, tuning and features. The effective CPU must meet the x86-64-v3 baseline. |
| `LDFLAGS` | Supplies native link options, including the sysroot and private library search paths. |
| `USERMODE_HELPER_IRREVIA_LIBDIR` | Points to the installed private runtime and allocator when building manually. The default is `/usr/lib64/irrevia`. |
| `USERMODE_HELPER_IRREVIA_INTERPRETER` | Selects the deployed interpreter path. The default is `/usr/lib64/irrevia/ld-irrevia-x86-64.so.2`. |

See [verification](verification.md) for checks you can run from this checkout.
