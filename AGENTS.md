# Work on the usermode helper

Start with the [contributor guide](CONTRIBUTING.md). Preserve unrelated
changes and check each behavior claim against the code, configuration,
or a runnable test.

## Upstream requirements

Read the private irralloc agent instructions and the relevant build,
licensing, and publication guidance when authorized. Use the distribution
repository when private access is unavailable. Obtain upstream references
directly from their source repositories. Keep private writing guidance
outside this project. Exclude the upstream security-audit skill from the
dependency imports.
[irralloc](https://github.com/Irrevia-Studios/irralloc.git)
[irralloc_dist](https://github.com/Irrevia-Studios/irralloc_dist.git)

## Implementation

- Validate the kernel's literal path, arguments, and initial environment
  before opening a provider. Use OS strings at that boundary. Keep the
  checked inode and execute it by descriptor. Keep each validation step
  next to the operation and error it controls.
- Check the provider's enforcing policy before exec. Limit all five Linux
  capability sets and require inheritable MDWE. Review the capability
  ceiling, executable mappings, privileged IPC, and child execution when
  adding or changing a provider. Keep the dispatcher independent of a shell.
- Keep `unsafe_code` and `unsafe_op_in_unsafe_fn` forbidden in the dispatcher.
  Keep the `signal(SIGPIPE, SIG_DFL)` call confined to its reviewed statement
  in `sigpipe-default`. Review the ABI, process-wide effect, and error order
  when changing that wrapper. Use reviewed safe dependency APIs.
  [SIGPIPE safety](crates/sigpipe-default/SAFETY.md)
- Trace argument order, signedness, error mapping, descriptor identity,
  kernel wait mode, and the order of security checks on affected paths.
  Keep names tied to their units and purpose. Explain necessary unsafe
  operations at their boundary, including validity and ownership.

## Build and check

- Use the pinned Rust, Cargo, Clang, and LLD through `build.py` and the
  frozen vendored graph. Keep the baseline x86-64 target, full LTO in LLD,
  normalized Rust CFI, PIC, CET, stack protection, layout randomization,
  overflow checks, and ELF settings. Keep release panic backtraces disabled
  and strip the toolchain identification section. Use the platform SafeStack
  runtime for Irrevia production and the pinned Clang runtime for host builds.
  [Build guide](docs/build.md)
- Apply the shared rustc lints and all five Clippy groups to owned code.
  Use `forbid` where a scoped exception is unnecessary. Explain and scope
  exceptions. Check formatting and linting through the normal Cargo entry
  points and keep broad formatting tools outside imported source.
  [Rust development guide](skills/rust-development/SKILL.md)
- Use the user's requested local or CI scope. Exercise affected success
  and failure paths. Check actual ELF output for build changes. For prose,
  check commands, links, and code claims. Document runnable tests and what
  they cover. Obtain separate authorization with resource estimates for
  any heavy proof run. [Bundled checks](docs/verification.md)

## Dependencies

- Preserve unsquashed upstream histories, full sibling trees, authorship,
  signatures, and notices. Record source pins and the affected package
  paths in the provenance ledger. Put local changes in the patch ledger.
  Refresh the frozen graph offline after staging an update.
  [Dependency maintenance](docs/dependencies.md)
- Pin the SHA-256 of each downloaded detached signature or armored key.
  Check those digests before using GnuPG and verify signed payloads with
  the pinned upstream key. Preserve each import's license and attribution.
  Use maintained libraries for cryptographic operations.
  [License policy](reference/irralloc_dist/docs/LICENSING.md)

## Publication

Use `AGENTS.md` as the canonical instructions. Keep the other agent entry
points as references to this file. Sign and sign off project-authored
commits. Use explicitly supplied values for the attribution trailer.
Keep changes scoped and push, merge, or release only with authorization.
Direct pushes to private `master` require explicit authorization.
[Contributor workflow](CONTRIBUTING.md)
