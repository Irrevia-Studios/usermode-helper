#!/usr/bin/env python3
# Copyright (c) 2026 Irrevia Studios
# SPDX-License-Identifier: BlueOak-1.0.0 OR MIT

"""Apply the irralloc rustc policy and strict warnings to owned helper sources."""
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
SIGNAL_CRATE = ROOT / 'crates' / 'sigpipe-default'
OWNED_SOURCE_DIRS = (ROOT / 'src', ROOT / 'tests', SIGNAL_CRATE)

# Use stable lints shared by the native and proof compilers. Keep deliberate
# FFI/unsafe code, downlevel verifier editions, explicit ABI paths and
# fixture-specific dependency use under their existing source policies.
RUST_LINTS = (
    'future-incompatible',
    'keyword-idents',
    'let-underscore',
    'nonstandard-style',
    'refining-impl-trait',
    'rust-2018-compatibility',
    'rust-2018-idioms',
    'rust-2021-compatibility',
    'rust-2024-compatibility',
    'unknown-or-malformed-diagnostic-attributes',
    'unused',
    'ambiguous-negative-literals',
    'closure-returning-async-block',
    'deprecated-in-future',
    'deref-into-dyn-supertrait',
    'ffi-unwind-calls',
    'impl-trait-redundant-captures',
    'linker-info',
    'macro-use-extern-crate',
    'meta-variable-misuse',
    'non-ascii-idents',
    'raw-borrows-via-references',
    'redundant-imports',
    'redundant-lifetimes',
    'single-use-lifetimes',
    'trivial-casts',
    'trivial-numeric-casts',
    'unit-bindings',
    'unnameable-types',
    'unused-import-braces',
    'unused-lifetimes',
    'variant-size-differences',
)
RUST_LINT_FLAGS = tuple('--forbid=' + lint for lint in RUST_LINTS)


def with_owned_rust_lints(command):
    """Scope policy by the crate root, including standalone rustc invocations."""
    for argument in command[1:]:
        source = str(argument)
        if source.startswith('-') or not source.endswith('.rs'):
            continue
        path = Path(source).resolve()
        if any(path.is_relative_to(directory) for directory in OWNED_SOURCE_DIRS):
            checked = []
            skip = False
            for part in command:
                if skip:
                    skip = False
                elif part.startswith('@'):
                    raise SystemExit('Owned crate lint checks require explicit compiler arguments')
                elif part in ('--cap-lints', '--force-warn'):
                    skip = True
                elif not part.startswith(('--cap-lints=', '--force-warn=')):
                    checked.append(part)
            unsafe_code = (
                '--deny=unsafe-code'
                if path == SIGNAL_CRATE / 'src/lib.rs'
                else '--forbid=unsafe-code'
            )
            return [
                *checked, *RUST_LINT_FLAGS, '--forbid=warnings', unsafe_code,
                '--forbid=unsafe-op-in-unsafe-fn', '--forbid=forbidden-lint-groups',
            ]
    return command


if __name__ == '__main__':
    arguments = with_owned_rust_lints(sys.argv[1:])
    os.execvp(arguments[0], arguments)
