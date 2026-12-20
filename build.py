#!/usr/bin/env python3
"""Build the helper with the pinned irralloc toolchain and executable hardening flags."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess


ROOT = Path(__file__).resolve().parent
TARGET = "x86_64-unknown-linux-gnu"
PINS = json.loads((ROOT / "reference/irralloc_dist/packaging/official-toolchain.json").read_text())
RUST_STD_LOCK_SHA256 = "45e36114b9fbeb1a778c470ea4e3a6e31b9ac2029de0d9a7077abac757ec0b29"

# The pinned rustc emits a regular LTO module for LLD. Valid dispatcher
# invocations aborted when rustc lowered CFI before linking.
RUST_FLAGS = [
    "-Copt-level=3", "-Cdebuginfo=0", "-Csplit-debuginfo=off", "-Coverflow-checks=yes",
    "-Clto=fat", "-Ccodegen-units=1", "-Clinker-plugin-lto",
    "-Crelocation-model=pic", "-Cforce-frame-pointers=no", "-Cembed-bitcode=yes",
    "-Zdefault-visibility=hidden", "-Zplt=no", "-Zfunction-sections=yes",
    "-Zstack-protector=all", "-Zcf-protection=full", "-Zrandomize-layout=yes",
    "-Zsanitizer-cfi-normalize-integers=yes",
]
RUST_RELEASE_FLAGS = [
    "-Zunstable-options", "-Cpanic=immediate-abort", "-Zlocation-detail=none",
    "-Cdebug-assertions=no", "-Zub-checks=no", "-Zstrict-init-checks=no",
    "-Zextra-const-ub-checks=no",
]
RUST_UB_FLAGS = [
    "-Cpanic=abort", "-Cdebug-assertions=yes", "-Zub-checks=yes", "-Zstrict-init-checks=yes",
    "-Zextra-const-ub-checks=yes",
]
LINK_FLAGS = [
    "-Wl,--gc-sections,-z,defs,-z,relro,-z,now,-z,nodlopen,-z,text",
    "-Wl,--fatal-warnings,--as-needed,-O3,--sort-common,--strip-all",
    "-Wl,-z,noexecstack,-z,retpolineplt,-z,shstk,-z,pack-relative-relocs",
    "-Wl,--save-temps=opt",
]
POLLY_OPTIONS = [
    "-polly", "-polly-run-dce", "-polly-run-inliner", "-polly-ast-use-context",
    "-polly-vectorizer=stripmine", "-polly-invariant-load-hoisting",
]


def verified_tool(name, pins, rust_tool=False):
    """Resolve an official binary and reject a same-name or same-version replacement."""
    candidate = shutil.which(name)
    if candidate and matches_digest(candidate, pins[name]):
        return candidate
    rustup = shutil.which("rustup") if rust_tool else None
    if rustup:
        discovered = subprocess.run(
            [rustup, "which", "--toolchain", PINS["rust_version"], name],
            check=False, capture_output=True, text=True,
        )
        candidate = discovered.stdout.strip()
        if discovered.returncode == 0 and candidate and matches_digest(candidate, pins[name]):
            return candidate
    version = PINS["rust_version"] if rust_tool else PINS["llvm_version"]
    raise SystemExit(f"Put the pinned official {name} {version} binary on PATH.")


def matches_digest(path, expected):
    with open(path, "rb") as executable:
        return hashlib.file_digest(executable, "sha256").hexdigest() == expected


def checked_rust_library(rustc):
    """Find the pinned source tree for the instrumented standard library."""
    sysroot = subprocess.check_output([rustc, "--print", "sysroot"], text=True).strip()
    library = Path(sysroot) / "lib/rustlib/src/rust/library"
    if not (library / "vendor").is_dir():
        raise SystemExit(f"Install rust-src for the pinned Rust {PINS['rust_version']} toolchain.")
    pins = {**PINS["rust_sources"], "Cargo.lock": RUST_STD_LOCK_SHA256}
    for relative_path, expected in pins.items():
        source = library / relative_path
        if not source.is_file() or not matches_digest(source, expected):
            raise SystemExit(f"The pinned Rust source file did not match: {source}")
    return library


def config_enabled(name, default="false"):
    value = os.environ.get(name, default)
    if value not in ("true", "false"):
        raise SystemExit(f"{name} must be true or false.")
    return value == "true"


def layout_seed():
    configured = os.environ.get("USERMODE_HELPER_LAYOUT_SEED")
    if configured is None:
        return str(secrets.randbits(64))
    if not configured.isascii() or not configured.isdecimal() or int(configured) >= 1 << 64:
        raise SystemExit("USERMODE_HELPER_LAYOUT_SEED must be an unsigned 64-bit decimal.")
    return configured


def main():
    arguments = argparse.ArgumentParser(description=__doc__)
    arguments.add_argument(
        "--apparmor", action="store_true", help="include optional AppArmor profile support",
    )
    arguments.add_argument(
        "--host-safestack-runtime", action="store_true",
        help="test CONFIG_IRREVIA=true using the pinned Clang SafeStack runtime",
    )
    options = arguments.parse_args()
    irrevia = config_enabled("CONFIG_IRREVIA")
    if options.host_safestack_runtime and not irrevia:
        arguments.error("--host-safestack-runtime requires CONFIG_IRREVIA=true")
    cargo = verified_tool("cargo", PINS["rust_tools"], rust_tool=True)
    rustc = verified_tool("rustc", PINS["rust_tools"], rust_tool=True)
    clang = verified_tool("clang", PINS["llvm_tools"])
    lld = verified_tool("ld.lld", PINS["llvm_tools"])
    library = checked_rust_library(rustc)

    checks = RUST_UB_FLAGS if config_enabled("CONFIG_RUST_UB_CHECKS") else RUST_RELEASE_FLAGS
    env = {
        name: value for name, value in os.environ.items()
        if not name.startswith("CARGO_PROFILE_RELEASE_")
    }
    for key in ("RUSTFLAGS", "RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER"):
        env.pop(key, None)
    seed = layout_seed()
    flags = [
        *RUST_FLAGS, *checks, f"-Zlayout-seed={seed}", f"-Clinker={clang}",
        f"-Clink-arg=--ld-path={lld}",
    ]
    link_flags = [*LINK_FLAGS, "-Xlinker", f"--script={ROOT / 'linker.ld'}"]
    if config_enabled("CONFIG_POLLY", "true"):
        link_flags.extend(f"-Wl,-mllvm={option}" for option in POLLY_OPTIONS)
    if irrevia:
        flags.extend(("-Zsanitizer=cfi,safestack", "-Zexternal-clangrt"))
        link_flags.append("-fsanitize=safe-stack")
        if not options.host_safestack_runtime:
            link_flags.append("-fno-sanitize-link-runtime")
    else:
        flags.append("-Zsanitizer=cfi")
    flags.extend(f"-Clink-arg={flag}" for flag in link_flags)
    env.update(
        RUSTC=rustc,
        RUSTC_WORKSPACE_WRAPPER=str(ROOT / "rust_lint_policy.py"),
        RUSTC_BOOTSTRAP="1",
        CARGO_INCREMENTAL="0",
        CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags),
    )
    # Cargo enables std's backtrace feature by default. Keep the other default.
    command = [
        cargo, "build", "-Zbuild-std=std,panic_abort", "-Zbuild-std-features=panic-unwind",
        "--release", "--frozen", "--target", TARGET,
        "--config", 'source.crates-io.replace-with="rust-std-vendor"',
        "--config", f"source.rust-std-vendor.directory={json.dumps(str(library / 'vendor'))}",
    ]
    if options.apparmor:
        command.extend(("--features", "apparmor"))
    print(f"USERMODE_HELPER_LAYOUT_SEED={seed}", flush=True)
    subprocess.run(command, cwd=ROOT, env=env, check=True)


if __name__ == "__main__":
    main()
