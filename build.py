#!/usr/bin/env python3
# Copyright (c) 2026 Irrevia Studios
# SPDX-License-Identifier: BlueOak-1.0.0 OR MIT

"""Build the helper with the pinned irralloc toolchain and executable hardening flags."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import subprocess


ROOT = Path(__file__).resolve().parent
TARGET = "x86_64-unknown-linux-gnu"
ALLOCATOR = "libirralloc.so"
IRREVIA_LIBC = "libc-irrevia.so.6"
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
]
POLLY_OPTIONS = [
    "-polly", "-polly-run-dce", "-polly-run-inliner", "-polly-ast-use-context",
    "-polly-vectorizer=stripmine", "-polly-invariant-load-hoisting",
]


def verified_tool(name, pins, rust_tool=False, platform_build=False):
    """Resolve a pinned tool, allowing matching distribution builds for Irrevia."""
    candidate = shutil.which(name)
    if candidate and matches_digest(candidate, pins[name]):
        return candidate
    version = PINS["rust_version"] if rust_tool else PINS["llvm_version"]
    if candidate and platform_build:
        families = {"clang": "clang version", "ld.lld": "LLD", "llvm-dis": "LLVM version",
                    "llvm-readelf": "LLVM version"}
        family = families.get(name, name)
        reported = subprocess.check_output([candidate, "--version"], text=True)
        if re.search(rf"\b{family} {re.escape(version)}(?:\s|$)", reported):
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


def irrevia_target(rustc, target, env, flags):
    """Validate the effective Rust CPU features and select the Clang triple."""
    command = [rustc, "--target", target, "-Zunstable-options"]
    spec = json.loads(subprocess.check_output([*command, "--print", "target-spec-json"],
                                              env=env, text=True))
    if (spec.get("arch"), spec.get("os"), str(spec.get("target-pointer-width"))) != (
            "x86_64", "linux", "64"):
        raise SystemExit("Irrevia requires a Linux x86-64 LP64 Rust target.")
    cfg = subprocess.check_output([*command, *flags, "--print", "cfg"], env=env, text=True)
    features = set(re.findall(r'^target_feature="([^"]+)"$', cfg, re.M))
    baseline = {"avx2", "bmi1", "bmi2", "cmpxchg16b", "f16c", "fma", "lzcnt", "movbe",
                "popcnt", "sse4.2", "xsave"}
    if baseline - features:
        raise SystemExit("Irrevia requires x86-64-v3 target features: " +
                         ", ".join(sorted(baseline - features)))
    return env.get("USERMODE_HELPER_LLVM_TARGET") or spec["llvm-target"]


def verify_irrevia_link(readelf, executable, interpreter, dependencies):
    """Check the deployed interpreter, SafeStack binding and actual link inputs."""
    elf = subprocess.check_output([readelf, "-lWd", "--dyn-syms", "--notes", executable],
                                 text=True)
    needed = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", elf)
    allowed = {ALLOCATOR, IRREVIA_LIBC, "ld-irrevia-x86-64.so.2", "libm.so.6", "libunwind.so.1"}
    libc_allocations = re.findall(r"\bUND\s+((?:malloc|calloc|realloc|free)@\S+)\b", elf)
    inputs = shlex.split(dependencies.read_text().replace("\\\n", " "))
    compiler_runtime = re.compile(r"^(?:(?:lib)?(?:clang_rt|compiler_builtins|gcc|stdc\+\+|supc\+\+|"
                                  r"atomic|asan|hwasan|lsan|msan|tsan|ubsan|ssp|gomp|omp)|crt(?:begin|end))")
    runtime_inputs = [path for path in inputs if compiler_runtime.match(Path(path).name)]
    startup_notes = set(re.findall(
        r'hardened_glibc\s+0x00000000\s+Unknown note type: \(0x0000000([34])\)', elf,
    ))
    if (f"[Requesting program interpreter: {interpreter}]" not in elf
            or needed[:2] != [ALLOCATOR, IRREVIA_LIBC] or set(needed) - allowed or runtime_inputs
            or libc_allocations
            or startup_notes != {"3", "4"} or re.search(r"\((?:RPATH|RUNPATH)\)", elf)
            or not re.search(r"\bTLS\s+GLOBAL\s+DEFAULT\s+UND\s+__safestack_unsafe_stack_ptr@", elf)
            or not re.search(r"x86 feature:.*\bIBT\b.*\bSHSTK\b", elf)):
        executable.unlink(missing_ok=True)
        raise SystemExit("The Irrevia executable failed the runtime link checks. "
                         f"Dependency order: {', '.join(needed)}. "
                         f"Versioned allocation imports: {', '.join(libc_allocations)}. "
                         f"Compiler runtime inputs: {', '.join(runtime_inputs)}.")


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
    platform_build = irrevia and not options.host_safestack_runtime
    cargo = verified_tool("cargo", PINS["rust_tools"], rust_tool=True, platform_build=platform_build)
    rustc = verified_tool("rustc", PINS["rust_tools"], rust_tool=True, platform_build=platform_build)
    clang = verified_tool("clang", PINS["llvm_tools"], platform_build=platform_build)
    lld = verified_tool("ld.lld", PINS["llvm_tools"], platform_build=platform_build)
    llvm_dis = verified_tool("llvm-dis", PINS["llvm_tools"], platform_build=platform_build)
    library = checked_rust_library(rustc)

    checks = RUST_UB_FLAGS if config_enabled("CONFIG_RUST_UB_CHECKS") else RUST_RELEASE_FLAGS
    env = {
        name: value for name, value in os.environ.items()
        if not name.startswith("CARGO_PROFILE_RELEASE_")
    }
    env["RUSTC_BOOTSTRAP"] = "1"
    target = (env.get("CARGO_BUILD_TARGET") or TARGET) if irrevia else TARGET
    incoming = env.get("CARGO_ENCODED_RUSTFLAGS")
    target_flags = (incoming.split("\x1f") if incoming else shlex.split(env.get("RUSTFLAGS", ""))) if irrevia else []
    if irrevia and not any(flag.startswith(("target-cpu=", "-Ctarget-cpu=")) for flag in target_flags):
        target_flags.insert(0, "-Ctarget-cpu=x86-64-v3")
    if irrevia and (target.endswith(".json") or env.get("RUST_TARGET_PATH")):
        env["CARGO_UNSTABLE_JSON_TARGET_SPEC"] = "true"
        target_flags.append("-Zunstable-options")
    if any("sanitizer-cfi-cross-dso" in flag for flag in target_flags):
        raise SystemExit("Cross-DSO CFI is unsupported by the Irrevia runtime.")
    for key in ("RUSTFLAGS", "RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER"):
        env.pop(key, None)
    seed = layout_seed()
    flags = [
        *target_flags, *RUST_FLAGS, *checks, f"-Zlayout-seed={seed}",
        f"-Clinker={ROOT / 'zero_call_used_regs.py'}", "-Clinker-flavor=gcc",
        f"-Clink-arg=--ld-path={lld}",
    ]
    link_flags = [*LINK_FLAGS, "-Xlinker", f"--script={ROOT / 'linker.ld'}"]
    if config_enabled("CONFIG_POLLY", "true"):
        link_flags.extend(f"-Wl,-mllvm={option}" for option in POLLY_OPTIONS)
    std_features = "panic-unwind"
    if irrevia:
        llvm_target = irrevia_target(rustc, target, env, target_flags)
        flags.extend(("-Zsanitizer=cfi,safestack", "-Zexternal-clangrt"))
        native_flags = shlex.split(env.get("LDFLAGS", ""))
        if any("sanitize-cfi-cross-dso" in flag for flag in native_flags):
            raise SystemExit("Cross-DSO CFI is unsupported by the Irrevia runtime.")
        link_flags[0:0] = [f"--target={llvm_target}", *native_flags]
        link_flags.append("-fsanitize=safe-stack")
    else:
        flags.append("-Zsanitizer=cfi")
    if platform_build:
        std_features += ",system-llvm-libunwind"
        flags.extend(("-Ctarget-feature=-crt-static", "-Zlink-native-libraries=no"))
        link_flags = [flag.replace(",-z,retpolineplt", "") for flag in link_flags]
        libdir = Path(env.get("USERMODE_HELPER_IRREVIA_LIBDIR", "/usr/lib64/irrevia"))
        interpreter = Path(env.get("USERMODE_HELPER_IRREVIA_INTERPRETER", "/usr/lib64/irrevia/ld-irrevia-x86-64.so.2"))
        startup = [libdir / name for name in ("Scrt1.o", "crtmdweinherit.o", "crttrustedlibs.o")]
        allocator = libdir / ALLOCATOR
        libc_inputs = [libdir / name for name in (
            IRREVIA_LIBC, "libc_nonshared.a", "libm.so.6",
        )]
        unwind = libdir / "libunwind.so.1"
        if unwind.is_file():
            libc_inputs.append(unwind)
        if (not libdir.is_absolute() or not interpreter.is_absolute()
                or not all(path.is_file() for path in [*startup, allocator, *libc_inputs, libdir / interpreter.name])):
            raise SystemExit("Set USERMODE_HELPER_IRREVIA_LIBDIR to the installed Irrevia runtime "
                             "directory containing libc and libirralloc.so.")
        readelf = verified_tool("llvm-readelf", PINS["llvm_tools"], platform_build=True)
        allocator_elf = subprocess.check_output([readelf, "-Wd", "--dyn-syms", allocator], text=True)
        allocator_symbols = set(re.findall(r"\bFUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+(\w+)\s*$", allocator_elf, re.M))
        if (f"Library soname: [{ALLOCATOR}]" not in allocator_elf
                or f"Shared library: [{IRREVIA_LIBC}]" not in allocator_elf
                or {"malloc", "calloc", "realloc", "free"} - allocator_symbols):
            raise SystemExit("Use the Irrevia allocator DSO with the unversioned C allocation ABI.")
        target_name = Path(target).stem if target.endswith(".json") else target
        release = ROOT / env.get("CARGO_TARGET_DIR", "target") / target_name / "release"
        release.mkdir(parents=True, exist_ok=True)
        dependencies = release / "irrevia-link.d"
        link_flags.insert(0, f"-L{libdir}")
        link_flags.extend((
            "-nostdlib", "-fno-sanitize-link-runtime", "-pie",
            f"-Wl,-rpath-link,{libdir}", f"-Wl,--dynamic-linker,{interpreter}",
            "-Wl,--remap-inputs=*/libcompiler_builtins*.rlib=/dev/null",
            f"-Wl,--dependency-file={dependencies}",
            *map(str, startup),
            "-Wl,--push-state,--no-as-needed", str(allocator), "-Wl,--pop-state",
            *map(str, libc_inputs),
        ))
    flags.extend(f"-Clink-arg={flag}" for flag in link_flags)
    env.update(
        RUSTC=rustc,
        ZERO_CALL_REGS_CLANG=clang,
        ZERO_CALL_REGS_LLVM_DIS=llvm_dis,
        RUSTC_WORKSPACE_WRAPPER=str(ROOT / "rust_lint_policy.py"),
        CARGO_INCREMENTAL="0",
        CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags),
    )
    # Cargo enables std's backtrace feature by default. Keep the other default.
    command = [
        cargo, "build", "-Zbuild-std=std,panic_abort", f"-Zbuild-std-features={std_features}",
        "--release", "--frozen", "--target", target,
        "--config", 'source.crates-io.replace-with="rust-std-vendor"',
        "--config", f"source.rust-std-vendor.directory={json.dumps(str(library / 'vendor'))}",
    ]
    if options.apparmor:
        command.extend(("--features", "apparmor"))
    print(f"USERMODE_HELPER_LAYOUT_SEED={seed}", flush=True)
    subprocess.run(command, cwd=ROOT, env=env, check=True)
    if platform_build:
        verify_irrevia_link(readelf, release / "usermode-helper", interpreter, dependencies)


if __name__ == "__main__":
    main()
