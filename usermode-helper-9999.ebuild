# Copyright 2026 Irrevia Studios
# Distributed under the terms of the MIT license

EAPI=8
PYTHON_COMPAT=( python3_{11..14} )
LLVM_COMPAT=( 23 )
inherit git-r3 llvm-r2 multilib python-any-r1

DESCRIPTION="Kernel usermode helper dispatcher for Irrevia"
HOMEPAGE="https://github.com/Irrevia-Studios/usermode-helper"
EGIT_REPO_URI="https://github.com/Irrevia-Studios/usermode-helper.git"
LICENSE="|| ( BlueOak-1.0.0 MIT ) Apache-2.0 Apache-2.0-with-LLVM-exceptions Unicode-3.0"
SLOT="0"
KEYWORDS=""

RDEPEND="dev-libs/irralloc
	llvm-runtimes/libunwind"
DEPEND="${RDEPEND}"
BDEPEND="${PYTHON_DEPS}
	dev-lang/rust[rust-src]
	$(llvm_gen_dep '
		llvm-core/clang:${LLVM_SLOT}[extra]
		llvm-core/llvm:${LLVM_SLOT}
		llvm-core/lld:${LLVM_SLOT}
		llvm-core/polly:${LLVM_SLOT}
	')"

src_compile() {
	llvm_cbuild_setup
	local runtime_libdir="/usr/$(get_libdir)/irrevia"
	export CONFIG_IRREVIA=true CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="${WORKDIR}/target"
	export CARGO_BUILD_TARGET="${CARGO_BUILD_TARGET:-${RUST_TARGET:-x86_64-unknown-linux-gnu}}"
	export USERMODE_HELPER_LLVM_TARGET="${USERMODE_HELPER_LLVM_TARGET:-${LLVM_TARGET:-${CHOST}}}"
	export USERMODE_HELPER_IRREVIA_LIBDIR="${ESYSROOT%/}${runtime_libdir}"
	export USERMODE_HELPER_IRREVIA_INTERPRETER="${runtime_libdir}/ld-irrevia-x86-64.so.2"
	"${PYTHON}" build.py || die "Irrevia usermode helper build failed"
}

src_install() {
	local target_name="${CARGO_BUILD_TARGET##*/}"
	exeinto /usr/libexec
	doexe "${WORKDIR}/target/${target_name%.json}/release/usermode-helper"
}
