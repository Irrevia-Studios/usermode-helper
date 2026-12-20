# Maintain dependencies

The [provenance ledger](../vendor/PROVENANCE.json) maps each Cargo package
to its path, upstream Git revision, and published archive checksum. Cargo
builds directly from the complete source subtrees under `vendor/`, using
the path overrides in [Cargo.toml](../Cargo.toml). The archive checksums
identify the corresponding published releases.

Each import has the original upstream commit as a parent, preserving its
history, sibling files, and licenses. The two Windows crates share the
`vendor/windows-rs/` subtree and inherit from its Cargo workspace. The
Nix MDWE binding lives in `vendor/nix/`.
[Maintained patches](../vendor/PATCHES.md)

Release builds use the toolchain's `rust-src` vendor directory for the
rebuilt standard library's registry dependencies.

## Update a crate

1. Choose the crate release and check its license, source revision and
   published checksum. Preserve its original notices.
2. Fetch the full upstream history through the chosen revision. Merge
   that source into the existing subtree. Use an unsquashed import for a
   new subtree. Keep the upstream parent and the Git subtree trailers.
3. Reapply any maintained patch inside its subtree. Update the package
   pins and path overrides if the crate version or location changed.
   Update the provenance and patch ledgers.
4. Regenerate the lockfile offline. Check that every dependency in the
   frozen graph resolves under `vendor/` or `crates/`. Run the tests that
   cover the changed behavior.

```sh
cargo generate-lockfile --offline
cargo tree --frozen --target x86_64-unknown-linux-gnu
cargo test --frozen --workspace --all-features
```

A maintainer with `git subtree` installed can merge a newer upstream
revision into the same prefix. Replace `REVISION` with the chosen xattr
commit. After the merge creates a commit, sign and sign off that commit
before publishing it.

```sh
git fetch --no-tags https://github.com/Stebalien/xattr.git REVISION
git subtree merge --prefix=vendor/xattr FETCH_HEAD
```

Use `git merge-base --is-ancestor REVISION HEAD` to check that the
published branch contains the pinned revision. Run
`git diff REVISION HEAD:vendor/xattr` to inspect local changes relative
to the pinned tree. Follow the license terms in the upstream repositories
and the published packages.
