# Nix MDWE binding

The dispatcher uses Nix 0.31.3 to enable inheritable Linux
memory-deny-write-execute through a safe API. The subtree carries the
original MIT license and upstream history.

The change is in [src/sys/prctl.rs](src/sys/prctl.rs).
`set_mdwe_refuse_exec_gain()` passes the fixed kernel operation and mask
as scalar values. It shares the scalar setter with Nix's Boolean setters
and supplies the unused arguments at the C unsigned long width.

See the [provenance ledger](../PROVENANCE.json) for the pinned revision.
