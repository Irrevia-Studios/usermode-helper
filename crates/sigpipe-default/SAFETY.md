# Restore SIGPIPE before exec

The dispatcher calls `restore()` immediately before executing the checked
provider. The function sets the process-wide SIGPIPE disposition to
`SIG_DFL`. An ignored disposition can survive exec, so setting the default
here lets the provider receive the usual signal on a broken pipe. The
function leaves the signal mask under the caller's control.

## ABI and error handling

The pinned libc declares
`signal(c_int, sighandler_t) -> sighandler_t` on x86-64 GNU/Linux.
`SIGPIPE` names a valid signal and `SIG_DFL` is libc's default-disposition
sentinel. The arguments are fixed values. The call passes no Rust pointers,
borrows, or callbacks. On `SIG_ERR`, the wrapper reads `errno` immediately
and the dispatcher refuses exec.

The crate scopes its unsafe exception to this one libc call. The dispatcher
calls it after confinement and capability checks in its single-threaded
handoff. The [child test](tests/disposition.rs) reads the Linux signal masks
before and after the reset.
