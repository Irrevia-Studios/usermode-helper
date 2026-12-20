# Contribute to the usermode helper

Start with the caller you want to support. Find its argument layout in
[the request matcher](src/request.rs) and its available permissions in
[the policy parser](src/policy.rs). Changes to the handoff also affect
[executable validation](src/executable.rs) and
[confinement](src/confinement.rs).

When you add a provider, document the kernel path and accepted arguments,
add a contract example, and test the ordinary request and rejected forms.
Use the [build guide](docs/build.md) for toolchain changes and
[dependency maintenance](docs/dependencies.md) for source imports.

## Check your change

Run the [bundled checks](docs/verification.md) that exercise the changed
behavior. For documentation changes, check the commands and follow their
local links. Put source references in [SOURCES.md](SOURCES.md) and keep the
test guide focused on the runnable suite.

## Prepare a commit

Use a signed commit with a sign-off. A private development commit also
carries the following trailer, filled with the values supplied by the
person requesting the change.

```text
Assisted-by: <assistant> (<model>, <effort>[, <extra parameters>]), acting on behalf of <identity>
```

Use a work branch for proposed changes. Push directly to private
`master` when the operator authorizes that branch. The project follows
the relevant build and publication practices in irralloc.
[irralloc engineering instructions](https://github.com/Irrevia-Studios/irralloc.git)
