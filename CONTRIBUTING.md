# Contributing to core-selynt

**English** · [Português](CONTRIBUTING.pt-BR.md)

Thanks for your interest in contributing! Read this guide before opening an
issue or pull request.

`core-selynt` is the binary that performs the privileged operations of
[Selynt Panel](https://github.com/NullSablex/selynt-panel). It is **setuid root**
and can be run by any local account on the server — which changes what counts
as a safe change. Read the rules section before touching the code.

## Before you start

- Check whether an [issue](https://github.com/NullSablex/core-selynt/issues)
  is already open for the problem or feature.
- For significant changes, open an issue first to discuss the approach before
  implementing it.
- **Security flaws do not go in a public issue.** Use
  [private reporting](https://github.com/NullSablex/core-selynt/security/advisories/new);
  see [SECURITY.md](SECURITY.md).
- By contributing, you agree that your code is licensed under the same terms
  as the [project license](LICENSE) (AGPL-3.0-or-later).

## Setting up the environment

**Prerequisites:**

- Stable Rust (2024 edition)
- The `x86_64-unknown-linux-musl` target and `musl-tools`, which is how CI builds

```bash
git clone https://github.com/NullSablex/core-selynt
cd core-selynt
rustup target add x86_64-unknown-linux-musl
cargo build
```

**Testing:**

```bash
cargo test
```

**What CI requires** (run it before opening the PR):

```bash
cargo fmt --all -- --check
cargo clippy --target x86_64-unknown-linux-musl --all-targets --all-features \
  -- -D warnings -D clippy::all -D clippy::pedantic -D clippy::nursery \
  -D clippy::cargo
cargo test --target x86_64-unknown-linux-musl
```

Clippy runs in strict mode: `pedantic`, `nursery` and `cargo` are denied, not
warned. Any finding breaks the build.

**Checking the installed binary:**

`cargo test` cannot reach what only shows with the setuid binary running on a
real server — file ownership, privilege drop, systemd scope. That is what the
probe is for:

```sh
cargo xtask sonda <ssh-host> [--conta ACCOUNT] [--app APP]
```

Read-only by default; `--escrita` includes `sync-proxy` and `netguard`.
Details in [xtask/README.md](xtask/README.md).

## Project layout

```
src/main.rs      ← entry point and command definitions
src/plan.rs      ← dispatch: what runs as root and what runs as the account
src/app/         ← application lifecycle (start, logs, metadata, boot, jobs)
src/limits/      ← quota, usage, isolation, sockets and the port guard
src/webserver/   ← web server integration (handlers, proxy, ACL)
src/install/     ← install, removal, systemd units and diagnostics
src/runtime/     ← runtime detection and Node versions
src/admin/       ← administrative commands
src/sys/         ← authentication, filesystem, state, processes, output
xtask/           ← deploy probe (`cargo xtask sonda`; not part of the binary)
```

`plan.rs` is the heart of the privilege model: each command is one match arm,
the body runs as root and the returned closure runs as the account, with the
privilege drop in between. The match is exhaustive on purpose — a new command
does not compile until both sides are decided.

## Code rules

- **No implicit privilege.** If an operation needs root, it goes on the root
  side of `plan.rs`, and the rest runs as the account. Do not postpone the
  privilege drop "because it is simpler".
- **Caller input is hostile.** Environment variables, paths, account names and
  application metadata come from whoever invoked the binary, and that can be
  any local account. Validate before use; do not treat a path prefix as if it
  were authorization.
- **Who may act on whom** is decided by the real uid, not by a value supplied.
  See `sys::auth::caller_is_privileged`.
- **`.app` belongs to root.** It is the file that says what to execute; if the
  account could write it, it would choose what the binary runs as root. Writes
  go through `appfile::write_as_root`, and a test refuses any regression.
- **`unsafe` only with a written reason.** The project uses `libc` and `nix`;
  wherever there is `unsafe`, the comment above it must say why it is correct
  there.
- **Errors are values, not panics.** The binary answers the panel with JSON; a
  `panic!` becomes an opaque failure. Use the project's error types and return
  the right code.
- **No obvious comments** — a comment explains *why*, not *what*.
- **English in the repository.** Code, identifiers, comments, the README and
  `docs/` are written in English. Translations of documents live in separate
  files (`README.pt-BR.md`, for example).

## Use of AI

Using AI tools (coding assistants, LLMs, translators) in this project is
**allowed and welcome**. In short:

- **You are responsible.** Whoever opens the PR takes full authorship of and
  responsibility for what they submit — review and understand the code, whether
  you used AI or not.
- **No AI co-authorship.** Authorship is human; do not credit an assistant as
  co-author in commits or PRs (an AI `Co-Authored-By:`, "generated by", etc.).
- **No prejudice.** No contribution is rejected *just because* it was made
  with the help of AI — what counts is its merit.

In a setuid binary, "you are responsible" weighs more: plausible code that
assumes an ordinary process introduces privilege escalation without looking
wrong. Details in [AI-POLICY.md](AI-POLICY.md).

## Opening a pull request

1. Create a branch from `master`: `git checkout -b fix/my-fix`
2. Make the changes following the rules above.
3. Run `cargo fmt`, strict clippy and `cargo test`.
4. If the change affects installed behaviour, run the probe on a server.
5. Update `CHANGELOG.md`.
6. Open the PR with a clear description of what changed and why.

## Reporting bugs

Include in the issue:

- The binary version (`core-selynt --version`)
- The DirectAdmin version and which web server
- The command run and the full JSON output
- Steps to reproduce
- Expected behaviour and what happened

## Improvement suggestions

Open an issue describing:

- The problem the change would solve
- How you picture it working
- Alternatives you considered
