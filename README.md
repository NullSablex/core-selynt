<p align="center">
  <img src="img/logo.svg" alt="Selynt Panel" width="120" />
</p>

<h1 align="center">Core Selynt</h1>

<p align="center"><strong>English</strong> · <a href="README.pt-BR.md">Português</a></p>

<p align="center">
  The setuid root binary of <strong>Selynt Panel</strong> — a process manager for web applications on DirectAdmin servers.
</p>

<p align="center">
  <a href="https://github.com/NullSablex/core-selynt/releases"><img src="https://img.shields.io/badge/version-1.0.0-blue?style=flat-square" alt="Version"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/NullSablex/core-selynt"><img src="https://api.scorecard.dev/projects/github.com/NullSablex/core-selynt/badge?style=flat-square" alt="OpenSSF Scorecard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue?style=flat-square" alt="License"></a>
  <img src="https://img.shields.io/badge/language-Rust-orange?style=flat-square&logo=rust" alt="Rust">
  <img src="https://img.shields.io/badge/platform-Linux-lightgrey?style=flat-square&logo=linux" alt="Linux">
  <img src="https://img.shields.io/badge/DirectAdmin-plugin-blueviolet?style=flat-square" alt="DirectAdmin">
  <a href="https://github.com/NullSablex/core-selynt/actions/workflows/ci.yml"><img src="https://github.com/NullSablex/core-selynt/actions/workflows/ci.yml/badge.svg?branch=master" alt="CI"></a>
</p>

> [!WARNING]
> This project is under active development. Some features may be unstable or change behaviour between versions. It is not recommended for production environments without prior validation.

---

## Overview

`core-selynt` is invoked by the Selynt Panel plugin. Each run:

1. Requires `euid=0` (setuid is mandatory)
2. Decides who may act from the caller's **real uid**, preserved by setuid. Root and the panel's web user may name any account in `USERNAME`; other accounts act only as themselves, and a `USERNAME` other than their own is refused
3. Creates/validates the state directory at `/var/lib/selynt_panel/{user}/`
4. **Drops privileges** (`setuid`/`setgid`/`initgroups` + `PR_SET_NO_NEW_PRIVS`) before running any logic
5. Returns JSON on stdout and exits with `0` (success), `1` (user error) or `2` (system error)

> [!IMPORTANT]
> The binary is setuid root and executable by any local account on the server.
> Nothing coming from the caller is treated as authorization: `USERNAME`,
> `SELYNT_STATE_DIR`, `NVM_DIR`, `HOME` and application paths are validated
> against the real uid before use.

---

## Build

> [!IMPORTANT]
> The binary **must** be built for the `x86_64-unknown-linux-musl` target to produce a static executable, with no dependency on the host's glibc. Building without that target produces a binary incompatible with DirectAdmin servers running different glibc versions.

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

The resulting binary is at `target/x86_64-unknown-linux-musl/release/core-selynt`.

The `release` profile in `Cargo.toml` already sets `strip`, `lto`, `opt-level = "z"`, `codegen-units = 1` and `panic = "abort"`.

---

## Installation

The binary must be installed in the plugin directory with the setuid bit:

```bash
install -o root -g root -m 4755 target/x86_64-unknown-linux-musl/release/core-selynt \
    /usr/local/directadmin/plugins/selynt_panel/bin/core-selynt
```

Check:
```
-rwsr-xr-x 1 root root ... core-selynt
```

---

## Usage

```
core-selynt [--debug] <COMMAND>
```

The `--debug` flag adds a `_debug` field to the output JSON with `user`, `home` and `state_dir`.

For debug output on stderr during development, set `SELYNT_DEBUG=1`.

---

## Commands

### App management

```
list                              Lists the user's registered apps
status <name>                     Status (RUNNING/STOPPED) and PID
start  <name>                     Starts the app
stop   <name> [--timeout N]       Stops the app (default: 10s)
restart <name>                    Stops and starts again
add    <name> ...                 Registers a new app
remove <name> [--delete-dir]      Removes the app (and optionally its cwd)
logs   <name> [--lines N]         Last N lines of the stdout log (default: 100)
       [--stderr]                 Read stderr instead of stdout
domains [--domain D]              Lists the user's domains/subdomains
set-node-version <name> <path>    Changes the app's runtime
set-args <name> [--arg A ...]     Replaces the app's arguments (no --arg clears them)
set-memory-max <name> <value>     Sets the app's memory ceiling
set-isolated --isolated <bool>    Turns isolation between the account's apps on/off
status-isolated                   The account's current isolation state
set-locale <code>                 Panel language for the account
```

### `add` options

```
--type <type>            App type (required; see supported types)
--entry <file>           Entry file name (no path, relative to cwd)
--host  <value>          Host identifier
--cwd   <directory>      App root directory (default: apps/nodejs/{host})
--domain <domain>        Associated domain (optional)
--subdomain <subdomain>  Associated subdomain (optional)
--node-version <path>    Path to the runtime binary (optional). When omitted, an
                         absolute path is resolved among those detection knows —
                         never the bare name: the CGI's `PATH` lacks
                         `/usr/local/bin`, and relying on it made the app start
                         from a shell and fail from the panel
--env KEY=VAL            Environment variable (repeatable)
--arg ARG                Argument after the entry file (repeatable, in order).
                         No shell: each one is a single argument, and
                         `${SELYNT_SOCKET}`/`${VAR}` from `.env` are expanded.
                         Up to 64, each up to 1024 bytes, no line breaks
```

### Admin commands (require root or the panel's web user)

```
admin version                        Binary version
admin list                           Apps of every user
admin detect-nodes                   Detects runtimes installed on the system
admin save-node-versions <idx...>    Saves the selected versions by index
admin save-default-isolated          Default isolation for new accounts
admin sockets                        Server sockets and which ones isolated apps reach
admin socket-allow <path>            Allows a global socket (refuses one served by root)
admin socket-deny <path>             Removes a socket from isolated apps, from any source
admin socket-reset <path>            Returns the socket to its default
admin set-locale <code>              Server default panel language
admin diagnose                       Runs the proxy stack diagnostic
```

---

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `USERNAME` | Depends | Account the command runs for. Required when the caller is root. Regular accounts may only give their own name — any other is refused |
| `SELYNT_STATE_DIR` | No | Overrides the state dir. Honoured **only** for root and the panel's web user; checking just the prefix was not enough, since `/var/lib/selynt_panel/<other-account>` satisfies it too |
| `SELYNT_WEB_USER` | No | Web user for the ACL (alternative to the `etc/ols_web_user` file) |
| `SELYNT_DEBUG` | No | `1` for debug logs on stderr |
| `NVM_DIR` | No | Used by `admin detect-nodes`. Only accepts paths under `/opt/` or `/usr/local/`: detection *runs* each candidate to read its version, and under `/home/` that would be running code chosen by the account |

---

## Behaviour by app type

| `--type` | Entry | Behaviour |
|---|---|---|
| `node` | `.js` file | Interpreted: the runtime is resolved by absolute path, and `add` creates the entry file if it does not exist |
| `binary` | executable | Run directly. The core does not look at how the file was produced — any language that produces an executable works |

> [!NOTE]
> The `binary` type used to be called `rust`. The old identifier is not
> accepted: the core never looked at the language, so the name promised a
> restriction that does not exist.

> [!NOTE]
> Each app type has specific handling in `start` and `add`. Environment variables are always read from the `.env` file in the app's cwd at `start`, regardless of type.

---

## Socket communication

Apps **must** listen on a Unix socket. Its path is passed in `SELYNT_SOCKET`, and the app's host in `SELYNT_HOST`.

A `bind()` to a fixed port on a non-loopback address is refused in the kernel (`EPERM`) by a BPF program attached to `selynt.slice`. A TCP `listen()` without `bind()`, which the hook does not see, is caught by the periodic sweep, which takes the app down with the `network_port_forbidden` error.

---

## State layout

```
/var/lib/selynt_panel/{user}/
├── .run/
│   ├── {name}.app     # Metadata (type, cwd, entry, host, ...)
│   ├── {name}.pid     # Current PID
│   └── {name}.meta    # uid + starttime + started_at (anti PID-reuse)
├── .sockets/
│   └── {id}/app.sock  # The app's Unix socket (id: hash of the name, fixed length)
└── .proxy/
    └── {host}         # Readiness marker for the reverse proxy

{cwd}/
├── .env               # The app's environment variables
└── logs/
    ├── {name}.out.log
    └── {name}.err.log
```

---

## Security

- **Immediate privilege drop:** `initgroups` + `setgid` + `setuid` + `prctl(PR_SET_NO_NEW_PRIVS)` before any business logic
- **Setsid on child processes:** each app is spawned with `setsid()` via `pre_exec`, making it a session leader so signals do not leak to the parent
- **Anti PID-reuse:** the PID is validated against `starttime` in `/proc/{pid}/stat` before sending signals
- **UID validation:** `status` only reports RUNNING if the PID belongs to the current user (`/proc/{pid}/status`)
- **Authority from the real uid:** who may act on whom does not come from `USERNAME` but from the uid preserved by setuid. Regular accounts act only as themselves, and `admin` commands require root or the panel's web user
- **`.app` belongs to root:** it is the file that says what to execute. If the account could write it, it would choose what runs with privilege; every write goes through `write_as_root`, and metadata owned by anyone else is refused
- **Runtimes verified before running:** detection *runs* each candidate to read its version, so it only accepts root-owned binaries in non-writable directories — runtime trees often keep the owner of whoever unpacked them
- **Isolation between apps of the same account:** with isolation on, each app runs without seeing its neighbours' files, processes or sockets
- **Service sockets in the sandbox:** an isolated app reaches only the allowed ones (databases, the account's Redis), never one served by root. They follow the service: after a restart the app reconnects without being restarted itself
- **Containment:** each app is limited to 512 processes and threads (2048 per account), runs without the system calls a web app does not need (`mount`, `ptrace`, namespaces, kernel modules, `bpf`…) and, isolated, without the account's System V IPC
- **Network port blocking:** a `bind()` to a fixed port outside loopback is refused in the kernel (cgroup BPF); a periodic sweep takes down an app that still exposes a TCP port reachable from outside — loopback stays allowed
- **Socket ACL:** `setfacl` with a `chmod` fallback for the web user
- **Path traversal validation:** app names and `entry`/`host` are validated against `..`, `/` and null bytes
- **Atomic creation:** `.app` files use `create_new` to avoid a TOCTOU race
- **Log rotation:** each start keeps the previous run under its date (`<app>.out.<YYYYmmdd-HHMMSS>.log`), the last 7 per stream; one over 50 MB is first cut to its last 5,000 lines; a running app's log is cut and archived past 10 MB

---

## Contributing

Read the [contribution guide](CONTRIBUTING.md) before opening an issue or pull
request — this binary is setuid root, and the guide explains the privilege
model every change has to respect. The [code of conduct](CODE_OF_CONDUCT.md)
and the [AI usage policy](AI-POLICY.md) apply as well.

Security flaws do **not** go in a public issue: use
[private reporting](https://github.com/NullSablex/core-selynt/security/advisories/new),
as described in [SECURITY.md](SECURITY.md).

## Third-party components

This repository's release ships, alongside `core-selynt`, the `bwrap`
executable ([Bubblewrap](https://github.com/containers/bubblewrap) 0.11.2,
LGPL-2.0-or-later), used to confine the applications' commands.

It is built unmodified from the
[official commit](https://github.com/containers/bubblewrap/tree/1b80120ef26a28e065e67f89bfef873f13bdd317)
— pinned by SHA, not by tag — and invoked as an external process, with no
linking to this project's code. License and details in [`LICENSES/`](LICENSES/).

## License

Copyright © 2026 [NullSablex](https://github.com/NullSablex). Licensed under the [GNU AGPL-3.0-or-later](LICENSE).
