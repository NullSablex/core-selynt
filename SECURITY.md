# Security policy

**English** · [Português](SECURITY.pt-BR.md)

## How to report

**Do not open a public issue for a security flaw.**

Use this repository's [private vulnerability reporting][priv]
(*Security* tab → *Report a vulnerability*). The channel is private between
the reporter and the maintainer, and lets the advisory be published together
with the fix.

[priv]: https://github.com/NullSablex/core-selynt/security/advisories/new

When reporting, it helps to include: the binary version
(`core-selynt --version`), the system and panel in use, what was expected and
what happened, and the steps to reproduce.

The project is maintained by one person, with no on-call: there is no
guaranteed response time. Security reports take priority over the rest of the
queue, and an answer comes as soon as possible.

## Scope

`core-selynt` is **setuid root** and executable by any local account on the
server. Of particular interest is therefore any path that allows:

- acting on another account's applications, files or state;
- running code as root from a caller-controlled value (environment variable,
  path, application metadata);
- bypassing authentication of the `admin` commands;
- making an application escape isolation or expose an external port.

Flaws that require prior root access are out of scope: whoever is already root
does not need the binary.

## Disclosure

The fix ships before the technical details. Once the fixed release is out, the
advisory is published with credit to the reporter, unless asked otherwise.
