# Socket communication

Apps **must** listen on a Unix socket. The socket path is provided via `SELYNT_HOST` and `SELYNT_SOCKET`.

Applications that open TCP or UDP ports are **terminated immediately** (`SIGTERM` + `SIGKILL`) and the `network_port_forbidden` error is returned.

## Service sockets inside the sandbox

An isolated app does not see the system, so the sockets of services such as the database are handed to it. Binding the socket file would tie the app to the service instance running at that moment, so the sandbox gets a directory instead:

- `/run/selynt-sockets/<uid>/` is a root-owned directory on a shared mount, with one entry per socket. Each entry is a bind mount of the socket that is live right now.
- Inside the sandbox, the usual paths (`/var/lib/mysql/mysql.sock`, `~/.redis/redis.sock`) are links into that directory. They exist even while the service is down.
- `sync-proxy`, run every 5 seconds by its timer, replaces the mounts when a service restarts, starts late or is turned off with `admin socket-deny`. Running apps see the change.

Who serves each socket is checked again at every change: one served by root is always refused.

!!! note
    The app still has to retry. A connection attempted while the service is down fails, as it would outside the sandbox.
