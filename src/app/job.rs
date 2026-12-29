//! Running an application's npm commands as background jobs.
//!
//! The panel has to offer `npm install` and the `package.json` scripts to
//! people without SSH — on shared hosting, not having it is common. What makes
//! this safe is where the command runs, not what it is: always inside the
//! bubblewrap the panel ships, seeing only the application's own directory.
//!
//! Execution is detached from the HTTP request on purpose. Tied to it, a
//! three-minute `npm install` dies when the browser gives up, and the customer
//! never learns whether it ran — the well-known complaint about Cloud Linux's
//! panel. Here the command runs in its own process and writes its progress to
//! disk; the page polls and can be closed.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

use crate::sys::output::{success, user_error};
use crate::sys::state::{AppMeta, NpmPolicy, load_app_meta, npm_policy};

use super::with_debug;

/// How long a command may run before it is stopped.
///
/// A large project's `npm install` easily takes over a minute; what this
/// ceiling is for is the command that hung — waiting for input nobody will
/// give, or stuck on a network that does not answer.
const TIMEOUT_SECS: u64 = 900;

/// What the panel can be asked to run.
///
/// A closed list: the customer picks from this and from the scripts they
/// declared in `package.json`. There is no path to an arbitrary command. The
/// admin narrows it further with the server preset (`etc/npm_policy`), but
/// cannot widen it: the catalog is [`crate::sys::state::NPM_COMMANDS`].
#[derive(Clone, Copy)]
pub enum Kind {
    Install,
    Update,
    Ci,
    Run,
    /// Rebuilds native modules for the Node in use. Not a customer choice in
    /// the preset: it follows from switching versions.
    Rebuild,
    /// A binary app's own entry file, run with arguments: declared in
    /// `selynt.json` or typed in the panel. Not npm; governed by its own
    /// server policy ([`crate::sys::state::BinaryPolicy`]).
    Binary,
}

impl Kind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "install" => Some(Self::Install),
            "update" => Some(Self::Update),
            "ci" => Some(Self::Ci),
            "run" => Some(Self::Run),
            "rebuild" => Some(Self::Rebuild),
            "bin" => Some(Self::Binary),
            _ => None,
        }
    }

    const fn npm_arg(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Update => "update",
            Self::Ci => "ci",
            Self::Run => "run",
            Self::Rebuild => "rebuild",
            Self::Binary => "bin",
        }
    }

    /// Whether the command rewrites `node_modules`.
    ///
    /// These require the application stopped: swapping the dependency tree
    /// under a process that is reading it breaks the app in ways that give no
    /// clear error — a module vanishing mid-`require`, a version changing
    /// between two imports.
    const fn rewrites_tree(self) -> bool {
        matches!(
            self,
            Self::Install | Self::Update | Self::Ci | Self::Rebuild
        )
    }
}

/// A job's files, in `.run/` — root's, with the sticky bit, where the account
/// can neither delete nor rewrite what is not its own.
struct Paths {
    state: PathBuf,
    log: PathBuf,
}

impl Paths {
    fn new(state_dir: &Path, app: &str) -> Self {
        let run = state_dir.join(".run");
        Self {
            state: run.join(format!("{app}.job")),
            log: run.join(format!("{app}.job.log")),
        }
    }
}

/// Builds the npm command, already confined.
///
/// npm is invoked with the application's `node` on `PATH`, not the system's:
/// the version that installs the dependencies has to be the one that runs
/// them, or native modules compile for the wrong binary.
fn build_command(
    meta: &AppMeta,
    kind: Kind,
    script: &str,
    args: &[String],
    ignore_scripts: bool,
    sockets: &crate::limits::sockets::Reach,
) -> Command {
    let inner = build_inner(meta, kind, script, args, ignore_scripts);
    let cwd = PathBuf::from(&meta.cwd);
    crate::limits::sandbox::wrap_command(&inner, &cwd, sockets)
}

/// Builds the npm command itself, before confinement.
fn build_inner(
    meta: &AppMeta,
    kind: Kind,
    script: &str,
    args: &[String],
    ignore_scripts: bool,
) -> Command {
    let node_bin = if meta.node_version.is_empty() {
        crate::runtime::detect::default_node_path().unwrap_or_else(|| "node".to_string())
    } else {
        meta.node_version.clone()
    };

    // `npm` lives next to `node` in the same installation.
    let node_dir = Path::new(&node_bin)
        .parent()
        .map_or_else(|| PathBuf::from("/usr/local/bin"), Path::to_path_buf);
    let npm = node_dir.join("npm");

    let mut inner = Command::new(&npm);
    inner.arg(kind.npm_arg());

    if matches!(kind, Kind::Run) {
        inner.arg(script);
    }

    // Without package scripts: a transitive dependency's `postinstall` is
    // third-party code the customer never read, and the way supply-chain
    // attacks get in. It does not protect against the customer — they have
    // FTP — but against what they did not choose. On by default; the admin can
    // turn it off in the preset, which is what unblocks native builds.
    if kind.rewrites_tree() && ignore_scripts {
        inner.arg("--ignore-scripts");
    }
    inner.arg("--no-audit").arg("--no-fund");

    // User arguments after `--`, or npm consumes them as its own options
    // instead of passing them to the script.
    if !args.is_empty() && matches!(kind, Kind::Run) {
        inner.arg("--");
        for a in args {
            inner.arg(a);
        }
    }

    inner.current_dir(&meta.cwd);
    inner.env("PATH", format!("{}:/usr/bin:/bin", node_dir.display()));
    inner.env("HOME", &meta.cwd);
    // Without a TTY npm still tries to draw a progress bar, and the log fills
    // with escape sequences nobody will read.
    inner.env("NO_COLOR", "1");
    inner.env("npm_config_progress", "false");

    inner
}

/// Name of the systemd service an application's job runs in.
pub fn job_unit(username: &str, app: &str) -> String {
    format!("selynt-{username}-{app}-job.service")
}

/// The job's cgroup path, as it appears in `/proc/<pid>/cgroup`.
fn job_cgroup(username: &str, app: &str) -> String {
    format!(
        "/{}/{}/{}",
        crate::limits::bindguard::SLICE_UNIT,
        crate::limits::policy::slice_unit_name(username),
        job_unit(username, app)
    )
}

/// PIDs in the job's cgroup, or empty when it is not running.
pub fn job_pids(username: &str, app: &str) -> Vec<u32> {
    std::fs::read_to_string(format!(
        "/sys/fs/cgroup{}/cgroup.procs",
        job_cgroup(username, app)
    ))
    .unwrap_or_default()
    .lines()
    .filter_map(|l| l.trim().parse().ok())
    .collect()
}

/// Writes the job state. Atomically: the page polls at any moment and must
/// never read a half-written file.
///
/// The file belongs to the account: it is the account, inside the job
/// service, that records progress and outcome. When the root side writes
/// (start, interruption), `atomic_write` does not follow symlinks and the
/// owner goes back to the account.
fn write_state(paths: &Paths, uid: u32, gid: u32, state: &Value) {
    let body = state.to_string();
    if crate::sys::fs::atomic_write(&paths.state, body.as_bytes()).is_ok() {
        let _ = crate::sys::fs::set_perm(&paths.state, 0o640);
        let _ = crate::sys::fs::chown_path(&paths.state, uid, gid);
    }
}

fn read_state(paths: &Paths) -> Option<Value> {
    if !crate::sys::fs::is_regular_file(&paths.state) {
        return None;
    }
    serde_json::from_str(&std::fs::read_to_string(&paths.state).ok()?).ok()
}

/// What was requested, already validated.
struct Request {
    meta: AppMeta,
    kind: Kind,
    policy: crate::sys::state::NpmPolicy,
    script: String,
    args: Vec<String>,
    label: String,
}

/// Validates a job request. Runs on both sides: as root before launching, and
/// again inside the service, which does not trust what it got on the command
/// line.
fn validate(
    state_dir: &Path,
    app: &str,
    kind_raw: &str,
    script: &str,
    args_raw: &str,
    account: (u32, u32),
) -> Result<Request, (String, String)> {
    let err = |c: &str, m: String| (c.to_string(), m);
    let meta = load_app_meta(state_dir, app)
        .map_err(|_| err("app_not_found", format!("app '{app}' not found")))?;
    let kind = Kind::parse(kind_raw)
        .ok_or_else(|| err("invalid_command", format!("unknown command '{kind_raw}'")))?;
    if matches!(kind, Kind::Binary) {
        return validate_binary(meta, script, args_raw, account);
    }
    if meta.app_type != "node" {
        return Err(err("not_node", "only Node.js apps run npm commands".into()));
    }
    let policy = npm_policy();
    // Rebuild only exists to follow a version switch and touches the same
    // tree as install: what the admin decided for install applies. And
    // without install scripts it rebuilds nothing — refusing says why instead
    // of running for nothing and ending "successfully".
    let allowed_as = if matches!(kind, Kind::Rebuild) {
        "install"
    } else {
        kind.npm_arg()
    };
    if !policy.allows(allowed_as) {
        return Err(err(
            "command_disabled",
            format!("the server administrator disabled 'npm {}'", kind.npm_arg()),
        ));
    }
    if matches!(kind, Kind::Rebuild) && policy.ignore_scripts {
        return Err(err(
            "rebuild_needs_scripts",
            "native modules cannot be rebuilt while install scripts are disabled on this server"
                .into(),
        ));
    }
    // The script name comes from the customer's `package.json`, but reaches
    // here over the network: this is where it stops being data and becomes
    // part of a command line.
    if matches!(kind, Kind::Run) && !super::commands::is_safe_script_name(script) {
        return Err(err(
            "invalid_script",
            "script name is not acceptable".into(),
        ));
    }
    let args =
        super::commands::split_arguments(args_raw).map_err(|e| err("invalid_arguments", e))?;
    // Rewriting `node_modules` under the running application breaks it with
    // no clear error; better to refuse and say what to do.
    if kind.rewrites_tree() && super::get_status(state_dir, app).0 == "RUNNING" {
        return Err(err(
            "app_running",
            "stop the application before changing its dependencies".into(),
        ));
    }
    let label = if matches!(kind, Kind::Run) {
        format!("npm run {script}")
    } else {
        format!("npm {}", kind.npm_arg())
    };
    Ok(Request {
        meta,
        kind,
        policy,
        script: script.to_string(),
        args,
        label,
    })
}

/// Validates a [`Kind::Binary`] request.
///
/// The program is always the app's own entry file; what the request chooses
/// is only the argument list — a command declared in `selynt.json`, extra
/// arguments typed in the panel (a JSON list), or both. Arguments may be
/// options: the binary runs as the account inside its sandbox, so a flag
/// changes what it does with the account's permissions, as at start.
fn validate_binary(
    meta: AppMeta,
    script: &str,
    args_raw: &str,
    (uid, gid): (u32, u32),
) -> Result<Request, (String, String)> {
    let err = |c: &str, m: String| (c.to_string(), m);
    let interpreted = std::str::FromStr::from_str(&meta.app_type)
        .map_or(true, crate::runtime::kind::Runtime::is_interpreted);
    if interpreted {
        return Err(err(
            "not_binary",
            "only binary apps run their own commands".into(),
        ));
    }
    if !crate::sys::state::binary_policy().enabled {
        return Err(err(
            "command_disabled",
            "the server administrator disabled running the app's commands".into(),
        ));
    }
    let extra: Vec<String> = if args_raw.is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(args_raw).map_err(|_| {
            err(
                "invalid_arguments",
                "arguments must be a JSON list of strings".into(),
            )
        })?
    };
    let mut argv = if script.is_empty() {
        Vec::new()
    } else {
        if !super::commands::is_safe_script_name(script) {
            return Err(err(
                "invalid_script",
                "command name is not acceptable".into(),
            ));
        }
        let declared =
            super::bincmd::load(Path::new(&meta.cwd), uid, gid).map_err(|p| match p {
                super::bincmd::Problem::Missing => err(
                    "unknown_command",
                    format!("no {} in the app directory", super::bincmd::FILE),
                ),
                super::bincmd::Problem::Invalid(m) => err("invalid_manifest", m),
            })?;
        declared
            .into_iter()
            .find(|(n, _)| n == script)
            .map(|(_, a)| a)
            .ok_or_else(|| {
                err(
                    "unknown_command",
                    format!("'{script}' is not declared in {}", super::bincmd::FILE),
                )
            })?
    };
    // Running the entry with no arguments is starting a second copy of the
    // app — that is what Start is for.
    if script.is_empty() && extra.is_empty() {
        return Err(err(
            "missing_arguments",
            "choose a declared command or type the arguments".into(),
        ));
    }
    argv.extend(extra);
    super::args::validate(&argv).map_err(|(_, m)| err("invalid_arguments", m))?;

    let label = if script.is_empty() {
        let mut l = format!("{} {}", meta.entry, argv.join(" "));
        if l.len() > 200 {
            let mut cut = 200;
            while !l.is_char_boundary(cut) {
                cut -= 1;
            }
            l.truncate(cut);
            l.push('…');
        }
        l
    } else {
        script.to_string()
    };
    Ok(Request {
        meta,
        kind: Kind::Binary,
        policy: npm_policy(),
        script: script.to_string(),
        args: argv,
        label,
    })
}

/// The binary command, before confinement: the app's entry file with the
/// arguments expanded by the `.env` rules, and the `.env` as environment —
/// the same view the app has at start. Runs inside the job unit, as the
/// account, so `.env` is read with the account's permissions.
fn build_binary(meta: &AppMeta, argv: &[String], (uid, gid): (u32, u32)) -> Command {
    let cwd = PathBuf::from(&meta.cwd);
    let panel = [("SELYNT_HOST", meta.host.as_str())];
    let env = super::dotenv::load(&cwd, uid, gid, &panel);
    let mut inner = Command::new(cwd.join(&meta.entry));
    for a in argv {
        inner.arg(super::dotenv::expand_arg(a, &env, &panel));
    }
    inner.current_dir(&cwd);
    inner.env("PATH", "/usr/bin:/bin");
    inner.env("HOME", &cwd);
    for (k, v) in &env {
        inner.env(k, v);
    }
    for (k, v) in panel {
        inner.env(k, v);
    }
    inner
}

fn unit_active(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .is_ok_and(|s| s.success())
}

/// Launches an application's npm command in its own systemd service.
///
/// Runs on the root side, before the privilege drop. The job is no longer a
/// child of the process that served the request: it is born as
/// `selynt-<account>-<app>-job`, inside the account's slice, running as the
/// account. Being under `selynt.slice` it inherits the `bind()` hook
/// (`limits::bindguard`), gets the app's memory ceiling and is swept by
/// netguard. And when the main process ends — normally, on timeout or by
/// interruption — systemd tears down the whole cgroup: nothing the command
/// created keeps running after it.
#[allow(clippy::too_many_arguments)]
pub fn launch(
    state_dir: &Path,
    username: &str,
    app: &str,
    kind_raw: &str,
    script: &str,
    args_raw: &str,
    uid: u32,
    gid: u32,
) -> Result<Value, (String, String)> {
    let req = validate(state_dir, app, kind_raw, script, args_raw, (uid, gid))?;
    let unit = job_unit(username, app);
    let paths = Paths::new(state_dir, app);

    // One job per application: two `npm install` on the same tree corrupt
    // `node_modules` in a way that only shows later, at start.
    if unit_active(&unit) {
        return Err((
            "job_running".into(),
            "another command is already running".into(),
        ));
    }

    // The slice and the bind hook must exist before the service is born.
    crate::limits::bindguard::ensure(false)
        .map_err(|e| ("bindguard_failed".into(), format!("{e:#}")))?;

    let started_at = now_secs();
    write_state(
        &paths,
        uid,
        gid,
        &json!({ "status": "running", "command": req.label, "started_at": started_at }),
    );

    let exe = std::env::current_exe().map_err(|e| ("launch_failed".into(), format!("{e:#}")))?;
    let mut run = Command::new("systemd-run");
    run.arg("--quiet")
        .arg("--collect")
        .arg(format!("--unit={unit}"))
        .arg(format!(
            "--slice={}",
            crate::limits::policy::slice_unit_name(username)
        ))
        .arg(format!("--uid={uid}"))
        .arg(format!("--gid={gid}"))
        .arg(format!("--setenv=USERNAME={username}"))
        // The whole cgroup goes with the main process.
        .arg("--property=KillMode=control-group")
        // Ctrl+C first: npm cleans up what it was writing before exiting.
        .arg("--property=KillSignal=SIGINT")
        .arg("--property=TimeoutStopSec=5")
        // Safety ceiling, above the limit the job applies itself.
        .arg(format!("--property=RuntimeMaxSec={}", TIMEOUT_SECS + 60))
        .arg(format!(
            "--property=TasksMax={}",
            crate::limits::usage::APP_TASKS_MAX
        ));
    if let Some(l) = crate::limits::usage::app_limits_for(state_dir, username, app, &req.meta) {
        run.arg(format!("--property=MemoryHigh={}", l.high));
        run.arg(format!("--property=MemoryMax={}", l.max));
    }
    run.arg("--")
        .arg(exe)
        .arg("job-exec")
        .arg(app)
        .arg(kind_raw)
        .arg("--script")
        .arg(script)
        .arg("--args")
        .arg(args_raw)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let out = run
        .output()
        .map_err(|e| ("launch_failed".into(), format!("systemd-run: {e:#}")))?;
    if !out.status.success() {
        write_state(
            &paths,
            uid,
            gid,
            &json!({
                "status": "failed", "command": req.label,
                "started_at": started_at, "finished_at": now_secs(), "exit_code": -1,
            }),
        );
        return Err((
            "launch_failed".into(),
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    Ok(json!({ "status": "running", "command": req.label }))
}

/// Runs the job, inside the service `launch` created.
///
/// Runs as the account. Refuses unless it is in the job's own cgroup: outside
/// it there is no limit, no bind hook and no guarantee that everything the
/// command creates ends with it — and calling this subcommand directly must
/// not be a way around the preset or those limits.
#[allow(clippy::too_many_arguments)]
pub fn cmd_job_exec(
    state_dir: &Path,
    username: &str,
    app: &str,
    kind_raw: &str,
    script: &str,
    args_raw: &str,
    uid: u32,
    gid: u32,
    sockets: &crate::limits::sockets::Reach,
    dbg: Option<&Value>,
) -> ! {
    let expected = format!("0::{}", job_cgroup(username, app));
    let current = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    if !current.lines().any(|l| l.trim_end() == expected) {
        user_error(
            "not_in_job_unit",
            "job-exec only runs inside the job unit the panel creates",
        );
    }

    let req = match validate(state_dir, app, kind_raw, script, args_raw, (uid, gid)) {
        Ok(r) => r,
        Err((c, m)) => user_error(&c, &m),
    };
    let paths = Paths::new(state_dir, app);
    let started_at = read_state(&paths)
        .and_then(|v| v.get("started_at").and_then(Value::as_u64))
        .unwrap_or_else(now_secs);
    write_state(
        &paths,
        uid,
        gid,
        &json!({
            "status": "running", "command": req.label,
            "started_at": started_at, "pid": std::process::id(),
        }),
    );

    let cmd = if matches!(req.kind, Kind::Binary) {
        let inner = build_binary(&req.meta, &req.args, (uid, gid));
        crate::limits::sandbox::wrap_command(&inner, Path::new(&req.meta.cwd), sockets)
    } else {
        build_command(
            &req.meta,
            req.kind,
            &req.script,
            &req.args,
            req.policy.ignore_scripts,
            sockets,
        )
    };
    let (code, timed_out) = run_to_completion(cmd, &paths.log);
    record_outcome(
        &paths,
        (uid, gid),
        &req.label,
        started_at,
        code,
        timed_out,
        &skipped_if(&req.meta, req.kind, &req.policy, code),
    );
    // On exit, systemd ends whatever is left in the job's cgroup.
    success(with_debug(json!({ "finished": true }), dbg));
}

/// Interrupts the running job, stopping the whole service.
///
/// `systemctl stop` sends `SIGINT` to the whole cgroup — the Ctrl+C npm and
/// build tools know how to handle — and, if something insists for 5s,
/// `SIGKILL`. It reaches everything the command created, including what left
/// the process group.
pub fn stop(
    state_dir: &Path,
    username: &str,
    app: &str,
    uid: u32,
    gid: u32,
    reason: Option<&str>,
) -> Result<Value, (String, String)> {
    if load_app_meta(state_dir, app).is_err() {
        return Err(("app_not_found".into(), format!("app '{app}' not found")));
    }
    let paths = Paths::new(state_dir, app);
    let state_now = read_state(&paths);
    let unit = job_unit(username, app);
    let running = state_now
        .as_ref()
        .is_some_and(|v| v.get("status").and_then(Value::as_str) == Some("running"));
    if !running && !unit_active(&unit) {
        return Err(("no_job".into(), "no command is running".into()));
    }

    let _ = Command::new("systemctl")
        .args(["stop", &unit])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let field = |k: &str| {
        state_now
            .as_ref()
            .and_then(|v| v.get(k).cloned())
            .unwrap_or(Value::Null)
    };
    let mut new_state = json!({
        "status": "stopped",
        "command": field("command"),
        "started_at": field("started_at"),
        "finished_at": now_secs(),
    });
    if let (Some(r), Some(o)) = (reason, new_state.as_object_mut()) {
        o.insert("reason".into(), json!(r));
    }
    write_state(&paths, uid, gid, &new_state);
    Ok(json!({ "stopped": true }))
}

/// Just the npm command, without confinement.
///
/// Exists for the tests: `build_command` ends in `wrap_command`, which exits
/// the process when bwrap is not installed — and it is not on developer
/// machines nor in CI. Without this split the npm tests could not run, and
/// the alternative (skipping when the binary is missing) already proved worse:
/// they would pass without checking anything.
#[cfg(test)]
fn build_npm_command(meta: &AppMeta, kind: Kind, script: &str, args: &[String]) -> Command {
    build_inner(meta, kind, script, args, true)
}

/// Runs the command and returns `(exit code, stopped by timeout)`.
///
/// Called inside the job service: waiting here holds nobody up.
fn run_to_completion(mut cmd: Command, log: &Path) -> (i32, bool) {
    let Ok(file) = std::fs::File::create(log) else {
        return (-1, false);
    };
    let Ok(err_file) = file.try_clone() else {
        return (-1, false);
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(file))
        .stderr(Stdio::from(err_file));

    let Ok(mut child) = cmd.spawn() else {
        return (-1, false);
    };

    let started_at = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return (status.code().unwrap_or(-1), false),
            Ok(None) => {}
            Err(_) => return (-1, false),
        }
        if started_at.elapsed().as_secs() >= TIMEOUT_SECS {
            let _ = child.kill();
            let _ = child.wait();
            return (-1, true);
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// Native packages that were left unbuilt, and why.
///
/// Without the install script `npm install` succeeds even when a package
/// needed to compile — the failure only shows at start, with a
/// `Cannot find module '.../build/Release/...'` that does not say why. Hence
/// the check is on the installed tree, not on the log.
///
/// There are two causes, and each one's fix belongs to someone different.
/// With `--ignore-scripts`, the admin is the one to allow it. Without it, npm
/// itself blocked it: since 11.17 a dependency's script only runs if the
/// project approves it in `allowScripts` in `package.json` — and that is the
/// customer's. Looking at the result, not the configuration, catches both.
fn skipped_if(
    meta: &AppMeta,
    kind: Kind,
    policy: &NpmPolicy,
    code: i32,
) -> (Vec<String>, Option<&'static str>) {
    if !kind.rewrites_tree() || code != 0 {
        return (Vec::new(), None);
    }
    let skipped = skipped_native_builds(Path::new(&meta.cwd));
    if skipped.is_empty() {
        return (skipped, None);
    }
    let reason_code = if policy.ignore_scripts {
        "ignore_scripts"
    } else {
        "not_approved"
    };
    (skipped, Some(reason_code))
}

/// Records the job's outcome.
fn record_outcome(
    paths: &Paths,
    (uid, gid): (u32, u32),
    label: &str,
    started_at: u64,
    code: i32,
    timed_out: bool,
    (skipped, reason): &(Vec<String>, Option<&str>),
) {
    let status = if timed_out {
        "timeout"
    } else if code == 0 {
        "ok"
    } else {
        "failed"
    };
    write_state(
        paths,
        uid,
        gid,
        &json!({
            "status": status,
            "command": label,
            "started_at": started_at,
            "finished_at": now_secs(),
            "exit_code": code,
            "skipped_builds": skipped,
            "skipped_reason": reason,
        }),
    );
}

/// How many packages the native-build check visits before giving up.
///
/// A real tree is in the thousands; the ceiling is there so a pathological
/// tree does not hold the job after npm has already finished.
const MAX_PACKAGES_SCANNED: usize = 20_000;

/// Installed packages that compile native code — built or not.
///
/// This is what needs rebuilding when the Node version changes: an addon
/// built for one version does not load in another.
pub fn native_packages(app_dir: &Path) -> Vec<String> {
    scan_native(app_dir, false)
}

/// Installed packages that needed to compile native code and did not.
fn skipped_native_builds(app_dir: &Path) -> Vec<String> {
    scan_native(app_dir, true)
}

/// Installed native packages; with `only_unbuilt`, only those left without a
/// compiled addon.
///
/// Runs as the account, over its own tree, and does not follow symlinks: a
/// link in `node_modules` pointing elsewhere does not drag the check along.
fn scan_native(app_dir: &Path, only_unbuilt: bool) -> Vec<String> {
    let mut found = std::collections::BTreeSet::new();
    let mut pending = vec![app_dir.join("node_modules")];
    let mut visited = 0usize;

    while let Some(dir) = pending.pop() {
        for (pkg_name, package) in packages_in(&dir) {
            visited += 1;
            if visited > MAX_PACKAGES_SCANNED {
                return found.into_iter().collect();
            }
            if needs_native_build(&package) && !(only_unbuilt && has_compiled_addon(&package)) {
                found.insert(pkg_name);
            }
            let nested = package.join("node_modules");
            if is_real_dir(&nested) {
                pending.push(nested);
            }
        }
    }
    found.into_iter().collect()
}

/// The packages in a `node_modules`, as `(name, directory)`, scoped ones
/// included (`@img/sharp`).
fn packages_in(dir: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in entries.flatten() {
        let pkg_name = e.file_name().to_string_lossy().to_string();
        let path = e.path();
        if pkg_name.starts_with('.') || !is_real_dir(&path) {
            continue;
        }
        if pkg_name.starts_with('@') {
            if let Ok(sub) = std::fs::read_dir(&path) {
                for s in sub.flatten() {
                    if is_real_dir(&s.path()) {
                        let n = s.file_name().to_string_lossy().to_string();
                        out.push((format!("{pkg_name}/{n}"), s.path()));
                    }
                }
            }
        } else {
            out.push((pkg_name, path));
        }
    }
    out
}

fn is_real_dir(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_dir())
}

/// Whether the package compiles native code at install.
///
/// `binding.gyp` makes npm run `node-gyp rebuild` by itself; the others
/// declare the tool in the script. A package that ships prebuilt binaries in
/// `prebuilds/` loads them at run time and works without the script — the
/// case of `bufferutil`, a common dependency of `ws`.
fn needs_native_build(pkg_dir: &Path) -> bool {
    if is_real_dir(&pkg_dir.join("prebuilds")) {
        return false;
    }
    if std::fs::symlink_metadata(pkg_dir.join("binding.gyp")).is_ok_and(|m| m.is_file()) {
        return true;
    }
    let Ok(raw) = std::fs::read_to_string(pkg_dir.join("package.json")) else {
        return false;
    };
    let Ok(pkg) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    let Some(scripts) = pkg.get("scripts").and_then(Value::as_object) else {
        return false;
    };
    ["preinstall", "install", "postinstall"]
        .iter()
        .filter_map(|k| scripts.get(*k).and_then(Value::as_str))
        .any(|s| {
            ["node-gyp", "prebuild-install", "node-pre-gyp", "cmake-js"]
                .iter()
                .any(|f| s.contains(f))
        })
}

/// Whether the package has a compiled addon (`*.node`) anywhere in it.
///
/// This is what separates "needed to compile and did" from "needed to and
/// did not", without depending on where each tool writes its output —
/// `build/Release/` for node-gyp, `lib/binding/...` for node-pre-gyp. Does
/// not descend into `node_modules` (other packages) nor follow symlinks.
fn has_compiled_addon(pkg_dir: &Path) -> bool {
    const MAX_ENTRIES: usize = 5_000;
    let mut pending = vec![pkg_dir.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            seen += 1;
            if seen > MAX_ENTRIES {
                return false;
            }
            let Ok(ftype) = e.file_type() else { continue };
            let pkg_name = e.file_name();
            if ftype.is_dir() {
                if pkg_name != "node_modules" {
                    pending.push(e.path());
                }
            } else if ftype.is_file()
                && Path::new(&pkg_name)
                    .extension()
                    .is_some_and(|x| x == "node")
            {
                return true;
            }
        }
    }
    false
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// State of the application's last npm command, with the log.
///
/// This is what lets the page find a running job again after a reload — the
/// job lives on the server, not in the browser tab.
pub fn cmd_job_status(state_dir: &Path, app: &str, dbg: Option<&Value>) -> ! {
    if load_app_meta(state_dir, app).is_err() {
        user_error("app_not_found", &format!("app '{app}' not found"));
    }
    let paths = Paths::new(state_dir, app);

    let Ok(raw) = std::fs::read_to_string(&paths.state) else {
        success(with_debug(json!({ "job": Value::Null }), dbg));
    };
    let Ok(mut state_now) = serde_json::from_str::<Value>(&raw) else {
        success(with_debug(json!({ "job": Value::Null }), dbg));
    };

    // "running" with no live process: the job died without recording its
    // outcome (out of memory, the service's time ceiling). Say so, instead of
    // showing forever something that no longer runs.
    let in_progress = state_now.get("status").and_then(Value::as_str) == Some("running");
    let pid = state_now
        .get("pid")
        .and_then(Value::as_u64)
        .and_then(|p| u32::try_from(p).ok());
    let started = state_now
        .get("started_at")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    // No pid: the service never got to run; allow a minute of slack.
    let dead = pid.map_or_else(
        || now_secs().saturating_sub(started) > 60,
        |p| !crate::sys::proc::is_process_alive(p),
    );
    if in_progress
        && dead
        && let Some(o) = state_now.as_object_mut()
    {
        o.insert("status".into(), json!("interrupted"));
    }

    // The log is npm's output, already without color: escape sequences would
    // get in the way on screen as much as in the application log.
    let lines = super::logs::read_tail(&paths.log, 400)
        .into_iter()
        .map(|l| super::logs::strip_ansi(&l))
        .collect::<Vec<_>>();

    if let Some(obj) = state_now.as_object_mut() {
        obj.insert("lines".to_string(), json!(lines));
    }

    success(with_debug(json!({ "job": state_now }), dbg));
}

#[cfg(test)]
mod tests {
    use super::{Kind, build_inner, build_npm_command, skipped_native_builds};
    use crate::sys::state::AppMeta;

    fn meta(cwd: &str) -> AppMeta {
        AppMeta {
            name: "api".to_string(),
            app_type: "node".to_string(),
            cwd: cwd.to_string(),
            entry: "index.js".to_string(),
            host: "x.test".to_string(),
            domain: String::new(),
            subdomain: String::new(),
            node_version: "/usr/local/bin/node".to_string(),
            created_at: None,
            memory_max: None,
            args: Vec::new(),
        }
    }

    fn args_of(c: &std::process::Command) -> Vec<String> {
        c.get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect()
    }

    /// Only what the panel offers; anything else does not become a command.
    #[test]
    fn only_known_commands_are_accepted() {
        for k in ["install", "update", "ci", "run"] {
            assert!(Kind::parse(k).is_some(), "{k} deveria ser aceito");
        }
        for k in ["exec", "publish", "login", "install --force", ""] {
            assert!(Kind::parse(k).is_none(), "{k:?} deveria ser recusado");
        }
    }

    /// Installing dependencies is when third-party code reaches the machine;
    /// hooks stay out.
    #[test]
    fn dependency_commands_run_without_package_scripts() {
        for k in [Kind::Install, Kind::Update, Kind::Ci] {
            let c = build_npm_command(&meta("/home/bob/apps/api"), k, "", &[]);
            assert!(
                args_of(&c).contains(&"--ignore-scripts".to_string()),
                "{} deveria ignorar scripts",
                k.npm_arg()
            );
        }
    }

    /// `npm run` is the customer asking to run their own script: the flag
    /// here would only break what they wrote.
    #[test]
    fn running_the_customers_own_script_keeps_scripts_enabled() {
        let c = build_npm_command(&meta("/home/bob/apps/api"), Kind::Run, "build", &[]);
        assert!(!args_of(&c).contains(&"--ignore-scripts".to_string()));
    }

    /// Without `--`, npm consumes the arguments as its own options.
    #[test]
    fn user_arguments_go_after_the_separator() {
        let c = build_npm_command(
            &meta("/home/bob/apps/api"),
            Kind::Run,
            "build",
            &["--production".to_string()],
        );
        let a = args_of(&c);
        let sep = a.iter().position(|x| x == "--").expect("faltou o --");
        let arg = a
            .iter()
            .position(|x| x == "--production")
            .expect("faltou o argumento");
        assert!(sep < arg, "o argumento tem de vir depois do --");
    }

    /// The command runs seeing only the application's directory — which is
    /// what keeps a `postinstall` from reading the neighbouring app's `.env`.
    #[test]
    fn command_is_confined_to_the_application_directory() {
        let inner = build_npm_command(&meta("/home/bob/apps/api"), Kind::Install, "", &[]);
        let c = crate::limits::sandbox::wrap_command_with(
            "/opt/bwrap",
            &inner,
            std::path::Path::new("/home/bob/apps/api"),
            &crate::limits::sockets::Reach::default(),
        );
        let a = args_of(&c);
        assert!(
            a.windows(3)
                .any(|w| w == ["--bind", "/home/bob/apps/api", "/home/bob/apps/api"]),
            "faltou o bind do diretório da aplicação"
        );
        assert!(a.contains(&"--unshare-pid".to_string()));
        // The neighbour's directory must not appear in any bind.
        assert!(!a.iter().any(|x| x.contains("/home/bob/apps/outro")));
    }

    /// The admin may allow install scripts; `npm run` does not change.
    #[test]
    fn the_policy_can_let_install_scripts_run() {
        let m = meta("/home/bob/apps/api");
        for k in [Kind::Install, Kind::Update, Kind::Ci] {
            let c = build_inner(&m, k, "", &[], false);
            assert!(!args_of(&c).contains(&"--ignore-scripts".to_string()));
        }
    }

    /// The preset catalog and what the core can run are the same list.
    #[test]
    fn the_policy_catalog_matches_the_known_commands() {
        for c in crate::sys::state::NPM_COMMANDS {
            assert!(
                Kind::parse(c).is_some(),
                "{c} está no catálogo mas não é comando"
            );
        }
    }

    fn package(root: &std::path::Path, pkg_name: &str, pkg: &str, extra: &[&str]) {
        let d = root.join("node_modules").join(pkg_name);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("package.json"), pkg).unwrap();
        for e in extra {
            if e.ends_with('/') {
                std::fs::create_dir_all(d.join(e)).unwrap();
            } else {
                std::fs::write(d.join(e), "").unwrap();
            }
        }
    }

    /// Recognizes the real cases — `bcrypt` (node-pre-gyp), old `sharp`
    /// (prebuild-install), a package with only `binding.gyp`, even nested or
    /// scoped — and leaves out what does not compile or ships the binary.
    #[test]
    fn finds_the_packages_whose_native_build_was_skipped() {
        let root = std::env::temp_dir().join(format!("selynt-native-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);

        package(
            &root,
            "bcrypt",
            r#"{"scripts":{"install":"node-pre-gyp install --fallback-to-build"}}"#,
            &[],
        );
        package(
            &root,
            "sharp",
            r#"{"scripts":{"install":"(node install/libvips && prebuild-install) || node-gyp rebuild"}}"#,
            &[],
        );
        package(&root, "@scope/nativo", "{}", &["binding.gyp"]);
        package(&root, "bcrypt/node_modules/interno", "{}", &["binding.gyp"]);
        package(
            &root,
            "bufferutil",
            r#"{"scripts":{"install":"node-gyp-build"}}"#,
            &["binding.gyp", "prebuilds/"],
        );
        package(
            &root,
            "core-js",
            r#"{"scripts":{"postinstall":"node -e \"hi\""}}"#,
            &[],
        );
        package(&root, "express", "{}", &[]);
        // Needed to compile and did: the addon is there.
        package(
            &root,
            "compilado",
            "{}",
            &["binding.gyp", "build/", "build/addon.node"],
        );

        let found = skipped_native_builds(&root);
        let natives = super::native_packages(&root);
        let _ = std::fs::remove_dir_all(&root);

        assert_eq!(found, ["@scope/nativo", "bcrypt", "interno", "sharp"]);

        // For a version switch the already-built ones count too: an addon
        // built for one Node does not load in another.
        assert!(natives.contains(&"compilado".to_string()));
        assert!(
            !natives.contains(&"bufferutil".to_string()),
            "prebuilds já servem"
        );
    }

    #[test]
    fn without_node_modules_nothing_is_reported() {
        assert_eq!(
            skipped_native_builds(std::path::Path::new("/nonexistent-selynt")),
            Vec::<String>::new()
        );
    }

    #[test]
    fn only_dependency_commands_require_the_app_stopped() {
        assert!(Kind::Install.rewrites_tree());
        assert!(Kind::Update.rewrites_tree());
        assert!(Kind::Ci.rewrites_tree());
        assert!(Kind::Rebuild.rewrites_tree());
        assert!(!Kind::Run.rewrites_tree());
    }
}
