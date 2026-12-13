//! Quais sockets de serviço um app isolado alcança.
//!
//! O sandbox esconde o sistema inteiro; os sockets entram um a um, por três
//! origens, nesta ordem de autoridade:
//!
//! 1. **Recusa fixa** — vale contra tudo, inclusive contra o admin. Socket
//!    atendido por processo root é plano de controle (systemd, dbus, o próprio
//!    `DirectAdmin`, o servidor web, docker) e conectar nele é meio caminho para
//!    root. Além dele, uma lista de caminhos de serviços que não rodam como root
//!    mas não são para clientes (dovecot, rspamd, os sockets do painel).
//! 2. **Por conta, automático** — o que o `DirectAdmin` entrega por conta (o
//!    Redis em `~/.redis`, por exemplo): socket dentro da home, com arquivo e
//!    processo da própria conta. Não dá ao app nada que a conta já não tenha
//!    fora do sandbox, e cobre sozinho o que o DA passar a oferecer por conta.
//! 3. **Global** — bancos de dados, um serviço para todas as contas, com
//!    autenticação própria: os caminhos conhecidos, o que o `my.cnf` do DA
//!    declara e o que o admin acrescentar. O admin também pode desligar
//!    qualquer um deles.
//!
//! A checagem de quem atende o socket lê o `/proc` de todos os processos, então
//! roda do lado root do comando.

use std::collections::{HashMap, HashSet};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::sys::state::{PLUGIN_PATH, STATE_BASE};

/// Caminhos conhecidos de bancos de dados, ligados por padrão.
pub const BUILTIN: [&str; 7] = [
    // MariaDB/MySQL: o do DirectAdmin, os dos pacotes Debian/RHEL e o legado.
    "/var/lib/mysql/mysql.sock",
    "/run/mysql/mysql.sock",
    "/run/mysqld/mysqld.sock",
    "/var/run/mysqld/mysqld.sock",
    "/tmp/mysql.sock",
    // PostgreSQL, porta padrão.
    "/run/postgresql/.s.PGSQL.5432",
    "/var/run/postgresql/.s.PGSQL.5432",
];

/// Onde o `DirectAdmin` declara o socket do banco que ele administra.
const DA_MY_CNF: &str = "/usr/local/directadmin/conf/my.cnf";

/// Caminhos recusados sempre, comparados com o caminho real (sem links).
/// Terminado em `*`, vale como prefixo de texto (`lsws-<sufixo>`); senão, o
/// próprio caminho e tudo abaixo dele.
const REFUSED: [&str; 20] = [
    "/run/systemd",
    "/run/dbus",
    "/run/user",
    "/run/udev",
    "/run/directadmin",
    "/usr/local/directadmin",
    "/usr/local/lsws*",
    "/run/docker*",
    "/run/containerd",
    "/run/podman",
    "/var/lib/docker",
    "/var/lib/containerd",
    "/run/dovecot",
    "/var/lib/dovecot",
    "/run/rspamd",
    "/var/lib/rspamd",
    "/run/unit",
    "/run/pure-certd.sock",
    STATE_BASE,
    PLUGIN_PATH,
];

/// Por que um socket é recusado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Atendido por um processo root.
    ServedByRoot,
    /// Na lista fixa de caminhos.
    Listed,
    /// Ninguém escuta nele agora, então não há como saber quem atende.
    NotListening,
    /// O caminho não existe ou não é um socket.
    NotASocket,
    /// Socket na home de uma conta: entra sozinho, só para ela.
    PerAccount,
}

impl Refusal {
    pub const fn code(self) -> &'static str {
        match self {
            Self::ServedByRoot => "socket_served_by_root",
            Self::Listed => "socket_refused",
            Self::NotListening => "socket_not_listening",
            Self::NotASocket => "socket_not_a_socket",
            Self::PerAccount => "socket_per_account",
        }
    }
}

/// Os sockets em escuta no servidor: caminho real → uid do processo que atende.
/// `None` quando nenhum processo visível tem o socket aberto.
pub struct Inventory {
    serving: HashMap<PathBuf, Option<u32>>,
}

impl Inventory {
    /// Lê `/proc/net/unix` e, para cada socket em escuta, quem o tem aberto.
    pub fn scan() -> Self {
        let listening =
            listening_sockets(&std::fs::read_to_string("/proc/net/unix").unwrap_or_default());
        let wanted: HashSet<u64> = listening.iter().map(|(i, _)| *i).collect();
        let owners = socket_owners(&wanted);
        let serving = listening
            .into_iter()
            .map(|(ino, p)| {
                let real = std::fs::canonicalize(&p).unwrap_or(p);
                (real, owners.get(&ino).copied())
            })
            .collect();
        Self { serving }
    }

    #[cfg(test)]
    fn from(entries: &[(&str, Option<u32>)]) -> Self {
        Self {
            serving: entries
                .iter()
                .map(|(p, u)| (PathBuf::from(p), *u))
                .collect(),
        }
    }

    /// Quem atende o socket; `None` também quando ninguém escuta nele.
    fn server_of(&self, real: &Path) -> Option<u32> {
        self.serving.get(real).copied().flatten()
    }
}

/// `/proc/net/unix`: só os em escuta (`__SO_ACCEPTCON`) com caminho no sistema
/// de arquivos — os abstratos (`@…`) não passam pelo mount namespace.
fn listening_sockets(table: &str) -> Vec<(u64, PathBuf)> {
    table
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 8 || f[3] != "00010000" || !f[7].starts_with('/') {
                return None;
            }
            let ino = f[6].parse().ok()?;
            // O caminho pode ter espaço: é tudo o que vem depois do 7º campo.
            let mut resto = l.trim_start();
            for _ in 0..7 {
                let fim = resto.find(char::is_whitespace)?;
                resto = resto[fim..].trim_start();
            }
            Some((ino, PathBuf::from(resto.trim_end())))
        })
        .collect()
}

/// Inode do socket → uid do processo que o tem aberto. Um processo root entre
/// os donos vence: basta um atendendo como root para o socket ser recusado.
fn socket_owners(wanted: &HashSet<u64>) -> HashMap<u64, u32> {
    let mut out: HashMap<u64, u32> = HashMap::new();
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return out;
    };
    for p in procs.flatten() {
        let name = p.file_name();
        if !name.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(uid) = p.metadata().map(|m| m.uid()) else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(p.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(link) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let link = link.to_string_lossy();
            let Some(ino) = link
                .strip_prefix("socket:[")
                .and_then(|s| s.strip_suffix(']'))
                .and_then(|s| s.parse::<u64>().ok())
            else {
                continue;
            };
            if wanted.contains(&ino) {
                out.entry(ino)
                    .and_modify(|u| *u = (*u).min(uid))
                    .or_insert(uid);
            }
        }
    }
    out
}

fn listed(real: &Path) -> bool {
    let s = real.to_string_lossy();
    REFUSED.iter().any(|r| {
        r.strip_suffix('*')
            .map_or_else(|| real.starts_with(r), |prefix| s.starts_with(prefix))
    })
}

/// A recusa fixa, que vale contra qualquer origem.
fn refusal(real: &Path, inv: &Inventory) -> Option<Refusal> {
    if listed(real) {
        return Some(Refusal::Listed);
    }
    match inv.server_of(real) {
        None => Some(Refusal::NotListening),
        Some(0) => Some(Refusal::ServedByRoot),
        Some(_) => None,
    }
}

/// O que o admin configurou, em `etc/sockets.json`.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct AdminConfig {
    /// Sockets globais acrescentados.
    pub allow: Vec<String>,
    /// Sockets desligados — de qualquer origem.
    pub deny: Vec<String>,
}

fn config_path() -> PathBuf {
    Path::new(PLUGIN_PATH).join("etc/sockets.json")
}

impl AdminConfig {
    pub fn load() -> Self {
        std::fs::read_to_string(config_path())
            .ok()
            .map_or_else(Self::default, |s| Self::parse(&s))
    }

    fn parse(s: &str) -> Self {
        let v: Value = serde_json::from_str(s).unwrap_or(Value::Null);
        let list = |k: &str| -> Vec<String> {
            v.get(k)
                .and_then(Value::as_array)
                .map_or_else(Vec::new, |a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
        };
        Self {
            allow: list("allow"),
            deny: list("deny"),
        }
    }

    fn to_json(&self) -> String {
        format!("{}\n", json!({ "allow": self.allow, "deny": self.deny }))
    }

    fn denies(&self, announced: &Path, real: &Path) -> bool {
        self.deny
            .iter()
            .any(|d| Path::new(d) == announced || Path::new(d) == real)
    }
}

/// O socket declarado no `my.cnf` do `DirectAdmin` (`socket=...`).
fn da_declared(conf: &str) -> Vec<String> {
    conf.lines()
        .filter_map(|l| {
            let (k, v) = l.split_once('=')?;
            (k.trim() == "socket").then(|| v.trim().trim_matches('"').to_string())
        })
        .filter(|v| v.starts_with('/'))
        .collect()
}

/// De onde vem um socket permitido.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Builtin,
    DirectAdmin,
    Admin,
    Account,
}

impl Origin {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::DirectAdmin => "directadmin",
            Self::Admin => "admin",
            Self::Account => "account",
        }
    }
}

/// Um socket que entra no sandbox: o caminho real e, se diferente, o caminho
/// pelo qual ele é anunciado (recriado como link lá dentro).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Granted {
    pub real: PathBuf,
    pub announced: PathBuf,
    pub origin: Origin,
}

/// A conta para quem os sockets são resolvidos.
pub struct Account<'a> {
    pub uid: u32,
    pub home: &'a Path,
    /// Diretórios das aplicações da conta: socket dentro deles é de outro app,
    /// e o isolamento existe justamente para separar os apps.
    pub app_dirs: &'a [PathBuf],
}

/// Os sockets globais candidatos, com a origem de cada um.
fn global_candidates(cfg: &AdminConfig, da_conf: &str) -> Vec<(String, Origin)> {
    let mut out: Vec<(String, Origin)> = BUILTIN
        .iter()
        .map(|p| ((*p).to_string(), Origin::Builtin))
        .collect();
    out.extend(
        da_declared(da_conf)
            .into_iter()
            .map(|p| (p, Origin::DirectAdmin)),
    );
    out.extend(cfg.allow.iter().map(|p| (p.clone(), Origin::Admin)));
    out
}

fn is_socket(p: &Path) -> bool {
    std::fs::metadata(p).is_ok_and(|m| m.file_type().is_socket())
}

/// Resolve o que a conta alcança. Sem efeito colateral: só lê.
pub fn resolve(
    acct: &Account<'_>,
    cfg: &AdminConfig,
    da_conf: &str,
    inv: &Inventory,
) -> Vec<Granted> {
    let mut out: Vec<Granted> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    for (p, origin) in global_candidates(cfg, da_conf) {
        let announced = PathBuf::from(&p);
        let Ok(real) = std::fs::canonicalize(&announced) else {
            continue;
        };
        if !is_socket(&real) || refusal(&real, inv).is_some() || cfg.denies(&announced, &real) {
            continue;
        }
        // Global é serviço do sistema: nada da home de uma conta.
        if real.starts_with("/home") {
            continue;
        }
        if seen.insert(announced.clone()) {
            out.push(Granted {
                real,
                announced,
                origin,
            });
        }
    }

    for (real, server) in &inv.serving {
        if !real.starts_with(acct.home) || acct.app_dirs.iter().any(|d| real.starts_with(d)) {
            continue;
        }
        let dono_arquivo = std::fs::metadata(real).ok().map(|m| m.uid());
        if *server != Some(acct.uid) || dono_arquivo != Some(acct.uid) {
            continue;
        }
        if listed(real) || cfg.denies(real, real) || !seen.insert(real.clone()) {
            continue;
        }
        out.push(Granted {
            real: real.clone(),
            announced: real.clone(),
            origin: Origin::Account,
        });
    }
    out
}

/// Atalho do lado root: lê o servidor e a configuração e resolve.
pub fn resolve_for(uid: u32, home: &Path, app_dirs: &[PathBuf]) -> Vec<Granted> {
    let acct = Account {
        uid,
        home,
        app_dirs,
    };
    let da = std::fs::read_to_string(DA_MY_CNF).unwrap_or_default();
    resolve(&acct, &AdminConfig::load(), &da, &Inventory::scan())
}

/// Os sockets da conta dona de `state_dir`. Chamado do lado root; depois da
/// queda de privilégio a leitura do `/proc` não vê os processos de outros
/// usuários e todo socket global fica de fora — falha fechada.
pub fn for_account(state_dir: &Path, username: &str, uid: u32) -> Vec<Granted> {
    let Some(home) = crate::sys::auth::lookup_home(username) else {
        return Vec::new();
    };
    resolve_for(uid, Path::new(&home), &app_dirs(state_dir))
}

/// Os diretórios das aplicações da conta, para [`resolve_for`].
pub fn app_dirs(state_dir: &Path) -> Vec<PathBuf> {
    crate::sys::state::list_app_names(state_dir)
        .iter()
        .filter_map(|n| crate::load_app_meta(state_dir, n).ok())
        .map(|m| PathBuf::from(m.cwd))
        .collect()
}

/// Como um socket entra no sandbox.
#[derive(Debug, PartialEq)]
enum MountKind<'a> {
    /// O diretório inteiro: em `/run`, e sem nenhum outro socket que não seja
    /// permitido. Sobrevive ao serviço reiniciar e recriar o socket.
    Dir(&'a Path),
    /// Só o arquivo: o diretório guarda mais coisa (o datadir do MariaDB, os
    /// dados do Redis da conta) ou outros sockets.
    File(&'a Path),
}

fn mount_kind<'a>(real: &'a Path, granted: &HashSet<&Path>) -> MountKind<'a> {
    let Some(dir) = real.parent() else {
        return MountKind::File(real);
    };
    if !dir.starts_with("/run") || dir == Path::new("/run") {
        return MountKind::File(real);
    }
    let so_permitidos = std::fs::read_dir(dir).is_ok_and(|rd| {
        rd.flatten().all(|e| {
            let p = e.path();
            !e.file_type().is_ok_and(|t| t.is_socket()) || granted.contains(p.as_path())
        })
    });
    if so_permitidos {
        MountKind::Dir(dir)
    } else {
        MountKind::File(real)
    }
}

/// Os argumentos do bwrap para os sockets concedidos. Só leitura: o kernel não
/// recusa `connect()` em montagem só leitura (a recusa vale para arquivo,
/// diretório e link), e o app não pode apagar nem trocar o socket.
///
/// Antes deles, cobre com `/dev/null` todo socket em escuta que chegaria ao app
/// de carona com um caminho de sistema montado inteiro — `/usr` traz junto
/// `/usr/local/directadmin` e `/usr/local/lsws*`, com os sockets de controle
/// do DA e do servidor web. Coberto, o `connect()` é recusado.
pub fn bwrap_args(granted: &[Granted]) -> Vec<PathBuf> {
    let reais: HashSet<&Path> = granted.iter().map(|g| g.real.as_path()).collect();
    let mut montados: HashSet<PathBuf> = HashSet::new();
    let mut args: Vec<PathBuf> = Vec::new();
    let tabela = std::fs::read_to_string("/proc/net/unix").unwrap_or_default();
    let reais_em_escuta = listening_sockets(&tabela)
        .into_iter()
        .map(|(_, p)| std::fs::canonicalize(&p).unwrap_or(p));
    for p in hidden(reais_em_escuta, &reais, &super::sandbox::SYSTEM_PATHS) {
        args.extend(["--ro-bind".into(), PathBuf::from("/dev/null"), p]);
    }
    for g in granted {
        let origem = match mount_kind(&g.real, &reais) {
            MountKind::Dir(d) | MountKind::File(d) => d.to_path_buf(),
        };
        if montados.insert(origem.clone()) {
            args.extend(["--ro-bind".into(), origem.clone(), origem]);
        }
        if g.announced != g.real && montados.insert(g.announced.clone()) {
            args.extend(["--symlink".into(), g.real.clone(), g.announced.clone()]);
        }
    }
    args
}

/// Os sockets em escuta, já resolvidos, que ficam sob um caminho de sistema
/// montado e não foram concedidos.
fn hidden(
    listening: impl Iterator<Item = PathBuf>,
    granted: &HashSet<&Path>,
    system: &[&str],
) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = listening
        .filter(|p| system.iter().any(|s| p.starts_with(s)) && !granted.contains(p.as_path()))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Valida um socket que o admin quer acrescentar.
pub fn check_admin_add(path: &str, inv: &Inventory) -> Result<PathBuf, Refusal> {
    let p = Path::new(path);
    if !p.is_absolute() {
        return Err(Refusal::NotASocket);
    }
    let real = std::fs::canonicalize(p).map_err(|_| Refusal::NotASocket)?;
    if !is_socket(&real) {
        return Err(Refusal::NotASocket);
    }
    // Socket na home é da conta: entra sozinho, por conta, e só para ela.
    if real.starts_with("/home") {
        return Err(Refusal::PerAccount);
    }
    refusal(&real, inv).map_or(Ok(real), Err)
}

fn save(cfg: &AdminConfig) -> Result<(), (String, String)> {
    let file = config_path();
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir).map_err(|e| ("write_failed".into(), format!("{e}")))?;
    }
    crate::sys::fs::atomic_write(&file, cfg.to_json().as_bytes())
        .and_then(|()| crate::sys::fs::set_perm(&file, 0o644))
        .map_err(|e| ("write_failed".into(), format!("{e:#}")))
}

/// `admin socket-allow`: acrescenta um socket global, se passar na recusa fixa.
pub fn admin_allow(path: &str) -> Result<Value, (String, String)> {
    let real = check_admin_add(path, &Inventory::scan())
        .map_err(|r| (r.code().to_string(), format!("{path}: {}", r.code())))?;
    let mut cfg = AdminConfig::load();
    cfg.deny.retain(|d| d != path);
    if !cfg.allow.iter().any(|a| a == path) {
        cfg.allow.push(path.to_string());
    }
    save(&cfg)?;
    Ok(json!({ "path": path, "real": real }))
}

/// `admin socket-deny`: desliga um socket, de qualquer origem.
pub fn admin_deny(path: &str) -> Result<Value, (String, String)> {
    if !Path::new(path).is_absolute() {
        return Err((
            "socket_not_a_socket".into(),
            format!("{path}: not absolute"),
        ));
    }
    let mut cfg = AdminConfig::load();
    cfg.allow.retain(|a| a != path);
    if !cfg.deny.iter().any(|d| d == path) {
        cfg.deny.push(path.to_string());
    }
    save(&cfg)?;
    Ok(json!({ "path": path }))
}

/// `admin socket-reset`: volta ao padrão (tira das duas listas).
pub fn admin_reset(path: &str) -> Result<Value, (String, String)> {
    let mut cfg = AdminConfig::load();
    cfg.allow.retain(|a| a != path);
    cfg.deny.retain(|d| d != path);
    save(&cfg)?;
    Ok(json!({ "path": path }))
}

/// `admin sockets`: todos os sockets em escuta no servidor, classificados.
///
/// É a listagem de controle: o que entra (e por quê), o que é recusado sempre
/// (e por quê) e o que o admin poderia acrescentar.
pub fn admin_list() -> Value {
    let inv = Inventory::scan();
    let cfg = AdminConfig::load();
    let da = std::fs::read_to_string(DA_MY_CNF).unwrap_or_default();
    let globais: HashMap<PathBuf, (String, Origin)> = global_candidates(&cfg, &da)
        .into_iter()
        .filter_map(|(p, o)| Some((std::fs::canonicalize(&p).ok()?, (p, o))))
        .collect();

    let mut itens: Vec<Value> = inv
        .serving
        .iter()
        .map(|(real, server)| {
            let da_conta = real.starts_with("/home")
                && std::fs::metadata(real).ok().map(|m| m.uid()) == *server;
            let (status, motivo, origem, anunciado) = match (refusal(real, &inv), globais.get(real))
            {
                (Some(r), _) => ("refused", Some(r.code()), None, None),
                (None, Some((p, o))) => {
                    let st = if cfg.denies(Path::new(p), real) {
                        "disabled"
                    } else {
                        "allowed"
                    };
                    (st, None, Some(o.as_str()), Some(p.clone()))
                }
                (None, None) if da_conta => {
                    let st = if cfg.denies(real, real) {
                        "disabled"
                    } else {
                        "allowed"
                    };
                    (st, None, Some(Origin::Account.as_str()), None)
                }
                (None, None) => ("available", None, None, None),
            };
            json!({
                "path": real,
                "announced": anunciado,
                "server_uid": server,
                "status": status,
                "reason": motivo,
                "origin": origem,
            })
        })
        .collect();
    itens.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
    json!({ "sockets": itens, "allow": cfg.allow, "deny": cfg.deny })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_unix() {
        let t = "Num       RefCount Protocol Flags    Type St Inode Path\n\
            0000: 00000002 00000000 00010000 0001 01 2001 /run/mysql/mysql.sock\n\
            0000: 00000002 00000000 00000000 0001 03 2002 /run/conectado.sock\n\
            0000: 00000002 00000000 00010000 0001 01 2003 @abstrato\n\
            0000: 00000002 00000000 00010000 0001 01 2004 /home/a b/x.sock\n";
        let l = listening_sockets(t);
        assert_eq!(
            l,
            vec![
                (2001, PathBuf::from("/run/mysql/mysql.sock")),
                (2004, PathBuf::from("/home/a b/x.sock")),
            ]
        );
    }

    #[test]
    fn fixed_refusal_beats_everything() {
        let inv = Inventory::from(&[
            ("/run/mysql/mysql.sock", Some(27)),
            ("/run/directadmin/userd-1001.sock", Some(0)),
            ("/run/algo/root.sock", Some(0)),
            ("/run/dovecot/auth-client", Some(97)),
            ("/usr/local/lsws-ibSc/admin/cgid/cgid.sock", Some(0)),
            ("/run/orfao.sock", None),
        ]);
        let r = |p: &str| refusal(Path::new(p), &inv);
        assert_eq!(r("/run/mysql/mysql.sock"), None);
        assert_eq!(r("/run/directadmin/userd-1001.sock"), Some(Refusal::Listed));
        assert_eq!(r("/run/algo/root.sock"), Some(Refusal::ServedByRoot));
        assert_eq!(r("/run/dovecot/auth-client"), Some(Refusal::Listed));
        assert_eq!(
            r("/usr/local/lsws-ibSc/admin/cgid/cgid.sock"),
            Some(Refusal::Listed)
        );
        assert_eq!(r("/run/orfao.sock"), Some(Refusal::NotListening));
        assert_eq!(r("/run/ninguem.sock"), Some(Refusal::NotListening));
    }

    #[test]
    fn reads_socket_declared_by_directadmin() {
        let conf =
            "[client]\nuser=da_admin\nprotocol=\"socket\"\nsocket=\"/var/lib/mysql/mysql.sock\"\n";
        assert_eq!(da_declared(conf), vec!["/var/lib/mysql/mysql.sock"]);
    }

    #[test]
    fn admin_config_roundtrip() {
        let c = AdminConfig {
            allow: vec!["/run/x/a.sock".into()],
            deny: vec!["/run/mysql/mysql.sock".into()],
        };
        assert_eq!(AdminConfig::parse(&c.to_json()), c);
        assert_eq!(AdminConfig::parse("lixo"), AdminConfig::default());
    }

    /// Diretório temporário com um socket em escuta de verdade.
    struct Tmp {
        dir: PathBuf,
        _l: Vec<std::os::unix::net::UnixListener>,
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
    fn tmp(tag: &str, socks: &[&str]) -> Tmp {
        let dir = std::env::temp_dir().join(format!("selynt-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();
        let l = socks
            .iter()
            .map(|s| {
                let p = dir.join(s);
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::os::unix::net::UnixListener::bind(p).unwrap()
            })
            .collect();
        Tmp { dir, _l: l }
    }

    fn me() -> u32 {
        nix::unistd::getuid().as_raw()
    }

    #[test]
    fn admin_add_refuses_root_served_and_accepts_service() {
        let t = tmp("add", &["svc.sock", "root.sock"]);
        let svc = t.dir.join("svc.sock");
        let root = t.dir.join("root.sock");
        let inv = Inventory::from(&[
            (svc.to_str().unwrap(), Some(27)),
            (root.to_str().unwrap(), Some(0)),
        ]);
        assert_eq!(
            check_admin_add(svc.to_str().unwrap(), &inv),
            Ok(svc.clone())
        );
        assert_eq!(
            check_admin_add(root.to_str().unwrap(), &inv),
            Err(Refusal::ServedByRoot)
        );
        let comum = t.dir.join("comum");
        std::fs::write(&comum, "").unwrap();
        assert_eq!(
            check_admin_add(comum.to_str().unwrap(), &inv),
            Err(Refusal::NotASocket)
        );
        assert_eq!(check_admin_add("rel.sock", &inv), Err(Refusal::NotASocket));
    }

    /// Por conta: só dentro da home, de arquivo e processo da conta, fora dos
    /// diretórios dos apps. Global: o que o admin acrescentou, menos o negado.
    #[test]
    fn resolves_account_and_global_sockets() {
        let t = tmp(
            "res",
            &[
                "home/.redis/redis.sock",
                "home/apps/a/x.sock",
                "home/alheio.sock",
                "svc/db.sock",
                "svc/off.sock",
            ],
        );
        let home = t.dir.join("home");
        let p = |s: &str| t.dir.join(s);
        let inv = Inventory::from(&[
            (p("home/.redis/redis.sock").to_str().unwrap(), Some(me())),
            (p("home/apps/a/x.sock").to_str().unwrap(), Some(me())),
            (p("home/alheio.sock").to_str().unwrap(), Some(me() + 1)),
            (p("svc/db.sock").to_str().unwrap(), Some(27)),
            (p("svc/off.sock").to_str().unwrap(), Some(27)),
        ]);
        let cfg = AdminConfig {
            allow: vec![
                p("svc/db.sock").to_string_lossy().into(),
                p("svc/off.sock").to_string_lossy().into(),
            ],
            deny: vec![p("svc/off.sock").to_string_lossy().into()],
        };
        let apps = [p("home/apps/a")];
        let acct = Account {
            uid: me(),
            home: &home,
            app_dirs: &apps,
        };
        let g = resolve(&acct, &cfg, "", &inv);
        let reais: Vec<&Path> = g.iter().map(|x| x.real.as_path()).collect();
        // O temporário fica fora de /home, então o global entra normalmente.
        assert!(reais.contains(&p("svc/db.sock").as_path()), "{g:?}");
        assert!(
            reais.contains(&p("home/.redis/redis.sock").as_path()),
            "{g:?}"
        );
        assert!(!reais.contains(&p("svc/off.sock").as_path()));
        assert!(!reais.contains(&p("home/apps/a/x.sock").as_path()));
        assert!(!reais.contains(&p("home/alheio.sock").as_path()));
    }

    #[test]
    fn mounts_dir_only_in_run_without_foreign_sockets() {
        let none = HashSet::new();
        let p = Path::new("/var/lib/mysql/mysql.sock");
        assert_eq!(mount_kind(p, &none), MountKind::File(p));
        let p = Path::new("/run/x.sock");
        assert_eq!(mount_kind(p, &none), MountKind::File(p));
    }

    /// Socket de carona num caminho de sistema montado é coberto; o concedido e
    /// o que fica fora dos caminhos de sistema, não.
    #[test]
    fn hides_sockets_riding_on_system_paths() {
        let em_escuta = [
            "/usr/local/directadmin/shared/internal.sock",
            "/usr/local/lsws-x/admin/cgid/cgid.sock",
            "/usr/local/servico/permitido.sock",
            "/run/mysql/mysql.sock",
            "/usr/local/directadmin/shared/internal.sock",
        ]
        .map(PathBuf::from);
        let concedido = PathBuf::from("/usr/local/servico/permitido.sock");
        let granted: HashSet<&Path> = std::iter::once(concedido.as_path()).collect();
        let h = hidden(em_escuta.into_iter(), &granted, &["/usr", "/etc"]);
        assert_eq!(
            h,
            [
                PathBuf::from("/usr/local/directadmin/shared/internal.sock"),
                PathBuf::from("/usr/local/lsws-x/admin/cgid/cgid.sock"),
            ]
        );
    }

    #[test]
    fn link_is_recreated_for_announced_path() {
        let g = [Granted {
            real: "/srv/db.sock".into(),
            announced: "/var/lib/mysql/mysql.sock".into(),
            origin: Origin::Builtin,
        }];
        // Os primeiros argumentos podem ser as coberturas dos sockets da máquina
        // que roda o teste; o que importa aqui é o fim.
        let todos: Vec<String> = bwrap_args(&g)
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let a = &todos[todos.len() - 6..];
        assert_eq!(
            a,
            [
                "--ro-bind",
                "/srv/db.sock",
                "/srv/db.sock",
                "--symlink",
                "/srv/db.sock",
                "/var/lib/mysql/mysql.sock"
            ]
        );
    }
}
