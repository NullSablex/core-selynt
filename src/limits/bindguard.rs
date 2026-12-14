//! Refuses, in the kernel, an application opening a fixed port reachable from
//! outside.
//!
//! Netguard looks afterwards: it sweeps the sockets every 15s and takes down
//! whatever is exposed. Through `/proc` there is no telling a UDP service (the
//! app chose the address with `bind()`) from a UDP client (the kernel gave an
//! ephemeral port on the first send) — both show up as `0.0.0.0:port`,
//! unconnected. Treating all UDP as a service took down legitimate clients;
//! treating ephemeral ports as clients would be guessing.
//!
//! The real difference lies in the moment the address is chosen, and the
//! kernel has a hook exactly there: a cgroup BPF program (`bind4`/`bind6`)
//! that runs on every explicit `bind()` call. Attached to `selynt.slice`, it
//! applies to every process of every application, including those already up.
//!
//! The rule:
//! - loopback address, any port: allowed — the app may talk to itself;
//! - port 0, any address: allowed — the kernel picks the port. musl's resolver
//!   and Node's `dgram` do an explicit `bind(:: / 0.0.0.0, 0)` before sending,
//!   and refusing that would break DNS and client UDP;
//! - non-loopback address with a fixed port: `EPERM`. That is what defines a
//!   service.
//!
//! What remains possible, and is the nature of UDP: a socket that sends gets
//! replies on the port it was given, from any source. That holds for every
//! network client, DNS included, and cannot be closed without breaking it.
//!
//! What this hook does not see is a TCP `listen()` without `bind()` (the kernel
//! picks the port) — that case stays with netguard, whose TCP rule is precise.

use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

#[cfg(not(target_endian = "little"))]
compile_error!("os programas leem endereços como u32 little-endian");

/// The cgroup holding every application: `selynt.slice/selynt-<account>.slice/
/// selynt-<account>-<app>.scope`.
pub const SLICE_UNIT: &str = "selynt.slice";
const SLICE_CGROUP: &str = "/sys/fs/cgroup/selynt.slice";

/// Program names in the kernel, by which the query recognizes them.
const NAME_V4: &str = "selynt_bind4";
const NAME_V6: &str = "selynt_bind6";

// Kernel uapi constants (`include/uapi/linux/bpf.h`).
const BPF_PROG_LOAD: libc::c_long = 5;
const BPF_PROG_ATTACH: libc::c_long = 8;
const BPF_PROG_DETACH: libc::c_long = 9;
const BPF_PROG_GET_FD_BY_ID: libc::c_long = 13;
const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;
const BPF_PROG_QUERY: libc::c_long = 16;
const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;
const BPF_CGROUP_INET4_BIND: u32 = 8;
const BPF_CGROUP_INET6_BIND: u32 = 9;

/// Offsets in `struct bpf_sock_addr`, the hook's context.
const CTX_USER_IP4: i16 = 4;
const CTX_USER_IP6: i16 = 8;
const CTX_USER_PORT: i16 = 24;

/// One BPF instruction, encoded as the kernel reads it.
#[derive(Clone, Copy)]
struct Insn {
    code: u8,
    regs: u8,
    off: i16,
    imm: i32,
}

impl Insn {
    const fn bytes(self) -> [u8; 8] {
        let off = self.off.to_le_bytes();
        let imm = self.imm.to_le_bytes();
        [
            self.code, self.regs, off[0], off[1], imm[0], imm[1], imm[2], imm[3],
        ]
    }
}

// Opcodes in use. JMP32 compares only the low 32 bits: with a 64-bit JMP, an
// immediate such as 0xffff0000 would be sign-extended and never match the
// 32-bit value read from the context.
const LDX_W: u8 = 0x61; // r_dst = *(u32 *)(r_src + off)
const JEQ32_K: u8 = 0x16; // if w_dst == imm goto +off
const JNE32_K: u8 = 0x56; // if w_dst != imm goto +off
const AND64_K: u8 = 0x57; // r_dst &= imm
const MOV64_K: u8 = 0xb7; // r_dst = imm
const JA: u8 = 0x05; // goto +off
const EXIT: u8 = 0x95;

/// `r2 = *(u32 *)(ctx + off)`, with the context in r1.
const fn load(off: i16) -> Insn {
    Insn {
        code: LDX_W,
        regs: 0x12,
        off,
        imm: 0,
    }
}
const fn jeq(imm: i32, off: i16) -> Insn {
    Insn {
        code: JEQ32_K,
        regs: 0x02,
        off,
        imm,
    }
}
const fn jne(imm: i32, off: i16) -> Insn {
    Insn {
        code: JNE32_K,
        regs: 0x02,
        off,
        imm,
    }
}
const fn and(imm: i32) -> Insn {
    Insn {
        code: AND64_K,
        regs: 0x02,
        off: 0,
        imm,
    }
}
const fn ret(v: i32) -> Insn {
    Insn {
        code: MOV64_K,
        regs: 0x00,
        off: 0,
        imm: v,
    }
}
const fn goto(off: i16) -> Insn {
    Insn {
        code: JA,
        regs: 0,
        off,
        imm: 0,
    }
}
const EXIT_INSN: Insn = Insn {
    code: EXIT,
    regs: 0,
    off: 0,
    imm: 0,
};

/// First octet 127, read from a little-endian u32 in network order.
const LOOPBACK_OCTET: i32 = 127;
/// `::1` in the last word: bytes `00 00 00 01`.
const IP6_LAST_WORD_ONE: i32 = 0x0100_0000;
/// `::ffff:` na terceira palavra: bytes `00 00 ff ff`.
#[allow(clippy::cast_possible_wrap)]
const IP6_V4_MAPPED: i32 = 0xffff_0000_u32 as i32;

/// IPv4 `bind()`: 1 lets it through, 0 refuses with `EPERM`.
const PROG_V4: [Insn; 9] = [
    load(CTX_USER_PORT),    // 0
    jeq(0, 5),              // 1: porta 0 → 7
    load(CTX_USER_IP4),     // 2
    and(0xff),              // 3: primeiro octeto
    jeq(LOOPBACK_OCTET, 2), // 4: 127/8 → 7
    ret(0),                 // 5
    EXIT_INSN,              // 6
    ret(1),                 // 7
    EXIT_INSN,              // 8
];

/// IPv6 `bind()`: loopback is `::1` or `::ffff:127.x.x.x`.
const PROG_V6: [Insn; 19] = [
    load(CTX_USER_PORT),       // 0
    jeq(0, 15),                // 1: porta 0 → 17
    load(CTX_USER_IP6),        // 2
    jne(0, 11),                // 3: → 15
    load(CTX_USER_IP6 + 4),    // 4
    jne(0, 9),                 // 5: → 15
    load(CTX_USER_IP6 + 8),    // 6
    jeq(IP6_V4_MAPPED, 4),     // 7: ::ffff:a.b.c.d → 12
    jne(0, 6),                 // 8: → 15
    load(CTX_USER_IP6 + 12),   // 9
    jeq(IP6_LAST_WORD_ONE, 6), // 10: ::1 → 17
    goto(3),                   // 11: → 15
    load(CTX_USER_IP6 + 12),   // 12
    and(0xff),                 // 13: first octet of the mapped IPv4
    jeq(LOOPBACK_OCTET, 2),    // 14: → 17
    ret(0),                    // 15
    EXIT_INSN,                 // 16
    ret(1),                    // 17
    EXIT_INSN,                 // 18
];

/// A `union bpf_attr`, built field by field. 128 bytes cover every command
/// used here; the rest stays zeroed, which is what the kernel requires.
struct Attr([u8; ATTR_SIZE]);

/// Size given to the kernel; the array is exactly that.
const ATTR_SIZE_C: libc::c_uint = 128;
const ATTR_SIZE: usize = ATTR_SIZE_C as usize;

impl Attr {
    const fn new() -> Self {
        Self([0; ATTR_SIZE])
    }
    fn u32(&mut self, off: usize, v: u32) -> &mut Self {
        self.0[off..off + 4].copy_from_slice(&v.to_le_bytes());
        self
    }
    fn u64(&mut self, off: usize, v: u64) -> &mut Self {
        self.0[off..off + 8].copy_from_slice(&v.to_le_bytes());
        self
    }
    const fn read_u32(&self, off: usize) -> u32 {
        u32::from_le_bytes([
            self.0[off],
            self.0[off + 1],
            self.0[off + 2],
            self.0[off + 3],
        ])
    }
}

fn bpf(cmd: libc::c_long, attr: &mut Attr) -> std::io::Result<libc::c_long> {
    // SAFETY: `attr` is a valid buffer of the given size, and the kernel only
    // reads and writes within it (and the pointers its fields hold, all to
    // memory alive during the call).
    let r = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr.0.as_mut_ptr(), ATTR_SIZE_C) };
    if r < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

fn fd_from(r: libc::c_long) -> std::io::Result<OwnedFd> {
    let raw = i32::try_from(r).map_err(|_| std::io::Error::other("fd fora de faixa"))?;
    // SAFETY: the kernel just returned this descriptor, and nobody else has it.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Loads a program and returns its descriptor.
fn load_prog(insns: &[Insn], attach_type: u32, name: &str) -> std::io::Result<OwnedFd> {
    let code: Vec<u8> = insns.iter().flat_map(|i| i.bytes()).collect();
    let license = CString::new("GPL").map_err(std::io::Error::other)?;
    let mut log = vec![0u8; 4096];

    let mut attr = Attr::new();
    attr.u32(0, BPF_PROG_TYPE_CGROUP_SOCK_ADDR)
        .u32(
            4,
            u32::try_from(insns.len()).map_err(std::io::Error::other)?,
        )
        .u64(8, code.as_ptr() as u64)
        .u64(16, license.as_ptr() as u64)
        .u32(24, 1)
        .u32(28, u32::try_from(log.len()).map_err(std::io::Error::other)?)
        .u64(32, log.as_mut_ptr() as u64)
        .u32(68, attach_type);
    let n = name.len().min(15);
    attr.0[48..48 + n].copy_from_slice(&name.as_bytes()[..n]);

    bpf(BPF_PROG_LOAD, &mut attr)
        .and_then(fd_from)
        .map_err(|e| {
            // The verifier explains the refusal in the log; without it the error is just EINVAL.
            let msg = String::from_utf8_lossy(&log);
            let msg = msg.trim_end_matches('\0').trim();
            if msg.is_empty() {
                e
            } else {
                std::io::Error::new(e.kind(), format!("{e}: {msg}"))
            }
        })
}

fn open_cgroup(path: &Path) -> std::io::Result<OwnedFd> {
    std::fs::File::open(path).map(OwnedFd::from)
}

/// Attaches both programs to `selynt.slice`, replacing any already there.
///
/// Exclusive mode, on purpose: attaching again swaps the program instead of
/// stacking another, and without the override flag no child cgroup can swap
/// it for its own.
pub fn attach() -> std::io::Result<()> {
    attach_to(Path::new(SLICE_CGROUP))
}

/// Attaches the programs to any cgroup — the panel's, or a test one.
pub fn attach_to(cgroup: &Path) -> std::io::Result<()> {
    let cg = open_cgroup(cgroup)?;
    for (prog, ty, name) in [
        (&PROG_V4[..], BPF_CGROUP_INET4_BIND, NAME_V4),
        (&PROG_V6[..], BPF_CGROUP_INET6_BIND, NAME_V6),
    ] {
        let fd = load_prog(prog, ty, name)?;
        let mut attr = Attr::new();
        attr.u32(
            0,
            u32::try_from(cg.as_raw_fd()).map_err(std::io::Error::other)?,
        )
        .u32(
            4,
            u32::try_from(fd.as_raw_fd()).map_err(std::io::Error::other)?,
        )
        .u32(8, ty);
        bpf(BPF_PROG_ATTACH, &mut attr)?;
        // The attachment keeps the program alive; the descriptor can close.
    }
    Ok(())
}

/// Detaches both programs — only when the plugin is removed.
pub fn detach() -> std::io::Result<()> {
    let Ok(cg) = open_cgroup(Path::new(SLICE_CGROUP)) else {
        return Ok(());
    };
    for ty in [BPF_CGROUP_INET4_BIND, BPF_CGROUP_INET6_BIND] {
        let mut attr = Attr::new();
        attr.u32(
            0,
            u32::try_from(cg.as_raw_fd()).map_err(std::io::Error::other)?,
        )
        .u32(8, ty);
        match bpf(BPF_PROG_DETACH, &mut attr) {
            // Nothing attached: already the requested state.
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {}
            other => {
                other?;
            }
        }
    }
    Ok(())
}

/// Names of the programs attached to the slice on a hook.
fn attached_names(cg: &OwnedFd, ty: u32) -> Vec<String> {
    let mut ids = [0u32; 8];
    let mut attr = Attr::new();
    attr.u32(0, u32::try_from(cg.as_raw_fd()).unwrap_or(0))
        .u32(4, ty)
        .u64(16, ids.as_mut_ptr() as u64)
        .u32(24, 8);
    if bpf(BPF_PROG_QUERY, &mut attr).is_err() {
        return Vec::new();
    }
    let count = (attr.read_u32(24) as usize).min(ids.len());

    ids[..count]
        .iter()
        .filter_map(|&id| {
            let mut a = Attr::new();
            a.u32(0, id);
            let fd = bpf(BPF_PROG_GET_FD_BY_ID, &mut a).and_then(fd_from).ok()?;
            // `struct bpf_prog_info`: o nome fica em 64..80.
            let mut info = [0u8; 256];
            let mut a = Attr::new();
            a.u32(0, u32::try_from(fd.as_raw_fd()).ok()?)
                .u32(4, 256)
                .u64(8, info.as_mut_ptr() as u64);
            bpf(BPF_OBJ_GET_INFO_BY_FD, &mut a).ok()?;
            let name = &info[64..80];
            let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
            Some(String::from_utf8_lossy(&name[..end]).to_string())
        })
        .collect()
}

/// Whether both panel programs are attached to `selynt.slice`.
pub fn active() -> bool {
    active_on(Path::new(SLICE_CGROUP))
}

/// Whether both panel programs are attached to a cgroup.
pub fn active_on(cgroup: &Path) -> bool {
    let Ok(cg) = open_cgroup(cgroup) else {
        return false;
    };
    attached_names(&cg, BPF_CGROUP_INET4_BIND)
        .iter()
        .any(|n| n == NAME_V4)
        && attached_names(&cg, BPF_CGROUP_INET6_BIND)
            .iter()
            .any(|n| n == NAME_V6)
}

/// Whether the applications slice exists — without it there is no app to protect.
pub fn slice_exists() -> bool {
    Path::new(SLICE_CGROUP).is_dir()
}

/// Ensures the protection before an application process is born.
///
/// The slice is implicit: systemd creates it when the first app comes up and
/// may discard it when the last one stops, taking the program with it. That is
/// why this runs before every spawn — creates the slice, attaches the program,
/// and only then is the app's scope born, with the rule already inherited.
/// With `refresh`, attaches again even when active: that is what updates the
/// program after a binary swap (`setup`, `boot-recover`).
pub fn ensure(refresh: bool) -> std::io::Result<()> {
    if !slice_exists() {
        let ok = std::process::Command::new("systemctl")
            .args(["start", SLICE_UNIT])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !ok || !slice_exists() {
            return Err(std::io::Error::other(format!(
                "could not create {SLICE_UNIT}"
            )));
        }
    }
    if refresh || !active() {
        attach()?;
    }
    Ok(())
}

#[cfg(test)]
// The interpreter reproduces BPF arithmetic, which is fixed-width signed
// integers with truncation by definition — the casts are the semantics.
#[allow(
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::{Insn, PROG_V4, PROG_V6};

    /// Runs a program's bytes over a `bpf_sock_addr` context.
    ///
    /// Only the subset used here. It exists so the tests check the programs
    /// that go to the kernel, not a rewrite of the rule in Rust.
    fn run(prog: &[Insn], ctx: &[u8; 72]) -> u64 {
        let mut r = [0u64; 11];
        let mut pc = 0usize;
        for _ in 0..1000 {
            let i = prog[pc];
            let dst = usize::from(i.regs & 0x0f);
            let src = usize::from(i.regs >> 4);
            let imm = i64::from(i.imm) as u64;
            let jump = |pc: usize| (pc as isize + 1 + isize::from(i.off)) as usize;
            pc = match i.code {
                0x61 => {
                    assert_eq!(src, 1, "só se lê do contexto");
                    let o = usize::try_from(i.off).unwrap();
                    r[dst] = u64::from(u32::from_le_bytes(ctx[o..o + 4].try_into().unwrap()));
                    pc + 1
                }
                0x16 if (r[dst] as u32) == (imm as u32) => jump(pc),
                0x56 if (r[dst] as u32) != (imm as u32) => jump(pc),
                0x16 | 0x56 => pc + 1,
                0x57 => {
                    r[dst] &= imm;
                    pc + 1
                }
                0xb7 => {
                    r[dst] = imm;
                    pc + 1
                }
                0x05 => jump(pc),
                0x95 => return r[0],
                c => panic!("opcode inesperado {c:#x}"),
            };
        }
        panic!("o programa não terminou");
    }

    fn ctx4(ip: [u8; 4], port: u16) -> [u8; 72] {
        let mut c = [0u8; 72];
        c[4..8].copy_from_slice(&ip);
        c[24..26].copy_from_slice(&port.to_be_bytes());
        c
    }

    fn ctx6(ip: [u8; 16], port: u16) -> [u8; 72] {
        let mut c = [0u8; 72];
        c[8..24].copy_from_slice(&ip);
        c[24..26].copy_from_slice(&port.to_be_bytes());
        c
    }

    fn v6(s: &str) -> [u8; 16] {
        s.parse::<std::net::Ipv6Addr>().unwrap().octets()
    }

    #[test]
    fn ipv4_follows_the_rule() {
        let casos = [
            ([127, 0, 0, 1], 3000, 1),   // loopback, porta fixa
            ([127, 9, 9, 9], 80, 1),     // todo o 127/8
            ([0, 0, 0, 0], 0, 1),        // o kernel escolhe a porta
            ([203, 0, 113, 7], 0, 1),    // same, specific address
            ([0, 0, 0, 0], 3000, 0),     // service on every interface
            ([203, 0, 113, 7], 8080, 0), // service on a public IP
            ([10, 0, 0, 1], 53, 0),      // a private network is outside too
        ];
        for (ip, port, expected) in casos {
            assert_eq!(run(&PROG_V4, &ctx4(ip, port)), expected, "{ip:?}:{port}");
        }
    }

    #[test]
    fn ipv6_follows_the_rule() {
        let casos = [
            ("::1", 3000, 1),
            ("::ffff:127.0.0.1", 3000, 1),
            ("::ffff:127.5.5.5", 22, 1),
            ("::", 0, 1), // musl before querying DNS
            ("2001:db8::1", 0, 1),
            ("::", 3000, 0),
            ("::ffff:0.0.0.0", 3000, 0),
            ("::ffff:203.0.113.7", 443, 0),
            ("2001:db8::1", 8080, 0),
            ("::2", 80, 0), // close to ::1 is not ::1
            ("1::1", 80, 0),
            ("fe80::1", 80, 0),
        ];
        for (ip, port, expected) in casos {
            assert_eq!(
                run(&PROG_V6, &ctx6(v6(ip), port)),
                expected,
                "[{ip}]:{port}"
            );
        }
    }

    /// Every jump lands inside the program and every path ends in `exit` — the
    /// kernel verifier would refuse otherwise, but only on the server.
    #[test]
    fn every_jump_lands_inside_the_program() {
        for prog in [&PROG_V4[..], &PROG_V6[..]] {
            for (pc, i) in prog.iter().enumerate() {
                if matches!(i.code, 0x16 | 0x56 | 0x05) {
                    let target = pc as isize + 1 + isize::from(i.off);
                    assert!((0..prog.len() as isize).contains(&target), "salto em {pc}");
                }
            }
            assert_eq!(prog.last().unwrap().code, 0x95);
        }
    }
}
