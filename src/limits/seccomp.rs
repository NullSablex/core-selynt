//! System calls an application has no business making.
//!
//! A web app serves requests; it does not mount file systems, load kernel
//! modules, trace other processes or create namespaces. Those calls are where
//! most kernel exploits that end in root start, so they are refused before
//! they reach the kernel — the model Docker and Flatpak use.
//!
//! The filter is plain classic BPF, built here: the binary is static and
//! carries no libseccomp. Refused calls fail with `EPERM` (or `ENOSYS` where a
//! fallback exists), never kill the process: a library probing for a feature
//! has to see an ordinary error.

/// `AUDIT_ARCH_X86_64`.
const ARCH_X86_64: u32 = 0xC000_003E;
/// Syscall numbers from here up are the x32 ABI, a second table the list below
/// does not cover.
const X32_BIT: u32 = 0x4000_0000;

const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

const LD_ABS: u16 = 0x20;
const JEQ: u16 = 0x15;
const JGE: u16 = 0x35;
const JSET: u16 = 0x45;
const RET: u16 = 0x06;

/// Offsets in `struct seccomp_data`.
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
/// Low half of the first argument (little-endian).
const OFF_ARG0: u32 = 16;

/// Refused with `EPERM` (x86-64 numbers).
const DENIED: [(u32, &str); 38] = [
    (101, "ptrace"),
    (103, "syslog"),
    (155, "pivot_root"),
    (163, "acct"),
    (165, "mount"),
    (166, "umount2"),
    (167, "swapon"),
    (168, "swapoff"),
    (169, "reboot"),
    (170, "sethostname"),
    (171, "setdomainname"),
    (172, "iopl"),
    (173, "ioperm"),
    (175, "init_module"),
    (176, "delete_module"),
    (179, "quotactl"),
    (212, "lookup_dcookie"),
    (246, "kexec_load"),
    (248, "add_key"),
    (249, "request_key"),
    (250, "keyctl"),
    (272, "unshare"),
    (298, "perf_event_open"),
    (303, "name_to_handle_at"),
    (304, "open_by_handle_at"),
    (308, "setns"),
    (310, "process_vm_readv"),
    (311, "process_vm_writev"),
    (313, "finit_module"),
    (320, "kexec_file_load"),
    (321, "bpf"),
    (323, "userfaultfd"),
    (428, "open_tree"),
    (429, "move_mount"),
    (430, "fsopen"),
    (431, "fsconfig"),
    (432, "fsmount"),
    (433, "fspick"),
];

/// Refused with `ENOSYS`, so the C library falls back to an older call.
/// `clone3` takes its flags in memory, out of the filter's reach, so it goes
/// and `clone` — whose flags are checked — takes its place. `io_uring` has a
/// long record of kernel bugs, and libuv works without it.
const UNAVAILABLE: [(u32, &str); 4] = [
    (425, "io_uring_setup"),
    (426, "io_uring_enter"),
    (427, "io_uring_register"),
    (435, "clone3"),
];

const NR_CLONE: u32 = 56;
/// `CLONE_NEWNS | NEWCGROUP | NEWUTS | NEWIPC | NEWUSER | NEWPID | NEWNET`.
const CLONE_NAMESPACES: u32 = 0x7E02_0000;

const EPERM: u32 = 1;
const ENOSYS: u32 = 38;

fn ins(code: u16, jt: u8, jf: u8, k: u32) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[..2].copy_from_slice(&code.to_ne_bytes());
    b[2] = jt;
    b[3] = jf;
    b[4..].copy_from_slice(&k.to_ne_bytes());
    b
}

/// The filter, as the bytes of a `struct sock_filter` array.
pub fn program() -> Vec<u8> {
    let deny = ins(RET, 0, 0, SECCOMP_RET_ERRNO | EPERM);
    let mut p: Vec<[u8; 8]> = vec![
        // Another architecture (`int 0x80`): a different table, refused whole.
        ins(LD_ABS, 0, 0, OFF_ARCH),
        ins(JEQ, 1, 0, ARCH_X86_64),
        deny,
        ins(LD_ABS, 0, 0, OFF_NR),
        ins(JGE, 0, 1, X32_BIT),
        deny,
    ];
    for (nr, _) in DENIED {
        p.push(ins(JEQ, 0, 1, nr));
        p.push(deny);
    }
    for (nr, _) in UNAVAILABLE {
        p.push(ins(JEQ, 0, 1, nr));
        p.push(ins(RET, 0, 0, SECCOMP_RET_ERRNO | ENOSYS));
    }
    // `clone` is how threads and processes are born: allowed, except for new
    // namespaces.
    p.push(ins(JEQ, 0, 3, NR_CLONE));
    p.push(ins(LD_ABS, 0, 0, OFF_ARG0));
    p.push(ins(JSET, 0, 1, CLONE_NAMESPACES));
    p.push(deny);
    p.push(ins(RET, 0, 0, SECCOMP_RET_ALLOW));
    p.concat()
}

/// Installs the filter on the calling process. Meant for `pre_exec`: no
/// allocation, the program comes built.
///
/// # Safety
/// Only async-signal-safe calls; `prog` must outlive the call.
pub unsafe fn install(prog: &[u8]) -> std::io::Result<()> {
    #[repr(C)]
    struct Fprog {
        len: u16,
        filter: *const u8,
    }
    let f = Fprog {
        len: u16::try_from(prog.len() / 8).unwrap_or(u16::MAX),
        filter: prog.as_ptr(),
    };
    // SAFETY: `f` points at a valid program for the duration of the call.
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &raw const f,
            0,
            0,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The kernel caps a filter at 4096 instructions; and each jump here is
    /// relative and short, so a miscounted one would fall on the wrong rule.
    #[test]
    fn program_is_well_formed() {
        let p = program();
        assert_eq!(p.len() % 8, 0);
        let n = p.len() / 8;
        assert!(n < 4096);
        assert_eq!(n, 6 + 2 * DENIED.len() + 2 * UNAVAILABLE.len() + 5);
        for (i, c) in p.chunks(8).enumerate() {
            let target = i + 1 + usize::from(c[2]).max(usize::from(c[3]));
            assert!(target <= n, "instruction {i} jumps past the end");
        }
        assert_eq!(&p[p.len() - 4..], &SECCOMP_RET_ALLOW.to_ne_bytes());
    }

    /// Applies the filter in a child process and checks what it refuses.
    #[test]
    fn refuses_what_it_lists_and_allows_the_rest() {
        let prog = program();
        // SAFETY: fork in a test; the child only makes raw syscalls and exits.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            unsafe {
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                if install(&prog).is_err() {
                    libc::_exit(10);
                }
                let errno = || *libc::__errno_location();
                if libc::syscall(libc::SYS_unshare, libc::CLONE_NEWUSER) != -1 || errno() != 1 {
                    libc::_exit(11);
                }
                if libc::syscall(libc::SYS_ptrace, 0, 0, 0, 0) != -1 || errno() != 1 {
                    libc::_exit(12);
                }
                if libc::syscall(libc::SYS_clone3, 0, 0) != -1 || errno() != 38 {
                    libc::_exit(13);
                }
                if libc::getpid() <= 0 {
                    libc::_exit(14);
                }
                // A plain fork still works.
                let c = libc::fork();
                if c == 0 {
                    libc::_exit(0);
                }
                if c < 0 {
                    libc::_exit(15);
                }
                libc::_exit(0);
            }
        }
        let mut st = 0;
        unsafe { libc::waitpid(pid, &raw mut st, 0) };
        assert!(libc::WIFEXITED(st));
        assert_eq!(
            libc::WEXITSTATUS(st),
            0,
            "failed check {}",
            libc::WEXITSTATUS(st)
        );
    }
}
