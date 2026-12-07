//! The system-call filter every sandboxed command runs under (x86_64).
//!
//! Merges what Codex (`codex-rs/linux-sandbox/src/seccomp.rs`) and Anthropic
//! sandbox-runtime (`vendor/seccomp-src/seccomp-unix-block.c`) block, plus a
//! ban on creating any socket: Landlock before ABI 10 cannot stop UDP and
//! before ABI 9 cannot stop connecting to a Unix socket by path (a local
//! database socket, for example).

use std::io;

const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const X32_SYSCALL_BIT: u32 = 0x4000_0000;
const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
const fn offset_arg(i: u32) -> u32 {
    16 + 8 * i
}

const RET_KILL_PROCESS: u32 = 0x8000_0000;
const RET_ERRNO: u32 = 0x0005_0000;
const RET_ALLOW: u32 = 0x7fff_0000;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JEQ_K: u16 = 0x15;
const BPF_JGE_K: u16 = 0x35;
const BPF_JSET_K: u16 = 0x45;
const BPF_RET_K: u16 = 0x06;

const AF_UNIX: u32 = 1;
const CLONE_NEWUSER: u32 = 0x1000_0000;
const TIOCSTI: u32 = 0x5412;
const TIOCLINUX: u32 = 0x541C;

const NR_IOCTL: u32 = 16;
const NR_SOCKET: u32 = 41;
const NR_SOCKETPAIR: u32 = 53;
const NR_CLONE: u32 = 56;

/// (syscall number, errno). clone3 answers ENOSYS so libc falls back to clone,
/// whose flags the filter can read.
const BLOCKED: &[(u32, u32)] = &[
    (NR_SOCKET, libc::EPERM as u32),
    (101, libc::EPERM as u32), // ptrace
    (310, libc::EPERM as u32), // process_vm_readv
    (311, libc::EPERM as u32), // process_vm_writev
    (321, libc::EPERM as u32), // bpf
    (298, libc::EPERM as u32), // perf_event_open
    (323, libc::EPERM as u32), // userfaultfd
    (248, libc::EPERM as u32), // add_key
    (249, libc::EPERM as u32), // request_key
    (250, libc::EPERM as u32), // keyctl
    (425, libc::EPERM as u32), // io_uring_setup
    (426, libc::EPERM as u32), // io_uring_enter
    (427, libc::EPERM as u32), // io_uring_register
    (272, libc::EPERM as u32), // unshare
    (308, libc::EPERM as u32), // setns
    (165, libc::EPERM as u32), // mount
    (166, libc::EPERM as u32), // umount2
    (155, libc::EPERM as u32), // pivot_root
    (161, libc::EPERM as u32), // chroot
    (428, libc::EPERM as u32), // open_tree
    (429, libc::EPERM as u32), // move_mount
    (430, libc::EPERM as u32), // fsopen
    (431, libc::EPERM as u32), // fsconfig
    (432, libc::EPERM as u32), // fsmount
    (433, libc::EPERM as u32), // fspick
    (442, libc::EPERM as u32), // mount_setattr
    (246, libc::EPERM as u32), // kexec_load
    (175, libc::EPERM as u32), // init_module
    (313, libc::EPERM as u32), // finit_module
    (176, libc::EPERM as u32), // delete_module
    (169, libc::EPERM as u32), // reboot
    (167, libc::EPERM as u32), // swapon
    (168, libc::EPERM as u32), // swapoff
    (163, libc::EPERM as u32), // acct
    (435, libc::ENOSYS as u32), // clone3
];

fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt: 0, jf: 0, k }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

pub fn program() -> Vec<libc::sock_filter> {
    let mut p = vec![
        stmt(BPF_LD_W_ABS, OFFSET_ARCH),
        jump(BPF_JEQ_K, AUDIT_ARCH_X86_64, 1, 0),
        stmt(BPF_RET_K, RET_KILL_PROCESS),
        stmt(BPF_LD_W_ABS, OFFSET_NR),
        jump(BPF_JGE_K, X32_SYSCALL_BIT, 0, 1),
        stmt(BPF_RET_K, RET_KILL_PROCESS),
    ];
    for &(nr, errno) in BLOCKED {
        p.push(jump(BPF_JEQ_K, nr, 0, 1));
        p.push(stmt(BPF_RET_K, RET_ERRNO | errno));
    }
    // socketpair: only AF_UNIX (a pipe between two processes of the sandbox).
    p.extend([
        stmt(BPF_LD_W_ABS, OFFSET_NR),
        jump(BPF_JEQ_K, NR_SOCKETPAIR, 0, 4),
        stmt(BPF_LD_W_ABS, offset_arg(0)),
        jump(BPF_JEQ_K, AF_UNIX, 1, 0),
        stmt(BPF_RET_K, RET_ERRNO | libc::EPERM as u32),
        stmt(BPF_RET_K, RET_ALLOW),
    ]);
    // ioctl: no injecting input into a terminal.
    p.extend([
        stmt(BPF_LD_W_ABS, OFFSET_NR),
        jump(BPF_JEQ_K, NR_IOCTL, 0, 5),
        stmt(BPF_LD_W_ABS, offset_arg(1)),
        jump(BPF_JEQ_K, TIOCSTI, 2, 0),
        jump(BPF_JEQ_K, TIOCLINUX, 1, 0),
        stmt(BPF_RET_K, RET_ALLOW),
        stmt(BPF_RET_K, RET_ERRNO | libc::EPERM as u32),
    ]);
    // clone: no new user namespace.
    p.extend([
        stmt(BPF_LD_W_ABS, OFFSET_NR),
        jump(BPF_JEQ_K, NR_CLONE, 0, 4),
        stmt(BPF_LD_W_ABS, offset_arg(0)),
        jump(BPF_JSET_K, CLONE_NEWUSER, 1, 0),
        stmt(BPF_RET_K, RET_ALLOW),
        stmt(BPF_RET_K, RET_ERRNO | libc::EPERM as u32),
    ]);
    p.push(stmt(BPF_RET_K, RET_ALLOW));
    p
}

/// Installs the filter on this thread; it is inherited across fork and exec.
/// no_new_privs must already be set.
pub fn install() -> io::Result<()> {
    let filter = program();
    let prog = libc::sock_fprog { len: filter.len() as u16, filter: filter.as_ptr() as *mut libc::sock_filter };
    let rc = unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &prog as *const libc::sock_fprog) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tiny interpreter for the subset of classic BPF the program uses, so
    /// the jump offsets are checked without loading the filter.
    fn run(prog: &[libc::sock_filter], arch: u32, nr: u32, args: [u32; 6]) -> u32 {
        let mut pc = 0usize;
        let mut acc = 0u32;
        loop {
            let ins = prog[pc];
            match ins.code {
                BPF_LD_W_ABS => {
                    acc = match ins.k {
                        OFFSET_NR => nr,
                        OFFSET_ARCH => arch,
                        k => args[((k - 16) / 8) as usize],
                    };
                    pc += 1;
                }
                BPF_JEQ_K | BPF_JGE_K | BPF_JSET_K => {
                    let taken = match ins.code {
                        BPF_JEQ_K => acc == ins.k,
                        BPF_JGE_K => acc >= ins.k,
                        _ => acc & ins.k != 0,
                    };
                    pc += 1 + if taken { ins.jt } else { ins.jf } as usize;
                }
                BPF_RET_K => return ins.k,
                other => panic!("unexpected opcode {other:#x}"),
            }
        }
    }

    const EPERM: u32 = RET_ERRNO | libc::EPERM as u32;

    #[test]
    fn decisions() {
        let p = program();
        let x86 = AUDIT_ARCH_X86_64;
        assert_eq!(run(&p, x86, 0, [0; 6]), RET_ALLOW, "read");
        assert_eq!(run(&p, x86, NR_SOCKET, [2, 2, 0, 0, 0, 0]), EPERM, "udp socket");
        assert_eq!(run(&p, x86, NR_SOCKET, [AF_UNIX, 1, 0, 0, 0, 0]), EPERM, "unix socket");
        assert_eq!(run(&p, x86, NR_SOCKETPAIR, [AF_UNIX, 1, 0, 0, 0, 0]), RET_ALLOW, "unix socketpair");
        assert_eq!(run(&p, x86, NR_SOCKETPAIR, [2, 1, 0, 0, 0, 0]), EPERM, "inet socketpair");
        assert_eq!(run(&p, x86, NR_IOCTL, [0, TIOCSTI, 0, 0, 0, 0]), EPERM, "TIOCSTI");
        assert_eq!(run(&p, x86, NR_IOCTL, [0, 0x5401, 0, 0, 0, 0]), RET_ALLOW, "TCGETS");
        assert_eq!(run(&p, x86, NR_CLONE, [CLONE_NEWUSER, 0, 0, 0, 0, 0]), EPERM, "clone newuser");
        assert_eq!(run(&p, x86, NR_CLONE, [0x11, 0, 0, 0, 0, 0]), RET_ALLOW, "plain fork");
        assert_eq!(run(&p, x86, 435, [0; 6]), RET_ERRNO | libc::ENOSYS as u32, "clone3");
        assert_eq!(run(&p, x86, 425, [0; 6]), EPERM, "io_uring_setup");
        assert_eq!(run(&p, x86, X32_SYSCALL_BIT | 1, [0; 6]), RET_KILL_PROCESS, "x32");
        assert_eq!(run(&p, 0x4000_0003, 0, [0; 6]), RET_KILL_PROCESS, "i386");
    }
}
