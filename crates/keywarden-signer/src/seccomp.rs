//! Linux seccomp `AF_UNIX`-only network lockdown helper.

use crate::error::SignerError;

#[cfg(target_os = "linux")]
const SYS_IO_URING_SETUP: i64 = 425;
#[cfg(target_os = "linux")]
const SYS_IO_URING_ENTER: i64 = 426;
#[cfg(target_os = "linux")]
const SYS_IO_URING_REGISTER: i64 = 427;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const BPF_LD_W_ABS: u16 = 0x20;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const BPF_JMP_JSET_K: u16 = 0x45;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const BPF_RET_K: u16 = 0x06;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Builds the Linux seccomp BPF program that blocks:
/// - `socket` and `socketpair` for any address family other than `AF_UNIX`,
/// - `io_uring_setup`, `io_uring_enter`, and `io_uring_register`,
/// - all x32 ABI syscalls on `x86_64` (bit 30 set in `seccomp_data.nr`).
#[cfg(target_os = "linux")]
pub(crate) fn build_af_unix_only_filter() -> Result<seccompiler::BpfProgram, SignerError> {
    use std::collections::BTreeMap;

    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule, TargetArch,
    };

    #[cfg(target_arch = "x86_64")]
    const CFG: (i64, i64, TargetArch) = (41, 53, TargetArch::x86_64);
    #[cfg(target_arch = "aarch64")]
    const CFG: (i64, i64, TargetArch) = (198, 199, TargetArch::aarch64);

    fn se(e: impl std::fmt::Display) -> SignerError {
        SignerError::Seccomp(e.to_string())
    }
    let non_af_unix_rule = || {
        let cond =
            SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, 1).map_err(se)?;
        SeccompRule::new(vec![cond]).map_err(se)
    };
    let rules = BTreeMap::from([
        (CFG.0, vec![non_af_unix_rule()?]),
        (CFG.1, vec![non_af_unix_rule()?]),
        // Unconditionally deny io_uring syscalls so a compromised signer cannot bypass
        // socket syscall filtering via async ring submissions.
        (SYS_IO_URING_SETUP, vec![]),
        (SYS_IO_URING_ENTER, vec![]),
        (SYS_IO_URING_REGISTER, vec![]),
    ]);
    let filter = SeccompFilter::new(rules, SeccompAction::Allow, SeccompAction::Errno(1), CFG.2)
        .map_err(se)?;
    let prog: BpfProgram = filter.try_into().map_err(se)?;

    #[cfg(target_arch = "x86_64")]
    let prog = {
        use seccompiler::sock_filter;

        // x32 ABI syscalls share AUDIT_ARCH_X86_64 with bit 30 (__X32_SYSCALL_BIT) set in
        // seccomp_data.nr; reject them before native syscall-number matching.
        let mut hardened = Vec::with_capacity(prog.len() + 3);
        hardened.push(sock_filter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        });
        hardened.push(sock_filter {
            code: BPF_JMP_JSET_K,
            jt: 0,
            jf: 1,
            k: X32_SYSCALL_BIT,
        });
        hardened.push(sock_filter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO_EPERM,
        });
        hardened.extend(prog);
        hardened
    };

    Ok(prog)
}

/// Blocks `socket` and `socketpair` for any address family other than `AF_UNIX`,
/// unconditionally blocks `io_uring_*`, and rejects x32 ABI syscalls on `x86_64`.
#[cfg(target_os = "linux")]
pub fn apply_af_unix_only_filter() -> Result<(), SignerError> {
    let prog = build_af_unix_only_filter()?;
    seccompiler::apply_filter_all_threads(&prog).map_err(|e| SignerError::Seccomp(e.to_string()))
}

#[cfg(not(target_os = "linux"))]
pub fn apply_af_unix_only_filter() -> Result<(), SignerError> {
    Err(SignerError::Seccomp("Linux only".into()))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO_1: u32 = 0x0005_0001;

    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH_NATIVE: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH_NATIVE: u32 = 0xc000_00b7;

    /// Minimal safe cBPF evaluator for the subset of instructions emitted by `seccompiler`
    /// and our x32 ABI guard.
    fn eval_seccomp_bpf(
        prog: &[seccompiler::sock_filter],
        nr: u32,
        arch: u32,
        args: [u64; 6],
    ) -> u32 {
        let load_word = |offset: u32| -> u32 {
            match offset {
                0 => nr,
                4 => arch,
                8 | 12 => 0, // instruction_pointer
                o if (16..64).contains(&o) && o % 4 == 0 => {
                    let idx = ((o - 16) / 8) as usize;
                    if (o - 16) % 8 == 0 {
                        args[idx] as u32
                    } else {
                        (args[idx] >> 32) as u32
                    }
                }
                other => panic!("unexpected seccomp_data load offset {other}"),
            }
        };

        let mut acc: u32 = 0;
        let mut pc: usize = 0;
        while pc < prog.len() {
            let insn = &prog[pc];
            pc += 1;
            match insn.code {
                0x20 => acc = load_word(insn.k), // BPF_LD | BPF_W | BPF_ABS
                0x05 => pc += insn.k as usize,   // BPF_JMP | BPF_JA
                0x15 => pc += if acc == insn.k { insn.jt } else { insn.jf } as usize, // BPF_JEQ | BPF_K
                0x25 => pc += if acc > insn.k { insn.jt } else { insn.jf } as usize, // BPF_JGT | BPF_K
                0x35 => pc += if acc >= insn.k { insn.jt } else { insn.jf } as usize, // BPF_JGE | BPF_K
                0x45 => {
                    pc += if (acc & insn.k) != 0 {
                        insn.jt
                    } else {
                        insn.jf
                    } as usize
                } // BPF_JSET | BPF_K
                0x06 => return insn.k, // BPF_RET | BPF_K
                other => panic!("unsupported cBPF opcode {other:#x} at pc {}", pc - 1),
            }
        }
        panic!("BPF program terminated without BPF_RET");
    }

    #[test]
    fn filter_simulates_io_uring_x32_and_neighbouring_syscalls() {
        let prog = build_af_unix_only_filter().expect("build seccomp filter");
        assert!(!prog.is_empty());

        // io_uring_setup (425), io_uring_enter (426), io_uring_register (427) -> EPERM.
        for nr in [
            SYS_IO_URING_SETUP as u32,
            SYS_IO_URING_ENTER as u32,
            SYS_IO_URING_REGISTER as u32,
        ] {
            assert_eq!(
                eval_seccomp_bpf(&prog, nr, AUDIT_ARCH_NATIVE, [0; 6]),
                SECCOMP_RET_ERRNO_1,
                "io_uring syscall {nr} must return EPERM"
            );
        }

        // Neighbouring syscalls (424, 428) remain allowed.
        for nr in [424u32, 428u32] {
            assert_eq!(
                eval_seccomp_bpf(&prog, nr, AUDIT_ARCH_NATIVE, [0; 6]),
                SECCOMP_RET_ALLOW,
                "neighbouring syscall {nr} must be allowed"
            );
        }

        // socket(AF_UNIX) allowed; socket(AF_INET) blocked.
        #[cfg(target_arch = "x86_64")]
        let sys_socket = 41u32;
        #[cfg(target_arch = "aarch64")]
        let sys_socket = 198u32;
        assert_eq!(
            eval_seccomp_bpf(&prog, sys_socket, AUDIT_ARCH_NATIVE, [1, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_seccomp_bpf(&prog, sys_socket, AUDIT_ARCH_NATIVE, [2, 0, 0, 0, 0, 0]),
            SECCOMP_RET_ERRNO_1
        );

        // x32 ABI syscalls on x86_64 must return EPERM.
        #[cfg(target_arch = "x86_64")]
        for x32_nr in [
            X32_SYSCALL_BIT | 41,
            X32_SYSCALL_BIT | 39,
            X32_SYSCALL_BIT | 424,
        ] {
            assert_eq!(
                eval_seccomp_bpf(&prog, x32_nr, AUDIT_ARCH_NATIVE, [1, 0, 0, 0, 0, 0]),
                SECCOMP_RET_ERRNO_1,
                "x32 syscall {x32_nr:#x} must return EPERM"
            );
        }
    }
}
