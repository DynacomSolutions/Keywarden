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

    #[test]
    fn filter_includes_io_uring_blocks_and_x32_guard() {
        let prog = build_af_unix_only_filter().expect("build seccomp filter");
        assert!(!prog.is_empty());

        // Verify all three io_uring syscall numbers are referenced in the compiled BPF program.
        for nr in [
            SYS_IO_URING_SETUP as u32,
            SYS_IO_URING_ENTER as u32,
            SYS_IO_URING_REGISTER as u32,
        ] {
            assert!(
                prog.iter().any(|insn| insn.k == nr),
                "expected BPF program to match io_uring syscall {nr}"
            );
        }

        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(prog[0].code, BPF_LD_W_ABS);
            assert_eq!(prog[0].k, 0);
            assert_eq!(prog[1].code, BPF_JMP_JSET_K);
            assert_eq!(prog[1].jt, 0);
            assert_eq!(prog[1].jf, 1);
            assert_eq!(prog[1].k, X32_SYSCALL_BIT);
            assert_eq!(prog[2].code, BPF_RET_K);
            assert_eq!(prog[2].k, SECCOMP_RET_ERRNO_EPERM);
        }
    }
}
