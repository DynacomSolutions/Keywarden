//! Linux seccomp `AF_UNIX`-only network lockdown helper.

use crate::error::SignerError;

/// Blocks `socket` and `socketpair` for any address family other than `AF_UNIX`.
#[cfg(target_os = "linux")]
pub fn apply_af_unix_only_filter() -> Result<(), SignerError> {
    use std::collections::BTreeMap;

    use seccompiler::{
        apply_filter_all_threads, BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp,
        SeccompCondition, SeccompFilter, SeccompRule, TargetArch,
    };

    #[cfg(target_arch = "x86_64")]
    const CFG: (i64, i64, TargetArch) = (41, 53, TargetArch::x86_64);
    #[cfg(target_arch = "aarch64")]
    const CFG: (i64, i64, TargetArch) = (198, 199, TargetArch::aarch64);

    fn se(e: impl std::fmt::Display) -> SignerError {
        SignerError::Seccomp(e.to_string())
    }
    let rule = || {
        let cond =
            SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, 1).map_err(se)?;
        SeccompRule::new(vec![cond]).map_err(se)
    };
    let rules = BTreeMap::from([(CFG.0, vec![rule()?]), (CFG.1, vec![rule()?])]);
    let filter = SeccompFilter::new(rules, SeccompAction::Allow, SeccompAction::Errno(1), CFG.2)
        .map_err(se)?;
    let prog: BpfProgram = filter.try_into().map_err(se)?;
    apply_filter_all_threads(&prog).map_err(se)
}

#[cfg(not(target_os = "linux"))]
pub fn apply_af_unix_only_filter() -> Result<(), SignerError> {
    Err(SignerError::Seccomp("Linux only".into()))
}
