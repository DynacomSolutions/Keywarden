//! Peer-to-pod identity mapping on Unix domain sockets (ADR 0001 Section 5).
//!
//! On Linux, reads peer credentials (`SO_PEERCRED`), obtains a `pidfd` before
//! reading `/proc/<pid>/cgroup`, and verifies that the `pidfd` is still alive
//! and matches the socket peer after reading the cgroup file to eliminate
//! PID-reuse TOCTOU races.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::net::UnixStream;

use crate::error::BrokerError;

/// Raw Unix domain socket peer credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

/// Verified thread lineage for a caller pod.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadLineage {
    pub thread_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_thread_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestor_thread_ids: Vec<String>,
}

impl ThreadLineage {
    /// Returns `true` when `ancestor_id` matches this thread, its parent, its root,
    /// or any entry in `ancestor_thread_ids`.
    #[must_use]
    pub fn matches_ancestor(&self, ancestor_id: &str) -> bool {
        self.thread_id == ancestor_id
            || self.parent_thread_id.as_deref() == Some(ancestor_id)
            || self.root_thread_id.as_deref() == Some(ancestor_id)
            || self.ancestor_thread_ids.iter().any(|id| id == ancestor_id)
    }

    /// Collects all unique verified ancestor thread IDs (parent, root, and explicit ancestors).
    #[must_use]
    pub fn all_ancestors(&self) -> Vec<String> {
        let mut out = Vec::new();
        for candidate in self
            .parent_thread_id
            .iter()
            .chain(self.root_thread_id.iter())
            .chain(self.ancestor_thread_ids.iter())
        {
            if !candidate.is_empty() && !out.iter().any(|existing: &String| existing == candidate) {
                out.push(candidate.clone());
            }
        }
        out
    }
}

/// Verified caller identity mapped from a Unix socket peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub pod_uid: String,
    pub namespace: Option<String>,
    pub pod_name: Option<String>,
    pub lineage: Option<ThreadLineage>,
}

/// Asynchronous resolver that fetches and verifies a caller pod's [`ThreadLineage`].
#[async_trait]
pub trait ThreadLineageResolver: Send + Sync + fmt::Debug {
    /// Resolves the verified thread lineage for `peer`, or `Ok(None)` when absent.
    async fn resolve_lineage(
        &self,
        peer: &PeerIdentity,
    ) -> Result<Option<ThreadLineage>, BrokerError>;
}

/// No-op [`ThreadLineageResolver`] that always reports no verified lineage.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopThreadLineageResolver;

#[async_trait]
impl ThreadLineageResolver for NoopThreadLineageResolver {
    async fn resolve_lineage(
        &self,
        _peer: &PeerIdentity,
    ) -> Result<Option<ThreadLineage>, BrokerError> {
        Ok(None)
    }
}

/// Deterministic in-memory [`ThreadLineageResolver`] keyed by `pod_uid` for tests.
#[derive(Debug, Default, Clone)]
pub struct StaticThreadLineageResolver {
    by_pod: BTreeMap<String, ThreadLineage>,
}

impl StaticThreadLineageResolver {
    /// Creates an empty static thread lineage resolver.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a verified [`ThreadLineage`] for `pod_uid`.
    #[must_use]
    pub fn with_pod(mut self, pod_uid: impl Into<String>, lineage: ThreadLineage) -> Self {
        self.by_pod.insert(pod_uid.into(), lineage);
        self
    }

    /// Inserts or replaces a verified [`ThreadLineage`] for `pod_uid`.
    pub fn insert(&mut self, pod_uid: impl Into<String>, lineage: ThreadLineage) {
        self.by_pod.insert(pod_uid.into(), lineage);
    }

    /// Wraps this resolver in an [`Arc`].
    #[must_use]
    pub fn into_arc(self) -> Arc<dyn ThreadLineageResolver> {
        Arc::new(self)
    }
}

#[async_trait]
impl ThreadLineageResolver for StaticThreadLineageResolver {
    async fn resolve_lineage(
        &self,
        peer: &PeerIdentity,
    ) -> Result<Option<ThreadLineage>, BrokerError> {
        Ok(self.by_pod.get(&peer.pod_uid).cloned())
    }
}

/// Verified claims from an optional projected Kubernetes service-account token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAccountClaims {
    pub pod_uid: String,
    pub namespace: String,
    pub pod_name: Option<String>,
}

/// Secondary verification hook for projected Kubernetes service-account tokens.
///
/// When configured on the broker, a caller's projected token must bind to the
/// same pod UID resolved from the peer cgroup.
pub trait ServiceAccountVerifier: Send + Sync + fmt::Debug {
    /// Verifies a raw projected service-account token and returns its bound pod claims.
    fn verify(&self, token: &str) -> Result<ServiceAccountClaims, BrokerError>;
}

/// Pluggable resolver mapping a connected Unix stream to a [`PeerIdentity`].
pub trait PeerIdentityResolver: Send + Sync + fmt::Debug {
    /// Resolves the pod identity of the connected peer.
    fn resolve(&self, stream: &UnixStream) -> Result<PeerIdentity, BrokerError>;
}

/// Reads `SO_PEERCRED` from a Tokio Unix stream.
pub fn peer_credentials(stream: &UnixStream) -> Result<PeerCredentials, BrokerError> {
    let cred = stream
        .peer_cred()
        .map_err(|e| BrokerError::UnauthorizedPeer(format!("SO_PEERCRED failed: {e}")))?;
    let pid = cred
        .pid()
        .and_then(|p| u32::try_from(p).ok())
        .ok_or_else(|| BrokerError::UnauthorizedPeer("missing peer PID".to_owned()))?;
    if pid == 0 {
        return Err(BrokerError::UnauthorizedPeer(
            "peer PID 0 is not a valid process (peer in another PID namespace)".to_owned(),
        ));
    }
    Ok(PeerCredentials {
        pid,
        uid: cred.uid(),
        gid: cred.gid(),
    })
}

/// Linux peer-to-pod resolver using `SO_PEERCRED`, `pidfd` and cgroup v2 parsing.
#[derive(Debug, Default, Clone)]
pub struct LinuxPeerIdentityResolver {
    proc_root: String,
}

impl LinuxPeerIdentityResolver {
    /// Creates a resolver reading from `/proc`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            proc_root: "/proc".to_owned(),
        }
    }

    /// Creates a resolver with a custom procfs root (useful in tests).
    #[must_use]
    pub fn with_proc_root(proc_root: impl Into<String>) -> Self {
        Self {
            proc_root: proc_root.into(),
        }
    }
}

impl PeerIdentityResolver for LinuxPeerIdentityResolver {
    fn resolve(&self, stream: &UnixStream) -> Result<PeerIdentity, BrokerError> {
        let cred_before = peer_credentials(stream)?;
        resolve_with_pidfd_guard(stream, cred_before, |pid| {
            fs::read_to_string(format!("{}/{pid}/cgroup", self.proc_root))
        })
    }
}

/// Core PID-reuse TOCTOU guard.
///
/// Takes the kernel-provided `SO_PEERPIDFD` of the socket peer, confirms that
/// it names the same PID as `SO_PEERCRED`, reads the cgroup and then confirms
/// that the pidfd has not signalled exit. The guard fails closed: a kernel
/// without `SO_PEERPIDFD` (Linux 6.5 or later is required) rejects every
/// connection, because a PID-based fallback cannot exclude PID reuse.
#[cfg(target_os = "linux")]
fn resolve_with_pidfd_guard<R>(
    stream: &UnixStream,
    cred_before: PeerCredentials,
    read_cgroup: R,
) -> Result<PeerIdentity, BrokerError>
where
    R: FnOnce(u32) -> std::io::Result<String>,
{
    use nix::sys::socket::{getsockopt, sockopt::PeerPidfd};
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    use std::os::fd::{AsRawFd, OwnedFd};

    if cred_before.pid == 0 {
        return Err(BrokerError::UnauthorizedPeer(
            "peer PID 0 is not a valid process".to_owned(),
        ));
    }

    let pidfd: OwnedFd = match getsockopt(stream, PeerPidfd) {
        Ok(fd) => {
            // The pidfd is bound to the socket peer by the kernel. Its PID must
            // match SO_PEERCRED, otherwise the credentials are inconsistent.
            let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))
                .map_err(|e| {
                    BrokerError::UnauthorizedPeer(format!("read pidfd fdinfo failed: {e}"))
                })?;
            let fd_pid = parse_fdinfo_pid(&info).ok_or_else(|| {
                BrokerError::UnauthorizedPeer("peer process already exited".to_owned())
            })?;
            if fd_pid != cred_before.pid {
                return Err(BrokerError::UnauthorizedPeer(
                    "SO_PEERPIDFD does not match SO_PEERCRED".to_owned(),
                ));
            }
            fd
        }
        Err(e) => return Err(peer_pidfd_error(e)),
    };

    // Read /proc/<pid>/cgroup while holding the pidfd.
    let cgroup_contents = read_cgroup(cred_before.pid).map_err(|e| {
        BrokerError::UnauthorizedPeer(format!(
            "failed to read cgroup for pid {}: {e}",
            cred_before.pid
        ))
    })?;

    // Confirm the pidfd is still alive AFTER reading cgroup.
    let mut fds = [PollFd::new(
        &pidfd,
        PollFlags::IN | PollFlags::HUP | PollFlags::ERR,
    )];
    let zero = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let ready = poll(&mut fds, Some(&zero))
        .map_err(|e| BrokerError::UnauthorizedPeer(format!("pidfd poll failed: {e}")))?;
    if ready > 0
        && fds[0]
            .revents()
            .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
    {
        return Err(BrokerError::UnauthorizedPeer(
            "peer process exited during cgroup resolution (possible PID reuse)".to_owned(),
        ));
    }

    let pod_uid = parse_pod_uid_from_cgroup(&cgroup_contents).ok_or_else(|| {
        BrokerError::UnauthorizedPeer("could not extract Kubernetes pod UID from cgroup".to_owned())
    })?;

    Ok(PeerIdentity {
        pid: cred_before.pid,
        uid: cred_before.uid,
        gid: cred_before.gid,
        pod_uid,
        namespace: None,
        pod_name: None,
        lineage: None,
    })
}

/// Maps a failed `SO_PEERPIDFD` lookup to a fail-closed rejection.
#[cfg(target_os = "linux")]
fn peer_pidfd_error(errno: nix::errno::Errno) -> BrokerError {
    if errno == nix::errno::Errno::ENOPROTOOPT {
        return BrokerError::UnauthorizedPeer(
            "SO_PEERPIDFD is unavailable (Linux 6.5 or later is required); \
             refusing the PID-reuse fallback"
                .to_owned(),
        );
    }
    BrokerError::UnauthorizedPeer(format!("SO_PEERPIDFD failed: {errno}"))
}

/// Extracts the `Pid:` value from `/proc/self/fdinfo/<pidfd>` content.
///
/// Returns `None` when the process has exited (`Pid: -1`) or the line is absent.
#[must_use]
pub fn parse_fdinfo_pid(fdinfo: &str) -> Option<u32> {
    for line in fdinfo.lines() {
        if let Some(rest) = line.strip_prefix("Pid:") {
            let pid = rest.trim().parse::<i64>().ok()?;
            return u32::try_from(pid).ok().filter(|p| *p > 0);
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn resolve_with_pidfd_guard<R>(
    _stream: &UnixStream,
    _cred_before: PeerCredentials,
    _read_cgroup: R,
) -> Result<PeerIdentity, BrokerError>
where
    R: FnOnce(u32) -> std::io::Result<String>,
{
    Err(BrokerError::UnauthorizedPeer(
        "Linux cgroup peer identity resolution is only supported on Linux".to_owned(),
    ))
}

/// Validates a pidfd-guarded resolution sequence against an arbitrary
/// `pid_alive` oracle for deterministic unit testing of PID reuse races.
pub fn resolve_with_guard_for_test<R, A>(
    cred_before: PeerCredentials,
    cred_after: PeerCredentials,
    read_cgroup: R,
    pid_alive_after: A,
) -> Result<PeerIdentity, BrokerError>
where
    R: FnOnce(u32) -> std::io::Result<String>,
    A: FnOnce() -> bool,
{
    if cred_before != cred_after {
        return Err(BrokerError::UnauthorizedPeer(
            "peer credentials changed during resolution".to_owned(),
        ));
    }
    let contents = read_cgroup(cred_before.pid)
        .map_err(|e| BrokerError::UnauthorizedPeer(format!("cgroup read failed: {e}")))?;
    if !pid_alive_after() {
        return Err(BrokerError::UnauthorizedPeer(
            "peer process exited during cgroup resolution (possible PID reuse)".to_owned(),
        ));
    }
    let pod_uid = parse_pod_uid_from_cgroup(&contents).ok_or_else(|| {
        BrokerError::UnauthorizedPeer("could not extract Kubernetes pod UID from cgroup".to_owned())
    })?;
    Ok(PeerIdentity {
        pid: cred_before.pid,
        uid: cred_before.uid,
        gid: cred_before.gid,
        pod_uid,
        namespace: None,
        pod_name: None,
        lineage: None,
    })
}

/// Parses a Kubernetes pod UID from `/proc/<pid>/cgroup` content.
///
/// Only the cgroup v2 line (`0::/...`) is inspected. The path must be anchored
/// under `/kubepods.slice/` (systemd driver, UUID with underscores) or
/// `/kubepods/` (cgroupfs driver, UUID with hyphens). Any other path, such as
/// `/user.slice/...kubepods-pod<uid>.slice`, is rejected.
#[must_use]
pub fn parse_pod_uid_from_cgroup(cgroup_contents: &str) -> Option<String> {
    for line in cgroup_contents.lines() {
        let Some(path) = line.trim().strip_prefix("0::") else {
            continue;
        };
        if let Some(uid) = extract_pod_uid_from_path(path) {
            return Some(uid);
        }
    }
    None
}

fn extract_pod_uid_from_path(path: &str) -> Option<String> {
    if let Some(rest) = path.strip_prefix("/kubepods.slice/") {
        let mut segs = rest.split('/');
        let first = segs.next()?;
        // Guaranteed pods: kubepods-pod<uid>.slice directly under kubepods.slice.
        if let Some(uid) = systemd_pod_segment(first, "kubepods-pod") {
            return Some(uid);
        }
        let class = match first {
            "kubepods-burstable.slice" => "kubepods-burstable-pod",
            "kubepods-besteffort.slice" => "kubepods-besteffort-pod",
            _ => return None,
        };
        return systemd_pod_segment(segs.next()?, class);
    }
    if let Some(rest) = path.strip_prefix("/kubepods/") {
        let mut segs = rest.split('/');
        let first = segs.next()?;
        let candidate = if first == "burstable" || first == "besteffort" {
            segs.next()?
        } else {
            first
        };
        let raw = candidate.strip_prefix("pod")?;
        if raw.contains('_') {
            return None;
        }
        return normalise_pod_uid(raw);
    }
    None
}

fn systemd_pod_segment(segment: &str, prefix: &str) -> Option<String> {
    let raw = segment.strip_prefix(prefix)?.strip_suffix(".slice")?;
    // systemd encodes UUID hyphens as underscores; reject any hyphen (mixed form).
    if raw.contains('-') {
        return None;
    }
    normalise_pod_uid(raw)
}

fn normalise_pod_uid(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    let normalised = raw.replace('_', "-").to_ascii_lowercase();
    // Standard Kubernetes pod UIDs are RFC 4122 UUIDs (36 chars: 8-4-4-4-12).
    if is_uuid_format(&normalised) {
        return Some(normalised);
    }
    None
}

fn is_uuid_format(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        let is_dash_pos = matches!(i, 8 | 13 | 18 | 23);
        if is_dash_pos {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Static peer identity resolver for unit and integration tests.
#[derive(Debug, Clone)]
pub struct StaticPeerIdentityResolver {
    pod_uid: String,
    namespace: Option<String>,
    pod_name: Option<String>,
    lineage: Option<ThreadLineage>,
}

impl StaticPeerIdentityResolver {
    /// Creates a static resolver returning `pod_uid` for every connection.
    #[must_use]
    pub fn new(pod_uid: impl Into<String>) -> Self {
        Self {
            pod_uid: pod_uid.into(),
            namespace: None,
            pod_name: None,
            lineage: None,
        }
    }

    /// Sets optional namespace and pod name metadata.
    #[must_use]
    pub fn with_metadata(
        mut self,
        namespace: impl Into<String>,
        pod_name: impl Into<String>,
    ) -> Self {
        self.namespace = Some(namespace.into());
        self.pod_name = Some(pod_name.into());
        self
    }

    /// Sets optional verified thread lineage metadata.
    #[must_use]
    pub fn with_lineage(mut self, lineage: ThreadLineage) -> Self {
        self.lineage = Some(lineage);
        self
    }

    /// Wraps this resolver in an [`Arc`].
    #[must_use]
    pub fn into_arc(self) -> Arc<dyn PeerIdentityResolver> {
        Arc::new(self)
    }
}

impl PeerIdentityResolver for StaticPeerIdentityResolver {
    fn resolve(&self, stream: &UnixStream) -> Result<PeerIdentity, BrokerError> {
        let cred = peer_credentials(stream)?;
        Ok(PeerIdentity {
            pid: cred.pid,
            uid: cred.uid,
            gid: cred.gid,
            pod_uid: self.pod_uid.clone(),
            namespace: self.namespace.clone(),
            pod_name: self.pod_name.clone(),
            lineage: self.lineage.clone(),
        })
    }
}

/// Verifies an optional projected service-account token against a resolved [`PeerIdentity`].
pub fn verify_secondary_sa_token(
    verifier: Option<&dyn ServiceAccountVerifier>,
    sa_token: Option<&str>,
    peer: &mut PeerIdentity,
) -> Result<(), BrokerError> {
    let Some(verifier) = verifier else {
        return Ok(());
    };
    let token = sa_token.ok_or_else(|| {
        BrokerError::UnauthorizedPeer(
            "projected service-account token required by broker configuration".to_owned(),
        )
    })?;
    let claims = verifier.verify(token)?;
    if claims.pod_uid != peer.pod_uid {
        return Err(BrokerError::UnauthorizedPeer(format!(
            "service-account token pod UID '{}' does not match peer cgroup pod UID '{}'",
            claims.pod_uid, peer.pod_uid
        )));
    }
    peer.namespace = Some(claims.namespace);
    if claims.pod_name.is_some() {
        peer.pod_name = claims.pod_name;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_systemd_cgroup_v2_pod_uid() {
        let cgroup = "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345678_90ab_cdef_1234_567890abcdef.slice/cri-containerd-deadbeef.scope\n";
        assert_eq!(
            parse_pod_uid_from_cgroup(cgroup).as_deref(),
            Some("12345678-90ab-cdef-1234-567890abcdef")
        );
    }

    #[test]
    fn parses_cgroupfs_pod_uid() {
        let cgroup =
            "0::/kubepods/besteffort/podabcdef01-2345-6789-abcd-ef0123456789/container123\n";
        assert_eq!(
            parse_pod_uid_from_cgroup(cgroup).as_deref(),
            Some("abcdef01-2345-6789-abcd-ef0123456789")
        );
    }

    #[test]
    fn parses_guaranteed_systemd_slice_pod_uid() {
        let cgroup =
            "0::/kubepods.slice/kubepods-podaaaaaaaa_bbbb_cccc_dddd_eeeeeeeeeeee.slice/crio-123.scope\n";
        assert_eq!(
            parse_pod_uid_from_cgroup(cgroup).as_deref(),
            Some("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        );
    }

    #[test]
    fn rejects_non_pod_cgroup() {
        let cgroup = "0::/user.slice/user-1000.slice/session-1.scope\n";
        assert_eq!(parse_pod_uid_from_cgroup(cgroup), None);
    }

    #[test]
    fn rejects_pid_reuse_when_process_exits_during_read() {
        let cred = PeerCredentials {
            pid: 4242,
            uid: 1000,
            gid: 1000,
        };
        let err = resolve_with_guard_for_test(
            cred,
            cred,
            |_| {
                Ok(
                    "0::/kubepods/burstable/pod12345678-90ab-cdef-1234-567890abcdef/ctr\n"
                        .to_owned(),
                )
            },
            || false,
        )
        .expect_err("exited pidfd must fail");
        assert_eq!(err.code(), "unauthorized_peer");
        assert!(err.to_string().contains("PID reuse"));
    }

    #[test]
    fn rejects_credential_change_during_guard() {
        let c1 = PeerCredentials {
            pid: 100,
            uid: 1000,
            gid: 1000,
        };
        let c2 = PeerCredentials {
            pid: 101,
            uid: 1000,
            gid: 1000,
        };
        let err = resolve_with_guard_for_test(c1, c2, |_| Ok(String::new()), || true)
            .expect_err("changed credentials must fail");
        assert_eq!(err.code(), "unauthorized_peer");
    }

    #[test]
    fn accepts_live_pid_with_valid_pod_cgroup() {
        let cred = PeerCredentials {
            pid: 4242,
            uid: 1000,
            gid: 1000,
        };
        let id = resolve_with_guard_for_test(
            cred,
            cred,
            |_| {
                Ok(
                    "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod12345678_90ab_cdef_1234_567890abcdef.slice/cri-containerd-abc.scope\n"
                        .to_owned(),
                )
            },
            || true,
        )
        .expect("valid live peer succeeds");
        assert_eq!(id.pod_uid, "12345678-90ab-cdef-1234-567890abcdef");
        assert_eq!(id.pid, 4242);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn missing_peer_pidfd_support_fails_closed() {
        let err = peer_pidfd_error(nix::errno::Errno::ENOPROTOOPT);
        assert_eq!(err.code(), "unauthorized_peer");
        assert!(err.to_string().contains("refusing"));
        let other = peer_pidfd_error(nix::errno::Errno::EBADF);
        assert_eq!(other.code(), "unauthorized_peer");
    }

    #[test]
    fn parses_pidfd_fdinfo_pid() {
        assert_eq!(
            parse_fdinfo_pid("pos:\t0\nflags:\t02000002\nPid:\t4242\nNSpid:\t4242\n"),
            Some(4242)
        );
        assert_eq!(parse_fdinfo_pid("pos:\t0\nPid:\t-1\n"), None);
        assert_eq!(parse_fdinfo_pid("Pid:\t0\n"), None);
        assert_eq!(parse_fdinfo_pid("pos:\t0\n"), None);
    }
}
