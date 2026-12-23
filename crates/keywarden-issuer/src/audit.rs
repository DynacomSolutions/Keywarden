//! Structured JSONL audit logging with a monotonic counter.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use keywarden_token::TokenKind;
use serde::{Deserialize, Serialize};

use crate::error::IssuerError;

/// Structured audit event emitted whenever a break-glass token is issued.
///
/// This record never contains secret keys or passphrases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// RFC 3339 UTC timestamp when the token was minted.
    pub timestamp: String,
    /// Monotonic counter incremented for each issued token.
    pub counter: u64,
    /// Signing key identifier (`kid`).
    pub kid: String,
    /// Issuer identifier (`iss`).
    pub iss: String,
    /// Single-use token nonce (`jti`).
    pub jti: String,
    /// Authorised access kind.
    pub kind: TokenKind,
    /// Target agent pod ID.
    pub pod: String,
    /// Target agent session ID.
    pub session: String,
    /// Owner who approved the grant.
    pub approver: String,
    /// Target audience (`keywarden:<deployment>`).
    pub aud: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CounterState {
    counter: u64,
}

/// Returns the quarantine file path for torn trailing lines of `audit_path`.
#[must_use]
pub fn quarantine_file_path(audit_path: &Path) -> PathBuf {
    let mut os = audit_path.as_os_str().to_os_string();
    os.push(".quarantine");
    PathBuf::from(os)
}

/// Returns the persisted counter sidecar path for `audit_path`.
#[must_use]
pub fn counter_file_path(audit_path: &Path) -> PathBuf {
    let mut os = audit_path.as_os_str().to_os_string();
    os.push(".counter");
    PathBuf::from(os)
}

/// Reads the next monotonic counter value from a JSONL audit log file.
///
/// Returns `1` when neither the audit log nor a counter sidecar exists.
/// Verifies every complete line in the log for valid JSON and strictly
/// increasing counters, ignores an incomplete trailing line without a
/// trailing newline, and never returns a counter less than or equal to
/// the persisted counter sidecar high-water mark.
pub fn next_counter(path: &Path) -> Result<u64, IssuerError> {
    let _lock = acquire_audit_lock(path)?;
    let sidecar_counter = read_sidecar_counter(path);
    match fs::symlink_metadata(path) {
        Ok(link_meta) => {
            let mut file = open_existing_audit_file(path, &link_meta, false)?;
            let raw = read_all_bytes(path, &mut file)?;
            let scan = scan_audit_bytes(&raw)?;
            let high_water = max_counter(scan.last_counter, sidecar_counter);
            increment_counter(high_water)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => increment_counter(sidecar_counter),
        Err(source) => Err(IssuerError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Atomically computes the next monotonic counter, builds an [`AuditEvent`],
/// appends it as a single JSON line, and syncs to disk under an exclusive lock.
///
/// If a prior crash left an incomplete trailing line without a trailing
/// newline, it is quarantined to `<audit_path>.quarantine` and truncated
/// before appending the new event.
pub fn append_next_event<F>(path: &Path, build_event: F) -> Result<AuditEvent, IssuerError>
where
    F: FnOnce(u64) -> AuditEvent,
{
    let _lock = acquire_audit_lock(path)?;
    let mut file = open_or_create_audit_file(path)?;

    let (counter, needs_leading_newline) = resolve_next_counter_and_recover(path, &mut file)?;
    let event = build_event(counter);

    write_and_sync_event(path, &mut file, &event, needs_leading_newline)?;
    if let Err(err) = persist_counter_state(path, event.counter) {
        eprintln!(
            "keywarden-issuer: warning: failed to persist audit counter sidecar for {}: {err}",
            path.display()
        );
    }
    Ok(event)
}

/// Appends one [`AuditEvent`] as a JSON line to `path` and flushes it to disk
/// under an exclusive lock.
pub fn append_event(path: &Path, event: &AuditEvent) -> Result<(), IssuerError> {
    let _lock = acquire_audit_lock(path)?;
    let mut file = open_or_create_audit_file(path)?;

    let (expected_min, needs_leading_newline) = resolve_next_counter_and_recover(path, &mut file)?;
    if event.counter < expected_min {
        return Err(IssuerError::AuditLog(format!(
            "non-monotonic audit counter {} (expected at least {expected_min})",
            event.counter
        )));
    }

    write_and_sync_event(path, &mut file, event, needs_leading_newline)?;
    if let Err(err) = persist_counter_state(path, event.counter) {
        eprintln!(
            "keywarden-issuer: warning: failed to persist audit counter sidecar for {}: {err}",
            path.display()
        );
    }
    Ok(())
}

fn resolve_next_counter_and_recover(
    path: &Path,
    file: &mut File,
) -> Result<(u64, bool), IssuerError> {
    let sidecar_counter = read_sidecar_counter(path);
    let raw = read_all_bytes(path, file)?;
    if raw.is_empty() {
        return Ok((increment_counter(sidecar_counter)?, false));
    }

    let scan = scan_audit_bytes(&raw)?;
    let mut needs_leading_newline = false;
    if let Some(torn_tail) = scan.torn_tail {
        quarantine_torn_tail(path, torn_tail)?;
        file.set_len(scan.valid_end_offset as u64)
            .map_err(|source| IssuerError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        file.sync_all().map_err(|source| IssuerError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if scan.valid_end_offset > 0 && raw[scan.valid_end_offset - 1] != b'\n' {
            needs_leading_newline = true;
        }
    } else if !raw.is_empty() && raw[raw.len() - 1] != b'\n' {
        needs_leading_newline = true;
    }

    let high_water = max_counter(scan.last_counter, sidecar_counter);
    Ok((increment_counter(high_water)?, needs_leading_newline))
}

fn write_and_sync_event(
    path: &Path,
    file: &mut File,
    event: &AuditEvent,
    needs_leading_newline: bool,
) -> Result<(), IssuerError> {
    let line = serde_json::to_string(event).map_err(|e| IssuerError::AuditLog(e.to_string()))?;
    let record = format!("{line}\n");
    file.seek(SeekFrom::End(0))
        .map_err(|source| IssuerError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if needs_leading_newline {
        file.write_all(b"\n").map_err(|source| IssuerError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    }
    file.write_all(record.as_bytes())
        .map_err(|source| IssuerError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    file.sync_all().map_err(|source| IssuerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

struct ScanOutcome<'a> {
    last_counter: Option<u64>,
    valid_end_offset: usize,
    torn_tail: Option<&'a [u8]>,
}

fn scan_audit_bytes(raw: &[u8]) -> Result<ScanOutcome<'_>, IssuerError> {
    // Collect non-empty line slices with their byte ranges and whether they
    // ended with a newline. Only an incomplete trailing line without a newline
    // is treated as a torn write; any complete newline-terminated corrupt line
    // is rejected.
    let mut lines: Vec<(usize, usize, bool, &[u8])> = Vec::new();
    let mut offset = 0usize;
    let mut line_no = 0usize;

    while offset < raw.len() {
        line_no += 1;
        let line_start = offset;
        let nl_rel = raw[offset..].iter().position(|&b| b == b'\n');
        let (line_end_excl_nl, next_offset, has_newline) = match nl_rel {
            Some(pos) => (offset + pos, offset + pos + 1, true),
            None => (raw.len(), raw.len(), false),
        };
        let mut slice = &raw[line_start..line_end_excl_nl];
        if slice.ends_with(b"\r") {
            slice = &slice[..slice.len() - 1];
        }
        if !slice.iter().all(|b| b.is_ascii_whitespace()) {
            lines.push((line_no, next_offset, has_newline, slice));
        }
        offset = next_offset;
    }

    let mut last_counter: Option<u64> = None;
    let mut valid_end_offset = 0usize;

    for (pos, &(line_num, next_offset, has_newline, slice)) in lines.iter().enumerate() {
        let is_torn_candidate = pos + 1 == lines.len() && !has_newline;
        let line_str = match std::str::from_utf8(slice) {
            Ok(s) => s,
            Err(e) => {
                if is_torn_candidate {
                    return Ok(ScanOutcome {
                        last_counter,
                        valid_end_offset,
                        torn_tail: Some(&raw[valid_end_offset..]),
                    });
                }
                return Err(IssuerError::AuditLog(format!(
                    "corrupt audit line {line_num}: invalid UTF-8: {e}"
                )));
            }
        };

        let event: AuditEvent = match serde_json::from_str(line_str) {
            Ok(ev) => ev,
            Err(e) => {
                if is_torn_candidate {
                    return Ok(ScanOutcome {
                        last_counter,
                        valid_end_offset,
                        torn_tail: Some(&raw[valid_end_offset..]),
                    });
                }
                return Err(IssuerError::AuditLog(format!(
                    "corrupt audit line {line_num}: {e}"
                )));
            }
        };

        if event.counter == 0 {
            return Err(IssuerError::AuditLog(format!(
                "invalid audit counter 0 on line {line_num}"
            )));
        }
        if let Some(prev) = last_counter {
            if event.counter <= prev {
                return Err(IssuerError::AuditLog(format!(
                    "non-monotonic audit counter {} after {} on line {line_num}",
                    event.counter, prev
                )));
            }
        }
        last_counter = Some(event.counter);
        valid_end_offset = next_offset;
    }

    Ok(ScanOutcome {
        last_counter,
        valid_end_offset,
        torn_tail: None,
    })
}

fn max_counter(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn increment_counter(last_counter: Option<u64>) -> Result<u64, IssuerError> {
    match last_counter {
        None => Ok(1),
        Some(prev) => prev
            .checked_add(1)
            .ok_or_else(|| IssuerError::AuditLog("audit counter overflow".to_owned())),
    }
}

fn read_all_bytes(path: &Path, file: &mut File) -> Result<Vec<u8>, IssuerError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|source| IssuerError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let mut raw = Vec::new();
    file.read_to_end(&mut raw)
        .map_err(|source| IssuerError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(raw)
}

fn read_sidecar_counter(audit_path: &Path) -> Option<u64> {
    let counter_path = counter_file_path(audit_path);
    let link_meta = fs::symlink_metadata(&counter_path).ok()?;
    if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
        return None;
    }
    let raw = fs::read_to_string(&counter_path).ok()?;
    let state: CounterState = serde_json::from_str(&raw).ok()?;
    (state.counter > 0).then_some(state.counter)
}

fn persist_counter_state(audit_path: &Path, counter: u64) -> Result<(), IssuerError> {
    let state = CounterState { counter };

    let counter_path = counter_file_path(audit_path);
    if let Ok(existing) = fs::symlink_metadata(&counter_path) {
        if existing.file_type().is_symlink() || !existing.file_type().is_file() {
            return Err(IssuerError::AuditLog(format!(
                "audit counter file {} must be a regular file",
                counter_path.display()
            )));
        }
    }

    let mut tmp_os = counter_path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);

    let encoded = serde_json::to_vec(&state).map_err(|e| IssuerError::AuditLog(e.to_string()))?;
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut tmp_file = opts.open(&tmp_path).map_err(|source| IssuerError::Io {
        path: tmp_path.clone(),
        source,
    })?;
    tmp_file
        .write_all(&encoded)
        .map_err(|source| IssuerError::Io {
            path: tmp_path.clone(),
            source,
        })?;
    tmp_file.sync_all().map_err(|source| IssuerError::Io {
        path: tmp_path.clone(),
        source,
    })?;
    drop(tmp_file);

    fs::rename(&tmp_path, &counter_path).map_err(|source| IssuerError::Io {
        path: counter_path,
        source,
    })?;
    Ok(())
}

fn quarantine_torn_tail(audit_path: &Path, torn_tail: &[u8]) -> Result<(), IssuerError> {
    let quarantine_path = quarantine_file_path(audit_path);
    match fs::symlink_metadata(&quarantine_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(IssuerError::AuditLog(format!(
                    "audit quarantine file {} must be a regular file",
                    quarantine_path.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(source) => {
            return Err(IssuerError::Io {
                path: quarantine_path,
                source,
            });
        }
    }

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut qfile = opts
        .open(&quarantine_path)
        .map_err(|source| IssuerError::Io {
            path: quarantine_path.clone(),
            source,
        })?;
    qfile
        .write_all(torn_tail)
        .map_err(|source| IssuerError::Io {
            path: quarantine_path.clone(),
            source,
        })?;
    if !torn_tail.ends_with(b"\n") {
        qfile.write_all(b"\n").map_err(|source| IssuerError::Io {
            path: quarantine_path.clone(),
            source,
        })?;
    }
    qfile.sync_all().map_err(|source| IssuerError::Io {
        path: quarantine_path.clone(),
        source,
    })?;

    eprintln!(
        "keywarden-issuer: warning: quarantined {} torn trailing bytes from {} to {}",
        torn_tail.len(),
        audit_path.display(),
        quarantine_path.display()
    );
    Ok(())
}

fn lock_file_path(audit_path: &Path) -> PathBuf {
    let mut os = audit_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

struct AuditLockGuard {
    _file: File,
}

fn acquire_audit_lock(audit_path: &Path) -> Result<AuditLockGuard, IssuerError> {
    let lock_path = lock_file_path(audit_path);
    match fs::symlink_metadata(&lock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(IssuerError::AuditLog(format!(
                    "audit lock file {} must not be a symlink",
                    lock_path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(IssuerError::AuditLog(format!(
                    "audit lock file {} must be a regular file",
                    lock_path.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(source) => {
            return Err(IssuerError::Io {
                path: lock_path,
                source,
            });
        }
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&lock_path).map_err(|source| IssuerError::Io {
        path: lock_path.clone(),
        source,
    })?;

    let meta = file.metadata().map_err(|source| IssuerError::Io {
        path: lock_path.clone(),
        source,
    })?;
    if !meta.file_type().is_file() {
        return Err(IssuerError::AuditLog(format!(
            "audit lock file {} must be a regular file",
            lock_path.display()
        )));
    }

    #[cfg(unix)]
    {
        rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive).map_err(|err| {
            IssuerError::Io {
                path: lock_path,
                source: std::io::Error::from(err),
            }
        })?;
    }

    Ok(AuditLockGuard { _file: file })
}

fn open_or_create_audit_file(path: &Path) -> Result<File, IssuerError> {
    match fs::symlink_metadata(path) {
        Ok(link_meta) => open_existing_audit_file(path, &link_meta, true),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let file = opts.open(path).map_err(|source| IssuerError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            let file_meta = file.metadata().map_err(|source| IssuerError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            validate_audit_file_metadata(path, None, &file_meta)?;
            Ok(file)
        }
        Err(source) => Err(IssuerError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn open_existing_audit_file(
    path: &Path,
    link_meta: &fs::Metadata,
    writable: bool,
) -> Result<File, IssuerError> {
    if link_meta.file_type().is_symlink() {
        return Err(IssuerError::AuditLog(format!(
            "audit log {} must not be a symlink",
            path.display()
        )));
    }
    if !link_meta.file_type().is_file() {
        return Err(IssuerError::AuditLog(format!(
            "audit log {} must be a regular file",
            path.display()
        )));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    if writable {
        opts.write(true);
    }
    let file = opts.open(path).map_err(|source| IssuerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let file_meta = file.metadata().map_err(|source| IssuerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    validate_audit_file_metadata(path, Some(link_meta), &file_meta)?;
    Ok(file)
}

fn validate_audit_file_metadata(
    path: &Path,
    link_meta: Option<&fs::Metadata>,
    file_meta: &fs::Metadata,
) -> Result<(), IssuerError> {
    if !file_meta.file_type().is_file() {
        return Err(IssuerError::AuditLog(format!(
            "audit log {} must be a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        if let Some(lm) = link_meta {
            if lm.dev() != file_meta.dev() || lm.ino() != file_meta.ino() {
                return Err(IssuerError::AuditLog(format!(
                    "audit log {} changed while opening",
                    path.display()
                )));
            }
        }
        let mode = file_meta.permissions().mode() & 0o7777;
        if (mode & 0o7177) != 0 {
            return Err(IssuerError::AuditLog(format!(
                "audit log {} has insecure mode {mode:#05o}; set mode 0600",
                path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = link_meta;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn sample_event(counter: u64) -> AuditEvent {
        AuditEvent {
            timestamp: "2026-12-23T12:00:00Z".to_owned(),
            counter,
            kid: "bg-1".to_owned(),
            iss: "break-glass".to_owned(),
            jti: format!("jti-{counter}"),
            kind: TokenKind::Ssh,
            pod: "pod-1".to_owned(),
            session: "sess-1".to_owned(),
            approver: "owner-1".to_owned(),
            aud: "keywarden:prod".to_owned(),
        }
    }

    #[test]
    fn torn_last_line_is_quarantined_and_subsequent_issues_succeed() {
        let dir = tempdir().expect("create tempdir");
        let audit_path = dir.path().join("audit.jsonl");

        let ev1 = append_next_event(&audit_path, sample_event).expect("append 1");
        let ev2 = append_next_event(&audit_path, sample_event).expect("append 2");
        assert_eq!(ev1.counter, 1);
        assert_eq!(ev2.counter, 2);

        // Simulate a crash leaving a partial JSON record at the end of the file.
        let mut f = OpenOptions::new()
            .append(true)
            .open(&audit_path)
            .expect("open audit for torn tail");
        let torn = br#"{"timestamp":"2026-12-23T12:01:00Z","counter":3,"kid":"bg-"#;
        f.write_all(torn).expect("write torn tail");
        drop(f);

        // Read-only next_counter tolerates the torn last line.
        assert_eq!(next_counter(&audit_path).expect("next counter"), 3);

        // Appending quarantines the torn tail, truncates the log, and continues cleanly.
        let ev3 = append_next_event(&audit_path, sample_event).expect("append 3 after recovery");
        assert_eq!(ev3.counter, 3);

        let content = fs::read_to_string(&audit_path).expect("read recovered audit log");
        let parsed: Vec<AuditEvent> = content
            .lines()
            .map(|line| serde_json::from_str(line).expect("valid json line"))
            .collect();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].counter, 1);
        assert_eq!(parsed[1].counter, 2);
        assert_eq!(parsed[2].counter, 3);

        let qpath = quarantine_file_path(&audit_path);
        let qcontent = fs::read_to_string(&qpath).expect("read quarantine file");
        assert!(qcontent.contains(r#""counter":3,"kid":"bg-"#));
    }

    #[test]
    fn torn_only_line_recovers_to_counter_one() {
        let dir = tempdir().expect("create tempdir");
        let audit_path = dir.path().join("only-torn.jsonl");

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&audit_path).expect("create torn file");
        f.write_all(b"{\"partial\xff")
            .expect("write invalid utf8 torn tail");
        drop(f);

        let ev1 =
            append_next_event(&audit_path, sample_event).expect("recover from torn first line");
        assert_eq!(ev1.counter, 1);

        let qpath = quarantine_file_path(&audit_path);
        let qbytes = fs::read(&qpath).expect("read quarantine bytes");
        assert!(qbytes.starts_with(b"{\"partial\xff"));
    }

    #[test]
    fn counter_sidecar_persists_and_recovers_when_deleted() {
        let dir = tempdir().expect("create tempdir");
        let audit_path = dir.path().join("counter-persist.jsonl");
        let cpath = counter_file_path(&audit_path);

        let ev1 = append_next_event(&audit_path, sample_event).expect("append 1");
        assert_eq!(ev1.counter, 1);
        assert!(cpath.exists(), "counter sidecar must be created");

        let state_raw = fs::read_to_string(&cpath).expect("read counter sidecar");
        let state: CounterState = serde_json::from_str(&state_raw).expect("parse counter sidecar");
        assert_eq!(state.counter, 1);

        let ev2 = append_next_event(&audit_path, sample_event).expect("append 2");
        assert_eq!(ev2.counter, 2);
        assert_eq!(next_counter(&audit_path).expect("fast next_counter"), 3);

        // Removing the sidecar falls back to scanning and recreates the sidecar.
        fs::remove_file(&cpath).expect("remove counter sidecar");
        let ev3 = append_next_event(&audit_path, sample_event).expect("append 3");
        assert_eq!(ev3.counter, 3);
        assert!(cpath.exists(), "counter sidecar must be recreated");
    }

    #[test]
    fn newline_terminated_corrupt_last_line_is_rejected_and_sidecar_prevents_reuse() {
        let dir = tempdir().expect("create tempdir");
        let audit_path = dir.path().join("m5-check.jsonl");

        let ev1 = append_next_event(&audit_path, sample_event).expect("append 1");
        let ev2 = append_next_event(&audit_path, sample_event).expect("append 2");
        assert_eq!(ev1.counter, 1);
        assert_eq!(ev2.counter, 2);

        // A complete newline-terminated corrupt line at the end must NOT be quarantined.
        let mut f = OpenOptions::new()
            .append(true)
            .open(&audit_path)
            .expect("open audit");
        f.write_all(b"not-valid-json\n")
            .expect("write complete corrupt line");
        drop(f);
        let err = append_next_event(&audit_path, sample_event)
            .expect_err("newline-terminated corrupt last line must be rejected");
        assert!(matches!(err, IssuerError::AuditLog(_)));

        // Truncate back to line 1 only (simulating deleted tail): counter must still exceed sidecar (2).
        let line1 = fs::read_to_string(&audit_path)
            .expect("read")
            .lines()
            .next()
            .expect("line 1")
            .to_owned();
        fs::write(&audit_path, format!("{line1}\n")).expect("rewrite with only line 1");
        let ev3 = append_next_event(&audit_path, sample_event).expect("append after tail deletion");
        assert_eq!(ev3.counter, 3);
    }

    #[test]
    fn same_length_mid_file_tampering_is_rejected() {
        let dir = tempdir().expect("create tempdir");
        let audit_path = dir.path().join("m7-tamper.jsonl");

        append_next_event(&audit_path, sample_event).expect("append 1");
        append_next_event(&audit_path, sample_event).expect("append 2");

        // Replace bytes in line 1 with invalid JSON of the exact same byte length.
        let mut bytes = fs::read(&audit_path).expect("read audit bytes");
        bytes[0] = b'X';
        bytes[1] = b'X';
        fs::write(&audit_path, &bytes).expect("write tampered audit bytes");

        let err = append_next_event(&audit_path, sample_event)
            .expect_err("same-length mid-file tampering must be rejected");
        assert!(matches!(err, IssuerError::AuditLog(_)));
    }
}
