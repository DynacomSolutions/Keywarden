use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use keywarden_node::{
    allocate_uid_for, atomic_write, attest_once, bind_os_session_serial,
    cleanup_stale_state_tmp_files, cleanup_stale_state_tmp_files_older_than,
    count_accepted_logins_with_bin, ensure_home_dir, is_accepted_agent_login_line, is_valid_user,
    load_node_signing_key, parse_key_id, parse_sshd_accepted_cert_serial, read_attestation_state,
    read_counters, read_passwd_uids, read_revocation_state, read_user_record,
    rebuild_and_install_krl, run_principals, run_reap, sync_revocations_once,
    sync_revocations_once_at, uid_for, write_revocation_state, write_user_record, ActiveSession,
    CommandSessionRuntime, HomeProvisioner, JournalSessionSerialResolver, KrlRunner, NodeConfig,
    NodeError, NodeProber, PendingTermination, ProbeResult, RevocationEntry, RevocationState,
    SessionRuntime, SystemKrlRunner, SystemSessionRuntime, UnixBrokerClient, UserDbServer,
    UserRecord, KEYWARDEN_TMP_PREFIX,
};
use keywarden_signer::attestation::{
    verify_attestation, NodeKeyRing, DEFAULT_ATTESTATION_MAX_AGE_SECONDS,
    DEFAULT_ATTESTATION_SKEW_SECONDS,
};
use keywarden_signer::cert::{CaSigner, CertKeyId};
use rand_core::OsRng;
use serde_json::{json, Value};
use ssh_key::{Algorithm, HashAlg, PrivateKey};
use tempfile::TempDir;
use time::OffsetDateTime;

struct TestHomeProvisioner;

impl HomeProvisioner for TestHomeProvisioner {
    fn ensure_home(&self, path: &Path, uid: u32, gid: u32) -> Result<(), NodeError> {
        ensure_home_dir(path, uid, gid, false)
    }
}

fn test_config(tmp: &TempDir) -> NodeConfig {
    NodeConfig {
        node: "node-alpha".to_owned(),
        home_root: tmp.path().join("homes"),
        state_dir: tmp.path().join("state"),
        textfile_dir: tmp.path().join("textfile"),
        ca_public_key_file: tmp.path().join("ca.pub"),
        revoked_keys_file: tmp.path().join("revoked.krl"),
        broker_node_socket: tmp.path().join("broker.sock"),
        node_signing_key_file: tmp.path().join("node.key"),
        ..NodeConfig::default()
    }
}

#[test]
fn uid_for_matches_python_golden_vectors() {
    let cfg = NodeConfig {
        node: "node-alpha".to_owned(),
        ..NodeConfig::default()
    };
    let vectors = [
        ("agent-0123456789", 340_402u32),
        ("agent-abcdef0123", 230_757u32),
        ("agent-0000000000", 366_783u32),
        ("agent-fffffffffe", 292_508u32),
    ];
    for (name, expected) in vectors {
        assert!(is_valid_user(name));
        assert_eq!(uid_for(name, &cfg), expected, "mismatch for {name}");
    }
    assert!(!is_valid_user("root"));
    assert!(!is_valid_user("agent-012345678"));
    assert!(!is_valid_user("agent-0123456789a"));
    assert!(!is_valid_user("agent-ABCDEF0123"));
}

#[test]
fn key_id_grammar_valid_and_invalid() {
    let valid =
        "v1,u=agent-0123456789,t=thr-1,p=pod-1,s=ses-1,a=app-1,e=1800000000,n=node-alpha+node-beta";
    let parsed = parse_key_id(valid).expect("valid v1 key ID");
    assert_eq!(parsed.user, "agent-0123456789");
    assert_eq!(parsed.thread, "thr-1");
    assert_eq!(parsed.pod, "pod-1");
    assert_eq!(parsed.session, "ses-1");
    assert_eq!(parsed.approval, "app-1");
    assert_eq!(parsed.expiry_epoch, 1_800_000_000);
    assert_eq!(parsed.nodes, vec!["node-alpha", "node-beta"]);

    let bad_cases = [
        "v2,u=agent-0123456789,t=t,p=p,s=s,a=a,e=100,n=node-alpha",
        "v1,u=agent-0123456789,t=t,p=p,s=s,a=a,e=notdigits,n=node-alpha",
        "v1,u=agent-0123456789,t=t,p=p,s=s,a=a,e=100,n=node-alpha++node-beta",
        "v1,u=agent-0123456789,t=t,p=p,s=s,a=a,e=100",
        "v1,u=agent-0123456789,u=agent-0123456789,t=t,p=p,s=s,a=a,e=100,n=node-alpha",
        "v1,u=agent-0123456789,t=bad space,p=p,s=s,a=a,e=100,n=node-alpha",
    ];
    for raw in bad_cases {
        assert!(parse_key_id(raw).is_err(), "expected failure for {raw}");
    }
}

#[test]
fn principals_acceptance_rejection_persistence_and_symlink() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);
    let now = 1_750_000_000u64;
    let user = "agent-0123456789";

    // Non-agent user is ignored silently with zero counter bump.
    let ignored = run_principals(&cfg, "alice", "anything", "1", now, &TestHomeProvisioner)
        .expect("non-agent user succeeds silently");
    assert_eq!(ignored, None);
    assert_eq!(read_counters(&cfg.state_dir).unwrap().rejected, 0);

    // Valid acceptance creates home dir and persists user record.
    let exp1 = now + 1800;
    let key_id1 =
        format!("v1,u={user},t=thr-1,p=pod-1,s=ses-1,a=apr-1,e={exp1},n=node-alpha+node-beta");
    let accepted = run_principals(&cfg, user, &key_id1, "99", now, &TestHomeProvisioner)
        .expect("valid principals call");
    assert_eq!(accepted.as_deref(), Some(user));
    let home = cfg.home_dir_for(user);
    assert!(home.is_dir());
    let mode = fs::symlink_metadata(&home).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);

    let rec1 = read_user_record(&cfg, user)
        .unwrap()
        .expect("user record written");
    assert_eq!(rec1.uid, uid_for(user, &cfg));
    assert_eq!(rec1.first_seen, now);
    assert_eq!(rec1.last_login, now);
    assert_eq!(rec1.expires, exp1);
    assert_eq!(rec1.serial, "99");

    // Second acceptance with shorter expiry keeps max(old.expires, e) and preserves firstSeen.
    let now2 = now + 60;
    let key_id2 = format!(
        "v1,u={user},t=thr-1,p=pod-1,s=ses-1,a=apr-2,e={},n=node-alpha",
        now + 900
    );
    let accepted2 = run_principals(&cfg, user, &key_id2, "100", now2, &TestHomeProvisioner)
        .expect("second acceptance");
    assert_eq!(accepted2.as_deref(), Some(user));
    let rec2 = read_user_record(&cfg, user).unwrap().unwrap();
    assert_eq!(rec2.first_seen, now);
    assert_eq!(rec2.last_login, now2);
    assert_eq!(rec2.expires, exp1);

    // Refusal cases bump rejected counter each time.
    let wrong_node = format!("v1,u={user},t=t,p=p,s=s,a=a,e={},n=node-other", now + 600);
    assert_eq!(
        run_principals(&cfg, user, &wrong_node, "101", now, &TestHomeProvisioner).unwrap(),
        None
    );

    let expired = format!("v1,u={user},t=t,p=p,s=s,a=a,e={},n=node-alpha", now - 1);
    assert_eq!(
        run_principals(&cfg, user, &expired, "102", now, &TestHomeProvisioner).unwrap(),
        None
    );

    let too_long = format!(
        "v1,u={user},t=t,p=p,s=s,a=a,e={},n=node-alpha",
        now + cfg.max_minutes * 60 + 121
    );
    assert_eq!(
        run_principals(&cfg, user, &too_long, "103", now, &TestHomeProvisioner).unwrap(),
        None
    );

    let bad_kid = "v1,u=agent-0123456789,broken";
    assert_eq!(
        run_principals(&cfg, user, bad_kid, "104", now, &TestHomeProvisioner).unwrap(),
        None
    );

    // Symlinked home directory must be refused.
    let symlink_user = "agent-abcdef0123";
    let target_dir = tmp.path().join("elsewhere");
    fs::create_dir_all(&target_dir).unwrap();
    fs::create_dir_all(&cfg.home_root).unwrap();
    symlink(&target_dir, cfg.home_dir_for(symlink_user)).unwrap();
    let symlink_kid = format!(
        "v1,u={symlink_user},t=t,p=p,s=s,a=a,e={},n=node-alpha",
        now + 600
    );
    assert_eq!(
        run_principals(
            &cfg,
            symlink_user,
            &symlink_kid,
            "105",
            now,
            &TestHomeProvisioner
        )
        .unwrap(),
        None
    );

    assert_eq!(read_counters(&cfg.state_dir).unwrap().rejected, 5);
}

fn varlink_call(socket: &Path, request: &Value) -> Value {
    let mut stream = UnixStream::connect(socket).expect("connect varlink socket");
    let mut bytes = serde_json::to_vec(request).unwrap();
    bytes.push(0);
    stream.write_all(&bytes).unwrap();
    stream.flush().unwrap();

    let mut reader = BufReader::new(stream);
    let mut resp = Vec::new();
    reader.read_until(0, &mut resp).unwrap();
    assert_eq!(resp.pop(), Some(0));
    serde_json::from_slice(&resp).expect("valid varlink JSON response")
}

#[test]
fn userdb_varlink_over_unix_socket() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);
    let now = 1_750_000_000u64;
    let user = "agent-0123456789";
    let key_id = format!(
        "v1,u={user},t=thr-9,p=pod-9,s=ses-9,a=apr-9,e={},n=node-alpha",
        now + 600
    );
    assert_eq!(
        run_principals(&cfg, user, &key_id, "77", now, &TestHomeProvisioner).unwrap(),
        Some(user.to_owned())
    );

    let sock_path = tmp.path().join("userdb.sock");
    let server = UserDbServer::bind(cfg.clone(), &sock_path).expect("bind userdb");
    let shutdown = server.shutdown_handle();
    let handle = thread::spawn(move || server.serve().expect("serve userdb"));

    // Lookup by userName enriches realName from state file.
    let by_name = varlink_call(
        &sock_path,
        &json!({
            "method": "io.systemd.UserDatabase.GetUserRecord",
            "parameters": {
                "userName": user,
                "service": cfg.service_name
            }
        }),
    );
    let rec = &by_name["parameters"]["record"];
    assert_eq!(rec["userName"], user);
    assert_eq!(rec["uid"], uid_for(user, &cfg));
    assert_eq!(rec["gid"], cfg.gid);
    assert_eq!(rec["disposition"], "regular");
    assert_eq!(rec["service"], "io.dynacom.AgentUsers");
    assert!(
        rec.get("incomplete").is_none(),
        "incomplete must not appear inside record"
    );
    assert_eq!(by_name["parameters"]["incomplete"], false);
    assert!(rec["realName"].as_str().unwrap().contains("pod-9"));

    // Lookup by UID scans state files.
    let by_uid = varlink_call(
        &sock_path,
        &json!({
            "method": "io.systemd.UserDatabase.GetUserRecord",
            "parameters": {
                "uid": uid_for(user, &cfg),
                "service": cfg.service_name
            }
        }),
    );
    assert_eq!(by_uid["parameters"]["record"]["userName"], user);

    // Wrong service returns BadService.
    let bad_svc = varlink_call(
        &sock_path,
        &json!({
            "method": "io.systemd.UserDatabase.GetUserRecord",
            "parameters": {
                "userName": user,
                "service": "io.other.Service"
            }
        }),
    );
    assert_eq!(bad_svc["error"], "io.systemd.UserDatabase.BadService");

    // GetGroupRecord, GetMemberships, and unknown UID return NoRecordFound.
    for req in [
        json!({"method": "io.systemd.UserDatabase.GetGroupRecord", "parameters": {"groupName": "agents"}}),
        json!({"method": "io.systemd.UserDatabase.GetMemberships", "parameters": {"userName": user}}),
        json!({"method": "io.systemd.UserDatabase.GetUserRecord", "parameters": {"userName": "alice"}}),
        json!({"method": "io.systemd.UserDatabase.GetUserRecord", "parameters": {"uid": 999_999}}),
    ] {
        let resp = varlink_call(&sock_path, &req);
        assert_eq!(resp["error"], "io.systemd.UserDatabase.NoRecordFound");
    }

    // Unknown method returns MethodNotFound.
    let unknown = varlink_call(
        &sock_path,
        &json!({"method": "io.systemd.UserDatabase.UnknownMethod", "parameters": {}}),
    );
    assert_eq!(unknown["error"], "org.varlink.service.MethodNotFound");

    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("userdb thread joined");
}

struct MockSessionRuntime {
    active: Mutex<BTreeMap<String, Vec<ActiveSession>>>,
    terminated: Mutex<Vec<String>>,
    killed_uids: Mutex<Vec<u32>>,
    accepted_delta: u64,
}

impl SessionRuntime for MockSessionRuntime {
    fn list_active_sessions(&self) -> Result<BTreeMap<String, Vec<ActiveSession>>, NodeError> {
        Ok(self.active.lock().unwrap().clone())
    }

    fn terminate_session(&self, user: &str, session_id: &str) -> Result<(), NodeError> {
        self.terminated.lock().unwrap().push(user.to_owned());
        let mut active = self.active.lock().unwrap();
        if let Some(list) = active.get_mut(user) {
            list.retain(|s| s.session_id != session_id);
            if list.is_empty() {
                active.remove(user);
            }
        }
        Ok(())
    }

    fn terminate_user_sessions(&self, user: &str) -> Result<u64, NodeError> {
        self.terminated.lock().unwrap().push(user.to_owned());
        let removed = self
            .active
            .lock()
            .unwrap()
            .remove(user)
            .map(|v| v.len() as u64)
            .unwrap_or(0);
        Ok(removed)
    }

    fn kill_leftover_pids(&self, _cfg: &NodeConfig, uid: u32) -> Result<u64, NodeError> {
        self.killed_uids.lock().unwrap().push(uid);
        Ok(1)
    }

    fn count_accepted_logins(&self, _cfg: &NodeConfig) -> Result<u64, NodeError> {
        Ok(self.accepted_delta)
    }
}

#[test]
fn reap_expires_sessions_kills_leftovers_and_writes_prometheus() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);
    fs::write(&cfg.ca_public_key_file, "ssh-ed25519 AAAA test-ca\n").unwrap();

    let t0 = 1_750_000_000u64;
    let active_user = "agent-0123456789";
    let expired_user = "agent-abcdef0123";

    let kid_active = format!(
        "v1,u={active_user},t=t1,p=p1,s=s1,a=a1,e={},n=node-alpha",
        t0 + 1800
    );
    run_principals(
        &cfg,
        active_user,
        &kid_active,
        "10",
        t0,
        &TestHomeProvisioner,
    )
    .unwrap();

    let kid_expired = format!(
        "v1,u={expired_user},t=t2,p=p2,s=s2,a=a2,e={},n=node-alpha",
        t0 + 300
    );
    run_principals(
        &cfg,
        expired_user,
        &kid_expired,
        "11",
        t0,
        &TestHomeProvisioner,
    )
    .unwrap();

    let mut sessions = BTreeMap::new();
    sessions.insert(
        active_user.to_owned(),
        vec![ActiveSession {
            session_id: "1".to_owned(),
            user: active_user.to_owned(),
            uid: uid_for(active_user, &cfg),
            serial: None,
        }],
    );
    sessions.insert(
        expired_user.to_owned(),
        vec![ActiveSession {
            session_id: "2".to_owned(),
            user: expired_user.to_owned(),
            uid: uid_for(expired_user, &cfg),
            serial: None,
        }],
    );

    let rt = MockSessionRuntime {
        active: Mutex::new(sessions),
        terminated: Mutex::new(Vec::new()),
        killed_uids: Mutex::new(Vec::new()),
        accepted_delta: 3,
    };

    // Run 70 seconds after expired_user's expiry so leftover kill triggers.
    let now = t0 + 370;
    let summary = run_reap(&cfg, now, &rt).expect("reap succeeds");
    assert_eq!(summary.active_sessions, 1);
    assert_eq!(summary.oldest_session_seconds, 370);
    assert_eq!(summary.ended_sessions, 1);
    assert_eq!(summary.accepted_logins_delta, 3);
    assert_eq!(summary.leftovers_killed, 1);
    assert_eq!(rt.terminated.lock().unwrap().as_slice(), &[expired_user]);
    assert_eq!(
        rt.killed_uids.lock().unwrap().as_slice(),
        &[uid_for(expired_user, &cfg)]
    );

    let prom = fs::read_to_string(cfg.textfile_dir.join("agent_ssh.prom")).unwrap();
    for expected in [
        "agent_ssh_ca_installed{node=\"node-alpha\"} 1",
        "agent_ssh_sessions_active{node=\"node-alpha\"} 1",
        "agent_ssh_session_oldest_seconds{node=\"node-alpha\"} 370",
        "agent_ssh_logins_total{node=\"node-alpha\",result=\"accepted\"} 3",
        "agent_ssh_logins_total{node=\"node-alpha\",result=\"rejected\"} 0",
        "agent_ssh_sessions_ended_total{node=\"node-alpha\"} 1",
        "keywarden_node_revocation_last_id{node=\"node-alpha\"} 0",
        "keywarden_node_attestation_last_ok_timestamp_seconds{node=\"node-alpha\"} 0",
        "keywarden_node_krl_serials{node=\"node-alpha\"} 0",
    ] {
        assert!(
            prom.contains(expected),
            "missing metric line: {expected}\n{prom}"
        );
    }

    assert!(is_accepted_agent_login_line(
        "Accepted publickey for agent-0123456789 from 10.0.0.1 port 55555 ssh2"
    ));
    assert!(!is_accepted_agent_login_line(
        "Accepted publickey for root from 10.0.0.1 port 55555 ssh2"
    ));
}

struct RealKrlMockSshd {
    sshd_ok: bool,
    seen_candidates: Mutex<Vec<PathBuf>>,
}

impl RealKrlMockSshd {
    fn new(sshd_ok: bool) -> Self {
        Self {
            sshd_ok,
            seen_candidates: Mutex::new(Vec::new()),
        }
    }
}

impl KrlRunner for RealKrlMockSshd {
    fn build_krl(
        &self,
        out_path: &Path,
        ca_public_key: &Path,
        serials: &BTreeSet<u64>,
    ) -> Result<(), NodeError> {
        SystemKrlRunner.build_krl(out_path, ca_public_key, serials)
    }

    fn validate_sshd(&self, _cfg: &NodeConfig, candidate_krl_path: &Path) -> Result<(), NodeError> {
        assert!(
            candidate_krl_path.exists(),
            "candidate KRL path must exist during sshd validation"
        );
        self.seen_candidates
            .lock()
            .unwrap()
            .push(candidate_krl_path.to_path_buf());
        if self.sshd_ok {
            Ok(())
        } else {
            Err(NodeError::Krl("simulated sshd -t failure".into()))
        }
    }
}

#[test]
fn krl_builder_atomic_rename_and_real_ssh_keygen_verify() {
    if Command::new("ssh-keygen").arg("-?").output().is_err() {
        return;
    }

    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);

    let ca_priv = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let ca_pub_str = ca_priv.public_key().to_openssh().unwrap();
    fs::write(&cfg.ca_public_key_file, format!("{ca_pub_str}\n")).unwrap();
    let ca = CaSigner::from_private_key(ca_priv).unwrap();

    let user1_priv = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let user2_priv = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let nodes = vec!["node-alpha".to_owned()];

    let cert1 = ca
        .sign_user_cert(
            user1_priv.public_key(),
            "agent-0123456789",
            &[],
            &CertKeyId {
                user: "agent-0123456789",
                thread: "t1",
                pod: "p1",
                session: "s1",
                approval: "a1",
                expiry_epoch: 1_800_000_000,
                nodes: &nodes,
            },
            1_700_000_000,
            1_800_000_000,
        )
        .unwrap();
    let cert2 = ca
        .sign_user_cert(
            user2_priv.public_key(),
            "agent-abcdef0123",
            &[],
            &CertKeyId {
                user: "agent-abcdef0123",
                thread: "t2",
                pod: "p2",
                session: "s2",
                approval: "a2",
                expiry_epoch: 1_800_000_000,
                nodes: &nodes,
            },
            1_700_000_000,
            1_800_000_000,
        )
        .unwrap();

    let cert1_path = tmp.path().join("cert1-cert.pub");
    let cert2_path = tmp.path().join("cert2-cert.pub");
    fs::write(&cert1_path, format!("{}\n", cert1.certificate)).unwrap();
    fs::write(&cert2_path, format!("{}\n", cert2.certificate)).unwrap();

    // Build KRL revoking only cert1's serial.
    let mut serials = BTreeSet::new();
    serials.insert(cert1.serial);
    let ok_runner = RealKrlMockSshd::new(true);
    rebuild_and_install_krl(&cfg, &serials, &ok_runner).expect("build and install KRL");
    assert!(cfg.revoked_keys_file.exists());
    let seen = ok_runner.seen_candidates.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_ne!(
        seen[0], cfg.revoked_keys_file,
        "validate_sshd must receive the temporary candidate KRL path"
    );
    assert!(
        seen[0]
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(".keywarden-krl.tmp.")),
        "expected temporary candidate KRL filename, got {}",
        seen[0].display()
    );
    drop(seen);

    // Verify with real `ssh-keygen -Q`: cert1 is REVOKED (exit 1), cert2 is allowed (exit 0).
    let q1 = Command::new("ssh-keygen")
        .args(["-Q", "-f"])
        .arg(&cfg.revoked_keys_file)
        .arg(&cert1_path)
        .output()
        .expect("run ssh-keygen -Q for cert1");
    assert!(!q1.status.success(), "expected cert1 to be revoked");
    assert!(String::from_utf8_lossy(&q1.stdout).contains("REVOKED"));

    let q2 = Command::new("ssh-keygen")
        .args(["-Q", "-f"])
        .arg(&cfg.revoked_keys_file)
        .arg(&cert2_path)
        .output()
        .expect("run ssh-keygen -Q for cert2");
    assert!(q2.status.success(), "expected cert2 to remain valid");

    // If `sshd -t` fails, the existing KRL file must remain untouched.
    let before = fs::read(&cfg.revoked_keys_file).unwrap();
    serials.insert(cert2.serial);
    assert!(rebuild_and_install_krl(&cfg, &serials, &RealKrlMockSshd::new(false)).is_err());
    let after = fs::read(&cfg.revoked_keys_file).unwrap();
    assert_eq!(before, after);
}

struct MockBrokerState {
    revocations: Vec<RevocationEntry>,
    seen_after_ids: Vec<u64>,
    submitted_attestations: Vec<String>,
}

fn spawn_mock_broker(
    socket_path: &Path,
    state: Arc<Mutex<MockBrokerState>>,
) -> (Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = UnixListener::bind(socket_path).expect("bind mock broker");
    listener.set_nonblocking(true).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = Arc::clone(&shutdown);

    let handle = thread::spawn(move || {
        while !shutdown_clone.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let mut writer = stream.try_clone().unwrap();
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        continue;
                    }
                    let req: Value = serde_json::from_str(&line).unwrap();
                    let resp = match req["op"].as_str() {
                        Some("list_revocations") => {
                            let after_id = req["after_id"].as_u64().unwrap_or(0);
                            let mut st = state.lock().unwrap();
                            st.seen_after_ids.push(after_id);
                            let items: Vec<RevocationEntry> = st
                                .revocations
                                .iter()
                                .filter(|r| r.id == 0 || r.id > after_id)
                                .cloned()
                                .collect();
                            json!({ "ok": true, "revocations": items })
                        }
                        Some("submit_attestation") => {
                            let token = req["attestation"].as_str().unwrap().to_owned();
                            state.lock().unwrap().submitted_attestations.push(token);
                            json!({ "ok": true })
                        }
                        _ => json!({ "ok": false, "error": "unknown op" }),
                    };
                    let mut out = serde_json::to_vec(&resp).unwrap();
                    out.push(b'\n');
                    let _ = writer.write_all(&out);
                    let _ = writer.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (shutdown, handle)
}

struct StubProber {
    ca_fingerprint: String,
}

impl NodeProber for StubProber {
    fn probe(&self, _cfg: &NodeConfig) -> Result<ProbeResult, NodeError> {
        Ok(ProbeResult {
            ca_fingerprint: self.ca_fingerprint.clone(),
            sshd_config_ok: true,
            revoked_keys_readable: true,
            loopback_test_ok: true,
        })
    }
}

#[test]
fn attestation_signing_and_verification_round_trip() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);

    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let key_hex = hex::encode(sk.to_bytes());
    fs::write(&cfg.node_signing_key_file, format!("{key_hex}\n")).unwrap();

    // Strict mode rejects 0644 permissions.
    fs::set_permissions(
        &cfg.node_signing_key_file,
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert!(load_node_signing_key(&cfg.node_signing_key_file, true).is_err());

    // Strict mode accepts 0600 permissions.
    fs::set_permissions(
        &cfg.node_signing_key_file,
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let loaded = load_node_signing_key(&cfg.node_signing_key_file, true).expect("load 0600 key");

    let broker_state = Arc::new(Mutex::new(MockBrokerState {
        revocations: Vec::new(),
        seen_after_ids: Vec::new(),
        submitted_attestations: Vec::new(),
    }));
    let (shutdown, handle) = spawn_mock_broker(&cfg.broker_node_socket, Arc::clone(&broker_state));

    let ca_priv = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let ca_fp = ca_priv
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();

    let now = OffsetDateTime::from_unix_timestamp(1_750_000_000).unwrap();
    write_revocation_state(
        &cfg.state_dir,
        &RevocationState {
            last_sync_ok_timestamp: u64::try_from(now.unix_timestamp()).unwrap(),
            ..RevocationState::default()
        },
    )
    .unwrap();
    let broker = UnixBrokerClient::new(&cfg.broker_node_socket);
    let res = attest_once(
        &cfg,
        &loaded,
        &StubProber {
            ca_fingerprint: ca_fp.clone(),
        },
        &broker,
        now,
    )
    .expect("attest_once succeeds");

    let mut ring = NodeKeyRing::new();
    ring.insert_bytes(&cfg.node, sk.verifying_key().to_bytes())
        .unwrap();
    let verified = verify_attestation(
        &res.token,
        &ring,
        &ca_fp,
        now,
        DEFAULT_ATTESTATION_MAX_AGE_SECONDS,
        DEFAULT_ATTESTATION_SKEW_SECONDS,
    )
    .expect("attestation verifies with keywarden-signer");
    assert_eq!(verified.payload.node, "node-alpha");
    assert!(verified.payload.sshd_config_ok);
    assert!(verified.payload.revoked_keys_readable);
    assert!(verified.payload.loopback_test_ok);

    assert_eq!(broker_state.lock().unwrap().submitted_attestations.len(), 1);

    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("broker thread joined");
}

#[test]
fn revocation_sync_over_mock_broker_unix_socket_and_metrics() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);

    let ca_priv = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let ca_pub_str = ca_priv.public_key().to_openssh().unwrap();
    fs::write(&cfg.ca_public_key_file, format!("{ca_pub_str}\n")).unwrap();

    let broker_state = Arc::new(Mutex::new(MockBrokerState {
        revocations: vec![
            RevocationEntry {
                id: 2,
                serial: Some(2002),
                user: Some("agent-0123456789".to_owned()),
                tombstone_id: None,
            },
            RevocationEntry {
                id: 1,
                serial: Some(1001),
                user: None,
                tombstone_id: None,
            },
        ],
        seen_after_ids: Vec::new(),
        submitted_attestations: Vec::new(),
    }));
    let (shutdown, handle) = spawn_mock_broker(&cfg.broker_node_socket, Arc::clone(&broker_state));

    let broker = UnixBrokerClient::new(&cfg.broker_node_socket);
    let krl_runner = RealKrlMockSshd::new(true);
    let mut active = BTreeMap::new();
    active.insert(
        "agent-0123456789".to_owned(),
        vec![ActiveSession {
            session_id: "s1".to_owned(),
            user: "agent-0123456789".to_owned(),
            uid: uid_for("agent-0123456789", &cfg),
            serial: None,
        }],
    );
    let rt = MockSessionRuntime {
        active: Mutex::new(active),
        terminated: Mutex::new(Vec::new()),
        killed_uids: Mutex::new(Vec::new()),
        accepted_delta: 0,
    };

    // First sync replays IDs 1 and 2 in order from after_id=0.
    let first = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("first sync");
    assert_eq!(first.applied_count, 2);
    assert_eq!(first.last_revocation_id, 2);
    assert_eq!(first.total_serials, 2);
    assert_eq!(first.terminated_users, vec!["agent-0123456789"]);

    // Add tombstone ID 3 and verify monotonic after_id=2 query.
    broker_state
        .lock()
        .unwrap()
        .revocations
        .push(RevocationEntry {
            id: 3,
            serial: Some(3003),
            user: Some("agent-abcdef0123".to_owned()),
            tombstone_id: None,
        });
    let second = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("second sync");
    assert_eq!(second.applied_count, 1);
    assert_eq!(second.last_revocation_id, 3);
    assert_eq!(second.total_serials, 3);

    // Third sync requests after_id=3 and applies zero new entries.
    let third = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("third sync");
    assert_eq!(third.applied_count, 0);
    assert_eq!(third.last_revocation_id, 3);

    assert_eq!(broker_state.lock().unwrap().seen_after_ids, vec![0, 2, 3]);

    let persisted = read_revocation_state(&cfg.state_dir).unwrap();
    assert_eq!(persisted.last_revocation_id, 3);
    assert_eq!(persisted.revoked_serials.len(), 3);

    // Verify reap exports updated Keywarden node metrics.
    run_reap(&cfg, 1_750_000_000, &rt).expect("reap after sync");
    let prom = fs::read_to_string(cfg.textfile_dir.join("agent_ssh.prom")).unwrap();
    assert!(prom.contains("keywarden_node_revocation_last_id{node=\"node-alpha\"} 3"));
    assert!(prom.contains("keywarden_node_krl_serials{node=\"node-alpha\"} 3"));

    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("broker thread joined");
}

#[test]
fn revocation_entry_accepts_null_or_missing_serial() {
    let null: RevocationEntry =
        serde_json::from_str(r#"{"id":7,"serial":null,"user":null}"#).expect("null serial");
    assert_eq!(null.serial, None);
    let missing: RevocationEntry = serde_json::from_str(r#"{"id":8}"#).expect("missing serial");
    assert_eq!(missing.serial, None);
    let set: RevocationEntry = serde_json::from_str(r#"{"id":9,"serial":42}"#).expect("serial");
    assert_eq!(set.serial, Some(42));
}

#[test]
fn revocation_sync_skips_serialless_tombstone_and_still_advances() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);

    let ca_priv = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let ca_pub_str = ca_priv.public_key().to_openssh().unwrap();
    fs::write(&cfg.ca_public_key_file, format!("{ca_pub_str}\n")).unwrap();

    let broker_state = Arc::new(Mutex::new(MockBrokerState {
        revocations: vec![
            RevocationEntry {
                id: 1,
                serial: None,
                user: None,
                tombstone_id: None,
            },
            RevocationEntry {
                id: 2,
                serial: Some(5002),
                user: None,
                tombstone_id: None,
            },
        ],
        seen_after_ids: Vec::new(),
        submitted_attestations: Vec::new(),
    }));
    let (shutdown, handle) = spawn_mock_broker(&cfg.broker_node_socket, Arc::clone(&broker_state));
    let broker = UnixBrokerClient::new(&cfg.broker_node_socket);
    let krl_runner = RealKrlMockSshd::new(true);
    let rt = MockSessionRuntime {
        active: Mutex::new(BTreeMap::new()),
        terminated: Mutex::new(Vec::new()),
        killed_uids: Mutex::new(Vec::new()),
        accepted_delta: 0,
    };

    let res = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("sync succeeds");
    assert_eq!(res.applied_count, 2);
    assert_eq!(res.last_revocation_id, 2);
    assert_eq!(res.total_serials, 1);
    let persisted = read_revocation_state(&cfg.state_dir).unwrap();
    assert_eq!(
        persisted.revoked_serials.into_iter().collect::<Vec<_>>(),
        vec![5002]
    );

    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("broker thread joined");
}

#[test]
fn revocation_and_termination_reject_non_agent_usernames() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);

    let ca_priv = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let ca_pub_str = ca_priv.public_key().to_openssh().unwrap();
    fs::write(&cfg.ca_public_key_file, format!("{ca_pub_str}\n")).unwrap();

    // SystemSessionRuntime must directly reject non-agent usernames.
    assert!(matches!(
        SystemSessionRuntime.terminate_user_sessions("root"),
        Err(NodeError::Permission(_))
    ));
    assert!(matches!(
        SystemSessionRuntime.terminate_user_sessions("thomas"),
        Err(NodeError::Permission(_))
    ));

    let broker_state = Arc::new(Mutex::new(MockBrokerState {
        revocations: vec![
            RevocationEntry {
                id: 1,
                serial: Some(4001),
                user: Some("root".to_owned()),
                tombstone_id: None,
            },
            RevocationEntry {
                id: 2,
                serial: Some(4002),
                user: Some("thomas".to_owned()),
                tombstone_id: None,
            },
            RevocationEntry {
                id: 3,
                serial: Some(4003),
                user: Some("agent-0123456789".to_owned()),
                tombstone_id: None,
            },
        ],
        seen_after_ids: Vec::new(),
        submitted_attestations: Vec::new(),
    }));
    let (shutdown, handle) = spawn_mock_broker(&cfg.broker_node_socket, Arc::clone(&broker_state));

    let broker = UnixBrokerClient::new(&cfg.broker_node_socket);
    let krl_runner = RealKrlMockSshd::new(true);
    let mut active = BTreeMap::new();
    active.insert(
        "agent-0123456789".to_owned(),
        vec![ActiveSession {
            session_id: "s-agent".to_owned(),
            user: "agent-0123456789".to_owned(),
            uid: uid_for("agent-0123456789", &cfg),
            serial: Some(4003),
        }],
    );
    let rt = MockSessionRuntime {
        active: Mutex::new(active),
        terminated: Mutex::new(Vec::new()),
        killed_uids: Mutex::new(Vec::new()),
        accepted_delta: 0,
    };

    let res = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("sync succeeds");
    assert_eq!(res.applied_count, 3);
    assert_eq!(res.terminated_users, vec!["agent-0123456789"]);
    assert_eq!(
        rt.terminated.lock().unwrap().as_slice(),
        &["agent-0123456789"]
    );

    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("broker thread joined");
}

#[test]
fn node_signing_key_loader_enforces_nofollow_and_exact_modes() {
    let tmp = TempDir::new().expect("tempdir");
    let key_path = tmp.path().join("node.key");
    let sk = SigningKey::from_bytes(&[9u8; 32]);
    let key_hex = hex::encode(sk.to_bytes());
    fs::write(&key_path, format!("{key_hex}\n")).unwrap();

    // Symlink to a 0600 key must be rejected.
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    let link_path = tmp.path().join("node-link.key");
    symlink(&key_path, &link_path).unwrap();
    assert!(matches!(
        load_node_signing_key(&link_path, true),
        Err(NodeError::Permission(_))
    ));
    assert!(matches!(
        load_node_signing_key(&link_path, false),
        Err(NodeError::Permission(_))
    ));

    // Reject 0700 and 0644 in strict mode.
    for bad_mode in [0o700, 0o644, 0o660] {
        fs::set_permissions(&key_path, fs::Permissions::from_mode(bad_mode)).unwrap();
        assert!(
            matches!(
                load_node_signing_key(&key_path, true),
                Err(NodeError::Permission(_))
            ),
            "mode {bad_mode:04o} should be rejected"
        );
    }

    // Accept 0600 and 0400 in strict mode.
    for ok_mode in [0o600, 0o400] {
        fs::set_permissions(&key_path, fs::Permissions::from_mode(ok_mode)).unwrap();
        let loaded = load_node_signing_key(&key_path, true)
            .unwrap_or_else(|e| panic!("mode {ok_mode:04o} should succeed: {e}"));
        assert_eq!(loaded.to_bytes(), sk.to_bytes());
    }
    // Restore writable mode so TempDir cleanup always succeeds.
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn userdb_serves_concurrent_connections_while_first_is_idle() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);
    let user = "agent-0123456789";

    let sock_path = tmp.path().join("userdb-concurrent.sock");
    let server = UserDbServer::bind(cfg.clone(), &sock_path).expect("bind userdb");
    let shutdown = server.shutdown_handle();
    let handle = thread::spawn(move || server.serve().expect("serve userdb"));

    // Hold a first connection open and completely idle.
    let _idle_conn = UnixStream::connect(&sock_path).expect("connect idle client");
    thread::sleep(Duration::from_millis(50));

    // A second connection must still be served immediately.
    let mut second = UnixStream::connect(&sock_path).expect("connect second client");
    second
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut req = serde_json::to_vec(&json!({
        "method": "io.systemd.UserDatabase.GetUserRecord",
        "parameters": {
            "userName": user,
            "service": cfg.service_name
        }
    }))
    .unwrap();
    req.push(0);
    second.write_all(&req).unwrap();
    second.flush().unwrap();

    let mut reader = BufReader::new(second);
    let mut resp_bytes = Vec::new();
    reader
        .read_until(0, &mut resp_bytes)
        .expect("second connection should not be blocked by idle first connection");
    assert_eq!(resp_bytes.pop(), Some(0));
    let resp: Value = serde_json::from_slice(&resp_bytes).expect("valid JSON");
    assert_eq!(resp["parameters"]["record"]["userName"], user);
    assert!(resp["parameters"]["record"].get("incomplete").is_none());
    assert_eq!(resp["parameters"]["incomplete"], false);

    drop(_idle_conn);
    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("userdb thread joined");
}

/// Linux errno for `ETXTBSY` ("Text file busy").
const ETXTBSY: i32 = 26;

/// Writes an executable shell script that is safe to run straight away.
///
/// A parallel test can fork a child (for example `ssh-keygen`) while this
/// thread still holds the write descriptor. The child keeps that descriptor
/// until it calls `exec`, so executing the script in that window fails with
/// `ETXTBSY`. The code under test hides spawn errors, which makes the test
/// flaky. After the write, this helper executes the script until the spawn
/// no longer fails with `ETXTBSY`. From then on no child holds a write
/// descriptor, so later runs are safe.
fn write_executable_script(path: &Path, content: &str) {
    fs::write(path, content).expect("write script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod script");
    for _ in 0..200 {
        match Command::new(path).arg("--probe").output() {
            Err(e) if e.raw_os_error() == Some(ETXTBSY) => {
                thread::sleep(Duration::from_millis(10));
            }
            _ => return,
        }
    }
    panic!(
        "script still busy (ETXTBSY) after 200 attempts: {}",
        path.display()
    );
}

#[test]
fn reap_skips_mismatched_uid_and_initialises_journal_cursor_on_first_run() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);
    let user = "agent-0123456789";
    let expected_uid = uid_for(user, &cfg);
    let wrong_uid = if expected_uid == cfg.uid_base {
        cfg.uid_base + 1
    } else {
        cfg.uid_base
    };

    // Write a tampered user record whose UID does not match uid_for(user, cfg).
    let t0 = 1_750_000_000u64;
    let tampered = UserRecord {
        user: user.to_owned(),
        uid: wrong_uid,
        thread: "t1".to_owned(),
        pod: "p1".to_owned(),
        session: "s1".to_owned(),
        approval: "a1".to_owned(),
        serial: "55".to_owned(),
        key_id: "v1".to_owned(),
        node: cfg.node.clone(),
        first_seen: t0,
        last_login: t0,
        expires: t0 + 100,
        login_sessions: Vec::new(),
        uid_probed: false,
    };
    write_user_record(&cfg, &tampered).expect("write tampered record");

    let mut active = BTreeMap::new();
    active.insert(
        user.to_owned(),
        vec![ActiveSession {
            session_id: "99".to_owned(),
            user: user.to_owned(),
            uid: wrong_uid,
            serial: None,
        }],
    );
    let rt = MockSessionRuntime {
        active: Mutex::new(active),
        terminated: Mutex::new(Vec::new()),
        killed_uids: Mutex::new(Vec::new()),
        accepted_delta: 0,
    };

    let summary = run_reap(&cfg, t0 + 300, &rt).expect("reap succeeds");
    assert_eq!(summary.ended_sessions, 0);
    assert_eq!(summary.leftovers_killed, 0);
    assert!(rt.terminated.lock().unwrap().is_empty());
    assert!(rt.killed_uids.lock().unwrap().is_empty());

    // SystemSessionRuntime::kill_leftover_pids must reject out-of-range and protected UIDs.
    assert!(matches!(
        SystemSessionRuntime.kill_leftover_pids(&cfg, 0),
        Err(NodeError::Permission(_))
    ));
    assert!(matches!(
        SystemSessionRuntime.kill_leftover_pids(&cfg, cfg.uid_base - 1),
        Err(NodeError::Permission(_))
    ));
    assert!(matches!(
        SystemSessionRuntime.kill_leftover_pids(&cfg, cfg.uid_base + cfg.uid_range),
        Err(NodeError::Permission(_))
    ));

    // Fake journalctl to test first-run cursor initialisation and subsequent counting.
    let fake_jctl = tmp.path().join("fake-journalctl.sh");
    write_executable_script(
        &fake_jctl,
        "#!/bin/sh\n\
         for arg in \"$@\"; do\n\
           if [ \"$arg\" = \"--show-cursor\" ]; then\n\
             echo 'Accepted publickey for agent-0123456789 from 10.0.0.1 port 1234 ssh2'\n\
             echo '-- cursor: s=initcursor123;i=1;b=beef'\n\
             exit 0\n\
           fi\n\
         done\n\
         echo 'Accepted publickey for agent-0123456789 from 10.0.0.1 port 2345 ssh2'\n\
         echo 'Accepted publickey for agent-abcdef0123 from 10.0.0.1 port 3456 ssh2'\n\
         echo 'Accepted publickey for root from 10.0.0.1 port 4567 ssh2'\n",
    );

    let cursor_path = cfg.state_dir.join("journal.cursor");
    assert!(!cursor_path.exists());

    // First run must initialise cursor (0600) and return 0 without replaying historical logins.
    let first = count_accepted_logins_with_bin(&cfg, &fake_jctl).expect("first cursor init");
    assert_eq!(first, 0);
    assert!(cursor_path.exists());
    assert_eq!(
        fs::read_to_string(&cursor_path).unwrap().trim(),
        "s=initcursor123;i=1;b=beef"
    );
    let cursor_mode = fs::symlink_metadata(&cursor_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(cursor_mode, 0o600);

    // Second run reads new entries since cursor and counts only agent logins.
    let second = count_accepted_logins_with_bin(&cfg, &fake_jctl).expect("second count");
    assert_eq!(second, 2);
}

#[test]
fn principals_handles_existing_valid_home_dir_cleanly() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);
    let now = 1_750_000_000u64;
    let user = "agent-0123456789";
    let home = cfg.home_dir_for(user);

    // Pre-create a valid home directory as if a concurrent first login created it first.
    fs::create_dir_all(&home).unwrap();
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();

    ensure_home_dir(&home, uid_for(user, &cfg), cfg.gid, false)
        .expect("ensure_home_dir succeeds on existing valid directory");

    let key_id = format!(
        "v1,u={user},t=thr-1,p=pod-1,s=ses-1,a=apr-1,e={},n=node-alpha",
        now + 600
    );
    let accepted = run_principals(&cfg, user, &key_id, "88", now, &TestHomeProvisioner)
        .expect("run_principals succeeds on existing home dir");
    assert_eq!(accepted.as_deref(), Some(user));
}

#[test]
fn revocation_sync_applies_spooled_id_zero_entry_without_moving_cursor() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);

    let ca_priv = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let ca_pub_str = ca_priv.public_key().to_openssh().unwrap();
    fs::write(&cfg.ca_public_key_file, format!("{ca_pub_str}\n")).unwrap();

    let broker_state = Arc::new(Mutex::new(MockBrokerState {
        revocations: vec![
            RevocationEntry {
                id: 5,
                serial: Some(5005),
                user: None,
                tombstone_id: None,
            },
            RevocationEntry {
                id: 0,
                serial: Some(7007),
                user: None,
                tombstone_id: None,
            },
        ],
        seen_after_ids: Vec::new(),
        submitted_attestations: Vec::new(),
    }));
    let (shutdown, handle) = spawn_mock_broker(&cfg.broker_node_socket, Arc::clone(&broker_state));
    let broker = UnixBrokerClient::new(&cfg.broker_node_socket);
    let krl_runner = RealKrlMockSshd::new(true);
    let rt = MockSessionRuntime {
        active: Mutex::new(BTreeMap::new()),
        terminated: Mutex::new(Vec::new()),
        killed_uids: Mutex::new(Vec::new()),
        accepted_delta: 0,
    };

    // The id-0 entry is applied, and the cursor follows only the real id.
    let first = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("first sync");
    assert_eq!(first.applied_count, 2);
    assert_eq!(first.last_revocation_id, 5);
    let persisted = read_revocation_state(&cfg.state_dir).unwrap();
    assert!(persisted.revoked_serials.contains(&7007));
    assert!(persisted.revoked_serials.contains(&5005));

    // The spooled entry stays in the list. A repeat poll must not apply it again.
    let second = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("second sync");
    assert_eq!(second.applied_count, 0);
    assert_eq!(second.last_revocation_id, 5);

    // The spool flushes: the same serial now has a real id. The cursor moves once.
    {
        let mut st = broker_state.lock().unwrap();
        st.revocations.retain(|r| r.id != 0);
        st.revocations.push(RevocationEntry {
            id: 6,
            serial: Some(7007),
            user: None,
            tombstone_id: None,
        });
    }
    let third = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("third sync");
    assert_eq!(third.applied_count, 1);
    assert_eq!(third.last_revocation_id, 6);
    let fourth = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("fourth sync");
    assert_eq!(fourth.applied_count, 0);
    assert_eq!(
        read_revocation_state(&cfg.state_dir)
            .unwrap()
            .revoked_serials
            .len(),
        2
    );

    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("broker thread joined");
}

#[test]
fn revocation_sync_applies_spooled_entry_on_fresh_node_with_zero_cursor() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);

    let ca_priv = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let ca_pub_str = ca_priv.public_key().to_openssh().unwrap();
    fs::write(&cfg.ca_public_key_file, format!("{ca_pub_str}\n")).unwrap();

    let broker_state = Arc::new(Mutex::new(MockBrokerState {
        revocations: vec![RevocationEntry {
            id: 0,
            serial: Some(9009),
            user: None,
            tombstone_id: None,
        }],
        seen_after_ids: Vec::new(),
        submitted_attestations: Vec::new(),
    }));
    let (shutdown, handle) = spawn_mock_broker(&cfg.broker_node_socket, Arc::clone(&broker_state));
    let broker = UnixBrokerClient::new(&cfg.broker_node_socket);
    let krl_runner = RealKrlMockSshd::new(true);
    let rt = MockSessionRuntime {
        active: Mutex::new(BTreeMap::new()),
        terminated: Mutex::new(Vec::new()),
        killed_uids: Mutex::new(Vec::new()),
        accepted_delta: 0,
    };

    let res = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("sync");
    assert_eq!(res.applied_count, 1);
    assert_eq!(res.last_revocation_id, 0);
    assert_eq!(res.total_serials, 1);

    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("broker thread joined");
}

#[test]
fn revocation_sync_applies_spooled_pod_tombstone_by_user_without_moving_cursor() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);

    let ca_priv = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let ca_pub_str = ca_priv.public_key().to_openssh().unwrap();
    fs::write(&cfg.ca_public_key_file, format!("{ca_pub_str}\n")).unwrap();

    let user = "agent-0123456789";
    let other = "agent-abcdef0123";
    for (name, serial) in [(user, "41"), (other, "43")] {
        let rec = UserRecord {
            user: name.to_owned(),
            uid: uid_for(name, &cfg),
            thread: "t1".to_owned(),
            pod: "p1".to_owned(),
            session: "s1".to_owned(),
            approval: "a1".to_owned(),
            serial: serial.to_owned(),
            key_id: "v1".to_owned(),
            node: cfg.node.clone(),
            first_seen: 1_750_000_000,
            last_login: 1_750_000_000,
            expires: 1_750_000_100,
            login_sessions: Vec::new(),
            uid_probed: false,
        };
        write_user_record(&cfg, &rec).expect("write record");
    }

    let broker_state = Arc::new(Mutex::new(MockBrokerState {
        revocations: vec![RevocationEntry {
            id: 0,
            serial: None,
            user: Some(user.to_owned()),
            tombstone_id: Some("tomb-1".to_owned()),
        }],
        seen_after_ids: Vec::new(),
        submitted_attestations: Vec::new(),
    }));
    let (shutdown, handle) = spawn_mock_broker(&cfg.broker_node_socket, Arc::clone(&broker_state));
    let broker = UnixBrokerClient::new(&cfg.broker_node_socket);
    let krl_runner = RealKrlMockSshd::new(true);
    let rt = MockSessionRuntime {
        active: Mutex::new(BTreeMap::new()),
        terminated: Mutex::new(Vec::new()),
        killed_uids: Mutex::new(Vec::new()),
        accepted_delta: 0,
    };

    let first = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("first sync");
    assert_eq!(first.last_revocation_id, 0);
    assert_eq!(first.terminated_users, vec![user.to_owned()]);
    let persisted = read_revocation_state(&cfg.state_dir).unwrap();
    assert!(persisted.revoked_serials.contains(&41));
    assert!(!persisted.revoked_serials.contains(&43));
    assert_eq!(persisted.last_revocation_id, 0);

    // A repeat poll applies no serial twice.
    let second = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("second sync");
    assert_eq!(second.applied_count, 0);
    assert_eq!(second.last_revocation_id, 0);
    assert!(
        second.terminated_users.is_empty(),
        "a repeat poll must not end sessions again"
    );

    // The spool flushes: a real entry with an id applies once.
    {
        let mut st = broker_state.lock().unwrap();
        st.revocations.clear();
        st.revocations.push(RevocationEntry {
            id: 9,
            serial: None,
            user: Some(user.to_owned()),
            tombstone_id: Some("tomb-1".to_owned()),
        });
    }
    let third = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("third sync");
    assert_eq!(third.applied_count, 1);
    assert_eq!(third.last_revocation_id, 9);
    let fourth = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("fourth sync");
    assert_eq!(fourth.applied_count, 0);

    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("broker thread joined");
}

fn spooled_user_record(cfg: &NodeConfig, user: &str, session: &str, serial: &str) {
    let rec = UserRecord {
        user: user.to_owned(),
        uid: uid_for(user, cfg),
        thread: "t1".to_owned(),
        pod: "p1".to_owned(),
        session: session.to_owned(),
        approval: "a1".to_owned(),
        serial: serial.to_owned(),
        key_id: "v1".to_owned(),
        node: cfg.node.clone(),
        first_seen: 1_750_000_000,
        last_login: 1_750_000_000,
        expires: 1_750_000_100,
        login_sessions: Vec::new(),
        uid_probed: false,
    };
    write_user_record(cfg, &rec).expect("write record");
}

fn write_test_ca(cfg: &NodeConfig) {
    let ca_priv = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let ca_pub_str = ca_priv.public_key().to_openssh().unwrap();
    fs::write(&cfg.ca_public_key_file, format!("{ca_pub_str}\n")).unwrap();
}

fn idle_session_runtime() -> MockSessionRuntime {
    MockSessionRuntime {
        active: Mutex::new(BTreeMap::new()),
        terminated: Mutex::new(Vec::new()),
        killed_uids: Mutex::new(Vec::new()),
        accepted_delta: 0,
    }
}

#[test]
fn revocation_sync_repeat_poll_of_serial_entry_with_user_ends_no_sessions() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);
    write_test_ca(&cfg);
    let user = "agent-0123456789";
    let broker_state = Arc::new(Mutex::new(MockBrokerState {
        revocations: vec![RevocationEntry {
            id: 0,
            serial: Some(7007),
            user: Some(user.to_owned()),
            tombstone_id: Some("tomb-s".to_owned()),
        }],
        seen_after_ids: Vec::new(),
        submitted_attestations: Vec::new(),
    }));
    let (shutdown, handle) = spawn_mock_broker(&cfg.broker_node_socket, Arc::clone(&broker_state));
    let broker = UnixBrokerClient::new(&cfg.broker_node_socket);
    let krl_runner = RealKrlMockSshd::new(true);
    let rt = idle_session_runtime();

    let first = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("first sync");
    assert_eq!(first.applied_count, 1);
    assert_eq!(first.terminated_users, vec![user.to_owned()]);
    for _ in 0..2 {
        let again = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("repeat sync");
        assert_eq!(again.applied_count, 0);
        assert!(
            again.terminated_users.is_empty(),
            "repeat poll ended sessions"
        );
    }

    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("broker thread joined");
}

#[test]
fn revocation_sync_user_only_entry_catches_a_reconnect_with_a_new_certificate() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);
    write_test_ca(&cfg);
    let user = "agent-0123456789";
    spooled_user_record(&cfg, user, "s1", "41");
    let broker_state = Arc::new(Mutex::new(MockBrokerState {
        revocations: vec![RevocationEntry {
            id: 0,
            serial: None,
            user: Some(user.to_owned()),
            tombstone_id: Some("tomb-u".to_owned()),
        }],
        seen_after_ids: Vec::new(),
        submitted_attestations: Vec::new(),
    }));
    let (shutdown, handle) = spawn_mock_broker(&cfg.broker_node_socket, Arc::clone(&broker_state));
    let broker = UnixBrokerClient::new(&cfg.broker_node_socket);
    let krl_runner = RealKrlMockSshd::new(true);
    let rt = idle_session_runtime();

    let first = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("first sync");
    assert_eq!(first.terminated_users, vec![user.to_owned()]);
    let second = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("second sync");
    assert!(second.terminated_users.is_empty());

    // The pod logs in again with another certificate: the next poll catches it once.
    spooled_user_record(&cfg, user, "s1", "44");
    let third = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("third sync");
    assert_eq!(third.applied_count, 1);
    assert_eq!(third.terminated_users, vec![user.to_owned()]);
    let persisted = read_revocation_state(&cfg.state_dir).unwrap();
    assert!(persisted.revoked_serials.contains(&41));
    assert!(persisted.revoked_serials.contains(&44));
    let fourth = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("fourth sync");
    assert!(fourth.terminated_users.is_empty());

    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("broker thread joined");
}

#[test]
fn revocation_sync_spooled_entry_without_user_leaves_a_healthy_session_alone() {
    // The broker sends no user for a session-scoped revoke with no serial. A healthy session
    // s2 of the same pod keeps its serial and is not ended.
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);
    write_test_ca(&cfg);
    let user = "agent-0123456789";
    spooled_user_record(&cfg, user, "s2", "50");
    let broker_state = Arc::new(Mutex::new(MockBrokerState {
        revocations: vec![RevocationEntry {
            id: 0,
            serial: None,
            user: None,
            tombstone_id: Some("tomb-s1".to_owned()),
        }],
        seen_after_ids: Vec::new(),
        submitted_attestations: Vec::new(),
    }));
    let (shutdown, handle) = spawn_mock_broker(&cfg.broker_node_socket, Arc::clone(&broker_state));
    let broker = UnixBrokerClient::new(&cfg.broker_node_socket);
    let krl_runner = RealKrlMockSshd::new(true);
    let rt = idle_session_runtime();

    for _ in 0..2 {
        let res = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("sync");
        assert_eq!(res.applied_count, 0);
        assert!(res.terminated_users.is_empty());
    }
    let persisted = read_revocation_state(&cfg.state_dir).unwrap();
    assert!(!persisted.revoked_serials.contains(&50));

    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("broker thread joined");
}

#[test]
fn revocation_sync_reads_user_records_once_for_many_spooled_entries() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);
    write_test_ca(&cfg);
    let users: Vec<String> = (0..300).map(|i| format!("agent-{i:010x}")).collect();
    for (i, u) in users.iter().enumerate() {
        spooled_user_record(&cfg, u, "s1", &format!("{}", 1000 + i));
    }
    let entries: Vec<RevocationEntry> = (0..2000)
        .map(|i| RevocationEntry {
            id: 0,
            serial: None,
            user: Some(users[i % users.len()].clone()),
            tombstone_id: Some(format!("tomb-{i}")),
        })
        .collect();
    let broker_state = Arc::new(Mutex::new(MockBrokerState {
        revocations: entries,
        seen_after_ids: Vec::new(),
        submitted_attestations: Vec::new(),
    }));
    let (shutdown, handle) = spawn_mock_broker(&cfg.broker_node_socket, Arc::clone(&broker_state));
    let broker = UnixBrokerClient::new(&cfg.broker_node_socket);
    let krl_runner = RealKrlMockSshd::new(true);
    let rt = idle_session_runtime();

    let t0 = std::time::Instant::now();
    let first = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("first sync");
    let first_time = t0.elapsed();
    let t1 = std::time::Instant::now();
    let second = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("second sync");
    let second_time = t1.elapsed();
    eprintln!("2000 entries, 300 records: first {first_time:?}, repeat {second_time:?}");
    assert_eq!(first.applied_count, 300);
    assert_eq!(first.terminated_users.len(), 300);
    assert_eq!(second.applied_count, 0);
    assert!(second.terminated_users.is_empty());
    assert!(
        first_time < Duration::from_secs(3),
        "first poll {first_time:?}"
    );
    assert!(
        second_time < Duration::from_secs(3),
        "repeat poll {second_time:?}"
    );

    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("broker thread joined");
}

#[test]
fn unix_broker_client_paginates_db_and_spooled_revocations_past_page_one() {
    // B1 regression: `UnixBrokerClient::list_revocations` must loop over `has_more`, advancing
    // BOTH `after_id` (`next_cursor`) AND `spool_cursor` (`next_spool_cursor`), so spooled
    // revocations past page 1 (>256 entries) are delivered to the node and applied to the KRL.
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);
    write_test_ca(&cfg);

    let sock = cfg.broker_node_socket.clone();
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_srv = Arc::clone(&shutdown);
    let seen_requests = Arc::new(Mutex::new(Vec::new()));
    let seen_srv = Arc::clone(&seen_requests);

    // Build 3 DB revocations (ids 1..=3) + 270 spooled revocations (id=0, serials 20_000..20_270).
    // Serve at most 100 entries per page so pagination spans multiple DB and spool pages.
    let listener = UnixListener::bind(&sock).expect("bind paged mock broker");
    listener.set_nonblocking(true).expect("nonblocking");
    let handle = thread::spawn(move || {
        let db_entries: Vec<RevocationEntry> = (1..=3u64)
            .map(|id| RevocationEntry {
                id,
                serial: Some(10_000 + id),
                user: None,
                tombstone_id: Some(format!("db-{id}")),
            })
            .collect();
        let spooled_entries: Vec<(String, RevocationEntry)> = (0..270usize)
            .map(|i| {
                let cursor_key = format!("000001-{i:06}-sp-{i:04}.json");
                let entry = RevocationEntry {
                    id: 0,
                    serial: Some(20_000 + i as u64),
                    user: None,
                    tombstone_id: Some(format!("sp-{i:04}")),
                };
                (cursor_key, entry)
            })
            .collect();

        while !shutdown_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        continue;
                    }
                    let req: Value = serde_json::from_str(&line).unwrap();
                    let after_id = req["after_id"].as_u64().unwrap_or(0);
                    let spool_cursor = req
                        .get("spool_cursor")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    seen_srv
                        .lock()
                        .unwrap()
                        .push((after_id, spool_cursor.clone()));

                    const PAGE_SIZE: usize = 100;
                    let mut page = Vec::new();
                    let mut next_cursor = after_id;
                    let mut has_more = false;
                    let mut next_spool_cursor = spool_cursor.clone();

                    for e in db_entries.iter().filter(|e| e.id > after_id) {
                        if page.len() >= PAGE_SIZE {
                            has_more = true;
                            break;
                        }
                        next_cursor = next_cursor.max(e.id);
                        page.push(e.clone());
                    }
                    if !has_more {
                        let mut spool_truncated = false;
                        for (key, e) in &spooled_entries {
                            if spool_cursor.as_deref().is_some_and(|c| key.as_str() <= c) {
                                continue;
                            }
                            if page.len() >= PAGE_SIZE {
                                has_more = true;
                                spool_truncated = true;
                                break;
                            }
                            next_spool_cursor = Some(key.clone());
                            page.push(e.clone());
                        }
                        if !spool_truncated {
                            next_spool_cursor = None;
                        }
                    }

                    let resp = json!({
                        "ok": true,
                        "revocations": page,
                        "has_more": has_more,
                        "next_cursor": next_cursor,
                        "next_spool_cursor": next_spool_cursor,
                    });
                    let mut out = serde_json::to_vec(&resp).unwrap();
                    out.push(b'\n');
                    let mut writer = stream;
                    let _ = writer.write_all(&out);
                    let _ = writer.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let broker = UnixBrokerClient::new(&sock);
    let krl_runner = RealKrlMockSshd::new(true);
    let rt = idle_session_runtime();
    let res = sync_revocations_once(&cfg, &broker, &krl_runner, &rt).expect("paged sync");
    assert_eq!(res.last_revocation_id, 3);
    assert_eq!(
        res.total_serials, 273,
        "must apply all 3 DB + 270 spooled serials"
    );

    let persisted = read_revocation_state(&cfg.state_dir).unwrap();
    assert!(
        persisted.revoked_serials.contains(&20_269),
        "last spooled entry past page 1 (>256) must be in KRL state"
    );

    let reqs = seen_requests.lock().unwrap().clone();
    assert_eq!(
        reqs.len(),
        3,
        "273 entries at 100/page must take 3 paged RPC calls"
    );
    assert_eq!(reqs[0], (0, None));
    assert_eq!(reqs[1].0, 3);
    assert!(reqs[1].1.is_some(), "second page must send spool_cursor");
    assert_eq!(reqs[2].0, 3);
    assert!(
        reqs[2].1 > reqs[1].1,
        "third page must advance spool_cursor"
    );

    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("paged mock broker joined");
}

#[test]
fn unix_broker_client_stops_when_broker_fails_to_advance_cursors() {
    // B1 safety cap regression: a misbehaving broker returning `has_more: true` without
    // advancing `next_cursor` or `next_spool_cursor` must terminate cleanly instead of looping.
    let tmp = TempDir::new().expect("tempdir");
    let sock = tmp.path().join("stuck-broker.sock");
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_srv = Arc::clone(&shutdown);
    let calls = Arc::new(Mutex::new(0usize));
    let calls_srv = Arc::clone(&calls);

    let listener = UnixListener::bind(&sock).expect("bind stuck broker");
    listener.set_nonblocking(true).expect("nonblocking");
    let handle = thread::spawn(move || {
        while !shutdown_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        continue;
                    }
                    *calls_srv.lock().unwrap() += 1;
                    let resp = json!({
                        "ok": true,
                        "revocations": [{"id": 0, "serial": 4242}],
                        "has_more": true,
                        "next_cursor": 0,
                        "next_spool_cursor": null
                    });
                    let mut out = serde_json::to_vec(&resp).unwrap();
                    out.push(b'\n');
                    let mut writer = stream;
                    let _ = writer.write_all(&out);
                    let _ = writer.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let broker = UnixBrokerClient::new(&sock);
    let feed = keywarden_node::BrokerClient::list_revocations(&broker, 0, Some("node-alpha"))
        .expect("client must terminate on non-advancing cursor");
    assert_eq!(feed.entries.len(), 1);
    assert!(
        feed.incomplete,
        "stalled cursor with has_more=true must mark feed incomplete"
    );
    assert_eq!(
        *calls.lock().unwrap(),
        1,
        "must stop immediately when neither cursor advances"
    );

    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("stuck broker joined");
}

#[test]
fn loginctl_failures_return_errors_and_never_swallow() {
    let tmp = TempDir::new().expect("tempdir");
    let user = "agent-0123456789";

    // Missing loginctl binary must return Command error on all operations.
    let missing_rt = CommandSessionRuntime::new(tmp.path().join("does-not-exist-loginctl"));
    assert!(matches!(
        missing_rt.list_active_sessions(),
        Err(NodeError::Command(_))
    ));
    assert!(matches!(
        missing_rt.terminate_session(user, "s1"),
        Err(NodeError::Command(_))
    ));
    assert!(matches!(
        missing_rt.terminate_user_sessions(user),
        Err(NodeError::Command(_))
    ));

    // Non-zero exit from `list-sessions` must return an error, never Ok(empty).
    let fail_list = tmp.path().join("fail-list-loginctl.sh");
    write_executable_script(
        &fail_list,
        "#!/bin/sh\n\
         echo 'dbus unavailable' >&2\n\
         exit 1\n",
    );
    let fail_list_rt = CommandSessionRuntime::new(&fail_list);
    assert!(matches!(
        fail_list_rt.list_active_sessions(),
        Err(NodeError::Command(_))
    ));
    assert!(matches!(
        fail_list_rt.terminate_user_sessions(user),
        Err(NodeError::Command(_))
    ));

    // Partial termination failure where terminate-session fails for s2 and terminate-user also fails.
    let partial_fail = tmp.path().join("partial-fail-loginctl.sh");
    write_executable_script(
        &partial_fail,
        "#!/bin/sh\n\
         case \"$1\" in\n\
           list-sessions)\n\
             echo 's1 340402 agent-0123456789'\n\
             echo 's2 340402 agent-0123456789'\n\
             exit 0\n\
             ;;\n\
           terminate-session)\n\
             if [ \"$2\" = \"s1\" ]; then exit 0; fi\n\
             echo 'permission denied on s2' >&2\n\
             exit 1\n\
             ;;\n\
           terminate-user)\n\
             echo 'terminate-user failed' >&2\n\
             exit 1\n\
             ;;\n\
           *)\n\
             exit 1\n\
             ;;\n\
         esac\n",
    );
    let partial_rt = CommandSessionRuntime::new(&partial_fail);
    let active = partial_rt.list_active_sessions().expect("list succeeds");
    assert_eq!(active.get(user).map(Vec::len), Some(2));
    assert!(matches!(
        partial_rt.terminate_user_sessions(user),
        Err(NodeError::Command(_))
    ));
}

#[test]
fn revocation_sync_persists_pending_termination_and_retries_until_confirmed() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);
    write_test_ca(&cfg);

    let user = "agent-0123456789";
    let fail_flag = tmp.path().join("fail_terminate.flag");
    let active_flag = tmp.path().join("session_active.flag");
    fs::write(&fail_flag, "1").unwrap();
    fs::write(&active_flag, "1").unwrap();

    // Fake loginctl: while fail_flag exists, terminate-session fails and the session stays active.
    // Once fail_flag is removed, terminate-session removes active_flag and succeeds.
    let fake_loginctl = tmp.path().join("flaky-loginctl.sh");
    write_executable_script(
        &fake_loginctl,
        &format!(
            "#!/bin/sh\n\
             case \"$1\" in\n\
               list-sessions)\n\
                 if [ -f '{active}' ]; then\n\
                   echo 'sess-42 340402 {user}'\n\
                 fi\n\
                 exit 0\n\
                 ;;\n\
               terminate-session)\n\
                 if [ -f '{fail}' ]; then\n\
                   echo 'logind transient failure' >&2\n\
                   exit 1\n\
                 fi\n\
                 rm -f '{active}'\n\
                 exit 0\n\
                 ;;\n\
               terminate-user)\n\
                 if [ -f '{fail}' ]; then\n\
                   echo 'logind transient failure' >&2\n\
                   exit 1\n\
                 fi\n\
                 rm -f '{active}'\n\
                 exit 0\n\
                 ;;\n\
               show-session)\n\
                 exit 1\n\
                 ;;\n\
             esac\n",
            active = active_flag.display(),
            fail = fail_flag.display(),
            user = user,
        ),
    );
    let rt = CommandSessionRuntime::new(&fake_loginctl);

    let broker_state = Arc::new(Mutex::new(MockBrokerState {
        revocations: vec![RevocationEntry {
            id: 7,
            serial: Some(7007),
            user: Some(user.to_owned()),
            tombstone_id: None,
        }],
        seen_after_ids: Vec::new(),
        submitted_attestations: Vec::new(),
    }));
    let (shutdown, handle) = spawn_mock_broker(&cfg.broker_node_socket, Arc::clone(&broker_state));
    let broker = UnixBrokerClient::new(&cfg.broker_node_socket);
    let krl_runner = RealKrlMockSshd::new(true);

    // Tick 1: loginctl fails -> sync returns Err, KRL has serial 7007, pending termination is
    // persisted durably, and last_revocation_id does NOT advance to 7.
    let now = 1_750_000_000u64;
    let first = sync_revocations_once_at(&cfg, &broker, &krl_runner, &rt, now);
    assert!(
        matches!(first, Err(NodeError::Command(_))),
        "expected Command error when loginctl fails, got {first:?}"
    );
    let persisted = read_revocation_state(&cfg.state_dir).unwrap();
    assert!(persisted.revoked_serials.contains(&7007));
    assert_eq!(
        persisted.last_revocation_id, 6,
        "cursor must not advance past unconfirmed revocation id 7"
    );
    assert_eq!(persisted.pending_terminations.len(), 1);
    assert!(cfg.revoked_keys_file.exists());

    // Tick 2: loginctl recovers -> pending termination is retried, verified gone, cleared, and
    // cursor advances cleanly to 7.
    fs::remove_file(&fail_flag).unwrap();
    let second = sync_revocations_once_at(&cfg, &broker, &krl_runner, &rt, now + 10)
        .expect("second sync succeeds once loginctl recovers");
    assert_eq!(second.last_revocation_id, 7);
    assert_eq!(second.pending_terminations, 0);
    assert_eq!(second.terminated_users, vec![user]);
    assert!(!active_flag.exists());

    let persisted_after = read_revocation_state(&cfg.state_dir).unwrap();
    assert_eq!(persisted_after.last_revocation_id, 7);
    assert!(persisted_after.pending_terminations.is_empty());
    assert_eq!(persisted_after.last_sync_ok_timestamp, now + 10);

    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("broker thread joined");
}

#[test]
fn serial_scoped_revocation_targets_linked_session_and_spares_other_valid_serial() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);
    write_test_ca(&cfg);

    let now = 1_750_000_000u64;
    let user = "agent-0123456789";
    let uid = uid_for(user, &cfg);

    // Session A logs in first with serial 101, then Session B logs in later with serial 202.
    let kid_a = format!(
        "v1,u={user},t=t1,p=p1,s=ses-a,a=a1,e={},n=node-alpha",
        now + 1800
    );
    let kid_b = format!(
        "v1,u={user},t=t1,p=p1,s=ses-b,a=a2,e={},n=node-alpha",
        now + 1800
    );
    run_principals(&cfg, user, &kid_a, "101", now, &TestHomeProvisioner).unwrap();
    run_principals(&cfg, user, &kid_b, "202", now + 10, &TestHomeProvisioner).unwrap();

    // Bind OS logind session IDs to their respective certificate serials.
    assert!(bind_os_session_serial(&cfg, user, 101, "os-session-a").unwrap());
    assert!(bind_os_session_serial(&cfg, user, 202, "os-session-b").unwrap());

    let rec = read_user_record(&cfg, user).unwrap().unwrap();
    assert_eq!(rec.serial, "202");
    assert_eq!(rec.login_sessions.len(), 2);

    let mut active = BTreeMap::new();
    active.insert(
        user.to_owned(),
        vec![
            ActiveSession {
                session_id: "os-session-a".to_owned(),
                user: user.to_owned(),
                uid,
                serial: None, // Resolved via UserRecord.login_sessions binding!
            },
            ActiveSession {
                session_id: "os-session-b".to_owned(),
                user: user.to_owned(),
                uid,
                serial: None,
            },
        ],
    );
    let rt = MockSessionRuntime {
        active: Mutex::new(active),
        terminated: Mutex::new(Vec::new()),
        killed_uids: Mutex::new(Vec::new()),
        accepted_delta: 0,
    };

    // Revoke ONLY serial 101 (with user omitted, forcing serial lookup in UserRecord.login_sessions).
    let broker_state = Arc::new(Mutex::new(MockBrokerState {
        revocations: vec![RevocationEntry {
            id: 1,
            serial: Some(101),
            user: None,
            tombstone_id: None,
        }],
        seen_after_ids: Vec::new(),
        submitted_attestations: Vec::new(),
    }));
    let (shutdown, handle) = spawn_mock_broker(&cfg.broker_node_socket, Arc::clone(&broker_state));
    let broker = UnixBrokerClient::new(&cfg.broker_node_socket);
    let krl_runner = RealKrlMockSshd::new(true);

    let res = sync_revocations_once_at(&cfg, &broker, &krl_runner, &rt, now + 20)
        .expect("serial-scoped revocation succeeds");
    assert_eq!(res.terminated_users, vec![user]);

    // Session A (serial 101) MUST be terminated; Session B (serial 202) MUST stay alive!
    let remaining = rt.list_active_sessions().unwrap();
    let user_sessions = remaining.get(user).expect("session B must remain active");
    assert_eq!(user_sessions.len(), 1);
    assert_eq!(user_sessions[0].session_id, "os-session-b");

    // Now send a pod/user-wide revocation (serial: None, user: Some(user)) -> terminates Session B.
    broker_state
        .lock()
        .unwrap()
        .revocations
        .push(RevocationEntry {
            id: 2,
            serial: None,
            user: Some(user.to_owned()),
            tombstone_id: None,
        });
    let res2 = sync_revocations_once_at(&cfg, &broker, &krl_runner, &rt, now + 30)
        .expect("pod-wide revocation succeeds");
    assert_eq!(res2.terminated_users, vec![user]);
    assert!(!rt.list_active_sessions().unwrap().contains_key(user));

    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("broker thread joined");
}

#[test]
fn revocation_sync_sends_node_name_handles_incomplete_and_gates_attestation() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);
    write_test_ca(&cfg);

    let sk = SigningKey::from_bytes(&[9u8; 32]);
    let ca_fp = keywarden_node::daemon::read_openssh_pubkey_fingerprint(&cfg.ca_public_key_file)
        .expect("read test CA fp");
    let mut ring = NodeKeyRing::new();
    ring.insert_bytes(&cfg.node, sk.verifying_key().to_bytes())
        .unwrap();

    // Custom mock broker that records `node` and toggles `incomplete`.
    let seen_nodes: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let incomplete_flag = Arc::new(AtomicBool::new(true));
    let listener = UnixListener::bind(&cfg.broker_node_socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = Arc::clone(&shutdown);
    let seen_nodes_clone = Arc::clone(&seen_nodes);
    let incomplete_clone = Arc::clone(&incomplete_flag);
    let handle = thread::spawn(move || {
        while !shutdown_clone.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let mut writer = stream.try_clone().unwrap();
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        continue;
                    }
                    let req: Value = serde_json::from_str(&line).unwrap();
                    let resp = match req["op"].as_str() {
                        Some("list_revocations") => {
                            let node = req.get("node").and_then(Value::as_str).map(str::to_owned);
                            seen_nodes_clone.lock().unwrap().push(node);
                            let inc = incomplete_clone.load(Ordering::Relaxed);
                            json!({
                                "ok": true,
                                "revocations": [{ "id": 5, "serial": 5005, "user": null }],
                                "has_more": false,
                                "next_cursor": 5,
                                "incomplete": inc
                            })
                        }
                        Some("submit_attestation") => json!({ "ok": true }),
                        _ => json!({ "ok": false, "error": "unknown" }),
                    };
                    let mut out = serde_json::to_vec(&resp).unwrap();
                    out.push(b'\n');
                    let _ = writer.write_all(&out);
                    let _ = writer.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let broker = UnixBrokerClient::new(&cfg.broker_node_socket);
    let krl_runner = RealKrlMockSshd::new(true);
    let rt = idle_session_runtime();
    let t0 = 1_750_000_000u64;

    // Tick 1: broker returns `incomplete: true` -> node name sent, serial applied to KRL, but DB
    // cursor does NOT advance past 0.
    let res1 = sync_revocations_once_at(&cfg, &broker, &krl_runner, &rt, t0).unwrap();
    assert!(res1.incomplete);
    assert_eq!(res1.last_revocation_id, 0);
    assert_eq!(
        seen_nodes.lock().unwrap().as_slice(),
        &[Some("node-alpha".to_owned())]
    );
    let rev1 = read_revocation_state(&cfg.state_dir).unwrap();
    assert!(rev1.revoked_serials.contains(&5005));
    assert_eq!(rev1.last_revocation_id, 0);
    assert!(rev1.last_sync_incomplete);

    // Attestation while incomplete MUST fail eligibility.
    let now_dt = OffsetDateTime::from_unix_timestamp(t0 as i64).unwrap();
    let att1 = attest_once(
        &cfg,
        &sk,
        &StubProber {
            ca_fingerprint: ca_fp.clone(),
        },
        &broker,
        now_dt,
    )
    .unwrap();
    assert!(!att1.revocation_sync_healthy);
    assert!(!att1.attestation.revoked_keys_readable);
    assert!(verify_attestation(
        &att1.token,
        &ring,
        &ca_fp,
        now_dt,
        DEFAULT_ATTESTATION_MAX_AGE_SECONDS,
        DEFAULT_ATTESTATION_SKEW_SECONDS,
    )
    .is_err());
    let att_state1 = read_attestation_state(&cfg.state_dir).unwrap();
    assert!(att_state1.revocation_sync_incomplete);
    assert!(!att_state1.revocation_sync_healthy);

    // Tick 2: broker returns `incomplete: false` -> cursor advances to 5 and sync is healthy.
    incomplete_flag.store(false, Ordering::Relaxed);
    let res2 = sync_revocations_once_at(&cfg, &broker, &krl_runner, &rt, t0 + 10).unwrap();
    assert!(!res2.incomplete);
    assert_eq!(res2.last_revocation_id, 5);

    let now2 = OffsetDateTime::from_unix_timestamp((t0 + 15) as i64).unwrap();
    let att2 = attest_once(
        &cfg,
        &sk,
        &StubProber {
            ca_fingerprint: ca_fp.clone(),
        },
        &broker,
        now2,
    )
    .unwrap();
    assert!(att2.revocation_sync_healthy);
    assert_eq!(att2.revocation_cursor, 5);
    assert_eq!(att2.revocation_sync_age_seconds, Some(5));
    assert!(att2.attestation.revoked_keys_readable);
    verify_attestation(
        &att2.token,
        &ring,
        &ca_fp,
        now2,
        DEFAULT_ATTESTATION_MAX_AGE_SECONDS,
        DEFAULT_ATTESTATION_SKEW_SECONDS,
    )
    .expect("healthy attestation must verify");

    // Stale sync (past max_revocation_sync_age_seconds) MUST fail eligibility.
    let stale_dt = OffsetDateTime::from_unix_timestamp(
        (t0 + 10 + cfg.max_revocation_sync_age_seconds + 5) as i64,
    )
    .unwrap();
    let att3 = attest_once(
        &cfg,
        &sk,
        &StubProber {
            ca_fingerprint: ca_fp.clone(),
        },
        &broker,
        stale_dt,
    )
    .unwrap();
    assert!(!att3.revocation_sync_healthy);
    assert!(!att3.attestation.revoked_keys_readable);
    assert!(verify_attestation(
        &att3.token,
        &ring,
        &ca_fp,
        stale_dt,
        DEFAULT_ATTESTATION_MAX_AGE_SECONDS,
        DEFAULT_ATTESTATION_SKEW_SECONDS,
    )
    .is_err());

    shutdown.store(true, Ordering::Relaxed);
    handle.join().expect("broker thread joined");
}

#[test]
fn uid_allocation_avoids_passwd_and_state_collisions_and_prunes_safely() {
    let tmp = TempDir::new().expect("tempdir");
    let mut cfg = test_config(&tmp);
    cfg.uid_base = 200_000;
    cfg.uid_range = 4;
    cfg.user_record_retention_seconds = 120;
    cfg.passwd_file = tmp.path().join("passwd");

    let user_a = "agent-0123456789";
    let user_b = "agent-abcdef0123";
    let base_uid_a = uid_for(user_a, &cfg);

    // Put user_a's hash UID into /etc/passwd so allocation must probe to avoid collision.
    fs::write(
        &cfg.passwd_file,
        format!("root:x:0:0:root:/root:/bin/sh\nhostuser:x:{base_uid_a}:1000::/home/h:/bin/sh\n"),
    )
    .unwrap();
    let host_uids = read_passwd_uids(&cfg.passwd_file).unwrap();
    assert!(host_uids.contains(&base_uid_a));

    let t0 = 1_750_000_000u64;
    let kid_a = format!(
        "v1,u={user_a},t=t1,p=p1,s=s1,a=a1,e={},n=node-alpha",
        t0 + 1800
    );
    run_principals(&cfg, user_a, &kid_a, "1", t0, &TestHomeProvisioner).unwrap();

    let rec_a = read_user_record(&cfg, user_a).unwrap().unwrap();
    assert_ne!(
        rec_a.uid, base_uid_a,
        "must not collide with /etc/passwd UID"
    );
    assert!(rec_a.uid_probed);

    // Even if /etc/passwd entry disappears later, existing user MUST keep its UID (migration-safe).
    fs::write(&cfg.passwd_file, "root:x:0:0:root:/root:/bin/sh\n").unwrap();
    let kid_a2 = format!(
        "v1,u={user_a},t=t1,p=p1,s=s2,a=a2,e={},n=node-alpha",
        t0 + 1800
    );
    run_principals(&cfg, user_a, &kid_a2, "2", t0 + 10, &TestHomeProvisioner).unwrap();
    let rec_a2 = read_user_record(&cfg, user_a).unwrap().unwrap();
    assert_eq!(rec_a2.uid, rec_a.uid);

    // Varlink userdb must return the persisted probed UID.
    let sock = tmp.path().join("userdb.sock");
    let server = UserDbServer::bind(cfg.clone(), &sock).unwrap();
    let srv_shutdown = server.shutdown_handle();
    let srv_handle = thread::spawn(move || server.serve().unwrap());
    let resp = varlink_call(
        &sock,
        &json!({
            "method": "io.systemd.UserDatabase.GetUserRecord",
            "parameters": { "userName": user_a, "service": cfg.service_name }
        }),
    );
    assert_eq!(resp["parameters"]["record"]["uid"], rec_a.uid);
    srv_shutdown.store(true, Ordering::Relaxed);
    srv_handle.join().unwrap();

    // Another user cannot be allocated user_a's active UID.
    let uid_b = allocate_uid_for(
        user_b,
        &cfg,
        std::slice::from_ref(&rec_a2),
        &BTreeSet::new(),
    )
    .unwrap();
    assert_ne!(uid_b, rec_a2.uid);

    // Legacy expired record sharing user_a's active UID must NOT kill user_a's processes,
    // and expired records past retention with no active sessions are pruned cleanly.
    let legacy_expired = UserRecord {
        user: user_b.to_owned(),
        uid: rec_a2.uid,
        thread: "t2".to_owned(),
        pod: "p2".to_owned(),
        session: "s2".to_owned(),
        approval: "a2".to_owned(),
        serial: "9".to_owned(),
        key_id: "v1".to_owned(),
        node: cfg.node.clone(),
        first_seen: t0,
        last_login: t0,
        expires: t0 + 100,
        login_sessions: Vec::new(),
        uid_probed: true,
    };
    write_user_record(&cfg, &legacy_expired).unwrap();

    let rt = idle_session_runtime();
    let summary = run_reap(&cfg, t0 + 300, &rt).expect("reap succeeds");
    assert!(
        rt.killed_uids.lock().unwrap().is_empty(),
        "must skip kill_leftover_pids for UID shared with active user_a"
    );
    assert_eq!(summary.pruned_records, 1);
    assert!(
        read_user_record(&cfg, user_b).unwrap().is_none(),
        "expired record past retention must be pruned"
    );
    assert!(
        read_user_record(&cfg, user_a).unwrap().is_some(),
        "active user record must be preserved"
    );
}

#[test]
fn atomic_write_uses_random_tmp_and_startup_cleans_orphans() {
    let tmp = TempDir::new().expect("tempdir");
    let cfg = test_config(&tmp);
    fs::create_dir_all(&cfg.state_dir).unwrap();
    fs::create_dir_all(cfg.users_dir()).unwrap();

    // Keywarden-owned orphaned temp files.
    let kw_state_tmp = cfg.state_dir.join(format!(
        "{KEYWARDEN_TMP_PREFIX}counters.json.tmp.{}.1",
        std::process::id()
    ));
    fs::write(&kw_state_tmp, b"stale").unwrap();
    let kw_user_tmp = cfg.users_dir().join(format!(
        "{KEYWARDEN_TMP_PREFIX}agent-0123456789.json.tmp.42.deadbeef"
    ));
    fs::write(&kw_user_tmp, b"stale").unwrap();

    // Another program's `.tmp.` file in the same dir must NOT be touched (L1).
    let foreign_tmp = cfg.state_dir.join(".other-tool.conf.tmp.99.cafe");
    fs::write(&foreign_tmp, b"foreign").unwrap();

    let keep_file = cfg.state_dir.join("keep.json");
    fs::write(&keep_file, b"{}").unwrap();

    // Symlink named like a Keywarden temp file must NOT be followed or deleted.
    let outside = tmp.path().join("outside-target.txt");
    fs::write(&outside, b"important").unwrap();
    let tmp_symlink = cfg
        .state_dir
        .join(format!("{KEYWARDEN_TMP_PREFIX}evil.json.tmp.1.abcd"));
    symlink(&outside, &tmp_symlink).unwrap();

    // atomic_write must succeed despite pre-existing temp files.
    atomic_write(&cfg.state_dir.join("counters.json"), b"{}", 0o644)
        .expect("random temp file avoids collision");

    // Default cleanup respects STALE_TMP_MIN_AGE so fresh concurrent temp files survive (L1).
    let removed_fresh = cleanup_stale_state_tmp_files(&cfg);
    assert_eq!(removed_fresh, 0, "fresh temp files must not be deleted");
    assert!(kw_state_tmp.exists());

    // Cleanup with zero min_age removes only Keywarden-prefixed regular files.
    let removed = cleanup_stale_state_tmp_files_older_than(&cfg, Duration::ZERO);
    assert_eq!(removed, 2);
    assert!(!kw_state_tmp.exists());
    assert!(!kw_user_tmp.exists());
    assert!(
        foreign_tmp.exists(),
        "foreign temp file must not be removed"
    );
    assert!(keep_file.exists());
    assert!(outside.exists(), "symlink target must never be removed");
}

// ===== Regression tests for all 14 PR #46 Opus 5.6 review PoCs (B1–B6, M1–M5, L1–L2) =====

struct FnKrl<F: Fn() -> Result<(), NodeError>>(F);
impl<F: Fn() -> Result<(), NodeError>> KrlRunner for FnKrl<F> {
    fn build_krl(&self, out: &Path, _ca: &Path, _s: &BTreeSet<u64>) -> Result<(), NodeError> {
        fs::write(out, b"krl").unwrap();
        Ok(())
    }
    fn validate_sshd(&self, _c: &NodeConfig, _p: &Path) -> Result<(), NodeError> {
        (self.0)()
    }
}

struct FeedBroker {
    entries: Vec<(u64, Option<u64>, Option<String>)>,
    incomplete: bool,
}

impl keywarden_node::BrokerClient for FeedBroker {
    fn list_revocations(
        &self,
        after: u64,
        _n: Option<&str>,
    ) -> Result<keywarden_node::RevocationFeed, NodeError> {
        Ok(keywarden_node::RevocationFeed {
            entries: self
                .entries
                .iter()
                .filter(|e| e.0 > after)
                .map(|e| RevocationEntry {
                    id: e.0,
                    serial: e.1,
                    user: e.2.clone(),
                    tombstone_id: None,
                })
                .collect(),
            incomplete: self.incomplete,
        })
    }
    fn submit_attestation(&self, _a: &str) -> Result<(), NodeError> {
        Ok(())
    }
}

fn rev_kid(user: &str, s: &str, exp: u64) -> String {
    format!("v1,u={user},t=t1,p=p1,s={s},a=a1,e={exp},n=node-alpha")
}

fn rev_sess(id: &str, user: &str) -> ActiveSession {
    ActiveSession {
        session_id: id.into(),
        user: user.into(),
        uid: 1,
        serial: None,
    }
}

fn rev_rt_with(list: Vec<ActiveSession>) -> MockSessionRuntime {
    let rt = idle_session_runtime();
    for s in list {
        rt.active
            .lock()
            .unwrap()
            .entry(s.user.clone())
            .or_default()
            .push(s);
    }
    rt
}

fn rev_ids(rt: &MockSessionRuntime, user: &str) -> Vec<String> {
    rt.active
        .lock()
        .unwrap()
        .get(user)
        .map(|v| v.iter().map(|s| s.session_id.clone()).collect())
        .unwrap_or_default()
}

fn rev_setup() -> (TempDir, NodeConfig) {
    let tmp = TempDir::new().unwrap();
    let mut cfg = test_config(&tmp);
    cfg.passwd_file = tmp.path().join("passwd");
    fs::write(&cfg.passwd_file, "root:x:0:0:root:/root:/bin/sh\n").unwrap();
    write_test_ca(&cfg);
    (tmp, cfg)
}

const REV_U: &str = "agent-0123456789";
const REV_V: &str = "agent-abcdef0123";
const REV_T: u64 = 1_750_000_000;

#[test]
fn review_poc01_production_journal_resolver_links_serial_and_spares_other() {
    let (tmp, cfg) = rev_setup();
    run_principals(
        &cfg,
        REV_U,
        &rev_kid(REV_U, "a", REV_T + 1800),
        "101",
        REV_T,
        &TestHomeProvisioner,
    )
    .unwrap();
    run_principals(
        &cfg,
        REV_U,
        &rev_kid(REV_U, "b", REV_T + 1800),
        "202",
        REV_T + 1,
        &TestHomeProvisioner,
    )
    .unwrap();

    // Fake /proc/<leader>/stat pointing to parent sshd PIDs 4100 (session A) and 4200 (session B).
    let proc_root = tmp.path().join("proc");
    fs::create_dir_all(proc_root.join("5100")).unwrap();
    fs::write(proc_root.join("5100/stat"), "5100 (sshd) S 4100 1 1 0\n").unwrap();
    fs::create_dir_all(proc_root.join("5200")).unwrap();
    fs::write(proc_root.join("5200/stat"), "5200 (sshd) S 4200 1 1 0\n").unwrap();

    let journalctl = tmp.path().join("journalctl");
    write_executable_script(
        &journalctl,
        &format!(
            "#!/bin/sh\n\
             for a in \"$@\"; do\n\
               case \"$a\" in\n\
                 _PID=4100) echo \"Accepted publickey for {REV_U} from 10.0.0.1 port 12345 ssh2: ED25519-CERT SHA256:aaa ID v1,u={REV_U} (serial 101) CA ED25519 SHA256:ca\"; exit 0 ;;\n\
                 _PID=4200) echo \"Accepted publickey for {REV_U} from 10.0.0.1 port 12346 ssh2: ED25519-CERT SHA256:bbb ID v1,u={REV_U} (serial 202) CA ED25519 SHA256:ca\"; exit 0 ;;\n\
               esac\n\
             done\n\
             exit 0\n"
        ),
    );

    let active_file = tmp.path().join("active.list");
    fs::write(
        &active_file,
        format!("A 100001 {REV_U}\nB 100001 {REV_U}\n"),
    )
    .unwrap();
    let loginctl = tmp.path().join("loginctl");
    write_executable_script(
        &loginctl,
        &format!(
            "#!/bin/sh\n\
             case \"$1\" in\n\
               list-sessions) cat '{af}' ;;\n\
               show-session)\n\
                 case \"$2\" in\n\
                   A) echo 5100 ;;\n\
                   B) echo 5200 ;;\n\
                 esac ;;\n\
               terminate-session)\n\
                 grep -v \"^$2 \" '{af}' > '{af}.new' && mv '{af}.new' '{af}' ;;\n\
             esac\n",
            af = active_file.display()
        ),
    );

    let resolver = Arc::new(
        JournalSessionSerialResolver::new(&journalctl, "sshd.service").with_proc_root(&proc_root),
    );
    let rt = CommandSessionRuntime::with_serial_resolver(&loginctl, resolver);

    // Verify parser helper directly as well.
    assert_eq!(
        parse_sshd_accepted_cert_serial(
            &format!("Accepted publickey for {REV_U} from 10.0.0.1 port 22 ssh2: ED25519-CERT SHA256:x ID v1 (serial 101) CA ED25519 SHA256:y"),
            REV_U,
        ),
        Some(101)
    );

    let b = FeedBroker {
        entries: vec![(1, Some(101), None)],
        incomplete: false,
    };
    sync_revocations_once_at(&cfg, &b, &FnKrl(|| Ok(())), &rt, REV_T + 2).unwrap();

    let remaining = rt.list_active_sessions().unwrap();
    let rem_ids: Vec<String> = remaining
        .get(REV_U)
        .map(|v| v.iter().map(|s| s.session_id.clone()).collect())
        .unwrap_or_default();
    assert_eq!(
        rem_ids,
        vec!["B"],
        "session B (serial 202, not revoked) must survive while session A (serial 101) is ended"
    );
}

#[test]
fn review_poc02_revoke_of_extended_grant_finds_shell_opened_with_first_serial() {
    let (_t, cfg) = rev_setup();
    run_principals(
        &cfg,
        REV_U,
        &rev_kid(REV_U, "a", REV_T + 600),
        "101",
        REV_T,
        &TestHomeProvisioner,
    )
    .unwrap();
    run_principals(
        &cfg,
        REV_U,
        &rev_kid(REV_U, "b", REV_T + 4000),
        "202",
        REV_T + 601,
        &TestHomeProvisioner,
    )
    .unwrap();
    let rt = rev_rt_with(vec![rev_sess("A", REV_U), rev_sess("B", REV_U)]);
    let b = FeedBroker {
        entries: vec![(1, Some(101), None), (2, Some(102), None)],
        incomplete: false,
    };
    let r = sync_revocations_once_at(&cfg, &b, &FnKrl(|| Ok(())), &rt, REV_T + 700).unwrap();
    assert!(
        !rev_ids(&rt, REV_U).contains(&"A".to_owned()),
        "revoked shell A still open, cursor={}",
        r.last_revocation_id
    );
}

#[test]
fn review_poc03_upgrade_keeps_legacy_serial() {
    let (_t, cfg) = rev_setup();
    run_principals(
        &cfg,
        REV_U,
        &rev_kid(REV_U, "a", REV_T + 1800),
        "101",
        REV_T,
        &TestHomeProvisioner,
    )
    .unwrap();
    let mut rec = read_user_record(&cfg, REV_U).unwrap().unwrap();
    rec.login_sessions.clear();
    write_user_record(&cfg, &rec).unwrap();
    run_principals(
        &cfg,
        REV_U,
        &rev_kid(REV_U, "b", REV_T + 1800),
        "202",
        REV_T + 1,
        &TestHomeProvisioner,
    )
    .unwrap();
    let rt = rev_rt_with(vec![rev_sess("A", REV_U), rev_sess("B", REV_U)]);
    let b = FeedBroker {
        entries: vec![(1, Some(101), None)],
        incomplete: false,
    };
    let r = sync_revocations_once_at(&cfg, &b, &FnKrl(|| Ok(())), &rt, REV_T + 2).unwrap();
    assert!(
        !rev_ids(&rt, REV_U).contains(&"A".to_owned()),
        "revoked shell A still open, cursor={}",
        r.last_revocation_id
    );
}

#[test]
fn review_poc04_login_during_krl_build_is_not_missed() {
    let (_t, cfg) = rev_setup();
    let rt = idle_session_runtime();
    let krl = FnKrl(|| {
        run_principals(
            &cfg,
            REV_U,
            &rev_kid(REV_U, "a", REV_T + 1800),
            "101",
            REV_T,
            &TestHomeProvisioner,
        )
        .unwrap();
        rt.active
            .lock()
            .unwrap()
            .insert(REV_U.into(), vec![rev_sess("A", REV_U)]);
        Ok(())
    });
    let b = FeedBroker {
        entries: vec![(1, Some(101), None)],
        incomplete: false,
    };
    sync_revocations_once_at(&cfg, &b, &krl, &rt, REV_T + 1).unwrap();
    let r = sync_revocations_once_at(&cfg, &b, &FnKrl(|| Ok(())), &rt, REV_T + 61).unwrap();
    assert!(
        rev_ids(&rt, REV_U).is_empty(),
        "revoked shell open after 2 ticks, cursor={}",
        r.last_revocation_id
    );
}

#[test]
fn review_poc05_unreadable_user_state_does_not_advance_cursor() {
    let (_t, cfg) = rev_setup();
    run_principals(
        &cfg,
        REV_U,
        &rev_kid(REV_U, "a", REV_T + 1800),
        "101",
        REV_T,
        &TestHomeProvisioner,
    )
    .unwrap();
    fs::write(cfg.user_record_path(REV_U), b"{ truncated").unwrap();
    let rt = rev_rt_with(vec![rev_sess("A", REV_U)]);
    let b = FeedBroker {
        entries: vec![(1, Some(101), None)],
        incomplete: false,
    };
    let res = sync_revocations_once_at(&cfg, &b, &FnKrl(|| Ok(())), &rt, REV_T + 1);
    assert!(res.is_err(), "unreadable user record must surface error");
    let st = read_revocation_state(&cfg.state_dir).unwrap();
    assert_eq!(st.last_revocation_id, 0, "cursor must not advance");
    assert!(st.last_sync_incomplete, "sync must be marked incomplete");
}

#[test]
fn review_poc06_krl_failure_still_retries_pending_terminations() {
    let (_t, cfg) = rev_setup();
    let mut st = RevocationState::default();
    st.pending_terminations.insert(PendingTermination {
        user: REV_U.into(),
        serial: None,
        revocation_id: 1,
    });
    write_revocation_state(&cfg.state_dir, &st).unwrap();
    let rt = rev_rt_with(vec![rev_sess("A", REV_U)]);
    let b = FeedBroker {
        entries: vec![(1, None, Some(REV_U.into()))],
        incomplete: false,
    };
    for i in 0..3 {
        let res = sync_revocations_once_at(
            &cfg,
            &b,
            &FnKrl(|| Err(NodeError::Krl("sshd -t failed".into()))),
            &rt,
            REV_T + i * 60,
        );
        assert!(res.is_err());
    }
    assert!(
        rev_ids(&rt, REV_U).is_empty(),
        "pending termination must be retried even when KRL build fails"
    );
    let after = read_revocation_state(&cfg.state_dir).unwrap();
    assert!(
        after.last_sync_incomplete,
        "KRL failure must immediately mark revocation sync unhealthy"
    );
}

#[test]
fn review_poc07_reaper_isolates_one_failed_user() {
    struct OneBadUser(MockSessionRuntime);
    impl SessionRuntime for OneBadUser {
        fn list_active_sessions(&self) -> Result<BTreeMap<String, Vec<ActiveSession>>, NodeError> {
            self.0.list_active_sessions()
        }
        fn terminate_session(&self, u: &str, s: &str) -> Result<(), NodeError> {
            self.0.terminate_session(u, s)
        }
        fn terminate_user_sessions(&self, u: &str) -> Result<u64, NodeError> {
            if u == REV_U {
                return Err(NodeError::Command("still active after fallback".into()));
            }
            self.0.terminate_user_sessions(u)
        }
        fn kill_leftover_pids(&self, c: &NodeConfig, uid: u32) -> Result<u64, NodeError> {
            self.0.kill_leftover_pids(c, uid)
        }
        fn count_accepted_logins(&self, c: &NodeConfig) -> Result<u64, NodeError> {
            self.0.count_accepted_logins(c)
        }
    }

    let (_t, cfg) = rev_setup();
    for u in [REV_U, REV_V] {
        run_principals(
            &cfg,
            u,
            &rev_kid(u, "a", REV_T + 60),
            "1",
            REV_T,
            &TestHomeProvisioner,
        )
        .unwrap();
    }
    let rt = OneBadUser(rev_rt_with(vec![
        rev_sess("A", REV_U),
        rev_sess("B", REV_V),
    ]));
    let r = run_reap(&cfg, REV_T + 100, &rt);
    assert!(r.is_err(), "reap must still report the per-user error");
    assert!(
        rev_ids(&rt.0, REV_V).is_empty(),
        "expired session of other user must be ended despite one failed user"
    );
    assert!(
        cfg.textfile_dir.join("agent_ssh.prom").exists(),
        "Prometheus metrics must still be written"
    );
}

#[test]
fn review_poc08_applied_revocation_is_not_replayed_while_cursor_is_held() {
    struct Stuck(MockSessionRuntime);
    impl SessionRuntime for Stuck {
        fn list_active_sessions(&self) -> Result<BTreeMap<String, Vec<ActiveSession>>, NodeError> {
            self.0.list_active_sessions()
        }
        fn terminate_session(&self, u: &str, s: &str) -> Result<(), NodeError> {
            if u == REV_U {
                return Err(NodeError::Command("stuck".into()));
            }
            self.0.terminate_session(u, s)
        }
        fn terminate_user_sessions(&self, u: &str) -> Result<u64, NodeError> {
            if u == REV_U {
                return Err(NodeError::Command("stuck".into()));
            }
            self.0.terminate_user_sessions(u)
        }
        fn kill_leftover_pids(&self, _c: &NodeConfig, _u: u32) -> Result<u64, NodeError> {
            Ok(0)
        }
        fn count_accepted_logins(&self, _c: &NodeConfig) -> Result<u64, NodeError> {
            Ok(0)
        }
    }

    let (_t, cfg) = rev_setup();
    run_principals(
        &cfg,
        REV_V,
        &rev_kid(REV_V, "a", REV_T + 1800),
        "101",
        REV_T,
        &TestHomeProvisioner,
    )
    .unwrap();
    run_principals(
        &cfg,
        REV_V,
        &rev_kid(REV_V, "b", REV_T + 1800),
        "202",
        REV_T,
        &TestHomeProvisioner,
    )
    .unwrap();
    let rt = Stuck(rev_rt_with(vec![
        rev_sess("STUCK", REV_U),
        rev_sess("A", REV_V),
    ]));
    let b = FeedBroker {
        entries: vec![(1, None, Some(REV_U.into())), (2, Some(101), None)],
        incomplete: false,
    };
    let _ = sync_revocations_once_at(&cfg, &b, &FnKrl(|| Ok(())), &rt, REV_T + 1);
    assert!(rev_ids(&rt.0, REV_V).is_empty());

    let mut kills = 0;
    for i in 1..4 {
        rt.0.active
            .lock()
            .unwrap()
            .insert(REV_V.into(), vec![rev_sess(&format!("NEW{i}"), REV_V)]);
        let _ = sync_revocations_once_at(&cfg, &b, &FnKrl(|| Ok(())), &rt, REV_T + i * 60);
        if rev_ids(&rt.0, REV_V).is_empty() {
            kills += 1;
        }
    }
    assert_eq!(kills, 0, "valid new sessions of V must not be killed again");
}

#[test]
fn review_poc09_pruned_uid_is_not_reused_while_home_remains() {
    let (_t, mut cfg) = rev_setup();
    cfg.uid_range = 1;
    run_principals(
        &cfg,
        REV_U,
        &rev_kid(REV_U, "a", REV_T + 60),
        "1",
        REV_T,
        &TestHomeProvisioner,
    )
    .unwrap();
    let old = read_user_record(&cfg, REV_U).unwrap().unwrap().uid;
    fs::write(cfg.home_dir_for(REV_U).join("secret"), b"x").unwrap();
    assert_eq!(
        run_reap(&cfg, REV_T + 60 + 3600, &idle_session_runtime())
            .unwrap()
            .pruned_records,
        1
    );
    let ok = run_principals(
        &cfg,
        REV_V,
        &rev_kid(REV_V, "a", REV_T + 5000),
        "2",
        REV_T + 4000,
        &TestHomeProvisioner,
    )
    .unwrap();
    assert!(
        ok.is_none() || !cfg.home_dir_for(REV_U).join("secret").exists(),
        "new agent got uid {old}, which still owns {}",
        cfg.home_dir_for(REV_U).display()
    );
}

#[test]
fn review_poc10_userdb_and_principals_agree_for_concurrent_first_logins() {
    let (tmp, mut cfg) = rev_setup();
    cfg.uid_range = 2;
    let names: Vec<String> = (0..20)
        .map(|i| format!("agent-{i:010x}"))
        .filter(|n| uid_for(n, &cfg) == cfg.uid_base)
        .collect();
    let (a, b) = (&names[0], &names[1]);
    let sock = tmp.path().join("u.sock");
    let srv = UserDbServer::bind(cfg.clone(), &sock).unwrap();
    let sd = srv.shutdown_handle();
    let h = thread::spawn(move || srv.serve().unwrap());
    let q = |n: &str| {
        varlink_call(
            &sock,
            &json!({"method":"io.systemd.UserDatabase.GetUserRecord","parameters":{"userName":n,"service":cfg.service_name}}),
        )["parameters"]["record"]["uid"]
            .as_u64()
            .unwrap() as u32
    };
    let (ua, ub) = (q(a), q(b));
    sd.store(true, Ordering::Relaxed);
    h.join().unwrap();
    run_principals(
        &cfg,
        a,
        &rev_kid(a, "a", REV_T + 60),
        "1",
        REV_T,
        &TestHomeProvisioner,
    )
    .unwrap();
    run_principals(
        &cfg,
        b,
        &rev_kid(b, "a", REV_T + 60),
        "2",
        REV_T,
        &TestHomeProvisioner,
    )
    .unwrap();
    let rb = read_user_record(&cfg, b).unwrap().unwrap().uid;
    assert!(
        ua != ub && ub == rb,
        "sshd runs a as {ua} and b as {ub}; state records b as {rb}"
    );
}

#[test]
fn review_poc11_expired_session_is_ended_when_uid_later_appears_in_passwd() {
    let (_t, cfg) = rev_setup();
    run_principals(
        &cfg,
        REV_U,
        &rev_kid(REV_U, "a", REV_T + 60),
        "1",
        REV_T,
        &TestHomeProvisioner,
    )
    .unwrap();
    let uid = uid_for(REV_U, &cfg);
    fs::write(&cfg.passwd_file, format!("h:x:{uid}:1::/h:/bin/sh\n")).unwrap();
    let rt = rev_rt_with(vec![rev_sess("A", REV_U)]);
    run_reap(&cfg, REV_T + 100, &rt).unwrap();
    assert!(
        rev_ids(&rt, REV_U).is_empty(),
        "expired session must be ended even if UID later appears in /etc/passwd"
    );
    assert!(
        rt.killed_uids.lock().unwrap().is_empty(),
        "kill_leftover_pids must still skip UID colliding with /etc/passwd"
    );
}

#[test]
fn review_poc12_non_utf8_passwd_does_not_disable_collision_check_and_missing_fails_closed() {
    let (_t, mut cfg) = rev_setup();
    let uid = uid_for(REV_U, &cfg);
    let mut raw = b"j:x:1000:1000:Jos\xe9:/home/j:/bin/sh\n".to_vec();
    raw.extend(format!("h:x:{uid}:1::/h:/bin/sh\n").bytes());
    fs::write(&cfg.passwd_file, raw).unwrap();
    run_principals(
        &cfg,
        REV_U,
        &rev_kid(REV_U, "a", REV_T + 60),
        "1",
        REV_T,
        &TestHomeProvisioner,
    )
    .unwrap();
    let r = read_user_record(&cfg, REV_U).unwrap().unwrap();
    assert_ne!(r.uid, uid, "must not allocate the uid of a host user");

    // Missing / unreadable passwd file must fail closed.
    cfg.passwd_file = cfg.state_dir.join("missing-passwd");
    assert!(read_passwd_uids(&cfg.passwd_file).is_err());
    let rejected = run_principals(
        &cfg,
        REV_V,
        &rev_kid(REV_V, "a", REV_T + 60),
        "2",
        REV_T,
        &TestHomeProvisioner,
    )
    .unwrap();
    assert_eq!(rejected, None, "unreadable passwd_file must fail closed");
}

#[test]
fn review_poc13_leader_env_of_unprivileged_process_is_not_trusted() {
    let (tmp, _cfg) = rev_setup();
    let mut child = Command::new("sleep")
        .arg("30")
        .env("KEYWARDEN_CERT_SERIAL", "999")
        .spawn()
        .unwrap();
    thread::sleep(Duration::from_millis(200));
    let s = tmp.path().join("loginctl");
    write_executable_script(
        &s,
        &format!(
            "#!/bin/sh\ncase \"$1\" in list-sessions) echo 's1 1 {REV_U}';; show-session) echo {};; esac\n",
            child.id()
        ),
    );
    let l = CommandSessionRuntime::new(&s)
        .list_active_sessions()
        .unwrap();
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(
        l[REV_U][0].serial, None,
        "serial must never be read from environ of an unprivileged process"
    );
}

#[test]
fn review_poc14_asynchronous_session_stop_is_not_reported_as_failure() {
    let (tmp, cfg) = rev_setup();
    let d = tmp.path().display().to_string();
    fs::write(tmp.path().join("up"), "").unwrap();
    let s = tmp.path().join("loginctl");
    write_executable_script(
        &s,
        &format!(
            "#!/bin/sh\ncase \"$1\" in list-sessions) [ -f {d}/up ] && echo 's1 1 {REV_U}'; exit 0;; show-session) exit 1;; terminate-session) (sleep 0.3; rm -f {d}/up) >/dev/null 2>&1 & exit 0;; esac\n"
        ),
    );
    let b = FeedBroker {
        entries: vec![(1, None, Some(REV_U.into()))],
        incomplete: false,
    };
    let r = sync_revocations_once_at(
        &cfg,
        &b,
        &FnKrl(|| Ok(())),
        &CommandSessionRuntime::new(&s),
        REV_T,
    );
    assert!(
        r.is_ok(),
        "{r:?}; async logind stop must succeed within bounded poll window"
    );
}

// ===== Re-review regression tests (N1–N4, F1–F5) =====

fn rr_login(cfg: &NodeConfig, u: &str, s: &str, serial: &str, at: u64) {
    assert!(run_principals(
        cfg,
        u,
        &rev_kid(u, s, at + 1800),
        serial,
        at,
        &TestHomeProvisioner,
    )
    .unwrap()
    .is_some());
}

struct RrCountKrl {
    fail: std::cell::Cell<bool>,
    installed: std::cell::RefCell<BTreeSet<u64>>,
}

impl KrlRunner for RrCountKrl {
    fn build_krl(&self, out: &Path, _ca: &Path, s: &BTreeSet<u64>) -> Result<(), NodeError> {
        fs::write(out, format!("{s:?}")).unwrap();
        if !self.fail.get() {
            *self.installed.borrow_mut() = s.clone();
        }
        Ok(())
    }

    fn validate_sshd(&self, _c: &NodeConfig, _p: &Path) -> Result<(), NodeError> {
        if self.fail.get() {
            Err(NodeError::Krl("sshd -t failed".into()))
        } else {
            Ok(())
        }
    }
}

#[derive(Debug)]
struct RrSerialMap;

impl keywarden_node::SessionSerialResolver for RrSerialMap {
    fn resolve_serial(&self, _u: &str, s: &str, _l: Option<u32>) -> Option<u64> {
        match s {
            "A" => Some(101),
            "B" => Some(202),
            _ => None,
        }
    }
}

fn rr_loginctl_systemd256(tmp: &TempDir, lines: &str) -> std::path::PathBuf {
    let af = tmp.path().join("active.list");
    fs::write(&af, lines).unwrap();
    let p = tmp.path().join("loginctl");
    write_executable_script(
        &p,
        &format!(
            "#!/bin/sh\ncase \"$1\" in\n list-sessions) cat '{a}';;\n show-session) case \"$2\" in A) echo 5100;; B) echo 5200;; M) echo 5300;; esac;;\n terminate-session) [ \"$2\" = M ] && exit 0; grep -v \"^$2 \" '{a}' > '{a}.n'; mv '{a}.n' '{a}'; grep -q ' user ' '{a}' || : > '{a}';;\nesac\n",
            a = af.display()
        ),
    );
    p
}

fn rs_lookup(sock: &Path, cfg: &NodeConfig, n: &str) -> Value {
    varlink_call(
        sock,
        &json!({
            "method": "io.systemd.UserDatabase.GetUserRecord",
            "parameters": {"userName": n, "service": cfg.service_name}
        }),
    )
}

fn rs_serve<R>(tmp: &TempDir, cfg: &NodeConfig, f: impl FnOnce(&Path) -> R) -> R {
    let sock = tmp.path().join("rs.sock");
    let srv = UserDbServer::bind(cfg.clone(), &sock).unwrap();
    let sd = srv.shutdown_handle();
    let h = thread::spawn(move || srv.serve().unwrap());
    let r = f(&sock);
    sd.store(true, Ordering::Relaxed);
    h.join().unwrap();
    r
}

#[test]
fn rereview_n1_spooled_serial_reaches_krl_after_one_failed_build() {
    let (_t, cfg) = rev_setup();
    let krl = RrCountKrl {
        fail: false.into(),
        installed: Default::default(),
    };
    let rt = idle_session_runtime();
    let empty = FeedBroker {
        entries: vec![],
        incomplete: false,
    };
    sync_revocations_once_at(&cfg, &empty, &krl, &rt, REV_T).unwrap();

    struct Spool(Vec<(u64, Option<u64>, Option<String>)>);
    impl keywarden_node::BrokerClient for Spool {
        fn list_revocations(
            &self,
            _after: u64,
            _node: Option<&str>,
        ) -> Result<keywarden_node::RevocationFeed, NodeError> {
            Ok(keywarden_node::RevocationFeed {
                entries: self
                    .0
                    .iter()
                    .map(|e| RevocationEntry {
                        id: e.0,
                        serial: e.1,
                        user: e.2.clone(),
                        tombstone_id: None,
                    })
                    .collect(),
                incomplete: false,
            })
        }
        fn submit_attestation(&self, _token: &str) -> Result<(), NodeError> {
            Ok(())
        }
    }
    let b = Spool(vec![(0, Some(101), None)]);
    krl.fail.set(true);
    assert!(sync_revocations_once_at(&cfg, &b, &krl, &rt, REV_T + 60).is_err());
    let st_dirty = read_revocation_state(&cfg.state_dir).unwrap();
    assert!(
        st_dirty.krl_dirty,
        "krl_dirty must remain true after a failed KRL build"
    );

    krl.fail.set(false);
    for i in 2..5 {
        sync_revocations_once_at(&cfg, &b, &krl, &rt, REV_T + i * 60).unwrap();
    }
    let st = read_revocation_state(&cfg.state_dir).unwrap();
    assert!(
        !st.krl_dirty,
        "krl_dirty must clear once KRL build succeeds"
    );
    assert!(
        krl.installed.borrow().contains(&101),
        "spooled serial 101 must reach the installed KRL on recovery"
    );
}

#[test]
fn rereview_n2_session_opening_just_after_drain_is_ended_on_later_tick() {
    let (_t, cfg) = rev_setup();
    let rt = idle_session_runtime();
    // sshd passed the old KRL and ran principals; PAM/logind registers the session a moment later.
    let krl = FnKrl(|| {
        rr_login(&cfg, REV_U, "a", "101", REV_T);
        Ok(())
    });
    let b = FeedBroker {
        entries: vec![(1, Some(101), None)],
        incomplete: false,
    };
    sync_revocations_once_at(&cfg, &b, &krl, &rt, REV_T).unwrap();
    let st_after_first = read_revocation_state(&cfg.state_dir).unwrap();
    assert_eq!(
        st_after_first.last_revocation_id, 1,
        "cursor should advance when no live session exists yet"
    );

    let mut s = rev_sess("A", REV_U);
    s.serial = Some(101);
    rt.active.lock().unwrap().insert(REV_U.into(), vec![s]);
    for i in 1..6 {
        sync_revocations_once_at(&cfg, &b, &FnKrl(|| Ok(())), &rt, REV_T + i * 60).unwrap();
    }
    assert!(
        rev_ids(&rt, REV_U).is_empty(),
        "shell linked to revoked serial 101 must be terminated on a subsequent tick"
    );
}

#[test]
fn rereview_n3_one_corrupt_record_does_not_stop_expiry_or_unrelated_logins() {
    let (_t, cfg) = rev_setup();
    rr_login(&cfg, REV_U, "a", "1", REV_T);
    rr_login(&cfg, REV_V, "a", "2", REV_T);
    fs::write(cfg.user_record_path(REV_V), b"{ truncated").unwrap();

    let rt = rev_rt_with(vec![rev_sess("A", REV_U)]);
    let reap_res = run_reap(&cfg, REV_T + 1900, &rt);
    assert!(
        reap_res.is_err(),
        "reap must still report the corrupt user record error"
    );
    assert!(
        cfg.textfile_dir.join("agent_ssh.prom").exists(),
        "reap must still write Prometheus metrics despite one corrupt record"
    );
    assert!(
        rev_ids(&rt, REV_U).is_empty(),
        "expired shell of unrelated user must still be terminated"
    );

    let third = run_principals(
        &cfg,
        "agent-1111111111",
        &rev_kid("agent-1111111111", "a", REV_T + 3000),
        "3",
        REV_T + 1900,
        &TestHomeProvisioner,
    )
    .unwrap();
    assert_eq!(
        third.as_deref(),
        Some("agent-1111111111"),
        "unrelated user login must succeed despite a corrupt record for another user"
    );
}

#[test]
fn rereview_n4_manager_session_does_not_block_serial_scoped_revoke() {
    let (tmp, cfg) = rev_setup();
    rr_login(&cfg, REV_U, "a", "101", REV_T);
    rr_login(&cfg, REV_U, "b", "202", REV_T + 1);
    let lc = rr_loginctl_systemd256(
        &tmp,
        &format!(
            "A 100001 {REV_U} - 5100 user - no -\nB 100001 {REV_U} - 5200 user - no -\nM 100001 {REV_U} - 5300 manager - no -\n"
        ),
    );
    let rt = CommandSessionRuntime::with_serial_resolver(&lc, Arc::new(RrSerialMap));
    let b = FeedBroker {
        entries: vec![(1, Some(101), None)],
        incomplete: false,
    };
    let mut last = Ok(());
    for i in 1..4 {
        last =
            sync_revocations_once_at(&cfg, &b, &FnKrl(|| Ok(())), &rt, REV_T + i * 60).map(|_| ());
    }
    let st = read_revocation_state(&cfg.state_dir).unwrap();
    assert!(
        last.is_ok() && st.pending_terminations.is_empty(),
        "A is gone, B is valid, M is manager-class; node must stay healthy: {last:?} pending={:?}",
        st.pending_terminations
    );
    let active_list = fs::read_to_string(tmp.path().join("active.list")).unwrap();
    assert!(
        !active_list.contains("A "),
        "revoked session A must be terminated"
    );
    assert!(
        active_list.contains("B "),
        "valid session B must remain active"
    );
}

#[test]
fn rereview_n4_single_session_revoke_is_healthy_while_manager_lingers() {
    let (tmp, cfg) = rev_setup();
    rr_login(&cfg, REV_U, "a", "101", REV_T);
    let af = tmp.path().join("active.list");
    fs::write(
        &af,
        format!("A 100001 {REV_U} - 5100 user - no -\nM 100001 {REV_U} - 5300 manager - no -\n"),
    )
    .unwrap();
    let p = tmp.path().join("loginctl");
    write_executable_script(
        &p,
        &format!(
            "#!/bin/sh\ncase \"$1\" in\n list-sessions) cat '{a}';;\n terminate-session) [ \"$2\" = M ] && exit 0; grep -v \"^$2 \" '{a}' > '{a}.n'; mv '{a}.n' '{a}';;\nesac\n",
            a = af.display()
        ),
    );
    let rt = CommandSessionRuntime::with_serial_resolver(&p, Arc::new(RrSerialMap));
    let b = FeedBroker {
        entries: vec![(1, Some(101), None)],
        incomplete: false,
    };
    let r = sync_revocations_once_at(&cfg, &b, &FnKrl(|| Ok(())), &rt, REV_T + 1);
    assert!(r.is_ok(), "{r:?}");
}

#[test]
fn rereview_f1_revoke_drained_while_broker_down_is_not_replayed() {
    struct Flaky {
        down: std::cell::Cell<bool>,
        inner: FeedBroker,
    }
    impl keywarden_node::BrokerClient for Flaky {
        fn list_revocations(
            &self,
            after: u64,
            node: Option<&str>,
        ) -> Result<keywarden_node::RevocationFeed, NodeError> {
            if self.down.get() {
                return Err(NodeError::Broker("down".into()));
            }
            self.inner.list_revocations(after, node)
        }
        fn submit_attestation(&self, _token: &str) -> Result<(), NodeError> {
            Ok(())
        }
    }

    let (_t, cfg) = rev_setup();
    let b = Flaky {
        down: true.into(),
        inner: FeedBroker {
            entries: vec![(1, None, Some(REV_U.into()))],
            incomplete: false,
        },
    };
    let mut st = RevocationState::default();
    st.pending_terminations.insert(PendingTermination {
        user: REV_U.into(),
        serial: None,
        revocation_id: 1,
    });
    write_revocation_state(&cfg.state_dir, &st).unwrap();
    let rt = rev_rt_with(vec![rev_sess("OLD", REV_U)]);
    let _ = sync_revocations_once_at(&cfg, &b, &FnKrl(|| Ok(())), &rt, REV_T);
    assert!(rev_ids(&rt, REV_U).is_empty());

    rr_login(&cfg, REV_U, "new", "777", REV_T + 30);
    rt.active
        .lock()
        .unwrap()
        .insert(REV_U.into(), vec![rev_sess("NEW", REV_U)]);
    b.down.set(false);
    sync_revocations_once_at(&cfg, &b, &FnKrl(|| Ok(())), &rt, REV_T + 60).unwrap();
    assert_eq!(
        rev_ids(&rt, REV_U),
        vec!["NEW"],
        "new valid session must not be killed by an already applied revoke"
    );
}

#[test]
fn rereview_f2_session_that_ended_naturally_is_not_a_failure() {
    let (tmp, cfg) = rev_setup();
    let d = tmp.path().display().to_string();
    fs::write(tmp.path().join("up"), "").unwrap();
    let s = tmp.path().join("loginctl");
    write_executable_script(
        &s,
        &format!(
            "#!/bin/sh\ncase \"$1\" in list-sessions) [ -f {d}/up ] && echo 's1 1 {REV_U}'; exit 0;; show-session) exit 1;; terminate-session) rm -f {d}/up; echo \"No session 's1' known\" >&2; exit 1;; esac\n"
        ),
    );
    rr_login(&cfg, REV_U, "a", "101", REV_T);
    let b = FeedBroker {
        entries: vec![(1, Some(101), None)],
        incomplete: false,
    };
    let r = sync_revocations_once_at(
        &cfg,
        &b,
        &FnKrl(|| Ok(())),
        &CommandSessionRuntime::new(&s),
        REV_T,
    );
    assert!(r.is_ok(), "{r:?}");
}

#[test]
fn rereview_f3_login_sessions_deduplicated_by_serial() {
    let (_t, cfg) = rev_setup();
    for i in 0..50 {
        rr_login(&cfg, REV_U, "a", "101", REV_T + i);
    }
    let rec = read_user_record(&cfg, REV_U).unwrap().unwrap();
    assert_eq!(
        rec.login_sessions.len(),
        1,
        "50 principals calls for the same serial must deduplicate to 1 entry"
    );
    assert_eq!(rec.login_sessions[0].login_at, REV_T + 49);
}

#[test]
fn rereview_f4_unreadable_home_root_fails_closed_and_preserves_retained_uid() {
    let (tmp, mut cfg) = rev_setup();
    cfg.uid_range = 1;
    rr_login(&cfg, REV_U, "a", "1", REV_T);
    let old = read_user_record(&cfg, REV_U).unwrap().unwrap().uid;
    assert_eq!(
        run_reap(&cfg, REV_T + 1800 + 3600, &idle_session_runtime())
            .unwrap()
            .pruned_records,
        1
    );

    // ProtectHome=yes / hidden home root: userdb must NOT prune uid_map or hand out `old`.
    let mut hidden = cfg.clone();
    hidden.home_root = tmp.path().join("hidden-by-ProtectHome");
    let r = rs_serve(&tmp, &hidden, |s| rs_lookup(s, &hidden, REV_V));
    assert_ne!(
        r["parameters"]["record"]["uid"].as_u64(),
        Some(u64::from(old)),
        "uid of a retained home must not be given to another agent"
    );

    // Unreadable / non-directory home_root must fail closed in `scan_home_dir_uids`.
    let not_a_dir = tmp.path().join("not-a-dir");
    fs::write(&not_a_dir, b"x").unwrap();
    let mut broken = cfg.clone();
    broken.home_root = not_a_dir;
    assert!(
        keywarden_node::scan_home_dir_uids(&broken, REV_V).is_err(),
        "scan_home_dir_uids must fail closed on non-NotFound I/O errors"
    );
}

#[test]
fn rereview_f5_userdb_readonly_known_user_and_zero_state_for_unknown_names() {
    let (tmp, cfg) = rev_setup();
    rr_login(&cfg, REV_U, "a", "101", REV_T);
    fs::set_permissions(
        cfg.state_dir.join(".lock"),
        fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    let r = rs_serve(&tmp, &cfg, |s| rs_lookup(s, &cfg, REV_U));
    fs::set_permissions(
        cfg.state_dir.join(".lock"),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    assert!(
        r.get("error").is_none(),
        "known user must be resolvable without write access to state: {r}"
    );

    // Unknown-name lookups must not persist unbounded entries to uid_map.json.
    let (tmp2, cfg2) = rev_setup();
    rs_serve(&tmp2, &cfg2, |s| {
        for i in 0..50 {
            let resp = rs_lookup(s, &cfg2, &format!("agent-{i:010x}"));
            assert!(resp.get("error").is_none(), "lookup failed: {resp}");
        }
    });
    assert!(
        keywarden_node::read_uid_map(&cfg2.state_dir)
            .unwrap()
            .is_empty(),
        "unknown-name userdb lookups must not persist reservations to uid_map.json"
    );
}

// ===== Re-review #2 regression tests (R1, R2, R3) =====

struct Rr2Spool(Vec<(u64, Option<u64>, Option<String>)>);

impl keywarden_node::BrokerClient for Rr2Spool {
    fn list_revocations(
        &self,
        _after: u64,
        _node: Option<&str>,
    ) -> Result<keywarden_node::RevocationFeed, NodeError> {
        Ok(keywarden_node::RevocationFeed {
            entries: self
                .0
                .iter()
                .map(|e| RevocationEntry {
                    id: e.0,
                    serial: e.1,
                    user: e.2.clone(),
                    tombstone_id: None,
                })
                .collect(),
            incomplete: false,
        })
    }

    fn submit_attestation(&self, _token: &str) -> Result<(), NodeError> {
        Ok(())
    }
}

struct Rr2DownBroker;

impl keywarden_node::BrokerClient for Rr2DownBroker {
    fn list_revocations(
        &self,
        _after: u64,
        _node: Option<&str>,
    ) -> Result<keywarden_node::RevocationFeed, NodeError> {
        Err(NodeError::Broker("down".into()))
    }

    fn submit_attestation(&self, _token: &str) -> Result<(), NodeError> {
        Ok(())
    }
}

fn rr2_sess(id: &str, serial: u64) -> ActiveSession {
    let mut s = rev_sess(id, REV_U);
    s.serial = Some(serial);
    s
}

#[test]
fn rereview2_r1_probe1_inflight_with_open_sibling_same_serial() {
    let (_t, cfg) = rev_setup();
    rr_login(&cfg, REV_U, "a", "101", REV_T - 600);
    let rt = rev_rt_with(vec![rr2_sess("A", 101)]);
    let b = FeedBroker {
        entries: vec![(1, Some(101), Some(REV_U.into()))],
        incomplete: false,
    };
    let krl = FnKrl(|| {
        rr_login(&cfg, REV_U, "a", "101", REV_T);
        Ok(())
    });
    sync_revocations_once_at(&cfg, &b, &krl, &rt, REV_T).unwrap();
    assert!(rev_ids(&rt, REV_U).is_empty(), "sibling A must be ended");

    // Second SSH session B on the same revoked serial 101 registers after A was ended.
    rt.active
        .lock()
        .unwrap()
        .insert(REV_U.into(), vec![rr2_sess("B", 101)]);
    for i in 1..6 {
        sync_revocations_once_at(&cfg, &b, &FnKrl(|| Ok(())), &rt, REV_T + i * 60).unwrap();
    }
    assert!(
        rev_ids(&rt, REV_U).is_empty(),
        "sibling session B on revoked serial 101 must be terminated"
    );
}

#[test]
fn rereview2_r1_probe2_record_written_after_scan_same_second() {
    let (_t, cfg) = rev_setup();
    let rt = idle_session_runtime();
    let b = FeedBroker {
        entries: vec![(1, Some(101), Some(REV_U.into()))],
        incomplete: false,
    };
    sync_revocations_once_at(&cfg, &b, &FnKrl(|| Ok(())), &rt, REV_T).unwrap();
    rr_login(&cfg, REV_U, "a", "101", REV_T);
    rt.active
        .lock()
        .unwrap()
        .insert(REV_U.into(), vec![rr2_sess("B", 101)]);
    for i in 1..6 {
        sync_revocations_once_at(&cfg, &b, &FnKrl(|| Ok(())), &rt, REV_T + i * 60).unwrap();
    }
    assert!(
        rev_ids(&rt, REV_U).is_empty(),
        "session B written after scan in same second must be terminated"
    );
}

#[test]
fn rereview2_r1_probe3_corrupt_unrelated_record_and_spooled_serial() {
    let (_t, cfg) = rev_setup();
    rr_login(&cfg, REV_V, "a", "2", REV_T - 100);
    let good = fs::read(cfg.user_record_path(REV_V)).unwrap();
    fs::write(cfg.user_record_path(REV_V), b"{").unwrap();
    rr_login(&cfg, REV_U, "a", "101", REV_T - 1);

    let rt = idle_session_runtime();
    let b = Rr2Spool(vec![(0, Some(101), Some(REV_U.into()))]);
    assert!(sync_revocations_once_at(&cfg, &b, &FnKrl(|| Ok(())), &rt, REV_T).is_err());

    rt.active
        .lock()
        .unwrap()
        .insert(REV_U.into(), vec![rr2_sess("B", 101)]);
    fs::write(cfg.user_record_path(REV_V), good).unwrap();
    for i in 1..6 {
        sync_revocations_once_at(&cfg, &b, &FnKrl(|| Ok(())), &rt, REV_T + i * 60).unwrap();
    }
    assert!(
        rev_ids(&rt, REV_U).is_empty(),
        "session B on spooled revoked serial 101 must be terminated once record recovers"
    );
}

#[test]
fn rereview2_r3_probe4_dirty_krl_and_revoked_session_retried_while_broker_is_down() {
    let (_t, cfg) = rev_setup();
    let krl = RrCountKrl {
        fail: false.into(),
        installed: Default::default(),
    };
    let rt = idle_session_runtime();
    sync_revocations_once_at(&cfg, &Rr2Spool(vec![]), &krl, &rt, REV_T).unwrap();

    krl.fail.set(true);
    assert!(sync_revocations_once_at(
        &cfg,
        &Rr2Spool(vec![(0, Some(101), None)]),
        &krl,
        &rt,
        REV_T + 60
    )
    .is_err());
    assert!(read_revocation_state(&cfg.state_dir).unwrap().krl_dirty);

    // KRL runner recovers while the broker is down; an active session on serial 101 also appears.
    krl.fail.set(false);
    rt.active
        .lock()
        .unwrap()
        .insert(REV_U.into(), vec![rr2_sess("B", 101)]);
    for i in 2..5 {
        let _ = sync_revocations_once_at(&cfg, &Rr2DownBroker, &krl, &rt, REV_T + i * 60);
    }
    assert!(
        krl.installed.borrow().contains(&101),
        "known revoked serial 101 must be installed into live KRL even while broker is down"
    );
    assert!(
        !read_revocation_state(&cfg.state_dir).unwrap().krl_dirty,
        "krl_dirty must clear once broker-down KRL rebuild succeeds"
    );
    assert!(
        rev_ids(&rt, REV_U).is_empty(),
        "active session on already-revoked serial 101 must be terminated even while broker is down"
    );
}

#[test]
fn rereview2_r2_principals_rejects_mismatched_expected_uid_and_converges_on_retry() {
    let (tmp, cfg) = rev_setup();
    let want = uid_for(REV_U, &cfg);
    let attacker = (0u64..)
        .map(|i| format!("agent-{i:010x}"))
        .find(|n| n != REV_U && uid_for(n, &cfg) == want)
        .unwrap();

    // Unauthenticated lookup for colliding name shifts userdb's ephemeral UID for REV_U.
    let sshd_uid = rs_serve(&tmp, &cfg, |s| {
        let _ = rs_lookup(s, &cfg, &attacker);
        rs_lookup(s, &cfg, REV_U)["parameters"]["record"]["uid"]
            .as_u64()
            .unwrap() as u32
    });
    assert_ne!(sshd_uid, want);

    // `principals` invoked with `--uid %U` (sshd_uid) detects the mismatch against allocated `want`
    // and refuses the login without creating a user record or mismatched home directory.
    let rejected = keywarden_node::run_principals_with_expected_uid(
        &cfg,
        REV_U,
        &rev_kid(REV_U, "a", REV_T + 1800),
        "1",
        Some(sshd_uid),
        REV_T,
        &TestHomeProvisioner,
    )
    .unwrap();
    assert_eq!(
        rejected, None,
        "principals must reject login when sshd expected UID disagrees with allocated UID"
    );
    assert!(
        read_user_record(&cfg, REV_U).unwrap().is_none(),
        "rejected UID-mismatch login must not persist a UserRecord"
    );

    // On retry, userdb now reads the authoritative uid_map reservation (`want`) and principals accepts.
    let retry_sshd_uid = rs_serve(&tmp, &cfg, |s| {
        rs_lookup(s, &cfg, REV_U)["parameters"]["record"]["uid"]
            .as_u64()
            .unwrap() as u32
    });
    assert_eq!(retry_sshd_uid, want);
    let accepted = keywarden_node::run_principals_with_expected_uid(
        &cfg,
        REV_U,
        &rev_kid(REV_U, "a", REV_T + 1800),
        "1",
        Some(retry_sshd_uid),
        REV_T + 1,
        &TestHomeProvisioner,
    )
    .unwrap();
    assert_eq!(accepted.as_deref(), Some(REV_U));
    assert_eq!(read_user_record(&cfg, REV_U).unwrap().unwrap().uid, want);
}
