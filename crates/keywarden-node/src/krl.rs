//! OpenSSH KRL (Key Revocation List) builder with `sshd -t` validation and atomic install.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

use rand_core::{OsRng, RngCore};

use crate::config::NodeConfig;
use crate::error::NodeError;
use crate::state::KEYWARDEN_TMP_PREFIX;

fn random_tmp_suffix() -> String {
    let mut suffix = [0u8; 16];
    OsRng.fill_bytes(&mut suffix);
    hex::encode(suffix)
}

/// Abstraction for building an OpenSSH KRL file and validating `sshd` configuration.
pub trait KrlRunner {
    /// Generates an OpenSSH KRL file at `out_path` revoking every serial in `serials`.
    fn build_krl(
        &self,
        out_path: &Path,
        ca_public_key: &Path,
        serials: &BTreeSet<u64>,
    ) -> Result<(), NodeError>;

    /// Validates `sshd` configuration against the candidate KRL at `candidate_krl_path`
    /// before replacing the live KRL.
    fn validate_sshd(&self, cfg: &NodeConfig, candidate_krl_path: &Path) -> Result<(), NodeError>;
}

/// Production KRL runner backed by `ssh-keygen -k` and `sshd -t`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemKrlRunner;

impl KrlRunner for SystemKrlRunner {
    fn build_krl(
        &self,
        out_path: &Path,
        ca_public_key: &Path,
        serials: &BTreeSet<u64>,
    ) -> Result<(), NodeError> {
        if serials.is_empty() {
            let output = Command::new("ssh-keygen")
                .args(["-k", "-f"])
                .arg(out_path)
                .arg("/dev/null")
                .output()
                .map_err(|e| NodeError::Krl(format!("failed to run ssh-keygen: {e}")))?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(NodeError::Krl(format!(
                    "ssh-keygen empty KRL failed: {}",
                    stderr.trim()
                )));
            }
            return Ok(());
        }

        let parent = out_path
            .parent()
            .ok_or_else(|| NodeError::Krl("KRL output path has no parent".into()))?;
        let spec_path = parent.join(format!(
            "{KEYWARDEN_TMP_PREFIX}krl-spec.tmp.{}.{}",
            std::process::id(),
            random_tmp_suffix()
        ));

        let write_spec = (|| {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&spec_path)?;
            for serial in serials {
                writeln!(f, "serial: {serial}")?;
            }
            f.sync_all()
        })();
        if let Err(e) = write_spec {
            let _ = fs::remove_file(&spec_path);
            return Err(NodeError::Krl(format!("failed to write KRL spec: {e}")));
        }

        let output = Command::new("ssh-keygen")
            .args(["-k", "-f"])
            .arg(out_path)
            .arg("-s")
            .arg(ca_public_key)
            .arg(&spec_path)
            .output();
        let _ = fs::remove_file(&spec_path);

        let output =
            output.map_err(|e| NodeError::Krl(format!("failed to run ssh-keygen: {e}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(NodeError::Krl(format!(
                "ssh-keygen KRL build failed: {}",
                stderr.trim()
            )));
        }
        Ok(())
    }

    fn validate_sshd(&self, cfg: &NodeConfig, candidate_krl_path: &Path) -> Result<(), NodeError> {
        let mut revoked_opt = OsString::from("RevokedKeys=");
        revoked_opt.push(candidate_krl_path);
        let output = Command::new(&cfg.sshd_bin)
            .arg("-t")
            .arg("-o")
            .arg(&revoked_opt)
            .output()
            .map_err(|e| {
                NodeError::Krl(format!("failed to run {}: {e}", cfg.sshd_bin.display()))
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(NodeError::Krl(format!(
                "sshd -t validation failed: {}",
                stderr.trim()
            )));
        }
        Ok(())
    }
}

/// Builds a new KRL in a temporary file, runs `sshd -t -o RevokedKeys=<tmp>`, and atomically
/// replaces `cfg.revoked_keys_file`.
pub fn rebuild_and_install_krl(
    cfg: &NodeConfig,
    serials: &BTreeSet<u64>,
    runner: &dyn KrlRunner,
) -> Result<(), NodeError> {
    let target = &cfg.revoked_keys_file;
    let parent = target
        .parent()
        .ok_or_else(|| NodeError::Krl("revokedKeysFile has no parent directory".into()))?;
    fs::create_dir_all(parent).map_err(|e| NodeError::Krl(e.to_string()))?;

    let tmp_path = parent.join(format!(
        "{KEYWARDEN_TMP_PREFIX}krl.tmp.{}.{}",
        std::process::id(),
        random_tmp_suffix()
    ));

    let result = (|| {
        runner.build_krl(&tmp_path, &cfg.ca_public_key_file, serials)?;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644))
            .map_err(|e| NodeError::Krl(e.to_string()))?;
        if let Ok(f) = File::open(&tmp_path) {
            let _ = f.sync_all();
        }
        runner.validate_sshd(cfg, &tmp_path)?;
        fs::rename(&tmp_path, target).map_err(|e| NodeError::Krl(e.to_string()))?;
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}
