//! Pluggable signing key backends and encrypted key file storage.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{SigningKey, VerifyingKey};
use keywarden_token::{sign_token_with_max_minutes, TokenClaims, TrustedKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::IssuerError;

/// Default issuer identifier for the owner break-glass CLI.
pub const DEFAULT_BREAK_GLASS_ISS: &str = "break-glass";

/// Current encrypted key envelope format version.
pub const KEY_ENVELOPE_VERSION: u32 = 1;

/// Supported KDF algorithm identifier in the envelope.
const KDF_ALGORITHM_ARGON2ID: &str = "argon2id";

/// Supported AEAD cipher identifier in the envelope.
const CIPHER_CHACHA20_POLY1305: &str = "chacha20poly1305";

/// Salt length in bytes for Argon2id.
const SALT_LEN: usize = 16;

/// Nonce length in bytes for ChaCha20-Poly1305.
const NONCE_LEN: usize = 12;

/// Ed25519 seed length in bytes.
const SEED_LEN: usize = 32;

/// Pluggable signing backend for approval tokens.
///
/// Hardware keys, YubiKey PIV/FIDO slots, or SSH-agent signers can implement
/// this trait without exposing private key bytes to the caller.
pub trait SigningKeyBackend {
    /// Returns the key identifier (`kid`) carried in the token footer.
    fn kid(&self) -> &str;

    /// Returns the issuer identifier (`iss`) bound to this key.
    fn iss(&self) -> &str;

    /// Returns the Ed25519 verifying (public) key.
    fn verifying_key(&self) -> VerifyingKey;

    /// Signs validated approval token claims and returns a PASETO v4.public token.
    fn sign_claims(
        &self,
        claims: &TokenClaims,
        max_grant_minutes: u32,
    ) -> Result<String, IssuerError>;

    /// Builds a [`TrustedKey`] entry for offline self-verification.
    fn trusted_key(&self) -> TrustedKey {
        TrustedKey {
            kid: self.kid().to_owned(),
            iss: self.iss().to_owned(),
            verifying_key: self.verifying_key(),
        }
    }
}

/// Argon2id key derivation parameters stored in the encrypted key envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory cost in KiB (default 65536 KiB = 64 MiB).
    pub m_cost_kib: u32,
    /// Time cost (iterations, default 3).
    pub t_cost: u32,
    /// Parallelism lanes (default 1).
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl KdfParams {
    /// Validates parameters and converts them into [`argon2::Params`].
    fn to_argon2_params(self) -> Result<Params, IssuerError> {
        if self.m_cost_kib < 8 || self.t_cost == 0 || self.p_cost == 0 {
            return Err(IssuerError::Kdf(
                "Argon2id parameters must be non-zero and at least 8 KiB".to_owned(),
            ));
        }
        Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(SEED_LEN))
            .map_err(|e| IssuerError::Kdf(e.to_string()))
    }
}

/// Public metadata read from an encrypted key file without a passphrase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeyMetadata {
    /// Key identifier carried in token footers.
    pub kid: String,
    /// Issuer identifier bound to this key.
    pub iss: String,
    /// Hex-encoded 32-byte Ed25519 public key.
    pub public_key_hex: String,
    /// Base64url (no padding) 32-byte Ed25519 public key.
    pub public_key_base64url: String,
}

impl PublicKeyMetadata {
    /// Builds public metadata from a `kid`, `iss`, and [`VerifyingKey`].
    #[must_use]
    pub fn from_verifying_key(kid: String, iss: String, verifying_key: &VerifyingKey) -> Self {
        let bytes = verifying_key.to_bytes();
        Self {
            kid,
            iss,
            public_key_hex: hex::encode(bytes),
            public_key_base64url: URL_SAFE_NO_PAD.encode(bytes),
        }
    }

    /// Parses and returns the [`VerifyingKey`].
    pub fn verifying_key(&self) -> Result<VerifyingKey, IssuerError> {
        let raw = hex::decode(&self.public_key_hex)
            .map_err(|_| IssuerError::InvalidKeyFile("invalid hex in public_key_hex".to_owned()))?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| IssuerError::InvalidKeyFile("public key must be 32 bytes".to_owned()))?;
        let vk = VerifyingKey::from_bytes(&arr).map_err(|_| {
            IssuerError::InvalidKeyFile("invalid Ed25519 public key bytes".to_owned())
        })?;
        let expected_b64 = URL_SAFE_NO_PAD.encode(arr);
        if self.public_key_base64url != expected_b64 {
            return Err(IssuerError::InvalidKeyFile(
                "public_key_hex and public_key_base64url do not match".to_owned(),
            ));
        }
        Ok(vk)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KdfEnvelope {
    algorithm: String,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    salt_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptedKeyEnvelope {
    version: u32,
    kid: String,
    iss: String,
    public_key_hex: String,
    public_key_base64url: String,
    kdf: KdfEnvelope,
    cipher: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

impl EncryptedKeyEnvelope {
    fn aad_bytes(&self) -> Vec<u8> {
        let version = self.version.to_le_bytes();
        let m_cost = self.kdf.m_cost_kib.to_le_bytes();
        let t_cost = self.kdf.t_cost.to_le_bytes();
        let p_cost = self.kdf.p_cost.to_le_bytes();
        pae(&[
            b"keywarden-issuer-envelope-v1",
            &version,
            self.kid.as_bytes(),
            self.iss.as_bytes(),
            self.public_key_hex.as_bytes(),
            self.public_key_base64url.as_bytes(),
            self.kdf.algorithm.as_bytes(),
            &m_cost,
            &t_cost,
            &p_cost,
            self.cipher.as_bytes(),
        ])
    }

    fn public_metadata(&self) -> PublicKeyMetadata {
        PublicKeyMetadata {
            kid: self.kid.clone(),
            iss: self.iss.clone(),
            public_key_hex: self.public_key_hex.clone(),
            public_key_base64url: self.public_key_base64url.clone(),
        }
    }
}

/// Passphrase-encrypted Ed25519 key file backend.
///
/// Secret key bytes are held in [`Zeroizing`] memory and cleared on drop.
pub struct EncryptedFileKey {
    kid: String,
    iss: String,
    verifying_key: VerifyingKey,
    seed: Zeroizing<[u8; SEED_LEN]>,
}

impl fmt::Debug for EncryptedFileKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedFileKey")
            .field("kid", &self.kid)
            .field("iss", &self.iss)
            .field(
                "public_key_hex",
                &hex::encode(self.verifying_key.to_bytes()),
            )
            .field("seed", &"[REDACTED]")
            .finish()
    }
}

impl EncryptedFileKey {
    /// Generates a new Ed25519 key pair, encrypts it with Argon2id and
    /// ChaCha20-Poly1305, and writes it atomically with mode `0600`.
    pub fn generate_and_save(
        path: &Path,
        kid: &str,
        iss: &str,
        passphrase: &str,
        kdf_params: KdfParams,
    ) -> Result<PublicKeyMetadata, IssuerError> {
        validate_trimmed_non_empty(kid, "kid")?;
        validate_trimmed_non_empty(iss, "iss")?;
        if passphrase.is_empty() {
            return Err(IssuerError::InvalidPassphrase(
                "passphrase must not be empty",
            ));
        }
        match fs::symlink_metadata(path) {
            Ok(_) => return Err(IssuerError::KeyFileExists(path.to_path_buf())),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(source) => {
                return Err(IssuerError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }

        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        fill_random(seed.as_mut())?;
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();

        let envelope = encrypt_seed(kid, iss, &seed, &verifying_key, passphrase, kdf_params)?;
        let json = serde_json::to_vec_pretty(&envelope)
            .map_err(|e| IssuerError::InvalidKeyFile(e.to_string()))?;

        write_file_atomic_0600(path, &json)?;
        Ok(envelope.public_metadata())
    }

    /// Reads public key metadata from an encrypted key file without needing
    /// the passphrase.
    pub fn read_public_metadata(path: &Path) -> Result<PublicKeyMetadata, IssuerError> {
        let raw = read_secure_key_file(path)?;
        let envelope: EncryptedKeyEnvelope =
            serde_json::from_slice(&raw).map_err(|e| IssuerError::InvalidKeyFile(e.to_string()))?;
        validate_envelope_header(&envelope)?;
        let meta = envelope.public_metadata();
        let _ = meta.verifying_key()?;
        Ok(meta)
    }

    /// Unlocks an encrypted key file after checking Unix file permissions.
    pub fn unlock(path: &Path, passphrase: &str) -> Result<Self, IssuerError> {
        if passphrase.is_empty() {
            return Err(IssuerError::InvalidPassphrase(
                "passphrase must not be empty",
            ));
        }

        let raw = read_secure_key_file(path)?;
        let envelope: EncryptedKeyEnvelope =
            serde_json::from_slice(&raw).map_err(|e| IssuerError::InvalidKeyFile(e.to_string()))?;
        validate_envelope_header(&envelope)?;

        let expected_vk = envelope.public_metadata().verifying_key()?;
        let kdf_params = KdfParams {
            m_cost_kib: envelope.kdf.m_cost_kib,
            t_cost: envelope.kdf.t_cost,
            p_cost: envelope.kdf.p_cost,
        };
        let salt = URL_SAFE_NO_PAD
            .decode(&envelope.kdf.salt_b64)
            .map_err(|_| IssuerError::InvalidKeyFile("invalid base64url in salt_b64".to_owned()))?;
        if salt.len() != SALT_LEN {
            return Err(IssuerError::InvalidKeyFile(
                "salt must be 16 bytes".to_owned(),
            ));
        }
        let nonce_bytes = URL_SAFE_NO_PAD.decode(&envelope.nonce_b64).map_err(|_| {
            IssuerError::InvalidKeyFile("invalid base64url in nonce_b64".to_owned())
        })?;
        let nonce_arr: [u8; NONCE_LEN] = nonce_bytes
            .try_into()
            .map_err(|_| IssuerError::InvalidKeyFile("nonce must be 12 bytes".to_owned()))?;
        let ciphertext = URL_SAFE_NO_PAD
            .decode(&envelope.ciphertext_b64)
            .map_err(|_| {
                IssuerError::InvalidKeyFile("invalid base64url in ciphertext_b64".to_owned())
            })?;

        let derived_key = derive_key(passphrase.as_bytes(), &salt, kdf_params)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(derived_key.as_ref()));
        let aad = envelope.aad_bytes();
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_arr),
                    Payload {
                        msg: &ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| IssuerError::DecryptionFailed)?,
        );

        if plaintext.len() != SEED_LEN {
            return Err(IssuerError::InvalidKeyFile(
                "decrypted seed has unexpected length".to_owned(),
            ));
        }
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        seed.copy_from_slice(plaintext.as_slice());

        let signing_key = SigningKey::from_bytes(&seed);
        let derived_vk = signing_key.verifying_key();
        if derived_vk != expected_vk {
            return Err(IssuerError::InvalidKeyFile(
                "decrypted private key does not match envelope public key".to_owned(),
            ));
        }

        Ok(Self {
            kid: envelope.kid,
            iss: envelope.iss,
            verifying_key: derived_vk,
            seed,
        })
    }
}

impl SigningKeyBackend for EncryptedFileKey {
    fn kid(&self) -> &str {
        &self.kid
    }

    fn iss(&self) -> &str {
        &self.iss
    }

    fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key
    }

    fn sign_claims(
        &self,
        claims: &TokenClaims,
        max_grant_minutes: u32,
    ) -> Result<String, IssuerError> {
        let signing_key = SigningKey::from_bytes(&self.seed);
        let token =
            sign_token_with_max_minutes(&signing_key, &self.kid, claims, max_grant_minutes)?;
        Ok(token)
    }
}

fn validate_trimmed_non_empty(value: &str, field: &str) -> Result<(), IssuerError> {
    if value.is_empty() || value.trim() != value {
        return Err(IssuerError::InvalidInput(format!(
            "{field} must be non-empty and trimmed"
        )));
    }
    Ok(())
}

fn validate_envelope_header(envelope: &EncryptedKeyEnvelope) -> Result<(), IssuerError> {
    if envelope.version != KEY_ENVELOPE_VERSION {
        return Err(IssuerError::InvalidKeyFile(format!(
            "unsupported envelope version {}",
            envelope.version
        )));
    }
    validate_trimmed_non_empty(&envelope.kid, "kid")
        .map_err(|e| IssuerError::InvalidKeyFile(e.to_string()))?;
    validate_trimmed_non_empty(&envelope.iss, "iss")
        .map_err(|e| IssuerError::InvalidKeyFile(e.to_string()))?;
    if envelope.kdf.algorithm != KDF_ALGORITHM_ARGON2ID {
        return Err(IssuerError::InvalidKeyFile(format!(
            "unsupported KDF algorithm {}",
            envelope.kdf.algorithm
        )));
    }
    if envelope.cipher != CIPHER_CHACHA20_POLY1305 {
        return Err(IssuerError::InvalidKeyFile(format!(
            "unsupported cipher {}",
            envelope.cipher
        )));
    }
    Ok(())
}

fn encrypt_seed(
    kid: &str,
    iss: &str,
    seed: &[u8; SEED_LEN],
    verifying_key: &VerifyingKey,
    passphrase: &str,
    kdf_params: KdfParams,
) -> Result<EncryptedKeyEnvelope, IssuerError> {
    let mut salt = [0u8; SALT_LEN];
    fill_random(&mut salt)?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    fill_random(&mut nonce_bytes)?;

    let derived_key = derive_key(passphrase.as_bytes(), &salt, kdf_params)?;
    let meta = PublicKeyMetadata::from_verifying_key(kid.to_owned(), iss.to_owned(), verifying_key);

    let mut envelope = EncryptedKeyEnvelope {
        version: KEY_ENVELOPE_VERSION,
        kid: meta.kid,
        iss: meta.iss,
        public_key_hex: meta.public_key_hex,
        public_key_base64url: meta.public_key_base64url,
        kdf: KdfEnvelope {
            algorithm: KDF_ALGORITHM_ARGON2ID.to_owned(),
            m_cost_kib: kdf_params.m_cost_kib,
            t_cost: kdf_params.t_cost,
            p_cost: kdf_params.p_cost,
            salt_b64: URL_SAFE_NO_PAD.encode(salt),
        },
        cipher: CIPHER_CHACHA20_POLY1305.to_owned(),
        nonce_b64: URL_SAFE_NO_PAD.encode(nonce_bytes),
        ciphertext_b64: String::new(),
    };

    let aad = envelope.aad_bytes();
    let cipher = ChaCha20Poly1305::new(Key::from_slice(derived_key.as_ref()));
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: seed.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| IssuerError::InvalidKeyFile("encryption failed".to_owned()))?;
    envelope.ciphertext_b64 = URL_SAFE_NO_PAD.encode(ciphertext);

    Ok(envelope)
}

fn derive_key(
    passphrase: &[u8],
    salt: &[u8],
    kdf_params: KdfParams,
) -> Result<Zeroizing<[u8; SEED_LEN]>, IssuerError> {
    let params = kdf_params.to_argon2_params()?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; SEED_LEN]);
    argon2
        .hash_password_into(passphrase, salt, key.as_mut())
        .map_err(|e| IssuerError::Kdf(e.to_string()))?;
    Ok(key)
}

pub(crate) fn fill_random(dest: &mut [u8]) -> Result<(), IssuerError> {
    getrandom::getrandom(dest).map_err(|e| IssuerError::Random(e.to_string()))
}

fn pae(pieces: &[&[u8]]) -> Vec<u8> {
    let total_len = 8 + pieces.iter().map(|p| 8 + p.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&(pieces.len() as u64).to_le_bytes());
    for piece in pieces {
        out.extend_from_slice(&(piece.len() as u64).to_le_bytes());
        out.extend_from_slice(piece);
    }
    out
}

fn read_secure_key_file(path: &Path) -> Result<Vec<u8>, IssuerError> {
    let link_meta = fs::symlink_metadata(path).map_err(|source| IssuerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if link_meta.file_type().is_symlink() {
        return Err(IssuerError::InvalidKeyFile(format!(
            "key file {} must not be a symlink",
            path.display()
        )));
    }
    if !link_meta.file_type().is_file() {
        return Err(IssuerError::InvalidKeyFile(format!(
            "key file {} must be a regular file",
            path.display()
        )));
    }

    let mut file = File::open(path).map_err(|source| IssuerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let file_meta = file.metadata().map_err(|source| IssuerError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !file_meta.file_type().is_file() {
        return Err(IssuerError::InvalidKeyFile(format!(
            "key file {} must be a regular file",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        if link_meta.dev() != file_meta.dev() || link_meta.ino() != file_meta.ino() {
            return Err(IssuerError::InvalidKeyFile(format!(
                "key file {} changed while opening",
                path.display()
            )));
        }
        let mode = file_meta.permissions().mode() & 0o7777;
        if (mode & 0o7177) != 0 {
            return Err(IssuerError::InsecureKeyFilePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }
    }

    let mut raw = Vec::new();
    file.read_to_end(&mut raw)
        .map_err(|source| IssuerError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(raw)
}

fn write_file_atomic_0600(path: &Path, data: &[u8]) -> Result<(), IssuerError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| IssuerError::InvalidInput("key file path needs a file name".to_owned()))?;

    let mut suffix = [0u8; 8];
    fill_random(&mut suffix)?;
    let tmp_path: PathBuf = parent.join(format!(".{file_name}.{}.tmp", hex::encode(suffix)));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(&tmp_path).map_err(|source| IssuerError::Io {
        path: tmp_path.clone(),
        source,
    })?;

    let write_result = (|| -> std::io::Result<()> {
        file.write_all(data)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(source) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(IssuerError::Io {
            path: tmp_path,
            source,
        });
    }
    drop(file);

    if let Err(source) = fs::hard_link(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        if source.kind() == ErrorKind::AlreadyExists {
            return Err(IssuerError::KeyFileExists(path.to_path_buf()));
        }
        return Err(IssuerError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    let _ = fs::remove_file(&tmp_path);

    Ok(())
}
