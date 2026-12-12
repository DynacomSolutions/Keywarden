//! CLI for owner break-glass tokens and verified T3 SSH approvals.

use std::io::{self, BufRead, Read};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use ed25519_dalek::VerifyingKey;
use keywarden_issuer::agent_resource::{issue_t3_ssh, MAX_EVIDENCE_BYTES};
use keywarden_issuer::{
    build_cancel_record, issue_token, load_keyring, verify_with_keyring, EncryptedFileKey,
    IssueRequest, IssuedToken, IssuerError, KdfParams, KeyRingDocument, KeyRingEntry,
    PublicKeyMetadata, DEFAULT_BREAK_GLASS_ISS,
};
use keywarden_token::{GrantScope, GwsScope, TokenKind};
use serde::Serialize;
use time::OffsetDateTime;
use zeroize::Zeroizing;

#[derive(Debug, Parser)]
#[command(
    name = "keywarden-issuer",
    version,
    about = "Issuer for Keywarden break-glass tokens and verified T3 SSH approvals"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate an encrypted Ed25519 signing key file (mode 0600).
    Keygen {
        /// Output path for the encrypted key file.
        #[arg(long)]
        out: PathBuf,
        /// Key identifier carried in token footers.
        #[arg(long)]
        kid: String,
        /// Issuer identifier bound to this key.
        #[arg(long, default_value = DEFAULT_BREAK_GLASS_ISS)]
        iss: String,
        /// Read the encryption passphrase from stdin instead of a TTY prompt.
        #[arg(long)]
        passphrase_stdin: bool,
    },
    /// Read public key metadata from an encrypted key file without a passphrase.
    Pubkey {
        /// Path to the encrypted key file.
        #[arg(long)]
        key_file: PathBuf,
    },
    /// Mint a signed PASETO v4.public approval token and emit an audit event.
    Issue(Box<IssueArgs>),
    /// Mint an SSH approval from signed agent-resource evidence on stdin.
    IssueT3Ssh {
        #[arg(long)]
        key_file: PathBuf,
        #[arg(long)]
        aud: String,
        /// Operator-pinned agent-resource Ed25519 public key, in hex.
        #[arg(long)]
        evidence_key_file: PathBuf,
        #[arg(long)]
        audit_file: Option<PathBuf>,
        /// Read the passphrase on the first stdin line, before the evidence.
        #[arg(long)]
        passphrase_stdin: bool,
    },
    /// Verify a signed approval token offline against a keyring JSON file.
    Verify {
        /// Signed PASETO v4.public token string (use "-" or --token-stdin to read from stdin).
        #[arg(
            long,
            conflicts_with = "token_stdin",
            required_unless_present = "token_stdin"
        )]
        token: Option<String>,
        /// Read the signed PASETO v4.public token from stdin instead of argv.
        #[arg(long, conflicts_with = "token", required_unless_present = "token")]
        token_stdin: bool,
        /// Path to the trusted keyring JSON file.
        #[arg(long)]
        keyring: PathBuf,
        /// Expected deployment audience (keywarden:<deployment>).
        #[arg(long)]
        aud: String,
    },
    /// Emit a JSON cancel record ready for insertion into approval_cancel.
    CancelRecord {
        /// Nonce (jti) of the token to cancel.
        #[arg(long)]
        jti: String,
        /// Reason for cancelling the approval token.
        #[arg(long)]
        reason: String,
    },
}

#[derive(Debug, Args)]
struct IssueArgs {
    /// Path to the encrypted key file (must have mode 0600 on Unix).
    #[arg(long)]
    key_file: PathBuf,
    /// Deployment audience (keywarden:<deployment>).
    #[arg(long)]
    aud: String,
    /// Owner identifier who approved the grant.
    #[arg(long)]
    approver: String,
    /// Unique agent pod identifier.
    #[arg(long)]
    pod: String,
    /// Agent session identifier.
    #[arg(long)]
    session: String,
    /// Access kind to authorise.
    #[arg(long, value_enum)]
    kind: CliTokenKind,
    /// Comma-separated list of approved nodes (required for SSH kinds).
    #[arg(long, value_delimiter = ',')]
    nodes: Option<Vec<String>>,
    /// Grant duration in minutes (0 for ssh-amend).
    #[arg(long)]
    minutes: Option<u32>,
    /// Optional SHA-256 fingerprint of the agent public key.
    #[arg(long)]
    key_fp: Option<String>,
    /// Target database tenant (required for db-read).
    #[arg(long)]
    tenant: Option<String>,
    /// Target secret reference (required for cloudwarden-secret).
    #[arg(long)]
    secret: Option<String>,
    /// Target Google Workspace account (required for gws-token).
    #[arg(long)]
    account: Option<String>,
    /// Target Google Workspace scope (required for gws-token).
    #[arg(long, value_enum)]
    scope: Option<CliGwsScope>,
    /// Target 12-digit AWS account ID (required for aws-sso-read).
    #[arg(long)]
    aws_account_id: Option<String>,
    /// Target AWS SSO role or permission-set name (required for aws-sso-read).
    #[arg(long)]
    aws_role: Option<String>,
    /// Optional target AWS region (allowed for aws-sso-read).
    #[arg(long)]
    aws_region: Option<String>,
    /// Grant scope controlling thread reuse (defaults to thread).
    #[arg(long, value_enum)]
    grant_scope: Option<CliGrantScope>,
    /// Owning thread ID (optional for thread; required for thread-and-children and thread-to-thread).
    #[arg(long)]
    thread_id: Option<String>,
    /// Explicit target thread ID for thread-to-thread grants (repeatable).
    #[arg(long = "target-thread")]
    target_thread: Vec<String>,
    /// Optional JSONL audit log file with a monotonic counter.
    #[arg(long)]
    audit_file: Option<PathBuf>,
    /// Read the decryption passphrase from stdin instead of a TTY prompt.
    #[arg(long)]
    passphrase_stdin: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliTokenKind {
    #[value(name = "ssh")]
    Ssh,
    #[value(name = "ssh-extend")]
    SshExtend,
    #[value(name = "ssh-amend")]
    SshAmend,
    #[value(name = "db-read")]
    DbRead,
    #[value(name = "cloudwarden-secret")]
    CloudwardenSecret,
    #[value(name = "gws-token")]
    GwsToken,
    #[value(name = "aws-sso-read")]
    AwsSsoRead,
}

impl From<CliTokenKind> for TokenKind {
    fn from(value: CliTokenKind) -> Self {
        match value {
            CliTokenKind::Ssh => Self::Ssh,
            CliTokenKind::SshExtend => Self::SshExtend,
            CliTokenKind::SshAmend => Self::SshAmend,
            CliTokenKind::DbRead => Self::DbRead,
            CliTokenKind::CloudwardenSecret => Self::CloudwardenSecret,
            CliTokenKind::GwsToken => Self::GwsToken,
            CliTokenKind::AwsSsoRead => Self::AwsSsoRead,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliGwsScope {
    #[value(name = "readonly")]
    ReadOnly,
    #[value(name = "readwrite")]
    ReadWrite,
}

impl From<CliGwsScope> for GwsScope {
    fn from(value: CliGwsScope) -> Self {
        match value {
            CliGwsScope::ReadOnly => Self::ReadOnly,
            CliGwsScope::ReadWrite => Self::ReadWrite,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CliGrantScope {
    #[value(name = "thread")]
    Thread,
    #[value(name = "thread-and-children")]
    ThreadAndChildren,
    #[value(name = "thread-to-thread")]
    ThreadToThread,
}

impl From<CliGrantScope> for GrantScope {
    fn from(value: CliGrantScope) -> Self {
        match value {
            CliGrantScope::Thread => Self::Thread,
            CliGrantScope::ThreadAndChildren => Self::ThreadAndChildren,
            CliGrantScope::ThreadToThread => Self::ThreadToThread,
        }
    }
}

#[derive(Debug, Serialize)]
struct KeygenOutput {
    #[serde(flatten)]
    public_key: PublicKeyMetadata,
    keyring: KeyRingDocument,
}

fn read_passphrase(from_stdin: bool, confirm: bool) -> Result<Zeroizing<String>, IssuerError> {
    if from_stdin {
        let mut line = Zeroizing::new(String::new());
        let stdin = io::stdin();
        stdin
            .lock()
            .read_line(&mut line)
            .map_err(|source| IssuerError::Io {
                path: PathBuf::from("<stdin>"),
                source,
            })?;
        while line.ends_with(['\n', '\r']) {
            line.pop();
        }
        if line.is_empty() {
            return Err(IssuerError::InvalidPassphrase(
                "passphrase on stdin must not be empty",
            ));
        }
        return Ok(line);
    }

    let first = Zeroizing::new(
        rpassword::prompt_password("Passphrase: ").map_err(|source| IssuerError::Io {
            path: PathBuf::from("<tty>"),
            source,
        })?,
    );
    if first.is_empty() {
        return Err(IssuerError::InvalidPassphrase(
            "passphrase must not be empty",
        ));
    }
    if confirm {
        let second = Zeroizing::new(rpassword::prompt_password("Confirm passphrase: ").map_err(
            |source| IssuerError::Io {
                path: PathBuf::from("<tty>"),
                source,
            },
        )?);
        if first.as_str() != second.as_str() {
            return Err(IssuerError::InvalidPassphrase("passphrases do not match"));
        }
    }
    Ok(first)
}

fn read_token_from_stdin() -> Result<Zeroizing<String>, IssuerError> {
    let mut line = Zeroizing::new(String::new());
    let stdin = io::stdin();
    stdin
        .lock()
        .read_line(&mut line)
        .map_err(|source| IssuerError::Io {
            path: PathBuf::from("<stdin>"),
            source,
        })?;
    while line.ends_with(['\n', '\r']) {
        line.pop();
    }
    if line.is_empty() {
        return Err(IssuerError::InvalidInput(
            "token on stdin must not be empty".to_owned(),
        ));
    }
    Ok(line)
}

fn print_issued(issued: IssuedToken) -> Result<(), IssuerError> {
    let audit_json =
        serde_json::to_string(&issued.audit).map_err(|e| IssuerError::AuditLog(e.to_string()))?;
    eprintln!("{audit_json}");
    println!("{}", issued.token);
    Ok(())
}

fn run(cli: Cli) -> Result<(), IssuerError> {
    match cli.command {
        Command::Keygen {
            out,
            kid,
            iss,
            passphrase_stdin,
        } => {
            let passphrase = read_passphrase(passphrase_stdin, true)?;
            let meta = EncryptedFileKey::generate_and_save(
                &out,
                &kid,
                &iss,
                &passphrase,
                KdfParams::default(),
            )?;
            let output = KeygenOutput {
                keyring: KeyRingDocument {
                    keys: vec![KeyRingEntry {
                        kid: meta.kid.clone(),
                        iss: meta.iss.clone(),
                        public_key_hex: Some(meta.public_key_hex.clone()),
                        public_key_base64url: None,
                    }],
                },
                public_key: meta,
            };
            let json = serde_json::to_string_pretty(&output)
                .map_err(|e| IssuerError::InvalidKeyFile(e.to_string()))?;
            println!("{json}");
        }
        Command::Pubkey { key_file } => {
            let meta = EncryptedFileKey::read_public_metadata(&key_file)?;
            let json = serde_json::to_string_pretty(&meta)
                .map_err(|e| IssuerError::InvalidKeyFile(e.to_string()))?;
            println!("{json}");
        }
        Command::Issue(args) => {
            let IssueArgs {
                key_file,
                aud,
                approver,
                pod,
                session,
                kind,
                nodes,
                minutes,
                key_fp,
                tenant,
                secret,
                account,
                scope,
                aws_account_id,
                aws_role,
                aws_region,
                grant_scope,
                thread_id,
                target_thread,
                audit_file,
                passphrase_stdin,
            } = *args;
            let token_kind: TokenKind = kind.into();
            let resolved_minutes = match (token_kind, minutes) {
                (TokenKind::SshAmend, None) => 0,
                (_, Some(m)) => m,
                (_, None) => {
                    return Err(IssuerError::InvalidInput(
                        "--minutes is required for this token kind".to_owned(),
                    ));
                }
            };
            let effective_scope = grant_scope.unwrap_or(CliGrantScope::Thread);
            match effective_scope {
                CliGrantScope::Thread => {
                    if !target_thread.is_empty() {
                        return Err(IssuerError::InvalidInput(
                            "--target-thread is only allowed with --grant-scope thread-to-thread"
                                .to_owned(),
                        ));
                    }
                }
                CliGrantScope::ThreadAndChildren => {
                    if thread_id.is_none() {
                        return Err(IssuerError::InvalidInput(
                            "--thread-id is required for --grant-scope thread-and-children"
                                .to_owned(),
                        ));
                    }
                    if !target_thread.is_empty() {
                        return Err(IssuerError::InvalidInput(
                            "--target-thread is only allowed with --grant-scope thread-to-thread"
                                .to_owned(),
                        ));
                    }
                }
                CliGrantScope::ThreadToThread => {
                    if thread_id.is_none() {
                        return Err(IssuerError::InvalidInput(
                            "--thread-id is required for --grant-scope thread-to-thread".to_owned(),
                        ));
                    }
                    if target_thread.is_empty() {
                        return Err(IssuerError::InvalidInput(
                            "at least one --target-thread is required for --grant-scope thread-to-thread"
                                .to_owned(),
                        ));
                    }
                }
            }

            let passphrase = read_passphrase(passphrase_stdin, false)?;
            let backend = EncryptedFileKey::unlock(&key_file, &passphrase)?;

            let mut req =
                IssueRequest::new(aud, approver, pod, session, token_kind, resolved_minutes);
            req.nodes = nodes;
            req.key_fp = key_fp;
            req.tenant = tenant;
            req.secret = secret;
            req.account = account;
            req.scope = scope.map(Into::into);
            req.aws_account_id = aws_account_id;
            req.aws_role = aws_role;
            req.aws_region = aws_region;
            req.grant_scope = grant_scope.map(Into::into);
            req.thread_id = thread_id;
            req.target_threads = if target_thread.is_empty() {
                None
            } else {
                Some(target_thread)
            };

            print_issued(issue_token(&backend, &req, audit_file.as_deref())?)?;
        }
        Command::IssueT3Ssh {
            key_file,
            aud,
            evidence_key_file,
            audit_file,
            passphrase_stdin,
        } => {
            let raw =
                std::fs::read_to_string(&evidence_key_file).map_err(|source| IssuerError::Io {
                    path: evidence_key_file,
                    source,
                })?;
            let mut key = [0; 32];
            let invalid_key = || {
                IssuerError::InvalidInput("invalid agent-resource evidence public key".to_owned())
            };
            hex::decode_to_slice(raw.trim(), &mut key).map_err(|_| invalid_key())?;
            let evidence_key = VerifyingKey::from_bytes(&key).map_err(|_| invalid_key())?;
            let passphrase = read_passphrase(passphrase_stdin, false)?;
            let mut evidence = Vec::new();
            io::stdin()
                .lock()
                .take((MAX_EVIDENCE_BYTES + 1) as u64)
                .read_to_end(&mut evidence)
                .map_err(|source| IssuerError::Io {
                    path: PathBuf::from("<stdin>"),
                    source,
                })?;
            let backend = EncryptedFileKey::unlock(&key_file, &passphrase)?;
            print_issued(issue_t3_ssh(
                &backend,
                &evidence_key,
                &evidence,
                &aud,
                OffsetDateTime::now_utc(),
                audit_file.as_deref(),
            )?)?;
        }
        Command::Verify {
            token,
            token_stdin,
            keyring,
            aud,
        } => {
            let token_value = if token_stdin {
                read_token_from_stdin()?
            } else {
                match token {
                    Some(t) if t == "-" => read_token_from_stdin()?,
                    Some(t) => Zeroizing::new(t),
                    None => {
                        return Err(IssuerError::InvalidInput(
                            "either --token or --token-stdin is required".to_owned(),
                        ));
                    }
                }
            };
            let ring = load_keyring(&keyring)?;
            let verified =
                verify_with_keyring(&token_value, &ring, &aud, OffsetDateTime::now_utc())?;
            let json = serde_json::to_string_pretty(&verified.claims)
                .map_err(|e| IssuerError::InvalidInput(e.to_string()))?;
            println!("{json}");
        }
        Command::CancelRecord { jti, reason } => {
            let record = build_cancel_record(&jti, &reason, OffsetDateTime::now_utc())?;
            let json = serde_json::to_string_pretty(&record)
                .map_err(|e| IssuerError::InvalidInput(e.to_string()))?;
            println!("{json}");
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
