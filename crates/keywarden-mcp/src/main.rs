use std::env;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use keywarden_mcp::{
    acp_manifest, McpConfig, McpServer, Metrics, UnixSocketBrokerClient, WebAuthConfig, WebConfig,
    WebServer, DEFAULT_SOCKET_PATH, DEFAULT_WEB_LISTEN,
};

fn usage() -> &'static str {
    "Usage:\n  \
     keywarden-mcp [serve] [--socket <path>] [--base-url <url>] [--sa-token-file <path>]\n  \
     keywarden-mcp acp-manifest\n  \
     keywarden-mcp web [--listen <addr>] [--socket <path>] [--base-url <url>] \
     [--sa-token-file <path>] [--auth-token-file <path>] [--approver <principal>] \
     [--allowed-host <host>]... [--allowed-origin <origin>]...\n  \
     keywarden-mcp --version | --help"
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    Help,
    Version,
    AcpManifest,
    Serve {
        socket: PathBuf,
        base_url: Option<String>,
        sa_token_file: Option<PathBuf>,
    },
    Web {
        listen: String,
        socket: PathBuf,
        base_url: Option<String>,
        sa_token_file: Option<PathBuf>,
        auth_token_file: Option<PathBuf>,
        approver: Option<String>,
        allowed_hosts: Vec<String>,
        allowed_origins: Vec<String>,
    },
}

#[derive(Debug, Default)]
struct WebFlagTargets<'a> {
    listen: Option<&'a mut String>,
    auth_token_file: Option<&'a mut Option<PathBuf>>,
    approver: Option<&'a mut Option<String>>,
    allowed_hosts: Option<&'a mut Vec<String>>,
    allowed_origins: Option<&'a mut Vec<String>>,
}

fn default_socket() -> PathBuf {
    env::var("KEYWARDEN_SOCKET")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH), PathBuf::from)
}

fn default_base_url() -> Option<String> {
    env::var("KEYWARDEN_WEB_BASE_URL")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn default_listen() -> String {
    env::var("KEYWARDEN_WEB_LISTEN")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_WEB_LISTEN.to_owned())
}

fn default_auth_token_file() -> Option<PathBuf> {
    env::var("KEYWARDEN_WEB_AUTH_TOKEN_FILE")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn default_sa_token_file() -> Option<PathBuf> {
    env::var("KEYWARDEN_SA_TOKEN_FILE")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn default_approver() -> Option<String> {
    env::var("KEYWARDEN_WEB_APPROVER")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn default_csv_env(name: &str) -> Vec<String> {
    env::var(name)
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn resolve_web_auth(
    auth_token_file: Option<&PathBuf>,
    approver: Option<String>,
) -> Result<Option<WebAuthConfig>, String> {
    let token = if let Some(path) = auth_token_file {
        let raw = fs::read_to_string(path).map_err(|e| {
            format!(
                "failed to read web auth token file '{}': {e}",
                path.display()
            )
        })?;
        Some(raw.trim_end_matches(['\r', '\n']).to_owned())
    } else {
        env::var("KEYWARDEN_WEB_AUTH_TOKEN")
            .ok()
            .filter(|v| !v.is_empty())
    };

    match (token, approver) {
        (Some(tok), Some(principal)) => Ok(Some(WebAuthConfig::new(tok, principal))),
        (None, _) => Err(
            "web UI authentication token is required (set --auth-token-file, KEYWARDEN_WEB_AUTH_TOKEN_FILE, or KEYWARDEN_WEB_AUTH_TOKEN)"
                .to_owned(),
        ),
        (Some(_), None) => Err(
            "web UI owner approver principal is required (set --approver or KEYWARDEN_WEB_APPROVER)"
                .to_owned(),
        ),
    }
}

fn parse_args<I, S>(mut args: I) -> Result<Command, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let _bin = args.next();
    let mut socket = default_socket();
    let mut base_url = default_base_url();
    let mut sa_token_file = default_sa_token_file();
    let mut listen = default_listen();
    let mut auth_token_file = default_auth_token_file();
    let mut approver = default_approver();
    let mut allowed_hosts = default_csv_env("KEYWARDEN_WEB_ALLOWED_HOSTS");
    let mut allowed_origins = default_csv_env("KEYWARDEN_WEB_ALLOWED_ORIGINS");

    let Some(first) = args.next() else {
        return Ok(Command::Serve {
            socket,
            base_url,
            sa_token_file,
        });
    };

    match first.as_ref() {
        "--help" | "-h" => Ok(Command::Help),
        "--version" | "-V" => Ok(Command::Version),
        "acp-manifest" => {
            if let Some(extra) = args.next() {
                return Err(format!(
                    "unexpected argument '{}' for acp-manifest\n{}",
                    extra.as_ref(),
                    usage()
                ));
            }
            Ok(Command::AcpManifest)
        }
        "serve" => {
            parse_common_flags(
                args,
                &mut socket,
                &mut base_url,
                &mut sa_token_file,
                WebFlagTargets::default(),
            )?;
            Ok(Command::Serve {
                socket,
                base_url,
                sa_token_file,
            })
        }
        "web" => {
            parse_common_flags(
                args,
                &mut socket,
                &mut base_url,
                &mut sa_token_file,
                WebFlagTargets {
                    listen: Some(&mut listen),
                    auth_token_file: Some(&mut auth_token_file),
                    approver: Some(&mut approver),
                    allowed_hosts: Some(&mut allowed_hosts),
                    allowed_origins: Some(&mut allowed_origins),
                },
            )?;
            Ok(Command::Web {
                listen,
                socket,
                base_url,
                sa_token_file,
                auth_token_file,
                approver,
                allowed_hosts,
                allowed_origins,
            })
        }
        flag if flag.starts_with('-') => {
            let chained = std::iter::once(first.as_ref().to_owned())
                .chain(args.map(|a| a.as_ref().to_owned()));
            parse_common_flags(
                chained,
                &mut socket,
                &mut base_url,
                &mut sa_token_file,
                WebFlagTargets::default(),
            )?;
            Ok(Command::Serve {
                socket,
                base_url,
                sa_token_file,
            })
        }
        other => Err(format!("unknown subcommand '{other}'\n{}", usage())),
    }
}

fn parse_common_flags<I, S>(
    mut args: I,
    socket: &mut PathBuf,
    base_url: &mut Option<String>,
    sa_token_file: &mut Option<PathBuf>,
    mut web: WebFlagTargets<'_>,
) -> Result<(), String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    while let Some(arg) = args.next() {
        let mut next_val = |flag: &str| -> Result<String, String> {
            args.next()
                .map(|v| v.as_ref().to_owned())
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match arg.as_ref() {
            "--socket" => *socket = PathBuf::from(next_val("--socket")?),
            "--base-url" => *base_url = Some(next_val("--base-url")?),
            "--sa-token-file" => *sa_token_file = Some(PathBuf::from(next_val("--sa-token-file")?)),
            "--listen" => {
                let Some(ref mut target) = web.listen else {
                    return Err(format!(
                        "--listen is only valid for the web subcommand\n{}",
                        usage()
                    ));
                };
                **target = next_val("--listen")?;
            }
            "--auth-token-file" => {
                let Some(ref mut target) = web.auth_token_file else {
                    return Err(format!(
                        "--auth-token-file is only valid for the web subcommand\n{}",
                        usage()
                    ));
                };
                **target = Some(PathBuf::from(next_val("--auth-token-file")?));
            }
            "--approver" => {
                let Some(ref mut target) = web.approver else {
                    return Err(format!(
                        "--approver is only valid for the web subcommand\n{}",
                        usage()
                    ));
                };
                **target = Some(next_val("--approver")?);
            }
            "--allowed-host" => {
                let Some(ref mut target) = web.allowed_hosts else {
                    return Err(format!(
                        "--allowed-host is only valid for the web subcommand\n{}",
                        usage()
                    ));
                };
                target.push(next_val("--allowed-host")?);
            }
            "--allowed-origin" => {
                let Some(ref mut target) = web.allowed_origins else {
                    return Err(format!(
                        "--allowed-origin is only valid for the web subcommand\n{}",
                        usage()
                    ));
                };
                target.push(next_val("--allowed-origin")?);
            }
            other => return Err(format!("unknown argument '{other}'\n{}", usage())),
        }
    }
    Ok(())
}

fn run<I, S>(args: I) -> Result<Option<String>, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    match parse_args(args)? {
        Command::Help => Ok(Some(usage().to_owned())),
        Command::Version => Ok(Some(format!("keywarden-mcp {}", env!("CARGO_PKG_VERSION")))),
        Command::AcpManifest => {
            let manifest = serde_json::to_string_pretty(&acp_manifest())
                .map_err(|e| format!("failed to format ACP manifest: {e}"))?;
            Ok(Some(manifest))
        }
        Command::Serve {
            socket,
            base_url,
            sa_token_file,
        } => {
            let mut client = UnixSocketBrokerClient::new(socket);
            if let Some(path) = sa_token_file {
                client = client.with_sa_token_file(path);
            }
            let broker = Arc::new(client);
            let metrics = Arc::new(Metrics::new());
            let server = McpServer::new(broker, metrics, McpConfig { base_url });
            let stdin = io::stdin();
            let stdout = io::stdout();
            server
                .serve_io(stdin.lock(), stdout.lock())
                .map_err(|e| format!("MCP stdio server error: {e}"))?;
            Ok(None)
        }
        Command::Web {
            listen,
            socket,
            base_url,
            sa_token_file,
            auth_token_file,
            approver,
            allowed_hosts,
            allowed_origins,
        } => {
            let auth = resolve_web_auth(auth_token_file.as_ref(), approver)?;
            let mut client = UnixSocketBrokerClient::new(socket);
            if let Some(path) = sa_token_file {
                client = client.with_sa_token_file(path);
            }
            let broker = Arc::new(client);
            let metrics = Arc::new(Metrics::new());
            let server = WebServer::bind(
                WebConfig {
                    listen_addr: listen,
                    base_url,
                    auth,
                    allowed_hosts,
                    allowed_origins,
                },
                broker,
                metrics,
            )
            .map_err(|e| format!("failed to bind web server: {e}"))?;
            eprintln!(
                "keywarden-mcp web listening on http://{}",
                server.local_addr()
            );
            server
                .serve()
                .map_err(|e| format!("web server error: {e}"))?;
            Ok(None)
        }
    }
}

fn main() -> ExitCode {
    match run(env::args()) {
        Ok(Some(msg)) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Ok(None) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prints_version_help_and_acp_manifest() {
        let ver = run(["keywarden-mcp", "--version"].into_iter())
            .expect("version succeeds")
            .expect("version prints");
        assert!(ver.starts_with("keywarden-mcp "));

        let help = run(["keywarden-mcp", "--help"].into_iter())
            .expect("help succeeds")
            .expect("help prints");
        assert!(help.contains("acp-manifest"));
        assert!(help.contains("web"));

        let manifest_str = run(["keywarden-mcp", "acp-manifest"].into_iter())
            .expect("acp-manifest succeeds")
            .expect("acp-manifest prints");
        let parsed: serde_json::Value =
            serde_json::from_str(&manifest_str).expect("manifest is valid JSON");
        assert_eq!(parsed["card_version"], 1);
        assert_eq!(parsed["tools"].as_array().expect("tools array").len(), 11);
    }

    #[test]
    fn parses_serve_and_web_flags() {
        let cmd = parse_args(
            [
                "keywarden-mcp",
                "serve",
                "--socket",
                "/var/run/test.sock",
                "--base-url",
                "https://approvals.example",
                "--sa-token-file",
                "/var/run/secrets/kubernetes.io/serviceaccount/token",
            ]
            .into_iter(),
        )
        .expect("serve parses");
        assert_eq!(
            cmd,
            Command::Serve {
                socket: PathBuf::from("/var/run/test.sock"),
                base_url: Some("https://approvals.example".to_owned()),
                sa_token_file: Some(PathBuf::from(
                    "/var/run/secrets/kubernetes.io/serviceaccount/token"
                )),
            }
        );

        let web_cmd = parse_args(
            [
                "keywarden-mcp",
                "web",
                "--listen",
                "127.0.0.1:9090",
                "--socket",
                "/var/run/test.sock",
                "--auth-token-file",
                "/run/secrets/web.token",
                "--approver",
                "thomas@example",
                "--allowed-host",
                "approvals.internal",
                "--allowed-origin",
                "https://approvals.internal",
            ]
            .into_iter(),
        )
        .expect("web parses");
        assert_eq!(
            web_cmd,
            Command::Web {
                listen: "127.0.0.1:9090".to_owned(),
                socket: PathBuf::from("/var/run/test.sock"),
                base_url: default_base_url(),
                sa_token_file: default_sa_token_file(),
                auth_token_file: Some(PathBuf::from("/run/secrets/web.token")),
                approver: Some("thomas@example".to_owned()),
                allowed_hosts: vec!["approvals.internal".to_owned()],
                allowed_origins: vec!["https://approvals.internal".to_owned()],
            }
        );
    }

    #[test]
    fn rejects_unknown_subcommand() {
        let err = parse_args(["keywarden-mcp", "nope"].into_iter()).expect_err("unknown fails");
        assert!(err.contains("unknown subcommand"));
    }
}
