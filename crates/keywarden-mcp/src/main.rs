use std::env;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use keywarden_mcp::{
    acp_manifest, McpConfig, McpServer, Metrics, UnixSocketBrokerClient, WebConfig, WebServer,
    DEFAULT_SOCKET_PATH, DEFAULT_WEB_LISTEN,
};

fn usage() -> &'static str {
    "Usage:\n  \
     keywarden-mcp [serve] [--socket <path>] [--base-url <url>]\n  \
     keywarden-mcp acp-manifest\n  \
     keywarden-mcp web [--listen <addr>] [--socket <path>] [--base-url <url>]\n  \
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
    },
    Web {
        listen: String,
        socket: PathBuf,
        base_url: Option<String>,
    },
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

fn parse_args<I, S>(mut args: I) -> Result<Command, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let _bin = args.next();
    let mut socket = default_socket();
    let mut base_url = default_base_url();
    let mut listen = default_listen();

    let Some(first) = args.next() else {
        return Ok(Command::Serve { socket, base_url });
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
            parse_common_flags(args, &mut socket, &mut base_url, None)?;
            Ok(Command::Serve { socket, base_url })
        }
        "web" => {
            parse_common_flags(args, &mut socket, &mut base_url, Some(&mut listen))?;
            Ok(Command::Web {
                listen,
                socket,
                base_url,
            })
        }
        flag if flag.starts_with('-') => {
            let chained = std::iter::once(first.as_ref().to_owned())
                .chain(args.map(|a| a.as_ref().to_owned()));
            parse_common_flags(chained, &mut socket, &mut base_url, None)?;
            Ok(Command::Serve { socket, base_url })
        }
        other => Err(format!("unknown subcommand '{other}'\n{}", usage())),
    }
}

fn parse_common_flags<I, S>(
    mut args: I,
    socket: &mut PathBuf,
    base_url: &mut Option<String>,
    mut listen: Option<&mut String>,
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
            "--listen" => {
                let Some(ref mut target) = listen else {
                    return Err(format!(
                        "--listen is only valid for the web subcommand\n{}",
                        usage()
                    ));
                };
                **target = next_val("--listen")?;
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
        Command::Serve { socket, base_url } => {
            let broker = Arc::new(UnixSocketBrokerClient::new(socket));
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
        } => {
            let broker = Arc::new(UnixSocketBrokerClient::new(socket));
            let metrics = Arc::new(Metrics::new());
            let server = WebServer::bind(
                WebConfig {
                    listen_addr: listen,
                    base_url,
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
            ]
            .into_iter(),
        )
        .expect("serve parses");
        assert_eq!(
            cmd,
            Command::Serve {
                socket: PathBuf::from("/var/run/test.sock"),
                base_url: Some("https://approvals.example".to_owned()),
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
            }
        );
    }

    #[test]
    fn rejects_unknown_subcommand() {
        let err = parse_args(["keywarden-mcp", "nope"].into_iter()).expect_err("unknown fails");
        assert!(err.contains("unknown subcommand"));
    }
}
