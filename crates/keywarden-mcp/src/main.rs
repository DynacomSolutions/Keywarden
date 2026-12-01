use std::env;
use std::process::ExitCode;

fn usage() -> &'static str {
    "Usage: keywarden-mcp [--version | --help]"
}

fn run<I, S>(mut args: I) -> Result<String, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let _bin = args.next();
    match args.next().as_ref().map(AsRef::as_ref) {
        Some("--help" | "-h") => Ok(usage().to_owned()),
        Some("--version" | "-V") => Ok(format!("keywarden-mcp {}", env!("CARGO_PKG_VERSION"))),
        Some(other) => Err(format!("unknown argument '{other}'\n{}", usage())),
        None => Err(format!(
            "keywarden-mcp server is not yet implemented (token crate version {})",
            keywarden_token::SUPPORTED_VERSION
        )),
    }
}

fn main() -> ExitCode {
    match run(env::args()) {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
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
    fn prints_version_and_help() {
        assert!(run(["keywarden-mcp", "--version"].into_iter())
            .expect("version succeeds")
            .starts_with("keywarden-mcp "));
        assert!(run(["keywarden-mcp", "--help"].into_iter())
            .expect("help succeeds")
            .contains("keywarden-mcp"));
    }
}
