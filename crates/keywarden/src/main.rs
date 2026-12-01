use std::env;
use std::process::ExitCode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Broker,
    Signer,
    Node,
}

impl Role {
    fn parse(arg: &str) -> Option<Self> {
        match arg {
            "broker" => Some(Self::Broker),
            "signer" => Some(Self::Signer),
            "node" => Some(Self::Node),
            _ => None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Broker => "broker",
            Self::Signer => "signer",
            Self::Node => "node",
        }
    }
}

fn usage() -> &'static str {
    "Usage: keywarden <broker|signer|node> | --version | --help"
}

fn run<I, S>(mut args: I) -> Result<String, String>
where
    I: Iterator<Item = S>,
    S: AsRef<str>,
{
    let _bin = args.next();
    let Some(first) = args.next() else {
        return Err(usage().to_owned());
    };
    match first.as_ref() {
        "--help" | "-h" => Ok(usage().to_owned()),
        "--version" | "-V" => Ok(format!("keywarden {}", env!("CARGO_PKG_VERSION"))),
        other => match Role::parse(other) {
            Some(role) => Err(format!(
                "role '{}' is not yet implemented in this scaffold (token crate version {})",
                role.as_str(),
                keywarden_token::SUPPORTED_VERSION
            )),
            None => Err(format!("unknown role '{other}'\n{}", usage())),
        },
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
    fn parses_known_roles() {
        assert_eq!(Role::parse("broker"), Some(Role::Broker));
        assert_eq!(Role::parse("signer"), Some(Role::Signer));
        assert_eq!(Role::parse("node"), Some(Role::Node));
        assert_eq!(Role::parse("other"), None);
    }

    #[test]
    fn prints_version_and_help() {
        assert!(run(["keywarden", "--version"].into_iter())
            .expect("version succeeds")
            .starts_with("keywarden "));
        assert!(run(["keywarden", "--help"].into_iter())
            .expect("help succeeds")
            .contains("broker|signer|node"));
    }

    #[test]
    fn rejects_unknown_role() {
        let err = run(["keywarden", "invalid"].into_iter()).expect_err("unknown role fails");
        assert!(err.contains("unknown role"));
    }
}
