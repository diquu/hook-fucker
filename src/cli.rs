use anyhow::{bail, Result};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Options {
    pub verbose: bool,
    pub help: bool,
}

pub fn parse_args<I, S>(args: I) -> Result<Options>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut options = Options::default();
    for argument in args {
        match argument.as_ref() {
            "-v" | "--verbose" => options.verbose = true,
            "-h" | "--help" => options.help = true,
            unknown => bail!("Unknown option: {unknown}. Use --help for usage."),
        }
    }
    Ok(options)
}

pub const USAGE: &str = "Usage: hook-fucker.exe [--verbose] [--help]\n\n  -v, --verbose  Print every running driver service and loaded image path\n  -h, --help     Show this help message";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_verbose_and_help_options() {
        assert_eq!(
            parse_args(["--verbose", "--help"]).unwrap(),
            Options {
                verbose: true,
                help: true
            }
        );
        assert!(parse_args(["-v"]).unwrap().verbose);
    }

    #[test]
    fn rejects_unknown_options() {
        assert!(parse_args(["--not-a-real-option"]).is_err());
    }
}
