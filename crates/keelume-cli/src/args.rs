use std::{ffi::OsString, path::PathBuf};

use crate::CliError;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GlobalOptions {
    pub json: bool,
    pub project_root: Option<PathBuf>,
    pub implementation_root: Option<PathBuf>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommandLine {
    pub options: GlobalOptions,
    pub group: String,
    pub action: String,
    pub request: Option<OsString>,
}

impl GlobalOptions {
    pub(crate) fn split(raw: &[OsString]) -> Result<(Self, &[OsString]), CliError> {
        let mut index = 0;
        let mut options = GlobalOptions::default();
        while index < raw.len() {
            let token = utf8(&raw[index])?;
            match token.as_str() {
                "--json" => {
                    if options.json {
                        return Err(CliError::cli("duplicate_flag", "duplicate --json"));
                    }
                    options.json = true;
                    index += 1;
                }
                "--project-root" => {
                    if options.project_root.is_some() {
                        return Err(CliError::cli("duplicate_flag", "duplicate --project-root"));
                    }
                    let value = raw.get(index + 1).ok_or_else(|| {
                        CliError::cli("missing_value", "--project-root needs a value")
                    })?;
                    let path = PathBuf::from(value);
                    require_absolute(&path, "--project-root")?;
                    options.project_root = Some(path);
                    index += 2;
                }
                "--implementation-root" => {
                    if options.implementation_root.is_some() {
                        return Err(CliError::cli(
                            "duplicate_flag",
                            "duplicate --implementation-root",
                        ));
                    }
                    let value = raw.get(index + 1).ok_or_else(|| {
                        CliError::cli("missing_value", "--implementation-root needs a value")
                    })?;
                    let path = PathBuf::from(value);
                    require_absolute(&path, "--implementation-root")?;
                    options.implementation_root = Some(path);
                    index += 2;
                }
                "--help" | "-h" | "--version" => break,
                value if value.starts_with('-') => {
                    return Err(CliError::cli(
                        "unknown_flag",
                        format!("unknown global flag {value}"),
                    ));
                }
                _ => break,
            }
        }
        Ok((options, &raw[index..]))
    }
}

pub(crate) enum HelpTarget {
    Root,
    Group(String),
    Command(String, String),
}

impl HelpTarget {
    pub(crate) fn parse(words: &[OsString]) -> Result<Option<Self>, CliError> {
        let is_flag = |word: &OsString| word == "--help" || word == "-h";
        let path = match words {
            [help, path @ ..] if help == "help" => path,
            [path @ .., flag] if path.len() <= 2 && is_flag(flag) => path,
            _ => return Ok(None),
        };
        match path {
            [] => Ok(Some(Self::Root)),
            [group] => Ok(Some(Self::Group(utf8(group)?))),
            [group, action] => Ok(Some(Self::Command(utf8(group)?, utf8(action)?))),
            _ => Err(CliError::cli(
                "unexpected_argument",
                "usage: keelume help [GROUP [ACTION]]",
            )),
        }
    }
}

impl CommandLine {
    pub fn parse(raw: Vec<OsString>) -> Result<Self, CliError> {
        let (options, words) = GlobalOptions::split(&raw)?;
        Self::from_words(options, words)
    }

    pub(crate) fn from_words(options: GlobalOptions, raw: &[OsString]) -> Result<Self, CliError> {
        let group = raw
            .first()
            .ok_or_else(|| CliError::cli("missing_command", "missing command group"))?;
        let action = raw
            .get(1)
            .ok_or_else(|| CliError::cli("missing_command", "missing command action"))?;
        let group = utf8(group)?;
        let action = utf8(action)?;
        let mut index = 2;

        let mut request = None;
        while index < raw.len() {
            let token = utf8(&raw[index])?;
            if token != "--request" {
                return Err(CliError::cli(
                    "unexpected_argument",
                    format!("unexpected argument {token}"),
                ));
            }
            if request.is_some() {
                return Err(CliError::cli("duplicate_flag", "duplicate --request"));
            }
            request = Some(
                raw.get(index + 1)
                    .ok_or_else(|| CliError::cli("missing_value", "--request needs a value"))?
                    .clone(),
            );
            index += 2;
        }

        Ok(Self {
            options,
            group,
            action,
            request,
        })
    }

    pub fn project_root(&self) -> Result<&std::path::Path, CliError> {
        self.options
            .project_root
            .as_deref()
            .ok_or_else(|| CliError::cli("missing_project_root", "--project-root is required"))
    }

    pub fn implementation_root(&self) -> Result<&std::path::Path, CliError> {
        Ok(self
            .options
            .implementation_root
            .as_deref()
            .unwrap_or(self.project_root()?))
    }
}

fn utf8(value: &OsString) -> Result<String, CliError> {
    value
        .clone()
        .into_string()
        .map_err(|_| CliError::cli("invalid_utf8", "command arguments must be UTF-8"))
}

fn require_absolute(path: &std::path::Path, flag: &str) -> Result<(), CliError> {
    if path.is_absolute() {
        Ok(())
    } else {
        Err(CliError::cli(
            "non_absolute_root",
            format!("{flag} must be absolute"),
        ))
    }
}

#[cfg(test)]
mod native_options_contract {
    use super::*;

    #[test]
    fn native_flags_refuse_before_reading_a_request() {
        for (group, action) in [("hook", "pre-tool-use"), ("workspace", "edit")] {
            for (flag, value) in [("--host", "codex"), ("--mode", "governed")] {
                let args = [group, action, flag, value, "--request", "absent"];
                let error = CommandLine::parse(args.iter().map(OsString::from).collect()).unwrap_err();
                assert_eq!(error.code.as_ref(), "unexpected_argument");
            }
        }
    }
}
