mod args;
mod commands;
mod error;
mod output;
mod request;

use std::{ffi::OsString, process::ExitCode};

pub use args::{CommandLine, GlobalOptions};
pub use error::{CliError, CliErrorSource};

#[derive(Debug)]
pub struct ProcessFailure {
    pub json_mode: bool,
    pub command: Option<(String, String)>,
    pub error: CliError,
}

pub fn run_process(arguments: impl IntoIterator<Item = OsString>) -> ExitCode {
    match run(arguments) {
        Ok(rendered) => {
            print!("{rendered}");
            ExitCode::SUCCESS
        }
        Err(failure) => {
            let rendered =
                output::render_failure(failure.json_mode, failure.command.as_ref(), &failure.error);
            print!("{rendered}");
            ExitCode::from(failure.error.exit_code())
        }
    }
}

pub fn run(arguments: impl IntoIterator<Item = OsString>) -> Result<String, ProcessFailure> {
    let raw = arguments.into_iter().collect::<Vec<_>>();
    let json_hint = raw.iter().any(|value| value == "--json");
    let parse_failure = |error| ProcessFailure {
        json_mode: json_hint,
        command: None,
        error,
    };
    let (options, words) = GlobalOptions::split(&raw).map_err(parse_failure)?;
    if let [flag] = words
        && flag == "--version"
    {
        let data = serde_json::json!({
            "product": "keelume",
            "version": env!("CARGO_PKG_VERSION"),
            "source_commit": option_env!("KEELUME_RELEASE_COMMIT"),
            "source_tree": option_env!("KEELUME_RELEASE_TREE"),
            "source_tag": option_env!("KEELUME_RELEASE_TAG"),
            "target": option_env!("KEELUME_RELEASE_TARGET"),
        });
        return output::render_success(options.json, "version", "show", data)
            .map_err(parse_failure);
    }
    if let Some(target) = args::HelpTarget::parse(words).map_err(parse_failure)? {
        let level = match &target {
            args::HelpTarget::Root => "root",
            args::HelpTarget::Group(_) => "group",
            args::HelpTarget::Command(_, _) => "command",
        };
        return commands::help(&target)
            .and_then(|page| page.render(options.json, level))
            .map_err(|error| ProcessFailure {
                json_mode: options.json,
                command: Some(("help".into(), level.into())),
                error,
            });
    }
    let command_line = CommandLine::from_words(options, words).map_err(parse_failure)?;
    let command = Some((command_line.group.clone(), command_line.action.clone()));
    let value = commands::dispatch(&command_line).map_err(|error| ProcessFailure {
        json_mode: command_line.options.json,
        command: command.clone(),
        error,
    })?;
    output::render_success(
        command_line.options.json,
        &command_line.group,
        &command_line.action,
        value,
    )
    .map_err(|error| ProcessFailure {
        json_mode: command_line.options.json,
        command,
        error,
    })
}
