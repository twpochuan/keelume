use std::process::ExitCode;

fn main() -> ExitCode {
    keelume_cli::run_process(std::env::args_os().skip(1))
}
