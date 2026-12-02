use std::{ffi::OsString, fs, io::Read};

use crate::CliError;

pub fn read_bytes(source: Option<&OsString>) -> Result<Vec<u8>, CliError> {
    let source = source.ok_or_else(|| CliError::cli("missing_request", "--request is required"))?;
    if source == "-" {
        let mut bytes = Vec::new();
        std::io::stdin()
            .read_to_end(&mut bytes)
            .map_err(|error| CliError::io(error, "read stdin"))?;
        Ok(bytes)
    } else {
        fs::read(source).map_err(|error| CliError::io(error, "read request file"))
    }
}
