use std::{env, io};

pub(crate) fn locate_executable() -> io::Result<()> {
    env::current_exe()?.canonicalize().map(|_| ())
}
