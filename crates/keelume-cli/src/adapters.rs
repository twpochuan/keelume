//! Host operations and pure input and output formats.

pub(crate) mod evidence {
    pub(crate) mod formats;
}

pub(crate) mod render {
    pub(crate) mod report;
}

pub(crate) mod store {
    pub(crate) mod decode;
    pub(crate) mod files;
}

pub(crate) mod vcs {
    pub(crate) mod git;
}
