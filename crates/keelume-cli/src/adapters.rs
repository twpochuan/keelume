//! Built-in adapters, grouped by the category of port or output they provide.

pub(crate) mod evidence {
    pub(crate) mod formats;
}

pub(crate) mod exec {
    pub(crate) mod child;
}

pub(crate) mod render {
    pub(crate) mod report;
    pub(crate) mod text;
}

pub(crate) mod store {
    pub(crate) mod decode;
    pub(crate) mod files;
}

pub(crate) mod vcs {
    pub(crate) mod git;
}
