//! Contracts the CLI implements so that the core never performs I/O itself.

/// The version control system that holds the product.
pub trait Vcs {
    /// The tool's numeric version such as `2.47.1`, or `None` when it is unavailable.
    fn version(&self) -> Option<String>;
}
