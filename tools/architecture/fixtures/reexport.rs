pub mod a { pub use crate::b::sink as exported; }
pub mod b { pub fn sink(){} }
