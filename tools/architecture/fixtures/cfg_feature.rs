pub mod a {pub fn entry(){crate::b::sink();}}
pub mod b {pub fn sink(){#[cfg(feature="extra")] crate::a::entry();}}
