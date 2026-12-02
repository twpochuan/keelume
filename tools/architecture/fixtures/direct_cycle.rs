pub mod a { pub fn entry(){ crate::b::sink(); } }
pub mod b { pub fn sink(){ crate::a::entry(); } }
