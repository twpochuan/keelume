pub mod a { use crate::b::sink as renamed; pub fn entry(){renamed();} }
pub mod b { pub fn sink(){} }
