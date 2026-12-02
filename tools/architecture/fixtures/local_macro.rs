pub mod a { macro_rules! hidden {()=>{crate::b::sink()};} pub fn entry(){hidden!();} }
pub mod b { pub fn sink(){crate::a::entry();} }
