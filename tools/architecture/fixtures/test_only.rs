pub mod a { pub fn entry(){} #[cfg(test)] #[test] fn witness(){crate::b::sink();} }
pub mod b { pub fn sink(){crate::a::entry();} }
