pub mod a { pub mod x {pub fn f(){super::y::f();}} pub mod y {pub fn f(){super::x::f();}} }
pub mod b {pub fn f(){}}
