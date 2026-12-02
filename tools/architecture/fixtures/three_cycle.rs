pub mod a { pub fn f(){crate::b::f();} }
pub mod b { pub fn f(){crate::c::f();} }
pub mod c { pub fn f(){crate::a::f();} }
