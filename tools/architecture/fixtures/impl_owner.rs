pub mod types { pub struct Value; }
pub mod behavior { impl crate::types::Value { pub fn operation() { crate::dependency::f(); } } }
pub mod dependency { pub fn f() {} }
