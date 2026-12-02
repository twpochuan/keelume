pub mod a { pub fn entry<T:crate::b::Behavior>(x:&T){x.perform();} }
pub mod b { pub trait Behavior {fn perform(&self);} }
