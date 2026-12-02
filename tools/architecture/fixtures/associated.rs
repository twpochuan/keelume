pub mod a { pub fn entry(){crate::c::Alias::perform();} }
pub mod b { pub struct Worker; impl Worker { pub fn perform(){} } }
pub mod c {pub type Alias = crate::b::Worker;}
