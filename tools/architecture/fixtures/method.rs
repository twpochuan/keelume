pub mod a { pub fn entry(){crate::c::make().perform();} }
pub mod b { pub struct Worker; impl Worker { pub fn perform(&self){crate::a::entry();} } }
pub mod c { pub fn make()->crate::b::Worker {crate::b::Worker} }
