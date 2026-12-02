pub mod a { pub fn entry()->u8 {crate::c::make().value} }
pub mod b { pub struct Data { pub value:u8 } }
pub mod c { pub fn make()->crate::b::Data {crate::b::Data{value:1}} }
