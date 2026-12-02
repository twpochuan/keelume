pub mod a { pub fn entry(){ producer::call_b!(); } }
pub mod b { pub fn sink(){crate::a::entry();} }
