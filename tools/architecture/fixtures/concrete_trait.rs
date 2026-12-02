pub mod a {
    pub fn entry() { <() as crate::b::Behavior>::perform(&()); }
    pub fn method() { use crate::b::Behavior; ().perform(); }
    pub fn function_item() {
        let f = <() as crate::b::Behavior>::perform;
        f(&());
    }
}
pub mod b { pub trait Behavior { fn perform(&self); } }
pub mod c {
    impl crate::b::Behavior for () {
        fn perform(&self) { crate::a::entry(); }
    }
}
