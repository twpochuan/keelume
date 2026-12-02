pub fn root() {}
pub mod a {
    pub fn root() { crate::root(); }
    macro_rules! generated {
        () => {
            pub mod x { pub fn f() { super::y::f(); } }
            pub mod y { pub fn f() { #[cfg(feature = "cycle")] super::x::f(); } }
        };
    }
    generated!();
}
