pub mod a {
    pub fn entry() {
        #[cfg(not(any(feature="bypass", bypass)))] crate::b::sink();
    }
}
pub mod b { pub fn sink() { crate::a::entry(); } }
