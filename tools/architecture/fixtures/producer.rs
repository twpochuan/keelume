extern crate proc_macro;
#[proc_macro]
pub fn call_b(_: proc_macro::TokenStream) -> proc_macro::TokenStream {
    "crate::b::sink()".parse().unwrap()
}
#[proc_macro]
pub fn make_a(_: proc_macro::TokenStream) -> proc_macro::TokenStream {
    "pub mod a { pub fn entry(){crate::b::sink();} }".parse().unwrap()
}
