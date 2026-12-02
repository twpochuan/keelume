//! A deliberately finite assertion mapping, not an assertion counter.
//! Each successful nonignored test traverses exactly two ordinary assertions.

#[cfg(test)]
mod reference {
    #[test]
    fn arithmetic() {
        let scenario = std::env::var("KEELUME_REFERENCE_CASE").unwrap_or_default();
        assert_eq!(2 + 2, 4);
        assert_eq!(scenario, "success");
    }

    #[test]
    fn text() {
        println!("KEELUME_REFERENCE_STDOUT");
        eprintln!("KEELUME_REFERENCE_STDERR");
        let text = "reference";
        assert_eq!(text.len(), 9);
        assert!(text.ends_with("ence"));
    }

    #[test]
    #[ignore = "inventory accounting witness, never selected by the reference"]
    fn ignored() {
        panic!("an excluded ignored test must never execute");
    }
}
