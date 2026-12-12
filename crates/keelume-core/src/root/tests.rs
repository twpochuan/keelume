#![cfg(test)]

use super::{civil_date, is_date, is_name, precedence, protected, resolve};
use std::collections::BTreeMap;

#[test]
fn links_resolve_one_component_at_a_time_from_the_link_directory() {
    let links: BTreeMap<String, String> = [
        ("out", "real/sub"),
        ("real/sub", "../dir"),
        ("up", "../x"),
        ("absolute", "/tmp"),
        ("a", "b"),
        ("b", "a"),
        ("top", "."),
        ("git", "src/../.GIT"),
        ("d/up", ".."),
        ("back", "d/up/x"),
        ("escape", "d/up/../x"),
        ("windows", "src\\..\\..\\x/.."),
        ("drive", "C:/../outside"),
        ("CASE", "src"),
        ("case", ".git"),
        ("caf\u{e9}", "src"),
        ("slash", "src/"),
    ]
    .map(|(path, target)| (path.to_owned(), target.to_owned()))
    .into();
    for (path, real) in [
        ("src/a.rs", Some("src/a.rs")),
        ("out/x", Some("dir/x")),
        ("out", Some("dir")),
        ("real/sub/x", Some("dir/x")),
        ("top/x", Some("x")),
        ("git/index", Some(".GIT/index")),
        // `..` leaves the directory a link leads to, not the link's own.
        ("back", Some("x")),
        ("caf\u{e9}/x", Some("src/x")),
        ("slash/x", Some("src/x")),
        // A link in another letter case or normalization, which only some hosts meet,
        // whether or not the tree also holds one in this spelling.
        ("OUT/x", None),
        ("Real/SUB/x", None),
        ("cafe\u{301}/x", None),
        ("CASE/x", None),
        ("case/x", None),
        ("escape", None),
        ("up/x", None),
        ("absolute/x", None),
        ("a/x", None),
        // A separator and a drive to Windows, though `/..` hides them here.
        ("windows/y", None),
        ("drive/y", None),
    ] {
        assert_eq!(resolve(path, &links).as_deref(), real, "{path}");
    }
}

#[test]
fn a_chain_of_links_is_followed_through_40_of_them() {
    let target = |n: usize| match n {
        40 => "src".to_owned(),
        _ => format!("c{}", n + 1),
    };
    let links: BTreeMap<String, String> = (0..=40).map(|n| (format!("c{n}"), target(n))).collect();
    assert_eq!(resolve("c1/x", &links).as_deref(), Some("src/x"));
    assert_eq!(resolve("c0/x", &links), None);
}

#[test]
fn semver_precedence_follows_the_specification() {
    let ordered = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
        "2.0.0-dev.0",
        "2.0.0",
        "2.1.0",
        "10.0.0",
    ];
    for pair in ordered.windows(2) {
        assert!(precedence(pair[0]) < precedence(pair[1]), "{pair:?}");
    }
    assert!(precedence("2.0.0-dev.0+build.07") == precedence("2.0.0-dev.0"));
}

#[test]
fn versions_that_are_not_semver_are_refused() {
    for version in [
        "", "1", "1.0", "1.0.0.0", "01.0.0", "1.0.0-", "1.0.0-01", "1.0.0+", "+1.0.0", "v1.0.0",
    ] {
        assert!(precedence(version).is_none(), "{version}");
    }
}

#[test]
fn dates_must_exist_on_the_calendar() {
    for date in ["2027-01-15", "2028-02-29", "2000-02-29", "2027-12-31"] {
        assert!(is_date(date), "{date}");
    }
    for date in [
        "2027-02-29",
        "1900-02-29",
        "2027-13-01",
        "2027-00-10",
        "2027-04-31",
        "2027-1-15",
        "+027-01-15",
    ] {
        assert!(!is_date(date), "{date}");
    }
}

#[test]
fn civil_dates_count_from_the_unix_epoch() {
    assert_eq!(civil_date(0), "1970-01-01");
    assert_eq!(civil_date(11_016), "2000-02-29");
    assert_eq!(civil_date(20_833), "2027-01-15");
}

#[test]
fn protected_components_match_after_nfc_in_any_ascii_case() {
    for path in [
        "src/.Keelume/x",
        "src/.\u{212A}eelume/x",
        ".git/config",
        "out/.GIT/o.xml",
        "../o.xml",
        "a/./b",
        "a//b",
        "/a",
        "a/",
        "",
    ] {
        assert!(protected(path), "{path}");
    }
    for path in [
        "src/a.rs",
        "tmp",
        ".keelumex/a",
        "src/.gitignore",
        "a.git/b",
        ".keelume-local.toml",
        "...",
    ] {
        assert!(!protected(path), "{path}");
    }
}

#[test]
fn names_hold_one_to_sixty_four_safe_characters() {
    assert!(is_name("INV-001") && is_name("a_b") && is_name(&"x".repeat(64)));
    assert!(!is_name("") && !is_name("a.b") && !is_name("a/b") && !is_name(&"x".repeat(65)));
}
