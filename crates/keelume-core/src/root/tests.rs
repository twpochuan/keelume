#![cfg(test)]

use super::{civil_date, is_date, is_name, precedence, protected};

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
