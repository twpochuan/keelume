//! Validate command-scope Git transport settings without exposing any site or value.
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TransportShape {
    Absent,
    RequiresOfflineGit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Unsupported;

type Bytes<'a> = &'a [u8];
type Pair<'a> = (Bytes<'a>, Bytes<'a>);

fn number(bytes: &[u8]) -> Result<usize, Unsupported> {
    if bytes.is_empty() || (bytes.len() > 1 && bytes[0] == b'0') {
        return Err(Unsupported);
    }
    bytes.iter().try_fold(0usize, |n, &digit| {
        if !digit.is_ascii_digit() {
            return Err(Unsupported);
        }
        n.checked_mul(10)
            .and_then(|n| n.checked_add(usize::from(digit - b'0')))
            .ok_or(Unsupported)
    })
}

// Intentionally narrow URL shape. Reject userinfo, bracket/wildcard syntax,
// escapes, query, fragment, path traversal, and redundant separators.
fn simple_https_scope(scope: &[u8]) -> bool {
    let Some(rest) = scope.strip_prefix(b"https://") else {
        return false;
    };
    let slash = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
    let authority = &rest[..slash];
    let colon = authority
        .iter()
        .position(|&b| b == b':')
        .unwrap_or(authority.len());
    let host = &authority[..colon];
    if colon < authority.len() {
        let Ok(port) = number(&authority[colon + 1..]) else {
            return false;
        };
        if !(1..=65535).contains(&port) || port == 443 {
            return false;
        }
    }
    let dns_label = |label: &[u8]| {
        !label.is_empty()
            && label.len() <= 63
            && label[0] != b'-'
            && label[label.len() - 1] != b'-'
            && label
                .iter()
                .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if host.len() > 253 || !host.split(|&b| b == b'.').all(dns_label) {
        return false;
    }
    let path = &rest[slash..];
    if path.is_empty() || path == b"/" {
        return true;
    }
    let segments = path[1..].strip_suffix(b"/").unwrap_or(&path[1..]);
    segments.split(|&b| b == b'/').all(|part| {
        !part.is_empty()
            && part != b"."
            && part != b".."
            && part
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    })
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Field {
    Helper,
    UseHttpPath,
    FollowRedirects,
    ProactiveAuth,
}

fn scoped_field(key: &[u8]) -> Result<(Bytes<'_>, Field), Unsupported> {
    let first = key.iter().position(|&b| b == b'.').ok_or(Unsupported)?;
    let last = key.iter().rposition(|&b| b == b'.').ok_or(Unsupported)?;
    if first == last {
        return Err(Unsupported);
    }
    let scope = &key[first + 1..last];
    if !simple_https_scope(scope) {
        return Err(Unsupported);
    }
    let name = &key[last + 1..];
    let group = &key[..first];
    let field = if group.eq_ignore_ascii_case(b"credential") && name.eq_ignore_ascii_case(b"helper")
    {
        Field::Helper
    } else if group.eq_ignore_ascii_case(b"credential") && name.eq_ignore_ascii_case(b"useHttpPath")
    {
        Field::UseHttpPath
    } else if group.eq_ignore_ascii_case(b"http") && name.eq_ignore_ascii_case(b"followRedirects") {
        Field::FollowRedirects
    } else if group.eq_ignore_ascii_case(b"http") && name.eq_ignore_ascii_case(b"proactiveAuth") {
        Field::ProactiveAuth
    } else {
        return Err(Unsupported);
    };
    // Git normalizes a host-only URL to the root path when matching.
    let root_only = scope
        .strip_prefix(b"https://")
        .and_then(|rest| {
            rest.iter()
                .position(|&b| b == b'/')
                .map(|slash| slash + 1 == rest.len())
        })
        .unwrap_or(false);
    let scope = if root_only {
        &scope[..scope.len() - 1]
    } else {
        scope
    };
    Ok((scope, field))
}

pub(crate) fn recognize<'a>(
    environment: impl IntoIterator<Item = Pair<'a>>,
) -> Result<TransportShape, Unsupported> {
    let mut count = None;
    let mut keys = BTreeMap::new();
    let mut values = BTreeMap::new();
    for (name, value) in environment {
        if name == b"GIT_CONFIG_COUNT" {
            if count.replace(number(value)?).is_some() {
                return Err(Unsupported);
            }
        } else if let Some(i) = name.strip_prefix(b"GIT_CONFIG_KEY_") {
            if keys.insert(number(i)?, value).is_some() {
                return Err(Unsupported);
            }
        } else if let Some(i) = name.strip_prefix(b"GIT_CONFIG_VALUE_") {
            if values.insert(number(i)?, value).is_some() {
                return Err(Unsupported);
            }
        } else if name == b"GIT_CONFIG_PARAMETERS"
            || name.starts_with(b"GIT_CONFIG_KEY")
            || name.starts_with(b"GIT_CONFIG_VALUE")
            || name.starts_with(b"GIT_CONFIG_COUNT")
        {
            return Err(Unsupported);
        }
        // The existing Git environment owner must reject all other unsupported
        // GIT_ names independently. This function only inspects the tuple family.
    }
    let Some(count) = count else {
        return if keys.is_empty() && values.is_empty() {
            Ok(TransportShape::Absent)
        } else {
            Err(Unsupported)
        };
    };
    if count != keys.len() || count != values.len() {
        return Err(Unsupported);
    }
    let mut single = BTreeSet::new();
    let mut reset_helpers = BTreeSet::new();
    let mut helpers = BTreeSet::new();
    for i in 0..count {
        let key = *keys.get(&i).ok_or(Unsupported)?;
        let value = *values.get(&i).ok_or(Unsupported)?;
        let (scope, field) = scoped_field(key)?;
        if field == Field::Helper {
            // A literal reset followed by a single opaque nonempty helper is
            // the only recognized repeat. The helper may contain command text:
            // it is secret-bearing opaque data, never parsed, executed or logged.
            if value.is_empty() {
                if helpers.contains(scope) || !reset_helpers.insert(scope) {
                    return Err(Unsupported);
                }
            } else if !value.iter().all(|&b| (0x20..=0x7e).contains(&b)) || !helpers.insert(scope) {
                return Err(Unsupported);
            }
        } else {
            let valid = match field {
                Field::UseHttpPath => matches!(value, b"true" | b"false"),
                Field::FollowRedirects => matches!(value, b"true" | b"false" | b"initial"),
                Field::ProactiveAuth => matches!(value, b"basic" | b"auto" | b"none"),
                Field::Helper => unreachable!(),
            };
            if !valid || !single.insert((scope, field)) {
                return Err(Unsupported);
            }
        }
    }
    Ok(TransportShape::RequiresOfflineGit)
}

pub(crate) fn tuple_name(name: &[u8]) -> bool {
    name.starts_with(b"GIT_CONFIG_COUNT")
        || name.starts_with(b"GIT_CONFIG_KEY")
        || name.starts_with(b"GIT_CONFIG_VALUE")
        || name == b"GIT_CONFIG_PARAMETERS"
}

pub(crate) fn classify_os(
    entries: &[(std::ffi::OsString, std::ffi::OsString)],
) -> Result<TransportShape, Unsupported> {
    use std::os::unix::ffi::OsStrExt;
    recognize(
        entries
            .iter()
            .map(|(name, value)| (name.as_bytes(), value.as_bytes())),
    )
}

pub(crate) fn inherited_transport() -> bool {
    use std::os::unix::ffi::OsStrExt;
    if std::env::var_os("GIT_CONFIG_COUNT").is_none() {
        return false;
    }
    let tuples = std::env::vars_os()
        .filter(|(name, _)| tuple_name(name.as_bytes()))
        .collect::<Vec<_>>();
    classify_os(&tuples) == Ok(TransportShape::RequiresOfflineGit)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tuples(inputs: &[(&str, &str)]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut raw = vec![(
            b"GIT_CONFIG_COUNT".to_vec(),
            inputs.len().to_string().into_bytes(),
        )];
        for (i, (key, value)) in inputs.iter().enumerate() {
            raw.push((
                format!("GIT_CONFIG_KEY_{i}").into_bytes(),
                key.as_bytes().to_vec(),
            ));
            raw.push((
                format!("GIT_CONFIG_VALUE_{i}").into_bytes(),
                value.as_bytes().to_vec(),
            ));
        }
        raw
    }
    fn check(raw: &[(Vec<u8>, Vec<u8>)]) -> Result<TransportShape, Unsupported> {
        recognize(raw.iter().map(|(k, v)| (k.as_slice(), v.as_slice())))
    }
    #[test]
    fn scoped_transport_is_an_offline_requirement_only() {
        let raw = tuples(&[
            ("credential.https://one.invalid.helper", ""),
            ("credential.https://one.invalid.helper", "synthetic-helper"),
            ("credential.https://one.invalid.useHttpPath", "true"),
            ("http.https://one.invalid.followRedirects", "initial"),
            ("http.https://one.invalid.proactiveAuth", "basic"),
            ("credential.https://two.invalid/area/.helper", ""),
            (
                "credential.https://two.invalid/area/.helper",
                "synthetic helper arguments",
            ),
            ("credential.https://two.invalid/area/.useHttpPath", "false"),
            ("http.https://two.invalid/area/.followRedirects", "false"),
            ("http.https://two.invalid/area/.proactiveAuth", "none"),
        ]);
        assert_eq!(check(&raw), Ok(TransportShape::RequiresOfflineGit));
        let mut unordered = raw.clone();
        unordered.reverse();
        assert_eq!(check(&unordered), check(&raw));
    }
    #[test]
    fn absence_and_zero_are_distinct() {
        assert_eq!(check(&[]), Ok(TransportShape::Absent));
        assert_eq!(check(&tuples(&[])), Ok(TransportShape::RequiresOfflineGit));
    }
    #[test]
    fn malformed_number_and_gaps_are_refused() {
        for value in ["", "-1", "+1", "01", "x", "18446744073709551616"] {
            assert_eq!(
                check(&[(b"GIT_CONFIG_COUNT".to_vec(), value.as_bytes().to_vec())]),
                Err(Unsupported)
            );
        }
        let raw = tuples(&[("http.https://one.invalid.followRedirects", "false")]);
        for omitted in 0..3 {
            let mut wrong = raw.clone();
            wrong.remove(omitted);
            assert_eq!(check(&wrong), Err(Unsupported));
        }
        for bad_name in [
            "GIT_CONFIG_KEY_1",
            "GIT_CONFIG_KEY_00",
            "GIT_CONFIG_KEY_-1",
            "GIT_CONFIG_KEY",
        ] {
            let mut wrong = raw.clone();
            wrong[1].0 = bad_name.as_bytes().to_vec();
            assert_eq!(check(&wrong), Err(Unsupported));
        }
        for duplicate in &raw {
            let mut wrong = raw.clone();
            wrong.push(duplicate.clone());
            assert_eq!(check(&wrong), Err(Unsupported));
        }
        let mut extra = raw.clone();
        extra.push((b"GIT_CONFIG_PARAMETERS".to_vec(), Vec::new()));
        assert_eq!(check(&extra), Err(Unsupported));
    }
    #[test]
    fn repository_and_unproved_transport_keys_are_refused() {
        for key in [
            "core.hooksPath",
            "core.worktree",
            "include.path",
            "filter.synthetic.clean",
            "remote.synthetic.promisor",
            "url.https://one.invalid.insteadOf",
            "http.extraHeader",
            "credential.helper",
            "http.https://one.invalid.extraHeader",
        ] {
            assert_eq!(check(&tuples(&[(key, "synthetic")])), Err(Unsupported));
        }
    }
    #[test]
    fn duplicate_per_scope_and_unproved_values_are_refused() {
        let a = "http.https://one.invalid.followRedirects";
        let b = "HTTP.https://one.invalid/.followredirects";
        assert_eq!(
            check(&tuples(&[(a, "true"), (b, "false")])),
            Err(Unsupported)
        );
        let helper = "credential.https://one.invalid.helper";
        for values in [["a", "b"], ["a", ""], ["", ""]] {
            assert_eq!(
                check(&tuples(&[(helper, values[0]), (helper, values[1])])),
                Err(Unsupported)
            );
        }
        assert_eq!(check(&tuples(&[(a, "maybe")])), Err(Unsupported));
        assert_eq!(
            check(&tuples(&[(helper, "synthetic\nline")])),
            Err(Unsupported)
        );
    }
    #[test]
    fn scope_is_unambiguous_https() {
        for url in [
            "file:///synthetic",
            "https://a@one.invalid",
            "https://*.invalid",
            "https://",
            "https://a..invalid",
            "https://one.invalid:00443",
            "https://one.invalid:443",
            "https://one.invalid/a//b",
            "https://one.invalid/a/../b",
            "https://one.invalid/a?q",
            "https://one.invalid/%2e",
            "https://one.invalid/#foo",
        ] {
            assert_eq!(
                check(&tuples(&[(
                    &format!("credential.{url}.helper"),
                    "synthetic"
                )])),
                Err(Unsupported)
            );
        }
    }
}
