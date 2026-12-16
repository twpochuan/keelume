//! Decode a complete policy tree. Never silently drop old or unrecognized records.

use keelume_core::root::{Policy, is_name};
use keelume_model::records::Project;
use serde::{Deserialize, de::DeserializeOwned};
use std::collections::BTreeMap;
use toml::de::{DeTable, Deserializer, ValueDeserializer};

pub(crate) const MAX_BYTES: usize = 4 * 1024 * 1024;
const PROJECT: &str = "keelume.toml";

pub(crate) fn policy(files: Vec<(String, Vec<u8>)>) -> Result<Option<Policy>, String> {
    if files.is_empty() {
        return Ok(None);
    }
    let (_, config) = files
        .iter()
        .find(|(path, _)| path == PROJECT)
        .ok_or("missing keelume.toml in a nonempty policy")?;
    let project: Project = decode(PROJECT, config)?;
    let mut invariants = BTreeMap::new();
    for (path, bytes) in files {
        if path == PROJECT {
            continue;
        }
        let id = path
            .strip_prefix("invariants/")
            .and_then(|p| p.strip_suffix(".toml"))
            .filter(|id| id.starts_with("INV-") && id.len() > 4 && is_name(id))
            .ok_or("unexpected file in the committed policy, check the project format")?;
        if invariants
            .insert(id.to_owned(), decode(id, &bytes)?)
            .is_some()
        {
            return Err("duplicate invariant ID".into());
        }
    }
    let policy = Policy {
        project,
        invariants,
    };
    policy.validate()?;
    Ok(Some(policy))
}

fn decode<T: DeserializeOwned>(id: &str, bytes: &[u8]) -> Result<T, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| format!("{id}: expected UTF-8"))?;
    let text = text.replace("\r\n", "\n");
    let invalid = |error: toml::de::Error, syntax: bool| {
        let mut reason = format!("{id}: invalid TOML record");
        if let Some(span) = error.span()
            && (syntax || !span.is_empty())
            && text.get(span.clone()).is_some_and(|s| !s.contains('\n'))
        {
            let index = text[..span.start].matches('\n').count();
            if text
                .lines()
                .nth(index)
                .is_some_and(|line| !line.trim().is_empty())
            {
                reason.push_str(&format!(" near line {}", index + 1));
            }
        }
        reason
    };

    // TOML also accepts positional structs and tables for enums. The public format uses
    // named verification tables and a simple check-to-format map.
    let mut table = DeTable::parse(&text).map_err(|e| invalid(e, true))?;
    let project = id == PROJECT;
    if project {
        let version = table
            .get_mut()
            .remove("schema_version")
            .and_then(|v| u8::deserialize(ValueDeserializer::from(v)).ok());
        if version != Some(2) {
            return Err(
                "keelume.toml: expected policy schema 2, migrate legacy records first".into(),
            );
        }
    }
    let fields = |key: &str| {
        table
            .get_ref()
            .get(key)
            .and_then(|v| v.get_ref().as_table())
    };
    if project {
        if let Some(checks) = fields("checks")
            && checks.values().any(|v| !v.get_ref().is_str())
        {
            return Err("keelume.toml: each check must name a format".into());
        }
    } else if let Some(items) = fields("verify") {
        for item in items.values() {
            let Some(verification) = item.get_ref().as_table() else {
                return Err(format!("{id}: expected named verification tables"));
            };
            // The TOML tuple decoder accepts extra elements after the second field.
            if let Some(cases) = verification
                .get("cases")
                .and_then(|v| v.get_ref().as_array())
                && cases
                    .iter()
                    .any(|v| !v.get_ref().as_array().is_some_and(|pair| pair.len() == 2))
            {
                return Err(format!("{id}: each case needs exactly two fields"));
            }
        }
    }
    T::deserialize(Deserializer::from(table)).map_err(|e| invalid(e, false))
}

#[cfg(test)]
mod tests {
    use super::{PROJECT, decode};
    use keelume_model::records::Project;

    #[test]
    fn project_id_errors_distinguish_syntax_and_type_faults_from_absence() {
        let reason = |field: &str| {
            let text = format!("schema_version = 2\nchecks.unit = 'junit'\n{field}");
            decode::<Project>(PROJECT, text.as_bytes()).err().unwrap()
        };
        for field in ["id = 42", "id = ]"] {
            assert_eq!(
                reason(field),
                "keelume.toml: invalid TOML record near line 3"
            );
        }
        assert_eq!(reason(""), "keelume.toml: invalid TOML record");
    }
}
