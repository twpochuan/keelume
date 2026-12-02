//! Grouped WorkPackage fixture tables and response-local reference expansion.
//! Each test entry supplies its own canonical byte oracle.
use super::{CHECK_APPLICABILITY_ENCODING, fixture_assignment_root, fixture_source_key_matches};
use serde_json::{Value, json};

pub(super) fn work_package_responsibility_is_classified(facts: &Value) -> bool {
    facts["commitment_sources"].is_array()
        && facts["responsibility_contract"]["version"] == 2
        && facts["responsibility_contract"]["guarantee_uses"].is_array()
        && facts["responsibility_contract"]["source_document_roles"].is_array()
}

// Validate the grouped transport once, then borrow rows by global index. This
// checks wire closure/shape, not WorkPackage role selection or responsibility policy.
pub(super) fn work_package_responsibility_rows(
    bundle: &Value,
) -> Result<Vec<(&str, &Value)>, &'static str> {
    use std::collections::{BTreeMap, BTreeSet};
    fn shape(value: &Value, fields: &[&str]) -> bool {
        value.as_object().is_some_and(|object| {
            object.len() == fields.len() && fields.iter().all(|field| object.contains_key(*field))
        })
    }
    fn index(value: &Value) -> Result<usize, &'static str> {
        value
            .as_u64()
            .and_then(|value| usize::try_from(value).ok())
            .ok_or("row_index")
    }
    fn leaf(
        value: &Value,
        bundle: &Value,
        plan: usize,
        source: usize,
        suffix: &str,
    ) -> Result<(), &'static str> {
        let expected =
            format!("/common/plan_facts/{plan}/facts/commitment_sources/{source}/{suffix}");
        if !shape(value, &["$ref"]) || value["$ref"].as_str() != Some(expected.as_str()) {
            return Err("leaf_endpoint");
        }
        bundle.pointer(&expected).ok_or("leaf_missing")?;
        Ok(())
    }
    fn assignment<'a>(
        facts: &'a Value,
        source: &Value,
    ) -> Result<(usize, &'a Value), &'static str> {
        let reference = source["content"]["assignment_ref"]
            .as_str()
            .ok_or("assignment_ref")?;
        let rows = facts["source_assignments"]
            .as_array()
            .ok_or("assignment_table")?;
        let index = rows
            .binary_search_by(|row| {
                row["assignment_root"]
                    .as_str()
                    .unwrap_or_default()
                    .cmp(reference)
            })
            .map_err(|_| "assignment_ref")?;
        Ok((index, &rows[index]["assignment"]))
    }
    fn assignment_leaf(
        value: &Value,
        bundle: &Value,
        plan: usize,
        assignment: usize,
        field: &str,
    ) -> Result<(), &'static str> {
        let expected = format!(
            "/common/plan_facts/{plan}/facts/source_assignments/{assignment}/assignment/{field}"
        );
        if !shape(value, &["$ref"]) || value["$ref"].as_str() != Some(expected.as_str()) {
            return Err("leaf_endpoint");
        }
        bundle.pointer(&expected).ok_or("leaf_missing")?;
        Ok(())
    }
    if bundle["facts_encoding"] != "work_package-facts-v5-with-bundle-json-pointers"
        || bundle["reference_base"] != "this_bundle"
        || bundle["root_scheme"] != "keelume.work_package.composed-roots.v4"
    {
        return Err("encoding");
    }
    if CHECK_APPLICABILITY_ENCODING
        && bundle.get("applicability_encoding").is_some()
        && (bundle["applicability_encoding"]
            != "work_package-applicability-v6-with-bundle-json-pointers"
            || bundle["algorithm"] != "keelume.work_package.current-applicability.v4")
    {
        return Err("encoding");
    }
    let mut plans = BTreeMap::new();
    let mut previous_plan = None;
    for (position, entry) in bundle["common"]["plan_facts"]
        .as_array()
        .ok_or("plan_table")?
        .iter()
        .enumerate()
    {
        let root = entry["facts_root"].as_str().ok_or("plan_endpoint")?;
        if previous_plan.is_some_and(|previous| previous >= root) {
            return Err("plan_order");
        }
        previous_plan = Some(root);
        let facts = &entry["facts"];
        if facts["domain"] != "keelume/current/work_package-plan-facts/v4"
            || facts["facts_version"] != 4
        {
            return Err("facts_version");
        }
        let work_packages = facts["work_package_ids"]
            .as_array()
            .ok_or("work_package_ids")?
            .iter()
            .map(|work_package| work_package.as_str().ok_or("work_package_id"))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let sources = facts.get("commitment_sources").ok_or("source_table")?;
        if !sources.is_null() && !sources.is_array() {
            return Err("source_table");
        }
        if let Some(sources) = sources.as_array() {
            let assignments = facts["source_assignments"]
                .as_array()
                .ok_or("assignment_table")?;
            let mut previous = None;
            for row in assignments {
                if !shape(row, &["assignment_root", "assignment"])
                    || !shape(
                        &row["assignment"],
                        &["owner_work_package_id", "required_support", "scope"],
                    )
                {
                    return Err("assignment_shape");
                }
                let root = row["assignment_root"].as_str().ok_or("assignment_root")?;
                if previous.is_some_and(|previous| previous >= root) {
                    return Err("assignment_order");
                }
                previous = Some(root);
                let mut preimage = row["assignment"].clone();
                preimage["algorithm"] = json!("keelume.plan.source-assignment.v1");
                if fixture_assignment_root(&preimage)? != root {
                    return Err("assignment_root");
                }
            }
            let mut used = BTreeSet::new();
            for source in sources
                .iter()
                .filter(|source| source["key"]["kind"] == "responsibility_source")
            {
                if !shape(&source["content"], &["content", "assignment_ref"]) {
                    return Err("source_content");
                }
                used.insert(assignment(facts, source)?.0);
            }
            if used.len() != assignments.len() {
                return Err("assignment_closure");
            }
            if facts["responsibility_classification"] != "known"
                || !facts["source_review_bindings"].is_array()
            {
                return Err("source_classification");
            }
        } else if facts["responsibility_classification"] != "unknown"
            || !facts["source_assignments"].is_null()
            || !facts["source_review_bindings"].is_null()
        {
            return Err("source_classification");
        }
        plans.insert(root, (position, facts, work_packages));
    }
    let mut dictionary = Vec::new();
    let mut previous_group = None;
    for group in bundle["common"]["responsibility_rows"]
        .as_array()
        .ok_or("group_table")?
    {
        if !shape(group, &["facts_ref", "rows"]) {
            return Err("group_shape");
        }
        let facts_ref = group["facts_ref"].as_str().ok_or("group_endpoint")?;
        if previous_group.is_some_and(|previous| previous >= facts_ref) {
            return Err("group_order");
        }
        previous_group = Some(facts_ref);
        let (plan, facts, _) = plans.get(facts_ref).ok_or("group_endpoint")?;
        let sources = facts["commitment_sources"]
            .as_array()
            .ok_or("group_sources")?;
        let rows = group["rows"].as_array().ok_or("group_rows")?;
        if rows.is_empty() {
            return Err("empty_group");
        }
        let mut variants = BTreeSet::new();
        for row in rows {
            if !shape(row, &["source_index", "key", "value"]) {
                return Err("row_shape");
            }
            let source_index = index(&row["source_index"]).map_err(|_| "source_index")?;
            let source = sources.get(source_index).ok_or("source_index")?;
            let key = row["key"].as_str().ok_or("source_key")?;
            if !fixture_source_key_matches(&source["key"], key) {
                return Err("source_key");
            }
            let kind = source["key"]["kind"].as_str().ok_or("row_kind")?;
            let value = &row["value"];
            let variant = match kind {
                "responsibility_source" => {
                    let (assignment_index, assignment) = assignment(facts, source)?;
                    let role = value["role"].as_str().ok_or("row_role")?;
                    let work_package_in_scope =
                        value["work_package_in_scope"].as_bool().ok_or("row_role")?;
                    if !matches!(
                        (role, work_package_in_scope),
                        ("owner" | "support", true) | ("dependency_endpoint", false)
                    ) {
                        return Err("row_role");
                    }
                    let fields: &[&str] = if role == "owner" {
                        &[
                            "source_ref",
                            "content",
                            "owner_work_package_id",
                            "role",
                            "work_package_in_scope",
                            "required_support",
                            "scope",
                        ]
                    } else {
                        &[
                            "source_ref",
                            "content",
                            "owner_work_package_id",
                            "role",
                            "work_package_in_scope",
                        ]
                    };
                    if !shape(value, fields)
                        || value["owner_work_package_id"] != assignment["owner_work_package_id"]
                    {
                        return Err("row_role");
                    }
                    leaf(
                        &value["source_ref"],
                        bundle,
                        *plan,
                        source_index,
                        "key/source_ref",
                    )?;
                    leaf(
                        &value["content"],
                        bundle,
                        *plan,
                        source_index,
                        "content/content",
                    )?;
                    if role == "owner" {
                        assignment_leaf(
                            &value["required_support"],
                            bundle,
                            *plan,
                            assignment_index,
                            "required_support",
                        )?;
                        assignment_leaf(&value["scope"], bundle, *plan, assignment_index, "scope")?;
                    }
                    (Some(role), Some(work_package_in_scope), None)
                }
                "guarantee_use" | "source_purpose" | "work_package_membership" => {
                    leaf(value, bundle, *plan, source_index, "content")?;
                    (None, None, None)
                }
                "milestone_membership" => {
                    if !shape(
                        value,
                        &[
                            "milestone_id",
                            "work_package_is_member",
                            "work_package_is_integration",
                        ],
                    ) || value["milestone_id"] != source["key"]["milestone_id"]
                        || value["work_package_is_member"] != true
                    {
                        return Err("row_role");
                    }
                    let integration = value["work_package_is_integration"]
                        .as_bool()
                        .ok_or("row_role")?;
                    (None, None, Some(integration))
                }
                _ => return Err("row_kind"),
            };
            if !variants.insert((source_index, kind, variant)) {
                return Err("duplicate_row");
            }
            dictionary.push((facts_ref, row));
        }
    }
    let mut previous_projection = None;
    let mut seen = BTreeSet::new();
    let mut next_first_use = 0;
    for projection in bundle["common"]["responsibility_projections"]
        .as_array()
        .ok_or("projection_table")?
    {
        if !shape(
            projection,
            &[
                "facts_ref",
                "work_package_id",
                "purpose",
                "present",
                "classification",
                "value",
            ],
        ) {
            return Err("projection_shape");
        }
        let facts_ref = projection["facts_ref"]
            .as_str()
            .ok_or("projection_endpoint")?;
        let work_package = projection["work_package_id"]
            .as_str()
            .ok_or("projection_work_package")?;
        let purpose = projection["purpose"].as_str().ok_or("projection_purpose")?;
        if purpose != "responsibility-local-v1" {
            return Err("projection_purpose");
        }
        let tuple = (facts_ref, work_package, purpose);
        if previous_projection.is_some_and(|previous| previous >= tuple) {
            return Err("projection_order");
        }
        previous_projection = Some(tuple);
        let (_, facts, work_packages) = plans.get(facts_ref).ok_or("projection_endpoint")?;
        let present = work_packages.contains(work_package);
        let known = work_package_responsibility_is_classified(facts);
        if projection["present"].as_bool() != Some(present)
            || projection["classification"] != if known { "known" } else { "unknown" }
        {
            return Err("projection_classification");
        }
        if !present || !known {
            if !projection["value"].is_null() {
                return Err("projection_null");
            }
            continue;
        }
        let indices = projection["value"].as_array().ok_or("projection_indices")?;
        let mut projection_indices = BTreeSet::new();
        let mut keys = BTreeSet::new();
        let mut previous_key = None;
        for value in indices {
            let index = index(value)?;
            let (endpoint, row) = dictionary.get(index).ok_or("row_index")?;
            if *endpoint != facts_ref {
                return Err("row_endpoint");
            }
            if !projection_indices.insert(index) {
                return Err("duplicate_index");
            }
            let key = row["key"].as_str().ok_or("source_key")?;
            if !keys.insert(key) {
                return Err("duplicate_key");
            }
            if previous_key.is_some_and(|previous| previous >= key) {
                return Err("source_key_order");
            }
            previous_key = Some(key);
            if seen.insert(index) {
                if index != next_first_use {
                    return Err("row_first_use_order");
                }
                next_first_use += 1;
            }
        }
    }
    if seen.len() != dictionary.len() {
        return Err("unreferenced_row");
    }
    Ok(dictionary)
}

// Ordinary fixture setup retains grouped responsibility and behavior transport.
// Only authoring source identities and packet identity/evolution metadata are needed here;
// complete legacy Values are reconstructed solely by explicit oracle callers.
pub(super) fn work_package_fixture_facts(bundle: &Value) -> Value {
    fn referenced<'a>(value: &'a Value, root: &'a Value, prefix: &str) -> &'a Value {
        let fields = value.as_object().expect("declared fixture reference");
        assert_eq!(fields.len(), 1);
        let path = fields["$ref"].as_str().unwrap();
        let numeric = |part: &str| {
            part.parse::<usize>()
                .is_ok_and(|index| index.to_string() == part)
        };
        let parts = path.split('/').collect::<Vec<_>>();
        let allowed = match parts.as_slice() {
            [
                "",
                "common",
                "plan_facts",
                plan,
                "facts",
                "commitment_sources",
                source,
            ] => prefix == "/common/plan_facts/" && numeric(plan) && numeric(source),
            ["", "common", "obligations", index] => {
                prefix == "/common/obligations/" && numeric(index)
            }
            _ => false,
        };
        assert!(allowed, "wrong-role fixture reference");
        root.pointer(path).expect("closed fixture reference")
    }
    if bundle.get("facts_encoding").is_none() {
        let mut result = bundle.clone();
        for field in ["preparation", "commitments"] {
            if let Some(value) = bundle.get(field) {
                result[field] = work_package_fixture_facts(value);
            }
        }
        return result;
    }
    work_package_responsibility_rows(bundle).expect("valid grouped responsibility transport");
    let mut result = bundle.clone();
    if let Some(sources) = bundle.get("required_sources").and_then(Value::as_array) {
        result["required_sources"] = json!(
            sources
                .iter()
                .map(|source| {
                    let source = referenced(source, bundle, "/common/plan_facts/");
                    assert!(source["id"].is_string());
                    json!({"id":source["id"],"key":source["key"]})
                })
                .collect::<Vec<_>>()
        );
    }
    if let Some(packets) = bundle.get("packets").and_then(Value::as_array) {
        for (index, facts) in packets.iter().enumerate() {
            let packet = &facts["packet"];
            result["packets"][index]["packet"]["obligations"] = json!(
                packet["obligations"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|obligation| {
                        let row = referenced(obligation, bundle, "/common/obligations/");
                        json!({"key":row["key"],"obligation_root":row["obligation_root"]})
                    })
                    .collect::<Vec<_>>()
            );
            if let Some(evolution) = packet.get("evolution") {
                for field in [
                    "lineage",
                    "lineage_root",
                    "commitment_delta",
                    "commitment_delta_root",
                    "correspondence",
                    "interactions",
                ] {
                    let path = format!("/common/evolution/{field}");
                    assert_eq!(evolution[field], json!({"$ref":path}));
                    result["packets"][index]["packet"]["evolution"][field] =
                        bundle.pointer(&path).unwrap().clone();
                }
            }
            if facts.get("evolution").is_some() {
                assert_eq!(facts["evolution"], json!({"$ref":"/common/satisfaction"}));
                result["packets"][index]["evolution"] = bundle["common"]["satisfaction"].clone();
            }
        }
    }
    result
}

// Explicit full-value oracle for semantic assertions only.
// Public benchmark calls deliberately measure the unexpanded wire.
// Decode only the finite WorkPackage presentation positions. Original user values
// are opaque, even when they happen to contain a single "$ref" property.
pub(crate) fn expand_work_package_facts_oracle(bundle: &Value) -> Value {
    fn pointer(value: &Value) -> Option<&str> {
        value
            .as_object()
            .filter(|row| row.len() == 1)
            .and_then(|row| row.get("$ref"))
            .and_then(Value::as_str)
    }
    fn numeric(value: &str) -> bool {
        value
            .parse::<usize>()
            .is_ok_and(|index| index.to_string() == value)
    }
    fn target<'a>(root: &'a Value, pointer: &str) -> &'a Value {
        root.pointer(pointer)
            .expect("closed WorkPackage bundle reference resolves")
    }
    fn node(
        value: &Value,
        root: &Value,
        dictionary: &[(&str, &Value)],
        role: &str,
        depth: usize,
    ) -> Value {
        assert!(
            depth < 64,
            "cyclic or excessive WorkPackage presentation reference"
        );
        if value.is_null() {
            return Value::Null;
        }
        if role == "facts"
            && value["algorithm"] == "keelume.work_package.plan-qualification-preview.v1"
        {
            return node(value, root, dictionary, "qualification_preview", depth + 1);
        }
        if role == "facts"
            && value["applicability_encoding"]
                == "work_package-applicability-v6-with-bundle-json-pointers"
        {
            return node(value, root, dictionary, "applicability", depth + 1);
        }
        if matches!(
            role,
            "plan_source_original"
                | "plan_source_content"
                | "plan_documents"
                | "responsibility_source_ref"
                | "responsibility_content"
                | "responsibility_support"
                | "responsibility_scope"
        ) {
            let Some(path) = pointer(value) else {
                return value.clone();
            };
            let parts = path.split('/').collect::<Vec<_>>();
            let allowed = match parts.as_slice() {
                [
                    "",
                    "common",
                    "plan_facts",
                    plan,
                    "facts",
                    "source_documents",
                ] => numeric(plan) && role == "plan_documents",
                [
                    "",
                    "common",
                    "plan_facts",
                    plan,
                    "facts",
                    "commitment_sources",
                    source,
                    rest @ ..,
                ] if numeric(plan) && numeric(source) => match (role, rest) {
                    ("plan_source_original", []) => true,
                    ("plan_source_content", ["content"]) => true,
                    ("responsibility_source_ref", ["key", "source_ref"]) => true,
                    ("responsibility_content", ["content", "content"]) => true,
                    _ => false,
                },
                [
                    "",
                    "common",
                    "plan_facts",
                    plan,
                    "facts",
                    "source_assignments",
                    assignment,
                    "assignment",
                    field,
                ] if numeric(plan) && numeric(assignment) => matches!(
                    (role, *field),
                    ("responsibility_support", "required_support")
                        | ("responsibility_scope", "scope")
                ),
                _ => false,
            };
            assert!(
                allowed,
                "reference targets a non-leaf or wrong-role Plan original: {path}"
            );
            let original = target(root, path);
            if matches!(role, "plan_source_original" | "plan_source_content") {
                if let [
                    "",
                    "common",
                    "plan_facts",
                    plan,
                    "facts",
                    "commitment_sources",
                    source,
                    ..,
                ] = parts.as_slice()
                {
                    let facts =
                        &root["common"]["plan_facts"][plan.parse::<usize>().unwrap()]["facts"];
                    let source = &facts["commitment_sources"][source.parse::<usize>().unwrap()];
                    if source["key"]["kind"] == "responsibility_source" {
                        let assignment = &facts["source_assignments"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .find(|entry| {
                                entry["assignment_root"] == source["content"]["assignment_ref"]
                            })
                            .expect("closed source assignment")["assignment"];
                        let content = json!({"content":source["content"]["content"],
                            "owner_work_package_id":assignment["owner_work_package_id"],"required_support":assignment["required_support"],
                            "scope":assignment["scope"]});
                        if role == "plan_source_content" {
                            return content;
                        }
                        let mut source = source.clone();
                        source["content"] = content;
                        return source;
                    }
                }
            }
            return original.clone();
        }
        if role == "local_responsibility" {
            if let Some(path) = pointer(value) {
                let parts = path.split('/').collect::<Vec<_>>();
                assert!(
                    matches!(parts.as_slice(), ["", "common", "responsibility_projections", index, "value"] if numeric(index)),
                    "responsibility reference target differs"
                );
                return node(target(root, path), root, dictionary, role, depth + 1);
            }
            let mut result = serde_json::Map::new();
            for index in value.as_array().expect("validated responsibility indices") {
                let (_, entry) = dictionary[index.as_u64().unwrap() as usize];
                let key = entry["key"].as_str().unwrap();
                let row = &entry["value"];
                let source_key: Value = serde_json::from_str(key).unwrap();
                let mut expanded = row.clone();
                match source_key["kind"].as_str() {
                    Some("responsibility_source") => {
                        for (field, leaf_role) in [
                            ("source_ref", "responsibility_source_ref"),
                            ("content", "responsibility_content"),
                            ("required_support", "responsibility_support"),
                            ("scope", "responsibility_scope"),
                        ] {
                            if let Some(leaf) = row.get(field) {
                                expanded[field] =
                                    node(leaf, root, dictionary, leaf_role, depth + 1);
                            }
                        }
                    }
                    Some("guarantee_use" | "source_purpose" | "work_package_membership") => {
                        expanded = node(row, root, dictionary, "plan_source_content", depth + 1);
                    }
                    Some("milestone_membership") => {}
                    _ => panic!("unknown local responsibility source kind"),
                }
                assert!(result.insert(key.to_owned(), expanded).is_none());
            }
            return Value::Object(result);
        }
        if role == "projection" {
            if let Some(path) = pointer(value) {
                let parts = path.split('/').collect::<Vec<_>>();
                match parts.as_slice() {
                    ["", "common", "work_package_literals", index] if numeric(index) => {
                        return target(root, path).clone();
                    }
                    ["", "common", "work_package_projections", index] if numeric(index) => {
                        return node(
                            target(root, path),
                            root,
                            dictionary,
                            "projection",
                            depth + 1,
                        );
                    }
                    [
                        "",
                        "common",
                        "work_package_facts",
                        index,
                        "scenarios",
                        scenario,
                    ] if numeric(index) && numeric(scenario) => {
                        return node(
                            target(root, path),
                            root,
                            dictionary,
                            "projection",
                            depth + 1,
                        );
                    }
                    [
                        "",
                        "common",
                        "work_package_facts",
                        index,
                        "originals",
                        rest @ ..,
                    ] if numeric(index) => {
                        let allowed = match *rest {
                            ["objective_risk"] => true,
                            ["plan_sources", index] => numeric(index),
                            ["candidate", "acceptance" | "verifications", index] => numeric(index),
                            [
                                "candidate",
                                "behavior_contract",
                                "scenarios" | "external_bases" | "existing_behavior_bases",
                                index,
                            ] => numeric(index),
                            _ => false,
                        };
                        assert!(
                            allowed,
                            "reference targets a non-leaf WorkPackage original: {path}"
                        );
                        if matches!(*rest, ["plan_sources", index] if numeric(index)) {
                            return node(
                                target(root, path),
                                root,
                                dictionary,
                                "plan_source_original",
                                depth + 1,
                            );
                        }
                        return target(root, path).clone();
                    }
                    _ => panic!("reference outside finite WorkPackage projection targets: {path}"),
                }
            }
        }
        if role == "obligation" {
            if let Some(path) = pointer(value) {
                let parts = path.split('/').collect::<Vec<_>>();
                assert!(
                    matches!(parts.as_slice(), ["", "common", "obligations", index] if numeric(index)),
                    "obligation reference target differs"
                );
                return node(
                    target(root, path),
                    root,
                    dictionary,
                    "obligation",
                    depth + 1,
                );
            }
        }
        let array_role = match role {
            "sources" => Some("source"),
            "impacts" => Some("impact"),
            "interactions" => Some("interaction"),
            "behaviors" => Some("behavior"),
            "obligations" => Some("obligation"),
            "packets" => Some("packet_facts"),
            "projections" => Some("projection"),
            "plan_source_originals" => Some("plan_source_original"),
            "responsibility_entries" => Some("responsibility_entry"),
            "selection_decisions" => Some("selection_decision"),
            _ => None,
        };
        if let Some(role) = array_role {
            return Value::Array(
                value
                    .as_array()
                    .expect("finite WorkPackage array")
                    .iter()
                    .map(|value| node(value, root, dictionary, role, depth + 1))
                    .collect(),
            );
        }
        let mut result = value.clone();
        if role == "projection" {
            if value.get("source_id").is_some()
                && value.get("content").is_some()
                && value.as_object().is_some_and(|fields| fields.len() == 2)
            {
                result["content"] = node(
                    &value["content"],
                    root,
                    dictionary,
                    "plan_source_content",
                    depth + 1,
                );
                return result;
            }
            // These are composition slots only. declaration, semantic, mapping,
            // reference, guarantee and raw decision originals remain opaque.
            for field in [
                "basis",
                "scenarios",
                "witnesses",
                "acceptance",
                "verification",
                "partitions",
                "sources",
            ] {
                if let Some(values) = value.get(field).and_then(Value::as_array) {
                    result[field] = Value::Array(
                        values
                            .iter()
                            .map(|value| node(value, root, dictionary, "projection", depth + 1))
                            .collect(),
                    );
                }
            }
            for field in [
                "source",
                "scenario",
                "original",
                "full_basis",
                "justification",
            ] {
                if let Some(value) = value.get(field) {
                    result[field] = node(value, root, dictionary, "projection", depth + 1);
                }
            }
            // A decision projection's own decision field is a literal original.
            if value
                .get("decision")
                .is_some_and(|value| value.get("decision").is_some())
            {
                result["decision"] = node(
                    &value["decision"],
                    root,
                    dictionary,
                    "projection",
                    depth + 1,
                );
            }
            if let Some(delta) = value.get("delta") {
                result["delta"] = node(delta, root, dictionary, "delta", depth + 1);
            }
            return result;
        }
        if role == "obligation" {
            if value["key"]["kind"] == "behavior" {
                result["basis"] = node(&value["basis"], root, dictionary, "behavior", depth + 1);
            }
            return result;
        }
        if role == "packet_evolution" {
            for field in [
                "lineage",
                "lineage_root",
                "commitment_delta",
                "commitment_delta_root",
                "correspondence",
                "interactions",
            ] {
                let path = pointer(&value[field]).expect("packet shared field is a reference");
                assert_eq!(path, format!("/common/evolution/{field}"));
                let role = match field {
                    "commitment_delta" => "delta",
                    "interactions" => "impacts",
                    _ => "raw",
                };
                result[field] = node(target(root, path), root, dictionary, role, depth + 1);
            }
            return result;
        }
        if role == "packet_facts" {
            result["packet"] = node(&value["packet"], root, dictionary, "packet", depth + 1);
            if let Some(evolution) = value.get("evolution") {
                assert_eq!(pointer(evolution), Some("/common/satisfaction"));
                result["evolution"] = target(root, "/common/satisfaction").clone();
            }
            return result;
        }
        let fields: &[(&str, &str)] = match role {
            "raw" => &[],
            "responsibility_entry" => &[("value", "local_responsibility")],
            // RC3 relation arrays contain complete ordered keys, not pointers.
            "responsibility" => &[("work_package", "local_responsibility")],
            "plan_basis" => &[
                ("responsibility", "responsibility"),
                ("source_documents", "plan_documents"),
            ],
            "comparison" => &[
                ("before", "responsibility"),
                ("after", "responsibility"),
                ("before_source_documents", "plan_documents"),
                ("after_source_documents", "plan_documents"),
            ],
            "proof" => &[("plan_basis", "plan_basis")],
            "selection_decision" => &[("proof", "proof"), ("comparison", "comparison")],
            "selection_cut" => &[("decisions", "selection_decisions")],
            "qualification_preview" => &[
                ("work_packages", "selection_decisions"),
                ("common", "common"),
            ],
            "applicability" => &[
                ("selection_cut", "selection_cut"),
                ("work_packages", "selection_decisions"),
                ("common", "common"),
            ],
            "rebase_facts" => &[
                ("source_context_basis", "plan_basis"),
                ("target_context_basis", "plan_basis"),
                ("responsibility_comparison", "comparison"),
            ],
            "source" => &[("content", "projection")],
            "delta" => &[("before_sources", "sources"), ("after_sources", "sources")],
            "interaction" => &[("guarantee", "projection"), ("full_basis", "projection")],
            "impact" => &[("before", "interaction"), ("after", "interaction")],
            "evolution" => &[("commitment_delta", "delta"), ("interactions", "impacts")],
            "behavior" => &[("basis", "projection")],
            "coverage" => &[
                ("behavior_obligations", "behaviors"),
                ("interactions", "interactions"),
            ],
            "record" => &[
                ("coverage", "coverage"),
                ("sources", "sources"),
                ("evolution", "evolution"),
                ("plan_basis", "plan_basis"),
            ],
            "readiness" => &[
                ("coverage", "coverage"),
                ("candidate_evolution", "evolution"),
            ],
            "packet" => &[
                ("obligations", "obligations"),
                ("evolution", "packet_evolution"),
            ],
            "common" => &[
                ("coverage", "coverage"),
                ("sources", "sources"),
                ("obligations", "obligations"),
                ("evolution", "evolution"),
                ("work_package_projections", "projections"),
                ("responsibility_projections", "responsibility_entries"),
            ],
            "facts" => &[
                ("preparation", "facts"),
                ("commitments", "facts"),
                ("facts", "rebase_facts"),
                ("required_sources", "plan_source_originals"),
                ("current_applicability", "applicability"),
                ("candidate", "record"),
                ("latest", "record"),
                ("latest_approval", "record"),
                ("approved_commitments", "sources"),
                ("coverage", "coverage"),
                ("evolution", "evolution"),
                ("candidate_evolution", "evolution"),
                ("readiness", "readiness"),
                ("common", "common"),
                ("packets", "packets"),
            ],
            _ => panic!("unknown finite WorkPackage presentation role"),
        };
        for (field, role) in fields {
            if let Some(value) = value.get(*field) {
                result[*field] = node(value, root, dictionary, role, depth + 1);
            }
        }
        if role == "common" {
            if let Some(facts) = value.get("work_package_facts").and_then(Value::as_array) {
                result["work_package_facts"] = Value::Array(
                    facts
                        .iter()
                        .map(|fact| {
                            let mut result = fact.clone();
                            result["scenarios"] = node(
                                &fact["scenarios"],
                                root,
                                dictionary,
                                "projections",
                                depth + 1,
                            );
                            if let Some(sources) = fact.pointer("/originals/plan_sources") {
                                result["originals"]["plan_sources"] = node(
                                    sources,
                                    root,
                                    dictionary,
                                    "plan_source_originals",
                                    depth + 1,
                                );
                            }
                            result
                        })
                        .collect(),
                );
            }
        }
        result
    }
    if let Some(encoding) = bundle.get("facts_encoding") {
        assert_eq!(
            encoding, "work_package-facts-v5-with-bundle-json-pointers",
            "unknown WorkPackage facts encoding"
        );
    }
    if bundle["facts_encoding"] == "work_package-facts-v5-with-bundle-json-pointers" {
        assert_eq!(bundle["reference_base"], "this_bundle");
        let dictionary =
            work_package_responsibility_rows(bundle).expect("closed grouped WorkPackage tables");
        return node(bundle, bundle, &dictionary, "facts", 0);
    }
    let mut result = bundle.clone();
    // Unmarked legacy diagnostic wrappers may contain a self-contained bundle.
    // Marked current outer bundles already resolved these using their own root.
    for field in ["preparation", "commitments"] {
        if let Some(value) = bundle.get(field) {
            result[field] = expand_work_package_facts_oracle(value);
        }
    }
    result
}

pub(crate) fn expand_bundle(bundle: &Value) -> Value {
    // Commitment preparation embeds one self-contained WorkPackage preview. Its
    // references use that named bundle, while Plan endpoint refs and original
    // declarations elsewhere in this envelope remain opaque.
    if let Some(preview) = bundle.get("qualification_preview") {
        assert_eq!(
            preview["algorithm"],
            "keelume.work_package.plan-qualification-preview.v1"
        );
        assert_eq!(
            preview["facts_encoding"],
            "work_package-facts-v5-with-bundle-json-pointers"
        );
        let mut result = bundle.clone();
        result["qualification_preview"] = expand_work_package_facts_oracle(preview);
        return result;
    }
    if bundle.get("facts_encoding").is_some() {
        return expand_work_package_facts_oracle(bundle);
    }
    fn expand(value: &Value, root: &Value, depth: usize) -> Value {
        assert!(depth < 64, "cyclic or excessively deep packet reference");
        if let Some(pointer) = value
            .as_object()
            .filter(|map| map.len() == 1)
            .and_then(|map| map.get("$ref"))
            .and_then(Value::as_str)
        {
            return expand(
                root.pointer(pointer)
                    .expect("bundle-local pointer resolves"),
                root,
                depth + 1,
            );
        }
        match value {
            Value::Array(rows) => Value::Array(
                rows.iter()
                    .map(|row| expand(row, root, depth + 1))
                    .collect(),
            ),
            Value::Object(rows) => Value::Object(
                rows.iter()
                    .map(|(key, value)| (key.clone(), expand(value, root, depth + 1)))
                    .collect(),
            ),
            _ => value.clone(),
        }
    }
    expand(bundle, bundle, 0)
}
