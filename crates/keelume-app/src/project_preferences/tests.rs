use super::*;

#[test]
fn schema_three_reports_only_explicit_project_assessment_triggers() {
    let template = PreparedProjectBootstrapV1::default_preferences_text();
    let diagnostic = diagnose(template.as_bytes());
    assert_eq!(diagnostic["status"], "parsed");
    assert_eq!(
        diagnostic["project_assessment_trigger_overrides"],
        json!({})
    );

    for policy in [None, Some(false), Some(true)] {
        for primary in [None, Some(false), Some(true)] {
            let mut settings = format!("{template}\n[assessment_triggers]\n");
            let mut expected = json!({});
            for (name, value) in [("policy_nodes", policy), ("primary_initiated", primary)] {
                if let Some(value) = value {
                    settings.push_str(&format!("{name} = {value}\n"));
                    expected[name] = json!(value);
                }
            }
            assert_eq!(
                diagnose(settings.as_bytes())["project_assessment_trigger_overrides"],
                expected,
                "{settings}"
            );
        }
    }
}

#[test]
fn project_work_consent_is_bound_to_one_selected_mode_project_and_generation() {
    use AssessmentTrigger::{PolicyNodes, PrimaryInitiated};
    use ProjectConsentForWork::{Applicable, NoOriginal, OutsideScope};

    let project = ProjectId::new("LOCAL").unwrap();
    let generation = GenerationId::new(format!("sha256:{:064x}", 1)).unwrap();
    let policy_text = "  I agree to this project’s policy-node assessments.\r\nKeep my original words.  ";
    let primary_text = "I agree to extra assessments initiated by this project’s primary agent.";
    let declaration = |text, locator| {
        json!({
            "scope":{"kind":"project_work","project_id":project,"generation_id":generation},
            "decided_by":"USER/OWNER", "source_locator":locator, "original_text":text
        })
    };
    let policy = declaration(policy_text, "chat/project/policy");
    let primary = declaration(primary_text, "chat/project/primary");
    let base = json!({
        "schema_version":3,
        "workset":{"auxiliary_directories":[".codegraph"]},
        "roles":{"Implementer":{"model":"local-model"}},
        "assessment_triggers":{"policy_nodes":true,"primary_initiated":true},
        "assessment_trigger_consents":{"policy_nodes":policy,"primary_initiated":primary}
    });
    let parse = |value: &Value| {
        let text = toml::to_string(&value).unwrap();
        let parsed = ProjectPreferencesV1::from_toml(text.as_bytes()).unwrap();
        (parsed, diagnose(text.as_bytes()))
    };
    let (settings, diagnostic) = parse(&base);
    for (field, original) in [(PolicyNodes, &policy), (PrimaryInitiated, &primary)] {
        let Applicable(record) = settings
            .project_work_consent(field, &project, &generation)
            .unwrap()
        else {
            panic!("expected Project-scoped original");
        };
        assert_eq!(serde_json::to_value(record).unwrap(), *original);
        assert_eq!(
            diagnostic["project_assessment_trigger_consents"][field.key()],
            json!({"status":"declared","original":original})
        );
    }
    for (other_project, other_generation) in [
        (ProjectId::new("OTHER").unwrap(), generation.clone()),
        (
            project.clone(),
            GenerationId::new(format!("sha256:{:064x}", 2)).unwrap(),
        ),
    ] {
        let OutsideScope(original) = settings
            .project_work_consent(PolicyNodes, &other_project, &other_generation)
            .unwrap()
        else {
            panic!("the original must retain its actual scope");
        };
        assert_eq!(serde_json::to_value(original).unwrap(), policy);
    }
    for selection in [Some(false), None] {
        let mut changed = base.clone();
        if let Some(value) = selection {
            changed["assessment_triggers"]["policy_nodes"] = json!(value);
        } else {
            changed["assessment_triggers"]
                .as_object_mut()
                .unwrap()
                .remove("policy_nodes");
        }
        let (settings, diagnostic) = parse(&changed);
        assert!(matches!(
            settings
                .project_work_consent(PolicyNodes, &project, &generation)
                .unwrap(),
            NoOriginal
        ));
        assert_eq!(
            diagnostic["project_assessment_trigger_consents"]["policy_nodes"]["status"],
            "inactive"
        );
        assert!(matches!(
            settings
                .project_work_consent(PrimaryInitiated, &project, &generation)
                .unwrap(),
            Applicable(_)
        ));
    }
    let mut bare = base.clone();
    bare["assessment_trigger_consents"]
        .as_object_mut()
        .unwrap()
        .remove("policy_nodes");
    assert!(matches!(
        parse(&bare)
            .0
            .project_work_consent(PolicyNodes, &project, &generation)
            .unwrap(),
        NoOriginal
    ));

    let with_field = |field: &str, value| {
        let mut original = policy.clone();
        original[field] = value;
        original
    };
    for invalid in [
        with_field("scope", json!("all_account_work")),
        with_field(
            "scope",
            json!({"kind":"project_work","project_id":"LOCAL","generation_id":"bad"}),
        ),
        with_field("source_locator", json!("")),
        with_field("original_text", json!("  ")),
        json!([
            policy["scope"],
            "USER/OWNER",
            "chat/project/policy",
            policy_text
        ]),
    ] {
        let mut malformed = base.clone();
        malformed["assessment_trigger_consents"]["policy_nodes"] = invalid;
        let (settings, diagnostic) = parse(&malformed);
        assert_eq!(diagnostic["status"], "parsed");
        assert_eq!(
            diagnostic["project_assessment_trigger_consents"]["policy_nodes"]["status"],
            "invalid"
        );
        assert_eq!(
            settings
                .project_work_consent(PolicyNodes, &project, &generation)
                .unwrap_err()
                .code(),
            "project_trigger_consent_invalid"
        );
        assert!(matches!(
            settings
                .project_work_consent(PrimaryInitiated, &project, &generation)
                .unwrap(),
            Applicable(_)
        ));
        assert_eq!(settings.auxiliary_directories, [".codegraph"]);
    }
}

#[test]
fn project_assessment_settings_reject_old_versions_and_malformed_choices() {
    for version in [1, 2, 4] {
        let settings =
            format!("schema_version = {version}\n[assessment_triggers]\npolicy_nodes = true");
        let rejected = ProjectPreferencesV1::from_toml(settings.as_bytes()).unwrap_err();
        assert_eq!(rejected.code(), "project_preferences_invalid");
        assert!(
            rejected
                .detail()
                .contains(&format!("schema_version {version}"))
        );
        assert!(rejected.detail().contains("materials write"));
    }
    for settings in [
        "schema_version = '3'",
        "schema_version = -3",
        "[assessment_triggers]",
    ] {
        assert_eq!(
            diagnose(settings.as_bytes())["status"],
            "invalid",
            "{settings}"
        );
    }
    for malformed in [
        "assessment_triggers = true",
        "assessment_triggers = []",
        "assessment_triggers = [true, false]",
        "[assessment_triggers]\npolicy_nodes = 'false'",
        "[assessment_triggers]\nprimary_initiated = 1",
        "[assessment_triggers]\nother = true",
    ] {
        let diagnostic = diagnose(format!("schema_version = 3\n{malformed}").as_bytes());
        assert_eq!(diagnostic["status"], "invalid", "{malformed}");
        assert!(
            diagnostic
                .get("project_assessment_trigger_overrides")
                .is_none()
        );
    }
}

#[test]
fn legacy_role_tables_are_opaque_to_current_project_settings() {
    let template = PreparedProjectBootstrapV1::default_preferences_text();
    let defaults: toml::Table = toml::from_str(template).unwrap();
    assert!(!defaults.contains_key("roles"));
    assert_eq!(
        defaults["workset"]["auxiliary_directories"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    let original = r#"schema_version = 3
[workset]
auxiliary_directories = [".cache", ".codegraph"]
[assessment_triggers]
policy_nodes = false
[roles.RetiredReviewer]
model = 7
reasoning = ""
reviewers = ["legacy data"]
"#;
    let parsed = ProjectPreferencesV1::from_toml(original.as_bytes()).unwrap();
    assert_eq!(parsed.auxiliary_directories, [".cache", ".codegraph"]);
    assert_eq!(
        parsed.assessment_trigger(AssessmentTrigger::PolicyNodes),
        Some(false)
    );
    assert_eq!(diagnose(original.as_bytes())["status"], "parsed");
    for invalid in [
        original.replace(".codegraph", ".cache"),
        original.replace("policy_nodes = false", "policy_nodes = 'invalid'"),
        original.replace("[roles.RetiredReviewer]", "[unknown.RetiredReviewer]"),
    ] {
        assert!(ProjectPreferencesV1::from_toml(invalid.as_bytes()).is_err());
    }
}
