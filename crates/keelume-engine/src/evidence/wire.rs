use super::{EvidenceErrorCodeV1, EvidenceErrorObjectV1, EvidenceErrorV1, EvidenceRecordV1};
use keelume_model::canonical::CanonicalPayload;
use keelume_model::event::StoredEvent;
use keelume_model::{Sha256Digest, canonicalize_json_value_v1};

pub(crate) const ACTION: &str = "record_evidence_v1";

pub(crate) struct DecodedPayload {
    pub record: EvidenceRecordV1,
    pub previous_state_root: Sha256Digest,
    pub resulting_state_root: Sha256Digest,
}

pub(crate) fn encode_payload(
    record: &EvidenceRecordV1,
    previous_state_root: &Sha256Digest,
    resulting_state_root: &Sha256Digest,
) -> Result<CanonicalPayload, EvidenceErrorV1> {
    let value = serde_json::json!({
        "schema_version": 1,
        "record": record,
        "previous_state_root": previous_state_root,
        "resulting_state_root": resulting_state_root,
    });
    let bytes = canonicalize_json_value_v1(&value).map_err(|_| invalid())?;
    CanonicalPayload::new(bytes).map_err(|_| invalid())
}

pub(crate) fn decode_event(_event: &StoredEvent) -> Result<DecodedPayload, EvidenceErrorV1> {
    // Retired event binding is not a DeclaredRef conversion or an Exact path.
    Err(EvidenceErrorV1 {
        code: EvidenceErrorCodeV1::InvalidEvent,
        detail: "not_yet_migrated: Evidence event binding belongs to NG-006".to_owned(),
        object: None,
    })
}

fn invalid() -> EvidenceErrorV1 {
    EvidenceErrorV1::store(EvidenceErrorCodeV1::InvalidEvent)
}

pub(crate) fn structural_error(code: EvidenceErrorCodeV1, value: String) -> EvidenceErrorV1 {
    let object = match code {
        EvidenceErrorCodeV1::DefinitionNotFound
        | EvidenceErrorCodeV1::DefinitionMismatch
        | EvidenceErrorCodeV1::ClassMismatch => EvidenceErrorObjectV1::Verification(value),
        EvidenceErrorCodeV1::InputPathDuplicate
        | EvidenceErrorCodeV1::InputPathInvalid
        | EvidenceErrorCodeV1::InputNotTracked
        | EvidenceErrorCodeV1::GitlinkUnsupported
        | EvidenceErrorCodeV1::GitObjectMismatch => EvidenceErrorObjectV1::Input(value),
        _ => EvidenceErrorObjectV1::Store("evidence_store".to_owned()),
    };
    EvidenceErrorV1::new(code, Some(object))
}

#[cfg(test)]
mod retired_binding_contract {
    use super::*;
    use crate::evidence::{EvidenceClassV1, EvidenceHermeticityV1, EvidenceRecordRequestV1};
    use keelume_model::ValidatedText;
    use serde::Deserialize;
    use serde_json::Value;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawPayload {
        schema_version: u64,
        record: RawRecord,
        previous_state_root: String,
        resulting_state_root: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawRecord {
        schema_version: u64,
        command: RawCommand,
        command_root: String,
        quote: RawQuote,
        quote_root: String,
        manifest: RawManifest,
        manifest_root: String,
        record_root: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawCommand {
        schema_version: u64,
        action: String,
        operation_id: String,
        request: EvidenceRecordRequestV1,
        request_digest: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawQuote {
        schema_version: u64,
        request_digest: String,
        expected_state_root: String,
        observation_root: String,
        work_package_spec_artifact_raw_digest: String,
        work_package_spec_semantic_digest: String,
        work_package_spec_readiness_root: String,
        attempt_state_at_capture: String,
        attempt_record_root: String,
        #[serde(deserialize_with = "required_option")]
        attempt_readiness_root: Option<String>,
        fixed_diff_root: String,
        implementation_commit: String,
        workspace_receipt_root: String,
        obligation_root: String,
        read_set_root: String,
        environment_root: String,
        toolchain_root: String,
        policy_root: String,
        input_closure_root: String,
        quote_root: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawManifest {
        schema_version: u64,
        #[serde(
            default,
            deserialize_with = "super::super::model::present_dependency_basis"
        )]
        dependency_basis: Option<super::super::model::PlanDependencyBasisV1>,
        evidence_id: String,
        project_id: String,
        work_package_id: String,
        verification_id: String,
        class: EvidenceClassV1,
        work_package_spec_ref: Value,
        work_package_spec_artifact_raw_digest: String,
        work_package_spec_semantic_digest: String,
        work_package_spec_readiness_root: String,
        obligation_root: String,
        semantic_witness_roots: Vec<String>,
        procedure: String,
        procedure_digest: String,
        attempt_id: String,
        attempt_state_at_capture: String,
        fixed_attempt_record_root: String,
        fixed_diff_root: String,
        implementation_commit: String,
        workspace_receipt_root: String,
        #[serde(deserialize_with = "required_option")]
        attempt_readiness_root: Option<String>,
        read_entries: [(); 0],
        read_set_root: String,
        external_input_roots: Vec<String>,
        input_closure_root: String,
        environment: RawEnvironment,
        environment_root: String,
        toolchain: RawToolchain,
        toolchain_root: String,
        policy_root: String,
        hermeticity: EvidenceHermeticityV1,
        result: String,
        #[serde(deserialize_with = "required_option")]
        exit_code: Option<i32>,
        output_digest: String,
        #[serde(deserialize_with = "required_option")]
        observation: Option<String>,
        actor: Value,
        manifest_root: String,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawEnvironment {
        operating_system: String,
        architecture: String,
        declared_environment: Vec<String>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawToolchain {
        git_version: String,
        rust_release: String,
        rust_host: String,
        rust_llvm: String,
        cargo_version: String,
    }

    fn required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
    where
        D: serde::Deserializer<'de>,
        T: Deserialize<'de>,
    {
        Option::<T>::deserialize(deserializer)
    }

    #[test]
    fn retired_evidence_binding_refuses_decoder_and_ledger_not_empty_success() {
        use serde_json::json;
        use std::collections::BTreeMap;
        let (project, genesis) = crate::project_bootstrap::test_observation::genesis("P");
        let original = [genesis.clone()];
        let empty = super::super::EvidenceCompiler::read_ledger(&original)
            .unwrap()
            .complete(&BTreeMap::new(), &[])
            .unwrap();
        assert!(empty.records().is_empty());
        let digest = genesis.draft_digest.clone();
        let actor = json!({"session_id":"retired-evidence-policy", "agent_id":null});
        let request_json = json!({
            "schema_version":1, "actor":actor, "project_id":project.id, "work_package_id":"T", "verification_id":"V",
            "attempt_id":"A", "evidence_id":"E", "expected_state_root":digest,
            "observation":{"schema_version":1,"result":"not_proven","exit_code":null,"output_digest":digest,
                "observation":"Raw retired payload negative control", "declared_hermeticity":"hermetic",
                "input_declaration":{"schema_version":1,"verification_id":"V","class":"targeted","read_paths":[],"external_inputs":[]}},
        });
        let request: EvidenceRecordRequestV1 =
            serde_json::from_value(request_json.clone()).unwrap();
        let operation = Sha256Digest::new(format!("sha256:{:064x}", 600)).unwrap();
        assert!(
            empty
                .existing(&operation, &request, None)
                .unwrap()
                .is_none(),
            "only a genuinely absent operation is Missing"
        );
        let quote = json!({
                    "schema_version":1,"request_digest":digest,"expected_state_root":digest,"observation_root":digest,
                    "work_package_spec_artifact_raw_digest":digest,"work_package_spec_semantic_digest":digest,"work_package_spec_readiness_root":digest,
                    "attempt_state_at_capture":"review_pending","attempt_record_root":digest,"attempt_readiness_root":null,
                    "fixed_diff_root":digest,"implementation_commit":"1111111111111111111111111111111111111111",
                    "workspace_receipt_root":digest,"obligation_root":digest,"read_set_root":digest,"environment_root":digest,
                    "toolchain_root":digest,"policy_root":digest,"input_closure_root":digest,"quote_root":digest
        });
        let manifest = json!({
                    "schema_version":1,"evidence_id":"E","project_id":project.id,"work_package_id":"T","verification_id":"V","class":"targeted",
                    "work_package_spec_ref":{"work_package_id":"T","revision":1},"work_package_spec_artifact_raw_digest":digest,"work_package_spec_semantic_digest":digest,
                    "work_package_spec_readiness_root":digest,"obligation_root":digest,"semantic_witness_roots":[],"procedure":"Raw old wire shape",
                    "procedure_digest":digest,"attempt_id":"A","attempt_state_at_capture":"review_pending","fixed_attempt_record_root":digest,
                    "fixed_diff_root":digest,"implementation_commit":"1111111111111111111111111111111111111111","workspace_receipt_root":digest,
                    "attempt_readiness_root":null,"read_entries":[],"read_set_root":digest,"external_input_roots":[],"input_closure_root":digest,
                    "environment":{"operating_system":"test","architecture":"test","declared_environment":[]},"environment_root":digest,
                    "toolchain":{"git_version":"test","rust_release":"test","rust_host":"test","rust_llvm":"test","cargo_version":"test"},
                    "toolchain_root":digest,"policy_root":digest,"hermeticity":"hermetic","result":"not_proven","exit_code":null,
                    "output_digest":digest,"observation":"Raw negative control","actor":actor,"manifest_root":digest
        });
        let value = json!({
            "schema_version":1,"previous_state_root":digest,"resulting_state_root":digest,
            "record":{
                "schema_version":1,"command":{"schema_version":1,"action":ACTION,"operation_id":operation,"request":request_json,"request_digest":digest},
                "command_root":digest,"quote_root":digest,"manifest_root":digest,"record_root":digest,
                "quote":quote,"manifest":manifest
            }
        });
        // Parse the complete retired wire shape without manufacturing its sealed
        // quote/manifest/record or claiming that placeholder policy roots verify.
        let _: RawPayload = serde_json::from_value(value.clone()).unwrap();
        let event = StoredEvent {
            sequence: 2,
            previous_digest: Some(genesis.event_digest.clone()),
            operation_id: operation,
            actor: keelume_model::DeclaredRef::new("engine-retired-evidence").unwrap(),
            action: ValidatedText::new(ACTION).unwrap(),
            subjects: vec![],
            artifacts: vec![],
            payload: CanonicalPayload::new(canonicalize_json_value_v1(&value).unwrap()).unwrap(),
            ..genesis.clone()
        };
        let reject = |error: EvidenceErrorV1| {
            assert_eq!(error.code, EvidenceErrorCodeV1::InvalidEvent);
            assert!(error.detail.starts_with("not_yet_migrated:"));
        };
        reject(
            decode_event(&event)
                .err()
                .expect("decoder must refuse retired binding"),
        );
        reject(
            super::super::EvidenceCompiler::read_ledger(&[genesis, event])
                .err()
                .expect("present owner event must not become empty state or Missing"),
        );
    }
}
