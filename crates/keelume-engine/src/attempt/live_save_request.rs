//! Fixed save input and intent construction. A decoded request is data only;
//! Git checks its originals and Attempt checks current admission separately.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SaveIntentPlaceholderV1 {
    IntentDigest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SaveCommitPlaceholderV1 {
    CandidateCommit,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveMetadataTemplateV1 {
    pub author: SaveCommitIdentityV1,
    pub committer: SaveCommitIdentityV1,
    pub message: ValidatedText,
    pub intent_digest: SaveIntentPlaceholderV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SaveEffectsTemplateV1 {
    pub parent: GitCommitId,
    pub tree: SaveBytesV1,
    pub before_index: Sha256Digest,
    pub after_index: Sha256Digest,
    pub pin: String,
    pub branch: String,
    pub pin_after: SaveCommitPlaceholderV1,
    pub branch_after: SaveCommitPlaceholderV1,
}

/// The full request retained by the durable canonical intent. No later
/// observation is written back into these originals or immutable metadata.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AttemptSaveRequestV1 {
    protocol: String,
    schema_version: u64,
    action: String,
    operation_id: Sha256Digest,
    operation_epoch: keelume_model::OperationEpoch,
    proposal: SaveBindingProposalV2,
    workspace_binding: WorkspaceBinding,
    save_authorization: SaveAuthorizationV1,
    originals: SaveOriginalPackageV1,
    metadata: SaveMetadataTemplateV1,
    expected_effects: SaveEffectsTemplateV1,
    raw_cumulative_paths: Vec<RepoRelativePath>,
}

/// Immutable request and its already-computed intent. This is a content
/// result only: it contains no current qualification or effect permission.
pub struct FixedSaveRequestV1 {
    request: AttemptSaveRequestV1,
    intent_digest: Sha256Digest,
}
impl FixedSaveRequestV1 {
    pub fn request(&self) -> &AttemptSaveRequestV1 {
        &self.request
    }
    pub fn commit_metadata(&self) -> SaveCommitMetadataV1 {
        self.request
            .commit_metadata_with_digest(&self.intent_digest)
    }
    pub(super) fn into_parts(self) -> (AttemptSaveRequestV1, Sha256Digest) {
        (self.request, self.intent_digest)
    }
}
impl AttemptSaveRequestV1 {
    pub fn fix_intent(self) -> Result<FixedSaveRequestV1, Error> {
        let intent_digest = self.intent_digest()?;
        Ok(FixedSaveRequestV1 {
            request: self,
            intent_digest,
        })
    }

    /// Prepared by the public producer from acquired data, or strictly decoded
    /// below. Construction does not confer checked Git or owner authority.
    pub fn from_parts(
        operation_id: Sha256Digest,
        operation_epoch: keelume_model::OperationEpoch,
        proposal: SaveBindingProposalV2,
        workspace_binding: WorkspaceBinding,
        save_authorization: SaveAuthorizationV1,
        originals: SaveOriginalPackageV1,
        metadata: SaveMetadataTemplateV1,
        expected_effects: SaveEffectsTemplateV1,
        raw_cumulative_paths: Vec<RepoRelativePath>,
    ) -> Result<Self, Error> {
        let request = Self {
            protocol: keelume_model::NG_PROTOCOL.into(),
            schema_version: 3,
            action: "save".into(),
            operation_id,
            operation_epoch,
            proposal,
            workspace_binding,
            save_authorization,
            originals,
            metadata,
            expected_effects,
            raw_cumulative_paths,
        };
        request.check_structure()?;
        Ok(request)
    }

    pub fn operation_key(&self) -> keelume_model::event::OperationKey {
        keelume_model::event::OperationKey {
            generation_id: self.proposal.generation_id.clone(),
            operation_epoch: self.operation_epoch,
            operation_id: self.operation_id.clone(),
        }
    }

    pub fn operation_epoch(&self) -> keelume_model::OperationEpoch {
        self.operation_epoch
    }

    pub fn operation_id(&self) -> &Sha256Digest {
        &self.operation_id
    }
    pub fn proposal(&self) -> &SaveBindingProposalV2 {
        &self.proposal
    }
    pub fn workspace_binding(&self) -> &WorkspaceBinding {
        &self.workspace_binding
    }
    pub fn authorization(&self) -> &SaveAuthorizationV1 {
        &self.save_authorization
    }
    pub fn originals(&self) -> &SaveOriginalPackageV1 {
        &self.originals
    }
    pub fn expected_effects(&self) -> &SaveEffectsTemplateV1 {
        &self.expected_effects
    }
    pub fn raw_cumulative_paths(&self) -> &[RepoRelativePath] {
        &self.raw_cumulative_paths
    }

    /// Both placeholder kinds have fixed typed positions. No arbitrary fields
    /// are deleted from the preimage and no derived OID is substituted into it.
    pub fn intent_digest(&self) -> Result<Sha256Digest, Error> {
        roots::digest(&json!({"domain":"keelume.attempt.save-intent.v1", "request":self}))
    }

    pub fn commit_metadata(&self) -> Result<SaveCommitMetadataV1, Error> {
        let intent = self.intent_digest()?;
        Ok(self.commit_metadata_with_digest(&intent))
    }

    pub(super) fn commit_metadata_with_digest(
        &self,
        intent: &Sha256Digest,
    ) -> SaveCommitMetadataV1 {
        SaveCommitMetadataV1 {
            author: self.metadata.author.clone(),
            committer: self.metadata.committer.clone(),
            message: format!(
                "{}\n\nCPBN-Save-Intent: {}\n",
                self.metadata.message.as_str(),
                intent.as_str()
            )
            .into_bytes(),
        }
    }

    pub fn check_effect_shape(
        &self,
        tree: &[u8],
        before: &SaveIndexProjectionV1,
        after: &SaveIndexProjectionV1,
    ) -> Result<(), Error> {
        if tree != self.expected_effects.tree.as_ref()
            || index_projection_root(before)? != self.expected_effects.before_index
            || index_projection_root(after)? != self.expected_effects.after_index
        {
            return Err(invalid(
                "save expected effects differ from checked original shape",
            ));
        }
        Ok(())
    }

    fn check_structure(&self) -> Result<(), Error> {
        let p = &self.proposal;
        let e = &self.expected_effects;
        if self.schema_version != 3
            || p.checked_root()? != p.root
            || self.save_authorization.subject
                != p.subject(self.operation_epoch, self.operation_id.clone())
            || self.save_authorization.beneficiary_reference != p.actor_reference
            || self.workspace_binding.project_id != p.project_id
            || !ordered(&self.raw_cumulative_paths)
            || e.pin != candidate_pin(&p.generation_id, self.operation_epoch, &self.operation_id)
            || !e.branch.starts_with("refs/heads/")
            || e.branch != self.originals.head.symbolic_target
            || e.parent.as_str() != hex(&self.originals.head.commit_id)
            || e.tree.len() != self.originals.environment.object_format.oid_bytes()
            || e.tree.iter().all(|byte| *byte == 0)
            || super::super::super::workspace::head_commit(&self.workspace_binding.head)
                != &e.parent
            || self.originals.repository.root != self.workspace_binding.implementation_root.as_str()
            || self.originals.repository.common_dir
                != self.workspace_binding.git_common_dir.as_str()
        {
            return Err(invalid(
                "save request has inconsistent proposal, originals or expected effects",
            ));
        }
        Ok(())
    }

    pub fn from_json(input: &[u8]) -> Result<Self, Error> {
        let value = keelume_model::canonical::parse_json_strict(input)
            .map_err(|e| invalid(e.to_string()))?;
        Self::from_value(&value)
    }

    pub(in crate::attempt) fn from_value(value: &Value) -> Result<Self, Error> {
        let o = wire::object(
            value,
            &[
                "protocol",
                "schema_version",
                "action",
                "operation_id",
                "operation_epoch",
                "proposal",
                "workspace_binding",
                "save_authorization",
                "originals",
                "metadata",
                "expected_effects",
                "raw_cumulative_paths",
            ],
        )?;
        if wire::string(&o["protocol"])? != keelume_model::NG_PROTOCOL
            || wire::number(&o["schema_version"])? != 3
            || wire::string(&o["action"])? != "save"
        {
            return Err(invalid("unsupported save request"));
        }
        let metadata = SaveMetadataTemplateV1::from_value(&o["metadata"])?;
        let e = wire::object(
            &o["expected_effects"],
            &[
                "parent",
                "tree",
                "before_index",
                "after_index",
                "pin",
                "branch",
                "pin_after",
                "branch_after",
            ],
        )?;
        placeholder(&e["pin_after"], "candidate_commit")?;
        placeholder(&e["branch_after"], "candidate_commit")?;
        let paths = wire::array(&o["raw_cumulative_paths"])?
            .iter()
            .map(|v| RepoRelativePath::new(wire::string(v)?).map_err(|e| invalid(e.to_string())))
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_parts(
            wire::digest(&o["operation_id"])?,
            keelume_model::OperationEpoch::new(wire::number(&o["operation_epoch"])?)
                .map_err(|e| invalid(e.to_string()))?,
            proposal(&o["proposal"])?,
            wire::model(&o["workspace_binding"], WorkspaceBinding::from_json_v1)?,
            SaveAuthorizationV1::from_value(&o["save_authorization"])?,
            SaveOriginalPackageV1::from_value(&o["originals"])
                .map_err(|e| invalid(e.to_string()))?,
            metadata,
            SaveEffectsTemplateV1 {
                parent: GitCommitId::new(wire::string(&e["parent"])?)
                    .map_err(|e| invalid(e.to_string()))?,
                tree: serde_json::from_value(e["tree"].clone())
                    .map_err(|e| invalid(format!("invalid tree OID: {e}")))?,
                before_index: wire::digest(&e["before_index"])?,
                after_index: wire::digest(&e["after_index"])?,
                pin: wire::string(&e["pin"])?.into(),
                branch: wire::string(&e["branch"])?.into(),
                pin_after: SaveCommitPlaceholderV1::CandidateCommit,
                branch_after: SaveCommitPlaceholderV1::CandidateCommit,
            },
            paths,
        )
    }
}

pub fn candidate_pin(
    generation: &GenerationId,
    epoch: keelume_model::OperationEpoch,
    operation: &Sha256Digest,
) -> String {
    // Hash the complete generation/operation identity into the provider's
    // fixed, single-component pin namespace; it is not a separate operation ID.
    let root = roots::digest(
        &json!({"domain":"keelume.attempt.save-pin.v2", "generation_id":generation,
        "operation_epoch":epoch,"operation_id":operation}),
    )
    .expect("validated scalar identity is canonical");
    format!(
        "refs/cpb/save-candidates/{}",
        root.as_str().strip_prefix("sha256:").expect("typed digest")
    )
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn placeholder(value: &Value, kind: &str) -> Result<(), Error> {
    let o = wire::object(value, &["kind"])?;
    if wire::string(&o["kind"])? != kind {
        return Err(invalid("wrong save placeholder kind or position"));
    }
    Ok(())
}

fn identity(value: &Value) -> Result<SaveCommitIdentityV1, Error> {
    let o = wire::object(
        value,
        &["name", "email", "seconds_since_epoch", "utc_offset_minutes"],
    )?;
    let name = wire::string(&o["name"])?;
    let email = wire::string(&o["email"])?;
    let offset = o["utc_offset_minutes"]
        .as_i64()
        .and_then(|v| i16::try_from(v).ok())
        .ok_or_else(|| invalid("invalid commit UTC offset"))?;
    if name.trim().is_empty()
        || email.trim().is_empty()
        || name.contains(['\0', '\r', '\n', '<', '>'])
        || email.contains(['\0', '\r', '\n', '<', '>'])
        || !(-1439..=1439).contains(&offset)
    {
        return Err(invalid("invalid fixed commit identity"));
    }
    Ok(SaveCommitIdentityV1 {
        name: name.into(),
        email: email.into(),
        seconds_since_epoch: wire::number(&o["seconds_since_epoch"])?,
        utc_offset_minutes: offset,
    })
}

pub(super) fn proposal(value: &Value) -> Result<SaveBindingProposalV2, Error> {
    let o = wire::object(
        value,
        &[
            "schema_version",
            "project_id",
            "generation_id",
            "work_package_id",
            "attempt_id",
            "actor_reference",
            "authority_cut",
            "original_attempt_record_root",
            "old_binding_root",
            "old_approved_ref",
            "new_approved_ref",
            "basis",
            "successor_root",
            "root",
        ],
    )?;
    if !matches!(wire::number(&o["schema_version"])?, 2 | 3) {
        return Err(invalid("unsupported Save proposal version"));
    }
    let basis = wire::object(&o["basis"], &["kind"])?;
    let basis = match wire::string(&basis["kind"])? {
        "current_approval" => SaveSuccessorBasisV1::CurrentApproval,
        "mechanical_scope_only" => SaveSuccessorBasisV1::MechanicalScopeOnly,
        "direct_reviewed_method" => SaveSuccessorBasisV1::DirectReviewedMethod,
        _ => return Err(invalid("unsupported Save successor basis")),
    };
    Ok(SaveBindingProposalV2 {
        schema_version: wire::number(&o["schema_version"])?,
        project_id: ProjectId::new(wire::string(&o["project_id"])?)
            .map_err(|e| invalid(e.to_string()))?,
        generation_id: GenerationId::new(wire::string(&o["generation_id"])?)
            .map_err(|e| invalid(e.to_string()))?,
        work_package_id: WorkPackageId::new(wire::string(&o["work_package_id"])?)
            .map_err(|e| invalid(e.to_string()))?,
        attempt_id: AttemptId::new(wire::string(&o["attempt_id"])?)
            .map_err(|e| invalid(e.to_string()))?,
        actor_reference: DeclaredRef::new(wire::string(&o["actor_reference"])?)
            .map_err(|e| invalid(e.to_string()))?,
        authority_cut: wire::cut(&o["authority_cut"])?,
        original_attempt_record_root: wire::digest(&o["original_attempt_record_root"])?,
        old_binding_root: wire::digest(&o["old_binding_root"])?,
        old_approved_ref: wire::model(&o["old_approved_ref"], WorkPackageSpecRef::from_json_v1)?,
        new_approved_ref: wire::model(&o["new_approved_ref"], WorkPackageSpecRef::from_json_v1)?,
        basis,
        successor_root: wire::digest(&o["successor_root"])?,
        root: wire::digest(&o["root"])?,
    })
}

impl SaveMetadataTemplateV1 {
    pub fn from_value(value: &Value) -> Result<Self, Error> {
        let m = wire::object(value, &["author", "committer", "message", "intent_digest"])?;
        placeholder(&m["intent_digest"], "intent_digest")?;
        Ok(Self {
            author: identity(&m["author"])?,
            committer: identity(&m["committer"])?,
            message: ValidatedText::new(wire::string(&m["message"])?)
                .map_err(|e| invalid(e.to_string()))?,
            intent_digest: SaveIntentPlaceholderV1::IntentDigest,
        })
    }
}
