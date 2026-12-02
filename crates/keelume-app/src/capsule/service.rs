//! Release benchmark adapter for the Engine's active Capsule projection.
use keelume_engine::capsule::{CapsuleErrorV1, ExecutionActorContextV1, ExecutionCapsuleV1};
pub(crate) struct CapsuleService;
impl CapsuleService {
    pub fn generate_active(
        engine: &keelume_engine::Engine,
        attempt_state: &keelume_engine::AttemptStateV1,
        attempt_id: &keelume_model::AttemptId,
        authority: &keelume_git::WorkspaceAuthority,
        actor_context: ExecutionActorContextV1,
    ) -> Result<ExecutionCapsuleV1, CapsuleErrorV1> {
        let workspace = keelume_engine::capsule::CapsuleWorkspaceFactsV1 {
            binding: authority.binding().clone(),
            canonical_root_identity: authority.canonical_root_identity(),
            implementation_root_identity: authority.implementation_root_identity(),
            implementation_git_dir: authority
                .implementation_git_dir()
                .to_string_lossy()
                .into_owned(),
            implementation_git_dir_identity: authority.implementation_git_dir_identity(),
            common_dir_identity: authority.repository().common_dir_identity,
            durable_mount: None,
        };
        keelume_engine::CapsuleService::generate_active_from_facts(
            engine,
            attempt_state,
            attempt_id,
            &workspace,
            actor_context,
        )
    }
}
