//! Plain reducer input, not a checked Plan/WorkPackageSpec source or a Start capability.
//! Full checked_start/action-transfer integration remains an NG-004 obligation.
pub(super) fn started_state() -> crate::attempt::AttemptStateV1 {
    crate::attempt::pure_contract::pure_start_state(None)
}
