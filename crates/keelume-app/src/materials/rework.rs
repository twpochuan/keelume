//! Correlate the Git owner's refused operations only when the same physical
//! entry and its runner-built driver can be independently observed.
use crate::error::{AppError, AppErrorSource};
use crate::evidence::originals::open_material_file;
use keelume_git::{PhysicalRoots, WorkspaceAuthority};
use keelume_model::{GenerationId, Sha256Digest, canonicalize_json_value_v1};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::Metadata;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const TOOLS: &str = ".keelume-local/runner/build/architecture-tool";
const DOMAIN: &str = "keelume.rework.verified-runner-boundary.v1";
const FIRST: &str = "workset_refusal_first";
const SECOND: &str = "workset_refusal_confirmed";

fn invalid(detail: &str) -> AppError {
    AppError::cli("rework_provenance_unavailable", detail)
}

fn digest(value: &Value) -> Result<Sha256Digest, AppError> {
    Ok(super::text::digest(&canonicalize_json_value_v1(value)?))
}

fn stamp(st: &Metadata) -> Value {
    json!([st.dev(), st.ino(), st.ctime(), st.ctime_nsec(), st.size()])
}

fn checked_file(root: &Path, relative: &Path) -> Result<(std::fs::File, Metadata), AppError> {
    let file = open_material_file(root, relative)?;
    let stat = file
        .metadata()
        .map_err(|e| AppError::io("runner_original", relative, e))?;
    if !stat.is_file()
        || stat.nlink() != 1
        || stat.uid() != unsafe { libc::geteuid() }
        || stat.mode() & 0o022 != 0
    {
        return Err(invalid("runner original ownership or entry changed"));
    }
    Ok((file, stat))
}

fn file_digest(root: &Path, relative: &Path) -> Result<(String, Value), AppError> {
    let (mut file, st) = checked_file(root, relative)?;
    let mut hash = Sha256::new();
    std::io::copy(&mut file, &mut hash)
        .map_err(|e| AppError::io("runner_original", relative, e))?;
    if stamp(&st) != stamp(&checked_file(root, relative)?.1) {
        return Err(invalid("runner original changed during observation"));
    }
    Ok((format!("{:x}", hash.finalize()), stamp(&st)))
}

fn producer(root: &Path, relative: &Path) -> Result<Value, AppError> {
    let folder = Path::new(TOOLS);
    let driver = folder.join("driver");
    let receipt = folder.join("driver.json");
    let source = Path::new("tools/architecture/driver.rs");
    if relative.parent() != Some(folder) {
        return Err(invalid("no recorded runner output at the refused path"));
    }
    let link = root.join(relative);
    let link_stamp = || {
        let st = std::fs::symlink_metadata(&link)
            .map_err(|e| AppError::io("runner_original", relative, e))?;
        if !st.is_symlink()
            || st.nlink() != 1
            || st.uid() != unsafe { libc::geteuid() }
            || std::fs::read_link(&link)
                .map_err(|e| AppError::io("runner_original", relative, e))?
                != root.join(&driver)
        {
            return Err(invalid(
                "the refused entry does not select this workspace's recorded driver",
            ));
        }
        Ok(stamp(&st))
    };
    let previous = link_stamp()?;
    let (mut file, st) = checked_file(root, &receipt)?;
    if st.mode() & 0o777 != 0o600 {
        return Err(invalid("runner build original is not private"));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| AppError::io("runner_original", &receipt, e))?;
    let record = keelume_model::canonical::parse_json_strict(&bytes)?;
    let name = relative
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|s| s.strip_prefix("wrapper-"));
    let (driver_hash, physical_driver) = file_digest(root, &driver)?;
    let (source_hash, _) = file_digest(root, source)?;
    let build = &record["build"];
    if name != Some(driver_hash.as_str())
        || record["driver_digest"] != driver_hash
        || record["identity"]["source"] != source_hash
        || build["status"] != 0
        || build["capture_complete"] != true
        || build["pid"].as_u64().is_none()
        || build["cwd"] != json!(root)
        || build["args"][1] != json!(root.join(source))
        || build["args"][2] != "-o"
        || build["args"][3] != json!(root.join(&driver))
        || previous != link_stamp()?
        || stamp(&st) != stamp(&checked_file(root, &receipt)?.1)
    {
        return Err(invalid(
            "the driver, build output or producer source does not match its original",
        ));
    }
    Ok(
        json!({"kind":"managed_architecture_driver","wrapper_identity":previous,
        "driver_identity":physical_driver, "driver_sha256":driver_hash, "source_sha256":source_hash,
        "build_original_sha256":super::text::digest(&bytes),"build_original_identity":stamp(&st)}),
    )
}

fn slot(
    roots: &PhysicalRoots,
    generation: &GenerationId,
    id: &Sha256Digest,
    name: &str,
    new: Option<&Value>,
) -> Result<Option<Value>, AppError> {
    let encoded = new.map(canonicalize_json_value_v1).transpose()?;
    let access = |bytes| {
        keelume_store::text_publication::private_operation_material(
            roots.canonical_root(),
            roots.canonical_git_dir(),
            generation,
            name,
            id,
            bytes,
        )
    };
    let raw = match access(encoded.as_deref()) {
        Ok(saved) => saved,
        Err(error) if new.is_some() => Some(access(None)?.ok_or(error)?),
        Err(error) => return Err(error.into()),
    };
    raw.map(|bytes| {
        let envelope = keelume_model::canonical::parse_json_strict(&bytes)?;
        let record = &envelope["observation"];
        if envelope["digest"] != json!(digest(record)?)
            || record["generation_id"] != json!(generation)
            || record["signal_id"] != json!(id)
            || json!(digest(&json!([
                DOMAIN,
                generation,
                record["workspace"],
                record["candidate_commit"],
                record["producer"]
            ]))?)
                != record["signal_id"]
        {
            return Err(invalid("the retained refusal no longer binds its source"));
        }
        Ok(record.clone())
    })
    .transpose()
}

pub(crate) fn read(
    roots: &PhysicalRoots,
    generation: &GenerationId,
    id: &Sha256Digest,
) -> Result<Option<Value>, AppError> {
    let Some(first) = slot(roots, generation, id, FIRST, None)? else {
        return Ok(None);
    };
    let mut observations = vec![first];
    if let Some(second) = slot(roots, generation, id, SECOND, None)? {
        if second["operation_id"] == observations[0]["operation_id"]
            || second["attempt_id"] == observations[0]["attempt_id"]
        {
            return Err(invalid(
                "the two observations do not have distinct operations and Attempts",
            ));
        }
        observations.push(second);
    }
    let candidate = &observations[0]["candidate_commit"];
    let request = json!({"protocol":"keelume/1","schema_version":2,"candidate_commit":candidate,"signal_id":id});
    let recurring = observations.len() == 2;
    roots.revalidate()?;
    Ok(Some(
        json!({"kind":"workset_boundary_recurrence","generation_id":generation,"signal_id":id,
        "candidate_commit":candidate,"status":if recurring {"recurring"} else {"first_observation"},
        "work_path":format!(".keelume/materials/work/rework/{}.md",&id.as_str()[7..]),
        "observations":observations,"decision":"Decide how to recover the verified runner output before repeating the blocked operation.",
        "evidence_limits":["Each preparation ended at Git's workset check. The link and independently verified driver build are local observations. The original caller retains its complete request."],
        "next_requests":if recurring {json!({"prepare_work":request})} else {Value::Null}}),
    ))
}

pub(crate) fn observe_refusal(
    authority: &WorkspaceAuthority,
    generation: &GenerationId,
    operation: &Sha256Digest,
    action: &str,
    attempt: &str,
    input: &[u8],
    error: AppError,
) -> AppError {
    let Some(cause) = error.cause() else {
        return error;
    };
    if error.code() != "workspace_identity_mismatch"
        || cause.source_kind() != AppErrorSource::Git
        || cause.code() != "symlink_boundary"
        || !matches!(
            cause.stage(),
            Some("attempt_workset_policy_initial" | "attempt_workset_policy_final")
        )
        || !matches!(action, "checkpoint" | "submit")
    {
        return error;
    }
    let object = cause.object();
    let Some(relative) = object["path"].as_str().and_then(|p| {
        Path::new(p)
            .strip_prefix(authority.implementation_root())
            .ok()
    }) else {
        return error;
    };
    let result = (|| -> Result<Value, AppError> {
        let roots =
            PhysicalRoots::observe(authority.canonical_root(), authority.implementation_root())?;
        if roots.implementation_root_identity() != authority.implementation_root_identity()
            || roots.canonical_root_identity() != authority.canonical_root_identity()
            || roots.repository() != authority.repository()
        {
            return Err(invalid("workspace changed after the Git refusal"));
        }
        let producer = producer(roots.implementation_root(), relative)?;
        let candidate = &json!(authority.binding().head)["commit"];
        let workspace = digest(&json!([
            roots.implementation_root_identity(),
            roots.implementation_git_dir_identity(),
            roots.repository()
        ]))?;
        let id = digest(&json!([DOMAIN, generation, workspace, candidate, producer]))?;
        let record = json!({"kind":"workset_boundary_refusal","generation_id":generation,"signal_id":id,"candidate_commit":candidate,
            "workspace":workspace,"producer":producer,"operation_id":operation,"attempt_id":attempt,"route":format!("attempt {action}-prepare"),
            "request_digest":digest(&keelume_model::canonical::parse_json_strict(input)?)?,"diagnostic_digest":digest(&json!(&error))?,
            "source":cause.source_kind().as_str(),"code":cause.code(),"stage":cause.stage()});
        let envelope = json!({"observation":record,"digest":digest(&record)?});
        roots.revalidate()?;
        let first = slot(&roots, generation, &id, FIRST, Some(&envelope))?
            .ok_or_else(|| invalid("missing first observation"))?;
        let mut originals = vec![first];
        if originals[0]["attempt_id"] != record["attempt_id"]
            && originals[0]["operation_id"] != record["operation_id"]
        {
            originals.push(
                slot(&roots, generation, &id, SECOND, Some(&envelope))?
                    .ok_or_else(|| invalid("missing second observation"))?,
            );
        } else if let Some(second) = slot(&roots, generation, &id, SECOND, None)? {
            originals.push(second);
        }
        if originals.iter().any(|old| {
            old["operation_id"] == record["operation_id"]
                && old["request_digest"] != record["request_digest"]
        }) {
            return Err(invalid(
                "an observed operation ID already describes a different request",
            ));
        }
        read(&roots, generation, &id)?.ok_or_else(|| invalid("missing recorded refusal"))
    })();
    error.with_rework(result.unwrap_or_else(|failure| {
        json!({"status":"unknown","reason":failure.code(),
        "limit":"No common verified runner producer was established for this refusal."})
    }))
}
