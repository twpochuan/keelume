//! Historical installed method, material and runtime binding readers.

use std::{
    ffi::CString,
    fs::{File, Metadata},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use keelume_git::{DurableRootBinding, PhysicalRoots};
use keelume_model::{materials::HookModeV1, workspace::FileIdentity};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    OpenRequest,
    error::{AppError, AppErrorSource, WriteObservation},
    host_config::HostV1,
};

const INSTALL_VERSION: &str = env!("CARGO_PKG_VERSION");
const PRODUCT: &str = "keelume";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct IdentityV1 {
    device: u64,
    inode: u64,
}

impl From<FileIdentity> for IdentityV1 {
    fn from(value: FileIdentity) -> Self {
        Self {
            device: value.device,
            inode: value.inode,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct RootBindingV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    durable: Option<DurableRootBinding>,
    canonical_root: PathBuf,
    canonical_root_identity: IdentityV1,
    implementation_root: PathBuf,
    implementation_root_identity: IdentityV1,
    canonical_git_dir: PathBuf,
    canonical_git_dir_identity: IdentityV1,
    implementation_git_dir: PathBuf,
    implementation_git_dir_identity: IdentityV1,
    common_dir: PathBuf,
    common_dir_identity: IdentityV1,
}

impl RootBindingV1 {
    fn observe(roots: &OpenRequest) -> Result<(Self, PhysicalRoots), AppError> {
        // Preserve the original path checks before Git resolves physical facts.
        open_directory_absolute(&roots.canonical_root, false)?;
        open_directory_absolute(&roots.implementation_root, false)?;
        let facts = PhysicalRoots::observe(&roots.canonical_root, &roots.implementation_root)?;
        let binding = Self {
            durable: facts.durable_binding()?,
            canonical_root: facts.canonical_root().to_owned(),
            canonical_root_identity: facts.canonical_root_identity().into(),
            implementation_root: facts.implementation_root().to_owned(),
            implementation_root_identity: facts.implementation_root_identity().into(),
            canonical_git_dir: facts.canonical_git_dir().to_owned(),
            canonical_git_dir_identity: facts.canonical_git_dir_identity().into(),
            implementation_git_dir: facts.implementation_git_dir().to_owned(),
            implementation_git_dir_identity: facts.implementation_git_dir_identity().into(),
            common_dir: facts.repository().common_dir.clone(),
            common_dir_identity: facts.repository().common_dir_identity.into(),
        };
        Ok((binding, facts))
    }

    fn roles(&self) -> [(&Path, IdentityV1); 5] {
        [
            (&self.canonical_root, self.canonical_root_identity),
            (&self.implementation_root, self.implementation_root_identity),
            (&self.canonical_git_dir, self.canonical_git_dir_identity),
            (
                &self.implementation_git_dir,
                self.implementation_git_dir_identity,
            ),
            (&self.common_dir, self.common_dir_identity),
        ]
    }

    fn matches_observation(&self, current: &Self) -> bool {
        let roles = self.roles().into_iter().zip(current.roles());
        match &self.durable {
            Some(pin) => {
                current.durable.as_ref() == Some(pin)
                    && roles
                        .into_iter()
                        .all(|((a, i), (b, j))| a == b && i.inode == j.inode)
            }
            None => roles.into_iter().all(|(a, b)| a == b),
        }
    }

    pub(crate) fn legacy_mount_for(&self, current: &Self) -> Result<u64, AppError> {
        let old = self.canonical_root_identity.device;
        let new = current.canonical_root_identity.device;
        let pin = current
            .durable
            .as_ref()
            .ok_or_else(|| conflict("a qualified current volume is required"))?;
        let pinned = [
            &pin.canonical_root,
            &pin.implementation_root,
            &pin.canonical_git_dir,
            &pin.implementation_git_dir,
            &pin.common_dir,
        ];
        if self.durable.is_some()
            || !self
                .roles()
                .into_iter()
                .zip(current.roles())
                .zip(pinned)
                .all(|(((a, i), (b, j)), role)| {
                    a == b
                        && i.inode == j.inode
                        && i.device == old
                        && j.device == new
                        && b == role.path
                        && j.inode == role.inode
                        && role.volume_uuid == pin.canonical_root.volume_uuid
                })
        {
            return Err(conflict(
                "legacy recovery needs matching paths/inodes for all five roles on one qualified local APFS volume",
            ));
        }
        Ok(old)
    }

    fn same_canonical(&self, other: &Self) -> bool {
        match (&self.durable, &other.durable) {
            (Some(a), Some(b)) => {
                a.canonical_root == b.canonical_root
                    && a.canonical_git_dir == b.canonical_git_dir
                    && a.common_dir == b.common_dir
            }
            _ => {
                self.canonical_root == other.canonical_root
                    && self.canonical_root_identity == other.canonical_root_identity
                    && self.canonical_git_dir == other.canonical_git_dir
                    && self.canonical_git_dir_identity == other.canonical_git_dir_identity
                    && self.common_dir == other.common_dir
                    && self.common_dir_identity == other.common_dir_identity
            }
        }
    }

    fn roots(&self) -> OpenRequest {
        OpenRequest {
            canonical_root: self.canonical_root.clone(),
            implementation_root: self.implementation_root.clone(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct OwnedAssetV1 {
    relative_path: PathBuf,
    bytes: u64,
    digest: String,
    mode: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct OwnedResourceV1 {
    skill_relative_path: PathBuf,
    asset: OwnedAssetV1,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct OwnedHookV1 {
    event: String,
    entry: Value,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum InstallationStateV1 {
    Installing,
    Enrolling,
    Installed,
    Uninstalling,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ConfigurationPublicationV1 {
    before_digest: Option<String>,
    after_digest: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct InstallMarkerV1 {
    schema_version: u64,
    product: String,
    version: String,
    host: HostV1,
    state: InstallationStateV1,
    configuration_publication: Option<ConfigurationPublicationV1>,
    install_base: PathBuf,
    roots: RootBindingV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enrollments: Option<Vec<ProjectEnrollment>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_enrollment: Option<ProjectEnrollment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    membership_version: Option<u64>,
    binary: OwnedAssetV1,
    resources: Vec<OwnedResourceV1>,
    hooks_file: PathBuf,
    hooks: Vec<OwnedHookV1>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProjectEnrollment {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    admitted_version: Option<u64>,
    roots: RootBindingV1,
    project_id: String,
    generation_id: String,
}

impl ProjectEnrollment {
    fn observe(roots: &OpenRequest) -> Result<(Self, PhysicalRoots), AppError> {
        let (binding, physical) = RootBindingV1::observe(roots)?;
        let (store, view) =
            crate::read_view::acquisition::open_current_source(&binding.canonical_root)?;
        view.require_settled()?;
        let enrollment = Self {
            admitted_version: None,
            roots: binding,
            project_id: view
                .initialized()?
                .bootstrap
                .project()
                .id
                .as_str()
                .to_owned(),
            generation_id: store.generation_id().as_str().to_owned(),
        };
        view.check(&store)?;
        physical.revalidate()?;
        Ok((enrollment, physical))
    }

    fn same_project(&self, other: &Self) -> bool {
        self.roots.matches_observation(&other.roots)
            && self.project_id == other.project_id
            && self.generation_id == other.generation_id
    }

    pub(crate) fn durable_roots(&self) -> Option<&DurableRootBinding> {
        self.roots.durable.as_ref()
    }

    pub(crate) fn boundary(&self) -> (&Path, FileIdentity, &Path, FileIdentity) {
        let canonical = self.roots.canonical_root_identity;
        let implementation = self.roots.implementation_root_identity;
        (
            &self.roots.canonical_root,
            FileIdentity {
                device: canonical.device,
                inode: canonical.inode,
            },
            &self.roots.implementation_root,
            FileIdentity {
                device: implementation.device,
                inode: implementation.inode,
            },
        )
    }
}

impl InstallMarkerV1 {
    fn assets(&self) -> impl Iterator<Item = &OwnedAssetV1> {
        std::iter::once(&self.binary).chain(self.resources.iter().map(|resource| &resource.asset))
    }

    fn selected_enrollment(
        &self,
        canonical: Option<&Path>,
        implementation: Option<&Path>,
        project: Option<(&str, &str)>,
        canonical_material_read: bool,
    ) -> Result<Option<&ProjectEnrollment>, AppError> {
        let Some(entries) = &self.enrollments else {
            return Ok(None);
        };
        let mut candidates = entries.iter().filter(|entry| {
            canonical.is_none_or(|path| path == entry.roots.canonical_root)
                && implementation.is_none_or(|path| path == entry.roots.implementation_root)
                && project.is_none_or(|(id, generation)| {
                    id == entry.project_id && generation == entry.generation_id
                })
        });
        let selected = candidates
            .next()
            .ok_or_else(|| conflict("the selected project is not enrolled"))?;
        // Legacy content readers bind the canonical text. Linked worktrees can
        // verify that same object without identifying multiple content owners.
        // Keep the original admission order and qualify the chosen entry live.
        for other in candidates {
            if !canonical_material_read
                || canonical.is_none()
                || implementation.is_some()
                || selected.project_id != other.project_id
                || selected.generation_id != other.generation_id
                || !selected.roots.same_canonical(&other.roots)
            {
                return Err(conflict("select the enrolled project for this operation"));
            }
        }
        Ok(Some(selected))
    }

    fn binary_path(&self) -> PathBuf {
        self.install_base.join(&self.binary.relative_path)
    }
}

struct ExecutableSource {
    path: PathBuf,
    contents: ObservedFile,
}

impl ExecutableSource {
    fn read(path: PathBuf) -> Result<Self, AppError> {
        let (parent, leaf) = split_absolute(&path)?;
        let directory = open_directory_absolute(&parent, false)?;
        require_owned_directory(&directory)?;
        let observed = read_regular_at(&directory, &leaf)?
            .ok_or_else(|| conflict("installation executable is missing"))?;
        if observed.mode & 0o111 == 0 {
            return Err(conflict("installation source is not executable"));
        }
        Ok(Self {
            path,
            contents: observed,
        })
    }
}

fn binary_relative_path() -> PathBuf {
    Path::new(PRODUCT).join(INSTALL_VERSION).join("bin/keelume")
}

fn marker_relative_path() -> PathBuf {
    // The namespace owns one marker. Executable paths carry the package version.
    Path::new(PRODUCT).join("install-v1.json")
}

fn require_asset(observed: &ObservedFile, asset: &OwnedAssetV1) -> Result<(), AppError> {
    if observed.bytes.len() as u64 != asset.bytes
        || digest(&observed.bytes) != asset.digest
        || observed.mode != asset.mode
    {
        return Err(conflict("owned file bytes, digest, or mode changed"));
    }
    Ok(())
}

fn require_complete_assets(
    root: &InstallationRoot,
    marker: &InstallMarkerV1,
) -> Result<(), AppError> {
    for asset in marker.assets() {
        let observed = root
            .read(&asset.relative_path)?
            .ok_or_else(|| conflict("owned file is missing"))?;
        require_asset(&observed, asset)?;
    }
    Ok(())
}

fn hook_templates(
    marker: &InstallMarkerV1,
    mode: HookModeV1,
    explicit_governed: bool,
) -> Result<Vec<OwnedHookV1>, AppError> {
    let mut hooks = Vec::new();
    for (event, action, matcher) in [
        (
            "SessionStart",
            "session-start",
            Some("startup|resume|clear|compact"),
        ),
        ("SubagentStart", "subagent-start", None),
        ("PostToolUse", "post-tool-use", Some("Read|Write")),
        (
            "PreToolUse",
            "pre-tool-use",
            Some(match marker.host {
                HostV1::Codex => "apply_patch|Edit|Write",
                HostV1::Claude => "Write|Edit",
            }),
        ),
    ] {
        if event == "PostToolUse" && marker.host != HostV1::Claude {
            continue;
        }
        hooks.push(hook_template(
            marker,
            event,
            action,
            matcher,
            mode,
            explicit_governed,
        )?);
    }
    Ok(hooks)
}

fn hook_template(
    marker: &InstallMarkerV1,
    event: &str,
    action: &str,
    matcher: Option<&str>,
    mode: HookModeV1,
    explicit_governed: bool,
) -> Result<OwnedHookV1, AppError> {
    let mut command = format!(
        "{} --project-root {} --implementation-root {} hook {} --host {}",
        shell_quote(path_text(&marker.binary_path())?),
        shell_quote(path_text(&marker.roots.canonical_root)?),
        shell_quote(path_text(&marker.roots.implementation_root)?),
        action,
        marker.host.as_str(),
    );
    if event == "PreToolUse" && (mode != HookModeV1::Governed || explicit_governed) {
        command.push_str(" --mode ");
        command.push_str(mode.as_str());
    }
    command.push_str(" --request -");
    if marker.host == HostV1::Claude && event == "PreToolUse" {
        command = if marker.schema_version == 1 {
            claude_pre_tool_launcher(marker, &command)?
        } else {
            // An unavailable child cannot prove an outside target using just
            // the original install roots when additional projects are enrolled.
            let script = format!(
                "{command}; s=$?; case $s in 0|2) exit \"$s\";; *) echo 'keelume_hook_unavailable: recover the installed enrollment scope check' >&2; exit 2;; esac"
            );
            format!("/bin/sh -c {}", shell_quote(&script))
        };
    }
    let mut command_entry = json!({"type":"command","command":command,"timeout":10});
    if marker.host == HostV1::Codex {
        command_entry["statusMessage"] = json!(match event {
            "SessionStart" => "Restore Keelume commitment context",
            "SubagentStart" => "Provide Keelume source context",
            _ => "Check Keelume write scope",
        });
        if event != "PreToolUse" {
            command_entry["additionalContextLimit"] = json!(2500);
        }
    }
    let mut entry = Map::new();
    if let Some(matcher) = matcher {
        entry.insert("matcher".to_owned(), json!(matcher));
    }
    let commands = if event == "PostToolUse" && marker.schema_version == 1 {
        let drafts = marker
            .roots
            .canonical_root
            .join(".keelume/materials/drafts");
        let drafts = path_text(&drafts)?;
        if drafts.contains(|ch: char| {
            matches!(
                ch,
                '*' | '?' | '[' | ']' | '(' | ')' | '{' | '}' | '!' | '\\'
            )
        }) {
            // The PostToolUse consumer also has a cheap lexical cost filter.
            // Do not guess escaping for host permission-pattern syntax.
            vec![command_entry]
        } else {
            ["Read", "Write"]
                .into_iter()
                .map(|tool| {
                    let mut filtered = command_entry.clone();
                    filtered["if"] = json!(format!("{tool}(/{drafts}/**)"));
                    filtered
                })
                .collect()
        }
    } else {
        vec![command_entry]
    };
    entry.insert("hooks".to_owned(), json!(commands));
    Ok(OwnedHookV1 {
        event: event.to_owned(),
        entry: Value::Object(entry),
    })
}

/// This fallback proves only external effects after launcher failure. It
/// never grants a materials exception or emits a native permission allow.
fn claude_pre_tool_launcher(marker: &InstallMarkerV1, command: &str) -> Result<String, AppError> {
    let (realpath, stat_command, kind_expression) = if cfg!(target_os = "macos") {
        (
            "/bin/realpath",
            "/usr/bin/stat -L -f '%d %i %l %p' -- \"$1\" 2>/dev/null",
            "0$4",
        )
    } else if cfg!(target_os = "linux") {
        (
            "/usr/bin/realpath",
            "/usr/bin/stat -L -c '%d %i %h %f' -- \"$1\" 2>/dev/null",
            "0x$4",
        )
    } else {
        return Err(conflict(
            "the native launcher has no supported metadata format on this platform",
        ));
    };
    let canonical = marker.roots.canonical_root_identity;
    let implementation = marker.roots.implementation_root_identity;
    let mut script = format!(
        "b={} c={} m={} ci={}:{} mi={}:{}\n",
        shell_quote(path_text(&marker.binary_path())?),
        shell_quote(path_text(&marker.roots.canonical_root)?),
        shell_quote(path_text(&marker.roots.implementation_root)?),
        canonical.device,
        canonical.inode,
        implementation.device,
        implementation.inode,
    );
    // The OS JSON parser exposes every scalar path before object construction,
    // so this finite envelope decoder can reject duplicate keys as well as
    // unknown/nested input. Ordinary object decoding alone loses duplicates.
    // An absent helper remains an explicit fault limitation, not an allow policy.
    script.push_str(r#"s=unavailable
d='child unavailable'
n() { printf '%s\n' "keelume_hook_unavailable: Keelume could not complete its scope check ($d; status $s). This target is not proven external. Use a healthy copy of the same installed artifact for ownership-checked uninstall and recovery: $b" >&2; exit 2; }
# Shell variables discard NUL. Keep such invalid JSON invalid for both paths.
i=$(/usr/bin/tr '\000' '\001') || n
o=$(printf '%s' "$i" | "#);
    script.push_str(command);
    script.push_str(
        r#")
s=$?
case $s in 0|2) printf '%s' "$o"; exit "$s";; esac
d='OS JSON helper unavailable'
[ -x /usr/bin/jq ] || n
d='unsupported or ambiguous local Write/Edit envelope'
f=$(printf '%s' "$i" | /usr/bin/jq --stream -ner '
    def reject: error("unproven local Write/Edit envelope");
    [inputs] as $events
    | [$events[] | select(length == 2)] as $fields
    | [$events[] | select(length == 1)] as $ends
    | ($ends[:-1] | map(.[0])) as $inner
    | if ($ends | length) < 2 or ($ends | length) > 3
        or ($inner | all(length == 2 and (.[0] == "tool_input" or .[0] == "effort")) | not)
        or ([$inner[] | select(.[0] == "tool_input")] | length) != 1
        or ([$inner[] | select(.[0] == "effort")] | length) > 1
        or ($ends[-1][0] | length) != 1
        or $events[-1] != $ends[-1]
        or ([$fields[][0]] | unique | length) != ($fields | length)
      then reject else . end
    | if all($fields[];
        (.[0] | length) == 1
          and (.[0][0] as $key | ["hook_event_name", "tool_name", "cwd",
            "session_id", "transcript_path", "permission_mode", "tool_use_id",
            "agent_id", "agent_type", "prompt_id"] | index($key)) != null
          and (.[1] | type) == "string"
        or (.[0] | length) == 2 and .[0] == ["effort", "level"]
          and (.[1] | type) == "string"
        or (.[0] | length) == 2 and .[0][0] == "tool_input"
          and (.[0][1] as $key | ["file_path", "content", "old_string",
            "new_string", "replace_all", "_host"] | index($key)) != null
          and (if .[0][1] == "replace_all" then (.[1] | type) == "boolean"
            else (.[1] | type) == "string" end))
      then . else reject end
    | reduce $fields[] as $field ({}; setpath($field[0]; $field[1]))
    | if .hook_event_name != "PreToolUse"
        or (.cwd | type) != "string" or (.cwd | startswith("/") | not)
        or (.tool_input.file_path | type) != "string"
        or (.tool_input.file_path | startswith("/") | not)
        or (.tool_input.file_path | test("[\u0000-\u001f\u007f]"))
        or (.tool_input | has("_host") and (._host | test("^\\s*$") | not))
      then reject else . end
    | if .tool_name == "Write" then
        if (.tool_input.content | type) == "string"
          and ((.tool_input | keys) - ["file_path", "content", "_host"] | length) == 0
        then . else reject end
      elif .tool_name == "Edit" then
        if (.tool_input.old_string | type) == "string"
          and (.tool_input.new_string | type) == "string"
          and ((.tool_input | keys) - ["file_path", "old_string", "new_string",
            "replace_all", "_host"] | length) == 0
        then . else reject end
      else reject end
    | .tool_input.file_path
' 2>/dev/null) || n
d='unresolved physical target or managed boundary'
case $f in ''|*//*) n;; esac
case /$f/ in */../*|*/./*) n;; esac
t=$f
suffix=
until [ -e "$t" ] || [ -L "$t" ]; do
    suffix=/${t##*/}$suffix
    t=${t%/*}; t=${t:-/}
done
r=$("#,
    );
    script.push_str(realpath);
    script.push_str(
        r#" "$t" 2>/dev/null) || n
prospective=$r$suffix
facts() { "#,
    );
    script.push_str(stat_command);
    script.push_str(
        r#"; }
v=$(facts "$r") || n
set -- $v
[ "$#" -eq 4 ] || n
ti=$1:$2
boundaries="$ci $mi"
for x in "$c" "$m"; do
    u=$x
    tail=
    until [ -e "$u" ] || [ -L "$u" ]; do
        tail=/${u##*/}$tail
        u=${u%/*}; u=${u:-/}
    done
    q=$("#,
    );
    script.push_str(realpath);
    script.push_str(
        r#" "$u" 2>/dev/null) || n
    v=$(facts "$q") || n
    set -- $v
    [ "$#" -eq 4 ] || n
"#,
    );
    script.push_str(&format!("    kind=$(({kind_expression} & 0170000))\n"));
    script.push_str(
        r#"    [ "$kind" = 16384 ] || n
    if [ -z "$tail" ]; then
        boundaries="$boundaries $1:$2"
    else
        # Different spellings under the same missing branch do not prove
        # separation on a case-insensitive volume. Preserve that unknown.
        [ "$ti" != "$1:$2" ] || n
    fi
    q=$q$tail
    case $prospective/ in "$q"/*) n;; esac
done
p=$r
leaf=1
while :; do
    v=$(facts "$p") || n
    set -- $v
    [ "$#" -eq 4 ] || n
    for boundary in $boundaries; do [ "$1:$2" != "$boundary" ] || n; done
"#,
    );
    if marker.roots.durable.is_some() {
        // Without the binary no UUID proof is available. Only an inode
        // collision remains uncertain after a mount-number change.
        script.push_str("    [ \"$2\" != \"${ci#*:}\" ] && [ \"$2\" != \"${mi#*:}\" ] || n\n");
    }
    script.push_str(
        r#"    if [ "$leaf" = 1 ]; then
"#,
    );
    script.push_str(&format!("        kind=$(({kind_expression} & 0170000))\n"));
    script.push_str(
        r#"        if [ "$t" = "$f" ]; then
            [ "$3" = 1 ] && [ "$kind" = 32768 ] || n
        else
            [ "$kind" = 16384 ] || n
        fi
        leaf=0
    fi
    [ "$p" = / ] && break
    p=${p%/*}; p=${p:-/}
done
exit 0"#,
    );
    Ok(format!("/bin/sh -c {}", shell_quote(&script)))
}

fn pre_tool_use_template(
    marker: &InstallMarkerV1,
    mode: HookModeV1,
    explicit_governed: bool,
) -> Result<Value, AppError> {
    Ok(hook_template(
        marker,
        "PreToolUse",
        "pre-tool-use",
        Some(match marker.host {
            HostV1::Codex => "apply_patch|Edit|Write",
            HostV1::Claude => "Write|Edit",
        }),
        mode,
        explicit_governed,
    )?
    .entry)
}

struct HookObservation {
    entries: Vec<OwnedHookV1>,
    pre_tool_use: Value,
    mode: HookModeV1,
}

fn hooks_document(observed: Option<&ObservedFile>) -> Result<Value, AppError> {
    let value = match observed {
        Some(file) => keelume_model::canonical::parse_json_strict(&file.bytes)?,
        None => json!({"hooks":{}}),
    };
    let object = value
        .as_object()
        .ok_or_else(|| conflict("host settings must be a JSON object"))?;
    if object.get("hooks").is_some_and(|hooks| !hooks.is_object()) {
        return Err(conflict("host hooks must be an object"));
    }
    Ok(value)
}

fn hook_events(document: &Value) -> Result<Option<&Map<String, Value>>, AppError> {
    match document.get("hooks") {
        Some(value) => value
            .as_object()
            .map(Some)
            .ok_or_else(|| conflict("host hooks must be an object")),
        None => Ok(None),
    }
}

fn command_is_owned(entry: &Value, marker: &InstallMarkerV1) -> Result<bool, AppError> {
    entry_has_binary_command(entry, &marker.binary_path())
}

fn entry_has_binary_command(entry: &Value, binary: &Path) -> Result<bool, AppError> {
    let binary = path_text(binary)?;
    let quoted = shell_quote(binary);
    let nested = shell_quote(&quoted);
    let nested = &nested[1..nested.len() - 1];
    Ok(entry
        .get("hooks")
        .and_then(Value::as_array)
        .is_some_and(|hooks| {
            hooks.iter().any(|hook| {
                hook.get("command")
                    .and_then(Value::as_str)
                    .is_some_and(|command| {
                        command.contains(binary)
                            || command.contains(&quoted)
                            || command.contains(nested)
                    })
            })
        }))
}

fn require_owned_hooks(
    document: &Value,
    marker: &InstallMarkerV1,
) -> Result<HookObservation, AppError> {
    let expected = hook_templates(marker, HookModeV1::Governed, false)?;
    if marker.hooks != expected {
        return Err(conflict(
            "marker does not contain the complete current owned hook templates",
        ));
    }
    let events = hook_events(document)?.ok_or_else(|| conflict("host hooks are missing"))?;
    let mut actual = Vec::new();
    for (event, entries) in events {
        let entries = entries
            .as_array()
            .ok_or_else(|| conflict("host hook event must be an array"))?;
        for entry in entries {
            if command_is_owned(entry, marker)? {
                actual.push(OwnedHookV1 {
                    event: event.clone(),
                    entry: entry.clone(),
                });
            }
        }
    }
    if actual.len() != expected.len() {
        return Err(conflict(
            "owned hook set is missing, duplicated, or contains an extra command",
        ));
    }
    let mut mode = None;
    let mut pre_tool_use = None;
    for owned in &expected {
        let matches = actual
            .iter()
            .filter(|entry| entry.event == owned.event)
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return Err(conflict("owned event must have one complete entry"));
        }
        let entry = &matches[0].entry;
        if owned.event != "PreToolUse" {
            if entry != &owned.entry {
                return Err(conflict("owned hook entry was modified"));
            }
            continue;
        }
        if entry == &owned.entry {
            mode = Some(HookModeV1::Governed);
        }
        for candidate in [HookModeV1::MaterialsTextV1, HookModeV1::DenyMaterials] {
            if entry == &pre_tool_use_template(marker, candidate, false)? {
                mode = Some(candidate);
            }
        }
        if entry == &pre_tool_use_template(marker, HookModeV1::Governed, true)? {
            mode = Some(HookModeV1::Governed);
        }
        pre_tool_use = Some(entry.clone());
    }
    Ok(HookObservation {
        entries: actual,
        pre_tool_use: pre_tool_use.ok_or_else(|| conflict("owned PreToolUse is missing"))?,
        mode: mode.ok_or_else(|| {
            conflict("owned PreToolUse differs from every supported mode template")
        })?,
    })
}

fn decode_marker(bytes: &[u8]) -> Result<InstallMarkerV1, AppError> {
    let value = keelume_model::canonical::parse_json_strict(bytes)?;
    let marker: InstallMarkerV1 =
        serde_json::from_value(value).map_err(|error| conflict(error.to_string()))?;
    if !matches!(
        (marker.schema_version, &marker.enrollments),
        (1, None) | (2, Some(_))
    ) || marker.product != PRODUCT
        || marker.version != INSTALL_VERSION
    {
        return Err(conflict(
            "unsupported installation marker schema, product, or version",
        ));
    }
    if let Some(entries) = &marker.enrollments {
        for entry in entries {
            keelume_model::ProjectId::new(entry.project_id.clone())?;
            keelume_model::GenerationId::new(entry.generation_id.clone())?;
        }
    }
    if (marker.state == InstallationStateV1::Enrolling) != marker.pending_enrollment.is_some()
        || marker.pending_enrollment.as_ref().is_some_and(|requested| {
            !marker
                .enrollments
                .as_ref()
                .is_some_and(|active| active.contains(requested))
        })
    {
        return Err(conflict(
            "incomplete enrollment does not name its original selected project",
        ));
    }
    if (marker.state == InstallationStateV1::Installed)
        != marker.configuration_publication.is_none()
    {
        return Err(conflict(
            "installation state and pending publication disagree",
        ));
    }
    for asset in marker.assets() {
        validate_relative(&asset.relative_path)?;
    }
    validate_relative(&marker.hooks_file)?;
    Ok(marker)
}

fn installed_layout_base(executable: &Path) -> Option<&Path> {
    let bin = executable.parent()?;
    let version = bin.parent()?;
    let namespace = version.parent()?;
    if bin.file_name() == Some(std::ffi::OsStr::new("bin"))
        && namespace.file_name() == Some(std::ffi::OsStr::new(PRODUCT))
    {
        namespace.parent()
    } else {
        None
    }
}

fn installed_marker_for_executable(
    executable: &ExecutableSource,
    expected_host: Option<HostV1>,
) -> Result<(InstallationRoot, InstallMarkerV1), AppError> {
    let (root, marker) = installed_marker_for_path(&executable.path, expected_host)?;
    require_asset(&executable.contents, &marker.binary)?;
    Ok((root, marker))
}

fn installed_marker_for_path(
    executable: &Path,
    expected_host: Option<HostV1>,
) -> Result<(InstallationRoot, InstallMarkerV1), AppError> {
    let install_base = installed_layout_base(executable)
        .ok_or_else(|| conflict("executable is outside the fixed installation layout"))?;
    if executable != install_base.join(binary_relative_path()) {
        return Err(conflict(
            "installed executable version or basename differs from this product",
        ));
    }
    let root = InstallationRoot::open(install_base, false)?
        .ok_or_else(|| conflict("installation base is missing"))?;
    let observed = root
        .read(&marker_relative_path())?
        .ok_or_else(|| conflict("the unique executable-bound marker is missing"))?;
    let marker = decode_marker(&observed.bytes)?;
    if expected_host.is_some_and(|host| host != marker.host)
        || marker.install_base != install_base
        || marker.binary.relative_path != binary_relative_path()
        || marker.binary_path() != executable
    {
        return Err(conflict(
            "marker does not own this executable, host, or layout",
        ));
    }
    let hooks_file = match marker.host {
        HostV1::Codex => "hooks.json",
        HostV1::Claude => "settings.json",
    };
    if marker.hooks_file != Path::new(hooks_file) {
        return Err(conflict("marker names a nonstandard host settings path"));
    }
    Ok((root, marker))
}

pub(crate) fn read_binding_original(
    canonical: &Path,
    leaf: &str,
) -> Result<Option<Vec<u8>>, AppError> {
    let Some(root) = InstallationRoot::open(&canonical.join(".keelume"), false)? else {
        return Ok(None);
    };
    let observed = root.read(&Path::new(".runtime/codex").join(leaf))?;
    root.revalidate()?;
    Ok(observed.map(|o| o.bytes))
}

fn reopen_admin(physical: &PhysicalRoots) -> Result<InstallationRoot, AppError> {
    physical.revalidate()?;
    InstallationRoot::open(physical.canonical_git_dir(), false)?
        .ok_or_else(|| conflict("canonical Git administration directory disappeared"))
}

pub(crate) const REOPEN_RECORDS: &str = "keelume-runtime-recovery";

pub(crate) fn read_reopen_record(
    physical: &PhysicalRoots,
    relative: &Path,
) -> Result<Option<Vec<u8>>, AppError> {
    // Ordinary checkouts can share Git administration. Require private ownership
    // only when a recovery namespace is present. The normal v2 root check still
    // applies on the absent path, including when an old mount number differs.
    match std::fs::symlink_metadata(physical.canonical_git_dir().join(REOPEN_RECORDS)) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(installation_io(error)),
        Ok(_) => {}
    }
    let root = reopen_admin(physical)?;
    let observed = root.read(relative)?;
    root.revalidate()?;
    physical.revalidate()?;
    Ok(observed.map(|o| o.bytes))
}

pub(crate) fn publish_reopen_record(
    physical: &PhysicalRoots,
    relative: &Path,
    bytes: &[u8],
) -> Result<(), AppError> {
    reopen_admin(physical)?.publish(relative, bytes, None, 0o600, physical)
}

pub(crate) fn sync_reopen_record(
    physical: &PhysicalRoots,
    relative: &Path,
) -> Result<(), AppError> {
    let root = reopen_admin(physical)?;
    let (parent, _) = root.parent(relative, false)?;
    parent.sync_all().map_err(installation_io)?;
    root.revalidate()?;
    physical.revalidate().map_err(Into::into)
}

/// Hold the selected installation's ownership lock through a one-time runtime recovery.
pub(crate) fn with_recovery_member<T>(
    host: HostV1,
    executable: &Path,
    roots: &OpenRequest,
    use_member: impl FnOnce(
        &str,
        &ProjectEnrollment,
        &PhysicalRoots,
        Option<u64>,
    ) -> Result<T, AppError>,
) -> Result<T, AppError> {
    let executable = ExecutableSource::read(executable.to_owned())?;
    let (root, _) = installed_marker_for_executable(&executable, Some(host))?;
    let _lock = root.lock()?;
    let original = root
        .read(&marker_relative_path())?
        .ok_or_else(|| conflict("installation marker is missing"))?;
    let marker = decode_marker(&original.bytes)?;
    let (_, checked) = installed_marker_for_executable(&executable, Some(host))?;
    if marker != checked
        || marker.state != InstallationStateV1::Installed
        || marker.schema_version != 2
    {
        return Err(conflict(
            "a complete current multi-project installation is required",
        ));
    }
    require_complete_assets(&root, &marker)?;
    let hooks = require_owned_hooks(
        &hooks_document(root.read(&marker.hooks_file)?.as_ref())?,
        &marker,
    )?;
    if hooks.mode != HookModeV1::Governed {
        return Err(conflict(
            "the selected member needs its governed installation",
        ));
    }
    let (observed, physical) = RootBindingV1::observe(roots)?;
    let selected = marker
        .selected_enrollment(
            Some(&roots.canonical_root),
            Some(&roots.implementation_root),
            None,
            false,
        )?
        .ok_or_else(|| conflict("a current enrolled member is required"))?;
    // Only this explicit inspection/confirmation route may examine the five
    // roles of an untagged enrollment after its original mount disappeared.
    let legacy_device = selected.roots.legacy_mount_for(&observed).ok();
    if !selected.roots.matches_observation(&observed) && legacy_device.is_none() {
        return Err(conflict(
            "the enrolled member differs from the live physical Git roots",
        ));
    }
    root.revalidate()?;
    physical.revalidate()?;
    use_member(&digest(&original.bytes), selected, &physical, legacy_device)
}

impl ProjectEnrollment {
    pub(crate) fn matches_generation(&self, project: &str, generation: &str) -> bool {
        self.project_id == project && self.generation_id == generation
    }
}

/// Complete owned-entry observations for PreToolUse physical classification.
/// This type cannot promote to a managed context until the current executable's
/// complete bytes have been checked. Its mode is only an invoked-entry assertion.
#[derive(Clone)]
pub(crate) struct InstalledEntryObservation {
    executable: PathBuf,
    roots: OpenRequest,
    marker: InstallMarkerV1,
    selected: Option<ProjectEnrollment>,
    pre_tool_use: Value,
    mode: HookModeV1,
}

impl InstalledEntryObservation {
    pub(crate) fn acquire(host: HostV1) -> Result<Self, AppError> {
        let executable = std::env::current_exe().map_err(installation_io)?;
        Self::observe_executable(&executable, host)
    }

    fn observe_executable(executable: &Path, host: HostV1) -> Result<Self, AppError> {
        let (parent, leaf) = split_absolute(executable)?;
        let directory = open_directory_absolute(&parent, false)?;
        require_owned_directory(&directory)?;
        let (_, stamp) = open_regular_at(&directory, &leaf)?
            .ok_or_else(|| conflict("installation executable is missing"))?;
        if stamp.mode & 0o111 == 0 {
            return Err(conflict("installation source is not executable"));
        }
        let (root, marker) = installed_marker_for_path(executable, Some(host))?;
        Self::read_owned_entry(executable, root, marker)
    }

    fn read_owned_entry(
        executable: &Path,
        root: InstallationRoot,
        marker: InstallMarkerV1,
    ) -> Result<Self, AppError> {
        if marker.state != InstallationStateV1::Installed {
            return Err(conflict("runtime installation is incomplete"));
        }
        let configuration = root.read(&marker.hooks_file)?;
        if configuration.is_none() {
            return Err(conflict("runtime host settings are missing"));
        }
        let hooks = require_owned_hooks(&hooks_document(configuration.as_ref())?, &marker)?;
        Ok(Self {
            executable: executable.to_owned(),
            roots: marker.roots.roots(),
            marker,
            selected: None,
            pre_tool_use: hooks.pre_tool_use,
            mode: hooks.mode,
        })
    }

    pub(crate) fn roots(&self) -> &OpenRequest {
        &self.roots
    }

    fn root_binding(&self) -> &RootBindingV1 {
        self.selected
            .as_ref()
            .map(|entry| &entry.roots)
            .unwrap_or(&self.marker.roots)
    }
    pub(crate) fn durable_roots(&self) -> Option<&DurableRootBinding> {
        self.root_binding().durable.as_ref()
    }

    pub(crate) fn root_identities(&self) -> (FileIdentity, FileIdentity) {
        let roots = self.root_binding();
        let canonical = roots.canonical_root_identity;
        let implementation = roots.implementation_root_identity;
        (
            FileIdentity {
                device: canonical.device,
                inode: canonical.inode,
            },
            FileIdentity {
                device: implementation.device,
                inode: implementation.inode,
            },
        )
    }

    pub(crate) fn enrollments(&self) -> Option<&[ProjectEnrollment]> {
        self.marker.enrollments.as_deref()
    }

    pub(crate) fn select_enrollment(
        &mut self,
        enrollment: &ProjectEnrollment,
    ) -> Result<(), AppError> {
        if !self
            .enrollments()
            .is_some_and(|entries| entries.contains(enrollment))
        {
            return Err(conflict("the selected enrollment is unavailable"));
        }
        self.roots = enrollment.roots.roots();
        self.selected = Some(enrollment.clone());
        Ok(())
    }

    fn host(&self) -> HostV1 {
        self.marker.host
    }

    pub(crate) fn mode(&self) -> HookModeV1 {
        self.mode
    }

    /// Supplement this acquisition's held marker/entry with its missing binary
    /// qualification. Final entry/Git revalidation remains required before effects.
    /// Re-reading marker/settings here would add a third acquisition to managed calls.
    pub(crate) fn qualify(self) -> Result<InstalledEntry, AppError> {
        let executable = std::env::current_exe().map_err(installation_io)?;
        self.qualify_executable(&executable)
    }

    fn qualify_executable(self, executable: &Path) -> Result<InstalledEntry, AppError> {
        if executable != self.executable {
            return Err(conflict(
                "runtime executable path changed during qualification",
            ));
        }
        let current = ExecutableSource::read(executable.to_owned())?;
        require_asset(&current.contents, &self.marker.binary)?;
        Ok(InstalledEntry { observation: self })
    }

    /// The Outside return boundary acquires a fresh complete binary/marker/entry
    /// and compares it to this observation. It never turns this value into authority.
    pub(crate) fn revalidate(&self) -> Result<(), AppError> {
        self.require_same_context(&InstalledEntry::acquire(self.host())?.observation)
    }

    pub(crate) fn require_same_context(&self, current: &Self) -> Result<(), AppError> {
        let mut expected_marker = self.marker.clone();
        if let Some(enrollment) = &self.selected {
            if !current
                .enrollments()
                .is_some_and(|entries| entries.contains(enrollment))
            {
                return Err(conflict(
                    "the selected enrollment was withdrawn or replaced",
                ));
            }
            expected_marker.membership_version = current.marker.membership_version;
            expected_marker
                .enrollments
                .clone_from(&current.marker.enrollments);
        }
        if current.executable != self.executable
            || current.marker != expected_marker
            || current.pre_tool_use != self.pre_tool_use
            || current.mode != self.mode
        {
            return Err(conflict(
                "installed runtime context was withdrawn or changed",
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    fn revalidate_fixture(&self, executable: &Path) -> Result<(), AppError> {
        self.require_same_context(
            &InstalledEntry::read_executable_context(executable, self.host())?.observation,
        )
    }
}

pub(crate) struct PackagedMethod {
    pub(crate) choice: keelume_model::AssessmentMethod,
    pub(crate) documents: Vec<Value>,
    pub(crate) host: HostV1,
    roots: OpenRequest,
    enrollments: Option<Vec<ProjectEnrollment>>,
}

impl PackagedMethod {
    /// A packaged original is account-scoped. A Project continuation can
    /// additionally name one current enrollment and will recheck it at use.
    pub(crate) fn project_target(
        &self,
        requested: Option<&OpenRequest>,
    ) -> Result<Option<OpenRequest>, AppError> {
        let Some(entries) = &self.enrollments else {
            return Ok(requested
                .is_none_or(|roots| roots == &self.roots)
                .then(|| self.roots.clone()));
        };
        let mut matches = entries
            .iter()
            .filter(|entry| requested.is_none_or(|roots| roots == &entry.roots.roots()));
        let Some(entry) = matches.next() else {
            return Ok(None);
        };
        if matches.next().is_some() {
            return Ok(None);
        }
        let roots = entry.roots.roots();
        if !entry.same_project(&ProjectEnrollment::observe(&roots)?.0) {
            return Err(conflict(
                "the selected method continuation's Project binding changed",
            ));
        }
        Ok(Some(roots))
    }
}

/// Reopen a historical installed method under the original installation lock.
/// The three caller-held pins identify its executable and both document originals.
pub(crate) fn read_packaged_method(
    executable: &Path,
    expected: Option<(&str, &str, &str)>,
) -> Result<PackagedMethod, AppError> {
    let (binary_pin, method_pin, operations_pin) = expected.ok_or_else(|| {
        AppError::cli("invalid_request", "reading a historical installed method requires the original executable and both document pins")
    })?;
    let base = installed_layout_base(executable).ok_or_else(|| {
        conflict("invoke the paired installed executable to select its packaged default")
    })?;
    if executable != base.join(binary_relative_path()) {
        return Err(conflict("unsupported installed executable path"));
    }
    let root = InstallationRoot::open(base, false)?
        .ok_or_else(|| conflict("selected installation is missing"))?;
    let _lock = root.lock()?;
    let bytes = root
        .read(&marker_relative_path())?
        .ok_or_else(|| conflict("selected package marker is missing"))?;
    let marker = decode_marker(&bytes.bytes)?;
    if marker.state != InstallationStateV1::Installed
        || marker.install_base != base
        || marker.binary.relative_path != binary_relative_path()
    {
        return Err(conflict(
            "the original installed package or its ownership is unavailable",
        ));
    }
    if marker.binary.digest != binary_pin {
        return Err(conflict("the selected package binary pin has changed"));
    }
    let actual = ExecutableSource::read(executable.to_owned())?;
    require_asset(&actual.contents, &marker.binary)?;
    let read_document = |name: &str, pin: &str| -> Result<(String, Value), AppError> {
        let relative = Path::new("skills/keelume").join(name);
        let mut rows = marker
            .resources
            .iter()
            .filter(|r| r.skill_relative_path == Path::new(name));
        let row = rows
            .next()
            .ok_or_else(|| conflict(format!("missing owned method resource {name}")))?;
        if rows.next().is_some()
            || row.asset.relative_path != relative
            || pin != row.asset.digest
        {
            return Err(conflict(format!(
                "selected method resource differs from its original: {name}"
            )));
        }
        let observed = root
            .read(&relative)?
            .ok_or_else(|| conflict(format!("missing method text {name}")))?;
        require_asset(&observed, &row.asset)?;
        let text = String::from_utf8(observed.bytes)
            .map_err(|_| conflict("installed method is not UTF-8"))?;
        Ok((
            row.asset.digest.clone(),
            json!({"path":base.join(relative),"bytes":row.asset.bytes,"digest":row.asset.digest,"text":text}),
        ))
    };
    let (method_digest, method) = read_document("MINIMAL_V1.md", method_pin)?;
    let (operations_digest, operations) = read_document("OPERATIONS.md", operations_pin)?;
    root.revalidate()?;
    Ok(PackagedMethod {
        host: marker.host,
        roots: marker.roots.roots(),
        enrollments: marker.enrollments,
        choice: keelume_model::AssessmentMethod::Installed {
            executable: executable.to_owned(),
            binary_digest: marker.binary.digest,
            method_digest,
            operations_digest,
        },
        documents: vec![method, operations],
    })
}

/// Binary-qualified installed ownership; Git qualification is a separate
/// promotion. Non-PreToolUse consumers continue to acquire this complete type.
pub(crate) struct InstalledEntry {
    observation: InstalledEntryObservation,
}

impl InstalledEntry {
    pub(crate) fn acquire(host: HostV1) -> Result<Self, AppError> {
        let executable = std::env::current_exe().map_err(installation_io)?;
        Self::read_executable_context(&executable, host)
    }

    fn read_executable_context(executable: &Path, host: HostV1) -> Result<Self, AppError> {
        Self::read_selected_executable(executable, Some(host))
    }

    fn read_selected_executable(
        executable: &Path,
        expected_host: Option<HostV1>,
    ) -> Result<Self, AppError> {
        let executable = ExecutableSource::read(executable.to_owned())?;
        let (root, marker) = installed_marker_for_executable(&executable, expected_host)?;
        let observation =
            InstalledEntryObservation::read_owned_entry(&executable.path, root, marker)?;
        Ok(Self { observation })
    }

    pub(crate) fn roots(&self) -> &OpenRequest {
        self.observation.roots()
    }

    pub(crate) fn durable_roots(&self) -> Option<&DurableRootBinding> {
        self.observation.durable_roots()
    }

    pub(crate) fn root_identities(&self) -> (FileIdentity, FileIdentity) {
        self.observation.root_identities()
    }

    pub(crate) fn host(&self) -> HostV1 {
        self.observation.host()
    }

    pub(crate) fn mode(&self) -> HookModeV1 {
        self.observation.mode()
    }

    pub(crate) fn promote(mut self) -> Result<InstalledContext, AppError> {
        if self.observation.selected.is_none()
            && let Some(entries) = self.observation.enrollments()
        {
            let [only] = entries else {
                return Err(conflict(
                    "select one enrolled project before accessing its context",
                ));
            };
            self.observation.select_enrollment(&only.clone())?;
        }
        let physical = if let Some(expected) = &self.observation.selected {
            let (current, physical) = ProjectEnrollment::observe(self.roots())?;
            if !expected.same_project(&current) {
                return Err(conflict(
                    "the selected enrollment's physical or generation identity changed",
                ));
            }
            physical
        } else {
            let (binding, physical) = RootBindingV1::observe(self.roots())?;
            if !self.observation.marker.roots.matches_observation(&binding) {
                return Err(conflict("runtime physical root/common-dir binding changed"));
            }
            physical
        };
        Ok(InstalledContext {
            entry: self,
            physical,
        })
    }

    pub(crate) fn revalidate(&self) -> Result<(), AppError> {
        self.observation.revalidate()
    }

    fn require_same_context(&self, current: &Self) -> Result<(), AppError> {
        self.observation.require_same_context(&current.observation)
    }

    #[cfg(test)]
    fn revalidate_fixture(&self, executable: &Path) -> Result<(), AppError> {
        self.observation.revalidate_fixture(executable)
    }
}

/// Managed writes retain the complete installed root and Git binding.
pub(crate) struct InstalledContext {
    entry: InstalledEntry,
    physical: PhysicalRoots,
}

impl InstalledContext {
    pub(crate) fn acquire(host: HostV1) -> Result<Self, AppError> {
        InstalledEntry::acquire(host)?.promote()
    }

    /// A caller's bound input can narrow the owned inventory; it cannot add an entry.
    pub(crate) fn for_material_read(
        expected_host: Option<HostV1>,
        canonical_root: Option<&Path>,
        implementation_root: Option<&Path>,
    ) -> Result<Self, AppError> {
        Self::select_context(
            expected_host,
            canonical_root,
            implementation_root,
            None,
            true,
        )
    }

    pub(crate) fn for_project(
        expected_host: Option<HostV1>,
        canonical_root: Option<&Path>,
        implementation_root: Option<&Path>,
        project: Option<(&str, &str)>,
    ) -> Result<Self, AppError> {
        Self::select_context(
            expected_host,
            canonical_root,
            implementation_root,
            project,
            false,
        )
    }

    fn select_context(
        expected_host: Option<HostV1>,
        canonical_root: Option<&Path>,
        implementation_root: Option<&Path>,
        project: Option<(&str, &str)>,
        canonical_material_read: bool,
    ) -> Result<Self, AppError> {
        let executable = std::env::current_exe().map_err(installation_io)?;
        let mut entry = InstalledEntry::read_selected_executable(&executable, expected_host)?;
        if let Some(selected) = entry
            .observation
            .marker
            .selected_enrollment(
                canonical_root,
                implementation_root,
                project,
                canonical_material_read,
            )?
            .cloned()
        {
            entry.observation.select_enrollment(&selected)?;
        }
        entry.promote()
    }

    pub(crate) fn executable(&self) -> &Path {
        &self.entry.observation.executable
    }

    #[cfg(test)]
    fn read_executable_context(executable: &Path, host: HostV1) -> Result<Self, AppError> {
        InstalledEntry::read_executable_context(executable, host)?.promote()
    }

    /// Read-only recovery can locate an owned installation after its hook entry
    /// was withdrawn. This does not construct a writable InstalledContext.
    pub(crate) fn inspection_roots(
        host: HostV1,
        canonical: Option<&Path>,
        implementation: Option<&Path>,
        project: Option<(&str, &str)>,
    ) -> Result<PhysicalRoots, AppError> {
        let path = std::env::current_exe().map_err(installation_io)?;
        let executable = ExecutableSource::read(path)?;
        let (_, marker) = installed_marker_for_executable(&executable, Some(host))?;
        if let Some(expected) =
            marker.selected_enrollment(canonical, implementation, project, false)?
        {
            let (observed, physical) = ProjectEnrollment::observe(&expected.roots.roots())?;
            if !expected.same_project(&observed) {
                return Err(conflict("inspection project or physical identity changed"));
            }
            return Ok(physical);
        }
        let (binding, physical) = RootBindingV1::observe(&marker.roots.roots())?;
        if !marker.roots.matches_observation(&binding) {
            return Err(conflict(
                "inspection physical root/common-dir binding changed",
            ));
        }
        Ok(physical)
    }

    pub(crate) fn physical_roots(&self) -> &PhysicalRoots {
        &self.physical
    }

    pub(crate) fn roots(&self) -> &OpenRequest {
        self.entry.roots()
    }
    pub(crate) fn host(&self) -> HostV1 {
        self.entry.host()
    }
    pub(crate) fn mode(&self) -> HookModeV1 {
        self.entry.mode()
    }

    pub(crate) fn revalidate(&self) -> Result<(), AppError> {
        let mut current = InstalledEntry::acquire(self.host())?;
        if let Some(selected) = &self.entry.observation.selected {
            current.observation.select_enrollment(selected)?;
        }
        self.entry.require_same_context(&current.promote()?.entry)
    }

    #[cfg(test)]
    fn revalidate_fixture(&self, executable: &Path) -> Result<(), AppError> {
        self.entry
            .require_same_context(&Self::read_executable_context(executable, self.host())?.entry)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct FileStamp {
    device: u64,
    inode: u64,
    length: u64,
    mode: u32,
    owner: u32,
    group: u32,
    links: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl FileStamp {
    fn of(metadata: &Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            length: metadata.len(),
            mode: metadata.mode(),
            owner: metadata.uid(),
            group: metadata.gid(),
            links: metadata.nlink(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }
}

struct ObservedFile {
    bytes: Vec<u8>,
    mode: u32,
    stamp: FileStamp,
}

/// Git omits an empty operations directory. Only its last component is optional.
struct InstallationRoot {
    path: PathBuf,
    directory: File,
}

struct DirectoryLock<'a>(&'a File);

impl Drop for DirectoryLock<'_> {
    fn drop(&mut self) {
        // The descriptor remains owned by InstallationRoot throughout this guard.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

impl InstallationRoot {
    fn open(path: &Path, create: bool) -> Result<Option<Self>, AppError> {
        let directory = match open_directory_absolute(path, create) {
            Ok(directory) => directory,
            Err(error) if !create && error.code() == "installation_path_missing" => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        require_owned_directory(&directory)?;
        Ok(Some(Self {
            path: path.to_owned(),
            directory,
        }))
    }

    fn lock(&self) -> Result<DirectoryLock<'_>, AppError> {
        if unsafe { libc::flock(self.directory.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(host_error(
                "installation_busy",
                std::io::Error::last_os_error().to_string(),
            ));
        }
        self.revalidate()?;
        Ok(DirectoryLock(&self.directory))
    }

    fn revalidate(&self) -> Result<(), AppError> {
        let current = open_directory_absolute(&self.path, false)?;
        require_owned_directory(&current)?;
        let before = self.directory.metadata().map_err(installation_io)?;
        let after = current.metadata().map_err(installation_io)?;
        if (before.dev(), before.ino()) != (after.dev(), after.ino()) {
            return Err(conflict("installation root identity changed"));
        }
        Ok(())
    }

    fn parent(&self, relative: &Path, create: bool) -> Result<(File, CString), AppError> {
        validate_relative(relative)?;
        let mut directory = self.directory.try_clone().map_err(installation_io)?;
        let components = relative.components().collect::<Vec<_>>();
        for component in &components[..components.len() - 1] {
            let Component::Normal(name) = component else {
                return Err(conflict("invalid relative installation path"));
            };
            directory = open_child_directory(&directory, name, create)?;
            require_owned_directory(&directory)?;
        }
        let Component::Normal(leaf) = components[components.len() - 1] else {
            return Err(conflict("invalid installation leaf"));
        };
        Ok((directory, c_name(leaf)?))
    }

    fn read(&self, relative: &Path) -> Result<Option<ObservedFile>, AppError> {
        let (parent, leaf) = match self.parent(relative, false) {
            Ok(value) => value,
            Err(error) if error.code() == "installation_path_missing" => return Ok(None),
            Err(error) => return Err(error),
        };
        read_regular_at(&parent, &leaf)
    }

    fn publish(
        &self,
        relative: &Path,
        bytes: &[u8],
        expected: Option<&ObservedFile>,
        mode: u32,
        physical: &PhysicalRoots,
    ) -> Result<(), AppError> {
        let (parent, leaf) = self.parent(relative, true)?;
        require_preimage(read_regular_at(&parent, &leaf)?.as_ref(), expected)?;
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| host_error("installation_clock", error.to_string()))?
            .as_nanos();
        let temporary = CString::new(format!(
            ".keelume-install-{}-{nonce}.tmp",
            std::process::id()
        ))
        .unwrap();
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                temporary.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(installation_io(std::io::Error::last_os_error()));
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        let created = file.metadata().map_err(installation_io)?;
        let mut published = false;
        let result = (|| {
            if unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0 {
                return Err(installation_io(std::io::Error::last_os_error()));
            }
            if let Some(expected) = expected {
                if unsafe {
                    libc::fchown(file.as_raw_fd(), expected.stamp.owner, expected.stamp.group)
                } != 0
                {
                    return Err(installation_io(std::io::Error::last_os_error()));
                }
            }
            file.write_all(bytes)
                .and_then(|_| file.sync_all())
                .map_err(installation_io)?;
            self.revalidate()?;
            physical.revalidate()?;
            let (current_parent, current_leaf) = self.parent(relative, false)?;
            require_same_directory(&parent, &current_parent)?;
            require_preimage(
                read_regular_at(&current_parent, &current_leaf)?.as_ref(),
                expected,
            )?;
            #[cfg(test)]
            publication_fault(PublicationFault::BeforeRename)?;
            if expected.is_some() {
                // SAFETY: both names remain in the same retained parent descriptor.
                if unsafe {
                    libc::renameat(
                        parent.as_raw_fd(),
                        temporary.as_ptr(),
                        parent.as_raw_fd(),
                        leaf.as_ptr(),
                    )
                } != 0
                {
                    return Err(installation_io(std::io::Error::last_os_error()));
                }
            } else {
                rename_without_replacement(&parent, &temporary, &leaf)?;
            }
            published = true;
            #[cfg(test)]
            publication_fault(PublicationFault::AfterRename)?;
            parent.sync_all().map_err(installation_io)?;
            Ok(())
        })();
        match result {
            Ok(()) => Ok(()),
            Err(error) => {
                // Either rename moves the temporary name in one operation. Once
                // published, a retry can read the single-link destination directly.
                let error = if published {
                    error
                } else {
                    match remove_created_temporary(&parent, &temporary, &created) {
                        Ok(()) => error,
                        Err(cleanup) => error.with_cause(cleanup),
                    }
                };
                Err(error
                    .with_stage(if published {
                        "installation_publish_after_rename"
                    } else {
                        "installation_publish_before_rename"
                    })
                    // Directory or temporary-file effects may precede publication.
                    .with_write_observation(WriteObservation::MayHaveWritten))
            }
        }
    }

}

fn open_directory_absolute(path: &Path, create: bool) -> Result<File, AppError> {
    if !path.is_absolute()
        || path.components().any(|part| {
            matches!(
                part,
                Component::ParentDir | Component::CurDir | Component::Prefix(_)
            )
        })
    {
        return Err(conflict(
            "installation paths must be absolute without traversal",
        ));
    }
    // Path components are opened before any canonicalization can hide a symlink.
    let root = CString::new("/").unwrap();
    let fd = unsafe {
        libc::open(
            root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(installation_io(std::io::Error::last_os_error()));
    }
    let mut directory = unsafe { File::from_raw_fd(fd) };
    for component in path.components() {
        if let Component::Normal(name) = component {
            directory = open_child_directory(&directory, name, create)?;
        }
    }
    Ok(directory)
}

fn open_child_directory(
    parent: &File,
    name: &std::ffi::OsStr,
    create: bool,
) -> Result<File, AppError> {
    let name = c_name(name)?;
    let open = || unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    let mut fd = open();
    if fd < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::NotFound && create {
        if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(installation_io(error));
            }
        } else {
            parent.sync_all().map_err(installation_io)?;
        }
        fd = open();
    }
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::NotFound {
            return Err(host_error("installation_path_missing", error.to_string()));
        }
        return Err(installation_io(error));
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn require_owned_directory(directory: &File) -> Result<(), AppError> {
    let metadata = directory.metadata().map_err(installation_io)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
    {
        return Err(conflict(
            "installation directory must belong to this account and reject group/other writes",
        ));
    }
    Ok(())
}

fn open_regular_at(
    directory: &File,
    name: &CString,
) -> Result<Option<(File, FileStamp)>, AppError> {
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(installation_io(error));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata().map_err(installation_io)?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
        || metadata.mode() & 0o7022 != 0
    {
        return Err(conflict(
            "installation file must be account-owned, regular, single-link, and protected from external writes",
        ));
    }
    let stamp = FileStamp::of(&metadata);
    Ok(Some((file, stamp)))
}

fn read_regular_at(directory: &File, name: &CString) -> Result<Option<ObservedFile>, AppError> {
    let Some((mut file, stamp)) = open_regular_at(directory, name)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(installation_io)?;
    if FileStamp::of(&file.metadata().map_err(installation_io)?) != stamp
        || bytes.len() as u64 != stamp.length
    {
        return Err(conflict("installation file changed during acquisition"));
    }
    Ok(Some(ObservedFile {
        bytes,
        mode: stamp.mode & 0o7777,
        stamp,
    }))
}

fn require_preimage(
    actual: Option<&ObservedFile>,
    expected: Option<&ObservedFile>,
) -> Result<(), AppError> {
    match (actual, expected) {
        (None, None) => Ok(()),
        (Some(actual), Some(expected))
            if actual.bytes == expected.bytes && actual.stamp == expected.stamp =>
        {
            Ok(())
        }
        _ => Err(conflict(
            "installation target no longer matches the acquired preimage",
        )),
    }
}

fn require_same_directory(left: &File, right: &File) -> Result<(), AppError> {
    let left = left.metadata().map_err(installation_io)?;
    let right = right.metadata().map_err(installation_io)?;
    if (left.dev(), left.ino()) != (right.dev(), right.ino()) {
        return Err(conflict("installation destination parent changed"));
    }
    Ok(())
}

fn rename_without_replacement(
    parent: &File,
    temporary: &CString,
    destination: &CString,
) -> Result<(), AppError> {
    // Keep create-only publication atomic: the destination appears with one
    // link, and the temporary name disappears in the same filesystem operation.
    #[cfg(target_os = "macos")]
    let status = unsafe {
        // SAFETY: both names and the retained parent descriptor remain live.
        libc::renameatx_np(
            parent.as_raw_fd(),
            temporary.as_ptr(),
            parent.as_raw_fd(),
            destination.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    #[cfg(target_os = "linux")]
    let status = unsafe {
        // SAFETY: both names and the retained parent descriptor remain live.
        libc::renameat2(
            parent.as_raw_fd(),
            temporary.as_ptr(),
            parent.as_raw_fd(),
            destination.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        if status != 0 {
            return Err(installation_io(std::io::Error::last_os_error()));
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (parent, temporary, destination);
        Err(host_error(
            "installation_platform_unsupported",
            "atomic create-only installation publication requires macOS or Linux",
        ))
    }
}

fn remove_created_temporary(
    parent: &File,
    name: &CString,
    created: &Metadata,
) -> Result<(), AppError> {
    let mut observed = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            observed.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(installation_io(error));
    }
    let observed = unsafe { observed.assume_init() };
    if observed.st_dev as u64 != created.dev() || observed.st_ino as u64 != created.ino() {
        return Err(conflict(
            "temporary path was replaced; cleanup requires inspection",
        ));
    }
    if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(installation_io(std::io::Error::last_os_error()));
    }
    Ok(())
}

fn validate_relative(path: &Path) -> Result<(), AppError> {
    if path.as_os_str().is_empty()
        || path.is_absolute()
        || path
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(conflict(
            "owned resource path must be a nonempty relative path without traversal",
        ));
    }
    Ok(())
}

fn split_absolute(path: &Path) -> Result<(PathBuf, CString), AppError> {
    if !path.is_absolute() {
        return Err(conflict("executable path must be absolute"));
    }
    let parent = path
        .parent()
        .ok_or_else(|| conflict("executable has no parent"))?;
    let leaf = path
        .file_name()
        .ok_or_else(|| conflict("executable has no filename"))?;
    Ok((parent.to_owned(), c_name(leaf)?))
}

fn c_name(name: &std::ffi::OsStr) -> Result<CString, AppError> {
    CString::new(name.as_bytes()).map_err(|_| conflict("installation path contains NUL"))
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}
fn path_text(path: &Path) -> Result<&str, AppError> {
    path.to_str()
        .ok_or_else(|| conflict("installation path must be UTF-8"))
}
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}
fn conflict(detail: impl Into<String>) -> AppError {
    host_error("installation_conflict", detail)
}
fn installation_io(error: std::io::Error) -> AppError {
    host_error("installation_io", error.to_string())
}
fn host_error(code: &str, detail: impl Into<String>) -> AppError {
    AppError::new(AppErrorSource::Host, code, Value::Null, detail)
}

#[cfg(test)]
#[derive(Clone, Copy, Eq, PartialEq)]
enum PublicationFault {
    BeforeRename,
    AfterRename,
}

#[cfg(test)]
thread_local! {
    static PUBLICATION_FAULT: std::cell::Cell<Option<PublicationFault>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn publication_fault(point: PublicationFault) -> Result<(), AppError> {
    let fail = PUBLICATION_FAULT.with(|selected| {
        if selected.get() == Some(point) {
            selected.set(None);
            true
        } else {
            false
        }
    });
    if fail {
        return Err(host_error(
            "installation_injected_failure",
            "private installation publication witness",
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
