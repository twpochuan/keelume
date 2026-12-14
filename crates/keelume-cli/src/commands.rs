//! Read committed versions for impact. Writers reread the current records under the root lock.
use super::{
    adapters::{
        render::report,
        store::{decode, files},
        vcs::git,
    },
    args::{Check, Format, Record},
    roots,
};
use keelume_model::records::ExecutionEnv;
use std::path::{Path, PathBuf};

pub fn impact(a: String, b: String, flags: Check) -> Result<(String, u8), String> {
    let repo = git::worktree(Path::new("."))?;
    let named = roots::named(flags.governance_dir);
    let root = roots::locate(&repo.top, named.as_deref(), false)?;
    let (dir, prefix) = if named.is_some() {
        (&root, "")
    } else {
        (&repo.top, ".keelume/")
    };
    let commits = [git::commit(dir, &a)?, git::commit(dir, &b)?];
    let sides = commits.map(|c| git::files(dir, &c, prefix, decode::is_record));
    if matches!(sides, [Ok(None), Ok(None)]) {
        return Err("there is no governance root".into());
    }
    let [a, b] = sides.map(|side| match side {
        Ok(Some(files)) => decode::root(&files).ok().flatten(),
        _ => None,
    });
    let result = keelume_core::impact::compare(a.as_ref(), b.as_ref());
    let text = match flags.format {
        Format::Json => report::json(&result),
        f => {
            let md = matches!(f, Format::Markdown);
            [
                report::section("unknown_sides", &result.unknown_sides, md),
                report::section("entries", &result.entries, md),
            ]
            .join("\n")
        }
    };
    let exit = if result.unknown_sides.is_empty() {
        0
    } else {
        2
    };
    Ok((text, exit))
}

fn save(root: &Path, path: &str, record: &impl serde::Serialize) -> Result<(), String> {
    let text = toml::to_string(record).map_err(|_| "cannot encode record")?;
    // files::write adds the final LF, which counts toward the size limit.
    let text = text.strip_suffix('\n').unwrap_or(&text);
    let path = files::destination(root, path)?;
    let content = format!("schema_version = 1\n{text}");
    if content.len() >= decode::MAX_BYTES {
        return Err("the record is over 4 MiB".into());
    }
    files::write(&[(path, content)])
}

pub fn write(
    record: Record,
    dir: Option<PathBuf>,
    env: &ExecutionEnv,
) -> Result<(String, u8), String> {
    let repo = git::worktree(Path::new("."))?;
    let named = roots::named(dir);
    let root = roots::locate(&repo.top, named.as_deref(), false)?;
    let _lock = files::lock(&root, true)?;
    let head = git::commit(&repo.top, "HEAD")?;
    let roots::Loaded {
        base, head: side, ..
    } = roots::load(&repo.top, named.as_deref(), &head, None, &Check::default())?.unwrap();
    match record {
        Record::Decision(d) => {
            let d = side.authorize(d)?;
            let path = format!("decisions/{}.toml", d.id);
            if files::present(&root.join(&path)) {
                return Err("decision already exists".into());
            }
            save(&root, &path, &d)?;
            Ok((d.id, 0))
        }
        Record::Review(mut r, candidate) => {
            let commit = match candidate {
                Some(c) => git::commit(&repo.top, &c)?,
                None => head,
            };
            let implementation = r.scope == "implementation";
            let package = side.package(&r.target).filter(|_| implementation);
            if implementation {
                roots::check_paths(
                    &repo.top,
                    Some(&commit),
                    false,
                    std::iter::empty(),
                    package.into_iter(),
                )?;
            }
            let (tree, _, mut scopes) =
                repo.tree(Some(&commit), &[], &[], None, package.as_slice())?;
            if implementation {
                r.reviewed_tree_sha = Some(tree.clone());
                r.reviewed_scope_digest = scopes.remove(&r.target);
            }
            let Some(r) = side.prepare_review(base.as_ref(), r, &tree, env)? else {
                return Ok(("reviewer is not independent".into(), 1));
            };
            let path = format!("reviews/{}/{}.toml", r.target, r.seat);
            save(&root, &path, &r)?;
            Ok((path, 0))
        }
    }
}
