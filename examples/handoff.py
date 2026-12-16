"""One protected CrateLens producer and a receiver for mapped reports."""

import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import mkdtemp


def require(ok, message):
    if not ok:
        raise ValueError(message)


def clean_head(repo, *, include_ignored=False):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=repo).strip()

    extra = ["--ignored"] if include_ignored else []
    require(not git("-c", "status.showUntrackedFiles=normal", "status", "--porcelain",
                    "--ignore-submodules=none", "--untracked-files=all", *extra), "dirty checkout")
    return git("rev-parse", "HEAD").decode("ascii")


def save(result, private, **context):
    """Keep each binary subprocess result in its own private directory before interpreting it."""
    folder = Path(mkdtemp(dir=private))
    (folder / "stdout").write_bytes(result.stdout)
    (folder / "stderr").write_bytes(result.stderr)
    context.update(argv=list(map(str, result.args)), exit_code=result.returncode)
    (folder / "invocation.json").write_text(json.dumps(context), encoding="utf-8")
    return folder


def command(host, profile):
    tool = "target/debug/cratelens" + (".exe" if host.endswith("-msvc") else "")
    return [tool, "check", "--config", "cratelens.toml", "--strict-waivers", "--profile", profile, "--format", "json"]


def record(folder, repo, artifact):
    """Index the JSON invocation already captured by save() in the renderer loop."""
    job = json.loads((folder / "invocation.json").read_bytes())
    args, code = job.pop("argv"), job.pop("exit_code")
    require(all(job.get(k) for k in ("run_id", "job_id", "attempt", "commit_sha", "name", "host"))
            and job.get("profile") in ("dev", "release") and job.get("cwd_role") in ("product", "control"),
            "missing or invalid job context")
    before, host, profile = job["commit_sha"], job["host"], job["profile"]
    require(clean_head(repo) == before, "checkout changed")
    control = job["cwd_role"] == "control"
    prefix = "release/" if profile == "release" else ""
    path = prefix + ("negative-controls/" if control else "") + "cratelens.json"
    raw = (artifact / path).read_bytes()
    require(raw == (folder / "stdout").read_bytes(), "file differs from this invocation")
    argv = [Path(args[0]).relative_to(repo).as_posix(), *args[1:]]
    require(argv == command(host, profile), "unexpected command")
    data = json.loads(raw)
    require(type(data["schema_version"]) is int and data["schema_version"] == 2
            and data["gating"] is True and data["scenarios"] == {}, "expected a single gating scenario")
    execution = data["execution"]
    config = execution["configuration"]
    compiler = execution["compiler"]
    require(execution["checked_sha"] == (None if control else before)
            and compiler["host"] == config["target"] == host and config["profile"] == profile,
            "wrong commit, compiler host, target or profile")
    require(config["requested_features"] == [] and config["all_features"] is False
            and config["no_default_features"] is False, "unexpected feature selection")
    verdict = data["verdict"]
    require(type(data["exit_code"]) is int and data["exit_code"] == code and (code, verdict) in
            ((0, "PASS"), (1, "VIOLATION"), (2, "INCOMPLETE")), "inconsistent native exit")
    if code == 0 or control:
        require(not data["configuration_errors"] and not data["coverage"]["gaps"], "incomplete native coverage")
    if control:
        require(code == 1 and any(f["rule"] == "manifest.forbid_patches" and f["severity"] == "error"
                                  and f["location"]["file"] == "Cargo.toml" and f["location"]["line"] == 1
                                  for f in data["findings"]),
                "expected fixture violation")
    return dict(**job, check_id=None if control else job["name"] + "_" + profile, checked_sha=execution["checked_sha"],
                compiler=[compiler["release"], compiler["commit"]], target=config["target"], argv=argv,
                exit_code=code, verdict=verdict, path=path, diagnostics=folder.name,
                raw_sha256=hashlib.sha256(raw).hexdigest())


def native_exits(native_jobs):
    """Preserve every final job record, including duplicates and unsuccessful conclusions."""
    return [((r["run_id"], r["attempt"], r["commit_sha"], r["job_id"]),
             0 if r["conclusion"] == "success" else 1) for r in native_jobs]


def check_jobs(expected_jobs, exits):
    """Return the full set of successful job identities in a stable order."""
    expected = list(expected_jobs)
    require(expected and len(expected) == len(set(expected)), "missing or duplicate native jobs")
    common = expected[0][:3]
    require(all(len(job) == 4 and all(job) and job[:3] == common and type(job[3]) is int and job[3] > 0
                for job in expected), "wrong native job identity")
    job_key = tuple(sorted(expected))
    final = list(exits)
    require(all(len(job) == 4 and job[:3] == common and type(job[3]) is int and type(code) is int
                for job, code in final)
            and sorted(final) == [(job, 0) for job in job_key], "missing, duplicate or failed final native jobs")
    return job_key


def issue(records, *, run_id, attempt, candidate, jobs, compiler, checks, exits):
    """Bind the product map to the final native jobs verified against the protected index."""
    job_key = check_jobs([(run_id, attempt, candidate, job_id) for job_id, _ in jobs.values()], exits)
    remaining = {(job_id, profile, role): (name, host) for name, (job_id, host) in jobs.items()
                 for profile in ("dev", "release") for role in ("product", "control")}
    inputs = {}
    for row in records:
        require((row["run_id"], row["attempt"], row["commit_sha"]) == (run_id, attempt, candidate),
                "wrong run, attempt or tested commit")
        key = row["job_id"], row["profile"], row["cwd_role"]
        require(type(row["job_id"]) is int and key in remaining, "duplicate or unexpected job, profile or role")
        name, host = remaining.pop(key)
        require(row["name"] == name and row["host"] == row["target"] == host and row["compiler"] == compiler,
                "wrong native job or compiler")
        profile = row["profile"]
        check = name + "_" + profile
        require(row["argv"] == command(host, profile), "unexpected command")
        if row["cwd_role"] == "control":
            require(row["check_id"] is None and row["checked_sha"] is None
                    and (row["exit_code"], row["verdict"]) == (1, "VIOLATION"), "misplaced or failed control")
            continue
        require(row["check_id"] == check and row["checked_sha"] == candidate
                and (row["exit_code"], row["verdict"]) == (0, "PASS"), "misplaced or failed product")
        inputs[check] = row["raw_sha256"]
    missing = [f"{name}_{profile} {role}" for (_, profile, role), (name, _) in remaining.items()]
    require(not missing, "missing " + ", ".join(missing))
    require(checks == dict.fromkeys(inputs, "cratelens-v2"), "check definition mismatch")
    rows = [dict(check_id=k, raw_sha256=v) for k, v in sorted(inputs.items())]
    mapping = dict(schema_version=1, commit_sha=candidate, inputs=rows)
    return job_key, (json.dumps(mapping, indent=2) + "\n").encode()


def accept(result, protected_maps, *, expected_jobs, exits, base, head, project, requirements):
    """Check one original per source against an independently reviewed, unchanged set of requirements."""
    require(result.returncode != 3, "inspect current stderr and ignore saved reports")
    require(result.returncode == 0, "check failed, inspect current impact and gaps")
    job_key = check_jobs(expected_jobs, exits)
    require(job_key[0][2] == head and job_key in protected_maps, "missing producer map for these jobs and head")
    mapping = protected_maps[job_key].read_bytes()
    report = json.loads(result.stdout)
    require(type(report["schema_version"]) is int and report["schema_version"] == 3, "expected schema 3")
    comparison = dict(base_sha=base, head_sha=head, base_configured=True, head_configured=True, project_id=project)
    require(base != head and report["comparison"] == comparison, "wrong comparison")
    impact = report["impact"]
    require(impact["needs_review"] is False and not any(impact.values()), "review changed commitments")
    require(report["verdict"] == report["evidence_verdict"] == "PASS" and not report["unlisted_failures"],
            "review verdict")

    require(report["evidence_map_sha256"] == hashlib.sha256(mapping).hexdigest(), "wrong producer map")
    rows = report["inputs"]
    pairs = [dict(check_id=r["check_id"], raw_sha256=r["raw_sha256"]) for r in rows]
    producer = json.loads(mapping)
    producer["inputs"].sort(key=lambda row: row["check_id"])
    require(producer == dict(schema_version=1, commit_sha=head, inputs=pairs), "wrong inputs")
    names = sorted({check for _, check, _, _ in requirements})
    require(names and [r["check_id"] for r in rows] == names, "unexpected checks")
    indices = {name: i for i, name in enumerate(names)}
    for row in rows:
        require(row["source"] == "mapped_import", "unexpected source")
        counts = row["counts"]
        require(counts["passed"] > 0 and counts["failed"] == counts["skipped"] == counts["errors"] == 0,
                "review native results")

    actual = report["requirements"]
    require([(r["id"], r["check_id"], r["format"], r["case"]) for r in actual] == sorted(requirements),
            "unexpected requirements")
    for item in actual:
        require(item["verdict"] == "PASS" and not item["gaps"], "unverified requirement")
        matches = item["matches"]
        require(matches == [dict(input_index=indices[item["check_id"]], outcome="pass")]
                and type(matches[0]["input_index"]) is int, "wrong or absent citation")
