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


def flags(profile):
    return ["check", "--config", "cratelens.toml", "--strict-waivers", "--profile", profile, "--format", "json"]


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
    tool = "target/debug/cratelens" + (".exe" if host.endswith("-msvc") else "")
    argv = [Path(args[0]).relative_to(repo).as_posix(), *args[1:]]
    require(argv == [tool, *flags(profile)], "unexpected command")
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
        command = ["cratelens", *flags(profile)]
        require(row["argv"][1:] == command[1:], "unexpected command")
        if row["cwd_role"] == "control":
            require(row["check_id"] is None and row["checked_sha"] is None
                    and (row["exit_code"], row["verdict"]) == (1, "VIOLATION"), "misplaced or failed control")
            continue
        require(row["check_id"] == check and row["checked_sha"] == candidate
                and (row["exit_code"], row["verdict"]) == (0, "PASS"), "misplaced or failed product")
        require(checks[check]["format"] == "cratelens-v2" and checks[check]["command"] == command,
                "check definition mismatch")
        inputs[check] = row["raw_sha256"]
    missing = [f"{name}_{profile} {role}" for (_, profile, role), (name, _) in remaining.items()]
    require(not missing, "missing " + ", ".join(missing))
    require(inputs and inputs.keys() == checks.keys() and len(inputs) == len(jobs) * 2, "incomplete matrix")
    rows = [dict(check_id=k, raw_sha256=v) for k, v in sorted(inputs.items())]
    mapping = dict(schema_version=1, commit_sha=candidate, inputs=rows)
    return job_key, (json.dumps(mapping, indent=2) + "\n").encode()


def accept(result, protected_maps, *, expected_jobs, exits, base, head, tree, policy, external_base, date, obligations):
    """Require the final native outcomes and a current mapped PASS with one check per obligation."""
    require(result.returncode != 3, "inspect current stderr and ignore saved reports")
    require(result.returncode == 0, "check failed, inspect current findings and gaps")
    job_key = check_jobs(expected_jobs, exits)
    _, _, tested_commit, _ = job_key[0]
    require(tested_commit == head and job_key in protected_maps, "missing producer map for these jobs and head")
    mapping = protected_maps[job_key].read_bytes()
    report = json.loads(result.stdout)
    require(type(report["schema_version"]) is int and report["schema_version"] == 2, "expected schema 2")
    require(report["verdict"] == "PASS" and not report["findings"] and not report["notices"], "review verdict")
    comparison = dict(base_sha=base, head_sha=head, receipt_reference_sha=head, external_base_sha=external_base,
                      base_explicit=True, head_explicit=True, base_policy_present=True)
    tier = "external-governance-dir" if external_base else "advisory-in-repo"
    require(report["comparison"] == comparison and report["tree_sha"] == tree and report["as_of"] == date,
            "wrong comparison, tree or date")
    require(report["trust_tier"] == tier and report["policy_digest"] == policy
            and report["governance_changes"] == [], "wrong policy")
    require(report["selection"] == dict(mode="default", targets=[])
            and report["execution"] == dict(run="not_requested", auto_receipts_enabled=False, checks=[])
            and report["rejected_receipts"] == [], "wrong selection or execution")
    require(report["evidence_map_sha256"] == hashlib.sha256(mapping).hexdigest(), "wrong producer map")
    rows = report["inputs"]
    pairs = [dict(check_id=r["check_id"], raw_sha256=r["raw_sha256"]) for r in rows]
    producer = json.loads(mapping)
    producer["inputs"].sort(key=lambda row: row["check_id"])
    require(producer == dict(schema_version=1, commit_sha=head, inputs=pairs), "wrong inputs")
    for row in rows:
        require(row["source"] == "mapped_import" and row["receipt_relation"] is None, "unexpected source")
        counts = row["counts"]
        require(counts["passed"] > 0 and counts["failed"] == counts["skipped"] == 0, "review native results")
    ids = [item["id"] for item in report["obligations"]]
    require(ids and sorted(ids) == sorted(obligations), "unexpected obligations")
    require(sorted(r["check_id"] for r in rows) == sorted(set(obligations.values())), "unexpected checks")
    for item in report["obligations"]:
        require(item["verdict"] == "PASS" and not item["missing"], "unverified obligation")
        indices = item["input_indices"]
        require(len(indices) == 1 and type(indices[0]) is int and 0 <= indices[0] < len(rows)
                and rows[indices[0]]["check_id"] == obligations[item["id"]], "wrong or absent citation")
