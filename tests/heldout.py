"""The heldout gate of docs/CORPUS.md: three pinned public projects in one Git checkout, their
own test tools and exactly three calls of the compiled keelume binary. H-2 and H-3 reuse some
H-1 reports as unbound inputs. Each producer records its actual commit.

    python tests/heldout.py produce DIR          # compose DIR/work and run every producer
    python tests/heldout.py judge DIR KEELUME    # print the record, then make H-1, H-2 and H-3

`produce` needs the network, Git, Rust 1.97.1 with cargo-nextest, Go and the pytest of
tests/fixtures/heldout/requirements.txt. Put the extracted CrateLens 0.2.0 directory on PATH,
including its driver and manifest.json. Analysis uses Rust 1.100.1 with rustc-dev and
llvm-tools-preview. The producer checks every precondition before it writes
DIR/work/target/heldout/record.json, so a failure there spends no Keelume call.

Heldout commands discard inherited `GIT_*` and `KEELUME_DIR` settings. Run them in an
environment approved for direct access to the pinned public repositories.
"""

from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib
from xml.etree import ElementTree

from test_dogfood import check_fixture, check_report, clean_environment, expect, isolated_environment


FIXTURE = Path(__file__).resolve().parent / "fixtures" / "heldout"
REPOSITORY = FIXTURE.parents[2]
# Raw outputs stay under hexyl's ignored /target across all three commits.
OUT = "target/heldout"
# prefix, repository, tag, commit, tree of that commit. hexyl is at the top, where both Rust
# producers find its Cargo workspace; the others keep their trees under a prefix.
PROJECTS = [
    ("", "https://github.com/sharkdp/hexyl.git", "v0.16.0",
     "abc20a380c8c2d9d76c1976222725d3211cef809", "6d41d5b2cc218f3b4008ce94458c357c3d1ceab1"),
    ("python/markupsafe/", "https://github.com/pallets/markupsafe.git", "3.0.2",
     "28ace20b140d15c083e1cbc163ee6b7778ba098c", "025b21672b5c7924b656ba747409a215d928990c"),
    ("go/humanize/", "https://github.com/dustin/go-humanize.git", "v1.0.1",
     "9ec74ab2f7a7161664182fd4e5e292fccffbc75f", "d1e9afc3a43b5f99b0af832f58373b34659d3d6f"),
]
# Every producer runs at the top of the work tree with these on top of the job's environment:
# the workspace toolchain (CrateLens selects its own via rustup run), local markupsafe without plugins,
# and Go without cgo.
PRODUCER_ENV = {"RUSTUP_TOOLCHAIN": "1.97.1", "PYTHONPATH": "python/markupsafe/src",
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "CGO_ENABLED": "0"}
VERSIONS = {"git": ["git", "--version"], "rustc": ["rustc", "--version"],
            "cargo-nextest": ["cargo", "nextest", "--version"], "python": ["python", "--version"],
            "pytest": ["python", "-m", "pytest", "--version"], "go": ["go", "version"]}
# The H-2 defect: Ordinal(1), Ordinal(21) and Ordinal(101) end in "th". Only TestOrdinals calls it.
DEFECT = ("go/humanize/ordinals.go", '\t\t\tsuffix = "st"\n', '\t\t\tsuffix = "th"\n')
DESELECT = "--deselect=tests/test_markupsafe.py::test_adding[markupsafe._native]"
GO_PACKAGES = {"github.com/dustin/go-humanize", "github.com/dustin/go-humanize/english"}
ORDINALS = ["github.com/dustin/go-humanize", "TestOrdinals"]
ADDING = ["tests.test_markupsafe", "test_adding[markupsafe._native]"]
SPEEDUPS = ["tests.test_markupsafe", "test_adding[None]"]
# Producer configuration outside every project, copied beside the checkout.
CONFIGS = ("nextest.toml", "hexyl-policy.toml")
STAMP = "2026-12-11T00:00:00Z"
GIT = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
       "GIT_AUTHOR_NAME": "Keelume Heldout", "GIT_AUTHOR_EMAIL": "heldout@example.com",
       "GIT_COMMITTER_NAME": "Keelume Heldout", "GIT_COMMITTER_EMAIL": "heldout@example.com",
       "GIT_AUTHOR_DATE": STAMP, "GIT_COMMITTER_DATE": STAMP}
# Per call: the run whose output each check is given, the exit code, the verdict and `counts`
# as (passed, failed, skipped), which the pinned projects and producers fix. The nextest and
# CrateLens outputs are the same in every call.
RUST = {"nextest": "nextest", "cratelens": "cratelens"}
CALLS = {"H-1": (RUST | {"pytest": "pytest-h1", "gotest": "gotest-h1"}, 0, "PASS", (122, 0, 39)),
         "H-2": (RUST | {"pytest": "pytest-h1", "gotest": "gotest-h2"}, 1, "VIOLATION",
                 (121, 1, 39)),
         "H-3": (RUST | {"pytest": "pytest-h3", "gotest": "gotest-h3"}, 2, "INCOMPLETE",
                 (89, 0, 71))}
# Count the pinned producer outputs separately, including the cached Go rerun.
INPUT_COUNTS = {"nextest": (50, 0, 0), "cratelens": (1, 0, 0), "pytest-h1": (39, 0, 39),
                "pytest-h3": (38, 0, 39), "gotest-h1": (32, 0, 0), "gotest-h2": (31, 1, 0),
                "gotest-h3": (0, 0, 32)}
# SHA-256 of the sorted native identities (intent, check, format, case), fixed independently
# of the candidate fixture. Dropping an invariant or replacing a case must fail the gate.
BASE_CASES = "b1c7210abbd15b989cb0e060a0e1f1ddaa7bce06f4ffb68bb440d808450a43b6"
H3_CASES = "f1a63c580d45bfa71ac0ee352f2e23f3647e0a4aa2cfc4eea1e4d5a17ca9ed35"


def git(work, *args):
    """Git in the composed checkout, free of the host's settings, with a fixed identity and date."""
    command = ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0",
               "-c", "commit.gpgsign=false", *args]
    return subprocess.run(command, cwd=work, env=clean_environment() | GIT, check=True,
                          capture_output=True, text=True).stdout.strip()


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def compose(work):
    """H-2 and H-3 each change just one file from H-1, in separate commits."""
    git(work, "init", "-q", "-b", "H-1")
    for prefix, url, _, commit, tree in PROJECTS:
        git(work, "fetch", "-q", "--depth=1", "--no-tags", url, commit)
        expect(git(work, "rev-parse", f"{commit}^{{tree}}") == tree, f"{url}: not the pinned tree")
        git(work, "read-tree", *([f"--prefix={prefix}"] if prefix else []), commit)
    git(work, "checkout-index", "--all", "-u")
    shutil.copytree(FIXTURE / "root", work / ".keelume")
    git(work, "add", ".keelume")
    git(work, "commit", "-q", "-m", "Compose the heldout projects")
    for prefix, _, _, _, tree in PROJECTS[1:]:
        parent, name = prefix.rstrip("/").split("/")
        expect(git(work, "ls-tree", f"HEAD:{parent}") == f"040000 tree {tree}\t{name}",
               f"{prefix}: not the pinned tree alone")
    upstream, composed = (set(git(work, "ls-tree", ref).splitlines())
                          for ref in (PROJECTS[0][3], "HEAD"))
    added = {line.split("\t")[1] for line in composed - upstream}
    expect(upstream <= composed and added == {".keelume", "go", "python"}, "hexyl's tree changed")
    git(work, "checkout", "-q", "-b", "H-2")
    name, old, new = DEFECT
    text = (work / name).read_text(encoding="utf-8")
    expect(text.count(old) == 1, f"{name}: the line to edit is not there exactly once")
    (work / name).write_text(text.replace(old, new), encoding="utf-8")
    git(work, "commit", "-q", "-m", "Break the ordinal suffix", "--", name)

    git(work, "checkout", "-q", "-b", "H-3", "H-1")
    added = ".keelume/invariants/INV-PYTHON-SPEEDUPS.toml"
    shutil.copyfile(FIXTURE / "h3" / Path(added).name, work / added)
    git(work, "add", added)
    git(work, "commit", "-q", "-m", "Require the case that markupsafe skips")
    git(work, "checkout", "-q", "H-1")
    for head, path in [("H-2", name), ("H-3", added)]:
        expect(git(work, "diff", "--name-only", "H-1", head) == path, f"unexpected {head} edit")
    return {head: git(work, "rev-parse", head) for head in CALLS}


def events(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def outcome(path, entry):
    """`absent`, `passed`, or the first of `failure`, `error` and `skipped` that the one JUnit
    case named in full by `entry` holds."""
    classname, name = entry
    cases = [case for case in ElementTree.parse(path).iter("testcase")
             if (case.get("classname"), case.get("name")) == (classname, name)]
    expect(len(cases) <= 1, f"{path.name}: {entry} is reported twice")
    tags = {child.tag for case in cases for child in case}
    found = [tag for tag in ("failure", "error", "skipped") if tag in tags]
    return "absent" if not cases else (found + ["passed"])[0]


def preconditions(work, outputs, base):
    """What each call relies on, read from the outputs only: the defect fails TestOrdinals
    alone, only the rerun is cached in both Go packages, the deselected case is absent, the
    required case is skipped, CrateLens applied the policy, gates and passes, and no producer
    changed the work tree."""
    go = {name: events(work / path) for name, path in outputs.items() if name.startswith("gotest")}
    failed = {(e["Package"], e["Test"]) for e in go["gotest-h2"]
              if e["Action"] == "fail" and "Test" in e}
    expect(failed == {tuple(ORDINALS)},
           f"the defect fails {sorted(failed)}")
    for name, packages in [("gotest-h1", set()), ("gotest-h2", set()), ("gotest-h3", GO_PACKAGES)]:
        finished = {e["Package"] for e in go[name]
                    if "Test" not in e and e["Action"] in {"pass", "fail", "skip"}}
        expect(finished == GO_PACKAGES, f"{name}: package results for {sorted(finished)}")
        cached = {e["Package"] for e in go[name]
                  if "Test" not in e and e["Action"] == "output"
                  and e["Output"].split()[:3] == ["ok", e["Package"], "(cached)"]}
        expect(cached == packages, f"{name}: (cached) in {sorted(cached)}")
    for name, adding in [("pytest-h1", "passed"), ("pytest-h3", "absent")]:
        path = work / outputs[name]
        shown = (outcome(path, ADDING), outcome(path, SPEEDUPS))
        expect(shown == (adding, "skipped"), f"{name}: the two test_adding cases are {shown}")
    lens = json.loads((work / outputs["cratelens"]).read_text(encoding="utf-8"))
    shown = (lens["schema_version"], lens["gating"], lens["verdict"], lens["rule_ids"])
    expect(shown == (2, True, "PASS", ["no-child-process"]), f"CrateLens reports {shown}")
    expect(lens["execution"]["checked_sha"] == base, "CrateLens did not check H-1")
    expect(git(work, "status", "--porcelain", "--untracked-files=all") == "",
           "a producer changed the work tree")


def produce(top):
    check_fixture(FIXTURE)
    work = top / "work"
    work.mkdir(parents=True)
    for name in CONFIGS:
        shutil.copyfile(FIXTURE / name, top / name)
    composed = compose(work)
    (work / OUT).mkdir(parents=True)
    runs = []
    environment = clean_environment() | PRODUCER_ENV

    def run(name, check, argv, code, output):
        stdout = check in {"cratelens", "gotest"}
        with (work / output).open("xb") if stdout else nullcontext() as sink:
            exit_code = subprocess.run(argv, cwd=work, env=environment, stdout=sink).returncode
        expect(exit_code == code, f"{name}: exit {exit_code}, expected {code}")
        if check == "pytest":
            os.replace(work / OUT / "pytest.xml", work / output)
        runs.append({"name": name, "check": check, "argv": argv, "exit": exit_code,
                     "commit": git(work, "rev-parse", "HEAD"),
                     "output": output, "sha256": sha256(work / output)})

    nextest = ["cargo", "nextest", "run", "--locked", "--config-file", "../nextest.toml",
               "--profile", "heldout"]
    lens = ["rustup", "run", "1.100.1", "cratelens", "check", "--config", "../hexyl-policy.toml",
            "--format", "json"]
    pytest = ["python", "-m", "pytest", f"--junitxml={OUT}/pytest.xml", "python/markupsafe/tests"]
    go = ["go", "-C", "go/humanize", "test", "-json"]
    uncached = [*go, "-count=1", "./..."]
    run("nextest", "nextest", nextest, 0, "target/nextest/heldout/junit.xml")
    run("cratelens", "cratelens", lens, 0, f"{OUT}/cratelens.json")
    run("pytest-h1", "pytest", pytest, 0, f"{OUT}/pytest-h1.xml")
    run("gotest-h1", "gotest", uncached, 0, f"{OUT}/gotest-h1.json")
    git(work, "checkout", "-q", "H-2")
    run("gotest-h2", "gotest", uncached, 1, f"{OUT}/gotest-h2.json")
    git(work, "checkout", "-q", "H-3")
    run("pytest-h3", "pytest", [*pytest, DESELECT], 0, f"{OUT}/pytest-h3.xml")
    # Only a run without -count stores results in Go's test cache, which the next one replays.
    run("gotest-warm", "gotest", [*go, "./..."], 0, f"{OUT}/gotest-warm.json")
    run("gotest-h3", "gotest", [*go, "./..."], 0, f"{OUT}/gotest-h3.json")
    git(work, "checkout", "-q", "H-1")
    preconditions(work, {run["name"]: run["output"] for run in runs}, composed["H-1"])

    versions = {}
    for tool, argv in VERSIONS.items():
        result = subprocess.run(argv, cwd=work, env=environment,
                                capture_output=True, text=True, check=True)
        versions[tool] = (result.stdout + result.stderr).strip().splitlines()[0]
    lens = Path(shutil.which("cratelens")).resolve().parent / "manifest.json"
    versions["cratelens"] = json.loads(lens.read_text(encoding="utf-8"))
    record = {"projects": [dict(zip(("prefix", "repository", "tag", "commit", "tree"), project))
                           for project in PROJECTS],
              "composed": composed, "defect": dict(zip(("path", "from", "to"), DEFECT)),
              "configs": {name: sha256(top / name) for name in CONFIGS},
              "environment": PRODUCER_ENV, "runs": runs, "versions": versions,
              "runner": {key: os.environ.get(key) for key in ("ImageOS", "ImageVersion")}}
    text = json.dumps(record, indent=2, sort_keys=True) + "\n"
    (work / OUT / "record.json").write_text(text, encoding="utf-8")


def check_inputs(call, inputs, runs):
    """Each file counts once even when named cases overlap a whole check."""
    given, _, _, total = CALLS[call]
    fields = ("passed", "failed", "skipped")
    wanted = []
    for check, name in sorted(given.items()):
        counts = dict(zip(fields, INPUT_COUNTS[name]), errors=0)
        wanted.append({"check_id": check, "raw_sha256": runs[name]["sha256"],
                       "source": "unbound_import", "counts": counts})
    expect(inputs == wanted, f"{call}: unexpected inputs {inputs}, expected {wanted}")
    actual = tuple(sum(row["counts"][field] for row in inputs) for field in fields)
    expect(actual == total, f"{call}: totals {actual}, expected {total}")


def check_requirements(call, rows):
    """Verify the complete inventory before checking the result and source of each row."""
    given = CALLS[call][0]
    indices = {check: index for index, check in enumerate(sorted(given))}
    identities = sorted((r["id"], r["check_id"], r["format"], r["case"]) for r in rows)
    whole = sum(r["case"] is None for r in rows)
    named, digest = (16, H3_CASES) if call == "H-3" else (15, BASE_CASES)
    expect((len(rows) - whole, whole) == (named, 2), f"{call}: expected {named} named and 2 whole")
    raw = json.dumps(identities, separators=(",", ":")).encode()
    expect(hashlib.sha256(raw).hexdigest() == digest, f"{call}: changed requirements {identities}")

    for row in rows:
        check, case = row["check_id"], row["case"]
        verdict, outcome, gaps = "PASS", "pass", []
        if call == "H-2" and case == ORDINALS:
            verdict, outcome, gaps = "VIOLATION", "fail", ["failed_case"]
        elif call == "H-3" and case == ADDING:
            verdict, outcome, gaps = "INCOMPLETE", None, ["missing_required_id"]
        elif call == "H-3" and (check == "gotest" or case == SPEEDUPS):
            verdict, outcome, gaps = "INCOMPLETE", "skip", ["not_executed"]
        matches = [] if outcome is None else [{"input_index": indices[check], "outcome": outcome}]
        shown = row["verdict"], row["matches"], row["gaps"]
        expect(shown == (verdict, matches, gaps), f"{call}: unexpected result {row}")


def absolute(value):
    """The strings of a decoded report that start like an absolute path on any host."""
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, list):
        return [text for item in value for text in absolute(item)]
    pattern = r"/|\\|[A-Za-z]:[\\/]"
    return [value] if isinstance(value, str) and re.match(pattern, value) else []


def judge(top, keelume):
    work = top / "work"
    record = json.loads((work / OUT / "record.json").read_text(encoding="utf-8"))
    for run in record["runs"]:
        expect(sha256(work / run["output"]) == run["sha256"], f"{run['output']} changed")
    manifest = tomllib.loads((REPOSITORY / "Cargo.toml").read_text(encoding="utf-8"))
    record["keelume"] = {"version": manifest["workspace"]["package"]["version"],
                         "sha256": sha256(keelume)}
    runs = {run["name"]: run for run in record["runs"]}
    commits = record["composed"]
    record["calls"] = {}
    for call, (given, *_) in CALLS.items():
        argv = ["keelume", "check", "--base", commits["H-1"], "--head", commits[call],
                "--format", "json"]
        for check, name in given.items():
            argv += ["--evidence", f"{check}={runs[name]['output']}"]
        record["calls"][call] = argv
    text = json.dumps(record, indent=2, sort_keys=True) + "\n"
    (work / OUT / "record.json").write_text(text, encoding="utf-8")
    print(text)  # recorded before the first call

    (top / "home").mkdir()
    environment = isolated_environment(top / "home")
    places = [str(top), str(Path.home()), str(REPOSITORY), str(keelume.parent),
              *filter(None, map(os.environ.get, ("RUNNER_TEMP", "GITHUB_WORKSPACE")))]
    expect(git(work, "rev-parse", "HEAD") == commits["H-1"], "HEAD is not H-1")
    expect(git(work, "status", "--porcelain", "--untracked-files=all") == "",
           "the work tree is not clean before the first call")
    for call, (_, code, verdict, _) in CALLS.items():
        argv = record["calls"][call]
        result = subprocess.run([str(keelume), *argv[1:]], cwd=work, env=environment,
                                capture_output=True, text=True, timeout=60)
        print(f"$ {' '.join(argv)}\n{result.stdout}{result.stderr}exit {result.returncode}\n")
        (work / OUT / f"{call}.json").write_text(result.stdout, encoding="utf-8")
        expect(result.returncode == code and result.stderr == "",
               f"{call}: exit {result.returncode}, not {code}, or a diagnostic")
        expect(not any(place in result.stdout for place in places), f"{call}: shows a local path")
        report = check_report(result.stdout)
        expect(not absolute(report), f"{call}: shows the absolute paths {absolute(report)}")
        header = (report["verdict"], report["evidence_verdict"], report["unlisted_failures"],
                  report["evidence_map_sha256"])
        expect(header == (verdict, verdict, [], None), f"{call}: shows {header}")
        expect(report["comparison"] == {"base_sha": commits["H-1"], "head_sha": commits[call],
                                        "base_configured": True, "head_configured": True,
                                        "project_id": "heldout"}, f"{call}: unexpected comparison")
        added = {"id": "INV-PYTHON-SPEEDUPS/speedups", "check_id": "pytest",
                 "format": "junit", "case": SPEEDUPS}
        impact = {"needs_review": False, "removed_invariants": [], "removed": [],
                  "changed_statements": [], "added": [added] if call == "H-3" else [],
                  "added_invariants": ["INV-PYTHON-SPEEDUPS"] if call == "H-3" else []}
        expect(report["impact"] == impact, f"{call}: unexpected impact {report['impact']}")
        check_inputs(call, report["inputs"], runs)
        check_requirements(call, report["requirements"])
        expect(git(work, "rev-parse", "HEAD") == commits["H-1"], f"{call}: changed HEAD")
        expect(git(work, "status", "--porcelain", "--untracked-files=all") == "",
               f"{call}: a file changed in the work tree")
    print("Heldout gate passed.")


def main():
    if sys.argv[1:2] == ["produce"] and len(sys.argv) == 3:
        produce(Path(sys.argv[2]).resolve())
    elif sys.argv[1:2] == ["judge"] and len(sys.argv) == 4:
        judge(Path(sys.argv[2]).resolve(), Path(sys.argv[3]).resolve(strict=True))
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
