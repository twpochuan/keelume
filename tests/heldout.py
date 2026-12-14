"""The heldout gate of docs/CORPUS.md: three pinned public projects in one Git checkout, their
own test tools run on them unmodified, then exactly three calls of the compiled keelume binary.

    python tests/heldout.py produce DIR          # compose DIR/work and run every producer
    python tests/heldout.py judge DIR KEELUME    # print the record, then make H-1, H-2 and H-3

`produce` needs the network, Git, Rust 1.97.1 with cargo-nextest and the rustc-dev and
llvm-tools components, CrateLens on PATH, the pytest of tests/fixtures/heldout/requirements.txt
and Go. It checks every precondition of the three calls before it writes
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
# Raw outputs live under hexyl's ignored /target, so they never change `tree_sha`.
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
# the pinned Rust toolchain, markupsafe from its source tree without third-party pytest plugins,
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
ORDINALS = "gotest:github.com/dustin/go-humanize::TestOrdinals"
ADDING = "pytest:tests.test_markupsafe::test_adding[markupsafe._native]"
SPEEDUPS = "pytest:tests.test_markupsafe::test_adding[None]"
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


def git(work, *args, stdin=None):
    """Git in the composed checkout, free of the host's settings, with a fixed identity and date."""
    command = ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0",
               "-c", "commit.gpgsign=false", *args]
    return subprocess.run(command, cwd=work, env=clean_environment() | GIT, input=stdin, check=True,
                          capture_output=True, text=True).stdout.strip()


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def compose(work):
    """One repository with every project's pinned tree, unchanged, the root as `.keelume/` and a
    side branch `h3` whose one more commit adds the H-3 invariant. Returns the commits and the
    product tree, which is the expected `tree_sha` of a clean checkout of either."""
    git(work, "init", "-q", "-b", "heldout")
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
    product = "\n".join(line for line in composed if not line.endswith("\t.keelume")) + "\n"
    git(work, "checkout", "-q", "-b", "h3")
    shutil.copy(FIXTURE / "h3" / "INV-PYTHON-SPEEDUPS.toml", work / ".keelume" / "invariants")
    git(work, "add", ".keelume")
    git(work, "commit", "-q", "-m", "Require the case that markupsafe skips")
    git(work, "checkout", "-q", "heldout")
    return {"heldout": git(work, "rev-parse", "heldout"), "h3": git(work, "rev-parse", "h3"),
            "product_tree": git(work, "mktree", stdin=product)}


def inject(work):
    """Applies the H-2 defect to the work tree; `git checkout -- <path>` takes it out again."""
    name, old, new = DEFECT
    text = (work / name).read_text(encoding="utf-8")
    expect(text.count(old) == 1, f"{name}: the line to edit is not there exactly once")
    (work / name).write_text(text.replace(old, new), encoding="utf-8")


def events(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def outcome(path, entry):
    """`absent`, `passed`, or the first of `failure`, `error` and `skipped` that the one JUnit
    case named in full by `entry` holds."""
    classname, _, name = entry.partition(":")[2].partition("::")
    cases = [case for case in ElementTree.parse(path).iter("testcase")
             if (case.get("classname"), case.get("name")) == (classname, name)]
    expect(len(cases) <= 1, f"{path.name}: {entry} is reported twice")
    tags = {child.tag for case in cases for child in case}
    found = [tag for tag in ("failure", "error", "skipped") if tag in tags]
    return "absent" if not cases else (found + ["passed"])[0]


def preconditions(work, outputs):
    """What each call relies on, read from the outputs only: the defect fails TestOrdinals
    alone, only the rerun is cached in both Go packages, the deselected case is absent, the
    required case is skipped, CrateLens applied the policy, gates and passes, and no producer
    changed the work tree."""
    go = {name: events(work / path) for name, path in outputs.items() if name.startswith("gotest")}
    failed = {(e["Package"], e["Test"]) for e in go["gotest-h2"]
              if e["Action"] == "fail" and "Test" in e}
    expect(failed == {("github.com/dustin/go-humanize", "TestOrdinals")},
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
    expect(git(work, "status", "--porcelain", "--untracked-files=all") == "",
           "a producer changed the work tree")


def produce(top):
    check_fixture(FIXTURE)
    work = top / "work"
    work.mkdir(parents=True)
    for name in CONFIGS:  # the root names each as ../<name>
        shutil.copyfile(FIXTURE / name, top / name)
    composed = compose(work)
    checks = tomllib.loads((work / ".keelume/keelume.toml").read_text(encoding="utf-8"))["checks"]
    (work / OUT).mkdir(parents=True)
    runs = []
    environment = clean_environment() | PRODUCER_ENV

    def run(name, check, argv, code, output):
        # A producer without `output` prints into its file through its stdout descriptor; a
        # declared `output` is renamed so that each run keeps its own bytes.
        declared = checks[check].get("output")
        with (work / output).open("xb") if declared is None else nullcontext() as sink:
            exit_code = subprocess.run(argv, cwd=work, env=environment,
                                       stdout=sink).returncode
        expect(exit_code == code, f"{name}: exit {exit_code}, expected {code}")
        if declared not in (None, output):
            os.replace(work / declared, work / output)
        runs.append({"name": name, "check": check, "argv": argv, "exit": exit_code,
                     "output": output, "sha256": sha256(work / output)})

    command = {name: check["command"] for name, check in checks.items()}
    rerun = [argument for argument in command["gotest"] if argument != "-count=1"]
    run("nextest", "nextest", command["nextest"], 0, checks["nextest"]["output"])
    run("cratelens", "cratelens", command["cratelens"], 0, f"{OUT}/cratelens.json")
    run("pytest-h1", "pytest", command["pytest"], 0, f"{OUT}/pytest-h1.xml")
    run("gotest-h1", "gotest", command["gotest"], 0, f"{OUT}/gotest-h1.json")
    inject(work)
    run("gotest-h2", "gotest", command["gotest"], 1, f"{OUT}/gotest-h2.json")
    git(work, "checkout", "--", DEFECT[0])
    run("pytest-h3", "pytest", [*command["pytest"], DESELECT], 0, f"{OUT}/pytest-h3.xml")
    # Only a run without -count stores results in Go's test cache, which the next one replays.
    run("gotest-warm", "gotest", rerun, 0, f"{OUT}/gotest-warm.json")
    run("gotest-h3", "gotest", rerun, 0, f"{OUT}/gotest-h3.json")
    preconditions(work, {run["name"]: run["output"] for run in runs})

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


def surfaces(work):
    """Each obligation of the checked-out root, `<INV>/<surface>`, to its check list."""
    entries = {}
    for path in sorted((work / ".keelume" / "invariants").glob("INV-*.toml")):
        invariant = tomllib.loads(path.read_text(encoding="utf-8"))
        for surface, listed in invariant["surface_checks"].items():
            entries[f"{invariant['id']}/{surface}"] = listed
    return entries


def view(report):
    """Read the input assignments and each obligation's citations independently."""
    def counts(row):
        return tuple(row["counts"][key] for key in ("passed", "failed", "skipped"))

    inputs = [(row["check_id"], row["raw_sha256"], row["source"], row["receipt_relation"], counts(row))
              for row in report["inputs"]]
    obligations = sorted((item["id"], item["verdict"], item["input_indices"],
                          sorted((gap["code"], gap["id"]) for gap in item["missing"]))
                         for item in report["obligations"])
    return counts(report), inputs, obligations


def expected(call, entries, runs):
    """Each check has one native import. Each obligation cites its checks even with gaps."""
    given, _, _, counts = CALLS[call]
    inputs = [(check, runs[name]["sha256"], "unbound_import", None, INPUT_COUNTS[name])
              for check, name in sorted(given.items())]
    indices = {check: index for index, check in enumerate(sorted(given))}
    others = {}
    if call == "H-2":
        others["INV-GO/ordinals"] = ("VIOLATION", [("failed_case", ORDINALS)])
    if call == "H-3":
        for key, listed in entries.items():
            if key.startswith("INV-GO/"):  # a cached package ran none of its tests now
                others[key] = ("INCOMPLETE", sorted(("not_executed", entry) for entry in listed))
        others["INV-PYTHON/concatenation"] = ("INCOMPLETE", [("missing_required_id", ADDING)])
        others["INV-PYTHON-SPEEDUPS/speedups"] = ("INCOMPLETE", [("not_executed", SPEEDUPS)])
    obligations = []
    for key, listed in sorted(entries.items()):
        verdict, gaps = others.get(key, ("PASS", []))
        cited = sorted({indices[entry.partition(":")[0]] for entry in listed})
        obligations.append((key, verdict, cited, gaps))
    return counts, inputs, obligations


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
    record["calls"] = {}
    for call, (given, *_) in CALLS.items():
        argv = ["keelume", "check", "--format", "json"]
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
    expect(git(work, "rev-parse", "HEAD") == record["composed"]["heldout"], "HEAD is not heldout")
    expect(git(work, "status", "--porcelain", "--untracked-files=all") == "",
           "the work tree is not clean before the first call")
    reports = {}
    for call, (_, code, verdict, _) in CALLS.items():
        if call == "H-2":
            inject(work)
        if call == "H-3":
            git(work, "checkout", "-q", "h3")
        argv = record["calls"][call]
        result = subprocess.run([str(keelume), *argv[1:]], cwd=work, env=environment,
                                capture_output=True, text=True, timeout=60)
        if call == "H-2":
            git(work, "checkout", "--", DEFECT[0])
        print(f"$ {' '.join(argv)}\n{result.stdout}{result.stderr}exit {result.returncode}\n")
        (work / OUT / f"{call}.json").write_text(result.stdout, encoding="utf-8")
        expect(result.returncode == code and result.stderr == "",
               f"{call}: exit {result.returncode}, not {code}, or a diagnostic")
        expect(not any(place in result.stdout for place in places), f"{call}: shows a local path")
        report = reports[call] = check_report(result.stdout)
        expect(not absolute(report), f"{call}: shows the absolute paths {absolute(report)}")
        header = (report["trust_tier"], report["governance_changes"], report["verdict"],
                  report["findings"], report["notices"], report["evidence_map_sha256"],
                  report["rejected_receipts"])
        expect(header == ("advisory-in-repo", [], verdict, [], [], None, []), f"{call}: shows {header}")
        base = record["composed"]["h3" if call == "H-3" else "heldout"]
        expect(report["comparison"] == {"base_sha": base, "head_sha": None, "base_explicit": False,
                                        "head_explicit": False, "receipt_reference_sha": base,
                                        "external_base_sha": None, "base_policy_present": True},
               f"{call}: unexpected comparison")
        expect(report["selection"] == {"mode": "default", "targets": []}, f"{call}: wrong selection")
        expect(report["execution"] == {"run": "not_requested", "auto_receipts_enabled": True,
                                       "checks": []}, f"{call}: unexpected execution")
        shown, wanted = view(report), expected(call, surfaces(work), runs)
        expect(shown == wanted, f"{call}: shows\n{shown}\nnot\n{wanted}")
        expect(git(work, "status", "--porcelain", "--untracked-files=all") == "",
               f"{call}: a file changed in the work tree")

    one, two, three = reports.values()
    product = record["composed"]["product_tree"]
    expect(one["tree_sha"] == three["tree_sha"] == product != two["tree_sha"], "tree_sha")
    expect(one["policy_digest"] == two["policy_digest"] != three["policy_digest"], "policy_digest")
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
