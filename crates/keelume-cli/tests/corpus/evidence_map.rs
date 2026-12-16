//! Check the producer's commit, check IDs, raw bytes and multiplicities before judging results.

use super::fixture::*;
use serde_json::json;
use std::{fs, process::Command};

const MAP: [&str; 2] = ["--evidence-map", "out/keelume-path-canary.json"];
const FULL: &str = PASS[1];

/// Keep the producer independent of both Keelume's digest and the receiver's arguments.
fn write_map(repo: &Repo, specs: &[&str]) -> String {
    let head = repo.git(&["rev-parse", "HEAD"]);
    let script = r#"
import hashlib, json, sys
from pathlib import Path
inputs = []
for spec in sys.argv[3:]:
    check, path = spec.split("=", 1)
    digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    inputs.append(dict(check_id=check, raw_sha256=digest))
data = dict(schema_version=1, commit_sha=sys.argv[1], inputs=inputs)
raw = json.dumps(data, indent=2).encode() + b"\n"
Path(sys.argv[2]).write_bytes(raw)
print(hashlib.sha256(raw).hexdigest())
"#;
    let output = Command::new(if cfg!(windows) { "python" } else { "python3" })
        .current_dir(&repo.path)
        .args(["-I", "-c", script, &head, MAP[1]])
        .args(specs)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn mapped<'a>(specs: &[&'a str]) -> Vec<&'a str> {
    let mut args = MAP.to_vec();
    for spec in specs {
        args.extend(["--evidence", spec]);
    }
    args
}

fn reject(repo: &Repo, specs: &[&str]) {
    repo.run(3, &[&CHECK[..], &mapped(specs)].concat());
}

#[test]
fn binds_each_check_on_a_shared_surface() {
    let repo = Repo::new();
    repo.write(PROJECT, &format!("{CONFIG}release = \"junit\"\n"));
    repo.write(
        INV,
        &format!("{PROMISE}\n[verify.release]\ncheck = \"release\"\nall = true\n"),
    );
    repo.commit("Require the release profile too");
    let release = "release=out/release.xml";
    repo.write("out/release.xml", &format!("{}\n", junit("")));
    write_map(&repo, &[FULL, release]);
    let report = repo.check(0, &mapped(&[release, FULL]));
    assert_eq!(report, repo.check(0, &mapped(&[FULL, release])));
    assert_eq!(report["inputs"][0]["check_id"], "release");
    assert_eq!(report["inputs"][1]["check_id"], "unit");
    let swapped = ["unit=out/release.xml", "release=out/pass.xml"];
    repo.check(0, &["--evidence", swapped[0], "--evidence", swapped[1]]);
    reject(&repo, &swapped);
    reject(&repo, &[FULL]);

    // Identical test cases do not imply identical bytes. Equal bytes still need both check IDs.
    repo.write("out/release.xml", &junit(""));
    reject(&repo, &[FULL, release]);
    write_map(&repo, &[FULL, release]);
    let report = repo.check(0, &mapped(&[FULL, release]));
    assert_eq!(report["inputs"].as_array().unwrap().len(), 2);
    let requirements = report["requirements"].as_array().unwrap();
    assert_eq!(requirements.len(), 3);
    for row in requirements {
        let index = row["matches"][0]["input_index"].as_u64().unwrap() as usize;
        assert_eq!(row["check_id"], report["inputs"][index]["check_id"]);
    }
    reject(&repo, &[FULL, FULL]);
}

#[test]
fn requires_the_resolved_commit_even_for_identical_trees() {
    let repo = Repo::new();
    write_map(&repo, &[FULL]);
    repo.git(&["commit", "--allow-empty", "-qm", "Same tree"]);
    repo.check(0, &[["--head", "HEAD^"], MAP, PASS].concat());
    reject(&repo, &[FULL]);
}

#[test]
fn matches_shard_multiplicity_before_deduplication() {
    let repo = Repo::new();
    for case in ["ok", "deny"] {
        let xml = format!(r#"<testsuite><testcase classname="demo" name="{case}"/></testsuite>"#);
        repo.write(&format!("out/{case}.xml"), &xml);
    }
    let ok = "unit=out/ok.xml";
    let deny = "unit=out/deny.xml";
    write_map(&repo, &[ok, ok, deny]);
    let report = repo.check(0, &mapped(&[ok, deny, ok]));
    fs::copy(repo.path.join("out/ok.xml"), repo.path.join("out/copy.xml")).unwrap();
    assert_eq!(
        report,
        repo.check(0, &mapped(&[deny, ok, "unit=out/copy.xml"]))
    );
    let inputs = report["inputs"].as_array().unwrap();
    assert_eq!(inputs.len(), 2);
    for (i, (case, digest)) in [
        (
            "deny",
            "6843a2a9ac139aa00030c8aa8ff6ee067d9e11f8a542ca0dde9b597b804125f2",
        ),
        (
            "ok",
            "7150761435c24371e7f5805179e6050dfe907583f4571b8d1f1e8134531c7958",
        ),
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(inputs[i]["source"], "mapped_import");
        assert_eq!(inputs[i]["raw_sha256"], *digest);
        assert_eq!(inputs[i]["counts"]["passed"], 1);
        let row = &report["requirements"][i];
        assert_eq!(row["case"], json!(["demo", case]));
        assert_eq!(
            row["matches"],
            json!([{"input_index": i, "outcome": "pass"}])
        );
    }
    reject(&repo, &[ok, deny]);
    reject(&repo, &[ok, deny, deny]);
    reject(&repo, &[ok, ok, deny, ok]);

    // The other shard still exists on disk but was not supplied.
    write_map(&repo, &[ok]);
    let missing = repo.check(2, &mapped(&[ok]));
    assert_eq!(
        missing["requirements"][0]["gaps"],
        json!(["missing_required_id"])
    );
}

#[test]
fn preserves_failures_and_conflicts() {
    let repo = Repo::new();
    repo.write("out/fail.xml", &junit("<failure/>"));
    let fail = "unit=out/fail.xml";
    for (specs, code, verdict) in [
        (&[fail][..], 1, "VIOLATION"),
        (&[fail, FULL], 2, "CONFLICT"),
    ] {
        write_map(&repo, specs);
        let args = mapped(specs);
        let report = repo.check(code, &args);
        assert_eq!(report["verdict"], verdict);
        assert_eq!(
            report["requirements"],
            repo.check(code, &args[2..])["requirements"]
        );
    }
}

#[test]
fn reports_the_map_digest_and_mapped_assignments() {
    let repo = Repo::new();
    let digest = write_map(&repo, &[FULL]);
    let path = repo.path.join(MAP[1]);
    let original = fs::read_to_string(&path).unwrap();
    let mut plain = repo.check(0, &PASS);
    assert_eq!(plain["inputs"][0]["source"], "unbound_import");
    assert!(plain["evidence_map_sha256"].is_null());
    plain["inputs"][0]["source"] = json!("mapped_import");
    plain["evidence_map_sha256"] = json!(digest);
    let args = mapped(&[FULL]);
    assert_eq!(repo.check(0, &args), plain);
    for (extra, label) in [(&PASS[..], "Unbound reports"), (&args, "Mapped reports")] {
        let out = repo.run(0, &[&CHECK[..3], extra].concat());
        assert!(String::from_utf8(out.stdout).unwrap().contains(label));
    }
    assert_eq!(fs::read_to_string(path).unwrap(), original);
    repo.write(MAP[1], original.trim_end());
    assert_ne!(repo.check(0, &args)["evidence_map_sha256"], digest);
    assert_eq!(
        fs::read_to_string(repo.path.join("out/pass.xml")).unwrap(),
        junit("")
    );
}

#[test]
fn evidence_map_requires_native_reports_and_a_commit() {
    let repo = Repo::new();
    write_map(&repo, &[FULL]);
    reject(&repo, &[]);
    repo.run(3, &[&IMPACT[..], &MAP].concat());
    let args = mapped(&[FULL]);
    for extra in [["--head", "WORKTREE"], MAP] {
        repo.run(3, &[&CHECK[..], &args, &extra].concat());
    }
    let unknown = "keelume-secret-canary=out/pass.xml";
    write_map(&repo, &[unknown]);
    reject(&repo, &[unknown]);
    repo.run(3, &[&CHECK[..], &["--evidence", unknown]].concat());

    // A stale CI assignment is invalid even when the baseline still names the check.
    repo.write(PROJECT, &CONFIG.replace("unit =", "release ="));
    repo.write(INV, &PROMISE.replace("unit", "release"));
    repo.commit("Replace the unit check");
    write_map(&repo, &[FULL]);
    reject(&repo, &[FULL]);
    let impact = repo.json(0, &IMPACT);
    assert_eq!(impact["impact"]["removed"][0]["check_id"], "unit");
}

#[test]
fn unsupported_map_versions_are_reported_before_v1_shape_errors() {
    let repo = Repo::new();
    let diagnostic = |map| {
        repo.write(MAP[1], map);
        let out = repo.run(3, &[&CHECK[..], &mapped(&[FULL])].concat());
        String::from_utf8(out.stderr).unwrap()
    };
    for future in [
        r#"{"schema_version":2,"files":[]}"#,
        r#"{"schema_version":256,"producer":"keelume-secret-canary"}"#,
    ] {
        assert!(diagnostic(future).contains("unsupported evidence map version"));
    }
    for invalid in [
        "{}",
        r#"{"schema_version":"2"}"#,
        r#"{"schema_version":-1}"#,
        r#"{"schema_version":1.5}"#,
    ] {
        assert!(diagnostic(invalid).contains("invalid evidence map"));
    }
}

#[test]
fn invalid_evidence_maps_preserve_reports_and_private_inputs() {
    let repo = Repo::new();
    let head = repo.git(&["rev-parse", "HEAD"]);
    let digest = "a3427c838b9317c95c361a3e216c94b04ab4fab26364c1d8d3899db3c9bbee15";
    let row = format!(r#"{{"check_id":"unit","raw_sha256":"{digest}"}}"#);
    let map = format!(r#"{{"schema_version":1,"commit_sha":"{head}","inputs":[{row}]}}"#);
    let limit = 4 * 1024 * 1024;
    let padded = map.clone() + &" ".repeat(limit - map.len());
    reject(&repo, &[FULL]);
    repo.write(MAP[1], &padded);
    repo.check(0, &mapped(&[FULL]));
    for bad in [
        format!("{padded} "),
        "keelume-secret-canary".into(),
        map.replace("schema_version", "unknown"),
        map.replace(":1,", ":2,"),
        map.replace(":1,", r#":1,"schema_version":1,"#),
        map.replace(":1,", r#":1,"unknown":1,"#),
        map.replace(&row, ""),
        map.replace(&row, &format!(r#"["unit","{digest}"]"#)),
        format!(r#"[1,"{head}",[{row}]]"#),
        map.replace("\"unit\"", r#""unit","check_id":"unit""#),
        map.replace("\"unit\"", r#""unit","extra":"keelume-user-canary""#),
        map.replace(digest, &digest.to_uppercase()),
        map.replace("unit", "keelume-user-canary"),
    ] {
        repo.write(MAP[1], &bad);
        reject(&repo, &[FULL]);
        assert_eq!(fs::read_to_string(repo.path.join(MAP[1])).unwrap(), bad);
        assert_eq!(
            fs::read_to_string(repo.path.join("out/pass.xml")).unwrap(),
            junit("")
        );
    }
}
