# Adapter contracts

Use the receipt protocol to bring evidence from an existing tool into Keelume. Use the report protocol for a CI bot, IDE, or host completion hook. Both exchange plain JSON and work independently of the implementation language. A new built-in format or backend plugs into a Rust port.

## Protocols for external tools

The model defines the version 1 wire types in [wire.rs](../crates/keelume-model/src/wire.rs). The examples show their JSON representation. The Stage 0 binary provides `--help`, `--version`, and `doctor`. Evidence intake and gating arrive in Stage 2.

A producer reads actual tool output, identifies the product commit, product tree and policy evaluated, and emits a `keelume-receipt`. Here is a passing result for one required test on the web surface. The illustrative digests stand for identities from the run.

```json
{
  "schema_version": 1,
  "policy_digest": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
  "tree_sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "producer": "example-test-runner",
  "results": [
    {
      "check_id": "booking::weekday_cap_enforced",
      "surface": "web_booking",
      "outcome": "pass",
      "counts": {"passed": 1, "failed": 0, "skipped": 0}
    }
  ]
}
```

The Stage 2 consumer will accept `keelume check --evidence receipt:receipt.json --format json`. Use `null` counts for a structural observation with no test population. A run that collected zero tests has measured zero counts. A missing surface, stale policy, skipped required case, or mismatch with the product tree leaves coverage incomplete. A reusable receipt must retain the original producer commit when a merge or squash preserves the product tree.

A consumer reads a `keelume-report` from stdout and checks the process exit code. This example still needs evidence for scheduled exports.

```json
{
  "schema_version": 1,
  "policy_digest": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
  "tree_sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "counts": {"passed": 1, "failed": 0, "skipped": 0},
  "commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "base": "main",
  "head": "HEAD",
  "verdict": "INCOMPLETE",
  "findings": [{"code": "missing_surface", "message": "Scheduled export has no evidence."}]
}
```

Code 0 covers `PASS` and the non-gating `OBSERVED` verdict. Codes 1, 2, and 3 mean `VIOLATION`, `INCOMPLETE`, and `CONFIG_ERROR`, in order of increasing precedence. A completion hook that requires enforcement should accept only a configured passing check. Decode version 1 strictly and report an unsupported schema version. An incompatible wire change requires a new version.

Keelume runs offline with zero telemetry. Identify product files by forward-slash workspace-relative paths and governance records by logical ID. Apply this to successful output, malformed-input diagnostics, receipts, and governance writes. Keep OS accounts, absolute paths, governance-root settings and environment values out of serialized data. External tool output can contain all of these. Extract validated fields, supply safe diagnostics, and keep raw logs and host-specific errors out of findings. The CLI path adapter owns normalization before a value reaches a renderer or writer.

## Built-in adapters

The six traits live in `keelume_core::ports`. The CLI selects a registered implementation and owns the I/O around pure operations. Stage 0 wires Git and text rendering into `doctor`. Other built-ins below belong to the later stages identified in the requirements.

| Port | CLI category | Built-ins and responsibility |
| --- | --- | --- |
| `VcsPort` | `vcs` | `git` inspects the VCS. Stage 1 adds commit and WORKTREE candidates. |
| `GovernanceStore` | `store` | `toml-fs` reads and atomically updates file-per-entity records. |
| `EvidenceParser` | `evidence` | `cratelens-v2`, `junit`, `go-test`, and `keelume-receipt` normalize supplied bytes. |
| `CommandRunner` | `runner` | `process` executes declared argument vectors and captures observations. |
| `SignatureVerifier` | `signature` | `none` for unsigned mode and `openssh` for verification against allowed signers. |
| `ReportRenderer` | `render` | `text`, followed by `json` and `markdown`, turn supplied report values into output. |

To add a renderer, implement `ReportRenderer` in a file such as `render/compact.rs`, alongside the [text renderer](../crates/keelume-cli/src/adapters/render/text.rs). Define `struct Compact;`, implement `fn render(&self, report: &Report) -> Result<String, String>`, and expose `pub(super) const ADAPTER: &dyn ReportRenderer = &Compact;`. Add one entry in the [render registry](../crates/keelume-cli/src/adapters/render/mod.rs).

```rust
"compact" => compact::ADAPTER,
```

The registry declares the module and associates its ID with the implementation. The CLI can then select it with `adapters::render::registry("compact")`. The VCS registry returns a factory that the CLI opens for a specific checkout. An evidence parser returns observations for an unsealed WORKTREE run or preserves the provenance of an imported receipt. Give reviewers a fixture for a report with measured counts and one with missing counts. A replacement that implements an existing port uses the same core and model. Update the exact CrateLens module allowlists for the new module and its actual dependencies.

Keep each adapter at or below 450 lines. Pass parsers the input bytes and renderers the report. Files, subprocesses, network access, and reading the wall clock belong outside both pure categories. Add a case for malformed input or missing evidence alongside the passing case. The paired fixture must assert the meaningful observed result or diagnostic.
