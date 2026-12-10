# Adapter contracts

Use the receipt protocol to bring evidence from an existing tool into Keelume. Use the report protocol for a CI bot, IDE, or host completion hook. Both exchange plain JSON and work independently of the implementation language. A new built-in format or backend plugs into a Rust port.

## Protocols for external tools

The Stage 0 workspace freezes two version 1 JSON contracts. Its CLI ships help, version and `doctor`. External evidence intake and gating ship in Stage 2. The JSON files linked below are complete examples exercised by the model tests.

| Direction | Tested example | What the example establishes |
| --- | --- | --- |
| Tool to Keelume | [Receipt v1](../crates/keelume-model/tests/golden/receipt-v1.json) | One run observed `booking::limit` on the web surface of a specific product tree. |
| Keelume to a consumer | [Report v1](../crates/keelume-model/tests/golden/report-v1.json) | The web observation survives a merge with the same tree and execution tuple. The kiosk still lacks its own required ID. The aggregate is `INCOMPLETE` (2). |

**Writing a receipt.** Retain the producer commit, product tree, policy digest, run ID and SHA-256 of the exact original bytes. Record the execution tuple in `execution_env` using the check ID, command digest, OS, architecture and tool version. Each result names its surface and observed locator. Use `null` for a missing measurement and numeric zero for a measured zero. In Stage 2 use `keelume check --evidence receipt:receipt.json --format json` to ingest a receipt. Counts alone cannot identify a required case or discharge a second surface.

**Reading a report.** Inspect the trust tier, governance changes, policy digest, counts and product tree first. Inspect each obligation's required IDs, evidence method (`none`, `direct` or `reused`), evidence references, typed gaps and any conflict. A conflict carries both witness chains and their overlap. An unaffected sibling keeps its result. The process exits 0 for a verified pass, 1 for a violation, 2 for incomplete or conflicting evidence, and 3 for a configuration error. A non-release `check` may return `OBSERVED` with exit 0 only when explicitly called with `--allow-unconfigured` for unconfigured observation. A gating consumer requires `PASS`. A successful `doctor` is an informational platform probe.

**Decoding at the boundary.** Pass original UTF-8 JSON bytes to `EvidenceReceipt::from_json` or `Report::from_json`. A generic map can discard duplicate keys before the decoder sees them. Both entry points bound the raw input to 4 MiB and 128 container levels, inspect the top-level numeric `schema_version` before interpreting version-specific fields, and reject duplicate keys and unknown v1 fields. The post-audit examples establish the public v1 baseline. An input copied from the earlier development preview lacks the required provenance. Regenerate it from the original tool output and run metadata. Future incompatible wire changes require a new schema version.

Keelume runs offline with zero telemetry. Identify product files by forward-slash workspace-relative paths and governance records by logical ID. Apply this to successful output, malformed-input diagnostics, receipts, and governance writes. Keep OS accounts, absolute paths, governance-root settings and environment values out of serialized data. External tool output can contain all of these. Extract validated fields, supply safe diagnostics, and keep raw logs and host-specific errors out of findings. The CLI path adapter owns normalization before a value reaches a renderer or writer.

## Built-in adapters

The six traits live in `keelume_core::ports`. The CLI selects a registered implementation and owns the I/O around pure operations. Stage 0 wires the Git probe and text rendering into the CLI composition root. Other built-ins below belong to the later stages identified in the requirements.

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
