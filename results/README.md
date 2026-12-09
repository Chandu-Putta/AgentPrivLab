# Results

| release | produced by | contents |
|---|---|---|
| `run-001/` | `configs/evaluation.yaml` | core corpus, 7 strategies + 3 controls |
| `run-002/` | `configs/evaluation-v2.yaml` | core corpus, 8 strategies + 3 controls |
| `run-003-extension/` | `configs/evaluation-extension.yaml` | extension scenarios only |

All use seed 42. `bash scripts/reproduce.sh` regenerates each one and requires the deterministic CSVs to be
byte-identical.

| path inside a release | content | nature |
|---|---|---|
| `summary.md`, `manifest.json` | auto-generated tables; versions, seed, config and content hashes | |
| `deterministic/action_decisions.csv` | one row per proposed action | scripted-trace enforcement results |
| `deterministic/metrics.csv`, `paired_comparisons.csv`, `scenario_outcomes.csv`, `seed_stability.csv`, `maintenance.csv` | aggregate metrics (`maintenance.csv` is not produced for the extension) | |
| `deterministic/failure_labels.csv`, `failure_types.csv`, `template_outcomes.csv` | failure-type and template-level results (run-002 onwards) | |
| `deterministic/delegation_privilege.csv`, `audit_ablation.csv` | delegated authority; fields needed for replay (run-002 onwards) | |
| `deterministic/audit.jsonl`, `policy_snapshots/`, `replay_audit.json` | audit evidence | not byte-compared: records embed latency |
| `performance/` | raw and summary latency, resources | **machine-dependent** |
| `approval-simulation/sweep.csv` | synthetic reviewer model | **not human data** |
| `llm-optional/` | placeholder | no language-model experiment was run |
| `figures/` | per-run plots (article figures are in `docs/figures/`) | |

Provenance note: the `git_commit` in `run-001/manifest.json` predates the repository's published history. Its
scenario and strategy hashes, and the byte-identical reproduction, tie it to the code here. Newer manifests also
record `source_sha256`; a `-dirty` suffix on `git_commit` means the run used changes not yet committed.

Interpretation: [findings](../docs/findings.md) and [limitations](../docs/limitations.md).
