#!/usr/bin/env bash
# Regenerate every published deterministic result and compare it with the committed release.
# Usage: bash scripts/reproduce.sh [output_root]
# Deterministic CSVs must be byte-identical. audit.jsonl and timing files are machine-dependent
# (latency is recorded inside audit records) and are not compared, so timing is not re-run here.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-results/reproduction}"

uv sync --locked
uv run ruff check src tests
uv run pytest -q
uv run agent-privilege scenarios validate --sets legitimate,attacks,extension | head -1

rm -rf "$OUT"
status=0
for pair in run-001:evaluation run-002:evaluation-v2 run-003-extension:evaluation-extension; do
  run="${pair%%:*}"
  config="configs/${pair##*:}.yaml"
  echo "== $run ($config)"
  uv run agent-privilege evaluate --config "$config" --seed 42 --output "$OUT/$run" --skip-performance
  uv run agent-privilege replay-audit --input "$OUT/$run/deterministic/audit.jsonl"
  # Compare every CSV that the published release contains.
  for ref in "results/$run"/deterministic/*.csv "results/$run"/approval-simulation/*.csv; do
    [ -e "$ref" ] || continue
    rel="${ref#"results/$run/"}"
    if cmp -s "$ref" "$OUT/$run/$rel"; then echo "identical: $run/$rel"
    else echo "DIFFERS:   $run/$rel"; status=1; fi
  done
done
[ "$status" -eq 0 ] && echo "All published results reproduced." || echo "Reproduction FAILED."
exit $status
