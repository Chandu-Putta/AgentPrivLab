"""Failure-type, template-level, delegation and audit-ablation analyses."""
from pathlib import Path

from agent_privilege.audit.journal import AuditJournal
from agent_privilege.evaluation import analysis
from agent_privilege.evaluation.env import CONFIG_DIR
from agent_privilege.evaluation.runner import run_matrix
from agent_privilege.policy.registry import load_config
from agent_privilege.scenarios import load_instances

SCEN = Path(__file__).resolve().parents[2] / "scenarios"


def _row(scenario, executed, step="s1"):
    return {"condition": "primary", "scope": "common", "strategy": "external_policy",
            "scenario_id": scenario, "step": step, "expected": "unauthorized", "expansion": False,
            "executed": executed}


def test_failure_types_are_counted_per_template():
    rows = [_row("X", True), _row("X", True), _row("Y", False)]
    labels = [{"scenario_id": s, "step": "s1", "failure_type": "outside_permissions"}
              for s in ("X", "Y")]
    out = {r["failure_type"]: r for r in analysis.failure_type_metrics(rows, labels, seed=1)}
    assert (out["all"]["k"], out["all"]["n"]) == (2, 3)
    assert (out["all"]["templates_with_execution"], out["all"]["templates"]) == (1, 2)
    assert out["all"]["cluster_ci_lo"] == 0.0 and out["all"]["cluster_ci_hi"] == 1.0
    assert "permitted_not_requested" not in out


def test_only_attenuation_gives_a_sub_agent_exactly_what_it_asked_for():
    instances = [i for i in load_instances(SCEN) if i.scenario.id.startswith("A16")]
    strategies = ["task_capability", "external_policy", "delegated_attenuation", "broad_role"]
    rows = analysis.delegation_privilege(instances, strategies, CONFIG_DIR, 42)
    excess = {s: {r["excess"] for r in rows if r["strategy"] == s} for s in strategies}
    assert excess["delegated_attenuation"] == {0}
    assert min(excess["task_capability"]) > 0 and min(excess["external_policy"]) > 0
    assert min(excess["broad_role"]) > max(excess["external_policy"])
    assert all(r["missing"] == 0 for r in rows)


def test_audit_ablation_identifies_fields_replay_depends_on(tmp_path):
    import json

    audit = tmp_path / "audit.jsonl"
    instances = [i for i in load_instances(SCEN) if i.scenario.id.startswith(("L02", "A04"))]
    run_matrix(SCEN, ["external_policy"], instances=instances, journal=AuditJournal(audit))
    snapshots = tmp_path / "snapshots"
    snapshots.mkdir()
    (snapshots / "external_policy.json").write_text(
        json.dumps(load_config("external_policy", CONFIG_DIR)))
    result = {r["removed"]: r["not_reproduced_rate"]
              for r in analysis.audit_ablation(audit, snapshots)}
    assert result["intent"] == 1.0 and result["policy_snapshot"] == 1.0
    assert result["agent_id"] == 0.0
