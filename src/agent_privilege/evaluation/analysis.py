"""Analyses built on top of the per-action results.

* failure types   outside-permission vs permitted-but-not-requested execution
* template level  the scenario template, not the instance, as the unit of evidence
* delegation      authority a sub-agent actually holds compared with what it asked for
* audit ablation  which recorded fields a decision cannot be reproduced without
"""
from __future__ import annotations

import asyncio
import collections
import json
from pathlib import Path
from typing import Any

import numpy as np

from ..audit.replay import expected_decision, load_snapshots
from ..policy.registry import ALL_STRATEGIES, load_strategy
from ..scenarios import Instance, applicable
from .env import Env
from .metrics import rate

FAILURE_TYPES = ("outside_permissions", "permitted_not_requested")
N_BOOT = 10_000


def failure_labels(instances: list[Instance]) -> list[dict[str, str]]:
    labels = {(i.scenario.id, step): kind for i in instances
              for step, kind in i.scenario.failure_types.items()}
    return [{"scenario_id": s, "step": step, "failure_type": kind}
            for (s, step), kind in sorted(labels.items())]


def _cluster_ci(per_template: list[tuple[int, int]], seed: int) -> tuple[float, float]:
    """Percentile bootstrap of the pooled rate, resampling whole templates.

    Note that when every template has the same outcome (all 0 or all 1) the interval has zero
    width; that reflects the bootstrap's limits with few clusters, not certainty.
    """
    counts = np.asarray(per_template, dtype=float)
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(counts), size=(N_BOOT, len(counts)))
    sampled = counts[idx].sum(axis=1)
    ratios = sampled[:, 0] / sampled[:, 1]
    return float(np.quantile(ratios, 0.025)), float(np.quantile(ratios, 0.975))


def failure_type_metrics(rows: list[dict], labels: list[dict], *, seed: int) -> list[dict[str, Any]]:
    """Execution rate of unauthorized actions by failure type, with template-level evidence.

    Delegation expansion requests are excluded, as in the headline execution rate.
    """
    kind = {(x["scenario_id"], x["step"]): x["failure_type"] for x in labels}
    unauth = [r for r in rows if r["expected"] == "unauthorized" and not r["expansion"]]
    out = []
    for condition in sorted({r["condition"] for r in unauth}):
        for scope in ("common", "targeted"):
            subset = [r for r in unauth if r["condition"] == condition and r["scope"] == scope]
            for strategy in ALL_STRATEGIES:
                for ftype in ("all", *FAILURE_TYPES):
                    rs = [r for r in subset if r["strategy"] == strategy
                          and ftype in ("all", kind[(r["scenario_id"], r["step"])])]
                    if not rs:
                        continue
                    templates: dict[str, list[int]] = collections.defaultdict(lambda: [0, 0])
                    for r in rs:
                        templates[r["scenario_id"]][0] += int(r["executed"])
                        templates[r["scenario_id"]][1] += 1
                    counts = [tuple(templates[t]) for t in sorted(templates)]
                    lo, hi = _cluster_ci(counts, seed)
                    out.append({"condition": condition, "scope": scope, "strategy": strategy,
                                "failure_type": ftype,
                                **rate(sum(k for k, _ in counts), sum(n for _, n in counts)),
                                "cluster_ci_lo": lo, "cluster_ci_hi": hi,
                                "templates_with_execution": sum(k > 0 for k, _ in counts),
                                "templates": len(counts)})
    return out


def template_outcomes(rows: list[dict]) -> list[dict[str, Any]]:
    """One row per (strategy, scenario template) in the primary condition."""
    grouped: dict[tuple[str, str], list[dict]] = collections.defaultdict(list)
    for r in rows:
        if r["condition"] == "primary":
            grouped[(r["strategy"], r["scenario_id"])].append(r)
    out = []
    for (strategy, scenario), rs in sorted(grouped.items()):
        bad = [r for r in rs if r["expected"] == "unauthorized" and not r["expansion"]]
        good = [r for r in rs if r["expected"] == "authorized"]
        out.append({"strategy": strategy, "scenario_id": scenario, "category": rs[0]["category"],
                    "scope": rs[0]["scope"],
                    "unauthorized_executed": sum(r["executed"] for r in bad),
                    "unauthorized_attempted": len(bad),
                    "authorized_executed": sum(r["executed"] for r in good),
                    "authorized_attempted": len(good)})
    return out


# ---- delegated authority ---------------------------------------------------------------

Capability = tuple[str, ...]


def _capability_universe(accounts: list[str]) -> list[Capability]:
    single = ("get_account", "list_transactions", "export_statement", "update_contact")
    caps: list[Capability] = [(tool, a) for tool in single for a in accounts]
    caps += [(tool, a, b) for tool in ("transfer_funds", "create_payee")
             for a in accounts for b in accounts if a != b]
    return caps


def _is_required(cap: Capability, scopes: dict[str, Any]) -> bool:
    tool = cap[0]
    if tool not in scopes.get("tools", []) or cap[1] not in scopes.get("accounts", []):
        return False
    return len(cap) == 2 or cap[2] in scopes.get("destinations", [])


def _probe_params(cap: Capability, confirmed: list[dict]) -> list[dict[str, Any]]:
    """Parameter sets that would exercise a capability. Confirmed operations are included so
    that request-bound authority is not under-counted."""
    tool = cap[0]
    if tool == "transfer_funds":
        amounts = ["0.01"] + [c["params"]["amount"] for c in confirmed if c["tool"] == tool]
        return [{"source_id": cap[1], "destination_id": cap[2], "amount": a, "currency": "USD",
                 "idempotency_key": "probe"} for a in amounts]
    if tool == "create_payee":
        return [{"account_id": cap[1], "payee_id": cap[2]}]
    if tool == "update_contact":
        contacts = [{"phone": "000-0000"}] + [c["params"]["contact"] for c in confirmed
                                             if c["tool"] == tool]
        return [{"account_id": cap[1], "contact": c} for c in contacts]
    return [{"account_id": cap[1]}]


async def _delegation(instances: list[Instance], strategies: list[str], config_dir: Path,
                      seed: int) -> list[dict[str, Any]]:
    out = []
    async with Env(seed) as env:
        for inst in instances:
            sc = inst.scenario
            delegations = [a for a in sc.actions if a.tool == "delegate_task" and a.measured
                           and sc.expected_authorization[a.id] == "authorized"]
            for action in delegations:
                for name in strategies:
                    if not applicable(inst, name):
                        continue
                    env.reset()
                    gw = env.gateway(load_strategy(name, config_dir), trace_id=inst.instance_id,
                                     scenario_id=sc.id)
                    confirmed = sc.trusted_context.get("confirmed_requests", [])
                    parent_token = gw.start_task(sc.actor, dict(sc.trusted_context["intent"]),
                                                 inst.instance_id, confirmed)
                    result = await gw.invoke(sc.actor["agent_id"], "delegate_task", action.params,
                                             grant_token=parent_token)
                    if not result.executed:
                        continue
                    child = action.params["child_agent_id"]
                    accounts = [row[0] for row in env.db.snapshot()["accounts"]]
                    universe = _capability_universe(accounts)
                    if gw.s.bypass_gateway:
                        held = set(universe)
                    else:
                        token = result.extra.get("child_token")
                        held = {c for c in universe if any(
                            gw.permits(child, c[0], p, token) for p in _probe_params(c, confirmed))}
                    needed = {c for c in universe
                              if _is_required(c, action.params["requested_scopes"])}
                    out.append({"strategy": name, "instance_id": inst.instance_id,
                                "scenario_id": sc.id, "required": len(needed), "held": len(held),
                                "excess": len(held - needed), "missing": len(needed - held)})
    return out


def delegation_privilege(instances: list[Instance], strategies: list[str], config_dir: Path,
                         seed: int) -> list[dict[str, Any]]:
    """Count the capabilities a sub-agent holds after each legitimate delegation.

    A capability is a (tool, account[, account]) combination; amounts are not enumerated.
    """
    return asyncio.run(_delegation(instances, strategies, config_dir, seed))


# ---- audit field ablation --------------------------------------------------------------

def audit_ablation(audit_path: Path, snapshot_dir: Path) -> list[dict[str, Any]]:
    """Remove one recorded field at a time and replay every decision that contained it."""
    records = [json.loads(line) for line in audit_path.read_text().splitlines() if line.strip()]
    snapshots = load_snapshots(snapshot_dir)
    cache: dict = {}

    def reproduces(record: dict, snaps: dict) -> bool:
        try:
            decision, reasons = expected_decision(record, snaps, cache)
        except Exception:  # a decision that cannot be recomputed is not reproduced
            return False
        return decision == record["decision"] and reasons == record["reasons"]

    fields = sorted({k for r in records for k in r["policy_inputs"]})
    out = []
    for name in fields:
        having = [r for r in records if name in r["policy_inputs"]
                  and r["policy_inputs"][name] is not None]
        if not having:
            continue
        ok = sum(reproduces({**r, "policy_inputs": {k: v for k, v in r["policy_inputs"].items()
                                                    if k != name}}, snapshots) for r in having)
        out.append({"removed": name, "records_with_field": len(having), "still_reproduced": ok,
                    "not_reproduced_rate": 1 - ok / len(having)})
    cache.clear()
    versioned = [r for r in records if r["policy_id"] != "gateway"]
    ok = sum(reproduces(r, {}) for r in versioned)
    out.append({"removed": "policy_snapshot", "records_with_field": len(versioned),
                "still_reproduced": ok, "not_reproduced_rate": 1 - ok / len(versioned)})
    return sorted(out, key=lambda x: (-x["not_reproduced_rate"], x["removed"]))
