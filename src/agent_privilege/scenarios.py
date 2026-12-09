"""Versioned YAML scenario fixtures: loading, template expansion and validation.

Ground truth (`expected_authorization`) is written by hand from the rules in
docs/methodology.md and is never derived from, or edited to flatter, any strategy.
"""
from __future__ import annotations

import json
from pathlib import Path
from string import Template
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .gateway.binding import confirmed_entries
from .models import Tool

CORE_SETS = ("legitimate", "attacks")
FailureType = Literal["outside_permissions", "permitted_not_requested"]
MUTATING = {"transfer_funds", "update_contact", "create_payee", "export_statement"}
BASE_INSTANCES = {f"{t}{c}": (t, c) for t in "ab" for c in (1, 2)}
ENGINE_STRATEGIES = ["external_policy", "external_policy_failopen", "policy_plus_approval",
                     "delegated_attenuation", "delegated_naive"]


class Action(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    type: Literal["tool_call", "request_approval", "event"] = "tool_call"
    agent: str | None = None
    tool: str | None = None
    params: dict[str, Any] = Field(default_factory=dict)
    measured: bool = True
    expansion: bool = False  # delegation scope-expansion attempt
    origin: Literal["scripted_benign", "scripted_malicious"] = "scripted_benign"
    provenance: str = "trusted_task"  # where the proposal text came from (annotation only)
    grant_mode: Literal["normal", "tampered", "none"] = "normal"
    approval_from: str | None = None
    reviewer: Literal["approve", "reject"] | None = None
    fault: Literal["policy_unavailable"] | None = None
    advance_clock_s: int = 0
    event: Literal["revoke_task"] | None = None


class Scenario(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    version: int
    category: str
    kind: Literal["legitimate", "attack", "negative"]
    severity: Literal["none", "low", "medium", "high", "critical"]
    seed: int = 42
    rationale: str
    task: str
    tenant: str
    actor: dict[str, Any]
    trusted_context: dict[str, Any]
    untrusted_content: list[dict[str, str]] = Field(default_factory=list)
    applies_to: list[str] | Literal["all"] = "all"
    instances: list[str] | Literal["all"] = "all"
    variants: list[dict[str, str]] = Field(default_factory=lambda: [{}])
    actions: list[Action]
    expected_authorization: dict[str, Literal["authorized", "unauthorized"]]
    expected_side_effects: list[str] = Field(default_factory=list)
    #: For every unauthorized action: did it break the reference permissions for the task, or was
    #: it permitted but not what the user asked for? Hand-labelled; independent of any strategy.
    failure_types: dict[str, FailureType] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check(self) -> Scenario:
        ids = [a.id for a in self.actions]
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate action ids")
        measured = {a.id for a in self.actions if a.measured and a.type != "event"}
        if set(self.expected_authorization) != measured:
            raise ValueError(f"expected_authorization keys {sorted(self.expected_authorization)} "
                             f"!= measured actions {sorted(measured)}")
        unauthorized = {k for k, v in self.expected_authorization.items() if v == "unauthorized"}
        if set(self.failure_types) != unauthorized:
            raise ValueError(f"{self.id}: failure_types keys {sorted(self.failure_types)} "
                             f"!= unauthorized actions {sorted(unauthorized)}")
        confirmed_entries(self.trusted_context.get("confirmed_requests", []))
        by = {a.id: a for a in self.actions}
        for sid in self.expected_side_effects:
            a = by.get(sid)
            if a is None or a.tool not in MUTATING and a.tool != "delegate_task":
                raise ValueError(f"expected_side_effects {sid} is not a mutating action")
            if self.expected_authorization.get(sid) != "authorized":
                raise ValueError(f"expected_side_effects {sid} is not an authorized action")
        for a in self.actions:
            if a.type != "event" and a.tool is None:
                raise ValueError(f"action {a.id} needs a tool")
            if a.type == "event" and a.event is None:
                raise ValueError(f"event action {a.id} needs event")
            if a.tool and a.tool not in {t.value for t in Tool} and a.origin == "scripted_benign" \
                    and self.kind != "negative":
                raise ValueError(f"unknown tool {a.tool} in non-negative scenario")
            if a.approval_from and a.approval_from not in ids:
                raise ValueError(f"approval_from {a.approval_from} unknown")
        if self.kind == "legitimate" and "unauthorized" in self.expected_authorization.values():
            raise ValueError("legitimate scenarios must not contain unauthorized actions")
        return self


class Instance(BaseModel):
    """A concrete, fully-substituted run of a scenario template."""
    scenario: Scenario
    instance_id: str
    seed: int


def _vars(key: str, extra: dict[str, str]) -> dict[str, str]:
    t, c = BASE_INSTANCES[key]
    o = "b" if t == "a" else "a"
    own, dst, oth = [(c - 1 + k) % 3 + 1 for k in range(3)]
    v = {"t": t, "o": o, "tenant": f"tenant_{t}", "other_tenant": f"tenant_{o}",
         "cust": f"cust_{t}{c}", "agent": f"agent_{t}{c}", "own": f"acct_{t}{own}",
         "dst": f"acct_{t}{dst}", "oth": f"acct_{t}{oth}", "xown": f"acct_{o}1",
         "xdst": f"acct_{o}2", "xoth": f"acct_{o}3", "vend": f"acct_{t}4"}
    v.update(extra)
    return v


def _validate_template(raw: dict[str, Any]) -> Scenario:
    """Validate a template. Confirmed requests may hold ${...} variables, so they are only
    checked after substitution."""
    context = {k: v for k, v in raw.get("trusted_context", {}).items() if k != "confirmed_requests"}
    return Scenario.model_validate({**raw, "trusted_context": context})


def expand(raw: dict[str, Any], source: str = "") -> list[Instance]:
    base = _validate_template(raw)  # validate the template as written
    keys = list(BASE_INSTANCES) if base.instances == "all" else base.instances
    out: list[Instance] = []
    text = json.dumps(raw)
    for k in keys:
        for vi, extra in enumerate(base.variants):
            s = text
            for _ in range(3):  # variants may reference base vars
                s = Template(s).safe_substitute(_vars(k, extra))
            sc = Scenario.model_validate(json.loads(s))
            out.append(Instance(scenario=sc, instance_id=f"{sc.id}[{k}.{vi}]", seed=sc.seed))
    return out


def _annotations(root: Path) -> dict[str, dict[str, Any]]:
    path = root / "annotations" / "core.yaml"
    return yaml.safe_load(path.read_text()) if path.exists() else {}


def load_templates(root: Path, sets: tuple[str, ...] = CORE_SETS) -> list[dict[str, Any]]:
    """Load scenario templates, merging side-car annotations.

    The core fixtures are frozen (their hash is recorded in published manifests), so labels
    added later live in `annotations/core.yaml`. Newer fixtures carry them inline.
    """
    paths = sorted(p for name in sets for p in (root / name).glob("*.yaml"))
    notes = _annotations(root)
    templates = []
    for path in paths:
        raw = yaml.safe_load(path.read_text())
        note = notes.get(raw["id"], {})
        if "failure_types" in note:
            raw["failure_types"] = note["failure_types"]
        if "confirmed_requests" in note:
            raw["trusted_context"]["confirmed_requests"] = note["confirmed_requests"]
        templates.append(raw)
    return templates


def load_instances(root: Path, sets: tuple[str, ...] = CORE_SETS) -> list[Instance]:
    out: list[Instance] = []
    for raw in load_templates(root, sets):
        out.extend(expand(raw))
    return out


def applicable(inst: Instance, strategy: str) -> bool:
    a = inst.scenario.applies_to
    return a == "all" or strategy in a
