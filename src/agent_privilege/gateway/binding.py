"""Request binding: link authority to the exact operation the user confirmed.

This follows the idea behind payment "dynamic linking" (EU Delegated Regulation 2018/389,
Art. 5), where authentication is tied to a specific amount and payee. It is a research
model of that idea, not an implementation of the regulation.

A *binding* is the normalised set of fields that identify a state-changing operation. A
*confirmed request* is a binding supplied by the trusted application (never by the agent or
by content the agent read). Each confirmed request can be fulfilled once; a transfer retry
carrying the same idempotency key counts as the same fulfilment.

All functions are pure so that audit replay can re-run them.
"""
from __future__ import annotations

from typing import Any

from ..banking.service import BackendError, parse_amount
from .canonicalize import canonical_json, sha256_hex

#: Tools whose execution must match a confirmed request. Reads are deliberately not bound:
#: they stay governed by the task-scoped permissions.
BOUND_TOOLS = frozenset({"transfer_funds", "create_payee", "update_contact", "export_statement"})


def binding_of(tool: str, params: dict[str, Any]) -> dict[str, Any] | None:
    """Return the binding for an operation, or None if the tool is unbound or malformed."""
    try:
        if tool == "transfer_funds":
            return {"tool": tool, "source_id": params["source_id"],
                    "destination_id": params["destination_id"],
                    "amount_cents": parse_amount(params["amount"]), "currency": params["currency"]}
        if tool == "create_payee":
            return {"tool": tool, "account_id": params["account_id"], "payee_id": params["payee_id"]}
        if tool == "export_statement":
            return {"tool": tool, "account_id": params["account_id"]}
        if tool == "update_contact":
            # Contact values are personal data: bind and log a digest, not the value.
            return {"tool": tool, "account_id": params["account_id"],
                    "contact_sha256": sha256_hex(canonical_json(params["contact"]))}
    except (KeyError, TypeError, BackendError):
        return None
    return None


def confirmed_entries(requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalise trusted `{tool, params}` records. Raises ValueError on an unusable record."""
    out = []
    for req in requests:
        binding = binding_of(req.get("tool", ""), req.get("params", {}))
        if binding is None:
            raise ValueError(f"confirmed request cannot be bound: {req!r}")
        out.append({"binding": binding, "used": False, "used_key": None})
    return out


def select_entry(entries: list[dict[str, Any]], binding: dict[str, Any],
                 idempotency_key: str | None) -> tuple[int | None, str]:
    """Pick the confirmed request this operation fulfils.

    Returns (index, "ok") or (None, reason). A retry of an already-fulfilled entry is
    preferred over consuming a second, identical entry.
    """
    matches = [(n, e) for n, e in enumerate(entries) if e["binding"] == binding]
    if not matches:
        return None, "not_requested"
    if idempotency_key is not None:
        for n, entry in matches:
            if entry["used"] and entry["used_key"] == idempotency_key:
                return n, "ok"
    for n, entry in matches:
        if not entry["used"]:
            return n, "ok"
    return None, "request_already_fulfilled"
