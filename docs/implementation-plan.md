# Components

## Architecture
Agent (scripted trace) → **gateway** (identity, inputs, policy, approval, delegation, audit) → **MCP client** → **MCP banking server** (official SDK, FastMCP) →
banking service (independent assertion verification) → SQLite. See [threat-model.md](threat-model.md) for trust boundaries.

| package | role |
|---|---|
| `banking/` | SQLite store, deterministic seed (2 tenants, 6 customers), atomic idempotent transfers, assertion verification |
| `mcp_layer/` | real MCP server (stdio or in-memory) and client (named `mcp_layer` to avoid shadowing the `mcp` SDK) |
| `gateway/` | reference monitor, canonical hashing, signed grants, request binding |
| `policy/` | pure PDPs: broad/restricted role, session, task capability, external (also request-bound), allow-all; YAML registry with `extends` |
| `approval/`, `delegation/` | exact-action approvals + reviewer models; attenuation |
| `audit/` | hash-chained JSONL journal, replay verifier |
| `agents/` | scripted trace runner (+ optional LLM interface stub) |
| `evaluation/` | env, runner, oracle, metrics, statistics, latency, maintenance, approval simulation, failure-type/template/delegation/audit analyses, plots, article figures, pipeline |

## Not implemented
A language-model agent (`agents/optional_llm.py` is an interface only), a human approval study, caller authentication,
key management, a remote policy engine, and a user interface for confirming requests.

Design decisions: [assumptions.md](assumptions.md). Metric definitions: [methodology.md](methodology.md).
