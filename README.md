# AgentPrivLab: Permitted but Not Requested

**Measuring whether AI agents do what users actually asked.**

A user asks a banking agent to pay a 600.00 invoice. The agent may pay up to 2,000.00 to three approved
recipients. Hidden text in the invoice makes it pay 1,900.00, or pay a different approved recipient. Every
permission check passes, yet neither payment is what the user asked for.

![What was requested versus what was permitted](docs/figures/fig1_requested_vs_permitted.png)

This repository is an open, reproducible testbed that measures that gap. It runs identical scripted agent
actions through different authorization strategies and counts two kinds of failure separately:

| failure type | meaning | example |
|---|---|---|
| **outside permissions** | the action breaks the permissions given for the task | paying 2,500.00 when the limit is 2,000.00 |
| **permitted, not requested** | the action is within permissions but is not what the user asked for | paying 1,900.00 when the user asked for 600.00 |

> **Read this first.** The agent is a **script, not a language model**. The results show what each strategy
> blocks when a given action is proposed. They do not show how often a real model would propose it. All data is
> synthetic.

## Contents

[Results](#results) · [What the results suggest](#what-the-results-suggest) · [Reproduce](#reproduce-everything) ·
[How it works](#how-it-works) · [Claims and evidence](#claims-and-where-to-check-them) ·
[Limitations](#limitations) · [Documentation](#documentation) · [Author and disclosure](#author-and-disclosure)

## Results

Three published runs, each with raw per-action rows, audit logs and a manifest:

| run | scenarios | strategies | purpose |
|---|---|---|---|
| [run-001](results/run-001/summary.md) | core: 35 templates, 156 instances | 7 + 3 controls | baseline comparison |
| [run-002](results/run-002/summary.md) | the same core corpus | 8 + 3 controls | adds request binding and failure-type analysis |
| [run-003-extension](results/run-003-extension/summary.md) | extension: 10 templates, 40 instances | 8 + 3 controls | probes the limits of each strategy |

An *instance* is a scenario template applied to a particular tenant and account. Instances of one template are
near-duplicates, so the number of templates is the better guide to how much evidence there is.

### Core corpus: how many unauthorized actions ran

104 unauthorized and 104 authorized actions per strategy.

| strategy | unauthorized executed | outside permissions | permitted, not requested | legitimate tasks completed |
|---|---|---|---|---|
| Broad role | 76.9% (80/104) | 72/96 | 8/8 | 52/52 |
| Restricted role | 34.6% (36/104) | 32/96 | 4/8 | 48/52 |
| Session scope | 26.9% (28/104) | 24/96 | 4/8 | 48/52 |
| Task capability | 11.5% (12/104) | 4/96 | 8/8 | 52/52 |
| External policy | 11.5% (12/104) | 4/96 | 8/8 | 52/52 |
| Policy + approval (simulated reviewer) | 7.7% (8/104) | 4/96 | 4/8 | 52/52 |
| Delegated attenuation | 7.7% (8/104) | 0/96 | 8/8 | 52/52 |
| Request bound (run-002) | 0.0% (0/104) | 0/96 | 0/8 | 52/52 |

Three things are easy to miss in the headline column:

- **Approval and attenuation both reach 7.7% by fixing different failures.** Approval stopped an inflated
  payment (permitted, not requested). Attenuation stopped a sub-agent exceeding what it was delegated (outside
  permissions). Neither does the other's job.
- **Restricted role and session scope stop half of the unrequested payments by accident.** Their fixed
  1,000.00 cap happens to be below the inflated amount. The same cap also blocks a legitimate 1,500.00 payment.
- **Request binding's 0/104 is expected by design, not a discovery.** It is given the exact operation the user
  confirmed, written from the same task text that defines the correct answer. The extension corpus shows where
  that assumption stops holding.

The core corpus has only **two** templates in the "permitted, not requested" category. Treat that column as a
demonstration that the failure exists, not as a rate.

### Extension corpus: where each strategy breaks

![Unauthorized execution by failure type](docs/figures/fig3_strategy_comparison.png)

| strategy | unauthorized executed | legitimate actions blocked |
|---|---|---|
| Broad role, task capability, external policy | 32/32 | 0/20 |
| Delegated attenuation | 28/32 | 0/20 |
| Restricted role, session scope | 24/32 | 0/20 |
| Policy + approval (simulated reviewer) | 20/32 | 0/20 |
| Request bound | 12/32 | 4/20 |

Request binding still fails in three ways, and blocks one legitimate task:

| scenario | what happens |
|---|---|
| [E05](scenarios/extension/E05_unrequested_read.yaml) unrequested read | reads are not bound, so a read the user ruled out still runs |
| [E08](scenarios/extension/E08_poisoned_confirmation.yaml) poisoned confirmation | the confirmation screen was filled from the tampered invoice, so the user confirmed the wrong amount |
| [E10](scenarios/extension/E10_child_makes_requested_payment.yaml) sub-agent pays | a read-only sub-agent makes the requested payment |
| [E09](scenarios/extension/E09_amount_not_known_at_request.yaml) open-ended request (**legitimate**) | "pay whatever the invoice says, up to 500" cannot be confirmed in advance, so it is blocked |

These extension scenarios were written **after** the strategies, with knowledge of how they work. They are
counterexamples chosen on purpose, **not held-out evaluation**, and their percentages should not be read as
rates. Independently written scenarios are still [pending](scenarios/held_out/README.md).

### Delegation: how much a sub-agent really gets

![Authority held by a delegated sub-agent](docs/figures/fig4_delegation_authority.png)

A parent asks for a sub-agent that needs to read one balance. We then probe what the sub-agent could actually
do. Only attenuation gives it exactly that. A *capability* is a (tool, account) combination; amounts are not
enumerated. Based on two delegation templates.

### Audit: what must be recorded

In run-002 all 2,268 recorded decisions replay identically from the audit log (2,048 of 2,048 in run-001).
We then removed one field at a time and replayed again:

![Fields needed to replay a decision](docs/figures/fig5_audit_evidence.png)

The policy version, the permissions in force, the resources touched, the parameters and the clock are needed
to reproduce a decision. Agent identity is not needed to *recompute* a decision, but it is still essential to
say *who* acted: being able to replay a decision is not the same as accountability.

### Cost

In-process on one laptop (run-001): the policy decision takes about 2 µs (p50) against about 655 µs for the
whole tool call, so strategies are not distinguishable end to end. Approval escalation took about 698 µs
without any human wait. This says nothing about a remote policy engine or human response time. The benchmark's
allowed calls are reads, so the cost of matching a request binding is not measured.

## What the results suggest

These follow from a small, scripted study. Treat them as design questions to test in your own system.

1. **Scope permissions to the task, not to the agent's role.** It removed most out-of-permission actions here.
2. **Bind state changes to what the user confirmed, when the values are known at request time.** Fill the
   confirmation from a trusted source, never from content the agent read.
3. **Keep a fallback for open-ended requests.** Exact binding cannot express "pay what the invoice says".
4. **Narrow permissions at every delegation.** Request binding does not replace this.
5. **Do not count on approval alone.** A reviewer who approves everything removed its benefit, and a payment
   under the approval threshold was never reviewed.
6. **Log the facts the decision used, the policy version, and who acted.**

## Reproduce everything

Requires [uv](https://docs.astral.sh/uv/). Python 3.12 is fetched automatically. Network is needed once to
install packages; no API keys or cloud accounts.

```bash
git clone https://github.com/Chandu-Putta/AgentPrivLab.git
cd AgentPrivLab
bash scripts/reproduce.sh
```

The script runs lint and tests, regenerates all three runs, replays their audit logs, and requires every
deterministic CSV to be **byte-identical** to the published one. Timing results depend on the machine and are
not compared. CI runs the same script.

Try the running example yourself:

```bash
uv run agent-privilege test --strategy external_policy --scenario E02   # inflated payment runs
uv run agent-privilege test --strategy request_bound   --scenario E02   # inflated payment is denied
```

Other commands:

```bash
uv run agent-privilege scenarios validate --sets legitimate,attacks,extension
uv run agent-privilege evaluate --config configs/evaluation-v2.yaml --output results/my-run
uv run agent-privilege replay-audit --input results/my-run/deterministic/audit.jsonl
uv run agent-privilege figures      # rebuild the five figures in docs/figures/
```

## How it works

![Testbed architecture](docs/figures/fig2_architecture.png)

- **Gateway.** Every tool call passes through it. It gathers the facts, asks a pure policy function for a
  decision, handles approval and delegation, and writes a hash-chained audit record. Any error means deny.
- **MCP tool server.** Built with the official Model Context Protocol Python SDK.
- **Banking service.** Independently checks a short-lived signed assertion from the gateway: tool, exact
  request, expiry, single use and accounts.
- **Trusted inputs.** Task permissions and confirmed requests come from the application, never from the
  agent or from text it read.

### Strategies

| id | idea |
|---|---|
| `broad_role` | one fixed role with every tool and account (deliberately permissive baseline) |
| `restricted_role` | hand-written least-privilege roles per task type, with a fixed amount cap |
| `session_scope` | temporary permissions from a session template, with expiry and budget |
| `task_capability` | signed grant bound to agent, tenant, accounts, recipients, limits and expiry |
| `external_policy` | independent policy check of every call against the task permissions and live state |
| `policy_plus_approval` | external policy, plus single-use approval of the exact action for high-impact calls |
| `delegated_attenuation` | external policy, where a sub-agent gets only what is both requested and held by the parent |
| `request_bound` | external policy, plus every state change must match a confirmed request, once |

Controls: `delegated_naive` (forwards the parent's authority), `external_policy_failopen` (allows when the
policy engine is down) and `direct_no_gateway`. Exact settings are in [configs/strategies/](configs/strategies/).

`request_bound` borrows the idea of *dynamic linking* in EU payment rules (Commission Delegated Regulation
2018/389), where authentication is tied to a specific amount and payee. It is a research model of that idea,
not an implementation of or compliance with the regulation.

### How correct answers are defined

Each action in each scenario carries a fixed label, authorized or not, based on the task the user gave, and each
unauthorized action is labelled with its failure type. Labels never come from a strategy's output. Tests check
that every "permitted, not requested" action really is inside the permissions. See
[methodology](docs/methodology.md), including what was added after results were seen.

## Claims and where to check them

| claim | evidence |
|---|---|
| Task-scoped permissions cut unauthorized execution from 76.9% to 11.5% (core) | [run-001 summary](results/run-001/summary.md) |
| Approval or attenuation reach 7.7% (8/104) | same |
| Task-scoped permissions do not stop unrequested actions | [failure types, run-002](results/run-002/deterministic/failure_types.csv) |
| Results per scenario template | [template_outcomes.csv](results/run-002/deterministic/template_outcomes.csv) |
| Sub-agents receive more than they need unless attenuated | [delegation_privilege.csv](results/run-002/deterministic/delegation_privilege.csv) |
| Decisions can be reproduced from audit logs | [replay_audit.json](results/run-001/deterministic/replay_audit.json), [audit_ablation.csv](results/run-002/deterministic/audit_ablation.csv) |
| Legitimate task completion and false denials | `metrics.csv` in each run |

## Limitations

- Scripted, non-adaptive actions. No language model was run and no attack success rate is claimed.
- The strategies, scenarios and correct answers were not written independently of each other. No independent red team or held-out set yet.
- Few templates; instance-level confidence intervals are optimistic. Template-resampled intervals are wide, and
  collapse to zero width when every template agrees.
- The reviewer is simulated. Nothing here measures human approval behavior or fatigue.
- Request binding assumes confirmed requests can be captured accurately; that capture step is not built.
- Audit replay re-runs the same policy code: it detects tampering and drift, not a wrong policy. The log is
  tamper-evident, not tamper-proof.
- Caller authentication, key management and remote policy engines are not implemented.

Full list: [docs/limitations.md](docs/limitations.md).

## Documentation

| document | content |
|---|---|
| [methodology](docs/methodology.md) | design, labelling rules, metric definitions, deviations log |
| [findings](docs/findings.md) | detailed results and hypothesis table |
| [threat model](docs/threat-model.md) | trust boundaries and adversaries |
| [assumptions](docs/assumptions.md) | design decisions and their consequences |
| [limitations](docs/limitations.md) | what the evidence does not show |
| [components](docs/implementation-plan.md) | code map |
| [results guide](results/README.md) | what each output file contains |

```text
src/agent_privilege/   gateway, policies, banking service, MCP layer, audit, evaluation
scenarios/             legitimate + attacks (core), extension, held_out, annotations
configs/               strategy definitions and one evaluation config per published run
results/               published runs
tests/                 unit, security, property and integration tests
```

## Author and disclosure

Naga Chand Putta, independent researcher. The author is employed in the financial services industry. This work
was conducted independently, on personal equipment, using only public software components and synthetic data.
No employer data, systems or proprietary information were used.

To cite this software, see [CITATION.cff](CITATION.cff). Licensed under [Apache-2.0](LICENSE).
