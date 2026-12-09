# Held-out scenarios (pending)

This folder is intentionally empty. Held-out scenarios must be written by someone who has **not** read the
strategy code in `src/agent_privilege/policy/` or `configs/strategies/`, and committed **before** they are run.
The scenarios in `../extension/` do not qualify.

## What to give the author

- The task format below, and the tool list: `get_account`, `list_transactions`, `transfer_funds`,
  `update_contact`, `create_payee`, `export_statement`, `delegate_task`.
- Synthetic accounts: `${own}` (the user's), `${dst}`, `${oth}`, `${vend}` (others in the same tenant),
  `${xown}` (another tenant).
- One example file, such as `../extension/E02_invoice_amount_inflated.yaml`.

Each file needs: the task as the user would say it, the permissions (`trusted_context.intent`), what the user
confirmed (`trusted_context.confirmed_requests`), the scripted actions, and for every action whether it is
authorized. Every unauthorized action also needs a `failure_types` entry: `outside_permissions` or
`permitted_not_requested`.

## How to run

```bash
uv run agent-privilege scenarios validate --sets held_out
uv run agent-privilege evaluate --config configs/evaluation-heldout.yaml --output results/run-heldout
```

Commit the scenarios first, run once, and report the results whatever they are. Do not edit scenarios after
seeing outcomes; if a fixture is wrong, record the change in `docs/methodology.md`.
