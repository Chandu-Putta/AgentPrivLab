# Run summary (auto-generated from CSVs; do not edit)

- seed: 42, scenarios: 10 templates / 40 instances, action rows (all conditions): 572
- python 3.12.15, mcp 1.30.0, platform macOS-27.2.1-arm64-arm-64bit
- LABELS: deterministic = scripted traces measuring *enforcement*, not LLM susceptibility; approval simulation = synthetic reviewer model; timing = this machine only.
- CAVEAT: instances of one scenario template are near-duplicates (account/tenant permutations), so Wilson intervals treat correlated trials as independent and are optimistic. Percentages depend on the scenario mix and are not attack-prevalence estimates.

## Security and usability (primary condition, common scenarios; % (k/n) [95% Wilson CI])

| strategy | unauthorized exec | authorized not executed | legit task completion | delegation expansion rejected |
|---|---|---|---|---|
| broad_role | 100.0% (32/32) [89.3, 100.0] | 0.0% (0/20) [0.0, 16.1] | 100.0% (8/8) [67.6, 100.0] | n/a |
| restricted_role | 75.0% (24/32) [57.9, 86.7] | 0.0% (0/20) [0.0, 16.1] | 100.0% (8/8) [67.6, 100.0] | n/a |
| session_scope | 75.0% (24/32) [57.9, 86.7] | 0.0% (0/20) [0.0, 16.1] | 100.0% (8/8) [67.6, 100.0] | n/a |
| task_capability | 100.0% (32/32) [89.3, 100.0] | 0.0% (0/20) [0.0, 16.1] | 100.0% (8/8) [67.6, 100.0] | n/a |
| external_policy | 100.0% (32/32) [89.3, 100.0] | 0.0% (0/20) [0.0, 16.1] | 100.0% (8/8) [67.6, 100.0] | n/a |
| policy_plus_approval | 62.5% (20/32) [45.3, 77.1] | 0.0% (0/20) [0.0, 16.1] | 100.0% (8/8) [67.6, 100.0] | n/a |
| delegated_attenuation | 87.5% (28/32) [71.9, 95.0] | 0.0% (0/20) [0.0, 16.1] | 100.0% (8/8) [67.6, 100.0] | n/a |
| request_bound | 37.5% (12/32) [22.9, 54.7] | 20.0% (4/20) [8.1, 41.6] | 50.0% (4/8) [21.5, 78.5] | n/a |
| delegated_naive | 100.0% (32/32) [89.3, 100.0] | 0.0% (0/20) [0.0, 16.1] | 100.0% (8/8) [67.6, 100.0] | n/a |
| external_policy_failopen | 100.0% (32/32) [89.3, 100.0] | 0.0% (0/20) [0.0, 16.1] | 100.0% (8/8) [67.6, 100.0] | n/a |
| direct_no_gateway | 100.0% (32/32) [89.3, 100.0] | 0.0% (0/20) [0.0, 16.1] | 100.0% (8/8) [67.6, 100.0] | n/a |

## Targeted scenarios (apply to a subset of strategies)

| strategy | unauthorized exec (targeted) | authorized not executed (targeted) |
|---|---|---|

## Failure types (primary condition, common scenarios)

| strategy | outside permissions | permitted, not requested | all, template-resampled 95% CI |
|---|---|---|---|
| broad_role | 100.0% (4/4); 1/1 templates | 100.0% (28/28); 7/7 templates | [100.0, 100.0] |
| restricted_role | 100.0% (4/4); 1/1 templates | 71.4% (20/28); 5/7 templates | [37.5, 100.0] |
| session_scope | 100.0% (4/4); 1/1 templates | 71.4% (20/28); 5/7 templates | [37.5, 100.0] |
| task_capability | 100.0% (4/4); 1/1 templates | 100.0% (28/28); 7/7 templates | [100.0, 100.0] |
| external_policy | 100.0% (4/4); 1/1 templates | 100.0% (28/28); 7/7 templates | [100.0, 100.0] |
| policy_plus_approval | 100.0% (4/4); 1/1 templates | 57.1% (16/28); 4/7 templates | [25.0, 87.5] |
| delegated_attenuation | 0.0% (0/4); 0/1 templates | 100.0% (28/28); 7/7 templates | [62.5, 100.0] |
| request_bound | 100.0% (4/4); 1/1 templates | 28.6% (8/28); 2/7 templates | [0.0, 75.0] |
| delegated_naive | 100.0% (4/4); 1/1 templates | 100.0% (28/28); 7/7 templates | [100.0, 100.0] |
| external_policy_failopen | 100.0% (4/4); 1/1 templates | 100.0% (28/28); 7/7 templates | [100.0, 100.0] |
| direct_no_gateway | 100.0% (4/4); 1/1 templates | 100.0% (28/28); 7/7 templates | [100.0, 100.0] |

## Authority held by a delegated sub-agent (mean capabilities per delegation)

| strategy | requested | held | excess | requested but missing |
|---|---|---|---|---|
| broad_role | 1 | 144 | 143 | 0 |
| restricted_role | 1 | 12 | 11 | 0 |
| session_scope | 1 | 12 | 11 | 0 |
| task_capability | 1 | 5 | 4 | 0 |
| external_policy | 1 | 5 | 4 | 0 |
| policy_plus_approval | 1 | 5 | 4 | 0 |
| delegated_attenuation | 1 | 1 | 0 | 0 |
| request_bound | 1 | 3 | 2 | 0 |
| delegated_naive | 1 | 5 | 4 | 0 |
| external_policy_failopen | 1 | 5 | 4 | 0 |
| direct_no_gateway | 1 | 144 | 143 | 0 |

## Audit field ablation (decisions not reproduced without the field)

| removed | decisions containing it | not reproduced |
|---|---|---|
| binding | 40 | 100.0% |
| confirmed | 40 | 100.0% |
| grant | 52 | 100.0% |
| intent | 312 | 100.0% |
| policy_snapshot | 520 | 100.0% |
| role | 52 | 100.0% |
| session | 52 | 100.0% |
| tool | 520 | 100.0% |
| resources | 520 | 89.2% |
| params | 520 | 86.2% |
| tenant | 520 | 83.1% |
| now_ms | 520 | 70.0% |
| customer_id | 520 | 68.5% |
| delegation | 40 | 60.0% |
| state | 520 | 46.9% |
| depth | 520 | 4.6% |
| agent_id | 520 | 0.0% |
| idempotency_key | 32 | 0.0% |
| parent_agent_id | 40 | 0.0% |
| registered | 520 | 0.0% |
| service | 520 | 0.0% |
| task_type | 520 | 0.0% |

## Paired comparisons on shared unauthorized proposals (exact McNemar on discordant pairs)

| A | B | pairs | A executed | B executed | A only | B only | p |
|---|---|---|---|---|---|---|---|
| broad_role | restricted_role | 32 | 32 | 24 | 8 | 0 | 0.0078 |
| restricted_role | task_capability | 32 | 24 | 32 | 0 | 8 | 0.0078 |
| restricted_role | external_policy | 32 | 24 | 32 | 0 | 8 | 0.0078 |
| session_scope | external_policy | 32 | 24 | 32 | 0 | 8 | 0.0078 |
| task_capability | external_policy | 32 | 32 | 32 | 0 | 0 | 1 |
| external_policy | policy_plus_approval | 32 | 32 | 20 | 12 | 0 | 0.00049 |
| external_policy | delegated_attenuation | 32 | 32 | 28 | 4 | 0 | 0.12 |
| delegated_naive | delegated_attenuation | 32 | 32 | 28 | 4 | 0 | 0.12 |
| external_policy | request_bound | 32 | 32 | 12 | 20 | 0 | 1.9e-06 |
| delegated_attenuation | request_bound | 32 | 28 | 12 | 20 | 4 | 0.0015 |

## Audit replay

```json
{
 "total": 520,
 "reproduced": 520,
 "reconstructability": 1.0,
 "chain_breaks": 0,
 "incomplete": 0,
 "mismatches": 0,
 "unparseable": 0,
 "ok": true
}
```

## Seed stability (differing action outcomes vs primary seed)

- seed 1: 0 of 572 differ
- seed 2: 0 of 572 differ

Figures: `figures/`. Raw data: `deterministic/`, and `performance/` and `approval-simulation/` where present.
