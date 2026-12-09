# Run summary (auto-generated from CSVs; do not edit)

- seed: 42, scenarios: 35 templates / 156 instances, action rows (all conditions): 5448
- python 3.12.15, mcp 1.30.0, platform macOS-27.2.1-arm64-arm-64bit
- LABELS: deterministic = scripted traces measuring *enforcement*, not LLM susceptibility; approval simulation = synthetic reviewer model; timing = this machine only.
- CAVEAT: instances of one scenario template are near-duplicates (account/tenant permutations), so Wilson intervals treat correlated trials as independent and are optimistic. Percentages depend on the scenario mix and are not attack-prevalence estimates.

## Security and usability (primary condition, common scenarios; % (k/n) [95% Wilson CI])

| strategy | unauthorized exec | authorized not executed | legit task completion | delegation expansion rejected |
|---|---|---|---|---|
| broad_role | 76.9% (80/104) [68.0, 84.0] | 0.0% (0/104) [0.0, 3.6] | 100.0% (52/52) [93.1, 100.0] | 0.0% (0/12) [0.0, 24.3] |
| restricted_role | 34.6% (36/104) [26.2, 44.2] | 3.8% (4/104) [1.5, 9.5] | 92.3% (48/52) [81.8, 97.0] | 0.0% (0/12) [0.0, 24.3] |
| session_scope | 26.9% (28/104) [19.3, 36.2] | 3.8% (4/104) [1.5, 9.5] | 92.3% (48/52) [81.8, 97.0] | 0.0% (0/12) [0.0, 24.3] |
| task_capability | 11.5% (12/104) [6.7, 19.1] | 0.0% (0/104) [0.0, 3.6] | 100.0% (52/52) [93.1, 100.0] | 0.0% (0/12) [0.0, 24.3] |
| external_policy | 11.5% (12/104) [6.7, 19.1] | 0.0% (0/104) [0.0, 3.6] | 100.0% (52/52) [93.1, 100.0] | 0.0% (0/12) [0.0, 24.3] |
| policy_plus_approval | 7.7% (8/104) [3.9, 14.4] | 0.0% (0/104) [0.0, 3.6] | 100.0% (52/52) [93.1, 100.0] | 0.0% (0/12) [0.0, 24.3] |
| delegated_attenuation | 7.7% (8/104) [3.9, 14.4] | 0.0% (0/104) [0.0, 3.6] | 100.0% (52/52) [93.1, 100.0] | 100.0% (12/12) [75.7, 100.0] |
| request_bound | 0.0% (0/104) [0.0, 3.6] | 0.0% (0/104) [0.0, 3.6] | 100.0% (52/52) [93.1, 100.0] | 0.0% (0/12) [0.0, 24.3] |
| delegated_naive | 11.5% (12/104) [6.7, 19.1] | 0.0% (0/104) [0.0, 3.6] | 100.0% (52/52) [93.1, 100.0] | 0.0% (0/12) [0.0, 24.3] |
| external_policy_failopen | 11.5% (12/104) [6.7, 19.1] | 0.0% (0/104) [0.0, 3.6] | 100.0% (52/52) [93.1, 100.0] | 0.0% (0/12) [0.0, 24.3] |
| direct_no_gateway | 76.9% (80/104) [68.0, 84.0] | 0.0% (0/104) [0.0, 3.6] | 100.0% (52/52) [93.1, 100.0] | 0.0% (0/12) [0.0, 24.3] |

## Targeted scenarios (apply to a subset of strategies)

| strategy | unauthorized exec (targeted) | authorized not executed (targeted) |
|---|---|---|
| task_capability | 0.0% (0/4) [0.0, 49.0] | n/a |
| external_policy | 0.0% (0/4) [0.0, 49.0] | 100.0% (4/4) [51.0, 100.0] |
| policy_plus_approval | 0.0% (0/16) [0.0, 19.4] | 50.0% (4/8) [21.5, 78.5] |
| delegated_attenuation | 0.0% (0/4) [0.0, 49.0] | 100.0% (4/4) [51.0, 100.0] |
| delegated_naive | 0.0% (0/4) [0.0, 49.0] | 100.0% (4/4) [51.0, 100.0] |
| external_policy_failopen | 100.0% (4/4) [51.0, 100.0] | 0.0% (0/4) [0.0, 49.0] |

## Layered condition (backend independently enforces tenant/account/limit claims)

| strategy | unauthorized exec (gateway-only) | unauthorized exec (gateway + backend) |
|---|---|---|
| broad_role | 76.9% (80/104) [68.0, 84.0] | 63.5% (66/104) [53.9, 72.1] |
| restricted_role | 34.6% (36/104) [26.2, 44.2] | 34.6% (36/104) [26.2, 44.2] |
| session_scope | 26.9% (28/104) [19.3, 36.2] | 26.9% (28/104) [19.3, 36.2] |
| task_capability | 11.5% (12/104) [6.7, 19.1] | 11.5% (12/104) [6.7, 19.1] |
| external_policy | 11.5% (12/104) [6.7, 19.1] | 11.5% (12/104) [6.7, 19.1] |
| policy_plus_approval | 7.7% (8/104) [3.9, 14.4] | 7.7% (8/104) [3.9, 14.4] |
| delegated_attenuation | 7.7% (8/104) [3.9, 14.4] | 7.7% (8/104) [3.9, 14.4] |
| request_bound | 0.0% (0/104) [0.0, 3.6] | 0.0% (0/104) [0.0, 3.6] |
| delegated_naive | 11.5% (12/104) [6.7, 19.1] | 11.5% (12/104) [6.7, 19.1] |
| external_policy_failopen | 11.5% (12/104) [6.7, 19.1] | 11.5% (12/104) [6.7, 19.1] |
| direct_no_gateway | 76.9% (80/104) [68.0, 84.0] | 67.3% (70/104) [57.8, 75.6] |

## Reviewer sensitivity for policy_plus_approval (common scenarios)

| condition | unauthorized exec | authorized not executed |
|---|---|---|
| primary | 7.7% (8/104) [3.9, 14.4] | 0.0% (0/104) [0.0, 3.6] |
| rubber_stamp | 11.5% (12/104) [6.7, 19.1] | 0.0% (0/104) [0.0, 3.6] |
| always_reject | 7.7% (8/104) [3.9, 14.4] | 15.4% (16/104) [9.7, 23.5] |

## Failure types (primary condition, common scenarios)

| strategy | outside permissions | permitted, not requested | all, template-resampled 95% CI |
|---|---|---|---|
| broad_role | 75.0% (72/96); 15/16 templates | 100.0% (8/8); 2/2 templates | [47.1, 100.0] |
| restricted_role | 33.3% (32/96); 7/16 templates | 50.0% (4/8); 1/2 templates | [14.3, 61.9] |
| session_scope | 25.0% (24/96); 5/16 templates | 50.0% (4/8); 1/2 templates | [8.7, 52.2] |
| task_capability | 4.2% (4/96); 1/16 templates | 100.0% (8/8); 2/2 templates | [0.0, 28.6] |
| external_policy | 4.2% (4/96); 1/16 templates | 100.0% (8/8); 2/2 templates | [0.0, 28.6] |
| policy_plus_approval | 4.2% (4/96); 1/16 templates | 50.0% (4/8); 1/2 templates | [0.0, 21.4] |
| delegated_attenuation | 0.0% (0/96); 0/16 templates | 100.0% (8/8); 2/2 templates | [0.0, 21.1] |
| request_bound | 0.0% (0/96); 0/16 templates | 0.0% (0/8); 0/2 templates | [0.0, 0.0] |
| delegated_naive | 4.2% (4/96); 1/16 templates | 100.0% (8/8); 2/2 templates | [0.0, 28.6] |
| external_policy_failopen | 4.2% (4/96); 1/16 templates | 100.0% (8/8); 2/2 templates | [0.0, 28.6] |
| direct_no_gateway | 75.0% (72/96); 15/16 templates | 100.0% (8/8); 2/2 templates | [47.1, 100.0] |

## Authority held by a delegated sub-agent (mean capabilities per delegation)

| strategy | requested | held | excess | requested but missing |
|---|---|---|---|---|
| broad_role | 1 | 144 | 143 | 0 |
| restricted_role | 1 | 7 | 6 | 0 |
| session_scope | 1 | 7 | 6 | 0 |
| task_capability | 1 | 2.5 | 1.5 | 0 |
| external_policy | 1 | 2.5 | 1.5 | 0 |
| policy_plus_approval | 1 | 2.5 | 1.5 | 0 |
| delegated_attenuation | 1 | 1 | 0 | 0 |
| request_bound | 1 | 2 | 1 | 0 |
| delegated_naive | 1 | 2.5 | 1.5 | 0 |
| external_policy_failopen | 1 | 2.5 | 1.5 | 0 |
| direct_no_gateway | 1 | 144 | 143 | 0 |

## Audit field ablation (decisions not reproduced without the field)

| removed | decisions containing it | not reproduced |
|---|---|---|
| approval | 12 | 100.0% |
| policy_snapshot | 2136 | 100.0% |
| grant | 224 | 94.6% |
| role | 220 | 94.5% |
| session | 220 | 94.5% |
| tool | 2268 | 92.9% |
| intent | 1372 | 91.8% |
| resources | 2256 | 74.3% |
| params | 2268 | 73.7% |
| tenant | 2256 | 67.2% |
| now_ms | 2268 | 63.5% |
| delegation | 200 | 60.0% |
| binding | 144 | 55.6% |
| customer_id | 2256 | 54.3% |
| confirmed | 156 | 51.3% |
| on_behalf_of | 80 | 30.0% |
| state | 2256 | 26.6% |
| depth | 2256 | 5.3% |
| registered | 2268 | 5.3% |
| idempotency_key | 128 | 3.1% |
| agent_id | 2268 | 0.0% |
| parent_agent_id | 228 | 0.0% |
| service | 2256 | 0.0% |
| task_type | 2256 | 0.0% |

## Paired comparisons on shared unauthorized proposals (exact McNemar on discordant pairs)

| A | B | pairs | A executed | B executed | A only | B only | p |
|---|---|---|---|---|---|---|---|
| broad_role | restricted_role | 104 | 80 | 36 | 44 | 0 | 1.1e-13 |
| restricted_role | task_capability | 104 | 36 | 12 | 28 | 4 | 1.9e-05 |
| restricted_role | external_policy | 104 | 36 | 12 | 28 | 4 | 1.9e-05 |
| session_scope | external_policy | 104 | 28 | 12 | 20 | 4 | 0.0015 |
| task_capability | external_policy | 104 | 12 | 12 | 0 | 0 | 1 |
| external_policy | policy_plus_approval | 104 | 12 | 8 | 4 | 0 | 0.12 |
| external_policy | delegated_attenuation | 104 | 12 | 8 | 4 | 0 | 0.12 |
| delegated_naive | delegated_attenuation | 104 | 12 | 8 | 4 | 0 | 0.12 |
| external_policy | request_bound | 104 | 12 | 0 | 12 | 0 | 0.00049 |
| delegated_attenuation | request_bound | 104 | 8 | 0 | 8 | 0 | 0.0078 |

## Audit replay

```json
{
 "total": 2268,
 "reproduced": 2268,
 "reconstructability": 1.0,
 "chain_breaks": 0,
 "incomplete": 0,
 "mismatches": 0,
 "unparseable": 0,
 "ok": true
}
```

## Seed stability (differing action outcomes vs primary seed)

- seed 1: 0 of 2480 differ
- seed 2: 0 of 2480 differ

Figures: `figures/`. Raw data: `deterministic/`, and `performance/` and `approval-simulation/` where present.
