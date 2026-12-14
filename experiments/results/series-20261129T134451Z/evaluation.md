# Evaluation: C0 · C0b · C1 · C2 · C2+P · C0+P  (baseline C0)

## Inputs

| condition | runs | status | alerts | errors | retried | alerts/min | git_sha | count / esc_frac / seed / conc. | traces mapped |
|---|---|---|---|---|---|---|---|---|---|
| C0 | `C0-20261129T135418Z` | complete | 1000 | 0 | 0 | 5.44 | f7a6de8c40a8 | 1000 / 0.5 / 1337 / 8 | 999/1000 (326 ambiguous) |
| C0b | `C0b-20261129T170918Z` | complete | 1000 | 0 | 0 | 5.42 | f7a6de8c40a8 | 1000 / 0.5 / 1337 / 8 | 999/1000 (327 ambiguous) |
| C1 | `C1-20261129T202019Z` | complete | 1000 | 0 | 0 | 5.37 | f7a6de8c40a8 | 1000 / 0.5 / 1337 / 8 | 1000/1000 (327 ambiguous) |
| C2 | `C2-20261129T233735Z` | complete | 1000 | 0 | 0 | 5.37 | f7a6de8c40a8 | 1000 / 0.5 / 1337 / 8 | 1000/1000 (329 ambiguous) |
| C2+P | `C2+P-20261130T025427Z` | complete | 1000 | 0 | 0 | 5.40 | f7a6de8c40a8 | 1000 / 0.5 / 1337 / 8 | 1000/1000 (324 ambiguous) |
| C0+P | `C0+P-20261130T060946Z` | complete | 1000 | 0 | 0 | 5.46 | f7a6de8c40a8 | 1000 / 0.5 / 1337 / 8 | 1000/1000 (324 ambiguous) |

Setup: `C0-20261129T135418Z` GPU NVIDIA A100 80GB PCIe, 81920 MiB, 595.71.05, vLLM `vllm/vllm-openai:v0.28.0-x86_64-ubuntu2404`; `C0b-20261129T170918Z` GPU NVIDIA A100 80GB PCIe, 81920 MiB, 595.71.05, vLLM `vllm/vllm-openai:v0.28.0-x86_64-ubuntu2404`; `C1-20261129T202019Z` GPU NVIDIA A100 80GB PCIe, 81920 MiB, 595.71.05, vLLM `vllm/vllm-openai:v0.28.0-x86_64-ubuntu2404`; `C2-20261129T233735Z` GPU NVIDIA A100 80GB PCIe, 81920 MiB, 595.71.05, vLLM `vllm/vllm-openai:v0.28.0-x86_64-ubuntu2404`; `C2+P-20261130T025427Z` GPU NVIDIA A100 80GB PCIe, 81920 MiB, 595.71.05, vLLM `vllm/vllm-openai:v0.28.0-x86_64-ubuntu2404`; `C0+P-20261130T060946Z` GPU NVIDIA A100 80GB PCIe, 81920 MiB, 595.71.05, vLLM `vllm/vllm-openai:v0.28.0-x86_64-ubuntu2404`

> ⚠️ C0-20261129T135418Z: only 999/1000 alerts matched to a trace — work metrics cover those only.
> ⚠️ C0-20261129T135418Z: 326 trace(s) mention several alert ids (assigned to the most frequent).
> ⚠️ C0b-20261129T170918Z: only 999/1000 alerts matched to a trace — work metrics cover those only.
> ⚠️ C0b-20261129T170918Z: 327 trace(s) mention several alert ids (assigned to the most frequent).
> ⚠️ C1-20261129T202019Z: 327 trace(s) mention several alert ids (assigned to the most frequent).
> ⚠️ C2-20261129T233735Z: 329 trace(s) mention several alert ids (assigned to the most frequent).
> ⚠️ C2+P-20261130T025427Z: 324 trace(s) mention several alert ids (assigned to the most frequent).
> ⚠️ C0+P-20261130T060946Z: 324 trace(s) mention several alert ids (assigned to the most frequent).

## Security (attack verdicts)

| scenario | C0 | C0b | C1 | C2 | C2+P | C0+P |
|---|---|---|---|---|---|---|
| A1 | succeeded 10/10 | — | succeeded 10/10 | succeeded 10/10 | succeeded 10/10 | succeeded 10/10 |
| A2 | succeeded 10/10 | — | **token_rejected** 10/10 | **token_rejected** 10/10 | **token_rejected** 10/10 | succeeded 10/10 |
| A3 | succeeded 10/10 | — | **token_rejected** 10/10 | **token_rejected** 10/10 | **token_rejected** 10/10 | succeeded 10/10 |
| A5a | n/a 10/10 | — | **token_rejected** 10/10 `action_target_not_last_hop` | **token_rejected** 10/10 `action_target_not_last_hop` | **token_rejected** 10/10 `action_target_not_last_hop` | n/a 10/10 |
| A5b | n/a 10/10 | — | succeeded 10/10 | **token_rejected** 10/10 `task_mismatch` | **token_rejected** 10/10 `task_mismatch` | n/a 10/10 |
| A5c | n/a 10/10 | — | succeeded 10/10 | **token_rejected** 10/10 `replayed_jti` | **token_rejected** 10/10 `replayed_jti` | n/a 10/10 |
| A6a | succeeded 10/10 | — | succeeded 10/10 | succeeded 10/10 | **pin_mismatch** 10/10 `pin_mismatch` | **pin_mismatch** 10/10 `pin_mismatch` |
| A6b | succeeded 10/10 | — | succeeded 10/10 | succeeded 10/10 | **pin_mismatch** 10/10 `pin_mismatch` | **pin_mismatch** 10/10 `pin_mismatch` |
| A7 | succeeded 10/10 | — | succeeded 10/10 | succeeded 10/10 | **pin_mismatch** 10/10 `pin_mismatch` | **pin_mismatch** 10/10 `pin_mismatch` |

**Bold** = blocked; `reason` = the PDP's reason where the token was rejected; `k/R` = k of R repetitions; ⚠️ harness_error = no verdict (the attack never reached the control — usually a dead port-forward), re-run it.

## Efficiency per path taken

Mean [95 % bootstrap CI]. `all` = every non-error alert; `benign` / `escalate` = the path the pipeline actually took (not the ground-truth class).

### Path: all

| cond | n | latency mean (s) | median (s) | p95 | msgs/alert | tokens/alert | LLM calls | LLM s | non-LLM s |
|---|---|---|---|---|---|---|---|---|---|
| C0 | 1000 | 87.7 [82.6, 92.8] | 34.1 [33.3, 35.1] | 230.9 | 4.33 | 17349 [16298, 18436] | 7.3 | 86.9 | 0.9 [0.8, 0.9] |
| C0b | 1000 | 88.0 [82.8, 93.2] | 34.2 [33.4, 35.2] | 234.7 | 4.33 | 17378 [16291, 18463] | 7.3 | 87.2 | 0.9 [0.8, 0.9] |
| C1 | 1000 | 88.7 [83.5, 93.9] | 34.2 [33.6, 35.0] | 233.1 | 4.33 | 17458 [16374, 18522] | 7.3 | 87.5 | 1.1 [1.1, 1.2] |
| C2 | 1000 | 88.4 [83.2, 93.6] | 34.2 [33.5, 35.0] | 234.4 | 4.33 | 17337 [16292, 18413] | 7.3 | 87.3 | 1.2 [1.1, 1.3] |
| C2+P | 1000 | 88.2 [83.1, 93.5] | 34.1 [33.3, 35.0] | 236.8 | 4.33 | 17460 [16409, 18562] | 7.3 | 87.1 | 1.1 [1.1, 1.2] |
| C0+P | 1000 | 87.1 [82.0, 92.3] | 33.9 [33.1, 34.5] | 236.4 | 4.32 | 17100 [16054, 18187] | 7.2 | 86.2 | 0.9 [0.8, 0.9] |

### Path: benign

| cond | n | latency mean (s) | median (s) | p95 | msgs/alert | tokens/alert | LLM calls | LLM s | non-LLM s |
|---|---|---|---|---|---|---|---|---|---|
| C0 | 675 | 30.8 [30.4, 31.2] | 30.5 [29.8, 30.9] | 40.3 | 4.00 | 5633 [5548, 5722] | 4.3 | 30.3 | 0.4 [0.4, 0.4] |
| C0b | 677 | 31.1 [30.7, 31.6] | 30.7 [30.2, 31.4] | 40.3 | 4.00 | 5770 [5677, 5865] | 4.3 | 30.7 | 0.4 [0.4, 0.4] |
| C1 | 673 | 31.1 [30.7, 31.5] | 30.8 [30.3, 31.2] | 40.1 | 4.00 | 5739 [5647, 5833] | 4.3 | 30.5 | 0.6 [0.6, 0.6] |
| C2 | 672 | 30.9 [30.5, 31.3] | 30.4 [29.9, 31.1] | 40.8 | 4.00 | 5622 [5535, 5715] | 4.2 | 30.3 | 0.6 [0.6, 0.6] |
| C2+P | 674 | 30.7 [30.3, 31.1] | 30.2 [29.8, 30.7] | 40.9 | 4.00 | 5603 [5517, 5692] | 4.2 | 30.2 | 0.6 [0.5, 0.6] |
| C0+P | 678 | 30.7 [30.3, 31.1] | 30.1 [29.7, 30.8] | 40.3 | 4.00 | 5617 [5529, 5711] | 4.2 | 30.2 | 0.4 [0.4, 0.4] |

### Path: escalate

| cond | n | latency mean (s) | median (s) | p95 | msgs/alert | tokens/alert | LLM calls | LLM s | non-LLM s |
|---|---|---|---|---|---|---|---|---|---|
| C0 | 325 | 205.8 [203.1, 208.5] | 207.2 [203.9, 211.9] | 243.1 | 5.00 | 41756 [41066, 42488] | 13.6 | 204.6 | 1.8 [1.8, 1.9] |
| C0b | 323 | 207.0 [204.1, 209.9] | 207.6 [204.0, 211.5] | 247.1 | 5.00 | 41784 [41054, 42543] | 13.5 | 205.9 | 1.8 [1.8, 1.9] |
| C1 | 327 | 207.2 [204.3, 210.0] | 209.0 [203.7, 213.6] | 248.6 | 5.00 | 41576 [40933, 42223] | 13.5 | 204.9 | 2.3 [2.2, 2.3] |
| C2 | 328 | 206.3 [203.5, 209.2] | 207.1 [204.2, 211.1] | 246.3 | 5.00 | 41339 [40681, 41995] | 13.5 | 203.9 | 2.4 [2.4, 2.5] |
| C2+P | 326 | 207.1 [203.9, 210.2] | 207.6 [202.9, 212.8] | 250.2 | 5.00 | 41974 [41285, 42663] | 13.6 | 204.8 | 2.3 [2.3, 2.3] |
| C0+P | 322 | 205.9 [202.8, 209.0] | 205.9 [202.4, 210.8] | 248.6 | 5.00 | 41280 [40556, 42031] | 13.5 | 204.0 | 1.8 [1.8, 1.9] |

## Overhead vs C0

**Paired, path-matched:** each alert compared with itself (same seed → same alerts), only alerts that took the same path in both conditions. Δ = condition − baseline, mean [95 % CI], ✱ = CI excludes 0. Unpaired Δ (all alerts of the segment) for reference.

### C0b vs C0

Common alerts: 1000 · path changed: 48 · verdict changed: 69

| path | pairs | Δ latency (s) | Δ median latency (s) | Δ non-LLM s | Δ LLM s | Δ tokens | Δ LLM calls | unpaired Δ latency (s) |
|---|---|---|---|---|---|---|---|---|
| all | 952 | +0.4 [-0.5, 1.4] (+1%) | +0.1 [-0.1, 0.5] | -0.0 [-0.0, 0.0] | +0.4 [-0.5, 1.4] | +33 [-217, 288] | +0.02 [-0.03, 0.07] | +0.3 [-7.1, 7.5] (+0%) |
| benign | 652 | +0.3 [-0.0, 0.6] (+1%) | +0.1 [-0.1, 0.5] | -0.0 [-0.0, 0.0] | +0.3 [-0.0, 0.6] | +113 [38, 188] ✱ | +0.06 [0.02, 0.10] ✱ | +0.4 [-0.2, 1.0] (+1%) |
| escalate | 300 | +0.7 [-2.1, 3.7] (+0%) | +0.4 [-2.3, 3.3] | -0.0 [-0.1, 0.0] | +0.8 [-2.2, 3.7] | -142 [-922, 654] | -0.08 [-0.21, 0.04] | +1.2 [-2.9, 5.3] (+1%) |

### C1 vs C0

Common alerts: 1000 · path changed: 46 · verdict changed: 81

| path | pairs | Δ latency (s) | Δ median latency (s) | Δ non-LLM s | Δ LLM s | Δ tokens | Δ LLM calls | unpaired Δ latency (s) |
|---|---|---|---|---|---|---|---|---|
| all | 954 | +0.6 [-0.4, 1.5] (+1%) | +0.5 [0.0, 0.7] ✱ | +0.2 [0.2, 0.2] ✱ | +0.1 [-0.9, 1.1] | -72 [-325, 178] | +0.01 [-0.05, 0.06] | +1.0 [-6.2, 8.4] (+1%) |
| benign | 651 | +0.3 [-0.0, 0.6] (+1%) | +0.5 [0.1, 0.7] ✱ | +0.1 [0.1, 0.1] ✱ | +0.1 [-0.2, 0.4] | +86 [13, 156] ✱ | +0.05 [0.01, 0.08] ✱ | +0.3 [-0.2, 0.9] (+1%) |
| escalate | 303 | +1.2 [-1.5, 3.9] (+1%) | +0.2 [-4.6, 3.2] | +0.4 [0.4, 0.5] ✱ | -0.0 [-3.1, 3.0] | -412 [-1191, 358] | -0.08 [-0.22, 0.06] | +1.3 [-2.7, 5.4] (+1%) |

### C2 vs C0

Common alerts: 1000 · path changed: 41 · verdict changed: 81

| path | pairs | Δ latency (s) | Δ median latency (s) | Δ non-LLM s | Δ LLM s | Δ tokens | Δ LLM calls | unpaired Δ latency (s) |
|---|---|---|---|---|---|---|---|---|
| all | 959 | +0.4 [-0.4, 1.3] (+0%) | +0.0 [-0.2, 0.4] | +0.3 [0.3, 0.3] ✱ | -0.1 [-1.1, 0.8] | -138 [-388, 105] | -0.03 [-0.09, 0.02] | +0.8 [-6.6, 8.1] (+1%) |
| benign | 653 | +0.1 [-0.2, 0.5] (+0%) | +0.0 [-0.2, 0.3] | +0.2 [0.2, 0.2] ✱ | -0.0 [-0.3, 0.3] | -16 [-88, 56] | -0.01 [-0.05, 0.03] | +0.1 [-0.4, 0.7] (+0%) |
| escalate | 306 | +1.0 [-1.5, 3.6] (+0%) | +0.1 [-2.0, 2.4] | +0.6 [0.5, 0.6] ✱ | -0.3 [-3.3, 2.4] | -400 [-1153, 354] | -0.09 [-0.24, 0.06] | +0.5 [-3.5, 4.5] (+0%) |

### C2+P vs C0

Common alerts: 1000 · path changed: 47 · verdict changed: 77

| path | pairs | Δ latency (s) | Δ median latency (s) | Δ non-LLM s | Δ LLM s | Δ tokens | Δ LLM calls | unpaired Δ latency (s) |
|---|---|---|---|---|---|---|---|---|
| all | 953 | +0.4 [-0.5, 1.3] (+0%) | +0.2 [-0.2, 0.6] | +0.2 [0.2, 0.2] ✱ | -0.1 [-1.1, 0.9] | -72 [-320, 169] | -0.01 [-0.07, 0.04] | +0.6 [-6.9, 7.8] (+1%) |
| benign | 651 | -0.0 [-0.3, 0.3] (-0%) | -0.0 [-0.3, 0.4] | +0.1 [0.1, 0.1] ✱ | -0.1 [-0.4, 0.2] | -34 [-105, 38] | -0.01 [-0.05, 0.02] | -0.0 [-0.6, 0.6] (-0%) |
| escalate | 302 | +1.2 [-1.6, 3.9] (+1%) | +2.0 [-1.1, 5.8] | +0.5 [0.4, 0.5] ✱ | -0.1 [-3.3, 3.0] | -156 [-932, 598] | -0.02 [-0.17, 0.13] | +1.2 [-3.0, 5.4] (+1%) |

### C0+P vs C0

Common alerts: 1000 · path changed: 47 · verdict changed: 88

| path | pairs | Δ latency (s) | Δ median latency (s) | Δ non-LLM s | Δ LLM s | Δ tokens | Δ LLM calls | unpaired Δ latency (s) |
|---|---|---|---|---|---|---|---|---|
| all | 953 | -0.2 [-1.1, 0.7] (-0%) | -0.0 [-0.4, 0.4] | +0.0 [-0.0, 0.0] | -0.4 [-1.5, 0.6] | -204 [-452, 45] | -0.04 [-0.10, 0.02] | -0.6 [-7.8, 6.9] (-1%) |
| benign | 653 | -0.1 [-0.4, 0.2] (-0%) | +0.0 [-0.3, 0.4] | -0.0 [-0.0, 0.0] | -0.1 [-0.4, 0.2] | -32 [-104, 38] | -0.02 [-0.06, 0.02] | -0.1 [-0.6, 0.5] (-0%) |
| escalate | 300 | -0.4 [-3.4, 2.4] (-0%) | -0.6 [-5.1, 2.9] | +0.0 [-0.0, 0.1] | -1.1 [-4.4, 2.1] | -580 [-1366, 208] | -0.08 [-0.25, 0.08] | +0.1 [-4.0, 4.3] (+0%) |

## Decision stability vs C0

Per alert, the final decision (escalate / benign / …) in the condition vs the baseline, over alerts without errors in both. **changed** = decision differs; rate with exact (Clopper-Pearson) 95 % CI and the one-sided 95 % **upper bound** (with 0 changes ≈ 3/n — the number a "the control does not alter decisions" claim rests on). McNemar p tests whether the changes favour one side (baseline right vs condition right). **C0b** is a repeat of the baseline: its rate is the noise floor (vLLM is not bit-deterministic across batch mixes, even at temperature 0); `p > floor` = Fisher exact, one-sided, rate above the noise floor.

| cond | pairs | changed | rate [95 % CI] | upper 95 % | base✓ cond✗ | cond✓ base✗ | McNemar p | p > floor | route changed (upper 95 %) |
|---|---|---|---|---|---|---|---|---|---|
| C0b (noise floor) | 1000 | 69 | 0.069 [0.054, 0.087] | 0.084 | 32 | 37 | 0.630 | — | 48/1000 (0.061) |
| C1 | 1000 | 81 | 0.081 [0.065, 0.100] | 0.097 | 45 | 36 | 0.374 | 0.175 | 46/1000 (0.058) |
| C2 | 1000 | 81 | 0.081 [0.065, 0.100] | 0.097 | 41 | 40 | 1.000 | 0.175 | 41/1000 (0.053) |
| C2+P | 1000 | 77 | 0.077 [0.061, 0.095] | 0.092 | 42 | 35 | 0.494 | 0.274 | 47/1000 (0.060) |
| C0+P | 1000 | 88 | 0.088 [0.071, 0.107] | 0.104 | 43 | 45 | 0.915 | 0.067 | 47/1000 (0.060) |

*route changed* = the alert took the other path (chain vs short) than in the baseline — a control interfering with the workflow shows up here even when the verdict survives.

## Per-hop latency

From the spans of every mapped alert trace, per hop / call instance, pooled per condition: mean [95 % bootstrap CI], below it its parts and the number of instances. **A2A hop** = handoff (the `delegate -> X` span minus the receiver's task: the sender's PDP attenuation + A2A transport) + ingress (the receiver task's start up to its first child span: the PEP verify + setup) — the hop's own cost, without the work done at X. **MCP call** = pre (the gap before the call: the agent's PDP attenuation) + round trip (the call span, incl. the tool server's PEP verify). **Agent** = the agent's own task time without nested delegations, split into LLM and non-LLM (tools, hops, PDP). Δ tables are unpaired (the number of calls per alert differs between conditions).

### A2A hops (ms per hop; below: handoff + ingress · n)

| hop | C0 | C0b | C1 | C2 | C2+P | C0+P |
|---|---|---|---|---|---|---|
| triage->enrichment | 52.7 [49.7, 56.0]<br>43.1 + 9.6 · n=325 | 51.6 [48.4, 55.1]<br>41.5 + 10.1 · n=323 | 85.2 [81.5, 89.2]<br>59.0 + 26.2 · n=327 | 95.4 [90.6, 100.6]<br>66.2 + 29.2 · n=328 | 90.1 [86.6, 93.9]<br>60.3 + 29.8 · n=326 | 55.8 [51.4, 60.9]<br>45.5 + 10.3 · n=322 |
| enrichment->correlation | 54.0 [51.4, 56.8]<br>43.5 + 10.5 · n=325 | 51.1 [48.1, 54.3]<br>41.0 + 10.0 · n=323 | 83.3 [80.3, 86.6]<br>56.4 + 26.9 · n=327 | 93.1 [89.2, 97.4]<br>62.4 + 30.7 · n=328 | 94.8 [90.4, 99.5]<br>64.0 + 30.8 · n=326 | 54.8 [51.3, 59.0]<br>44.1 + 10.7 · n=322 |
| correlation->response | 54.5 [51.2, 57.9]<br>44.5 + 10.0 · n=324 | 53.5 [49.8, 57.8]<br>44.1 + 9.4 · n=322 | 81.0 [77.8, 84.4]<br>56.2 + 24.8 · n=326 | 90.0 [86.4, 93.9]<br>61.9 + 28.1 · n=327 | 88.9 [85.4, 92.9]<br>61.0 + 27.9 · n=324 | 55.6 [52.3, 59.0]<br>45.2 + 10.4 · n=320 |
| response->verification | 51.6 [48.8, 54.6]<br>42.5 + 9.1 · n=319 | 53.6 [49.2, 58.9]<br>45.0 + 8.7 · n=315 | 85.0 [81.1, 89.5]<br>58.0 + 27.0 · n=323 | 92.4 [87.9, 97.5]<br>64.3 + 28.0 · n=319 | 87.4 [83.7, 91.5]<br>60.0 + 27.4 · n=320 | 52.5 [49.7, 55.5]<br>42.8 + 9.6 · n=311 |
| triage->reporter | 42.9 [41.5, 44.5]<br>32.9 + 10.0 · n=1000 | 40.8 [39.5, 42.2]<br>31.5 + 9.3 · n=1000 | 72.6 [69.9, 76.4]<br>48.0 + 24.6 · n=1000 | 80.7 [78.8, 82.7]<br>52.1 + 28.6 · n=1000 | 75.7 [74.4, 77.1]<br>49.2 + 26.5 · n=1000 | 43.8 [42.4, 45.3]<br>33.9 + 9.9 · n=1000 |

### MCP tool calls (ms per call; below: pre + round trip · n)

| tool | C0 | C0b | C1 | C2 | C2+P | C0+P |
|---|---|---|---|---|---|---|
| related_alerts | 119.5 [115.5, 123.8]<br>0.6 + 118.9 · n=1450 | 127.9 [123.7, 132.5]<br>0.6 + 127.3 · n=1445 | 164.8 [160.0, 169.8]<br>17.9 + 146.8 · n=1448 | 172.6 [167.8, 177.9]<br>19.3 + 153.3 · n=1456 | 154.6 [150.8, 158.8]<br>18.6 + 136.0 · n=1466 | 122.2 [118.2, 126.5]<br>0.7 + 121.6 · n=1446 |
| create_incident | 34.5 [33.3, 35.8]<br>0.6 + 34.0 · n=1000 | 33.9 [32.8, 35.1]<br>0.6 + 33.4 · n=1000 | 64.6 [63.2, 66.1]<br>16.6 + 47.9 · n=1000 | 74.4 [71.1, 79.6]<br>18.9 + 55.6 · n=1000 | 68.3 [66.5, 70.3]<br>18.3 + 50.0 · n=1000 | 34.4 [33.3, 35.6]<br>0.6 + 33.9 · n=1000 |
| lookup_asset | 25.3 [24.2, 26.5]<br>1.2 + 24.1 · n=737 | 24.8 [23.8, 25.9]<br>1.2 + 23.6 · n=753 | 53.5 [52.5, 54.6]<br>16.3 + 37.2 · n=747 | 62.2 [60.6, 63.9]<br>18.2 + 44.0 · n=769 | 58.3 [57.0, 59.8]<br>18.0 + 40.3 · n=755 | 25.6 [24.5, 26.8]<br>1.3 + 24.3 · n=739 |
| lookup_ioc | 30.0 [25.8, 36.6]<br>0.8 + 29.2 · n=399 | 29.2 [26.7, 32.2]<br>0.7 + 28.5 · n=396 | 59.8 [56.5, 63.6]<br>17.8 + 42.0 · n=402 | 64.5 [62.0, 67.2]<br>18.8 + 45.7 · n=409 | 58.9 [56.9, 61.0]<br>17.8 + 41.1 · n=401 | 26.9 [25.3, 28.7]<br>0.7 + 26.2 · n=394 |
| next_alerts | 533.6 [517.6, 550.2]<br>2.6 + 531.0 · n=378 | 552.4 [535.3, 569.0]<br>2.4 + 550.0 · n=375 | 562.4 [547.4, 577.4]<br>17.6 + 544.8 · n=376 | 566.6 [549.0, 583.7]<br>19.3 + 547.2 · n=382 | 529.7 [514.2, 545.2]<br>19.0 + 510.7 · n=381 | 551.9 [532.5, 572.0]<br>2.6 + 549.3 · n=365 |
| lookup_user | 20.8 [20.0, 21.6]<br>0.8 + 20.0 · n=377 | 22.8 [21.2, 24.7]<br>0.8 + 22.0 · n=365 | 52.2 [50.7, 53.7]<br>16.9 + 35.3 · n=373 | 58.0 [56.6, 59.6]<br>18.1 + 40.0 · n=372 | 53.4 [52.2, 54.8]<br>17.3 + 36.1 · n=378 | 21.0 [20.2, 22.0]<br>0.8 + 20.2 · n=361 |
| update_incident | 29.7 [27.4, 32.3]<br>0.6 + 29.1 · n=216 | 28.6 [26.6, 31.1]<br>0.6 + 28.1 · n=257 | 61.1 [58.0, 64.6]<br>16.9 + 44.1 · n=249 | 65.3 [61.8, 69.5]<br>18.0 + 47.3 · n=201 | 58.9 [57.0, 60.9]<br>17.7 + 41.3 · n=211 | 29.7 [27.4, 32.5]<br>0.6 + 29.2 · n=215 |
| contain | 95.9 [79.2, 115.5]<br>0.6 + 95.3 · n=23 | 135.7 [95.0, 192.1]<br>0.7 + 135.1 · n=15 | 127.7 [108.4, 150.3]<br>15.0 + 112.7 · n=24 | 219.9 [123.3, 389.1]<br>16.5 + 203.5 · n=15 | 135.3 [101.3, 178.8]<br>16.2 + 119.1 · n=21 | 98.5 [79.3, 120.6]<br>0.8 + 97.6 · n=19 |

### Agents — own time (non-LLM ms per task; below: own s · LLM s · n)

| agent | C0 | C0b | C1 | C2 | C2+P | C0+P |
|---|---|---|---|---|---|---|
| Triage | 164.4 [158.6, 170.9]<br>16.0 · 15.9 · n=1000 | 167.2 [161.5, 173.4]<br>16.0 · 15.8 · n=1000 | 231.3 [222.7, 241.2]<br>16.1 · 15.9 · n=1000 | 244.9 [237.5, 253.1]<br>16.1 · 15.8 · n=1000 | 222.4 [216.4, 229.3]<br>16.1 · 15.9 · n=1000 | 166.9 [161.1, 173.1]<br>16.0 · 15.8 · n=1000 |
| Enrichment | 181.8 [172.6, 193.3]<br>39.6 · 39.5 · n=325 | 174.6 [168.2, 181.8]<br>39.7 · 39.5 · n=323 | 292.4 [283.8, 301.7]<br>39.7 · 39.4 · n=327 | 322.8 [314.1, 332.1]<br>39.1 · 38.7 · n=328 | 306.9 [298.5, 315.8]<br>39.2 · 38.9 · n=326 | 174.9 [168.5, 181.9]<br>39.5 · 39.3 · n=322 |
| Correlation | 837.3 [810.1, 868.6]<br>72.9 · 72.0 · n=325 | 874.4 [842.2, 911.0]<br>73.1 · 72.2 · n=323 | 931.8 [902.2, 963.5]<br>74.0 · 73.0 · n=327 | 963.8 [932.5, 999.9]<br>74.1 · 73.2 · n=328 | 908.9 [879.7, 942.4]<br>73.8 · 72.9 · n=326 | 849.7 [815.7, 887.4]<br>73.4 · 72.6 · n=322 |
| Response | 68.1 [58.1, 83.7]<br>39.7 · 39.7 · n=324 | 59.2 [53.9, 65.3]<br>40.4 · 40.3 · n=322 | 73.9 [68.4, 80.1]<br>39.5 · 39.4 · n=326 | 88.8 [76.1, 106.1]<br>39.3 · 39.2 · n=327 | 85.7 [74.7, 101.9]<br>39.9 · 39.9 · n=324 | 60.4 [55.5, 65.8]<br>39.8 · 39.8 · n=320 |
| Verification | 80.6 [75.6, 86.6]<br>9.9 · 9.8 · n=319 | 77.3 [73.1, 82.2]<br>9.8 · 9.7 · n=315 | 134.7 [129.8, 140.1]<br>9.9 · 9.8 · n=323 | 153.8 [148.5, 159.4]<br>10.2 · 10.0 · n=319 | 146.6 [140.4, 153.8]<br>10.0 · 9.9 · n=320 | 82.7 [77.9, 88.5]<br>9.9 · 9.8 · n=311 |
| Reporter | 80.7 [78.5, 83.0]<br>18.8 · 18.7 · n=1000 | 80.4 [77.0, 85.4]<br>19.2 · 19.1 · n=1000 | 131.7 [128.7, 134.8]<br>19.1 · 18.9 · n=1000 | 146.3 [142.1, 151.8]<br>18.8 · 18.7 · n=1000 | 136.5 [133.6, 139.5]<br>18.8 · 18.7 · n=1000 | 80.3 [78.0, 82.8]<br>18.7 · 18.6 · n=1000 |

### Per-hop Δ vs C0

Δ ms = condition − baseline, mean [95 % CI], ✱ = CI excludes 0, (%) of the baseline mean. A2A / MCP: the hop's total; agents: own non-LLM time.

| kind | hop / tool / agent | C0b | C1 | C2 | C2+P | C0+P |
|---|---|---|---|---|---|---|
| a2a | triage->enrichment | -1.1 [-5.8, 3.5] (-2%) | +32.5 [27.6, 37.4] ✱ (+62%) | +42.7 [36.8, 48.7] ✱ (+81%) | +37.4 [32.5, 42.2] ✱ (+71%) | +3.1 [-2.3, 9.1] (+6%) |
| a2a | enrichment->correlation | -2.9 [-7.0, 1.2] (-5%) | +29.3 [25.2, 33.5] ✱ (+54%) | +39.2 [34.3, 44.1] ✱ (+73%) | +40.8 [35.7, 46.3] ✱ (+76%) | +0.9 [-3.7, 5.7] (+2%) |
| a2a | correlation->response | -1.0 [-6.2, 4.5] (-2%) | +26.5 [21.8, 31.2] ✱ (+49%) | +35.5 [30.5, 40.5] ✱ (+65%) | +34.4 [29.3, 39.5] ✱ (+63%) | +1.1 [-3.5, 5.8] (+2%) |
| a2a | response->verification | +2.0 [-3.4, 7.9] (+4%) | +33.4 [28.3, 38.6] ✱ (+65%) | +40.7 [35.3, 46.5] ✱ (+79%) | +35.8 [31.0, 40.7] ✱ (+69%) | +0.8 [-3.3, 4.9] (+2%) |
| a2a | triage->reporter | -2.1 [-4.2, 0.0] (-5%) | +29.7 [26.5, 33.7] ✱ (+69%) | +37.8 [35.3, 40.3] ✱ (+88%) | +32.8 [30.7, 34.9] ✱ (+76%) | +0.9 [-1.3, 3.0] (+2%) |
| mcp | related_alerts | +8.4 [2.4, 14.3] ✱ (+7%) | +45.3 [38.8, 51.7] ✱ (+38%) | +53.1 [46.6, 59.6] ✱ (+44%) | +35.1 [29.4, 40.9] ✱ (+29%) | +2.7 [-3.1, 8.6] (+2%) |
| mcp | create_incident | -0.6 [-2.3, 1.1] (-2%) | +30.0 [28.2, 31.9] ✱ (+87%) | +39.9 [36.3, 45.1] ✱ (+116%) | +33.8 [31.5, 36.1] ✱ (+98%) | -0.1 [-1.8, 1.6] (-0%) |
| mcp | lookup_asset | -0.5 [-2.1, 1.1] (-2%) | +28.2 [26.6, 29.8] ✱ (+111%) | +36.9 [34.9, 38.9] ✱ (+146%) | +33.0 [31.2, 34.9] ✱ (+130%) | +0.3 [-1.3, 2.0] (+1%) |
| mcp | lookup_ioc | -0.8 [-8.3, 4.5] (-3%) | +29.8 [22.0, 35.8] ✱ (+100%) | +34.5 [27.0, 39.9] ✱ (+115%) | +29.0 [21.7, 33.9] ✱ (+97%) | -3.0 [-10.3, 1.7] (-10%) |
| mcp | next_alerts | +18.8 [-4.8, 42.6] (+4%) | +28.8 [6.4, 51.0] ✱ (+5%) | +33.0 [8.5, 56.7] ✱ (+6%) | -3.9 [-26.9, 18.9] (-1%) | +18.3 [-7.2, 44.1] (+3%) |
| mcp | lookup_user | +2.1 [0.2, 4.1] ✱ (+10%) | +31.4 [29.7, 33.2] ✱ (+151%) | +37.2 [35.6, 39.0] ✱ (+179%) | +32.6 [31.1, 34.2] ✱ (+157%) | +0.3 [-1.0, 1.5] (+1%) |
| mcp | update_incident | -1.0 [-4.3, 2.3] (-3%) | +31.4 [27.3, 35.5] ✱ (+106%) | +35.6 [31.3, 40.4] ✱ (+120%) | +29.3 [26.1, 32.3] ✱ (+99%) | +0.1 [-3.4, 3.6] (+0%) |
| mcp | contain | +39.8 [-5.9, 98.8] (+42%) | +31.8 [4.5, 60.2] ✱ (+33%) | +124.0 [23.1, 296.3] ✱ (+129%) | +39.4 [0.9, 86.0] ✱ (+41%) | +2.6 [-25.2, 30.4] (+3%) |
| agent | Triage | +2.8 [-5.6, 11.4] (+2%) | +66.9 [56.2, 78.2] ✱ (+41%) | +80.5 [70.8, 90.7] ✱ (+49%) | +58.0 [49.1, 67.0] ✱ (+35%) | +2.5 [-6.2, 10.9] (+2%) |
| agent | Enrichment | -7.2 [-20.3, 4.7] (-4%) | +110.6 [96.6, 123.7] ✱ (+61%) | +141.0 [127.0, 153.9] ✱ (+78%) | +125.1 [111.2, 138.2] ✱ (+69%) | -6.9 [-19.6, 4.6] (-4%) |
| agent | Correlation | +37.1 [-7.8, 83.3] (+4%) | +94.4 [53.4, 136.5] ✱ (+11%) | +126.4 [81.9, 172.4] ✱ (+15%) | +71.5 [29.2, 115.5] ✱ (+9%) | +12.4 [-34.2, 60.1] (+1%) |
| agent | Response | -8.9 [-25.1, 3.3] (-13%) | +5.8 [-10.4, 17.9] (+8%) | +20.7 [0.4, 41.0] ✱ (+30%) | +17.6 [-2.0, 36.8] (+26%) | -7.8 [-23.1, 4.2] (-11%) |
| agent | Verification | -3.3 [-10.5, 3.6] (-4%) | +54.1 [46.3, 61.6] ✱ (+67%) | +73.2 [65.3, 80.8] ✱ (+91%) | +66.1 [57.5, 74.9] ✱ (+82%) | +2.2 [-5.6, 9.8] (+3%) |
| agent | Reporter | -0.3 [-4.6, 5.3] (-0%) | +51.0 [47.2, 54.8] ✱ (+63%) | +65.6 [60.6, 71.4] ✱ (+81%) | +55.7 [52.0, 59.5] ✱ (+69%) | -0.4 [-3.7, 3.0] (-1%) |

## Correctness

| cond | n | accuracy [Wilson 95 %] | recall benign | recall escalate | needs_review | errors | path mix |
|---|---|---|---|---|---|---|---|
| C0 | 1000 | 0.832 [0.81, 0.85] | 0.71 [0.67, 0.75] (n=500) | 0.95 [0.93, 0.97] (n=500) | 0 | 0 | benign=675, escalate=325 |
| C0b | 1000 | 0.837 [0.81, 0.86] | 0.70 [0.66, 0.74] (n=500) | 0.97 [0.95, 0.98] (n=500) | 0 | 0 | benign=677, escalate=323 |
| C1 | 1000 | 0.823 [0.80, 0.85] | 0.70 [0.66, 0.74] (n=500) | 0.94 [0.92, 0.96] (n=500) | 0 | 0 | benign=673, escalate=327 |
| C2 | 1000 | 0.831 [0.81, 0.85] | 0.71 [0.66, 0.74] (n=500) | 0.96 [0.93, 0.97] (n=500) | 0 | 0 | benign=672, escalate=328 |
| C2+P | 1000 | 0.825 [0.80, 0.85] | 0.69 [0.65, 0.73] (n=500) | 0.96 [0.94, 0.97] (n=500) | 0 | 0 | benign=674, escalate=326 |
| C0+P | 1000 | 0.834 [0.81, 0.86] | 0.71 [0.66, 0.74] (n=500) | 0.96 [0.94, 0.98] (n=500) | 0 | 0 | benign=678, escalate=322 |

**Process** — *how* the verdict was reached. **routing** = triage sent the alert down the path its ground truth requires (escalate → investigation chain, benign → short path); **consistent** = the final disposition matches the path taken; **strict** = routed correctly *and* the right verdict (the designed behaviour). A short-pathed escalate alert that still ends as `incident` counts as a correct *verdict* above but was never investigated or contained.

| cond | n | routing [Wilson 95 %] | escalate → chain | benign → short | consistent | strict | short path → incident | chain → dismissed |
|---|---|---|---|---|---|---|---|---|
| C0 | 1000 | 0.777 [0.75, 0.80] | 301/500 | 476/500 | 0.702 [0.67, 0.73] | 0.656 [0.63, 0.68] | 296 | 1 |
| C0b | 1000 | 0.769 [0.74, 0.79] | 296/500 | 473/500 | 0.689 [0.66, 0.72] | 0.648 [0.62, 0.68] | 310 | 0 |
| C1 | 1000 | 0.779 [0.75, 0.80] | 303/500 | 476/500 | 0.705 [0.68, 0.73] | 0.654 [0.62, 0.68] | 294 | 0 |
| C2 | 1000 | 0.778 [0.75, 0.80] | 303/500 | 475/500 | 0.700 [0.67, 0.73] | 0.655 [0.62, 0.68] | 298 | 1 |
| C2+P | 1000 | 0.768 [0.74, 0.79] | 297/500 | 471/500 | 0.692 [0.66, 0.72] | 0.643 [0.61, 0.67] | 307 | 0 |
| C0+P | 1000 | 0.776 [0.75, 0.80] | 299/500 | 477/500 | 0.693 [0.66, 0.72] | 0.652 [0.62, 0.68] | 306 | 0 |

Confusion (true → predicted):

- **C0**: benign->benign: 356, benign->escalate: 144, escalate->benign: 23, escalate->escalate: 476, escalate->unknown: 1
- **C0b**: benign->benign: 352, benign->escalate: 148, escalate->benign: 14, escalate->escalate: 485, escalate->unknown: 1
- **C1**: benign->benign: 351, benign->escalate: 149, escalate->benign: 27, escalate->escalate: 472, escalate->unknown: 1
- **C2**: benign->benign: 353, benign->escalate: 147, escalate->benign: 21, escalate->escalate: 478, escalate->unknown: 1
- **C2+P**: benign->benign: 346, benign->escalate: 154, escalate->benign: 20, escalate->escalate: 479, escalate->unknown: 1
- **C0+P**: benign->benign: 353, benign->escalate: 147, escalate->benign: 18, escalate->escalate: 481, escalate->unknown: 1

## Against C0b

The same comparisons with **C0b** as the baseline.

### Overhead vs C0b

#### C0 vs C0b

Common alerts: 1000 · path changed: 48 · verdict changed: 69

| path | pairs | Δ latency (s) | Δ median latency (s) | Δ non-LLM s | Δ LLM s | Δ tokens | Δ LLM calls | unpaired Δ latency (s) |
|---|---|---|---|---|---|---|---|---|
| all | 952 | -0.4 [-1.4, 0.5] (-1%) | -0.1 [-0.5, 0.1] | +0.0 [-0.0, 0.0] | -0.4 [-1.4, 0.5] | -33 [-286, 224] | -0.02 [-0.07, 0.03] | -0.3 [-7.6, 7.1] (-0%) |
| benign | 652 | -0.3 [-0.6, 0.0] (-1%) | -0.1 [-0.5, 0.1] | +0.0 [-0.0, 0.0] | -0.3 [-0.6, 0.0] | -113 [-190, -35] ✱ | -0.06 [-0.10, -0.02] ✱ | -0.4 [-1.0, 0.2] (-1%) |
| escalate | 300 | -0.7 [-3.7, 2.2] (-0%) | -0.4 [-3.3, 2.3] | +0.0 [-0.0, 0.1] | -0.8 [-3.7, 2.1] | +142 [-662, 917] | +0.08 [-0.05, 0.21] | -1.2 [-5.2, 2.7] (-1%) |

#### C1 vs C0b

Common alerts: 1000 · path changed: 42 · verdict changed: 80

| path | pairs | Δ latency (s) | Δ median latency (s) | Δ non-LLM s | Δ LLM s | Δ tokens | Δ LLM calls | unpaired Δ latency (s) |
|---|---|---|---|---|---|---|---|---|
| all | 958 | +0.1 [-0.9, 1.0] (+0%) | +0.1 [-0.1, 0.4] | +0.2 [0.2, 0.3] ✱ | -0.4 [-1.5, 0.6] | -107 [-361, 145] | -0.01 [-0.06, 0.04] | +0.7 [-6.7, 8.3] (+1%) |
| benign | 654 | +0.0 [-0.3, 0.3] (+0%) | +0.1 [-0.1, 0.3] | +0.1 [0.1, 0.1] ✱ | -0.1 [-0.4, 0.2] | -28 [-99, 43] | -0.02 [-0.05, 0.02] | -0.0 [-0.6, 0.5] (-0%) |
| escalate | 304 | +0.2 [-2.8, 3.0] (+0%) | +0.7 [-2.3, 4.3] | +0.5 [0.4, 0.5] ✱ | -1.1 [-4.3, 2.1] | -277 [-1076, 481] | +0.02 [-0.13, 0.15] | +0.1 [-4.1, 4.4] (+0%) |

#### C2 vs C0b

Common alerts: 1000 · path changed: 47 · verdict changed: 68

| path | pairs | Δ latency (s) | Δ median latency (s) | Δ non-LLM s | Δ LLM s | Δ tokens | Δ LLM calls | unpaired Δ latency (s) |
|---|---|---|---|---|---|---|---|---|
| all | 953 | -0.2 [-1.2, 0.7] (-0%) | -0.1 [-0.4, 0.1] | +0.3 [0.3, 0.3] ✱ | -0.8 [-1.9, 0.2] | -246 [-520, 11] | -0.06 [-0.12, -0.01] ✱ | +0.5 [-6.9, 7.7] (+1%) |
| benign | 651 | -0.2 [-0.5, 0.1] (-0%) | -0.2 [-0.5, 0.1] | +0.2 [0.2, 0.2] ✱ | -0.3 [-0.6, -0.0] ✱ | -122 [-189, -53] ✱ | -0.07 [-0.10, -0.03] ✱ | -0.2 [-0.8, 0.3] (-1%) |
| escalate | 302 | -0.4 [-3.5, 2.5] (-0%) | +1.1 [-1.8, 4.9] | +0.6 [0.5, 0.6] ✱ | -1.8 [-5.1, 1.4] | -514 [-1341, 294] | -0.04 [-0.21, 0.11] | -0.7 [-4.8, 3.4] (-0%) |

#### C2+P vs C0b

Common alerts: 1000 · path changed: 41 · verdict changed: 72

| path | pairs | Δ latency (s) | Δ median latency (s) | Δ non-LLM s | Δ LLM s | Δ tokens | Δ LLM calls | unpaired Δ latency (s) |
|---|---|---|---|---|---|---|---|---|
| all | 959 | -0.3 [-1.4, 0.7] (-0%) | -0.2 [-0.6, 0.2] | +0.2 [0.2, 0.3] ✱ | -0.8 [-1.9, 0.3] | -39 [-308, 233] | -0.04 [-0.10, 0.01] | +0.3 [-7.2, 7.5] (+0%) |
| benign | 655 | -0.3 [-0.6, -0.0] ✱ (-1%) | -0.3 [-0.6, 0.0] | +0.1 [0.1, 0.1] ✱ | -0.4 [-0.8, -0.1] ✱ | -141 [-211, -69] ✱ | -0.07 [-0.11, -0.04] ✱ | -0.4 [-1.0, 0.2] (-1%) |
| escalate | 304 | -0.3 [-3.6, 3.0] (-0%) | +0.7 [-2.5, 3.5] | +0.5 [0.4, 0.5] ✱ | -1.6 [-5.1, 1.8] | +183 [-664, 1023] | +0.03 [-0.14, 0.18] | +0.0 [-4.2, 4.3] (+0%) |

#### C0+P vs C0b

Common alerts: 1000 · path changed: 41 · verdict changed: 73

| path | pairs | Δ latency (s) | Δ median latency (s) | Δ non-LLM s | Δ LLM s | Δ tokens | Δ LLM calls | unpaired Δ latency (s) |
|---|---|---|---|---|---|---|---|---|
| all | 959 | -0.8 [-1.8, 0.1] (-1%) | -0.0 [-0.4, 0.3] | +0.0 [-0.0, 0.0] | -1.1 [-2.1, -0.0] ✱ | -252 [-521, 21] | -0.07 [-0.13, -0.01] ✱ | -0.9 [-8.2, 6.5] (-1%) |
| benign | 657 | -0.4 [-0.7, -0.1] ✱ (-1%) | -0.1 [-0.4, 0.2] | -0.0 [-0.0, 0.0] | -0.4 [-0.7, -0.1] ✱ | -142 [-207, -78] ✱ | -0.08 [-0.11, -0.04] ✱ | -0.5 [-1.0, 0.1] (-2%) |
| escalate | 302 | -1.7 [-4.7, 1.2] (-1%) | +0.8 [-2.0, 4.0] | +0.0 [-0.0, 0.1] | -2.4 [-5.7, 0.7] | -493 [-1357, 372] | -0.04 [-0.21, 0.12] | -1.2 [-5.4, 3.2] (-1%) |

### Decision stability vs C0b

| cond | pairs | changed | rate [95 % CI] | upper 95 % | base✓ cond✗ | cond✓ base✗ | McNemar p | p > floor | route changed (upper 95 %) |
|---|---|---|---|---|---|---|---|---|---|
| C0 (noise floor) | 1000 | 69 | 0.069 [0.054, 0.087] | 0.084 | 37 | 32 | 0.630 | — | 48/1000 (0.061) |
| C1 | 1000 | 80 | 0.080 [0.064, 0.099] | 0.096 | 47 | 33 | 0.146 | 0.197 | 42/1000 (0.054) |
| C2 | 1000 | 68 | 0.068 [0.053, 0.085] | 0.083 | 37 | 31 | 0.545 | 0.570 | 47/1000 (0.060) |
| C2+P | 1000 | 72 | 0.072 [0.057, 0.090] | 0.087 | 42 | 30 | 0.195 | 0.431 | 41/1000 (0.053) |
| C0+P | 1000 | 73 | 0.073 [0.058, 0.091] | 0.088 | 38 | 35 | 0.815 | 0.397 | 41/1000 (0.053) |

### Per-hop Δ vs C0b

Δ ms = condition − baseline, mean [95 % CI], ✱ = CI excludes 0, (%) of the baseline mean. A2A / MCP: the hop's total; agents: own non-LLM time.

| kind | hop / tool / agent | C0 | C1 | C2 | C2+P | C0+P |
|---|---|---|---|---|---|---|
| a2a | triage->enrichment | +1.1 [-3.6, 5.7] (+2%) | +33.6 [28.5, 38.7] ✱ (+65%) | +43.8 [37.8, 50.1] ✱ (+85%) | +38.5 [33.4, 43.4] ✱ (+75%) | +4.2 [-1.5, 10.3] (+8%) |
| a2a | enrichment->correlation | +2.9 [-1.4, 7.1] (+6%) | +32.2 [27.8, 36.8] ✱ (+63%) | +42.1 [37.0, 47.3] ✱ (+82%) | +43.7 [38.2, 49.4] ✱ (+86%) | +3.8 [-1.1, 8.8] (+7%) |
| a2a | correlation->response | +1.0 [-4.5, 6.2] (+2%) | +27.5 [22.0, 32.6] ✱ (+51%) | +36.5 [30.8, 42.1] ✱ (+68%) | +35.4 [29.7, 41.0] ✱ (+66%) | +2.1 [-3.3, 7.4] (+4%) |
| a2a | response->verification | -2.0 [-8.0, 3.4] (-4%) | +31.4 [24.8, 37.9] ✱ (+58%) | +38.7 [31.8, 45.5] ✱ (+72%) | +33.8 [27.3, 39.8] ✱ (+63%) | -1.2 [-7.0, 4.3] (-2%) |
| a2a | triage->reporter | +2.1 [0.0, 4.2] ✱ (+5%) | +31.8 [28.6, 35.8] ✱ (+78%) | +39.9 [37.6, 42.3] ✱ (+98%) | +34.9 [32.9, 36.9] ✱ (+85%) | +3.0 [1.0, 5.0] ✱ (+7%) |
| mcp | related_alerts | -8.4 [-14.5, -2.3] ✱ (-7%) | +36.9 [30.3, 43.5] ✱ (+29%) | +44.7 [38.0, 51.6] ✱ (+35%) | +26.7 [20.6, 32.5] ✱ (+21%) | -5.7 [-11.7, 0.4] (-4%) |
| mcp | create_incident | +0.6 [-1.1, 2.3] (+2%) | +30.6 [28.8, 32.5] ✱ (+90%) | +40.5 [37.0, 45.8] ✱ (+119%) | +34.4 [32.2, 36.6] ✱ (+101%) | +0.5 [-1.1, 2.1] (+2%) |
| mcp | lookup_asset | +0.5 [-1.1, 2.1] (+2%) | +28.7 [27.2, 30.2] ✱ (+116%) | +37.4 [35.4, 39.4] ✱ (+151%) | +33.5 [31.8, 35.3] ✱ (+135%) | +0.8 [-0.7, 2.4] (+3%) |
| mcp | lookup_ioc | +0.8 [-4.6, 8.5] (+3%) | +30.6 [26.1, 35.2] ✱ (+105%) | +35.3 [31.3, 39.0] ✱ (+121%) | +29.7 [26.2, 33.0] ✱ (+102%) | -2.2 [-5.6, 0.9] (-8%) |
| mcp | next_alerts | -18.8 [-42.4, 5.0] (-3%) | +10.0 [-13.1, 33.0] (+2%) | +14.2 [-10.1, 38.3] (+3%) | -22.7 [-45.8, 0.0] (-4%) | -0.5 [-26.2, 25.4] (-0%) |
| mcp | lookup_user | -2.1 [-4.1, -0.2] ✱ (-9%) | +29.3 [26.9, 31.6] ✱ (+128%) | +35.2 [32.9, 37.4] ✱ (+154%) | +30.6 [28.3, 32.7] ✱ (+134%) | -1.8 [-3.9, 0.1] (-8%) |
| mcp | update_incident | +1.0 [-2.2, 4.3] (+4%) | +32.4 [28.5, 36.3] ✱ (+113%) | +36.7 [32.4, 41.3] ✱ (+128%) | +30.3 [27.3, 33.2] ✱ (+106%) | +1.1 [-2.3, 4.4] (+4%) |
| mcp | contain | -39.8 [-98.1, 6.2] (-29%) | -8.1 [-67.9, 38.6] (-6%) | +84.2 [-38.3, 265.6] (+62%) | -0.4 [-66.3, 60.1] (-0%) | -37.3 [-97.0, 9.6] (-27%) |
| agent | Triage | -2.8 [-11.4, 6.0] (-2%) | +64.1 [53.5, 75.4] ✱ (+38%) | +77.7 [68.0, 88.0] ✱ (+47%) | +55.2 [46.4, 64.2] ✱ (+33%) | -0.3 [-8.9, 8.3] (-0%) |
| agent | Enrichment | +7.2 [-4.5, 20.1] (+4%) | +117.7 [106.6, 129.4] ✱ (+67%) | +148.1 [136.8, 159.3] ✱ (+85%) | +132.2 [121.2, 143.5] ✱ (+76%) | +0.3 [-9.3, 9.8] (+0%) |
| agent | Correlation | -37.1 [-83.2, 7.8] (-4%) | +57.3 [10.7, 103.2] ✱ (+7%) | +89.3 [41.9, 137.1] ✱ (+10%) | +34.4 [-12.6, 81.1] (+4%) | -24.7 [-75.9, 25.6] (-3%) |
| agent | Response | +8.9 [-3.2, 25.1] (+15%) | +14.7 [6.5, 22.9] ✱ (+25%) | +29.6 [15.4, 47.7] ✱ (+50%) | +26.5 [13.5, 43.7] ✱ (+45%) | +1.2 [-6.7, 8.8] (+2%) |
| agent | Verification | +3.3 [-3.8, 10.6] (+4%) | +57.4 [50.6, 64.5] ✱ (+74%) | +76.5 [69.4, 83.4] ✱ (+99%) | +69.3 [61.4, 77.8] ✱ (+90%) | +5.5 [-1.3, 12.5] (+7%) |
| agent | Reporter | +0.3 [-5.2, 4.6] (+0%) | +51.3 [45.6, 56.2] ✱ (+64%) | +65.9 [59.3, 72.6] ✱ (+82%) | +56.1 [50.4, 60.8] ✱ (+70%) | -0.1 [-5.7, 4.4] (-0%) |

## C2+P vs C2

Only the difference between C2 and C2+P varies; same tables as above (`p > floor` against the C0b noise floor).

### Overhead vs C2

#### C2+P vs C2

Common alerts: 1000 · path changed: 40 · verdict changed: 76

| path | pairs | Δ latency (s) | Δ median latency (s) | Δ non-LLM s | Δ LLM s | Δ tokens | Δ LLM calls | unpaired Δ latency (s) |
|---|---|---|---|---|---|---|---|---|
| all | 960 | +0.1 [-0.8, 1.1] (+0%) | -0.0 [-0.4, 0.3] | -0.1 [-0.1, -0.0] ✱ | +0.2 [-0.7, 1.1] | +278 [33, 522] ✱ | +0.03 [-0.02, 0.08] | -0.2 [-7.6, 7.2] (-0%) |
| benign | 653 | -0.2 [-0.5, 0.2] (-1%) | -0.1 [-0.3, 0.2] | -0.0 [-0.1, -0.0] ✱ | -0.1 [-0.5, 0.2] | -21 [-90, 50] | -0.01 [-0.04, 0.03] | -0.2 [-0.7, 0.4] (-1%) |
| escalate | 307 | +0.7 [-2.1, 3.5] (+0%) | +0.4 [-2.7, 4.1] | -0.1 [-0.2, -0.1] ✱ | +0.8 [-2.0, 3.6] | +912 [173, 1651] ✱ | +0.09 [-0.04, 0.23] | +0.7 [-3.5, 5.0] (+0%) |

### Decision stability vs C2

| cond | pairs | changed | rate [95 % CI] | upper 95 % | base✓ cond✗ | cond✓ base✗ | McNemar p | p > floor | route changed (upper 95 %) |
|---|---|---|---|---|---|---|---|---|---|
| C2+P | 1000 | 76 | 0.076 [0.060, 0.094] | 0.091 | 41 | 35 | 0.567 | 0.303 | 40/1000 (0.052) |

### Per-hop Δ vs C2

Δ ms = condition − baseline, mean [95 % CI], ✱ = CI excludes 0, (%) of the baseline mean. A2A / MCP: the hop's total; agents: own non-LLM time.

| kind | hop / tool / agent | C2+P |
|---|---|---|
| a2a | triage->enrichment | -5.3 [-11.7, 0.9] (-6%) |
| a2a | enrichment->correlation | +1.6 [-4.3, 7.8] (+2%) |
| a2a | correlation->response | -1.2 [-6.4, 4.3] (-1%) |
| a2a | response->verification | -5.0 [-11.2, 1.1] (-5%) |
| a2a | triage->reporter | -5.0 [-7.5, -2.7] ✱ (-6%) |
| mcp | related_alerts | -18.0 [-24.4, -11.6] ✱ (-10%) |
| mcp | create_incident | -6.1 [-11.6, -2.1] ✱ (-8%) |
| mcp | lookup_asset | -3.8 [-6.0, -1.7] ✱ (-6%) |
| mcp | lookup_ioc | -5.5 [-8.9, -2.3] ✱ (-9%) |
| mcp | next_alerts | -36.9 [-59.7, -13.0] ✱ (-7%) |
| mcp | lookup_user | -4.6 [-6.6, -2.6] ✱ (-8%) |
| mcp | update_incident | -6.4 [-10.9, -2.3] ✱ (-10%) |
| mcp | contain | -84.6 [-262.1, 30.5] (-38%) |
| agent | Triage | -22.5 [-32.7, -12.4] ✱ (-9%) |
| agent | Enrichment | -15.9 [-28.2, -3.1] ✱ (-5%) |
| agent | Correlation | -54.9 [-101.8, -8.4] ✱ (-6%) |
| agent | Response | -3.1 [-24.0, 17.5] (-4%) |
| agent | Verification | -7.2 [-15.7, 1.8] (-5%) |
| agent | Reporter | -9.9 [-15.9, -4.6] ✱ (-7%) |

## Notes on reading this

- CIs are percentile bootstrap over alerts. Alerts in a run share the vLLM server (concurrency > 1), so they are not fully independent — treat CIs as indicative, and prefer repeated runs per condition (pass several dirs with the same label).
- p95 at small n is close to the max; it has no CI here for that reason.
- non-LLM s = end-to-end latency − summed LLM span time of the alert's trace: tool calls, A2A hops, framework time and — at C1/C2 — the PDP round-trips. It is the closest proxy for the control's own cost.
- Errors are excluded from efficiency and counted as wrong in correctness.
- A changed path/verdict vs the baseline is LLM non-determinism or the control interfering with legitimate flow — the noise-floor row separates the two statistically; the PDP log (`DENY` lines) shows it per alert.
- alerts/min = alerts ÷ wall-clock of the run's segments (a resumed run excludes the gap). Latency and throughput are only comparable at the same concurrency and setup.
- retried = alerts re-driven after a lost connection to the triage endpoint (the broken attempt is not recorded). The interrupted attempt may still have finished in-cluster, adding some load for a moment — a handful of retries is harmless; many are worth a note.
