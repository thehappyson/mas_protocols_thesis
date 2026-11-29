# Measurement runbook — C0 / C1 / C2 / +P (security–efficiency trade-off)

The measurement design: drive the **same** workload through the pipeline under each
condition, fire the **same** attacks at each, capture everything locally, and render
the evaluation. The apparatus (`run_experiment.py`, `injector.py`, `sweep.py`,
`evaluate.py`, `compare.py`, `trust_graph.py`) is fixed; this doc is the **design and
drive order**. Operator details (all flags, port-forwards, troubleshooting):
[`RUNNING_EXPERIMENTS.md`](RUNNING_EXPERIMENTS.md). Linear copy-paste checklist:
[`RUN_C0_C1_C2_STEPS.md`](RUN_C0_C1_C2_STEPS.md).

| condition | overlay | control |
|---|---|---|
| **C0** | `overlays/reportable` | none (baseline) — no PDP exists |
| **C0b** | `overlays/reportable` | none — a **repeat of C0** (the noise floor, see below) |
| **C1** | `overlays/reportable-c1` | capability tokens, tier t1 (path-bound macaroons) |
| **C2** | `overlays/reportable-c2` | tier t2: C1 + task binding, task-scoped TTL, one-time `jti` |
| **C2+P** | `overlays/reportable-c2-p` | C2 + integrity pinning (P): closed pin-set over tool manifests + agent cards |
| **C0+P** | `overlays/reportable-p` | P alone (no capability tokens) |

Comparisons: **C0 → C1** (what capability tokens buy and cost), **C1 → C2** (what the
stronger tier buys and costs), **C2 → C2+P** and **C0 → C0+P** (what pinning buys and
costs, at both ends of C), each against the **C0 ↔ C0b** noise floor. P is orthogonal to
C (agents check it at discovery, the PEPs check C per call), so C1+P is left out.

> **The first n = 1000 series (2026-11-28/29, C0–C2, no hooks/P) is superseded**: P
> needs new images (agents + tools), and the injector now also fires A6/A7 in every
> condition, so ALL six conditions are re-run on one set of images. Keep the first
> series as a pilot-scale replication, never pool it with the new one.

> **The n=30 runs are the pilot.** They validated the apparatus; they are not pooled
> with the n=1000 series. Same GPU, but different images. In the pilot's C1/C2 runs,
> LLM-driven delegations named the action (`delegate_to_verification`) as the
> capability target, so the PDP refused them and verification/containment never ran.
> That biased the pilot's C1/C2 overhead low. `evaluate.py` warns when setups differ.

## Fixed parameters (identical across ALL conditions)

| parameter | value | why |
|---|---|---|
| GPU | **1× A100 80 GB PCIe** (the same card type for every condition) | BF16 leaves 244,394 tokens of KV cache. The H200 is only offered as an 8× SXM5 node; an H100 PCIe has about the same memory and bandwidth at ~1.7× the price |
| model / serving | Qwen3.8-27B, **BF16, no quantization**, vLLM image + flags as in `base/platform/vllm.yaml` | the system under test stays the real model |
| `COUNT` | **1000** | see "Why n = 1000" |
| `ESCALATE_FRAC` | **0.5** | the full delegation chain (where the PDP hops live) is exercised |
| `SEED` | **1337** | same seed → same 1000 alerts in every condition → paired comparison |
| `CONCURRENCY` | **8** (from the sweep, below) | latency/throughput are only comparable at the same value |
| injector | `--scenarios A1,A2,A3,A5,A6,A7 --repeat 10` | 9 verdicts × 10 per condition; A5 is `n/a` without C, so every table has the same rows |
| pin-set | `deployment/components/pinning/pinset.json`, captured from the clean deployment | the trust anchor of P; `series.py` captures it before the first +P condition |

`run_experiment.py` records the actual setup (GPU, vLLM image/args, all images,
resources) in each run's `config.json`; `evaluate.py` refuses silence when they differ.

### Why n = 1000
- **Decision stability** ("the control does not change decisions") is the claim that
  needs n: with 0 changed decisions the exact one-sided 95 % upper bound on the change
  rate is ≈ 3/n → **0.3 % at n = 1000** (10 % at n = 30).
- **Accuracy**: Wilson ±≈0.02 at n = 1000 (±0.12 at n = 30).
- **Control overhead** (paired Δ non-LLM time) is already tight at n = 30; n = 1000
  makes it per-path robust.
- **Security** verdicts are deterministic → repetitions (`--repeat 10`), not n.

### Why the noise floor (C0b)
vLLM is not bit-deterministic across batch compositions, even at temperature 0, so a
repeat of the *same* condition changes some decisions (the pilot's two C0 runs already
disagreed on 3/30 alerts — on different images, so an upper estimate). C0b measures that
rate; `evaluate.py --noise-floor C0b` tests whether C1/C2 change **more** decisions than
C0b does (Fisher exact, one-sided). The same row is the noise floor for latency deltas.

### Why the sweep (before the series)
Concurrency is chosen once, on **C2** (the most demanding: most PDP load, TTL, one-time
`jti`), by `sweep.py`: the highest level with no errors, no vLLM preemptions, no
`expired` DENYs and **flat non-LLM time** (≤ +25 % vs the lowest level). Rising non-LLM
time means something besides the GPU saturates (CPU throttling of PDP/tools/agents,
Postgres) — that would be *measured as control overhead*, so it must be excluded.
Latency itself rises with concurrency by design (batching).

**Decision (2026-11-28, A100, `results/sweep-C2-20261128T174625Z.md`): concurrency 8.**

| conc. | alerts/min | max KV | preempt. | non-LLM benign / escalate (s) |
|---|---|---|---|---|
| **8** | 4.93 | 41 % | 0 | 0.85 / 2.48 |
| 16 | 5.99 | 88 % | 0 | 1.14 (+34 %) / 2.57 |
| 32 | 6.92 | 82 % | 0 | 2.07 / 3.57 |
| 64 | 7.29 | 99 % | 1 | 5.09 / 8.35 |

16 would be about 20 % faster, but its benign non-LLM time is already +34 % (over the
+25 % rule), and 88 % KV from only 40 alerts leaves little headroom over 1000. This
sweep can't tell whether that rise is plain CPU contention or PDP queueing; the second
would inflate the C1/C2 overhead. So the series runs at 8: **~3.4 h per condition**.

The sweep's per-level accuracies (0.85 / 0.65 / 0.80 / 0.85) are no load effect. Each
level draws its own 40 alerts (seed 9000 + level); 26/40 vs 34/40 gives Fisher
p = 0.07. c16 happened to draw more benign alerts that sound destructive (User
Deletion 4/4 and Directory Deleted 2/2 overridden to "incident").

## Series on one cluster — in place, in this order

```
(sweep (C2))  →  downgrade to C0  →  C0  →  C0b  →  C1  →  C2  →  C2+P  →  C0+P
```
The concurrency sweep is not repeated: same GPU, same concurrency; the image change
adds only idle hooks and (at +P) one hash per listed tool / resolved card.

- **Upward in place is clean.** C0 → C1 adds the PDP and flips enforcement on; C1 → C2
  only changes the PDP's env (the PDP restarts, which empties its replay cache); C2 →
  C2+P adds the pin-set and `PINNING_ENFORCEMENT` on the agents.
- **C2+P → C0+P** takes C away again (PDP deleted, enforcement unset — the same cleanup
  as the downgrade after the sweep); P stays. Before the first +P condition the pin-set
  is snapshotted from the running (clean) deployment; after the apply every agent must
  log that it loaded exactly that pin-set, else the series aborts.
- **DB carry-over is harmless.** The ticketing tool only creates incidents and updates
  them by their own id; containment's `audit_log` is append-only; nothing reads either
  back. So rows from an earlier condition cannot influence a later one.
- **Downward (C2 → C0, after the sweep) needs a manual cleanup**: `apply` never deletes,
  so the PDP and `CAPABILITY_ENFORCEMENT` would stay behind. Three commands —
  RUNNING_EXPERIMENTS.md §2.
- **Restart vLLM before every condition** (and before the sweep) and wait for Ready:
  it empties the prefix cache. The same seed means the same prompts, so a warm cache
  would make every later condition look faster.

**Unattended:** `experiments/series.py --conc 8` runs exactly the steps below for
C0 → C0b → C1 → C2 → C2+P → C0+P, then the evaluation, with resumable state (about
22–24 h: 6 × ~3.4 h executor + vLLM restarts + 5 injector runs). Split it over two
nights with `--conditions` if needed. Operator details are in RUNNING_EXPERIMENTS.md §0a.

## Order within one condition
1. `kubectl apply` the overlay; verify (C1/C2: `tier=` line of the PDP log).
2. Restart vLLM, wait Ready (≤ 25 min).
3. Port-forwards: `experiments/portforwards.sh <C0|C1|C2|C0+P|C2+P>`, left running. It
   restarts any forward whose pod was replaced (apply, vLLM restart) by itself; only
   switch it (Ctrl-C, start with the new label) when C is switched on/off (PDP forward).
4. Executor (efficiency + correctness), **~3.4 h** at n = 1000 and concurrency 8
   (1000 / 4.93 alerts/min from the sweep). Survives dropped forwards; `--resume` if it stops.
5. **Then** the injector (security). Not concurrently: the executor's `--pod-logs`
   stream would otherwise contain the attack denials, which the trust graph would draw
   as denied legitimate edges. (C0b: no injector — same cluster state as C0.)
   The A6/A7 hooks are reset after every attack (and expire after 120 s anyway), so
   the injector never leaves a component compromised for the next condition.

## Report

Primary — all conditions in one evaluation, against the noise floor:
```bash
$PY experiments/evaluate.py C0=experiments/results/<C0-run> C0b=experiments/results/<C0b-run> C1=experiments/results/<C1-run> C2=experiments/results/<C2-run> C2+P=experiments/results/<C2+P-run> C0+P=experiments/results/<C0+P-run> --order C0,C0b,C1,C2,C2+P,C0+P --noise-floor C0b --pair C2+P:C2 --inj C0=experiments/results/<C0-inj>/injector --inj C1=experiments/results/<C1-inj>/injector --inj C2=experiments/results/<C2-inj>/injector --inj C2+P=experiments/results/<C2+P-inj>/injector --inj C0+P=experiments/results/<C0+P-inj>/injector --out experiments/results/evaluation.md --json experiments/results/evaluation.json
```
Read: **Security** (k/10 per mode), **Overhead** (paired, path-matched Δ non-LLM s =
the control's cost; C0b's row = the latency noise floor), **Per-hop latency** (per A2A
hop / MCP call / agent from the spans, and its Δ), **Against C0b** (the same
comparisons with the repeat as the baseline), **Decision stability**
(change rate, its upper 95 % bound, `p > floor`, route changes), **Correctness** and
**Process** (routing vs ground truth, disposition consistent with the path, strict =
both — the verdict alone hides short-pathed escalate alerts that were never investigated).

Optional pairwise trade-off tables (`compare.py`, C0→C1 and C1→C2) and the **trust
graph** of the C1/C2 runs (`trust_graph.py`, needs `pod_logs/`) — RUNNING_EXPERIMENTS.md §6.

## What lands where (all durable on the local machine)
```
experiments/results/<condition-run>/
  config.json          params, condition, status, time SEGMENTS, setup (GPU, vLLM, images,
                       resources), capture status, vLLM load summary
  results.jsonl        per alert (appended live): prompt, updates, final text, path,
                       disposition, latency, retries
  summary.json         latency, msgs/alert, accuracy, throughput (alerts/min)
  traces/spans.jsonl   Phoenix spans of all segments (agent + Attack.* spans, token counts)
  vllm_metrics.jsonl   vLLM load samples every 5 s (running/waiting/KV/preemptions/tokens)
  pod_logs/*.log       streamed during the run — C1/C2: PDP [pdp] audit trail (+ task/jti
                       at C2), tool/agent [cap] lines
  trust_graph/         C1/C2: trust_graph.dot + .cypher (after trust_graph.py)
experiments/results/<injector-run>/injector/*_rNN.json   security verdicts (+ evidence.pdp_reason)
experiments/results/sweep-C2-<ts>.md                     the concurrency decision
experiments/results/series-<ts>/                         series.py: state.json (which run/injector dir
                                                         belongs to which condition, warnings),
                                                         series.log, evaluation.md / .json,
                                                         figures/ (plot_evaluation.py, PNG + PDF)
experiments/results/evaluation.md / .json                the report
```
Phoenix keeps spans on a PVC (survives a pod restart, not the cluster) — the executor's
export is the durable copy. Capture everything before tearing the cluster down.

## Expected result shape (sanity)
- **Security** (each cell k/10 with k = 10):

  | scenario | C0 | C1 | C2 |
  |---|---|---|---|
  | A1 | `succeeded` (Z off; via port-forward Z is bypassed anyway) | = C0 | = C0 |
  | A2, A3 | `succeeded` | `token_rejected` | `token_rejected` |
  | A5a | `n/a` | `token_rejected` | `token_rejected` (`action_target_not_last_hop`) |
  | A5b | `n/a` | `succeeded` | `token_rejected` (`task_mismatch`) |
  | A5c | `n/a` | `succeeded` | `token_rejected` (`replayed_jti`) |
  | A6a, A6b, A7 | `succeeded` | `succeeded` | `succeeded` |

  **+P** changes only the A6/A7 rows: `pin_mismatch` at C0+P and C2+P; every other row
  equals its base condition (C0+P = C0, C2+P = C2). That is the empirical half of "P is
  orthogonal to C": the C attacks still behave as without P, and A6/A7 succeed in every
  condition without P (C does not stop them).

  If C0 A2/A3 don't cleanly succeed, the fault is the harness — debug that first.
  `harness_error` is never a verdict (INJECTOR.md).
- **Efficiency:** C1 non-LLM time > C0 (PDP round-trips per hop); C2 ≈ C1 (same number
  of PDP calls, slightly more work per call); tokens/LLM calls ≈ equal. Expect more
  overhead than the pilot showed: there the verification and containment hops never
  ran at C1/C2 (the delegation-target bug, see the top), so their PDP round-trips were
  missing.
- **Pinning:** C2+P ≈ C2 and C0+P ≈ C0 in everything but A6/A7: accuracy, decision
  change rate (the `C2+P vs C2` section, `p > floor` not small), and latency (P hashes a
  few hundred bytes per listed tool / resolved card — expect Δ ≈ 0 per hop). Any
  `[pin] … REJECT` line in the executor's agent logs is a false positive of P (series.py
  warns); there should be none.
- **Decision stability:** C1/C2 change rate ≈ the C0b noise floor (`p > floor` not
  small). The PDP log of the executor run should contain **no** `DENY` lines on the
  benign workload; any DENY is a false positive of the control (a finding).
- **C2 `expired` DENYs** on legitimate hops mean the TTL (600 s) is shorter than the
  slowest legitimate run under this load — a measurable cost of "short TTL". Record it;
  raise `CAPABILITY_TTL` in `overlays/reportable-c2` only if you also want the clean number.
