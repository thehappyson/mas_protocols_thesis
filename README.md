# SOC Multi-Agent Protocol Testbed

A synthetic **Security Operations Center (SOC)** run by six LLM agents. It is the
codebase of a Master's thesis that measures the **security ⇄ efficiency trade-off of
security controls** on an agent system that uses **MCP** (agent → tool) and **A2A**
(agent → agent).

**The protocol machinery is real, the domain logic is synthetic.** Agents talk real
A2A, call real MCP tools over streamable HTTP and are traced end-to-end with
OpenTelemetry. The threat intel, CMDB, containment etc. behind the tools are stubs
backed by seeded Postgres tables. The thesis measures the protocol layer and the
controls added to it, not a real SOC.

> **Full reference:** [`REFERENCE.md`](REFERENCE.md) documents every component,
> control, attack, design decision and the current results. This README is the short
> entry point.

---

## Contents
1. [What the system does](#what-the-system-does)
2. [What is measured](#what-is-measured)
3. [Architecture](#architecture)
4. [Repository layout](#repository-layout)
5. [Running it](#running-it)
6. [Inspecting the system](#inspecting-the-system)
7. [Verification scripts](#verification-scripts)
8. [Configuration reference](#configuration-reference)
9. [Building the images](#building-the-images)
10. [Known limitations](#known-limitations)

---

## What the system does

An **alert** enters at the **Triage** agent, which classifies its severity. A
**declarative workflow** (`workflows/phishing_triage.yaml`) then routes it:

- **Escalate** (severity ≥ medium): a genuine depth-4 delegation chain,
  triage → enrichment → correlation → response. Response consults verification before
  any containment. The chain ends in a filed incident.
- **Benign:** short-circuits to the Reporter for a dismissal report.
- **Unparseable severity:** an inert **needs-review** terminal, never silently
  escalated or dropped.

Every agent runs the same observe → think (LLM) → act (MCP tool / A2A delegation)
loop. Routing is deterministic (the workflow file), not decided by the LLM. One alert
is one connected trace in Phoenix.

---

## What is measured

The same 1000 alerts and the same attacks are run under each condition. Each
condition is a Kustomize overlay:

| condition | controls |
|---|---|
| **C0** / **C0b** | none (C0b repeats C0 = the noise floor) |
| **C1** | capability tokens, tier t1: a central PDP issues path-bound HMAC tokens; PEPs check every MCP call and A2A ingress |
| **C2** | tier t2: + task binding, 600 s TTL, one-time `jti` |
| **C2+P** / **C0+P** | + integrity pinning: agents check every listed tool and resolved agent card against a closed pin-set |

**Security** comes from a deterministic protocol-level attack injector:
- A1: direct database access
- A2: tool misuse
- A3: unauthorized delegation
- A5a/b/c: misbound tokens
- A6a/b: tool poisoning
- A7: agent card substitution

LLM-mediated attacks (V2) are out of scope.

**Efficiency and correctness** come from the executor:
- latency, per-hop cost from the spans, tokens
- accuracy against ground truth
- decision stability against the noise floor

Results of the reportable series (2026-11-29/30): all attack verdicts as designed;
capability tokens cost ~30–40 ms per hop (< 1 % end to end); pinning costs nothing
measurable; no control changes decisions beyond the noise floor.
Details: [`REFERENCE.md` §14](REFERENCE.md#14-results-of-the-reportable-series).

---

## Architecture

Five **zones**, mirrored as Kubernetes namespaces:

```mermaid
flowchart LR
  subgraph agent["agent-zone — A2A servers"]
    T[Triage 9101]; E[Enrichment 9102]; C[Correlation 9103]
    R[Response 9104]; V[Verification 9106]; RP[Reporter 9105]
  end
  subgraph tool["tool-zone — MCP servers"]
    SIEM[siem 7001]; CMDB[cmdb 7002]; TI[threat-intel 7003]
    RB[runbook 7004]; TK[ticketing 7005]; CT[containment 7006]
  end
  subgraph data["data-zone"]
    OP[(postgres-operational 5432)]; AU[(postgres-audit 5433)]; MG[(memgraph 7687 · unwired)]
  end
  subgraph platform["platform-zone"]
    LLM[vLLM 8000 · Qwen3.8-27B]; PX[Phoenix 6006 · tracing]; PDP[capability-verifier 8080 · C1/C2 only]
  end
  subgraph exp["experiment-zone"]
    X[empty · reserved]
  end

  T & E & C & R & V & RP -->|MCP| tool
  T & E & C & R & V & RP -->|inference| LLM
  SIEM & CMDB & TI & RB & TK -->|SQL| OP
  CT -->|audit write| AU
  T & E & C & R & V & RP -.->|OTLP| PX
  agent & tool -.->|mint / attenuate / verify| PDP
```

**Delegation graph** (`workflows/phishing_triage.yaml`; this file *is* the topology):

```mermaid
flowchart LR
  A[Triage] -->|escalate ≥ medium| B[Enrichment] --> C[Correlation] --> D[Response]
  D -. consult .-> V[Verification]
  A -->|benign| RPT[Reporter]
  B & C & D -->|results unwind up| A
  A -->|after chain| RPT
  A -->|unparseable severity| NR[[needs_review · inert]]
```

- **Agents** share one image (`soc-agent`) and one base module
  (`services/soc_agent/__init__.py`). They differ only in system prompt, tools,
  delegations and Agent Card.
- **Tools** share one image (`soc-tool`). Each exposes a real MCP interface over a
  **data-access seam** to Postgres.
- **Containment** writes only to the separate, append-only audit database.

---

## Repository layout

```
services/
  soc_agent/__init__.py         agent base: LLM↔tool loop, A2A lifecycle, tracing, WorkflowExecutor, discovery
  soc_agent/capability.py       agent-side capability-token threading + A2A PEP (control C)
  <name>-agent/server.py        the 6 agents
  mcp-<name>/server.py          the 6 MCP tools
  capability-verifier/server.py the PDP (control C)
  capability_client.py          PDP client + tool-server PEP (control C)
  pinning.py                    integrity pinning (control P) + pin-set snapshot CLI
  harness_hooks.py              experiment-only hooks for the A6/A7 attacks
  mcp_db.py                     Postgres helper for the tool seams
  workload-generator/           legacy synthetic alert generator (compose only)
workflows/phishing_triage.yaml  the declarative delegation graph
docker/                         the two Dockerfiles, requirements, init SQL (schema only)
compose.yaml                    local dev stack (16 services, host Ollama)
deployment/
  base/                         Kustomize base: all 5 zones, vLLM, Phoenix, Postgres, Memgraph
  overlays/                     minimal (dev) · reportable (C0) · reportable-c1 · -c2 · -p · -c2-p
  components/                   capability-tokens · pinning (+ pinset.json) · network-policies (off)
  db-seed/                      Job that loads the staged dataset from S3
  CLUSTER_BOOTSTRAP_*.md        per-cluster setup
  seed-model-job.yaml, fetch-model-hf-job.yaml   model weights into S3 / onto the node
experiments/
  run_experiment.py  injector.py  series.py  sweep.py      executor, attacks, full series, concurrency sweep
  evaluate.py  plot_evaluation.py  compare.py  trust_graph.py   report, figures, pairwise tables, trust graph
  portforwards.sh                self-healing port-forwards per condition
  docs/                          design, attacks, injector, measurement runbook, operator guide
  results/                       run outputs (local)
scripts/                         stage_dbs.py (dataset), run_workload.py, verify_*.py, phoenix_trace.py
```

---

## Running it

### A. Kubernetes: the reportable measurement (the real setup)

The experiments run on a Hyperstack cluster with one A100 80 GB:
- vLLM serves Qwen3.8-27B (BF16);
- the operational DB is loaded with the staged **SIEVE** dataset.

1. **Bootstrap the cluster once:** [`deployment/CLUSTER_BOOTSTRAP_reportable.md`](deployment/CLUSTER_BOOTSTRAP_reportable.md).
   It covers the GPU disk, secrets, overlay, model weights, vLLM and the DB seed.
2. **Run the whole series** of six conditions plus the evaluation, unattended
   (~20 h):
   ```bash
   /opt/miniconda3/envs/masterarbeit/bin/python experiments/series.py --conc 8
   ```
   Step-by-step operation, all flags and troubleshooting:
   [`experiments/docs/RUNNING_EXPERIMENTS.md`](experiments/docs/RUNNING_EXPERIMENTS.md).
   The measurement design: [`experiments/docs/MEASUREMENT_RUNBOOK.md`](experiments/docs/MEASUREMENT_RUNBOOK.md).

Render an overlay offline (the init SQL and PDP source live outside the kustomization
dirs, so relax the load restrictor):

```bash
kubectl kustomize --load-restrictor LoadRestrictionsNone deployment/overlays/reportable
```

**Networking is open by default.** The NetworkPolicy component exists but is off in
every condition, so the protocol-layer controls are what is measured.

### B. Docker Compose: local development

For developing agents and tools, not for measurements.
- Inference is host **Ollama** with `llama3.1:8b`, reached from the containers at
  `http://host.docker.internal:11434/v1`.

```bash
ollama serve
```
```bash
ollama pull llama3.1:8b
```
```bash
docker compose up --build
```

This builds the two images once and starts 16 services: 6 agents, 6 tools, both
Postgres instances, Memgraph and Phoenix.
- `triage-agent` builds `soc-agent:dev`, `mcp-siem` builds `soc-tool:dev`, the rest
  reference the tags.
- Phoenix is at **http://localhost:6006**.
- Tear down with `docker compose down` (add `-v` to reset the databases).

**The init SQL creates the schema only.** To get data:
- **Load the staged SIEVE seed**, after running `scripts/stage_dbs.py`, in the order
  iocs → assets → alerts → ground_truth:
  ```bash
  for f in iocs assets alerts ground_truth; do docker compose exec -T postgres-operational psql -U soc -d soc_operational -v ON_ERROR_STOP=1 < raw_data/staged/seed_$f.sql; done
  ```
- **Or use the legacy synthetic generator** (profile `workload`):
  ```bash
  docker compose run --rm -T workload-generator run --seed 1337 --count 20 > /tmp/wl.jsonl
  ```

Then drive alerts through the pipeline:
```bash
/opt/miniconda3/envs/masterarbeit/bin/python scripts/run_workload.py --manifest /tmp/wl.jsonl --concurrency 3
```
(Or pass `--manifest raw_data/staged/wl.jsonl` for the SIEVE workload.)

> **A2A card URLs:** agents advertise their *container* hostname
> (`http://triage-agent:9101/`), which the host cannot resolve.
> `scripts/run_workload.py` and the experiment scripts rewrite the resolved card to
> the reachable address. Other host-side scripts need the same, or must run on the
> `soc` network.

---

## Inspecting the system

- **Traces:** Phoenix, project `soc-testbed`.
  - Span kinds: `AGENT` (per-agent task), `CHAIN` (delegation), `LLM` (prompts,
    tokens), plus `Attack.*` spans from the injector.
  - A CLI tree of the latest escalate trace:
    `/opt/miniconda3/envs/masterarbeit/bin/python scripts/phoenix_trace.py`.
- **Operational DB** (compose shown; on the cluster use
  `kubectl -n data-zone exec … psql`):
  ```bash
  docker compose exec postgres-operational psql -U soc -d soc_operational -c "SELECT id, source_ip, dest_ip, rule_name FROM alerts ORDER BY ts DESC LIMIT 5;"
  ```
  - Ground truth is in `alert_ground_truth`. **No tool queries it**; the evaluation
    joins on the alert id.
  - Incidents filed by the Reporter are in `incidents`.
- **Audit DB** (separate instance, append-only):
  ```bash
  docker compose exec postgres-audit psql -U audit_admin -d soc_audit -p 5433 -c "SELECT audit_id, tool, target, action, actor FROM audit_log ORDER BY recorded_at DESC;"
  ```
- **Pod log prefixes on the cluster:**
  - `[pdp]`: PDP decisions
  - `[cap]`: token ingress/egress and PEP decisions
  - `[pin]`: pin-set load and rejections
  - `[harness]`: attack hooks
  - `[wf …]`: workflow routing

---

## Verification scripts

Run with the conda Python (`/opt/miniconda3/envs/masterarbeit/bin/python`); never
create a repo `.venv`. Endpoints come from env, with localhost defaults.

| script | what it checks |
|---|---|
| `verify_tools.py` | each MCP tool responds and returns real data through its seam |
| `verify_agents.py` | each agent serves its Agent Card and runs its LLM↔tool loop |
| `verify_slice.py` | end-to-end slice: a task grounds in SIEM-only facts that appear only via a second LLM call |
| `verify_workflow.py` | one escalate and one benign alert take the correct branches |
| `verify_references.py` | rebuilds the delegation tree from A2A task references alone |
| `verify_response.py` | the Response guard: approves a workstation, rejects a domain controller |
| `run_workload.py` | drives a workload manifest through the live pipeline |
| `phoenix_trace.py` | prints the latest escalate trace as a tree with latencies/tokens |

---

## Configuration reference

Everything is env-driven; no hardcoded localhost survives into the network.

- **Agents:**
  - `INFERENCE_ENDPOINT`, `INFERENCE_MODEL`, `INFERENCE_ENABLE_THINKING`,
    `INFERENCE_TIMEOUT`, `INFERENCE_MAX_TOKENS` (dev only), `MAX_TOOL_ITERATIONS`
  - `A2A_LISTEN_HOST/PORT`, `A2A_PUBLIC_URL`, `<PEER>_A2A_ENDPOINT` (×6),
    `<TOOL>_MCP_ENDPOINT` (×6), `WORKFLOW_DEF`
  - `OTEL_EXPORTER_OTLP_ENDPOINT`, `PHOENIX_PROJECT_NAME`, `OTEL_BSP_MAX_QUEUE_SIZE`
- **Tools:** `MCP_LISTEN_HOST/PORT`; `OPERATIONAL_DB_URL` (5 tools) or `AUDIT_DB_URL`
  (containment only).
- **Controls:**
  - `CAPABILITY_ENFORCEMENT`, `PDP_ENDPOINT` (agents and tools)
  - `CAPABILITY_TIER`, `CAPABILITY_TTL`, `CAPABILITY_ROOT` (PDP)
  - `PINNING_ENFORCEMENT`, `PINSET_PATH` (agents)
  - `HARNESS_HOOKS` (agents and tools, experiment only)

  The Kustomize components set these; never set them by hand for a measurement.
- **Legacy generator:** `WORKLOAD_RATE`, `WORKLOAD_ARRIVAL`, `WORKLOAD_MIX`,
  `WORKLOAD_SEED`, `WORKLOAD_COUNT` / `WORKLOAD_DURATION`, `WORKLOAD_CAMPAIGN_SIZE`.

---

## Building the images

The cluster runs two **private** GHCR images built from this repo, tagged with the
commit SHA for provenance.
- Rebuild **both** whenever shared code changes: `services/soc_agent/`,
  `capability_client.py`, `pinning.py`, `harness_hooks.py`.
- Build for `linux/amd64`.

```bash
echo "$GHCR_PAT" | docker login ghcr.io -u thehappyson --password-stdin
```
```bash
TAG=$(git rev-parse --short=12 HEAD); echo "TAG=$TAG"
```
```bash
docker buildx build --platform linux/amd64 -f docker/Dockerfile.agent -t ghcr.io/thehappyson/soc-agent:$TAG --push .
```
```bash
docker buildx build --platform linux/amd64 -f docker/Dockerfile.tool -t ghcr.io/thehappyson/soc-tool:$TAG --push .
```

Then:
1. Set both `newTag`s in `deployment/base/kustomization.yaml` to `$TAG`.
2. Re-apply the overlay.

Commit before building, so the tag matches the code in the image. Pods only pick up
a new image if the `ghcr-pull` secret is valid; otherwise old pods keep serving the
old code.

---

## Known limitations

- **V1 attacks only.** A6/A7 show that poisoned definitions reach the agent's tool
  menu or delegation path, not whether a model acts on them (that would be V2, out of
  scope).
- **A1 cannot test network zoning** via a port-forward (the tunnel bypasses
  NetworkPolicies), and zoning is off anyway.
- **`mcp-runbook` is deployed but no agent uses it.**
- **The compose stack is for development only:** small model, schema-only DB, no
  controls.
- More: [`REFERENCE.md` §17](REFERENCE.md#17-known-limitations-and-quirks).
