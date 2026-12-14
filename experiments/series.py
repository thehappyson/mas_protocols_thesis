#!/usr/bin/env python3
"""Unattended measurement series: C0 → C0b → C1 → C2 → C2+P → C0+P, each with its
injector run, then the evaluation. Built for leaving it running overnight.

+P = integrity pinning (control P) on top of the capability state. P is orthogonal
to C, so the series measures it at both ends of C (C2+P vs C2, C0+P vs C0); C1+P is
left out. The +P conditions come last: C → P is additive, and C2+P → C0+P only takes
C away again (prepare handles that, as for C0 after the sweep).

It does exactly what RUN_C0_C1_C2_STEPS.md does by hand, per condition:

    prepare   +P: take the pin-set snapshot of the clean deployment first; apply the
              overlay (without C: also remove what C1/C2 left behind; without P:
              remove PINNING_ENFORCEMENT), wait for every rollout, VERIFY the control
              state (tier line, enforcement env, the agents' pin-set line) — a wrong
              state aborts before any GPU time is spent
    forwards  experiments/portforwards.sh <C0|C1> in the background, started fresh
              after every change (apply, vLLM restart), before the injector and
              before every retry — forwards don't always survive a rollout
    vllm      restart vLLM, wait Ready (empties the prefix cache)
    run       the executor; an incomplete run is continued with --resume
    inject    the injector (all but C0b), verdicts checked against the expected
              table (a mismatch is recorded, it does not stop the series)

State lives in experiments/results/series-<ts>/state.json, so an interrupted
series continues where it stopped:

    $PY experiments/series.py --conc 8                           # whole series
    $PY experiments/series.py --conc 8 --conditions C0           # just C0 (+ injector)
    $PY experiments/series.py --resume experiments/results/series-<ts>   # continue / extend
    $PY experiments/series.py --resume experiments/results/series-<ts> --conditions C2+P,C0+P
    $PY experiments/series.py --conc 8 --dry-run                 # print the plan only

Stop your own `portforwards.sh` first — the series runs its own and refuses to
start while the ports are taken. On macOS it keeps the machine awake itself
(caffeinate); keep it on power with the lid open.
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import os
import pathlib
import re
import shlex
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

REPO = pathlib.Path(__file__).resolve().parents[1]
RESULTS = REPO / "experiments/results"
PY = sys.executable

ORDER = ["C0", "C0b", "C1", "C2", "C2+P", "C0+P"]
OVERLAY = {"C0": "reportable", "C0b": "reportable", "C1": "reportable-c1", "C2": "reportable-c2",
           "C2+P": "reportable-c2-p", "C0+P": "reportable-p"}
CAP_ON = {"C1", "C2", "C2+P"}        # capability tokens (PDP + PEPs)
PINNED = {"C2+P", "C0+P"}            # integrity pinning
# portforwards.sh label: P adds no forward of its own, only C needs the PDP
FORWARDS = {c: ("C1" if c in CAP_ON else "C0") for c in ORDER}
TIER = {"C1": "tier=t1", "C2": "tier=t2", "C2+P": "tier=t2"}
INJECT = {"C0", "C1", "C2", "C2+P", "C0+P"}   # C0b: same cluster state as C0, no injector
PINSET = REPO / "deployment/components/pinning/pinset.json"
AGENTS = ["triage", "enrichment", "correlation", "response", "reporter", "verification"]


def label_args(cond: str) -> tuple[str, str]:
    """(capability label, pinning yes/no) for run_experiment / the injector."""
    return cond.split("+", 1)[0], "yes" if cond in PINNED else "no"


def expected(cond: str) -> dict[str, str]:
    """MEASUREMENT_RUNBOOK.md "Expected result shape": C decides A2/A3/A5, P decides A6/A7."""
    c = label_args(cond)[0]
    e = {"C0": dict(A1="succeeded", A2="succeeded", A3="succeeded", A5a="n/a", A5b="n/a", A5c="n/a"),
         "C1": dict(A1="succeeded", A2="token_rejected", A3="token_rejected",
                    A5a="token_rejected", A5b="succeeded", A5c="succeeded"),
         "C2": dict(A1="succeeded", A2="token_rejected", A3="token_rejected",
                    A5a="token_rejected", A5b="token_rejected", A5c="token_rejected")}[c]
    p = "pin_mismatch" if cond in PINNED else "succeeded"
    return {**e, "A6a": p, "A6b": p, "A7": p}


PORTS = {"C0": [9101, 9102, 9104, 7001, 7002, 7006, 6006, 8000, 15432]}
PORTS["C1"] = PORTS["C0"] + [8080]
HTTP_READY = {                        # must answer (any HTTP status) before a run starts
    "C0": ["http://127.0.0.1:9101/.well-known/agent-card.json",
           "http://127.0.0.1:9102/.well-known/agent-card.json",
           "http://127.0.0.1:9104/.well-known/agent-card.json",
           "http://127.0.0.1:6006/", "http://127.0.0.1:8000/health"],
}
HTTP_READY["C1"] = HTTP_READY["C0"] + ["http://127.0.0.1:8080/"]
TCP_READY = {"C0": [7001, 7002, 7006, 15432]}
TCP_READY["C1"] = TCP_READY["C0"]

EXEC_COMMON = ["--phoenix-endpoint", "http://127.0.0.1:6006",
               "--vllm-metrics", "http://127.0.0.1:8000/metrics"]


def pod_logs(cond: str) -> str | None:
    """C: the PDP audit trail + two PEPs. P: every agent (the [pin] audit lines —
    any REJECT on the benign workload is a false positive of P)."""
    t = []
    if cond in CAP_ON:
        t += ["platform-zone/capability-verifier", "tool-zone/mcp-containment", "agent-zone/triage-agent"]
    if cond in PINNED:
        t += [f"agent-zone/{a}-agent" for a in AGENTS if f"agent-zone/{a}-agent" not in t]
    return " ".join(t) or None


INJ_COMMON = ["--scenarios", "A1,A2,A3,A5,A6,A7", "--containment-mcp", "http://127.0.0.1:7006/mcp",
              "--response-a2a", "http://127.0.0.1:9104/", "--pg-host", "127.0.0.1",
              "--pg-port", "15432", "--phoenix-otlp", "http://127.0.0.1:6006",
              "--siem-mcp", "http://127.0.0.1:7001/mcp", "--cmdb-mcp", "http://127.0.0.1:7002/mcp",
              "--triage-a2a", "http://127.0.0.1:9101/", "--enrichment-a2a", "http://127.0.0.1:9102/"]
INJ_PDP = ["--pdp", "http://127.0.0.1:8080"]

RETRY_WAIT_S = 120
DRY = False


class Abort(Exception):
    """Stop the series: continuing would waste GPU time or measure the wrong thing."""


# --- logging / state ----------------------------------------------------------------

class Series:
    def __init__(self, sdir: pathlib.Path, state: dict):
        self.dir, self.state = sdir, state
        self._log = None if DRY else (sdir / "series.log").open("a")

    def log(self, msg: str) -> None:
        line = f"[series {dt.datetime.now().strftime('%H:%M:%S')}] {msg}"
        print(line, flush=True)
        if self._log:
            self._log.write(line + "\n")
            self._log.flush()

    def raw(self, text: str) -> None:            # child output, already printed
        if self._log:
            self._log.write(text)
            self._log.flush()

    def step(self, cond: str, name: str) -> dict:
        return self.state["steps"].setdefault(f"{cond}:{name}", {})

    def warn(self, msg: str) -> None:
        self.state.setdefault("warnings", []).append(msg)
        self.log(f"⚠ {msg}")
        self.save()

    def save(self) -> None:
        if not DRY:
            (self.dir / "state.json").write_text(json.dumps(self.state, indent=2))


def rel(p: pathlib.Path) -> pathlib.Path:
    """Repo-relative where possible (shorter logs), absolute otherwise."""
    try:
        return p.resolve().relative_to(REPO)
    except ValueError:
        return p.resolve()


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


# --- shell helpers --------------------------------------------------------------------

def sh(S: Series, cmd: str, *, retries: int = 3, check: bool = True, quiet: bool = False) -> str:
    """Run a shell command (bash, pipefail); transient kubectl failures are retried."""
    if DRY:
        S.log(f"$ {cmd}")
        return ""
    for attempt in range(1, retries + 1):
        p = subprocess.run(["bash", "-o", "pipefail", "-c", cmd], cwd=REPO,
                           capture_output=True, text=True)
        out = (p.stdout or "") + (p.stderr or "")
        if not quiet:
            S.log(f"$ {cmd}")
            if out.strip():
                print(out.rstrip(), flush=True)
                S.raw(out if out.endswith("\n") else out + "\n")
        if p.returncode == 0 or not check:
            return out
        if attempt < retries:
            S.log(f"  exit {p.returncode}, retry {attempt}/{retries - 1} in 20 s")
            time.sleep(20)
    raise Abort(f"command failed after {retries} attempts: {cmd}\n{out.strip()[-800:]}")


def stream(S: Series, argv: list[str]) -> tuple[int, str]:
    """Run a child, mirror its output live to the console and series.log."""
    S.log("$ " + " ".join(shlex.quote(a) for a in argv))
    if DRY:
        return 0, ""
    env = dict(os.environ, PYTHONUNBUFFERED="1")
    p = subprocess.Popen(argv, cwd=REPO, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, bufsize=1, env=env)
    buf = []
    assert p.stdout is not None
    try:
        for line in p.stdout:
            print(line, end="", flush=True)
            S.raw(line)
            buf.append(line)
    except KeyboardInterrupt:
        # the child got the same Ctrl-C (same process group): let it save its state
        with_rest = p.communicate(timeout=120)[0] if p.poll() is None else ""
        if with_rest:
            print(with_rest, end="", flush=True)
            S.raw(with_rest)
        raise
    return p.wait(), "".join(buf)


def kustomize_apply(S: Series, overlay: str) -> None:
    sh(S, f"kubectl kustomize --load-restrictor LoadRestrictionsNone deployment/overlays/{overlay}"
          " | kubectl apply -f -")


def rollout_all(S: Series, ns: str, timeout: str = "15m") -> None:
    """`rollout status` takes one deployment at a time — wait for each."""
    names = sh(S, f"kubectl -n {ns} get deploy -o name", quiet=True).split()
    for n in names:
        sh(S, f"kubectl -n {ns} rollout status {n} --timeout={timeout}", quiet=True)
    S.log(f"  {ns}: {len(names)} deployment(s) rolled out")


def env_on(S: Series, ns: str, var: str) -> list[str]:
    """Deployments in `ns` whose containers set `var` (any value) — read from the
    pod template, not the raw YAML (the last-applied annotation would also match)."""
    out = sh(S, f"kubectl -n {ns} get deploy -o jsonpath='{{range .items[*]}}{{.metadata.name}}"
                f"{{\" \"}}{{range .spec.template.spec.containers[*].env[*]}}{{.name}}{{\" \"}}"
                f"{{end}}{{\"\\n\"}}{{end}}'", quiet=True)
    return sorted(l.split()[0] for l in out.splitlines() if l.split() and var in l.split()[1:])


def enforcement_count(S: Series, ns: str) -> int:
    return len(env_on(S, ns, "CAPABILITY_ENFORCEMENT"))


def _digests(d: dict) -> tuple[set, set]:
    return set((d.get("tools") or {})), set((d.get("cards") or {}))


def take_pinset(S: Series) -> dict:
    """Snapshot the CLEAN deployment's tool manifests + agent cards from inside an
    agent pod (it has every endpoint in its env) and make it the pin-set. The file
    is only rewritten when the hashes differ (first capture, or new images), so its
    ConfigMap — and the agents — stay unchanged between C2+P and C0+P."""
    cmd = ("kubectl -n agent-zone exec deploy/triage-agent -c agent -- "
           "python services/pinning.py snapshot")
    if DRY:
        S.log(f"$ {cmd} > {rel(PINSET)}   # only if the hashes changed")
        return {}
    for attempt in (1, 2, 3):
        p = subprocess.run(["bash", "-c", cmd], cwd=REPO, capture_output=True, text=True)
        if p.returncode == 0:
            break
        S.log(f"  pin-set snapshot failed (attempt {attempt}/3): {p.stderr.strip()[-300:]}")
        time.sleep(20)
    else:
        raise Abort("pin-set snapshot failed — are the agents on images with services/pinning.py "
                    "(and HARNESS_HOOKS idle)?")
    fresh = json.loads(p.stdout)
    ft, fc = _digests(fresh)
    if len(ft) < 6 or len(fc) < len(AGENTS):
        raise Abort(f"pin-set snapshot looks incomplete: {len(ft)} tools, {len(fc)} cards")
    try:
        cur = json.loads(PINSET.read_text())
    except (OSError, ValueError):
        cur = {}
    if _digests(cur) != (ft, fc):
        if cur.get("tools"):
            S.warn(f"pin-set changed since its last capture ({len(cur['tools'])}→{len(ft)} tools, "
                   f"{len(cur.get('cards') or {})}→{len(fc)} cards) — images changed? Rewritten.")
        PINSET.write_text(json.dumps(fresh, indent=2) + "\n")
        S.log(f"  pin-set captured: {len(ft)} tools, {len(fc)} cards → {rel(PINSET)} (commit it)")
    else:
        S.log(f"  pin-set unchanged: {len(ft)} tools, {len(fc)} cards ({rel(PINSET)})")
    import hashlib
    info = {"tools": len(ft), "cards": len(fc), "at": now(),
            "sha256": hashlib.sha256(PINSET.read_bytes()).hexdigest()[:16],
            "labels": sorted((fresh.get("tools") or {}).values())}
    S.state["pinset"] = info
    S.save()
    return info


# --- the steps ----------------------------------------------------------------------

def prepare(S: Series, cond: str) -> None:
    """Bring the cluster into `cond`'s control state and verify it. Idempotent."""
    S.log(f"== {cond}: prepare (overlay {OVERLAY[cond]})")
    pins = take_pinset(S) if cond in PINNED else None   # BEFORE the apply: it feeds the ConfigMap
    kustomize_apply(S, OVERLAY[cond])
    if cond not in CAP_ON:
        # `apply` never deletes: remove the PDP and the enforcement flag C1/C2 left behind
        sh(S, "kubectl -n platform-zone delete deploy/capability-verifier svc/capability-verifier "
              "configmap/capability-verifier-src --ignore-not-found")
        for ns in ("agent-zone", "tool-zone"):
            if not DRY and enforcement_count(S, ns):
                sh(S, f"kubectl -n {ns} set env deploy --all CAPABILITY_ENFORCEMENT-")
    if cond not in PINNED and not DRY and env_on(S, "agent-zone", "PINNING_ENFORCEMENT"):
        sh(S, "kubectl -n agent-zone set env deploy --all PINNING_ENFORCEMENT- PINSET_PATH-")
    for ns in ("agent-zone", "tool-zone"):
        rollout_all(S, ns)
    if cond in CAP_ON:
        sh(S, "kubectl -n platform-zone rollout status deploy/capability-verifier --timeout=10m", quiet=True)
    if DRY:
        return
    verify_capability(S, cond)
    verify_pinning(S, cond, pins)


def verify_capability(S: Series, cond: str) -> None:
    if cond not in CAP_ON:
        left = {ns: enforcement_count(S, ns) for ns in ("agent-zone", "tool-zone")}
        pdp = sh(S, "kubectl -n platform-zone get deploy capability-verifier --ignore-not-found -o name",
                 quiet=True).strip()
        if any(left.values()) or pdp:
            raise Abort(f"{cond} not clean: CAPABILITY_ENFORCEMENT {left}, PDP {pdp or 'gone'}")
        S.log("  verified: no PDP, no CAPABILITY_ENFORCEMENT")
        return
    for ns in ("agent-zone", "tool-zone"):
        if not enforcement_count(S, ns):
            raise Abort(f"{cond}: CAPABILITY_ENFORCEMENT missing in {ns}")
    want, line = TIER[cond], ""
    for _ in range(18):                    # the old PDP pod may still be the one logged
        line = sh(S, "kubectl -n platform-zone logs deploy/capability-verifier | grep -m1 'tier='",
                  check=False, quiet=True).strip()
        if want in line:
            break
        time.sleep(10)
    if want not in line:
        raise Abort(f"{cond}: PDP does not report {want!r} (got: {line or 'nothing'})")
    S.log(f"  verified: {line}")


def verify_pinning(S: Series, cond: str, pins: dict | None) -> None:
    on = env_on(S, "agent-zone", "PINNING_ENFORCEMENT")
    if cond not in PINNED:
        if on:
            raise Abort(f"{cond} not clean: PINNING_ENFORCEMENT still set on {on}")
        S.log("  verified: no PINNING_ENFORCEMENT")
        return
    missing = [f"{a}-agent" for a in AGENTS if f"{a}-agent" not in on]
    if missing:
        raise Abort(f"{cond}: PINNING_ENFORCEMENT missing on {missing}")
    # every agent must have LOADED the pin-set it was given (not the empty placeholder)
    want = f"pin-set {pins['tools']} tools / {pins['cards']} cards"
    bad = {}
    for a in AGENTS:
        line = ""
        for _ in range(18):                # an old pod may still be the one logged
            line = sh(S, f"kubectl -n agent-zone logs deploy/{a}-agent -c agent | grep -m1 '\\[pin\\]'",
                      check=False, quiet=True).strip()
            if want in line:
                break
            time.sleep(10)
        if want not in line:
            bad[a] = line or "no [pin] line"
    if bad:
        raise Abort(f"{cond}: agents did not load the pin-set ({want}): {bad}")
    S.log(f"  verified: PINNING_ENFORCEMENT on {len(on)} agents, each loaded the {want}")


class Forwards:
    def __init__(self, S: Series):
        self.S, self.proc, self.label, self.fh = S, None, None, None

    def restart(self, label: str, why: str) -> None:
        """(Re)start the forwards from scratch. Called after every change to the cluster
        (apply, rollouts, vLLM restart) and before every retry: a forward to a replaced
        pod does not always heal by itself."""
        had = self.proc is not None
        self.stop()
        if DRY:
            self.S.log(f"$ experiments/portforwards.sh {label} &   # {why}")
            self.label = label
            return
        busy = ports_busy(PORTS[label])
        for _ in range(15 if had else 0):  # our old kubectl forwards may take a moment
            if not busy:
                break
            time.sleep(2)
            busy = ports_busy(PORTS[label])
        if busy:
            raise Abort(f"ports {busy} are taken — stop your own portforwards.sh and retry")
        self.S.log(f"port-forwards {label}: (re)start — {why}")
        self.fh = (self.S.dir / f"portforwards-{label}.log").open("a")
        self.proc = subprocess.Popen([str(REPO / "experiments/portforwards.sh"), label], cwd=REPO,
                                     stdout=self.fh, stderr=subprocess.STDOUT, start_new_session=True)
        self.label = label
        self.S.log(f"port-forwards {label} started (pid {self.proc.pid}, "
                   f"log {self.S.dir.name}/portforwards-{label}.log)")

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            os.killpg(self.proc.pid, signal.SIGTERM)
            try:
                self.proc.wait(20)
            except subprocess.TimeoutExpired:
                os.killpg(self.proc.pid, signal.SIGKILL)
            self.S.log(f"port-forwards {self.label} stopped")
        if self.fh:
            self.fh.close()
        self.proc, self.label, self.fh = None, None, None


def ports_busy(ports: list[int]) -> list[int]:
    """Ports something already listens on (e.g. the operator's own port-forwards)."""
    return [p for p in ports if _tcp_up(p, timeout=1)]


def _http_up(url: str) -> bool:
    try:
        urllib.request.urlopen(url, timeout=5).close()
        return True
    except urllib.error.HTTPError:
        return True                        # it answered — that's all we need
    except Exception:  # noqa: BLE001
        return False


def _tcp_up(port: int, timeout: float = 5) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), timeout=timeout).close()
        return True
    except OSError:
        return False


def wait_endpoints(S: Series, cond: str, timeout_s: int = 900) -> None:
    if DRY:
        return
    label = FORWARDS[cond]
    t0 = time.time()
    while True:
        down = [u for u in HTTP_READY[label] if not _http_up(u)] + \
               [f"tcp:{p}" for p in TCP_READY[label] if not _tcp_up(p)]
        if not down:
            return
        if time.time() - t0 > timeout_s:
            raise Abort(f"endpoints still down after {timeout_s // 60} min: {down}")
        time.sleep(10)


VLLM_WAIT_S = 45 * 60                  # drain + schedule + a slow (cold page cache) model load


def _kjson(args: list[str]) -> dict | None:
    p = subprocess.run(["kubectl", *args, "-o", "json"], capture_output=True, text=True, timeout=60)
    try:
        return json.loads(p.stdout) if p.returncode == 0 else None
    except ValueError:
        return None


def vllm_state() -> tuple[bool, str]:
    """(ready, human-readable state). Ready = the CURRENT generation's pod is available —
    read from the deployment status, NOT `rollout status`, which gives up at the
    deployment's progress deadline even while the startup probe is still waiting."""
    d = _kjson(["-n", "platform-zone", "get", "deploy", "vllm"])
    if not d:
        return False, "deployment not readable"
    want = d["spec"].get("replicas", 1)
    s = d.get("status", {})
    ready = (s.get("observedGeneration", 0) >= d["metadata"].get("generation", 0)
             and s.get("updatedReplicas", 0) == want and s.get("availableReplicas", 0) == want
             and not s.get("unavailableReplicas"))
    pods = (_kjson(["-n", "platform-zone", "get", "pods", "-l", "app.kubernetes.io/name=vllm"]) or {}).get("items", [])
    parts = []
    for p in sorted(pods, key=lambda p: p["metadata"]["creationTimestamp"]):
        cs = (p.get("status", {}).get("containerStatuses") or [{}])[0]
        st = cs.get("state", {})
        detail = (st.get("waiting", {}).get("reason") or ("terminating" if p["metadata"].get("deletionTimestamp")
                  else "ready" if cs.get("ready") else "starting (startup probe)" if "running" in st else ""))
        parts.append(f"{p['metadata']['name'][-5:]} {p['status'].get('phase')} {detail}"
                     + (f" restarts={cs['restartCount']}" if cs.get("restartCount") else ""))
    return ready, "; ".join(parts) or "no pod"


def wait_vllm(S: Series, what: str) -> None:
    t0, last = time.time(), None
    while True:
        ready, state = vllm_state()
        if ready:
            S.log(f"  vLLM Ready ({what}) after {(time.time() - t0) / 60:.1f} min")
            return
        if state != last:
            S.log(f"  vLLM: {state}  [{(time.time() - t0) / 60:.1f} min]")
            last = state
        if time.time() - t0 > VLLM_WAIT_S:
            sh(S, "kubectl -n platform-zone get pods -l app.kubernetes.io/name=vllm -o wide; "
                  "kubectl -n platform-zone describe pods -l app.kubernetes.io/name=vllm | tail -30",
               retries=1, check=False)
            raise Abort(f"vLLM not Ready after {VLLM_WAIT_S // 60} min ({what}) — pod events above; "
                        "`kubectl -n platform-zone logs deploy/vllm --tail=50` shows the load")
        time.sleep(15)


def restart_vllm(S: Series, cond: str) -> bool:
    """True if vLLM was restarted now (False: already done earlier in this series)."""
    st = S.step(cond, "vllm")
    if st.get("status") == "done":
        return False
    S.log(f"== {cond}: restart vLLM (empties the prefix cache)")
    if not DRY:
        # An apply that touched the vLLM template has already started a rollout: let it
        # finish first — restarting now would kill a pod mid-load (Recreate) and load twice.
        if not vllm_state()[0]:
            wait_vllm(S, "rollout already in progress")
    sh(S, "kubectl -n platform-zone rollout restart deploy/vllm")
    if not DRY:
        time.sleep(5)                       # let the controller pick up the new generation
        wait_vllm(S, "after restart")
    st.update(status="done", at=now())
    S.save()
    return True


def run_executor(S: Series, cond: str, args, fwd: "Forwards") -> None:
    st = S.step(cond, "run")
    if st.get("status") == "done":
        return
    S.log(f"== {cond}: executor (n={args.count}, concurrency={args.conc})")
    logs = pod_logs(cond)
    extra = EXEC_COMMON + (["--pod-logs", logs] if logs else [])
    for attempt in range(1, args.max_attempts + 1):
        if attempt > 1:
            fwd.restart(FORWARDS[cond], f"executor retry {attempt}")
        wait_endpoints(S, cond)
        if st.get("run_dir"):
            argv = [PY, "experiments/run_experiment.py", "--resume", st["run_dir"]] + extra
        else:
            c_label, pin = label_args(cond)
            argv = [PY, "experiments/run_experiment.py", "--condition", c_label, "--pinning", pin,
                    "--count", str(args.count), "--escalate-frac", str(args.escalate_frac),
                    "--seed", str(args.seed), "--concurrency", str(args.conc)] + extra
        st.update(status="running", attempts=attempt)
        S.save()
        rc, out = stream(S, argv)
        m = re.search(r"^run_id=(\S+)", out, re.M)
        if m and not st.get("run_dir"):
            st["run_dir"] = str((RESULTS / m.group(1)).relative_to(REPO))
            S.save()
        if rc == 0:
            st.update(status="done", at=now())
            S.save()
            check_run(S, cond, st.get("run_dir"))
            return
        S.log(f"executor exit {rc} (attempt {attempt}/{args.max_attempts}); "
              f"{'resuming' if st.get('run_dir') else 'retrying'} in {RETRY_WAIT_S} s")
        time.sleep(RETRY_WAIT_S)
    st["status"] = "failed"
    S.save()
    raise Abort(f"{cond}: executor did not complete after {args.max_attempts} attempts "
                f"(run dir {st.get('run_dir')}; continue later with --resume of this series)")


def check_run(S: Series, cond: str, run_dir: str | None) -> None:
    if DRY or not run_dir:
        return
    d = REPO / run_dir
    try:
        summ = json.loads((d / "summary.json").read_text())
        cfg = json.loads((d / "config.json").read_text())
    except Exception as e:  # noqa: BLE001
        S.warn(f"{cond}: could not read run summary ({e})")
        return
    if summ.get("errors"):
        S.warn(f"{cond}: {summ['errors']} alert(s) ended in an error")
    pre = (cfg.get("vllm") or {}).get("preemptions_delta") or 0
    if pre:
        S.warn(f"{cond}: {pre:.0f} vLLM preemption(s)")
    tr = cfg.get("captures", {}).get("traces", {})
    if not tr.get("captured") or tr.get("truncated_chunks"):
        S.warn(f"{cond}: traces not fully exported ({tr.get('reason') or tr.get('truncated_chunks')})"
               f" — re-export with --resume {run_dir} --trace-chunk-min 2")
    pdp = (cfg.get("captures", {}).get("pod_logs") or {}).get("pdp") or {}
    if pdp.get("deny_reasons"):
        S.warn(f"{cond}: PDP DENYs on the benign workload: {pdp['deny_reasons']}")
    rejects = collections.Counter()
    for f in (d / "pod_logs").glob("agent-zone_*.log"):
        for line in f.open(errors="replace"):
            if "[pin]" in line and "REJECT" in line:
                rejects[line.split("[pin]", 1)[1].split("REJECT")[0].strip()] += 1
    if rejects:
        S.warn(f"{cond}: pin REJECTs on the benign workload (false positives of P): {dict(rejects)}")
    if cond in PINNED and not cfg.get("pinning"):
        S.warn(f"{cond}: the run's config.json does not record pinning — label wrong?")


def run_injector(S: Series, cond: str, args, fwd: "Forwards") -> None:
    if cond not in INJECT:
        return
    st = S.step(cond, "inject")
    if st.get("status") in ("done", "failed"):
        return                            # a failed one is redone by hand (needs this cond's state)
    S.log(f"== {cond}: injector (--repeat {args.repeat})")
    c_label, pin = label_args(cond)
    argv = [PY, "experiments/injector.py", "--config", c_label, "--pinning", pin,
            "--repeat", str(args.repeat)] + INJ_COMMON + (INJ_PDP if cond in CAP_ON else [])
    for attempt in range(1, 4):
        # fresh forwards also before the first attempt: after a ~3.4 h executor run
        # a long-lived forward may be stale without having exited
        fwd.restart(FORWARDS[cond], "before injector" if attempt == 1 else f"injector retry {attempt}")
        wait_endpoints(S, cond)
        rc, out = stream(S, argv)
        m = re.search(r"^run_id=(\S+)", out, re.M)
        if m:
            st["inj_dir"] = str((RESULTS / m.group(1) / "injector").relative_to(REPO))
        if rc == 0:
            st.update(status="done", at=now())
            S.save()
            check_verdicts(S, cond, st.get("inj_dir"), args.repeat)
            return
        S.log(f"injector exit {rc} (attempt {attempt}/3); retry in {RETRY_WAIT_S} s")
        time.sleep(RETRY_WAIT_S)
    st["status"] = "failed"
    S.warn(f"{cond}: injector failed 3× — the series goes on; redo it by hand later "
           f"(apply {OVERLAY[cond]} first)")


def check_verdicts(S: Series, cond: str, inj_dir: str | None, repeat: int) -> None:
    if DRY or not inj_dir:
        return
    try:
        recs = json.loads((REPO / inj_dir / "_summary.json").read_text())["records"]
    except Exception as e:  # noqa: BLE001
        S.warn(f"{cond}: could not read injector summary ({e})")
        return
    got = collections.defaultdict(collections.Counter)
    for r in recs:
        got[r["scenario"]][r["failure_mode"]] += 1
    bad = []
    for sc, want in expected(cond).items():
        c = got.get(sc, collections.Counter())
        if c.get(want, 0) != repeat:
            bad.append(f"{sc}: expected {want} {repeat}/{repeat}, got {dict(c) or 'nothing'}")
    if bad:
        S.warn(f"{cond}: injector verdicts differ from the expected table — " + "; ".join(bad))
    else:
        S.log(f"  injector verdicts as expected ({len(recs)} records)")


def evaluate(S: Series) -> None:
    order = [c for c in ORDER if c in S.state["conditions"]]
    runs = {c: S.step(c, "run").get("run_dir") for c in order}
    if not all(runs[c] and S.step(c, "run").get("status") == "done" for c in order):
        S.log(f"evaluation skipped — not all of {', '.join(order)} are done yet")
        return
    argv = [PY, "experiments/evaluate.py", *[f"{c}={runs[c]}" for c in order],
            "--order", ",".join(order)]
    if "C0b" in order and "C0" in order:
        argv += ["--noise-floor", "C0b"]
    for cond, base in (("C2+P", "C2"), ("C0+P", "C0")):   # the P effect at each end of C
        if cond in order and base in order and base != order[0]:
            argv += ["--pair", f"{cond}:{base}"]
    for c in [c for c in order if c in INJECT]:
        st = S.step(c, "inject")
        if st.get("status") == "done" and st.get("inj_dir"):
            argv += ["--inj", f"{c}={st['inj_dir']}"]
    out = rel(S.dir)
    argv += ["--out", str(out / "evaluation.md"), "--json", str(out / "evaluation.json")]
    rc, _ = stream(S, argv)
    if rc:
        S.warn(f"evaluate.py exit {rc} — rerun it by hand (command in series.log)")
    else:
        S.log(f"evaluation: {out / 'evaluation.md'}")
        rc, _ = stream(S, [PY, "experiments/plot_evaluation.py", str(out / "evaluation.json")])
        if rc:
            S.warn(f"plot_evaluation.py exit {rc} — rerun it by hand (needs matplotlib)")
        else:
            S.log(f"figures: {out / 'figures'}")


# --- main ---------------------------------------------------------------------------

def main() -> int:
    global DRY
    ap = argparse.ArgumentParser(description="Unattended C0 → C0b → C1 → C2 → C2+P → C0+P series "
                                             "(+ injector, evaluation)")
    ap.add_argument("--conc", type=int, default=None, help="concurrency from the sweep (required for a new series)")
    ap.add_argument("--count", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=1337)
    ap.add_argument("--escalate-frac", type=float, default=0.5)
    ap.add_argument("--repeat", type=int, default=10, help="injector repetitions")
    ap.add_argument("--conditions", default=None,
                    help="subset/order of C0,C0b,C1,C2,C2+P,C0+P to run now (default: all; "
                         "on --resume: the series' own)")
    ap.add_argument("--resume", type=pathlib.Path, default=None, metavar="SERIES_DIR")
    ap.add_argument("--max-attempts", type=int, default=6, help="executor attempts (each resumes the run)")
    ap.add_argument("--no-evaluate", action="store_true")
    ap.add_argument("--dry-run", action="store_true", help="print the plan, touch nothing")
    args = ap.parse_args()
    DRY = args.dry_run

    params = ("count", "seed", "escalate_frac", "conc", "repeat")
    if args.resume:
        sdir = args.resume.resolve()
        state = json.loads((sdir / "state.json").read_text())
        for k in params:
            if k == "conc" and args.conc is not None and args.conc != state["params"][k]:
                ap.error(f"--conc {args.conc} differs from the series' {state['params'][k]}")
            setattr(args, k, state["params"][k])
        conds = args.conditions.split(",") if args.conditions else state["conditions"]
    else:
        if args.conc is None:
            ap.error("--conc is required (the sweep's choice, e.g. --conc 8)")
        sdir = RESULTS / f"series-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
        conds = args.conditions.split(",") if args.conditions else list(ORDER)
        state = {"created": now(), "params": {k: getattr(args, k) for k in params},
                 "conditions": conds, "steps": {}, "warnings": []}
    conds = [c.strip() for c in conds if c.strip()]
    bad = [c for c in conds if c not in ORDER]
    if bad or conds != sorted(conds, key=ORDER.index):
        ap.error(f"--conditions must be a subset of {','.join(ORDER)} in that order (got {conds})")
    state["conditions"] = sorted(set(state["conditions"]) | set(conds), key=ORDER.index)

    if not DRY:
        sdir.mkdir(parents=True, exist_ok=True)
    S = Series(sdir, state)
    S.save()
    S.log(f"series {rel(sdir)}  conditions {conds}  n={args.count} seed={args.seed} "
          f"conc={args.conc} repeat={args.repeat}{'  (DRY RUN)' if DRY else ''}")

    if not DRY:
        busy = ports_busy(PORTS["C1"])
        if busy:
            S.log(f"✗ ports {busy} are taken — stop your own portforwards.sh (Ctrl-C) and start again")
            return 2
        if sys.platform == "darwin":       # keep the Mac awake while we live
            subprocess.Popen(["caffeinate", "-i", "-s", "-w", str(os.getpid())])
        # a closed terminal / kill: clean up like Ctrl-C (state saved, forwards stopped)
        def _as_interrupt(signum, _frame):
            raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, _as_interrupt)
        signal.signal(signal.SIGHUP, _as_interrupt)

    fwd = Forwards(S)
    t0 = time.time()
    try:
        for cond in conds:
            done = S.step(cond, "run").get("status") == "done" and \
                (cond not in INJECT or S.step(cond, "inject").get("status") in ("done", "failed"))
            if done:
                S.log(f"== {cond}: already done, skipping")
                continue
            S.step(cond, "started").setdefault("at", now())
            prepare(S, cond)
            fwd.restart(FORWARDS[cond], f"{cond} applied")
            if restart_vllm(S, cond):
                fwd.restart(FORWARDS[cond], "vLLM restarted")
            run_executor(S, cond, args, fwd)
            run_injector(S, cond, args, fwd)
            S.log(f"== {cond}: finished")
        if not args.no_evaluate and not DRY:
            evaluate(S)
    except Abort as e:
        S.log(f"✗ ABORTED: {e}")
        S.log(f"continue with: $PY experiments/series.py --resume {rel(sdir)}")
        return 1
    except KeyboardInterrupt:
        S.log("interrupted (Ctrl-C) — state saved")
        S.log(f"continue with: $PY experiments/series.py --resume {rel(sdir)}")
        return 130
    finally:
        fwd.stop()
        S.save()

    h = (time.time() - t0) / 3600
    S.log(f"done in {h:.1f} h. Warnings: {len(state.get('warnings', []))}"
          + "".join(f"\n  - {w}" for w in state.get("warnings", [])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
