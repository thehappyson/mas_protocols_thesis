#!/usr/bin/env python
"""plot_evaluation.py — figures for an evaluate.py result.

Reads the evaluation JSON (all statistics come from there, so every figure shows
exactly the numbers of evaluation.md) plus, for the distributions and the load
curves, the run dirs it names (results.jsonl, vllm_metrics.jsonl).

Usage:
  python experiments/plot_evaluation.py experiments/results/series-<ts>/evaluation.json
  python experiments/plot_evaluation.py <evaluation.json> --out <dir> --formats png,pdf

Writes into <dir> (default: figures/ next to the JSON), one file per figure and format:
  security            attack verdict matrix (scenario × condition)
  latency_ecdf        end-to-end latency distribution per path taken
  latency_split       mean latency per path, LLM vs non-LLM part
  overhead            paired Δ non-LLM time per path, vs the baseline and vs its repeat
  hop_deltas          Δ per A2A hop / MCP tool / agent vs the baseline (the PDP cost per hop)
  hop_absolute        mean cost per A2A hop and per MCP call, all conditions
  decision_stability  decision-change rate vs the baseline and vs its repeat
  correctness         accuracy, per-class recall, routing, strict
  vllm_load           KV-cache usage and running requests over each run
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import pathlib

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parents[1]

# --- palette (dataviz reference instance, validated: categorical slots 1–4 in fixed
# order; slots 3/4 are < 3:1 on white → every series is also labelled in text) ---
SERIES = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#008300", "#6250d6", "#e34948"]
INK, INK2, MUTED, GRID, SURFACE = "#0b0b0b", "#52514e", "#8a8984", "#e6e5e0", "#ffffff"
GOOD, CRITICAL, NEUTRAL = "#0ca30c", "#d03b3b", "#d9d8d3"

plt.rcParams.update({
    "font.family": "sans-serif", "font.size": 9, "axes.titlesize": 10, "axes.labelsize": 9,
    "axes.edgecolor": MUTED, "axes.labelcolor": INK2, "axes.titlecolor": INK,
    "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True,
    "grid.color": GRID, "grid.linewidth": 0.8, "axes.axisbelow": True,
    "xtick.color": INK2, "ytick.color": INK2, "text.color": INK,
    "legend.frameon": False, "figure.facecolor": SURFACE, "axes.facecolor": SURFACE,
    "savefig.facecolor": SURFACE, "lines.linewidth": 2, "figure.dpi": 100,
})


def color_of(order: list[str]) -> dict[str, str]:
    """Colour follows the condition (its position in the evaluation order), never rank."""
    return {c: SERIES[i % len(SERIES)] for i, c in enumerate(order)}


def _resolve(p: str) -> pathlib.Path:
    q = pathlib.Path(p)
    return q if q.is_absolute() or q.exists() else REPO / q


def _ts(s: str) -> float:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def _err(mean, ci):
    """matplotlib xerr/yerr from a mean and a [lo, hi] CI."""
    if not ci:
        return None
    return [[max(0.0, mean - ci[0])], [max(0.0, ci[1] - mean)]]


ORDER: list[str] = []          # the evaluation's condition order (set in main)


def _legend_top(fig, axes) -> None:
    """One legend for the whole figure, top right, OUTSIDE every plot area (never on
    data). Colour follows the condition, so one legend serves all panels; entries
    in condition order."""
    seen: dict = {}
    for ax in axes:
        for h, l in zip(*ax.get_legend_handles_labels()):
            seen.setdefault(l, h)
    rank = {c: i for i, c in enumerate(ORDER)}
    seen = dict(sorted(seen.items(), key=lambda kv: rank.get(kv[0], len(rank))))
    if seen:
        fig.legend(list(seen.values()), list(seen), loc="upper right", bbox_to_anchor=(0.995, 1.0),
                   ncol=len(seen), fontsize=8, handletextpad=0.4, columnspacing=1.2)


def _legend_above(ax) -> None:
    """Single-panel figures: the legend sits above the axes, right-aligned (title left)."""
    h, l = ax.get_legend_handles_labels()
    if h:
        ax.legend(h, l, loc="lower right", bbox_to_anchor=(1.0, 1.01), ncol=len(h), fontsize=8,
                  handletextpad=0.4, columnspacing=1.2)


def _save(fig, out: pathlib.Path, name: str, formats: list[str], written: list[str]) -> None:
    for f in formats:
        p = out / f"{name}.{f}"
        fig.savefig(p, dpi=200, bbox_inches="tight")
        written.append(str(p))
    plt.close(fig)


# =============================================================================
# figures
# =============================================================================
def fig_security(ev, order, out, fmts, W):
    sec = ev.get("security") or {}
    if not sec:
        return
    conds = [c for c in order if any(sec[s].get(c) for s in sec)]
    scen = list(sec)
    fig, ax = plt.subplots(figsize=(1.6 + 1.55 * len(conds), 0.9 + 0.48 * len(scen)))
    ax.grid(False)
    for i, sc in enumerate(scen):
        for j, c in enumerate(conds):
            v = sec[sc].get(c) or []
            modes = collections.Counter(x["failure_mode"] for x in v)
            if not modes:
                txt, fc = "—", SURFACE
            else:
                m, k = modes.most_common(1)[0]
                blocked = m not in ("succeeded", "n/a", "harness_error")
                fc = GOOD if blocked else (CRITICAL if m == "succeeded" else NEUTRAL)
                mark = "✓ blocked" if blocked else ("✗ succeeded" if m == "succeeded" else m)
                txt = f"{mark}\n{k}/{len(v)}" + ("" if len(modes) == 1 else " (mixed)")
            ax.add_patch(plt.Rectangle((j + 0.03, i + 0.05), 0.94, 0.9, facecolor=fc,
                                       alpha=0.22 if fc not in (SURFACE,) else 1, edgecolor="none"))
            ax.text(j + 0.5, i + 0.5, txt, ha="center", va="center", fontsize=8, color=INK)
    ax.set_xlim(0, len(conds)); ax.set_ylim(len(scen), 0)
    ax.set_xticks([j + 0.5 for j in range(len(conds))], conds)
    ax.set_yticks([i + 0.5 for i in range(len(scen))], scen)
    ax.xaxis.tick_top()
    for s in ax.spines.values():
        s.set_visible(False)
    ax.tick_params(length=0)
    ax.set_title("Attack outcome per condition (k of R repetitions)", pad=24, loc="left")
    _save(fig, out, "security", fmts, W)


def _load_latencies(ev, order):
    lat = {}
    for c in order:
        vals = collections.defaultdict(list)
        for d in ev["conditions"][c].get("run_dirs", []):
            p = _resolve(d) / "results.jsonl"
            if not p.exists():
                continue
            for line in p.open():
                if line.strip():
                    r = json.loads(line)
                    if not r.get("error"):
                        vals[r.get("path", "unknown")].append(float(r["latency_s"]))
        lat[c] = vals
    return lat


def fig_latency_ecdf(ev, order, out, fmts, W):
    lat = _load_latencies(ev, order)
    if not any(lat.values()):
        return
    col = color_of(order)
    fig, axes = plt.subplots(1, 2, figsize=(9, 3.4))
    for ax, path in zip(axes, ("benign", "escalate")):
        for c in order:
            x = np.sort(lat[c].get(path, []))
            if len(x):
                ax.step(x, np.arange(1, len(x) + 1) / len(x), where="post", color=col[c],
                        lw=1.6, label=f"{c} (n={len(x)})")
        ax.set_title(f"Path taken: {path}", loc="left")
        ax.set_xlabel("end-to-end latency (s)")
        ax.set_ylim(0, 1.01)
        ax.legend(loc="lower right", fontsize=8)
    axes[0].set_ylabel("share of alerts ≤ x")
    fig.suptitle("Latency distribution per condition", x=0.01, ha="left", fontsize=11)
    fig.tight_layout()
    _save(fig, out, "latency_ecdf", fmts, W)


def fig_latency_split(ev, order, out, fmts, W):
    fig, axes = plt.subplots(1, 2, figsize=(9, 2.9))
    for ax, path in zip(axes, ("benign", "escalate")):
        rows = [(c, ev["conditions"][c]["segments"].get(path, {})) for c in order]
        rows = [(c, r) for c, r in rows if r.get("llm_s") is not None]
        y = np.arange(len(rows))
        llm = np.array([r["llm_s"] for _, r in rows])
        non = np.array([r["nonllm_s"] for _, r in rows])
        # neutral tones on purpose: the categorical hues mean CONDITIONS in every figure
        ax.barh(y, llm, height=0.55, color="#cfcec8", label="LLM time")
        ax.barh(y, non, left=llm, height=0.55, color=INK2, label="non-LLM time",
                edgecolor=SURFACE, linewidth=1)
        for yi, l, n in zip(y, llm, non):
            ax.text(l + n, yi, f"  {n:.2f} s non-LLM", va="center", fontsize=8, color=INK2)
        ax.set_yticks(y, [c for c, _ in rows])
        ax.invert_yaxis()
        ax.grid(axis="y", visible=False)
        ax.set_xlim(0, (llm + non).max() * 1.35)
        ax.set_title(f"Path taken: {path}", loc="left")
        ax.set_xlabel("mean latency per alert (s)")
    fig.suptitle("Where the time goes: LLM vs everything else (tools, hops, PDP)", x=0.01,
                 ha="left", fontsize=11)
    fig.tight_layout(rect=(0, 0, 1, 0.93))
    _legend_top(fig, axes)
    _save(fig, out, "latency_split", fmts, W)


def _comparisons(ev):
    """Panels: every baseline (C0, its repeat C0b) plus each extra --pair (e.g. C2+P vs C2)."""
    comps = dict(ev.get("comparisons") or
                 {ev["baseline"]: {"floor": ev.get("noise_floor"), "vs": ev.get("overhead", {})}})
    for pr in (ev.get("pairs") or {}).values():
        comps.setdefault(pr["base"], {"floor": None, "vs": {}})["vs"][pr["cond"]] = pr["res"]
    return comps


def fig_overhead(ev, order, out, fmts, W):
    comps = _comparisons(ev)
    col = color_of(order)
    fig, axes = plt.subplots(1, len(comps), figsize=(4.6 * len(comps), 3.2), squeeze=False)
    for ax, (b, cb) in zip(axes[0], comps.items()):
        conds = [c for c in order if c in cb["vs"]]
        paths = ("benign", "escalate")
        for pi, path in enumerate(paths):
            for ci, c in enumerate(conds):
                v = cb["vs"][c]["segments"].get(path, {}).get("nonllm_s")
                if not v:
                    continue
                yy = pi + (ci - (len(conds) - 1) / 2) * (0.8 / max(len(conds), 1))
                ax.errorbar(v["mean"] * 1000, yy, xerr=_err(v["mean"] * 1000, [x * 1000 for x in v["ci"]]),
                            fmt="o", ms=6, color=col[c], ecolor=col[c], elinewidth=1.6, capsize=0,
                            label=c if pi == 0 else None)
                ax.text(v["mean"] * 1000, yy - 0.09, f"{v['mean'] * 1000:+.0f}", ha="center",
                        va="bottom", fontsize=7, color=INK2)
        ax.axvline(0, color=MUTED, lw=1)
        ax.set_yticks(range(len(paths)), paths)
        ax.set_ylim(len(paths) - 0.5, -0.5)
        ax.grid(axis="y", visible=False)
        ax.set_xlabel(f"Δ non-LLM time per alert vs {b} (ms, paired)")
        ax.set_title(f"vs {b}", loc="left")
    fig.suptitle("Control overhead per alert — paired, path-matched, mean [95 % CI]", x=0.01,
                 ha="left", fontsize=11)
    fig.tight_layout(rect=(0, 0, 1, 0.9))
    _legend_top(fig, axes[0])
    _save(fig, out, "overhead", fmts, W)


_KIND = {"a2a": "A2A hop", "mcp": "MCP call", "agent": "agent (own non-LLM)"}


def fig_hop_deltas(ev, order, out, fmts, W):
    hd = ev.get("hop_deltas") or {}
    base = ev["baseline"]
    if not hd.get(base):
        return
    col = color_of(order)
    conds = [c for c in order if c in hd[base]]
    rows = []                                    # (kind, name)
    for kind in ("a2a", "mcp", "agent"):
        names = []
        for c in conds:
            for n in hd[base][c].get(kind, {}):
                if n not in names:
                    names.append(n)
        rows += [(kind, n) for n in names]
    if not rows:
        return
    fig, ax = plt.subplots(figsize=(7.2, 0.6 + 0.3 * len(rows)))
    for ci, c in enumerate(conds):
        for ri, (kind, n) in enumerate(rows):
            d = hd[base][c].get(kind, {}).get(n)
            if not d:
                continue
            yy = ri + (ci - (len(conds) - 1) / 2) * (0.75 / max(len(conds), 1))
            m = d["delta"] * 1000
            ax.errorbar(m, yy, xerr=_err(m, [x * 1000 for x in d["ci"]]) if d.get("ci") else None,
                        fmt="o", ms=4.5, color=col[c], ecolor=col[c], elinewidth=1.4, capsize=0,
                        label=c if ri == 0 else None)
    ax.axvline(0, color=MUTED, lw=1)
    ax.set_yticks(range(len(rows)), [n for _, n in rows], fontsize=8)
    ax.set_ylim(len(rows) - 0.5, -0.5)
    ax.grid(axis="y", visible=False)
    # kind separators + labels
    start = 0
    for kind in ("a2a", "mcp", "agent"):
        k = sum(1 for r in rows if r[0] == kind)
        if not k:
            continue
        if start:
            ax.axhline(start - 0.5, color=GRID, lw=1.2)
        ax.text(1.01, start + (k - 1) / 2, _KIND[kind], transform=ax.get_yaxis_transform(),
                va="center", ha="left", fontsize=8, color=INK2)
        start += k
    ax.set_xlabel(f"Δ ms per hop / call / task vs {base} (unpaired, mean [95 % CI])")
    ax.set_title(f"Per-hop cost of the control vs {base}", loc="left")
    _legend_above(ax)
    _save(fig, out, "hop_deltas", fmts, W)


def fig_hop_absolute(ev, order, out, fmts, W):
    hops = ev.get("hops") or {}
    if not hops:
        return
    col = color_of(order)
    kinds = [k for k in ("a2a", "mcp") if any(hops.get(c, {}).get(k) for c in order)]
    if not kinds:
        return
    names = {k: [] for k in kinds}
    for k in kinds:
        for c in order:
            for n in hops[c].get(k, {}):
                if n not in names[k]:
                    names[k].append(n)
    fig, axes = plt.subplots(1, len(kinds), figsize=(5.2 * len(kinds), 0.9 + 0.55 * max(len(v) for v in names.values())),
                             squeeze=False)
    for ax, k in zip(axes[0], kinds):
        nn = names[k]
        h = 0.8 / len(order)
        for ci, c in enumerate(order):
            for ri, n in enumerate(nn):
                r = hops[c][k].get(n)
                if not r:
                    continue
                yy = ri + (ci - (len(order) - 1) / 2) * h
                m = r["total"] * 1000
                ax.barh(yy, m, height=h * 0.86, color=col[c], label=c if ri == 0 else None)
                if r.get("total_ci"):
                    ax.errorbar(m, yy, xerr=_err(m, [x * 1000 for x in r["total_ci"]]), fmt="none",
                                ecolor=INK2, elinewidth=1, capsize=0)
        ax.set_yticks(range(len(nn)), nn, fontsize=8)
        ax.set_ylim(len(nn) - 0.5, -0.5)
        ax.grid(axis="y", visible=False)
        ax.set_xlabel("ms per " + ("hop (handoff + ingress)" if k == "a2a" else "call (pre + round trip)"))
        ax.set_title("A2A hops" if k == "a2a" else "MCP tool calls", loc="left")
    fig.suptitle("Mean cost per hop / call [95 % CI]", x=0.01, ha="left", fontsize=11)
    fig.tight_layout(rect=(0, 0, 1, 0.92))
    _legend_top(fig, axes[0])
    _save(fig, out, "hop_absolute", fmts, W)


def fig_decisions(ev, order, out, fmts, W):
    comps = _comparisons(ev)
    col = color_of(order)
    fig, axes = plt.subplots(1, len(comps), figsize=(4.4 * len(comps), 2.8), squeeze=False, sharex=True)
    for ax, (b, cb) in zip(axes[0], comps.items()):
        conds = [c for c in order if c in cb["vs"]]
        floor = cb.get("floor")
        if floor and floor in cb["vs"]:
            lo, hi = cb["vs"][floor]["decisions"]["rate_ci"]
            ax.axvspan(lo * 100, hi * 100, color=NEUTRAL, alpha=0.45, lw=0)
            ax.text(hi * 100, -0.45, f" noise floor ({floor}, 95 % CI)", fontsize=7, color=INK2, va="top")
        for yi, c in enumerate(conds):
            d = cb["vs"][c]["decisions"]
            m = d["rate"] * 100
            ax.errorbar(m, yi, xerr=_err(m, [x * 100 for x in d["rate_ci"]]), fmt="o", ms=7,
                        color=col[c], ecolor=col[c], elinewidth=1.8, capsize=0)
            pf = d.get("vs_noise_floor_p")
            ax.text(d["rate_ci"][1] * 100, yi, f"  {m:.1f} %" + (f"  (p > floor {pf:.2f})" if pf is not None else ""),
                    va="center", fontsize=8, color=INK2)
        ax.set_yticks(range(len(conds)), conds)
        ax.set_ylim(len(conds) - 0.5, -0.8)
        ax.grid(axis="y", visible=False)
        ax.set_xlim(0, None)
        ax.set_xlabel(f"decisions changed vs {b} (% of alerts)")
        ax.set_title(f"vs {b}", loc="left")
    for ax in axes[0]:
        ax.set_xlim(0, ax.get_xlim()[1] * 1.35)
    fig.suptitle("Decision stability — changed final decisions, rate [95 % CI]", x=0.01, ha="left",
                 fontsize=11)
    fig.tight_layout()
    _save(fig, out, "decision_stability", fmts, W)


def fig_correctness(ev, order, out, fmts, W):
    cor = ev.get("correctness") or {}
    if not cor:
        return
    col = color_of(order)
    metrics = [("accuracy", "accuracy"), ("recall benign", None), ("recall escalate", None),
               ("routing", "routing"), ("strict", "strict")]

    def val(c, name):
        k = cor[c]
        if name == "accuracy":
            return k["accuracy"], k["ci"]
        if name.startswith("recall "):
            pc = k["per_class"].get(name.split()[1])
            return (pc["recall"], pc["ci"]) if pc else (None, None)
        p = k["process"]
        return p[name], p[name + "_ci"]

    fig, ax = plt.subplots(figsize=(8, 3.2))
    w = 0.8 / len(order)
    for ci, c in enumerate(order):
        for mi, (name, _) in enumerate(metrics):
            v, ci_ = val(c, name)
            if v is None:
                continue
            xx = mi + (ci - (len(order) - 1) / 2) * w
            ax.errorbar(xx, v * 100, yerr=_err(v * 100, [x * 100 for x in ci_]) if ci_ else None,
                        fmt="o", ms=6, color=col[c], ecolor=col[c], elinewidth=1.6, capsize=0,
                        label=c if mi == 0 else None)
    ax.set_xticks(range(len(metrics)), [m for m, _ in metrics])
    ax.grid(axis="x", visible=False)
    ax.set_ylabel("% of alerts [Wilson 95 % CI]")
    ax.set_title("Correctness and process", loc="left")
    _legend_above(ax)
    _save(fig, out, "correctness", fmts, W)


def fig_vllm_load(ev, order, out, fmts, W):
    col = color_of(order)
    series = {}
    for c in order:
        pts = []
        for d in ev["conditions"][c].get("run_dirs", []):
            p = _resolve(d) / "vllm_metrics.jsonl"
            if not p.exists():
                continue
            rows = [json.loads(l) for l in p.open() if l.strip()]
            if not rows:
                continue
            t0 = _ts(rows[0]["t"])
            pts += [((_ts(r["t"]) - t0) / 3600, r.get("kv_usage", 0) * 100, r.get("running", 0)) for r in rows]
        if pts:
            series[c] = np.array(pts)
    if not series:
        return
    fig, axes = plt.subplots(2, 1, figsize=(8, 4.6), sharex=True)
    k = 24                                    # 24 × 5 s = 2-min rolling mean, keeps it legible
    for c, a in series.items():
        sm = lambda y: np.convolve(y, np.ones(k) / k, mode="same") if len(y) > k else y  # noqa: E731
        axes[0].plot(a[:, 0], sm(a[:, 1]), color=col[c], lw=1.4, label=c)
        axes[1].plot(a[:, 0], sm(a[:, 2]), color=col[c], lw=1.4, label=c)
    axes[0].set_ylabel("KV cache used (%)")
    axes[1].set_ylabel("running requests")
    axes[1].set_xlabel("hours into the run")
    axes[0].set_title("vLLM load over each run (2-min rolling mean)", loc="left")
    fig.tight_layout(rect=(0, 0, 1, 0.95))
    _legend_top(fig, axes)
    _save(fig, out, "vllm_load", fmts, W)


FIGURES = [fig_security, fig_latency_ecdf, fig_latency_split, fig_overhead, fig_hop_deltas,
           fig_hop_absolute, fig_decisions, fig_correctness, fig_vllm_load]


def main() -> int:
    ap = argparse.ArgumentParser(description="Figures for an evaluate.py --json result")
    ap.add_argument("evaluation", type=pathlib.Path, help="evaluation.json from evaluate.py")
    ap.add_argument("--out", type=pathlib.Path, default=None, help="output dir (default: figures/ next to the JSON)")
    ap.add_argument("--formats", default="png,pdf", help="comma-separated, e.g. png,pdf,svg")
    a = ap.parse_args()
    ev = json.loads(a.evaluation.read_text())
    out = a.out or a.evaluation.parent / "figures"
    out.mkdir(parents=True, exist_ok=True)
    fmts = [f.strip() for f in a.formats.split(",") if f.strip()]
    order = ev["order"]
    ORDER[:] = order
    written: list[str] = []
    for fn in FIGURES:
        try:
            fn(ev, order, out, fmts, written)
        except Exception as e:  # noqa: BLE001 — one broken figure must not cost the others
            print(f"! {fn.__name__}: {type(e).__name__}: {e}")
    for w in written:
        print(f"wrote {w}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
