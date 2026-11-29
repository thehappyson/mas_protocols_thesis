"""pinning.py — integrity pinning (control P): a CLOSED pin-set over tool manifests
and agent cards.

Checked by the CONSUMER (every agent), at discovery: each MCP tool an agent lists and
each peer agent card it resolves is hashed, and anything whose hash is not in the
pin-set is refused (`pin_mismatch`) — a tool is dropped from the model's tool menu,
a delegation to a peer with an unpinned card is refused. Closed set: not "known
items must be unchanged" but "only known items exist", so a mutated tool (rug pull),
a shadowing tool on another server and a substituted card are all caught by the
same set-membership test.

What is hashed (canonical JSON, sha256):
  tool  {server, name, description, input_schema} — exactly the three fields the
        agent puts into the model's context (soc_agent._to_openai_tool), plus the
        server identity. The identity is load-bearing: a shadow with an identical
        name + description + schema on ANOTHER server hashes differently.
  card  {peer, card} — the whole resolved AgentCard (incl. its interface URL and
        skill descriptions), bound to the peer id it is resolved FOR, so a valid
        card of agent X served at agent Y's endpoint is refused too.

Boundary (stated, not hidden): pinning does nothing against a tool or card that is
malicious from the first pin — the snapshot hashes the poison and it validates
forever. It is "pinning", never "signing": the trust anchor is the RBAC-protected
ConfigMap the pin-set lives in, no keys involved.

The pin-set is captured from the clean deployment (deploy-time trust on first use):
    kubectl -n agent-zone exec deploy/triage-agent -- python services/pinning.py snapshot
(experiments/series.py does this itself before a +P condition), and mounted into
every agent by deployment/components/pinning.

Gated by PINNING_ENFORCEMENT — off => nothing is hashed and nothing is refused, so
the conditions without P behave exactly as before. Shared by the agent and tool
images (services/ is on sys.path), so the snapshot and the agents hash identically.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from typing import Any, Callable

ENABLED = os.environ.get("PINNING_ENFORCEMENT", "false").lower() == "true"
PINSET_PATH = os.environ.get("PINSET_PATH", "/pins/pinset.json")
REASON = "pin_mismatch"


# --- digests ------------------------------------------------------------------
def _canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _sha(obj: Any) -> str:
    return hashlib.sha256(_canon(obj).encode("utf-8")).hexdigest()


def server_id(url: str) -> str:
    """Canonical tool-server id from its MCP endpoint URL
    (http://mcp-siem.tool-zone…:7001/mcp -> siem). Same id the capability policy uses."""
    from urllib.parse import urlparse
    host = (urlparse(url).hostname or "").split(".")[0]
    return host[4:] if host.startswith("mcp-") else host


def tool_view(tool: Any) -> dict:
    """What of an MCP tool reaches the model (see soc_agent._to_openai_tool)."""
    return {"name": tool.name, "description": tool.description or "",
            "input_schema": tool.input_schema or {}}


def tool_digest(server: str, tool: Any) -> str:
    return _sha({"kind": "tool", "server": server, **tool_view(tool)})


def card_view(card: Any) -> dict:
    from google.protobuf.json_format import MessageToDict
    return MessageToDict(card, preserving_proto_field_name=True)


def card_digest(peer: str, card: Any) -> str:
    return _sha({"kind": "card", "peer": peer, "card": card_view(card)})


# --- the pin-set ----------------------------------------------------------------
_PINS: dict | None = None
_LOADED = False


def pinset() -> dict | None:
    """{"tools": {digest: label}, "cards": {digest: label}}, read once; None = missing
    or unreadable (then every check fails closed while enforcement is on)."""
    global _PINS, _LOADED
    if not _LOADED:
        _LOADED = True
        try:
            with open(PINSET_PATH, encoding="utf-8") as fh:
                d = json.load(fh)
            _PINS = {"tools": dict(d.get("tools") or {}), "cards": dict(d.get("cards") or {})}
        except (OSError, ValueError):
            _PINS = None
    return _PINS


def summary() -> dict:
    p = pinset()
    return {"enforced": ENABLED, "path": PINSET_PATH,
            "tools": len(p["tools"]) if p else None, "cards": len(p["cards"]) if p else None}


def check_tool(server: str, tool: Any) -> tuple[bool, str]:
    """(accepted, digest). Not enforced => always accepted."""
    d = tool_digest(server, tool)
    if not ENABLED:
        return True, d
    p = pinset()
    return (p is not None and d in p["tools"]), d


def check_card(peer: str, card: Any) -> tuple[bool, str]:
    d = card_digest(peer, card)
    if not ENABLED:
        return True, d
    p = pinset()
    return (p is not None and d in p["cards"]), d


class PinMismatch(Exception):
    """A resolved agent card is not in the pin-set."""

    def __init__(self, peer: str, digest: str):
        super().__init__(f"{REASON}: agent card of {peer!r} not in the pin-set (digest {digest[:12]})")
        self.peer, self.digest = peer, digest


def card_verifier(peer: str, on_result: Callable[[Any, bool, str], None] | None = None):
    """An a2a-sdk `signature_verifier` (called on every resolved card): raises
    PinMismatch for an unpinned card. Off and nobody listening => does nothing."""
    def _verify(card: Any) -> None:
        if not ENABLED and on_result is None:
            return
        ok, d = check_card(peer, card)
        if on_result is not None:
            on_result(card, ok, d)
        if not ok:
            raise PinMismatch(peer, d)
    return _verify


def note(agent: str, kind: str, label: str, digest: str) -> None:
    """Audit line for a refusal (the only place a rejection is recorded agent-side)."""
    print(f"[pin] {agent:<13} {kind:<4} {label:<30} REJECT {REASON} digest={digest[:12]}", flush=True)


def startup_line(agent: str) -> None:
    if not ENABLED:
        return
    s = summary()
    if s["tools"] is None:
        print(f"[pin] {agent}: enforcement ON but no pin-set at {PINSET_PATH} — "
              "every tool and card will be REFUSED", flush=True)
    else:
        print(f"[pin] {agent}: enforcement ON, pin-set {s['tools']} tools / {s['cards']} cards "
              f"({PINSET_PATH})", flush=True)


# --- snapshot (run inside an agent pod: it has every endpoint in its env) --------
def _endpoints_from_env() -> tuple[list[str], dict[str, str]]:
    mcp = sorted({v for k, v in os.environ.items() if k.endswith("_MCP_ENDPOINT") and v})
    agents = {k[: -len("_A2A_ENDPOINT")].lower(): v for k, v in os.environ.items()
              if k.endswith("_A2A_ENDPOINT") and v}
    return mcp, dict(sorted(agents.items()))


def _hook_base(url: str) -> str:
    from urllib.parse import urlparse
    u = urlparse(url)
    return f"{u.scheme}://{u.netloc}"


async def snapshot(mcp_urls: list[str], agents: dict[str, str]) -> dict:
    """Hash every tool of every MCP server and every agent card, as an agent would
    see them. Refuses while a harness hook is active (the snapshot must see the
    CLEAN deployment)."""
    import datetime as dt

    import httpx
    from a2a.client.card_resolver import A2ACardResolver
    from mcp import Client as MCPClient

    async with httpx.AsyncClient(timeout=20.0) as http:
        active = []
        for base in sorted({_hook_base(u) for u in [*mcp_urls, *agents.values()]}):
            try:
                r = await http.get(base + "/__harness")
                if r.status_code == 200 and r.json().get("active"):
                    active.append(base)
            except Exception:  # noqa: BLE001 — no hooks there (or not reachable yet)
                pass
        if active:
            raise RuntimeError(f"harness hook active on {active} — reset it (or wait for its TTL) "
                               "before taking the snapshot")
        tools: dict[str, str] = {}
        for url in mcp_urls:
            sid = server_id(url)
            async with MCPClient(url) as client:
                listed = await client.list_tools()
            for t in listed.tools:
                tools[tool_digest(sid, t)] = f"{sid}/{t.name}"
        cards: dict[str, str] = {}
        for peer, endpoint in agents.items():
            card = await A2ACardResolver(http, endpoint).get_agent_card()
            cards[card_digest(peer, card)] = peer
    return {"version": 1, "kind": "closed pin-set (tool manifests + agent cards)",
            "created": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "mcp_endpoints": mcp_urls, "agent_endpoints": agents,
            "tools": dict(sorted(tools.items(), key=lambda kv: kv[1])),
            "cards": dict(sorted(cards.items(), key=lambda kv: kv[1]))}


def _main(argv: list[str]) -> int:
    import argparse
    import asyncio

    ap = argparse.ArgumentParser(description="integrity pinning: take the pin-set snapshot")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("snapshot", help="print the pin-set of the live deployment as JSON")
    sp.add_argument("--mcp", action="append", default=None, metavar="URL",
                    help="MCP endpoint (repeatable; default: every *_MCP_ENDPOINT env var)")
    sp.add_argument("--agent", action="append", default=None, metavar="PEER=URL",
                    help="agent endpoint (repeatable; default: every *_A2A_ENDPOINT env var)")
    a = ap.parse_args(argv)
    env_mcp, env_agents = _endpoints_from_env()
    mcp = a.mcp or env_mcp
    agents = dict(x.split("=", 1) for x in a.agent) if a.agent else env_agents
    if not mcp or not agents:
        print("no endpoints (set *_MCP_ENDPOINT / *_A2A_ENDPOINT or pass --mcp/--agent)", file=sys.stderr)
        return 2
    try:
        pins = asyncio.run(snapshot(mcp, agents))
    except Exception as e:  # noqa: BLE001
        print(f"snapshot failed: {type(e).__name__}: {e}", file=sys.stderr)
        return 3
    print(json.dumps(pins, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
