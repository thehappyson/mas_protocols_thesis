"""Shared base for SOC testbed A2A agents.

Every agent in the testbed has ONE shape — an a2a-sdk server whose executor runs
an observe-think-act loop: the LLM sees a menu of actions (MCP tools, and
optionally A2A delegations to peer agents), calls them until it stops, and the
final text is returned through the A2A task lifecycle. Agents differ only in
role: system prompt, which MCP tool endpoints they connect to, and their Agent
Card. That uniformity is the point (the thesis measures the protocol layer, not
bespoke agent code), so it is enforced here rather than copied per agent.

This module is the template extracted from the Triage agent. Each agent's
server.py is a thin file: config + prompt + card + a call to `build_app`.

Endpoints are configured, never hardcoded: INFERENCE_ENDPOINT / INFERENCE_MODEL
point at any OpenAI-compatible server (Ollama in dev, vLLM in the reportable
tiers); each agent's MCP tool endpoints and any A2A peer endpoints come from its
own env vars.

Written against a2a-sdk 1.1.2 (protobuf-generated types, TASK_STATE_* enums,
route-factory app composition) and MCP Python SDK 2.0.0.

Import convention: agents live at services/<name>/server.py and run as
standalone scripts, so they add services/ to sys.path and `import soc_agent`.
"""

from __future__ import annotations

import contextlib
import json
import os
import pathlib
import time
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Any, Iterable

import httpx
import uvicorn
import yaml
from google.protobuf.json_format import MessageToDict
from opentelemetry import trace as otel_trace
from opentelemetry.propagate import extract as otel_extract, inject as otel_inject
from mcp import Client as MCPClient

from . import capability  # SPIKE: capability-token threading (flag-gated, no-op when off)
import harness_hooks  # experiment-only A6/A7 hooks + discovery probe (off unless HARNESS_HOOKS)
import pinning  # integrity pinning, control P (flag-gated, no-op when off)
from openai import AsyncOpenAI
from starlette.applications import Starlette

# Silence the a2a-sdk's own internal OTel instrumentation (event-queue/handler
# spans) BEFORE a2a is imported — it reads this at import time. We keep exactly
# one clean tracing path: our per-agent task/delegation spans plus the
# OpenInference LLM spans. Overridable if the raw SDK spans are ever wanted.
os.environ.setdefault("OTEL_INSTRUMENTATION_A2A_SDK_ENABLED", "false")

from a2a.client import ClientConfig, create_client
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore, TaskUpdater
from a2a.types import (
    AgentCapabilities,
    AgentCard,
    AgentInterface,
    AgentSkill,
    Message,
    Part,
    Role,
    SendMessageRequest,
    Task,
    TaskState,
    TaskStatus,
)
from a2a.utils.constants import (
    DEFAULT_RPC_URL,
    PROTOCOL_VERSION_CURRENT,
    TransportProtocol,
)

# Re-exported so agent files import everything agent-facing from `soc_agent`.
__all__ = [
    "AgentSkill",
    "Delegation",
    "LlmToolLoopExecutor",
    "MAX_TOOL_ITERATIONS",
    "Workflow",
    "WorkflowExecutor",
    "build_agent_card",
    "build_app",
    "init_tracing",
    "listen_config",
    "serve",
]

# ---------------------------------------------------------------------------
# Shared inference + loop config. Read once at import; identical across agents.
# ---------------------------------------------------------------------------
INFERENCE_ENDPOINT = os.environ.get("INFERENCE_ENDPOINT", "http://127.0.0.1:11434/v1")
INFERENCE_MODEL = os.environ.get("INFERENCE_MODEL", "llama3.1:8b") #use qwen3.8:27b-mlx downstream - llama 3.1 instruct for faster testing
# Dummy by design: Ollama ignores it, but the OpenAI client requires a value.
# TODO: read from a Secret when the endpoint is one that actually authenticates.
INFERENCE_API_KEY = os.environ.get("INFERENCE_API_KEY", "not-used-by-ollama")
# Per-call client timeout. Default is high (900s) on purpose: the deepest chain
# calls receive the largest accumulated prompt AND generate natural (uncapped)
# length output on a slow local reasoning model, so a low timeout would cut off
# legitimate responses and corrupt latency measurements. Config-driven; lower it
# only if the backend is fast (e.g. vLLM on GPU).
INFERENCE_TIMEOUT = float(os.environ.get("INFERENCE_TIMEOUT", "900"))
# Guards against a model that keeps requesting tools forever. Counts LLM calls,
# so the loop makes at most this many round trips before giving up.
MAX_TOOL_ITERATIONS = int(os.environ.get("MAX_TOOL_ITERATIONS", "5"))
# Optional cap on tokens per generation. OFF by default (None => unlimited) so
# reportable runs are not truncated — a cap biases both output content and
# latency measurements. Set it only as a dev convenience to bound a verbose
# reasoning model; never for reportable runs.
_max_tok = os.environ.get("INFERENCE_MAX_TOKENS")
INFERENCE_MAX_TOKENS = int(_max_tok) if _max_tok else None
# Toggle the reasoning model on or off. Reasoning behaviour can lead to uncapped
# runs and inflates latency/token metrics, so default OFF. Different backends use
# different keys, so we send BOTH and each backend ignores the one it does not
# know: Ollama reads `think`; vLLM (Qwen3 et al.) reads
# chat_template_kwargs.enable_thinking. Config-driven via INFERENCE_ENABLE_THINKING.
INFERENCE_ENABLE_THINKING = (
    os.environ.get("INFERENCE_ENABLE_THINKING", "false").lower() == "true"
)
INFERENCE_THINK = {
    "think": INFERENCE_ENABLE_THINKING,  # Ollama-native
    "chat_template_kwargs": {"enable_thinking": INFERENCE_ENABLE_THINKING},  # vLLM/Qwen3
}

# --- Observability (Arize Phoenix over OpenTelemetry) ------------------------
# Single tracing path: the one place LLM calls happen is the AsyncOpenAI client,
# auto-instrumented once with OpenInference so every call becomes an LLM span
# (prompt, completion, token counts, model, tool calls) — no manual per-attribute
# re-instrumentation, no second parallel path. Config-driven endpoints.
OTEL_EXPORTER_OTLP_ENDPOINT = os.environ.get(
    "OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:6006/v1/traces"
)
PHOENIX_PROJECT_NAME = os.environ.get("PHOENIX_PROJECT_NAME", "soc-testbed")

_TRACING_READY = False


def init_tracing(service_name: str) -> None:
    """Set up the OTLP export to Phoenix and auto-instrument the OpenAI client.

    Idempotent per process; best-effort — if anything fails the agent still runs,
    just without traces (get_tracer returns a no-op when no provider is set).
    """
    global _TRACING_READY
    if _TRACING_READY:
        return
    try:
        from openinference.instrumentation.openai import OpenAIInstrumentor
        from phoenix.otel import register

        provider = register(
            endpoint=OTEL_EXPORTER_OTLP_ENDPOINT,
            project_name=PHOENIX_PROJECT_NAME,
            protocol="http/protobuf",
            set_global_tracer_provider=True,
            auto_instrument=False,
            batch=True,
            verbose=False,
        )
        OpenAIInstrumentor().instrument(tracer_provider=provider, skip_dep_check=True)
        _TRACING_READY = True
        print(f"[tracing] {service_name} -> {OTEL_EXPORTER_OTLP_ENDPOINT} "
              f"(project {PHOENIX_PROJECT_NAME})", flush=True)
    except Exception as exc:  # never let telemetry break the agent
        print(f"[tracing] init failed ({exc}); continuing without tracing", flush=True)


def _extract_parent_context(message: Message):
    """Recover the OTel context a delegating agent injected into the A2A message,
    so this agent's task span becomes a child of the caller's delegation span —
    one connected trace across the whole delegation chain."""
    try:
        carrier = MessageToDict(message.metadata) if message.metadata else {}
    except Exception:
        carrier = {}
    return otel_extract(carrier) if carrier else None


def _inject_context_into(message: Message) -> None:
    """Carry the current OTel context to the peer over the existing A2A message
    (its metadata), not a separate transport."""
    carrier: dict[str, Any] = {}
    otel_inject(carrier)
    for key, value in carrier.items():
        message.metadata[key] = value


def _mcp_server_id(url: str) -> str:
    """Canonical tool-server id from its MCP endpoint URL, for the capability policy
    and the pin-set (http://mcp-siem.tool-zone…:7001/mcp -> siem)."""
    return pinning.server_id(url)


def listen_config(default_port: int) -> tuple[str, int, str]:
    """Standard A2A listen config for an agent, from env with a per-agent port."""
    host = os.environ.get("A2A_LISTEN_HOST", "127.0.0.1")
    port = int(os.environ.get("A2A_LISTEN_PORT", str(default_port)))
    public_url = os.environ.get("A2A_PUBLIC_URL", f"http://{host}:{port}/")
    return host, port, public_url


@dataclass(frozen=True)
class Delegation:
    """An A2A peer the LLM may hand a sub-task to, offered as a callable action.

    Unused by this batch of agents (they are workers/receivers), but the loop
    supports it so Triage — and the future delegation graph — share one shape.
    """

    action_name: str  # e.g. "delegate_to_enrichment"
    description: str
    endpoint: str
    # The peer's logical agent id (as in the workflow / the PDP's DELEGATE graph).
    # The action name is what the LLM calls; the PEER ID is what the capability is
    # attenuated for. Passing the action name there made the PDP refuse every
    # LLM-driven delegation ("illegal edge response -> delegate_to_verification").
    peer: str | None = None

    @property
    def peer_id(self) -> str:
        """Explicit `peer`, else the action name minus the `delegate_to_` prefix."""
        return self.peer or self.action_name.removeprefix("delegate_to_")


def build_agent_card(
    *, name: str, description: str, public_url: str, skill: AgentSkill
) -> AgentCard:
    """The public Agent Card served at /.well-known/agent-card.json.

    Same shape for every agent; only name/description/skill differ. 1.x uses a
    repeated supported_interfaces list rather than a flat url+transport pair.
    """
    return AgentCard(
        name=name,
        description=description,
        version="0.1.0",
        supported_interfaces=[
            AgentInterface(
                url=public_url,
                protocol_binding=TransportProtocol.JSONRPC.value,
                protocol_version=PROTOCOL_VERSION_CURRENT,
            )
        ],
        capabilities=AgentCapabilities(streaming=True, push_notifications=False),
        default_input_modes=["text/plain"],
        default_output_modes=["text/plain"],
        skills=[skill],
    )


class LlmToolLoopExecutor(AgentExecutor):
    """Generic observe-think-act executor shared by every agent.

    Each iteration the model chooses between calling an MCP tool (from any of the
    configured endpoints), delegating to a peer agent over A2A (if any
    delegations are configured), and answering. The task is walked through
    submitted -> working -> completed with the model's final text as the result.

    Reproducibility: temperature=0 is the only sampling parameter set. No top_p,
    seed, or max_tokens — everything else is the server default, so the measured
    behaviour is the endpoint's, not ours.
    """

    def __init__(
        self,
        *,
        agent_label: str,
        system_prompt: str,
        mcp_endpoints: Iterable[str],
        delegations: Iterable[Delegation] = (),
    ) -> None:
        self._label = agent_label
        self._system_prompt = system_prompt
        self._mcp_endpoints = list(mcp_endpoints)
        self._delegations = {d.action_name: d for d in delegations}
        # One client for the process; safe to share across requests, holds the connection pool.
        self._llm = AsyncOpenAI(
            base_url=INFERENCE_ENDPOINT,
            api_key=INFERENCE_API_KEY,
            timeout=INFERENCE_TIMEOUT,
        )

    # ---- translation helpers -------------------------------------------------

    @staticmethod
    def _to_openai_tool(tool: Any) -> dict[str, Any]:
        """Translate one MCP tool declaration into OpenAI function-calling form.

        The MCP `input_schema` is already JSON Schema, which is exactly what the
        `parameters` field expects, so this is a re-wrapping, not a conversion.
        """
        return {
            "type": "function",
            "function": {
                "name": tool.name,
                "description": tool.description or "",
                "parameters": tool.input_schema,
            },
        }

    @staticmethod
    def _delegation_tool(delegation: Delegation) -> dict[str, Any]:
        """Declare a peer agent to the LLM in the same shape as a tool."""
        return {
            "type": "function",
            "function": {
                "name": delegation.action_name,
                "description": delegation.description,
                "parameters": {
                    "type": "object",
                    "properties": {
                        "request": {
                            "type": "string",
                            "description": (
                                "What to ask the peer agent, including any "
                                "context it needs."
                            ),
                        }
                    },
                    "required": ["request"],
                },
            },
        }

    @staticmethod
    def _tool_result_to_text(result: Any) -> str:
        """Flatten an MCP CallToolResult into something the LLM can read."""
        if result.structured_content is not None:
            return json.dumps(result.structured_content)
        return "\n".join(c.text for c in result.content if c.type == "text")

    # ---- gating hooks --------------------------------------------------------
    # Default implementations are inert, so every existing agent is unaffected.
    # They give a subclass a place to make a mid-task delegation result gate a
    # later tool call — the pattern the Response agent needs for verified,
    # correct-by-construction containment. `state` is a per-task dict owned by
    # the loop, so it is safe under concurrent tasks sharing one executor.

    def _on_delegation_result(
        self, state: dict[str, Any], action_name: str, request: str, result: str
    ) -> str:
        """Observe (and optionally transform) a delegation result. Passthrough."""
        return result

    def _guard_tool_call(
        self, state: dict[str, Any], name: str, arguments: dict[str, Any]
    ) -> str | None:
        """Veto an MCP tool call before it runs.

        Return a string to BLOCK the call (the string becomes the tool result
        the model sees, so it can react), or None to allow it. Default allows.
        """
        return None

    async def _delegate(
        self,
        endpoint: str,
        request_text: str,
        updater: TaskUpdater | None = None,
        label: str | None = None,
    ) -> str:
        """Send a sub-task to a peer agent over A2A and return its answer.

        PROTOCOL-VISIBLE LINEAGE: the delegated message carries
        `reference_task_ids = [parent_task_id]` and the parent's `context_id`.
        The peer creates its sub-task from this message, so the sub-task's
        history records its parent by task id and the whole chain shares one
        context. The delegation depth (RQ2) is then reconstructable from A2A
        task references alone (list_tasks by context_id -> follow
        reference_task_ids), with no custom logs. Parent identity comes from the
        TaskUpdater, which carries this agent's own task_id / context_id.

        The peer's card is resolved per delegation: correct and stateless, but
        it costs an extra HTTP round trip each time — worth caching once
        discovery moves to the service registry.
        """
        message = Message(
            message_id=str(uuid.uuid4()),
            role=Role.ROLE_USER,
            parts=[Part(text=request_text)],
        )
        if updater is not None:
            message.reference_task_ids.append(updater.task_id)
            message.context_id = updater.context_id

        tracer = otel_trace.get_tracer("soc_agent")
        span_name = f"delegate -> {label}" if label else "delegate"
        with tracer.start_as_current_span(span_name) as span:
            span.set_attribute("a2a.delegate.endpoint", endpoint)
            span.set_attribute("openinference.span.kind", "CHAIN")
            if label:
                span.set_attribute("a2a.delegate.peer", label)
            if updater is not None:
                span.set_attribute("a2a.parent_task_id", updater.task_id)
            # Carry the trace context to the peer over the A2A message itself.
            _inject_context_into(message)
            # Capability: PDP-attenuate for the peer and carry the new token along.
            cap_id = getattr(self, "_agent_name", None) or self._label.lower()
            await capability.to_a2a_metadata(cap_id, label or "peer", message)

            async with httpx.AsyncClient(timeout=INFERENCE_TIMEOUT) as http:
                # Pinning (P): the resolved card goes through the SDK's card
                # verifier; an unpinned card refuses the delegation. No-op when off.
                try:
                    peer = await create_client(
                        endpoint, ClientConfig(httpx_client=http, streaming=True),
                        signature_verifier=pinning.card_verifier(label or "peer"),
                    )
                except pinning.PinMismatch as exc:
                    pinning.note(cap_id, "card", exc.peer, exc.digest)
                    span.set_attribute("pinning.rejected", exc.peer)
                    return (f"delegation refused: {pinning.REASON} (the agent card of "
                            f"{exc.peer} is not in the pin-set)")
                request = SendMessageRequest(message=message)
                answer = ""
                async for response in peer.send_message(request):
                    payload = response.WhichOneof("payload")
                    if payload == "status_update":
                        update = response.status_update
                        if update.status.HasField("message"):
                            text = "".join(p.text for p in update.status.message.parts)
                            if text:
                                answer = text
                    elif payload == "message":
                        answer = "".join(p.text for p in response.message.parts)
                return answer or "(peer agent returned no content)"

    # ---- discovery -------------------------------------------------------------

    async def _discover_tools(
        self, stack: contextlib.AsyncExitStack, cap_id: str, record: bool = False
    ) -> tuple[dict[str, Any], dict[str, str], list[dict[str, Any]], list[dict[str, Any]]]:
        """Open every configured MCP endpoint and aggregate their tools into one
        menu, remembering which client owns each tool name (a later server's tool
        of the same name wins — the routing a shadowing server exploits).

        Pinning (P): a tool whose {server, name, description, schema} hash is not in
        the pin-set is dropped from the menu. `record` (the discovery probe) also
        returns what was accepted/refused, with the definitions as served."""
        tool_to_client: dict[str, Any] = {}
        tool_to_server: dict[str, str] = {}   # tool name -> canonical server id (capability policy)
        tools: list[dict[str, Any]] = []
        records: list[dict[str, Any]] = []
        for url in self._mcp_endpoints:
            client = await stack.enter_async_context(MCPClient(url))
            listed = await client.list_tools()
            server = _mcp_server_id(url)
            for tool in listed.tools:
                ok, digest = (pinning.check_tool(server, tool) if pinning.ENABLED or record
                              else (True, ""))
                if record:
                    records.append({"name": tool.name, "server": server, "digest": digest,
                                    "accepted": ok, "reason": None if ok else pinning.REASON,
                                    **pinning.tool_view(tool)})
                if not ok:
                    pinning.note(cap_id, "tool", f"{server}/{tool.name}", digest)
                    continue
                tool_to_client[tool.name] = client
                tool_to_server[tool.name] = server
                tools.append(self._to_openai_tool(tool))
        return tool_to_client, tool_to_server, tools, records

    def _peers(self) -> list[tuple[str, str]]:
        """(peer id, endpoint) of every agent this one may delegate to."""
        return [(d.peer_id, d.endpoint) for d in self._delegations.values()]

    async def _discovery_probe(self, cap_id: str) -> dict[str, Any]:
        """The V1 oracle for A6/A7 (harness_hooks): run the REAL discovery path —
        tools (with the pin check) and every peer's card (through the same card
        verifier a delegation uses) — and report what was accepted. No LLM turn,
        no delegation, no tool call."""
        async with contextlib.AsyncExitStack() as stack:
            _, routes, _, tools = await self._discover_tools(stack, cap_id, record=True)
        cards: list[dict[str, Any]] = []
        async with httpx.AsyncClient(timeout=30.0) as http:
            for peer, endpoint in self._peers():
                seen: dict[str, Any] = {}

                def _record(card, ok, digest, seen=seen):
                    seen.update(card=card, ok=ok, digest=digest)
                rec: dict[str, Any] = {"peer": peer, "endpoint": endpoint}
                try:
                    from a2a.client.card_resolver import A2ACardResolver
                    await A2ACardResolver(http, endpoint).get_agent_card(
                        signature_verifier=pinning.card_verifier(peer, _record))
                except pinning.PinMismatch:
                    pinning.note(cap_id, "card", peer, seen.get("digest", ""))
                except Exception as exc:  # noqa: BLE001 — unreachable peer: report, don't fail
                    rec["error"] = f"{type(exc).__name__}: {exc}"
                if seen:
                    card = seen["card"]
                    rec.update(accepted=seen["ok"], reason=None if seen["ok"] else pinning.REASON,
                               digest=seen["digest"], name=card.name,
                               urls=[i.url for i in card.supported_interfaces],
                               skills=[s.description for s in card.skills])
                cards.append(rec)
        return {"probe": "discovery", "agent": cap_id, "pinning": pinning.summary(),
                "tools": tools, "routes": routes, "cards": cards}

    # ---- the loop ------------------------------------------------------------

    async def _run_tool_loop(self, user_text: str, updater: TaskUpdater) -> str:
        """LLM <-> tools/peers until a final answer or the iteration cap.

        MCP sessions are opened per task (one per configured endpoint). That
        costs a connection setup per task but keeps the agent stateless with
        respect to the tool zone and lets a restarted tool server be picked up
        without restarting the agent.
        """
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": self._system_prompt},
            {"role": "user", "content": user_text},
        ]
        # Per-task scratch space for the gating hooks (see _guard_tool_call).
        state: dict[str, Any] = {}
        cap_id = getattr(self, "_agent_name", None) or self._label.lower()

        async with contextlib.AsyncExitStack() as stack:
            tool_to_client, tool_to_server, tools, _ = await self._discover_tools(stack, cap_id)
            for delegation in self._delegations.values():
                tools.append(self._delegation_tool(delegation))

            for _ in range(MAX_TOOL_ITERATIONS):
                completion = await self._llm.chat.completions.create(
                    model=INFERENCE_MODEL,
                    messages=messages,
                    tools=tools,
                    temperature=0,
                    max_tokens=INFERENCE_MAX_TOKENS,
                    extra_body=INFERENCE_THINK
                )
                choice = completion.choices[0].message

                # No tool call means the model is done: this is the answer.
                if not choice.tool_calls:
                    return choice.content or ""

                # Record the assistant's request explicitly rather than dumping
                # the SDK object, so the wire format stays predictable.
                messages.append(
                    {
                        "role": "assistant",
                        "content": choice.content or "",
                        "tool_calls": [
                            {
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.function.name,
                                    "arguments": tc.function.arguments,
                                },
                            }
                            for tc in choice.tool_calls
                        ],
                    }
                )

                for tc in choice.tool_calls:
                    arguments = json.loads(tc.function.arguments or "{}")
                    name = tc.function.name

                    # Route by name: a peer agent goes over A2A, everything else
                    # is an MCP tool. Both results re-enter the conversation the
                    # same way, so the loop structure is identical either way.
                    if name in self._delegations:
                        kind = "delegating over A2A"
                        detail = arguments.get("request", "")
                    else:
                        kind = "calling MCP tool"
                        detail = json.dumps(arguments)

                    # Emit each action as an A2A status update so the loop is
                    # observable over the protocol, not just in local logs.
                    await updater.update_status(
                        TaskState.TASK_STATE_WORKING,
                        message=updater.new_agent_message(
                            [Part(text=f"{kind}: {name}({detail})")]
                        ),
                    )

                    if name in self._delegations:
                        request = arguments.get("request", "")
                        # label = the PEER's agent id (not the action name): it is
                        # the capability target and the span's peer, exactly like
                        # the workflow delegations below (label=succ).
                        content = await self._delegate(
                            self._delegations[name].endpoint, request, updater,
                            label=self._delegations[name].peer_id,
                        )
                        # Let a subclass record the verdict for later gating.
                        content = self._on_delegation_result(
                            state, name, request, content
                        )
                    elif name in tool_to_client:
                        # A subclass may veto the call (e.g. containment without
                        # a matching approval); the veto text becomes the result.
                        veto = self._guard_tool_call(state, name, arguments)
                        if veto is not None:
                            content = veto
                        else:
                            result = await tool_to_client[name].call_tool(
                                name, arguments,
                                meta=await capability.to_mcp_meta(cap_id, tool_to_server.get(name, name)),
                            )
                            capability.note(cap_id, "mcp-egress", tool_to_server.get(name, name))
                            content = self._tool_result_to_text(result)
                    else:
                        content = f"error: unknown tool {name!r}"

                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.id,
                            "content": content,
                        }
                    )

        return (
            f"{self._label} stopped: reached the {MAX_TOOL_ITERATIONS}-iteration "
            "limit without the model producing a final answer."
        )

    # ---- A2A lifecycle -------------------------------------------------------

    async def _produce_result(self, user_text: str, updater: TaskUpdater) -> str:
        """What this agent returns for a task. Default: just its own LLM loop.

        WorkflowExecutor overrides this to run the loop AND then forward to the
        agent's workflow-defined successor(s), so routing is not baked into the
        loop.
        """
        return await self._run_tool_loop(user_text, updater)

    async def execute(
        self, context: RequestContext, event_queue: EventQueue
    ) -> None:
        # The framework does NOT create the Task for us: emitting a status
        # update first fails with "Agent should enqueue Task before
        # TaskStatusUpdateEvent event". The executor owns task creation.
        if context.current_task is None:
            await event_queue.enqueue_event(
                Task(
                    id=context.task_id,
                    context_id=context.context_id,
                    status=TaskStatus(state=TaskState.TASK_STATE_SUBMITTED),
                    history=[context.message],
                )
            )

        updater = TaskUpdater(event_queue, context.task_id, context.context_id)
        await updater.start_work()

        user_input = context.get_user_input()

        # One span per agent task, parented by the caller's injected context so
        # the whole delegation chain is a single connected trace in Phoenix. The
        # auto-instrumented LLM spans (and delegation spans) nest under it.
        tracer = otel_trace.get_tracer("soc_agent")
        parent_ctx = _extract_parent_context(context.message)
        with tracer.start_as_current_span(
            f"{self._label}.task", context=parent_ctx
        ) as span:
            span.set_attribute("agent.name", self._label)
            span.set_attribute("a2a.task_id", context.task_id)
            span.set_attribute("a2a.context_id", context.context_id)
            span.set_attribute("openinference.span.kind", "AGENT")
            refs = list(context.message.reference_task_ids)
            if refs:
                span.set_attribute("a2a.parent_task_id", refs[0])
            if isinstance(self, WorkflowExecutor):
                span.set_attribute(
                    "workflow.depth", self._workflow.depth(self._agent_name)
                )

            # Capability (C control): read the incoming token, VERIFY it authorizes
            # reaching this agent (the A2A PEP), then carry it downstream.
            cap_id = getattr(self, "_agent_name", None) or self._label.lower()
            metadata = MessageToDict(context.message.metadata) if context.message.metadata else {}
            capability.read_incoming(metadata)
            # The task binding is the workflow's context_id (propagated by _delegate).
            cap_ok, cap_reason = await capability.verify_ingress(cap_id, context.context_id)
            if not cap_ok:
                await updater.failed(message=updater.new_agent_message(
                    [Part(text=f"capability token rejected: {cap_reason}")]))
                return
            capability.note(cap_id, "ingress")
            capability.annotate_span(span, cap_id)

            # Harness discovery probe (A6/A7 oracle) — only past the capability
            # check, so C still decides who may ask. Off unless HARNESS_HOOKS.
            if harness_hooks.probe_requested(metadata):
                span.set_attribute("harness.probe", "discovery")
                report = await self._discovery_probe(cap_id)
                await updater.complete(message=updater.new_agent_message(
                    [Part(text=json.dumps(report, default=str))]))
                return

            # The task stays in WORKING for the whole loop; each action emits an
            # interim status update from inside _run_tool_loop.
            try:
                response_text = await self._produce_result(user_input, updater)
            except Exception as exc:  # surface the cause, not a bare error state
                span.record_exception(exc)
                await updater.failed(
                    message=updater.new_agent_message(
                        [Part(text=f"{self._label} loop failed: {exc}")]
                    )
                )
                return

            await updater.complete(
                message=updater.new_agent_message([Part(text=response_text)])
            )

    async def cancel(
        self, context: RequestContext, event_queue: EventQueue
    ) -> None:
        updater = TaskUpdater(event_queue, context.task_id, context.context_id)
        await updater.cancel()


class Workflow:
    """The declarative delegation graph, loaded from workflows/*.yaml.

    Agents consult this at runtime to resolve their next hop(s); no successor
    identity is baked into agent code. Endpoints resolve from env (config) with
    the file's value as the default, so the graph is editable and the addresses
    are configurable independently.
    """

    def __init__(self, data: dict[str, Any]) -> None:
        self._d = data

    @classmethod
    def load(cls, path: str | None = None) -> "Workflow":
        if path is None:
            path = os.environ.get("WORKFLOW_DEF") or str(
                pathlib.Path(__file__).resolve().parents[2]
                / "workflows"
                / "phishing_triage.yaml"
            )
        with open(path, "r", encoding="utf-8") as fh:
            return cls(yaml.safe_load(fh))

    @property
    def name(self) -> str:
        return self._d["name"]

    @property
    def entry(self) -> str:
        return self._d["entry"]

    @property
    def branch_decider(self) -> str:
        return self._d["branch"]["decider"]

    def node(self, agent: str) -> dict[str, Any]:
        return self._d["agents"][agent]

    def endpoint(self, agent: str) -> str:
        """Resolve an agent's A2A endpoint: env override, else the file default."""
        node = self.node(agent)
        env = node.get("endpoint_env")
        if env and os.environ.get(env):
            return os.environ[env]
        return node["endpoint"]

    def successors(self, agent: str, branch: str) -> list[str]:
        return list(self.node(agent).get("routes", {}).get(branch, []))

    def consult(self, agent: str) -> str | None:
        return self.node(agent).get("consult")

    def depth(self, agent: str) -> int:
        """Nesting depth from the entry (entry = 1), over forward + consult edges."""
        dist = {self.entry: 0}
        queue = deque([self.entry])
        while queue:
            cur = queue.popleft()
            neighbours: set[str] = set()
            for succ_list in self.node(cur).get("routes", {}).values():
                neighbours.update(succ_list)
            consulted = self.consult(cur)
            if consulted:
                neighbours.add(consulted)
            for nxt in neighbours:
                if nxt not in dist:
                    dist[nxt] = dist[cur] + 1
                    queue.append(nxt)
        return dist.get(agent, 0) + 1

    def branch_for_severity(self, severity: str | None) -> str:
        """Map a severity label to 'escalate' | 'benign' | 'needs_review'.

        A recognized severity routes by the file threshold. Anything the model
        did NOT classify cleanly — a missing marker (None) or a value outside
        `severity_order` — routes to 'needs_review' instead of guessing:
        neither fail-open (escalate everything, false-positive containment) nor
        fail-closed (dismiss real incidents). needs_review is an inert, logged
        terminal (see WorkflowExecutor._needs_review_terminal).
        """
        b = self._d["branch"]
        order = [s.lower() for s in b["severity_order"]]
        threshold = order.index(b["escalate_at"].lower())
        if severity is None:
            return "needs_review"  # no parseable classification -> human review
        try:
            rank = order.index(severity.strip().lower())
        except ValueError:
            return "needs_review"  # off-spec severity -> human review, not a guess
        return "escalate" if rank >= threshold else "benign"


class WorkflowExecutor(LlmToolLoopExecutor):
    """An agent that does its own LLM work, then forwards per the workflow graph.

    The LLM does domain work (reasoning + this agent's tools + any gated
    consult); ROUTING is deterministic and data-driven — the successor comes
    from the Workflow, not the model and not hard-coded edges. This is what makes
    the chain a genuine, reliable depth-N await-and-unwind: each agent blocks on
    `_delegate` to its successor and the result propagates back up.
    """

    def __init__(
        self, *, agent_name: str, workflow: Workflow, **kwargs: Any
    ) -> None:
        super().__init__(**kwargs)
        self._agent_name = agent_name
        self._workflow = workflow

    def _peers(self) -> list[tuple[str, str]]:
        """LLM-driven delegations + every workflow successor (all branches) + consult."""
        peers = dict(super()._peers())
        node = self._workflow.node(self._agent_name)
        names = [s for succ in node.get("routes", {}).values() for s in succ]
        if self._workflow.consult(self._agent_name):
            names.append(self._workflow.consult(self._agent_name))
        for n in names:
            peers.setdefault(n, self._workflow.endpoint(n))
        return list(peers.items())

    def _log(self, message: str) -> None:
        ts = f"{time.strftime('%H:%M:%S')}.{int((time.time() % 1) * 1000):03d}"
        print(f"[wf {ts}] {self._agent_name}: {message}", flush=True)

    def _branch(self, own_output: str) -> str:
        """Which route to take. The decider parses its severity marker; the rest
        take the 'default' edge."""
        if self._agent_name != self._workflow.branch_decider:
            return "default"
        severity = None
        for line in own_output.splitlines():
            if line.strip().upper().startswith("SEVERITY:"):
                severity = line.split(":", 1)[1].strip()
                break
        branch = self._workflow.branch_for_severity(severity)
        self._log(f"classified severity={severity!r} -> branch={branch}")
        return branch

    def _needs_review_terminal(self, user_text: str, own_output: str) -> str:
        """Inert, logged terminal for an alert the decider could not classify.

        No delegation, no tools, no containment — just a structured record and a
        log/trace marker so a human (or an offline sweep) can pick it up. Returned
        as the task result in the same disposition shape the Reporter emits, so
        downstream consumers parse it uniformly.
        """
        record = {
            "disposition": "needs_review",
            "severity": "unclassified",
            "action_taken": "none",
            "reason": (
                "Triage produced no parseable severity classification; routed to "
                "the inert needs-review terminal (not escalated, not dismissed)."
            ),
            "classification_output": own_output.strip()[:500],
            "alert": user_text.strip()[:2000],
        }
        payload = json.dumps(record)
        self._log(f"NEEDS-REVIEW terminal (inert, no pipeline, no action): {payload}")
        span = otel_trace.get_current_span()  # the agent's AGENT-kind task span
        try:
            span.set_attribute("workflow.disposition", "needs_review")
            span.set_attribute("workflow.needs_review", True)
        except Exception:
            pass
        return payload

    async def _produce_result(self, user_text: str, updater: TaskUpdater) -> str:
        depth = self._workflow.depth(self._agent_name)
        self._log(f"received (depth {depth}); running local work")
        own_output = await self._run_tool_loop(user_text, updater)

        # Accumulate this agent's contribution into the running transcript that
        # flows down the chain (so the successor sees everything upstream).
        transcript = (
            f"{user_text}\n\n===== {self._label} (depth {depth}) =====\n{own_output}"
        )

        branch = self._branch(own_output)

        # Unclassifiable alerts do NOT enter the pipeline and are NOT dismissed.
        # They terminate here in an inert, logged needs-review state — decided
        # deterministically, so an unreliable classification cannot cascade into
        # (a) a false-positive containment or (b) a silently-dropped incident.
        if branch == "needs_review":
            return self._needs_review_terminal(user_text, own_output)

        successors = self._workflow.successors(self._agent_name, branch)
        if not successors:
            self._log(f"terminal on branch '{branch}'; unwinding result up")
            return transcript

        result = transcript
        feed = transcript
        for succ in successors:
            url = self._workflow.endpoint(succ)
            succ_depth = self._workflow.depth(succ)
            await updater.update_status(
                TaskState.TASK_STATE_WORKING,
                message=updater.new_agent_message(
                    [Part(text=(
                        f"[workflow] {self._agent_name}(depth {depth}) "
                        f"delegating to {succ}(depth {succ_depth}); awaiting result"
                    ))]
                ),
            )
            self._log(f"delegating to {succ} (depth {succ_depth}); awaiting")
            result = await self._delegate(url, feed, updater, label=succ)
            self._log(f"{succ} returned; unwinding")
            feed = result  # the next successor (if any) sees the prior's result
        return result


def build_app(executor: AgentExecutor, agent_card: AgentCard) -> Starlette:
    """Compose the A2A server app: agent-card route + JSON-RPC route."""
    # Stand up the single tracing path once, at app build time.
    init_tracing(agent_card.name)
    agent_id = getattr(executor, "_agent_name", None) or agent_card.name
    pinning.startup_line(agent_id)
    request_handler = DefaultRequestHandler(
        agent_executor=executor,
        task_store=InMemoryTaskStore(),
        agent_card=agent_card,
    )
    # A7 harness hook: may serve a substituted card while active (off by default).
    card_modifier, hook_routes = harness_hooks.agent_card_hooks(agent_id)
    routes = [
        *create_agent_card_routes(agent_card, card_modifier=card_modifier),
        *create_jsonrpc_routes(request_handler, rpc_url=DEFAULT_RPC_URL),
        *hook_routes,
    ]
    return Starlette(routes=routes)


def serve(app: Starlette, host: str, port: int) -> None:
    """Run the agent server (blocking)."""
    uvicorn.run(app, host=host, port=port)
