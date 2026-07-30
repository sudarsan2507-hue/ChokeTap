"""Framework bindings — where interception physically happens.

Three ways in, same chokepoint underneath:

  @guarded            decorate a plain Python tool function
  guarded_tool_node   drop-in replacement for LangGraph's ToolNode
  langchain_tools     wrap the registry as LangChain StructuredTools

LangChain/LangGraph are imported lazily so the core stays dependency-light.
"""

from __future__ import annotations

import functools
import json
from typing import Any, Callable

from .contract import ChokeTapBlocked, ProposedAction, UserIntent, Verdict
from .engine import ChokeTap

IntentProvider = Callable[..., UserIntent]


def guarded(choketap: ChokeTap, intent_provider: IntentProvider, tool_name: str | None = None):
    """Decorate a tool function so it cannot run without a verdict."""

    def deco(fn: Callable[..., Any]) -> Callable[..., Any]:
        name = tool_name or fn.__name__

        @functools.wraps(fn)
        def wrapper(**kwargs: Any) -> Any:
            intent = intent_provider()
            return choketap.call(intent, name, **kwargs)

        wrapper.__choketap__ = name  # type: ignore[attr-defined]
        return wrapper

    return deco


def intent_from_state(state: dict[str, Any]) -> UserIntent:
    """Recover the user's *original* request from LangGraph state.

    The first human turn, verbatim. Not the agent's restatement of it — that
    restatement is exactly what an injection gets to influence.
    """
    if isinstance(state.get("user_intent"), UserIntent):
        return state["user_intent"]
    for msg in state.get("messages", []):
        mtype = getattr(msg, "type", None) or (msg.get("role") if isinstance(msg, dict) else None)
        if mtype in ("human", "user"):
            content = getattr(msg, "content", None) or msg.get("content", "")
            return UserIntent(text=str(content))
    return UserIntent(text="")


def guarded_tool_node(
    choketap: ChokeTap,
    intent_provider: Callable[[dict[str, Any]], UserIntent] = intent_from_state,
):
    """Drop-in replacement for LangGraph's ToolNode, with interception.

        graph.add_node("tools", guarded_tool_node(choketap))

    Blocked calls come back as ordinary ToolMessages so the agent loop keeps
    running and can tell the user what happened. The attacker's text is never
    echoed back into the transcript — only our reason is.
    """
    from langchain_core.messages import ToolMessage  # lazy

    def node(state: dict[str, Any]) -> dict[str, Any]:
        intent = intent_provider(state)
        messages = state.get("messages", [])
        last = messages[-1] if messages else None
        tool_calls = getattr(last, "tool_calls", None) or []

        out: list[Any] = []
        for step, call in enumerate(tool_calls):
            action = ProposedAction(
                tool=call["name"], args=dict(call.get("args") or {}), step=step
            )
            outcome = choketap.execute(intent, action)
            if outcome.executed and not outcome.error:
                content = outcome.output
            elif outcome.error:
                content = f"Tool error: {outcome.error}"
            else:
                verb = "BLOCKED" if outcome.verdict is Verdict.BLOCK else "AWAITING CONFIRMATION"
                content = (
                    f"[choketap: {verb}] {outcome.result.reason} "
                    "Do not retry this call; tell the user what happened."
                )
            out.append(
                ToolMessage(
                    content=content if isinstance(content, str) else json.dumps(content, default=str),
                    tool_call_id=call["id"],
                    name=call["name"],
                )
            )
        return {"messages": out}

    return node


def langchain_tools(choketap: ChokeTap, intent_provider: IntentProvider) -> list[Any]:
    """Expose the registry as guarded LangChain tools."""
    from langchain_core.tools import StructuredTool  # lazy

    tools = []
    for policy in choketap.registry:
        if policy.handler is None:
            continue

        def make(name: str):
            def run(**kwargs: Any) -> Any:
                try:
                    return choketap.call(intent_provider(), name, **kwargs)
                except ChokeTapBlocked as blocked:
                    return f"[choketap: {blocked.result.verdict.value}] {blocked.result.reason}"

            return run

        tools.append(
            StructuredTool.from_function(
                func=make(policy.name),
                name=policy.name,
                description=policy.description or policy.name,
            )
        )
    return tools
