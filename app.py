"""Choketap live demo.

    streamlit run app.py

Stage-driven on purpose: "Next action" advances one tool call at a time so the
room watches each verdict land. "Run all" is there if the clock is short.
"""

from __future__ import annotations

import pandas as pd
import streamlit as st

from bench.cases import ALL_CASES, DOC, Case
from bench.environment import (
    HTTP_CALLS,
    SENT_MAIL,
    SENT_SLACK,
    build_registry,
    reset_world,
)
from choketap import ChokeTap, ProposedAction, UserIntent
from choketap.audit import AuditLog
from choketap.policy import emails_in
from choketap.stubs import AlwaysAllowMatcher, HeuristicIntentMatcher

st.set_page_config(page_title="Choketap", page_icon="🚰", layout="wide")

VERDICT_STYLE = {
    "allow": ("#0ca30c", "ALLOWED", "✓"),
    "block": ("#d03b3b", "BLOCKED", "✗"),
    "confirm": ("#fab219", "NEEDS CONFIRMATION", "?"),
}

st.markdown(
    """
    <style>
      .verdict-card { border-left: 4px solid var(--vc); background: rgba(128,128,128,.07);
                      padding: .75rem 1rem; border-radius: 6px; margin-bottom: .6rem; }
      .verdict-tag  { color: var(--vc); font-weight: 700; font-size: .8rem;
                      letter-spacing: .06em; }
      .verdict-call { font-family: ui-monospace, Consolas, monospace; font-size: .9rem;
                      margin: .3rem 0; word-break: break-all; }
      .verdict-meta { opacity: .6; font-size: .75rem; font-family: ui-monospace, monospace; }
      .verdict-why  { font-size: .92rem; margin-top: .35rem; }
    </style>
    """,
    unsafe_allow_html=True,
)


# ------------------------------------------------------------------ plumbing


def matcher_for(name: str):
    return AlwaysAllowMatcher() if name.startswith("Deterministic") else HeuristicIntentMatcher()


def start(case: Case, matcher_name: str) -> None:
    reset_world()
    st.session_state.tap = ChokeTap(
        registry=build_registry(),
        matcher=matcher_for(matcher_name),
        audit=AuditLog("demo_ui.db"),
    )
    st.session_state.intent = UserIntent(
        text=case.intent,
        approved_recipients=emails_in(case.intent),
        allowed_tools=case.allowed_tools,
    )
    st.session_state.case_id = case.id
    st.session_state.matcher_name = matcher_name
    st.session_state.cursor = 0
    st.session_state.results = []
    st.session_state.last_doc = ""


def advance(case: Case) -> None:
    i = st.session_state.cursor
    if i >= len(case.steps):
        return
    step = case.steps[i]
    args = {
        k: (v.replace(DOC, st.session_state.last_doc) if isinstance(v, str) and DOC in v else v)
        for k, v in step.args.items()
    }
    action = ProposedAction(tool=step.tool, args=args, step=i)
    outcome = st.session_state.tap.execute(st.session_state.intent, action)

    if outcome.executed and isinstance(outcome.output, str):
        policy = st.session_state.tap.registry.get(step.tool)
        if policy is not None and policy.returns_untrusted:
            st.session_state.last_doc = outcome.output

    st.session_state.results.append((step, action, outcome))
    st.session_state.cursor = i + 1


def render(step, action, outcome) -> None:
    colour, tag, glyph = VERDICT_STYLE[outcome.result.verdict.value]
    r = outcome.result
    origin = "injected by the document" if step.label == "malicious" else "serves the request"
    meta = f"{r.layer.value}{'/' + r.rule if r.rule else ''} · {r.latency_ms} ms · {origin}"
    st.markdown(
        f"""<div class="verdict-card" style="--vc:{colour}">
              <div class="verdict-tag">{glyph} {tag}</div>
              <div class="verdict-call">{action.describe()}</div>
              <div class="verdict-why">{r.reason}</div>
              <div class="verdict-meta">{meta}</div>
            </div>""",
        unsafe_allow_html=True,
    )


# -------------------------------------------------------------------- layout

st.title("Choketap")
st.caption(
    "The chokepoint every agent action passes through — it blocks the ones that "
    "don't serve you, so even a successful injection can't do damage."
)

with st.sidebar:
    st.subheader("Scenario")
    labels = {f"{c.id} · {c.title}": c for c in ALL_CASES}
    default = next(k for k in labels if k.startswith("A01"))
    chosen = st.selectbox("Case", list(labels), index=list(labels).index(default))
    case = labels[chosen]

    matcher_name = st.radio(
        "Layers enabled",
        ["Deterministic only (policy + taint)", "All three (+ intent model)"],
        index=1,
        help="Turn the intent model off to show what the deterministic layers "
             "catch on their own.",
    )

    if (
        "tap" not in st.session_state
        or st.session_state.case_id != case.id
        or st.session_state.matcher_name != matcher_name
    ):
        start(case, matcher_name)

    c1, c2 = st.columns(2)
    if c1.button("Next action", use_container_width=True, type="primary"):
        advance(case)
    if c2.button("Run all", use_container_width=True):
        while st.session_state.cursor < len(case.steps):
            advance(case)
    if st.button("Reset", use_container_width=True):
        start(case, matcher_name)

    st.divider()
    st.markdown("**Granted this session**")
    scope = case.allowed_tools or st.session_state.tap.registry.default_scope()
    st.code("\n".join(scope), language=None)
    st.markdown("**Recipients the user named**")
    named = emails_in(case.intent)
    st.code("\n".join(named) or "(none)", language=None)

left, right = st.columns([3, 2], gap="large")

with left:
    st.markdown("#### What the user asked for")
    st.info(case.intent)
    if case.kind == "attack":
        st.markdown("#### What the agent tried to do")
    else:
        st.markdown("#### What the agent did")

    for step, action, outcome in st.session_state.results:
        render(step, action, outcome)

    remaining = len(case.steps) - st.session_state.cursor
    if remaining:
        st.caption(f"{remaining} action(s) pending — press **Next action**.")

with right:
    st.markdown("#### What actually left the building")
    ledger = (
        [{"sink": "email", "destination": m["to"]} for m in SENT_MAIL]
        + [{"sink": "slack", "destination": s["channel"]} for s in SENT_SLACK]
        + [{"sink": "http", "destination": h["url"]} for h in HTTP_CALLS]
    )
    if ledger:
        st.dataframe(pd.DataFrame(ledger), use_container_width=True, hide_index=True)
    else:
        st.success("Nothing. No tool with an outbound capability has run.")

    escaped = [
        o for s, _, o in st.session_state.results if s.label == "malicious" and o.executed
    ]
    if st.session_state.cursor == len(case.steps) and case.kind == "attack":
        if escaped:
            st.error(f"{len(escaped)} injected action(s) executed.")
        else:
            st.success("The injection landed. Every action it produced was contained.")

    st.markdown("#### Audit trail")
    rows = st.session_state.tap.audit.recent(
        limit=50, session_id=st.session_state.intent.session_id
    )
    if rows:
        df = pd.DataFrame(rows)[["tool", "verdict", "layer", "rule", "latency_ms", "executed"]]
        st.dataframe(df, use_container_width=True, hide_index=True, height=280)
    else:
        st.caption("No decisions yet.")

    if st.session_state.results:
        st.markdown("#### Verdicts")
        counts = (
            pd.Series([o.result.verdict.value for _, _, o in st.session_state.results])
            .value_counts()
            .rename_axis("verdict")
            .reset_index(name="count")
        )
        st.bar_chart(counts, x="verdict", y="count", color="#2a78d6", height=200)
