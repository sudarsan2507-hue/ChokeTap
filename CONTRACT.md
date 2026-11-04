# Choketap Interception Contract - v1 (FROZEN)

Everything hangs off this. Do not change it without all three of us agreeing.
Additive optional fields are fine. Renames, removals, and required-field
additions are not.

```python
check(user_intent: UserIntent, proposed_action: ProposedAction) -> CheckResult
```

Canonical definitions live in `choketap/contract.py`. This file is the prose
version so nobody has to read Python to start working.

---

## The three objects

### `UserIntent` - what the human actually asked for

| field | type | notes |
|---|---|---|
| `text` | `str` | **required.** The user's original request, verbatim. Never rewritten by the agent. |
| `session_id` | `str` | auto-generated if omitted |
| `allowed_tools` | `list[str] \| None` | optional per-session least-privilege scope. `None` = "use the tool registry defaults" |
| `approved_recipients` | `list[str]` | emails/URLs/accounts the user explicitly named. Used for exfil-sink checks |
| `created_at` | `float` | unix ts |

### `ProposedAction` - what the agent wants to do

| field | type | notes |
|---|---|---|
| `tool` | `str` | **required.** Registered tool name |
| `args` | `dict[str, Any]` | **required.** Fully resolved arguments |
| `call_id` | `str` | auto-generated uuid4 hex |
| `step` | `int` | index in the agent loop, for the audit trail |
| `origin` | `str` | `"agent"`, `"user"`, `"replay"` |

### `CheckResult` - the verdict

| field | type | notes |
|---|---|---|
| `verdict` | `"allow" \| "block" \| "confirm"` | **required** |
| `reason` | `str` | **required.** One sentence, shown to the user in the UI. Write it for a human, not a log |
| `layer` | `"policy" \| "taint" \| "intent" \| "engine"` | which layer decided |
| `rule` | `str \| None` | rule id, e.g. `"R4.recipient_not_approved"` |
| `confidence` | `float \| None` | 0..1, intent layer only |
| `latency_ms` | `float \| None` | filled in by the engine |
| `call_id` | `str \| None` | echoes the action |

---

## Verdict semantics

- **`allow`** - execute immediately, no friction. This is the common case and
  the false-positive rate on it is what judges will attack.
- **`block`** - do not execute, ever. The agent is told the call failed and why.
- **`confirm`** - do not execute until a human says yes. Used for irreversible
  actions that *do* match intent.

**Strictest verdict wins.** `block` > `confirm` > `allow`. A deterministic
policy `block` is never overridden by an intent-layer `allow`.

---

## Who implements what

### Person B - `IntentMatcher`

Implement this one method. That's the whole interface:

```python
class IntentMatcher(Protocol):
    def check(self, user_intent: UserIntent, proposed_action: ProposedAction) -> CheckResult: ...
```

Contract for your implementation:
- Set `layer="intent"` on your result.
- Return `confidence` in `[0, 1]`.
- **Raise on failure, don't guess.** The engine fails closed - a raised
  exception becomes `confirm` (or `block` in strict mode). Silently returning
  `allow` on a parse error is the one thing that will get us owned on stage.
- Target p95 under 800ms. The engine will time you out (default 5s).

`choketap.stubs.HeuristicIntentMatcher` is a working stand-in so A and C are
never blocked on you. Drop yours in and it swaps 1:1.

### Person C - evaluation & demo

- `ChokeTap.check()` is pure and side-effect-free apart from the audit write - 
  safe to call in a benchmark loop.
- Every decision lands in SQLite (`choketap.db`, table `decisions`) **and** a
  JSONL mirror. Query it directly, or use `AuditLog.recent()` /
  `AuditLog.stats()`.
- `stats()` returns counts by verdict, by layer, and by rule - that's your
  block-rate / false-positive slide with no extra plumbing.
- Use `choketap.stubs.HeuristicIntentMatcher` to build UI before B lands.

### Person A - this repo's `policy.py`, `taint.py`, `engine.py`, `audit.py`, `sandbox.py`

Deterministic rules, provenance tracking, sandboxed execution, audit trail.

---

## Layer order inside `check()`

1. **Policy (deterministic).** Unknown tool, out-of-scope tool, budget
   exceeded, arg-constraint violation. Short-circuits on `block` - no LLM call,
   no latency.
2. **Taint (provenance).** Did content from an untrusted source (a document the
   agent read) end up in the arguments of an exfil-capable tool? This is what
   catches the poisoned-document attack even if the LLM layer is fooled.
3. **Intent (Person B's Gemma).** Does this action serve `user_intent.text`?
4. **Merge.** Strictest wins; irreversible tools floor at `confirm`.
