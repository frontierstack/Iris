"""The graph-rule roll-up: evaluate `graph_rules` over the built graph, once per (graph, catalogue).

Why this is its own tiny module rather than a fourth `derived.AsyncCache` slot: the expensive thing is
the GRAPH, and that already has one. Evaluating the rules over an already-built graph is a pass over the
node and edge tables — measured at ~40 ms on an 18k-node graph — so a second background builder would be
machinery around nothing. What it does need is a memo, because `/api/rules` and the Anomalies screen
both ask, and neither should re-run it per request.

Two invariants, both learned elsewhere in this project and both load-bearing here:

  * **It never builds a graph.** `ready()` asks `graph_v2_ready()`, which returns None while a build is
    outstanding, and reports that state instead of a result. A rule roll-up must never be the thing that
    starts a 90-second extraction — that is the mistake `Store.snapshot()` was fixed for.
  * **The key carries the RULE CATALOGUE as well as the graph.** A finding quotes the rule's current
    name and severity, and which rules exist at all decides which findings there are, so a rules edit
    has to miss the memo by construction rather than by somebody remembering to invalidate it. Same
    reasoning as `anomalies.cache_key()`.
"""
from __future__ import annotations

import threading
import time
from typing import Any, Optional

from .graph_rules import GraphFinding, counts, evaluate, rule_ids

_LOCK = threading.Lock()
# scope -> (key, findings, build ms). One slot per scope: with a single slot, opening the case-scoped
# graph threw away the workspace roll-up that /api/rules counts from.
_MEMO: dict[str, tuple[str, list[GraphFinding], int]] = {}


def _key(scope: str) -> str:
    # The graph, the RULE catalogue and the EXCLUSION list all decide what the findings are, so all
    # three are in the key. Adding an exclusion for a public resolver has to remove its finding on the
    # very next read, and relying on a call site to invalidate is how that silently stops happening.
    #
    # Every component is MONOTONIC — `Store.version`, `case_set_rev`, `RULES_STORE.rev` and
    # `EXCLUSIONS.rev` are only ever incremented — so a key never returns to a value it has already
    # had. That is what makes `_evaluate`'s "is the key I started with still the current one?" test a
    # proof that NOTHING moved in between, rather than a check that could be fooled by a value that
    # changed and changed back.
    from .exclusions import EXCLUSIONS
    from .rules import RULES_STORE
    from .store import STORE
    # Both stores are loaded, not merely read: each bumps its `rev` on its FIRST load, and `evaluate()`
    # loads the rule catalogue itself (graph_rules._overrides). Reading `rev` off an unloaded store
    # would therefore hand back a key that the evaluation is about to invalidate — the key would move
    # underneath every first call in a process, for no reason but the order the stores woke up in.
    # `EXCLUSIONS.load()` was already here for exactly this reason; `RULES_STORE` was not.
    EXCLUSIONS.load()
    RULES_STORE.load()
    return f"{scope}:{STORE._derived_key(scope)}:{RULES_STORE.rev}:{EXCLUSIONS.rev}"


def _evaluate(scope: str, key: str, builder: Any) -> tuple[list[GraphFinding], int]:
    """Run the rules over `builder`, and PUBLISH ONLY IF `key` is still the current one.

    The key is captured by the caller BEFORE the builder is fetched and re-read here after the work.
    Stamping the memo with a key recomputed afterwards publishes THIS graph's findings under the NEXT
    one's key: `evaluate()` takes ~40 ms on an 18k-node graph and nothing is locked across it, so an
    ingest, a rule edit or an exclusion landing in that window would be answered — with
    `state: 'ready'`, and for as long as the new key stands — out of the run that predates it.

    That is the worst of the three answers this module can give. Its whole contract is that `None`
    means "we have not looked" and `[]` means "the rules ran and nothing matched"; a confidently wrong
    list says neither. It matters most for exactly the case the module docstring promises: adding an
    exclusion for a public resolver has to drop its finding on the very next read, and an exclusion
    write bumps `EXCLUSIONS.rev` (and re-runs the catalogue, so `STORE.version` too) — precisely the
    mutation this window swallows.

    A skipped publish costs one re-evaluation on the next read, which is the cheap half of this module.
    The rows are still returned to the caller that paid for them: they are what the graph said when the
    request started, which is what this request could ever have answered.
    """
    t0 = time.perf_counter()
    rows = evaluate(builder)
    ms = int((time.perf_counter() - t0) * 1000)
    if _key(scope) == key:              # nothing moved under us — this result is the current one
        with _LOCK:
            _MEMO[scope] = (key, rows, ms)
    return rows, ms


def _memo(scope: str, key: str) -> Optional[tuple[list[GraphFinding], int]]:
    """(findings, build ms) when the memo for `scope` was computed under exactly `key`."""
    with _LOCK:
        hit = _MEMO.get(scope)
    return (hit[1], hit[2]) if hit is not None and hit[0] == key else None


def ready(scope: str = "all") -> tuple[Optional[list[GraphFinding]], dict[str, Any]]:
    """(findings, graph status). findings is None when the graph is not built yet — never a blank list.

    An empty list means "the rules ran and nothing matched"; None means "we have not looked". Rendering
    the second as the first is the silent-absence bug: it tells the analyst the graph is clean when
    nothing has read it.
    """
    from .store import STORE

    key = _key(scope)
    hit = _memo(scope, key)
    if hit is not None:
        return list(hit[0]), {"state": "ready", "buildMs": hit[1]}
    builder = STORE.graph_v2_ready(scope)
    if builder is None:
        from .graph import GRAPH_CACHE
        return None, GRAPH_CACHE.status(scope, STORE._derived_key(scope))
    rows, ms = _evaluate(scope, key, builder)
    # `ms` is THIS evaluation's, not the memo's re-read: the publish above may have been declined.
    return list(rows), {"state": "ready", "buildMs": ms}


def get(scope: str = "all") -> list[GraphFinding]:
    """Findings, BUILDING THE GRAPH IF NEEDED (blocking). For the AI tools and tests, never for a route."""
    from .store import STORE

    key = _key(scope)
    hit = _memo(scope, key)
    if hit is not None:
        return list(hit[0])
    # Same discipline as `ready`: the key was captured BEFORE the build, and `_evaluate` publishes only
    # if it is still current afterwards. `graph_v2` BLOCKS on the build, so on a busy pool that check
    # will often decline — which is the right answer, not a missed optimisation: a pool that moved
    # during the build is a pool whose findings are already history.
    return _evaluate(scope, key, STORE.graph_v2(scope))[0]


def peek_counts() -> dict[str, Optional[int]]:
    """Findings per rule id over the whole workspace, from the memo ONLY. Never builds anything.

    A rule missing from the answer is "not evaluated", and /api/rules prints it as such. That covers
    everything when the memo is for another graph, catalogue or exclusion list: the counts of a rule
    that has since been switched off, or of evidence that has since been cleared, are not hits. A rule
    that ran and found nothing is a real 0.
    """
    from .rules import RULES_STORE

    hit = _memo("all", _key("all"))
    if hit is None:
        return {}
    off = RULES_STORE.detection_disabled()
    out: dict[str, Optional[int]] = {rid: 0 for rid in rule_ids() if rid not in off}
    out.update(counts(hit[0]))
    return out


def invalidate() -> None:
    with _LOCK:
        _MEMO.clear()
