"""LangGraph StateGraph compatibility layer with pure-Python fallback.

Uses `langgraph.graph` directly when native C-extensions (such as `ormsgpack`) are
permitted by host policy, and falls back to a deterministic pure-Python `StateGraph`
implementing `START`, `END`, `add_node`, `add_edge`, `add_conditional_edges`, and
`compile().invoke(state, config=...)` when Windows Application Control blocks `.pyd` DLLs.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import sys
from typing import Annotated, Any, Callable, get_origin, get_type_hints

try:
    from langgraph.graph import END, START, StateGraph  # type: ignore

    USING_LANGGRAPH = True
except (ImportError, OSError):
    USING_LANGGRAPH = False
    START = "__start__"
    END = "__end__"

    def _extract_reducers(state_schema: Any) -> dict[str, Callable[[Any, Any], Any]]:
        if state_schema is None:
            return {}
        try:
            ns = sys.modules[state_schema.__module__].__dict__ if hasattr(state_schema, "__module__") else None
            hints = get_type_hints(state_schema, globalns=ns, include_extras=True)
        except Exception:
            hints = getattr(state_schema, "__annotations__", {})
        reducers: dict[str, Callable[[Any, Any], Any]] = {}
        for field_name, tp in hints.items():
            if get_origin(tp) is Annotated:
                for meta in getattr(tp, "__metadata__", ()):
                    if callable(meta):
                        reducers[field_name] = meta
                        break
        return reducers

    class _CompiledStateGraph:
        def __init__(
            self,
            nodes: dict[str, Callable[[dict[str, Any]], dict[str, Any]]],
            edges: dict[str, list[str]],
            cond_edges: dict[str, tuple[Callable[[dict[str, Any]], str], dict[str, str]]],
            reducers: dict[str, Callable[[Any, Any], Any]] | None = None,
            max_steps: int = 64,
        ) -> None:
            self._nodes = nodes
            self._edges = edges
            self._cond_edges = cond_edges
            self._reducers = reducers or {}
            self._max_steps = max_steps

        def invoke(
            self,
            initial_state: dict[str, Any],
            config: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            state = dict(initial_state)
            active = [n for n in self._edges.get(START, [END]) if n != END]
            limit = int((config or {}).get("recursion_limit", self._max_steps))
            steps = 0
            while active:
                if steps >= limit:
                    raise RuntimeError(f"StateGraph exceeded recursion_limit={limit} at nodes {active}")
                if len(active) == 1:
                    updates = [self._nodes[active[0]](dict(state))]
                else:
                    with ThreadPoolExecutor(max_workers=len(active)) as pool:
                        futures = [pool.submit(self._nodes[name], dict(state)) for name in active]
                        updates = [fut.result() for fut in futures]

                for update in updates:
                    if not isinstance(update, dict):
                        continue
                    for key, val in update.items():
                        reducer = self._reducers.get(key)
                        state[key] = reducer(state.get(key), val) if reducer is not None else val

                next_nodes: list[str] = []
                seen_next: set[str] = set()
                for name in active:
                    if name in self._cond_edges:
                        router, mapping = self._cond_edges[name]
                        branch_key = router(state)
                        targets = [mapping.get(branch_key, END)]
                    else:
                        targets = self._edges.get(name, [END])
                    for tgt in targets:
                        if tgt != END and tgt not in seen_next:
                            seen_next.add(tgt)
                            next_nodes.append(tgt)
                active = next_nodes
                steps += 1
            return state

    class StateGraph:  # type: ignore[no-redef]
        """Pure-Python drop-in mirror of langgraph.graph.StateGraph with fan-out/fan-in."""

        def __init__(self, state_schema: Any = None) -> None:
            self.state_schema = state_schema
            self._nodes: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {}
            self._edges: dict[str, list[str]] = {}
            self._cond_edges: dict[str, tuple[Callable[[dict[str, Any]], str], dict[str, str]]] = {}

        def add_node(self, name: str, fn: Callable[[dict[str, Any]], dict[str, Any]]) -> None:
            self._nodes[name] = fn

        def add_edge(self, src: str, dst: str) -> None:
            targets = self._edges.setdefault(src, [])
            if dst not in targets:
                targets.append(dst)

        def add_conditional_edges(
            self,
            src: str,
            router: Callable[[dict[str, Any]], str],
            mapping: dict[str, str],
        ) -> None:
            self._cond_edges[src] = (router, mapping)

        def compile(self) -> _CompiledStateGraph:
            return _CompiledStateGraph(
                self._nodes,
                self._edges,
                self._cond_edges,
                reducers=_extract_reducers(self.state_schema),
            )
