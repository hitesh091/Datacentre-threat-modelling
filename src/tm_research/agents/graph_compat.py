"""LangGraph StateGraph compatibility layer with pure-Python fallback.

Uses `langgraph.graph` directly when native C-extensions (such as `ormsgpack`) are
permitted by host policy, and falls back to a deterministic pure-Python `StateGraph`
implementing `START`, `END`, `add_node`, `add_edge`, `add_conditional_edges`, and
`compile().invoke(state, config=...)` when Windows Application Control blocks `.pyd` DLLs.
"""

from __future__ import annotations

from typing import Any, Callable

try:
    from langgraph.graph import END, START, StateGraph  # type: ignore

    USING_LANGGRAPH = True
except (ImportError, OSError):
    USING_LANGGRAPH = False
    START = "__start__"
    END = "__end__"

    class _CompiledStateGraph:
        def __init__(
            self,
            nodes: dict[str, Callable[[dict[str, Any]], dict[str, Any]]],
            edges: dict[str, str],
            cond_edges: dict[str, tuple[Callable[[dict[str, Any]], str], dict[str, str]]],
            max_steps: int = 64,
        ) -> None:
            self._nodes = nodes
            self._edges = edges
            self._cond_edges = cond_edges
            self._max_steps = max_steps

        def invoke(
            self,
            initial_state: dict[str, Any],
            config: dict[str, Any] | None = None,
        ) -> dict[str, Any]:
            state = dict(initial_state)
            curr = self._edges.get(START, END)
            limit = int((config or {}).get("recursion_limit", self._max_steps))
            steps = 0
            while curr != END:
                if steps >= limit:
                    raise RuntimeError(f"StateGraph exceeded recursion_limit={limit} at node {curr}")
                fn = self._nodes[curr]
                update = fn(state)
                if isinstance(update, dict):
                    state.update(update)
                if curr in self._cond_edges:
                    router, mapping = self._cond_edges[curr]
                    branch_key = router(state)
                    curr = mapping.get(branch_key, END)
                else:
                    curr = self._edges.get(curr, END)
                steps += 1
            return state

    class StateGraph:  # type: ignore[no-redef]
        """Pure-Python drop-in mirror of langgraph.graph.StateGraph."""

        def __init__(self, state_schema: Any = None) -> None:
            self.state_schema = state_schema
            self._nodes: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {}
            self._edges: dict[str, str] = {}
            self._cond_edges: dict[str, tuple[Callable[[dict[str, Any]], str], dict[str, str]]] = {}

        def add_node(self, name: str, fn: Callable[[dict[str, Any]], dict[str, Any]]) -> None:
            self._nodes[name] = fn

        def add_edge(self, src: str, dst: str) -> None:
            self._edges[src] = dst

        def add_conditional_edges(
            self,
            src: str,
            router: Callable[[dict[str, Any]], str],
            mapping: dict[str, str],
        ) -> None:
            self._cond_edges[src] = (router, mapping)

        def compile(self) -> _CompiledStateGraph:
            return _CompiledStateGraph(self._nodes, self._edges, self._cond_edges)
