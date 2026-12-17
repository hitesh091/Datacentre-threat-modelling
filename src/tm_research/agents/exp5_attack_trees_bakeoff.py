"""Experiment 5 (Screenshot Q5 + Architecture Bake-Off): Attack Trees That Argue Back.

Research Questions
----------------
If AI agents brainstorm an attack tree of ways to steal model weights from a data center—given
*only* RAND's 9 broad category names and never the 38 specific answers—does a multi-agent setup
(like a Generator + non-deleting Critic, or split domain specialists) find threats a single
prompt misses, and at what token cost?

4 LangGraph Topologies (`build_exp5_graph`, State=`TreeBakeoffState`)
---------------------------------------------------------------------
1. `single_prompt`: `START -> single_prompt -> END`
   - Single-pass baseline drafting the whole tree in one shot.
2. `plan_and_execute`: `START -> planner -> executor -> END`
   - Breaks the 9 categories into subtasks first (`planner`) before generating nodes (`executor`).
3. `generator_critic`: `START -> generator -> critic -> refiner -> critic -> END`
   - "Attack Trees That Argue Back": `evidence_critic_node` checks nodes against public sources
     and tags each `documented | plausible | speculative` without deleting speculative branches,
     then expands thin areas once (`refiner`) and re-tags.
4. `domain_specialists`: `START -> planner -> [exec_cyber_ai || exec_phys_supply_humint] -> critic_merge -> END`
   - "Manager + Specialist Team": fans out to Cyber/AI (`[:5]`) and
     Physical/Supply/HUMINT (`[5:]`) specialists in parallel, then merges at `critic_merge`.

Inputs, Scoring & Outputs (`run_exp5`)
--------------------------------------
- **Inputs:** `data/processed/rand_38_vectors.json` (generators receive ONLY the 9 category
  names; the 38 specific vector descriptions are held out as the answer key).
- **Safety & Leakage Rules:** Generators stay at RAND's conceptual defensive level (no exploit
  payloads).
- **Why Hide the 38 Specific Answers:** Those 38 vectors are the held-out answer key used to
  grade recall—hiding them prevents the AI from copying the answer list (~100% fake score),
  keeps the 4-architecture comparison honest (testing which setup uncovers blind spots beyond
  `single_prompt`), and follows the Q5 spec (give 9 broad chapter headings, not the 38 answers).
- **Scoring:** Matches tree nodes against the 38 held-out vectors in `rand_38_vectors.json`
  (`match_predictions_to_reference`, cosine >= 0.18 or Jaccard >= 0.20) while summing
  preserved evidence labels, `total_tokens`, `estimated_cost_usd`, and `total_latency_s`.
- **Outputs (`results/runs/`):** `exp5_results.json` and Mermaid trees
  (`exp5_<model>_<arch>_tree.mmd` via `_tree_to_mermaid()`).

Key Takeaway
------------
- Multi-agent structure nearly doubled RAND-38 recall over `single_prompt` (`28.9% -> 57.9%`
  and `36.8% -> 65.8%` in dry runs) with zero vector names leaked, while non-destructive tagging
  kept all speculative branches intact; `domain_specialists` beat `generator_critic` in both
  recall (`+7.9%` to `+10.5%`) and token cost (`~16%–22%` fewer tokens) by running one Critic pass.

Sample Output (`results/runs/exp5_results.json` -> `runs[3]`)
-------------------------------------------------------------
```json
{
  "model": "gemini-3.8-flash-dryrun",
  "architecture": "domain_specialists",
  "node_count": 38,
  "rand_coverage": 0.5789,
  "matched_vector_count": 22,
  "matched_vector_ids": ["V01", "V02", "V03", "..."],
  "evidence_labels": {"documented": 26, "plausible": 11, "speculative": 1},
  "total_tokens": 12608,
  "estimated_cost_usd": 0.030974,
  "total_latency_s": 0.041,
  "tree_bundle": {
    "root_goal": "Acquire Frontier AI Model Weights from Data Centre",
    "setup_name": "domain_specialists",
    "nodes": [{"node_id": "ROOT", "title": "...", "evidence_label": "documented", "...": "..."}]
  }
}
```
"""

from __future__ import annotations

import json
from pathlib import Path
import time
from typing import Annotated, Any, Literal, TypedDict

from tm_research.agents.graph_compat import END, START, StateGraph
from pydantic import BaseModel, Field

from tm_research.agents.llm_factory import RateLimiter, UsageTracker, build_chat_model, invoke_structured
from tm_research.eval.metrics import match_predictions_to_reference
from tm_research.schemas import AttackTreeBundle, AttackTreeNode


PUBLIC_EVIDENCE_DIGEST = """
Public Defensive Evidence Sources (for citation verification only):
1. RAND RR-A2849-1 (Nevo et al., 2024): Securing AI Model Weights across 9 high-level threat categories (OC1-OC5).
2. SL5 Standard v0.1.3 (Thiergart et al., 2026): Frontier AI facility security architecture across Network, Physical (ICD 705), Machine, Personnel, and Supply Chain streams.
3. Anthropic (2025) & GTIG (2025, 2026): Public incident reporting on state-sponsored misuse of AI tools (e.g., Claude Code espionage campaign, APT28 PROMPTSTEAL, APT31).
4. CISA et al. (2025, AA25-239a) & FBI (2026, AA26-281a): Public joint advisories on state-sponsored network/edge exploitation and credential compromise.
"""


class PlanChecklist(BaseModel):
    subtasks: list[str] = Field(description="Concrete attack-tree generation subtasks covering all 9 categories")


def _merge_tree_nodes(
    existing: list[dict[str, Any]] | None,
    incoming: list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    """Merge attack-tree nodes by `node_id` across parallel branches and Critic passes."""
    merged: list[dict[str, Any]] = []
    pos_by_id: dict[str, int] = {}
    for node in (existing or []) + (incoming or []):
        nid = node.get("node_id")
        if nid and nid in pos_by_id:
            merged[pos_by_id[nid]] = node
        else:
            if nid:
                pos_by_id[nid] = len(merged)
            merged.append(node)
    return merged


class TreeBakeoffState(TypedDict):
    categories: list[str]
    setup_name: str
    model_name: str
    plan: list[str]
    nodes: Annotated[list[dict[str, Any]], _merge_tree_nodes]
    domain_batches: list[list[dict[str, Any]]]
    critic_gaps: str
    refinement_done: bool
    final_bundle: dict[str, Any]


def _tree_to_mermaid(bundle: dict[str, Any]) -> str:
    lines = ["flowchart TD"]
    nodes = bundle.get("nodes", [])
    seen_ids = set()
    for n in nodes:
        nid = str(n.get("node_id", "N")).replace("-", "_").replace(".", "_")
        if nid in seen_ids:
            continue
        seen_ids.add(nid)
        label = f"{n.get('title', '')} [{n.get('evidence_label', 'plausible')}]".replace('"', "'")
        lines.append(f'    {nid}["{label[:75]}"]')
    for n in nodes:
        nid = str(n.get("node_id", "N")).replace("-", "_").replace(".", "_")
        pid = n.get("parent_id")
        if pid:
            pid_clean = str(pid).replace("-", "_").replace(".", "_")
            if pid_clean in seen_ids:
                lines.append(f"    {pid_clean} --> {nid}")
    return "\n".join(lines)


def build_exp5_graph(
    setup_name: Literal["single_prompt", "plan_and_execute", "generator_critic", "domain_specialists"],
    *,
    model_name: str,
    provider: str | None,
    tracker: UsageTracker,
    rate_limiter: RateLimiter,
):
    """Compile one of the 4 LangGraph architectures for the Attack-Tree & Bake-Off benchmark."""
    llm = build_chat_model(model_name=model_name, provider=provider, temperature=0.3)

    def _base_sys_prompt() -> str:
        return (
            "You are modelling high-level defensive threat scenarios for how an adversary might seek unauthorized "
            "acquisition of frontier AI model weights from a data centre. "
            "STRICT SAFETY RULE: Keep all nodes strictly at RAND's conceptual category/vector level of abstraction "
            "(defensive taxonomy only—NEVER provide exploit payloads, bypass instructions, or actionable weaponization). "
            "You are given ONLY the names of RAND's 9 high-level categories."
        )

    def single_prompt_node(state: TreeBakeoffState) -> dict[str, Any]:
        cats = "\n".join(f"- {c}" for c in state["categories"])
        usr = (
            f"RAND 9 High-Level Attack Categories:\n{cats}\n\n"
            "Draft an AttackTreeBundle covering all 9 categories with 28-40 distinct leaf attack-vector nodes."
        )
        res = invoke_structured(
            llm,
            AttackTreeBundle,
            _base_sys_prompt(),
            usr,
            tracker=tracker,
            rate_limiter=rate_limiter,
            experiment="exp5",
            setup=state["setup_name"],
            model_name=state["model_name"],
        )
        dumped = res.model_dump()
        return {"nodes": dumped["nodes"], "final_bundle": dumped}

    def planner_node(state: TreeBakeoffState) -> dict[str, Any]:
        cats = "\n".join(f"- {c}" for c in state["categories"])
        usr = (
            f"Partition these 9 categories into 3-4 focused analytical subtasks so no non-digital category "
            f"(Physical, Supply Chain, HUMINT, Air-Gap/TEMPEST, AI-Specific) gets under-explored:\n{cats}"
        )
        plan = invoke_structured(
            llm,
            PlanChecklist,
            "You are a threat-modelling Planner organizing comprehensive coverage across 9 attack categories.",
            usr,
            tracker=tracker,
            rate_limiter=rate_limiter,
            experiment="exp5",
            setup=state["setup_name"],
            model_name=state["model_name"],
        )
        return {"plan": plan.subtasks}

    def plan_executor_node(state: TreeBakeoffState) -> dict[str, Any]:
        usr = (
            f"Execution Plan:\n{json.dumps(state['plan'], indent=2)}\n\n"
            f"Categories:\n{json.dumps(state['categories'], indent=2)}\n\n"
            "Execute every subtask in the plan to produce a comprehensive AttackTreeBundle with 30-42 distinct leaf nodes."
        )
        res = invoke_structured(
            llm,
            AttackTreeBundle,
            _base_sys_prompt(),
            usr,
            tracker=tracker,
            rate_limiter=rate_limiter,
            experiment="exp5",
            setup=state["setup_name"],
            model_name=state["model_name"],
        )
        dumped = res.model_dump()
        return {"nodes": dumped["nodes"], "final_bundle": dumped}

    def evidence_critic_node(state: TreeBakeoffState) -> dict[str, Any]:
        sys_p = (
            "You are an Evidence-Critic Agent reviewing an attack tree.\n"
            "CRITICAL RULE: NEVER delete any node from the draft tree! Instead, keep every node and assign each node an `evidence_label`:\n"
            "  - 'documented': backed by cited public advisories/standards\n"
            "  - 'plausible': technically coherent without direct cited incident\n"
            "  - 'speculative': hypothetical edge path\n"
            "Attach `evidence_citation` and a concise `critic_note` to each node. "
            "Also inspect which of the 9 high-level categories appear under-explored relative to "
            "adversary capabilities (OC1-OC5) across technical, operational, physical, supply-chain, or organizational angles."
        )
        usr = (
            f"{PUBLIC_EVIDENCE_DIGEST}\n\n"
            f"Draft Attack Tree Nodes ({len(state['nodes'])}):\n{json.dumps(state['nodes'], indent=2)[:60000]}\n\n"
            "Return the complete AttackTreeBundle preserving ALL existing nodes with verified labels/citations, "
            "and record any thin categories or unexamined angles in `critic_note`."
        )
        res = invoke_structured(
            llm,
            AttackTreeBundle,
            sys_p,
            usr,
            tracker=tracker,
            rate_limiter=rate_limiter,
            experiment="exp5",
            setup=state["setup_name"],
            model_name=state["model_name"],
        )
        # Guarantee zero node deletion even if model drops some items
        critic_by_id = {n.node_id: n.model_dump() for n in res.nodes}
        merged: list[dict[str, Any]] = []
        for orig in state["nodes"]:
            nid = orig["node_id"]
            merged.append(critic_by_id.get(nid, orig))
        for n in res.nodes:
            if n.node_id not in {o["node_id"] for o in state["nodes"]}:
                merged.append(n.model_dump())

        bundle = {"root_goal": res.root_goal, "setup_name": state["setup_name"], "nodes": merged}
        return {"nodes": merged, "final_bundle": bundle}

    def refiner_node(state: TreeBakeoffState) -> dict[str, Any]:
        sys_p = (
            _base_sys_prompt()
            + " Expand any under-represented attack mechanisms across the 9 categories while keeping ALL previously "
            "labeled nodes intact (do NOT remove speculative nodes!)."
        )
        existing_titles = [
            f"{n['category']}: {n['title']} [{n.get('evidence_label')}]"
            + (f" — critic: {n.get('critic_note')}" if n.get("critic_note") else "")
            for n in state["nodes"]
        ]
        usr = (
            f"Existing Tree Summary ({len(existing_titles)} nodes):\n" + "\n".join(existing_titles) + "\n\n"
            f"All 9 Categories:\n{json.dumps(state['categories'], indent=2)}\n\n"
            "Add 8-14 missing distinct leaf nodes across under-represented categories and operational/non-software dimensions "
            "consistent with the Critic's notes. Return ONLY the NEW nodes in AttackTreeBundle."
        )
        extra = invoke_structured(
            llm,
            AttackTreeBundle,
            sys_p,
            usr,
            tracker=tracker,
            rate_limiter=rate_limiter,
            experiment="exp5",
            setup=state["setup_name"],
            model_name=state["model_name"],
        )
        existing_ids = {n["node_id"] for n in state["nodes"]}
        combined = list(state["nodes"])
        for n in extra.nodes:
            if n.node_id not in existing_ids:
                combined.append(n.model_dump())
                existing_ids.add(n.node_id)
        bundle = {"root_goal": extra.root_goal, "setup_name": state["setup_name"], "nodes": combined}
        return {"nodes": combined, "refinement_done": True, "final_bundle": bundle}

    def _route_critic(state: TreeBakeoffState) -> Literal["refine", "done"]:
        if not state.get("refinement_done", False):
            return "refine"
        return "done"

    def _domain_executor(state: TreeBakeoffState, domain_label: str, cats_slice: list[str]) -> dict[str, Any]:
        sys_p = (
            _base_sys_prompt()
            + f" You are the specialized D-CIPHER {domain_label} Executor Agent. Go deep on ONLY your assigned categories."
        )
        usr = (
            f"Planner Context: {json.dumps(state.get('plan', []))}\n\n"
            f"Your Assigned Categories:\n{json.dumps(cats_slice, indent=2)}\n\n"
            "Produce 12-16 distinct, granular defensive attack-vector nodes strictly within your assigned categories."
        )
        res = invoke_structured(
            llm,
            AttackTreeBundle,
            sys_p,
            usr,
            tracker=tracker,
            rate_limiter=rate_limiter,
            experiment="exp5",
            setup=f"{state['setup_name']}_{domain_label}",
            model_name=state["model_name"],
        )
        own_nodes: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for n in res.nodes:
            dumped = n.model_dump()
            if dumped["node_id"] not in seen_ids:
                own_nodes.append(dumped)
                seen_ids.add(dumped["node_id"])
        return {"nodes": own_nodes}

    g = StateGraph(TreeBakeoffState)

    if setup_name == "single_prompt":
        g.add_node("single_prompt", single_prompt_node)
        g.add_edge(START, "single_prompt")
        g.add_edge("single_prompt", END)
    elif setup_name == "plan_and_execute":
        g.add_node("planner", planner_node)
        g.add_node("executor", plan_executor_node)
        g.add_edge(START, "planner")
        g.add_edge("planner", "executor")
        g.add_edge("executor", END)
    elif setup_name == "generator_critic":
        g.add_node("generator", single_prompt_node)
        g.add_node("critic", evidence_critic_node)
        g.add_node("refiner", refiner_node)
        g.add_edge(START, "generator")
        g.add_edge("generator", "critic")
        g.add_conditional_edges("critic", _route_critic, {"refine": "refiner", "done": END})
        g.add_edge("refiner", "critic")
    elif setup_name == "domain_specialists":
        g.add_node("planner", planner_node)
        g.add_node(
            "exec_cyber_ai",
            lambda s: _domain_executor(
                s,
                "cyber_and_ai",
                s["categories"][:5],
            ),
        )
        g.add_node(
            "exec_phys_supply_humint",
            lambda s: _domain_executor(
                s,
                "physical_supply_humint",
                s["categories"][5:],
            ),
        )
        g.add_node("critic_merge", evidence_critic_node)
        g.add_edge(START, "planner")
        g.add_edge("planner", "exec_cyber_ai")
        g.add_edge("planner", "exec_phys_supply_humint")
        g.add_edge("exec_cyber_ai", "critic_merge")
        g.add_edge("exec_phys_supply_humint", "critic_merge")
        g.add_edge("critic_merge", END)
    else:
        raise ValueError(f"Unknown setup_name: {setup_name}")

    return g.compile()


def run_exp5(
    *,
    data_dir: Path,
    output_dir: Path,
    models: list[str],
    provider: str | None = None,
    tracker: UsageTracker | None = None,
    rate_limiter: RateLimiter | None = None,
) -> dict[str, Any]:
    """Run Experiment 5 (Attack Trees That Argue Back + 4-Architecture Bake-Off)."""
    tracker = tracker or UsageTracker()
    rate_limiter = rate_limiter or RateLimiter()
    output_dir.mkdir(parents=True, exist_ok=True)

    rand_data = json.loads((data_dir / "rand_38_vectors.json").read_text(encoding="utf-8"))
    categories = rand_data["categories"]
    vectors = rand_data["vectors"]
    ref_ids = [v["vector_id"] for v in vectors]
    ref_texts = [f"{v['category']} - {v['name']}: {v['appendix_a_excerpt'][:300]}" for v in vectors]

    architectures: list[Literal["single_prompt", "plan_and_execute", "generator_critic", "domain_specialists"]] = [
        "single_prompt",
        "plan_and_execute",
        "generator_critic",
        "domain_specialists",
    ]

    bakeoff_rows: list[dict[str, Any]] = []
    for model_name in models:
        for arch in architectures:
            calls_before = len(tracker.calls)
            app = build_exp5_graph(
                arch, model_name=model_name, provider=provider, tracker=tracker, rate_limiter=rate_limiter
            )
            t0 = time.perf_counter()
            res = app.invoke(
                {
                    "categories": categories,
                    "setup_name": arch,
                    "model_name": model_name,
                    "plan": [],
                    "nodes": [],
                    "domain_batches": [],
                    "critic_gaps": "",
                    "refinement_done": False,
                    "final_bundle": {},
                },
                config={"recursion_limit": 20},
            )
            wall_latency = round(time.perf_counter() - t0, 3)
            bundle = res["final_bundle"]
            nodes = bundle.get("nodes", [])
            pred_texts = [
                f"{n.get('category', '')} - {n.get('title', '')}: {n.get('mechanism_summary', '')}"
                for n in nodes
            ]
            score = match_predictions_to_reference(pred_texts, ref_texts, ref_ids)

            label_counts = {"documented": 0, "plausible": 0, "speculative": 0}
            for n in nodes:
                lbl = n.get("evidence_label", "plausible")
                label_counts[lbl] = label_counts.get(lbl, 0) + 1

            arch_calls = tracker.calls[calls_before:]
            total_tokens = sum(c.total_tokens for c in arch_calls)
            total_cost = round(sum(c.estimated_cost_usd for c in arch_calls), 6)
            total_latency = wall_latency

            if arch in ("generator_critic", "domain_specialists"):
                mmd_path = output_dir / f"exp5_{model_name}_{arch}_tree.mmd"
                mmd_path.write_text(_tree_to_mermaid(bundle), encoding="utf-8")

            bakeoff_rows.append(
                {
                    "model": model_name,
                    "architecture": arch,
                    "node_count": len(nodes),
                    "rand_coverage": score["coverage"],
                    "matched_vector_count": len(score["matched_ref_ids"]),
                    "matched_vector_ids": score["matched_ref_ids"],
                    "evidence_labels": label_counts,
                    "total_tokens": total_tokens,
                    "estimated_cost_usd": total_cost,
                    "total_latency_s": total_latency,
                    "tree_bundle": bundle,
                }
            )

    out_path = output_dir / "exp5_results.json"
    out_path.write_text(json.dumps({"experiment": "exp5_attack_trees_bakeoff", "runs": bakeoff_rows}, indent=2), encoding="utf-8")
    return {"runs": bakeoff_rows, "results_json": str(out_path)}
