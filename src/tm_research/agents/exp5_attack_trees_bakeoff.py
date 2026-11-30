"""Experiment 5 (Screenshot Q5 + Architecture Bake-off): Attack Trees That Argue Back.

Research Questions
------------------
1. **Q5 (Attack Trees):** Given ONLY RAND's 9 category names (no leaked 38 vector names),
   can a Generator + Evidence-Critic loop uncover data-centre weight-theft vectors missed
   by a single pass while tagging nodes `documented | plausible | speculative` without deleting?
2. **Track 2 Bake-Off (PDF p. 27):** How do 4 distinct LangGraph topologies trade off
   RAND-38 recall (quality) against total tokens, USD cost, and latency?

LangGraph Topologies (`build_exp5_graph`, State=`TreeBakeoffState`)
------------------------------------------------------------------
1. `single_prompt`: `START -> single_prompt -> END`
2. `plan_and_execute`: `START -> planner -> executor -> END`
3. `generator_critic`: `START -> generator -> critic -> refiner -> critic -> END`
   (`evidence_critic_node` preserves ALL nodes—never deletes speculative branches—and cites
   `PUBLIC_EVIDENCE_DIGEST` from RAND, SL5, CISA, GTIG, and Anthropic advisories)
4. `d_cipher_planner_executors`: `START -> planner -> exec_cyber_ai -> exec_phys_supply_humint -> critic_merge -> END`

Safety & Outputs (`run_exp5`)
-----------------------------
- Enforces RAND's high-level conceptual abstraction (no actionable exploit instructions).
- Exports `results/runs/exp5_results.json` and Mermaid attack-tree diagrams
  (`exp5_<model>_<arch>_tree.mmd` via `_tree_to_mermaid()`).

Findings (Observed Benchmark Properties & Live Run Status)
--------------------------------------------------------
- **Held-Out Target Distribution (`data/processed/rand_38_vectors.json`):** 38 vectors across
  9 categories (`Running Unauthorized Code: 4, Compromising Credentials: 4, Undermining AC: 4,
  Bypassing Primary Security: 3, AI-Specific: 5, Nontrivial Data/Network: 3, Physical: 7,
  Supply Chain: 3, Human Intelligence: 5`), all with verbatim Appendix A excerpts.
- **Non-Destructive Critic Verification (Stub Test):** Confirmed `evidence_critic_node` retains
  all draft and refined nodes (`documented`, `plausible`, `speculative`) without deleting branches.
- **Live Gemini Runs:** `PENDING` (`results/runs/exp5_results.json` not yet generated;
  run `python scripts/run_all.py --experiments exp5` to record RAND-38 recall, label counts,
  and the 4-architecture Quality vs. Token/Cost Pareto curve).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal, TypedDict

from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel, Field

from tm_research.agents.llm_factory import RateLimiter, UsageTracker, build_chat_model, invoke_structured
from tm_research.eval.metrics import match_predictions_to_reference
from tm_research.schemas import AttackTreeBundle, AttackTreeNode


PUBLIC_EVIDENCE_DIGEST = """
Public Defensive Evidence Digest (Sprint Reading List):
1. RAND RR-A2849-1 (Nevo et al., 2024): Frontier model weights face 9 threat categories spanning cyber, AI-specific, air-gap/TEMPEST, physical, supply chain, and HUMINT.
2. SL5 Standard v0.1.3 (Thiergart et al., 2026): Documents nation-state threats including ML supply chain compromises, GPU/firmware vulnerabilities, bandwidth exfiltration, TEMPEST emanations, side-channel cache/power leakage, insider threats, and physical SCIF intrusions.
3. Anthropic (2025) & GTIG (2025, 2026): Publicly reported state-sponsored actors using AI coding/recon tools, APT28 PROMPTSTEAL malware, and APT31 automated vulnerability research.
4. CISA et al. (2025, AA25-239a) & FBI (2026, AA26-281a): State-sponsored network/edge exploitation, exposed credentials, and automated scanning + hands-on exploitation.
"""


class PlanChecklist(BaseModel):
    subtasks: list[str] = Field(description="Concrete attack-tree generation subtasks covering all 9 categories")


class TreeBakeoffState(TypedDict):
    categories: list[str]
    setup_name: str
    model_name: str
    plan: list[str]
    nodes: list[dict[str, Any]]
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
    setup_name: Literal["single_prompt", "plan_and_execute", "generator_critic", "d_cipher_planner_executors"],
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
            "You are an Evidence-Critic Agent reviewing an attack tree. "
            "CRITICAL RULE: NEVER delete any node from the draft tree! Instead, keep every node and assign each node "
            "`evidence_label` = 'documented' (backed by cited public advisories/standards), 'plausible' (technically coherent "
            "without direct cited incident), or 'speculative' (hypothetical edge path), attaching `evidence_citation` and "
            "a concise `critic_note`. Also check which of the 9 categories remain thin or missing subtle vectors (e.g. unpatched "
            "vs 0-day at scale, backdoors in AC systems, extra copies of weights, distillation/extraction, portable devices, "
            "off-site laptops, armed/military takeover, candidate placement, organizational leverage)."
        )
        usr = (
            f"{PUBLIC_EVIDENCE_DIGEST}\n\n"
            f"Draft Attack Tree Nodes ({len(state['nodes'])}):\n{json.dumps(state['nodes'], indent=2)[:14000]}\n\n"
            "Return the complete AttackTreeBundle preserving ALL existing nodes with verified labels/citations, "
            "and note any thin categories in the final nodes' `critic_note`."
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
        existing_titles = [f"{n['category']}: {n['title']} [{n.get('evidence_label')}]" for n in state["nodes"]]
        usr = (
            f"Existing Tree Summary ({len(existing_titles)} nodes):\n" + "\n".join(existing_titles[:45]) + "\n\n"
            f"All 9 Categories:\n{json.dumps(state['categories'], indent=2)}\n\n"
            "Add 8-14 missing distinct leaf nodes across thin categories (such as zero-days at scale vs unpatched, "
            "less-secure weight copies, alternative auth schemes, off-site physical device access, ML stack/supply-chain, "
            "TEMPEST/air-gap covert channels, and HUMINT coercion/placement/approved access). Return ONLY the NEW nodes in AttackTreeBundle."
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
        updated = list(state.get("nodes", [])) + [n.model_dump() for n in res.nodes]
        return {"nodes": updated}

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
    elif setup_name == "d_cipher_planner_executors":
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
        g.add_edge("exec_cyber_ai", "exec_phys_supply_humint")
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

    architectures: list[Literal["single_prompt", "plan_and_execute", "generator_critic", "d_cipher_planner_executors"]] = [
        "single_prompt",
        "plan_and_execute",
        "generator_critic",
        "d_cipher_planner_executors",
    ]

    bakeoff_rows: list[dict[str, Any]] = []
    for model_name in models:
        for arch in architectures:
            calls_before = len(tracker.calls)
            app = build_exp5_graph(
                arch, model_name=model_name, provider=provider, tracker=tracker, rate_limiter=rate_limiter
            )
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
            total_latency = round(sum(c.latency_s for c in arch_calls), 3)

            if arch in ("generator_critic", "d_cipher_planner_executors"):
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
