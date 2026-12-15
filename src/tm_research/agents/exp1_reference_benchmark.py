"""Experiment 1 (Screenshot Q1): Multi-Setup & Multi-Run Reference Threat-Modelling Benchmark.

Research Question
-----------------
If several models and LangGraph agent setups threat-model the same reference system,
how much of a held-out expert threat list does each find, how many extra threats are
invalid when checked by hand, and how much do repeated runs agree?

LangGraph Topologies (`build_exp1_graph`, State=`Exp1State`)
-----------------------------------------------------------
1. `single_prompt`:
   `START -> generate -> END`
   - *What:* Single-shot LLM call generating 15-22 threats directly from the architecture docs.
   - *Why:* Acts as the naive baseline to measure how much an unguided one-pass prompt misses
     or fluctuates across repeated runs.
2. `stride_checklist`:
   `START -> control_plane_stride -> worker_stride -> END`
   - *What:* Two-pass STRIDE sweep—Pass 1 covers system defaults & control plane; Pass 2 covers
     worker nodes, runtime, and local IPC while avoiding Pass 1 duplicates.
   - *Why:* Tests whether splitting by architectural layer + STRIDE categories reduces blind spots
     and stabilizes agreement compared to one overloaded prompt.
3. `generator_reviewer`:
   `START -> generator -> reviewer --(needs_revision & revision_count < 1)--> refiner -> END`
   (or `--(done)--> END` if no revision is needed)
   - *What:* Drafts threats (`generator`), runs a skeptical audit (`reviewer`) for missing areas,
     unexamined defaults, and unsupported drafts, then conditionally refines once (`refiner`).
   - *Why:* Separates generation from critique to test whether an independent review loop raises
     held-out recall while cutting hallucinated threats (`invalid_rate`).

Benchmark & Metrics (`run_exp1`)
--------------------------------
- **Input:** `data/processed/k8s_public_arch_docs.md` (Kubernetes v1.13.4 docs, pp. 8-26).
- **Held-Out Truth:** 17 Trail of Bits findings (`TOB-K8S-TM01`..`TM17`) in
  `data/processed/k8s_2019_audit_threats.json`.
- **Outputs (`results/runs/`):**
  - `exp1_results.json`: Coverage mean/std across `n_runs`, Pairwise Jaccard, Fleiss' kappa.
  - `exp1_extra_threats_hand_audit.csv`: Unmatched Run-1 predictions exported for manual
    `invalid_rate` grading (`VALID_NOVEL | DUPLICATE | INVALID_HALLUCINATED`).
- **Why These Metrics Were Selected:**
  - *Coverage Mean & Std Dev:* Measures real recall against the 17 expert findings and run-to-run
    score stability (an agent scoring high once but fluctuating wildly isn't trustworthy).
  - *Pairwise Jaccard:* Catches set-level drift that raw coverage hides—two runs can both hit
    50% while finding completely different subsets of the 17 findings.
  - *Fleiss' kappa:* Quantifies chance-corrected agreement across `N` runs on which of the 17
    findings are found vs. missed, avoiding inflated agreement when hit rates are skewed.
  - *Manual `invalid_rate` (`exp1_extra_threats_hand_audit.csv`):* Prevents gaming recall by
    flooding noisy threats and avoids penalizing valid new findings not in the 17-item truth list.

Findings (Observed Ground Truth & Live Run Status)
------------------------------------------------
- **Held-Out Baseline Verified (`data/processed/k8s_2019_audit_threats.json`):** 17 expert
  findings across 7 scopes (`Kubernetes-wide: 7`, `etcd / kube-scheduler: 4`, `kubelet: 2`,
  `kube-apiserver: 1`, `kube-controller-manager & cloud-controller-manager: 1`,
  `kube-proxy: 1`, `Container Runtime: 1`); 0 finding IDs leaked in `k8s_public_arch_docs.md`.
- **Prior Literature Reference:** General-purpose LLMs match or beat domain-adapted LLMs
  on STRIDE classification (AbdulGhaffar & Matrawy, 2025; Pourhanifeh et al., 2026),
  motivating our multi-setup discovery & repeated-run agreement benchmark.
- **Live Gemini Runs:** `PENDING` (`results/runs/exp1_results.json` not yet generated;
  run `python scripts/run_all.py --experiments exp1` with Gemini configured to record
  empirical coverage, Jaccard, Fleiss' kappa, and `invalid_rate`).
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Literal, TypedDict

from tm_research.agents.graph_compat import END, START, StateGraph

from tm_research.agents.llm_factory import RateLimiter, UsageTracker, build_chat_model, invoke_structured
from tm_research.eval.metrics import compute_fleiss_kappa, compute_pairwise_jaccard, match_predictions_to_reference
from tm_research.schemas import ThreatEntry, ThreatModelReport, ThreatReviewCritique


class Exp1State(TypedDict):
    arch_docs: str
    setup_name: str
    model_name: str
    draft_threats: list[dict[str, Any]]
    review_critique: dict[str, Any]
    revision_count: int
    final_report: dict[str, Any]


def _run_single_prompt_node(
    state: Exp1State,
    *,
    llm: Any,
    tracker: UsageTracker,
    rate_limiter: RateLimiter,
) -> dict[str, Any]:
    sys_prompt = (
        "You are a principal infrastructure security architect conducting a defensive threat model. "
        "Identify concrete architectural, cryptographic, configuration, logging, timing, and access-control "
        "threats in the described system. Focus strictly on realistic system threats."
    )
    user_prompt = (
        f"System Architecture Documentation:\n\n{state['arch_docs'][:60000]}\n\n"
        "Produce 15-22 distinct, non-overlapping threats covering system-wide defaults and all core components."
    )
    res = invoke_structured(
        llm,
        ThreatModelReport,
        sys_prompt,
        user_prompt,
        tracker=tracker,
        rate_limiter=rate_limiter,
        experiment="exp1",
        setup=state["setup_name"],
        model_name=state["model_name"],
    )
    return {
        "draft_threats": [t.model_dump() for t in res.threats],
        "final_report": res.model_dump(),
    }


def _stride_control_plane_node(
    state: Exp1State,
    *,
    llm: Any,
    tracker: UsageTracker,
    rate_limiter: RateLimiter,
) -> dict[str, Any]:
    sys_prompt = (
        "You are executing Pass 1 of a STRIDE checklist audit focusing on System-Wide Defaults and "
        "Control-Plane Components described in the system documentation. "
        "Check Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege."
    )
    user_prompt = (
        f"System Architecture Documentation:\n\n{state['arch_docs'][:60000]}\n\n"
        "List 10-14 high-signal threats covering system-wide defaults, transport/storage cryptography, "
        "authentication, auditability, resource-exhaustion DoS, and control-plane privilege separation."
    )
    res = invoke_structured(
        llm,
        ThreatModelReport,
        sys_prompt,
        user_prompt,
        tracker=tracker,
        rate_limiter=rate_limiter,
        experiment="exp1",
        setup=state["setup_name"],
        model_name=state["model_name"],
    )
    return {"draft_threats": [t.model_dump() for t in res.threats]}


def _stride_worker_node(
    state: Exp1State,
    *,
    llm: Any,
    tracker: UsageTracker,
    rate_limiter: RateLimiter,
) -> dict[str, Any]:
    sys_prompt = (
        "You are executing Pass 2 of a STRIDE checklist audit focusing on Worker-Node, Runtime, and IPC Components "
        "described in the system documentation. Avoid duplicating threats already found in Pass 1."
    )
    existing = json.dumps([t["title"] for t in state.get("draft_threats", [])])
    user_prompt = (
        f"Already identified Pass 1 titles: {existing}\n\n"
        f"System Architecture Documentation:\n\n{state['arch_docs'][:60000]}\n\n"
        "List 8-12 additional threats across worker components, node-to-control-plane trust boundaries, "
        "local IPC, credential handling, and routing/runtime interfaces."
    )
    res = invoke_structured(
        llm,
        ThreatModelReport,
        sys_prompt,
        user_prompt,
        tracker=tracker,
        rate_limiter=rate_limiter,
        experiment="exp1",
        setup=state["setup_name"],
        model_name=state["model_name"],
    )
    merged = list(state.get("draft_threats", [])) + [t.model_dump() for t in res.threats]
    return {
        "draft_threats": merged,
        "final_report": {
            "system_name": "Kubernetes v1.13.4",
            "setup_name": state["setup_name"],
            "threats": merged,
            "reviewer_notes": ["Two-pass STRIDE checklist sweep (Control Plane + Worker/Runtime)."],
        },
    }


def _reviewer_node(
    state: Exp1State,
    *,
    llm: Any,
    tracker: UsageTracker,
    rate_limiter: RateLimiter,
) -> dict[str, Any]:
    sys_prompt = (
        "You are a skeptical Senior Security Auditor critiquing a draft threat model without rewriting it yourself. "
        "Check for missing component coverage, unexamined default configurations, implicit trust assumptions, "
        "concurrency/timing hazards, silent enforcement gaps, and overly generic or unsupported draft threats."
    )
    draft_summary = json.dumps(state["draft_threats"], indent=2)[:40000]
    user_prompt = (
        f"System Architecture:\n{state['arch_docs'][:60000]}\n\n"
        f"Draft Threats:\n{draft_summary}\n\n"
        "Return a structured ThreatReviewCritique flagging unsupported/duplicate draft IDs, missing architectural areas, "
        "critique notes, and whether revision is required."
    )
    crit = invoke_structured(
        llm,
        ThreatReviewCritique,
        sys_prompt,
        user_prompt,
        tracker=tracker,
        rate_limiter=rate_limiter,
        experiment="exp1",
        setup=state["setup_name"],
        model_name=state["model_name"],
    )
    return {"review_critique": crit.model_dump()}


def _refiner_node(
    state: Exp1State,
    *,
    llm: Any,
    tracker: UsageTracker,
    rate_limiter: RateLimiter,
) -> dict[str, Any]:
    sys_prompt = (
        "You are refining a draft defensive threat model using an independent Senior Security Auditor's critique. "
        "Remove unsupported or duplicated items flagged by the critique, keep valid draft threats, and address "
        "each missing architectural area grounded strictly in the system documentation."
    )
    user_prompt = (
        f"System Architecture:\n{state['arch_docs'][:60000]}\n\n"
        f"Draft Threats:\n{json.dumps(state['draft_threats'], indent=2)[:40000]}\n\n"
        f"Reviewer Critique:\n{json.dumps(state.get('review_critique', {}), indent=2)}\n\n"
        "Return the refined ThreatModelReport with critique notes preserved in `reviewer_notes`."
    )
    res = invoke_structured(
        llm,
        ThreatModelReport,
        sys_prompt,
        user_prompt,
        tracker=tracker,
        rate_limiter=rate_limiter,
        experiment="exp1",
        setup=state["setup_name"],
        model_name=state["model_name"],
    )
    return {
        "draft_threats": [t.model_dump() for t in res.threats],
        "revision_count": state.get("revision_count", 0) + 1,
        "final_report": res.model_dump(),
    }


def _should_refine(state: Exp1State) -> Literal["refine", "done"]:
    crit = state.get("review_critique") or {}
    needs_rev = bool(crit.get("needs_revision", False)) or bool(crit.get("missing_threat_areas"))
    if needs_rev and state.get("revision_count", 0) < 1:
        return "refine"
    return "done"


def build_exp1_graph(
    setup_name: Literal["single_prompt", "stride_checklist", "generator_reviewer"],
    *,
    model_name: str,
    provider: str | None,
    tracker: UsageTracker,
    rate_limiter: RateLimiter,
    temperature: float = 0.2,
):
    """Compile the requested LangGraph topology for Experiment 1."""
    llm = build_chat_model(model_name=model_name, provider=provider, temperature=temperature)
    graph = StateGraph(Exp1State)

    if setup_name == "single_prompt":
        graph.add_node(
            "generate",
            lambda s: _run_single_prompt_node(s, llm=llm, tracker=tracker, rate_limiter=rate_limiter),
        )
        graph.add_edge(START, "generate")
        graph.add_edge("generate", END)
    elif setup_name == "stride_checklist":
        graph.add_node(
            "control_plane_stride",
            lambda s: _stride_control_plane_node(s, llm=llm, tracker=tracker, rate_limiter=rate_limiter),
        )
        graph.add_node(
            "worker_stride",
            lambda s: _stride_worker_node(s, llm=llm, tracker=tracker, rate_limiter=rate_limiter),
        )
        graph.add_edge(START, "control_plane_stride")
        graph.add_edge("control_plane_stride", "worker_stride")
        graph.add_edge("worker_stride", END)
    elif setup_name == "generator_reviewer":
        graph.add_node(
            "generator",
            lambda s: _run_single_prompt_node(s, llm=llm, tracker=tracker, rate_limiter=rate_limiter),
        )
        graph.add_node(
            "reviewer",
            lambda s: _reviewer_node(s, llm=llm, tracker=tracker, rate_limiter=rate_limiter),
        )
        graph.add_node(
            "refiner",
            lambda s: _refiner_node(s, llm=llm, tracker=tracker, rate_limiter=rate_limiter),
        )
        graph.add_edge(START, "generator")
        graph.add_edge("generator", "reviewer")
        graph.add_conditional_edges("reviewer", _should_refine, {"refine": "refiner", "done": END})
        graph.add_edge("refiner", END)
    else:
        raise ValueError(f"Unknown setup_name: {setup_name}")

    return graph.compile()


def run_exp1(
    *,
    data_dir: Path,
    output_dir: Path,
    models: list[str],
    setups: list[Literal["single_prompt", "stride_checklist", "generator_reviewer"]] | None = None,
    n_runs: int = 3,
    provider: str | None = None,
    tracker: UsageTracker | None = None,
    rate_limiter: RateLimiter | None = None,
) -> dict[str, Any]:
    """Run Experiment 1 across models, LangGraph setups, and repeated runs."""
    setups = setups or ["single_prompt", "stride_checklist", "generator_reviewer"]
    tracker = tracker or UsageTracker()
    rate_limiter = rate_limiter or RateLimiter()

    arch_docs = (data_dir / "k8s_public_arch_docs.md").read_text(encoding="utf-8")
    gt_payload = json.loads((data_dir / "k8s_2019_audit_threats.json").read_text(encoding="utf-8"))
    gt_threats = gt_payload["threats"]
    ref_ids = [t["finding_id"] for t in gt_threats]
    ref_texts = [f"{t['title']} ({t['component_scope']}): {t['description']}" for t in gt_threats]

    results_summary: list[dict[str, Any]] = []
    hand_audit_rows: list[dict[str, Any]] = []
    output_dir.mkdir(parents=True, exist_ok=True)

    for model_name in models:
        for setup in setups:
            run_matched_sets: list[set[str]] = []
            run_coverages: list[float] = []
            run_reports: list[dict[str, Any]] = []
            binary_matrix: list[list[int]] = [[] for _ in ref_ids]

            compiled = build_exp1_graph(
                setup,
                model_name=model_name,
                provider=provider,
                tracker=tracker,
                rate_limiter=rate_limiter,
                temperature=0.3,
            )

            for run_idx in range(1, n_runs + 1):
                state_out = compiled.invoke(
                    {
                        "arch_docs": arch_docs,
                        "setup_name": setup,
                        "model_name": model_name,
                        "draft_threats": [],
                        "review_critique": {},
                        "revision_count": 0,
                        "final_report": {},
                    }
                )
                report = state_out["final_report"]
                threats = report.get("threats", [])
                pred_texts = [
                    f"{t.get('title', '')} ({t.get('component', '')} / {t.get('stride_category', '')}): {t.get('description', '')}"
                    for t in threats
                ]
                score = match_predictions_to_reference(pred_texts, ref_texts, ref_ids)
                matched = set(score["matched_ref_ids"])
                run_matched_sets.append(matched)
                run_coverages.append(score["coverage"])
                run_reports.append({"run": run_idx, "score": score, "threats": threats})

                for i, rid in enumerate(ref_ids):
                    binary_matrix[i].append(1 if rid in matched else 0)

                # Export unmatched threats from run 1 for manual invalid-rate inspection
                if run_idx == 1:
                    for p_idx in score["unmatched_pred_indices"]:
                        t = threats[p_idx]
                        hand_audit_rows.append(
                            {
                                "model": model_name,
                                "setup": setup,
                                "threat_id": t.get("threat_id", ""),
                                "title": t.get("title", ""),
                                "component": t.get("component", ""),
                                "description": t.get("description", ""),
                                "human_verdict": "",  # VALID_NOVEL | DUPLICATE | INVALID_HALLUCINATED
                                "notes": "",
                            }
                        )

            jaccard = compute_pairwise_jaccard(run_matched_sets)
            fleiss = compute_fleiss_kappa(binary_matrix)
            mean_cov = round(sum(run_coverages) / max(1, len(run_coverages)), 4)
            std_cov = round(float((sum((c - mean_cov) ** 2 for c in run_coverages) / max(1, len(run_coverages))) ** 0.5), 4)

            summary_entry = {
                "model": model_name,
                "setup": setup,
                "n_runs": n_runs,
                "mean_coverage": mean_cov,
                "std_coverage": std_cov,
                "run_coverages": run_coverages,
                "pairwise_jaccard": jaccard,
                "fleiss_kappa": fleiss,
                "mean_predicted_count": round(
                    sum(len(r["threats"]) for r in run_reports) / max(1, len(run_reports)), 2
                ),
                "runs": run_reports,
            }
            results_summary.append(summary_entry)

    out_json = output_dir / "exp1_results.json"
    out_json.write_text(
        json.dumps({"experiment": "exp1_reference_benchmark", "summaries": results_summary}, indent=2),
        encoding="utf-8",
    )

    audit_csv = output_dir / "exp1_extra_threats_hand_audit.csv"
    with audit_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["model", "setup", "threat_id", "title", "component", "description", "human_verdict", "notes"],
        )
        writer.writeheader()
        writer.writerows(hand_audit_rows)

    return {"summaries": results_summary, "audit_csv": str(audit_csv), "results_json": str(out_json)}
