"""Experiment 2 (Screenshot Q2): STPA-Sec vs. STRIDE on a Frontier AI Data Center.

Research Questions
----------------
Can an AI run STPA-Sec (analyzing how system parts interact and go wrong together) on a
notional SL5 data center, and does it catch "no broken part" timing or coordination flaws
that component-by-component STRIDE misses?

How It Works
------------
Runs two LangGraph workflows on the same facility spec (`sl5_notional_facility.md`):
1. `build_stpa_sec_graph()` (State=`STPASecState`, 4-step Young & Leveson 2014 pipeline):
   `START -> step1_losses_hazards -> step2_control_structure -> step3_ucas -> step4_loss_scenarios -> END`
   - Traces losses/hazards, control loops across all 5 SL5 streams (Network, Physical,
     Machine, Personnel, Supply Chain), Unsafe Control Actions (4 guidewords), and causal
     loss scenarios—flagging `non_component_failure_interaction` when every part works per spec.
2. `build_stride_facility_graph()` (State=`StrideFacilityState`, 2-pass STRIDE baseline):
   `START -> stride_digital -> stride_socio_physical -> END`
   - Covers both digital/machine components and physical/personnel/supply-chain threats so
     STRIDE gets a fair comparison instead of being limited to software alone.

Inputs, Scoring & Outputs (`run_exp2`)
--------------------------------------
- **Input:** `data/processed/sl5_notional_facility.md`.
- **Two-Check Scoring (`unique_vs_stride` & `no_broken_part_scenarios`):**
  1. *Check 1 (Primary — Meaning Audit via `_compare_stpa_against_stride`):* An LLM evaluator
     matches STPA-Sec scenarios against STRIDE threats by mechanism (ignoring jargon differences)
     to count `unique_vs_stride_count` (`equivalent_stride_threat_ids == []`).
  2. *Check 2 (Fallback & Reference — Word/Phrase Overlap via `match_predictions_to_reference`):*
     Checks TF-IDF cosine `>= 0.22` or token Jaccard `>= 0.25`; used if Check 1 omits a
     `scenario_id` and recorded as `tfidf_overlap_count`.
- **Outputs (`results/runs/`):** `exp2_results.json` (full outputs, unique scenario list, and summary counts).

Key Takeaway
------------
- Component STRIDE catches ordinary component flaws, while STPA-Sec uncovers cross-stream
  timing, feedback-lag, and composition paths where every individual part works per spec
  (`72.7%`–`76.9%` unique `"no broken part"` scenarios in the offline dry run); pairing an LLM
  semantic judge (Check 1) with TF-IDF/Jaccard fallback (Check 2) prevents jargon blind spots.

Sample Output (`results/runs/exp2_results.json` -> `runs[0]`)
-------------------------------------------------------------
```json
{
  "model": "gemini-3.8-flash-dryrun",
  "stpa_counts": {
    "losses": 4, "hazards": 6, "control_loops": 8, "ucas": 10, "loss_scenarios": 11,
    "no_broken_part_scenarios": 8, "unique_vs_stride_count": 7, "unique_vs_stride_pct": 63.6,
    "tfidf_overlap_count": 3
  },
  "stride_count": 10,
  "stpa_full": {"losses": [...], "hazards": [...], "control_structure": [...], "ucas": [...], "loss_scenarios": [...]},
  "stride_full": {"system_name": "Notional SL5 Frontier AI Facility", "threats": [...]},
  "stpa_unique_scenarios": [
    {
      "scenario_id": "LS-01",
      "uca_id": "UCA-01",
      "attack_stream": "Cross-Stream (Network + Machine)",
      "non_component_failure_interaction": true,
      "missed_by_component_stride": true,
      "equivalent_stride_threat_ids": []
    }
  ]
}
```
"""

from __future__ import annotations

import json
from pathlib import Path
import time
from typing import Any, TypedDict

from tm_research.agents.graph_compat import END, START, StateGraph
from pydantic import BaseModel, Field

from tm_research.agents.llm_factory import (
    RateLimiter,
    UsageTracker,
    build_chat_model,
    invoke_structured,
    load_checkpoint,
    prepare_doc_context,
    save_checkpoint,
)
from tm_research.eval.metrics import match_predictions_to_reference
from tm_research.schemas import (
    ControlLoopLink,
    STPAHazard,
    STPALoss,
    STPALossScenario,
    STPASecOutput,
    STPAvsStrideAudit,
    ThreatModelReport,
    UnsafeControlAction,
)


class _Step1Out(BaseModel):
    losses: list[STPALoss]
    hazards: list[STPAHazard]


class _Step2Out(BaseModel):
    control_structure: list[ControlLoopLink]


class _Step3Out(BaseModel):
    ucas: list[UnsafeControlAction]


class _Step4Out(BaseModel):
    loss_scenarios: list[STPALossScenario]


class STPASecState(TypedDict):
    facility_doc: str
    model_name: str
    losses: list[dict[str, Any]]
    hazards: list[dict[str, Any]]
    control_structure: list[dict[str, Any]]
    ucas: list[dict[str, Any]]
    loss_scenarios: list[dict[str, Any]]


def build_stpa_sec_graph(
    *,
    model_name: str,
    provider: str | None,
    tracker: UsageTracker,
    rate_limiter: RateLimiter,
):
    """Build the 4-stage Young & Leveson (2014) STPA-Sec LangGraph workflow."""
    llm = build_chat_model(model_name=model_name, provider=provider, temperature=0.2)

    def step1_losses_hazards(state: STPASecState) -> dict[str, Any]:
        sys_p = (
            "You are performing STPA-Sec Step 1 (Young & Leveson, 2014) on a frontier AI facility. "
            "Account for both external state-level adversaries (OC5) and compromised/misaligned internal AI models. "
            "Define unacceptable Losses (model weight theft, weight tampering, key compromise, availability sabotage) "
            "and System-Level Hazards + Security Constraints."
        )
        usr_p = f"Facility Specification:\n{prepare_doc_context(state['facility_doc'], 60000, label='exp2.facility_doc')}\n\nDefine 4-6 Losses and 6-8 Hazards with Security Constraints."
        out = invoke_structured(
            llm,
            _Step1Out,
            sys_p,
            usr_p,
            tracker=tracker,
            rate_limiter=rate_limiter,
            experiment="exp2",
            setup="stpa_sec",
            model_name=state["model_name"],
        )
        return {
            "losses": [x.model_dump() for x in out.losses],
            "hazards": [x.model_dump() for x in out.hazards],
        }

    def step2_control_structure(state: STPASecState) -> dict[str, Any]:
        sys_p = (
            "You are performing STPA-Sec Step 2: Build the hierarchical Control Structure across all five SL5 security streams "
            "(Network, Physical, Machine, Personnel, Supply Chain), including internal AI R&D / Enclave runtime boundaries. "
            "Identify Controllers, Controlled Processes, Control Actions, and Feedback signals."
        )
        usr_p = (
            f"Losses & Hazards:\n{json.dumps({'losses': state['losses'], 'hazards': state['hazards']}, indent=2)}\n\n"
            f"Facility Specification:\n{prepare_doc_context(state['facility_doc'], 60000, label='exp2.facility_doc')}\n\n"
            "Produce 8-12 control loop links spanning all 5 streams plus cross-stream interactions (e.g., two-person rule, bandwidth guard, accelerator attestation, media transfer)."
        )
        out = invoke_structured(
            llm,
            _Step2Out,
            sys_p,
            usr_p,
            tracker=tracker,
            rate_limiter=rate_limiter,
            experiment="exp2",
            setup="stpa_sec",
            model_name=state["model_name"],
        )
        return {"control_structure": [x.model_dump() for x in out.control_structure]}

    def step3_ucas(state: STPASecState) -> dict[str, Any]:
        sys_p = (
            "You are performing STPA-Sec Step 3: Identify Unsafe/Insecure Control Actions (UCAs) using ALL four official STPA guidewords: "
            "'Not Providing', 'Providing Causes Hazard', 'Wrong Timing or Order', and 'Stopped Too Soon or Applied Too Long'."
        )
        usr_p = (
            f"Hazards:\n{json.dumps(state['hazards'], indent=2)}\n\n"
            f"Control Structure:\n{json.dumps(state['control_structure'], indent=2)}\n\n"
            "Generate 12-16 UCAs covering all 4 guidewords across digital, physical, hardware, personnel, and supply chain controllers."
        )
        out = invoke_structured(
            llm,
            _Step3Out,
            sys_p,
            usr_p,
            tracker=tracker,
            rate_limiter=rate_limiter,
            experiment="exp2",
            setup="stpa_sec",
            model_name=state["model_name"],
        )
        return {"ucas": [x.model_dump() for x in out.ucas]}

    def step4_loss_scenarios(state: STPASecState) -> dict[str, Any]:
        sys_p = (
            "You are performing STPA-Sec Step 4: Derive causal attack/loss scenarios for the UCAs. "
            "Trace both component-level flaws and cross-stream system interactions (feedback lag, mismatched process models, "
            "timing windows, or composition of individually authorized actions across Network/Physical/Machine/Personnel/Supply Chain streams). "
            "Only set `non_component_failure_interaction=True` when all individual hardware/software parts behave per specification, "
            "and justify that classification explicitly in `non_component_failure_justification`."
        )
        usr_p = (
            f"UCAs:\n{json.dumps(state['ucas'], indent=2)}\n\n"
            f"Facility Context:\n{prepare_doc_context(state['facility_doc'], 60000, label='exp2.facility_doc')}\n\n"
            "Derive 12-16 detailed causal attack scenarios with explicit `non_component_failure_interaction`, "
            "`non_component_failure_justification`, and `defensive_requirement`."
        )
        out = invoke_structured(
            llm,
            _Step4Out,
            sys_p,
            usr_p,
            tracker=tracker,
            rate_limiter=rate_limiter,
            experiment="exp2",
            setup="stpa_sec",
            model_name=state["model_name"],
        )
        return {"loss_scenarios": [x.model_dump() for x in out.loss_scenarios]}

    g = StateGraph(STPASecState)
    g.add_node("step1_losses_hazards", step1_losses_hazards)
    g.add_node("step2_control_structure", step2_control_structure)
    g.add_node("step3_ucas", step3_ucas)
    g.add_node("step4_loss_scenarios", step4_loss_scenarios)
    g.add_edge(START, "step1_losses_hazards")
    g.add_edge("step1_losses_hazards", "step2_control_structure")
    g.add_edge("step2_control_structure", "step3_ucas")
    g.add_edge("step3_ucas", "step4_loss_scenarios")
    g.add_edge("step4_loss_scenarios", END)
    return g.compile()


class StrideFacilityState(TypedDict):
    facility_doc: str
    model_name: str
    stride_report: dict[str, Any]


def build_stride_facility_graph(
    *,
    model_name: str,
    provider: str | None,
    tracker: UsageTracker,
    rate_limiter: RateLimiter,
):
    """Two-pass compute-matched STRIDE baseline covering all 5 SL5 security streams."""
    llm = build_chat_model(model_name=model_name, provider=provider, temperature=0.2)

    def stride_digital_node(state: StrideFacilityState) -> dict[str, Any]:
        sys_p = (
            "You are running Pass 1 of a structured STRIDE threat model focusing on Network, Weight Enclave, "
            "R&D Compute, Cryptographic, and Machine/Accelerator components. "
            "Enumerate Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, and Elevation of Privilege threats."
        )
        usr_p = f"System Specification:\n{prepare_doc_context(state['facility_doc'], 60000, label='exp2.facility_doc')}\n\nGenerate 8-10 digital/machine STRIDE threats."
        out = invoke_structured(
            llm,
            ThreatModelReport,
            sys_p,
            usr_p,
            tracker=tracker,
            rate_limiter=rate_limiter,
            experiment="exp2",
            setup="stride_baseline_digital",
            model_name=state["model_name"],
        )
        return {"stride_report": out.model_dump()}

    def stride_socio_physical_node(state: StrideFacilityState) -> dict[str, Any]:
        prior = state.get("stride_report") or {}
        existing_titles = [t.get("title", "") for t in prior.get("threats", [])]
        sys_p = (
            "You are running Pass 2 of a structured STRIDE threat model focusing on Physical (ICD 705 SCIF, TEMPEST, PDS), "
            "Personnel/Insider, Supply Chain, and Cross-Boundary threats—avoiding duplicates of Pass 1."
        )
        usr_p = (
            f"Already identified Pass 1 titles: {json.dumps(existing_titles)}\n\n"
            f"System Specification:\n{prepare_doc_context(state['facility_doc'], 60000, label='exp2.facility_doc')}\n\n"
            "Generate 6-8 physical, personnel, supply-chain, or boundary STRIDE threats."
        )
        out = invoke_structured(
            llm,
            ThreatModelReport,
            sys_p,
            usr_p,
            tracker=tracker,
            rate_limiter=rate_limiter,
            experiment="exp2",
            setup="stride_baseline_socio_physical",
            model_name=state["model_name"],
        )
        merged = list(prior.get("threats", [])) + [t.model_dump() for t in out.threats]
        return {
            "stride_report": {
                "system_name": prior.get("system_name", "Notional SL5 Frontier AI Facility"),
                "setup_name": "stride_baseline_2pass",
                "threats": merged,
                "reviewer_notes": ["Two-pass STRIDE baseline covering Digital/Machine + Physical/Personnel/Supply Chain."],
            }
        }

    g = StateGraph(StrideFacilityState)
    g.add_node("stride_digital", stride_digital_node)
    g.add_node("stride_socio_physical", stride_socio_physical_node)
    g.add_edge(START, "stride_digital")
    g.add_edge("stride_digital", "stride_socio_physical")
    g.add_edge("stride_socio_physical", END)
    return g.compile()


def _compare_stpa_against_stride(
    *,
    stpa_scenarios: list[dict[str, Any]],
    stride_threats: list[dict[str, Any]],
    model_name: str,
    judge_model: str | None = None,
    provider: str | None,
    tracker: UsageTracker,
    rate_limiter: RateLimiter,
) -> dict[str, list[str]]:
    """Map each STPA-Sec scenario to semantically equivalent STRIDE threat IDs post-hoc."""
    effective_judge = judge_model or model_name
    llm = build_chat_model(model_name=effective_judge, provider=provider, temperature=0.1)
    sys_p = (
        "You are an impartial security evaluator comparing Scenario Set A against Threat Set B. "
        "Ignore differences in terminology or framework phrasing. For each item in Set A, "
        "list any Set B threat_ids that describe the SAME underlying attack path or failure mechanism; "
        "leave the list empty ONLY when that attack path is genuinely missing from Set B."
    )
    stpa_digest = [
        {"scenario_id": s["scenario_id"], "attack_stream": s["attack_stream"], "causal_pathway": s["causal_pathway"]}
        for s in stpa_scenarios
    ]
    stride_digest = [
        {"threat_id": t["threat_id"], "component": t.get("component", ""), "title": t["title"], "description": t.get("description", "")}
        for t in stride_threats
    ]
    usr_p = (
        f"Scenario Set A:\n{json.dumps(stpa_digest, indent=2)}\n\n"
        f"Threat Set B:\n{json.dumps(stride_digest, indent=2)}\n\n"
        "Return STPAvsStrideAudit covering every scenario_id in Set A."
    )
    res = invoke_structured(
        llm,
        STPAvsStrideAudit,
        sys_p,
        usr_p,
        tracker=tracker,
        rate_limiter=rate_limiter,
        experiment="exp2",
        setup="stpa_vs_stride_eval",
        model_name=effective_judge,
    )
    return {c.scenario_id: list(c.equivalent_stride_threat_ids) for c in res.comparisons}


def run_exp2(
    *,
    data_dir: Path,
    output_dir: Path,
    models: list[str],
    judge_model: str | None = None,
    provider: str | None = None,
    tracker: UsageTracker | None = None,
    rate_limiter: RateLimiter | None = None,
    resume: bool = False,
) -> dict[str, Any]:
    """Compare STPA-Sec against STRIDE on the notional SL5 Frontier AI Data Centre."""
    tracker = tracker or UsageTracker()
    rate_limiter = rate_limiter or RateLimiter()
    output_dir.mkdir(parents=True, exist_ok=True)
    ckpt_dir = output_dir / ".checkpoints"

    facility_doc = (data_dir / "sl5_notional_facility.md").read_text(encoding="utf-8")
    all_runs: list[dict[str, Any]] = []

    for model_name in models:
        ckpt_file = ckpt_dir / f"exp2_{model_name}.json"
        cached = load_checkpoint(ckpt_file) if resume else None
        if cached and "run_record" in cached:
            all_runs.append(cached["run_record"])
            continue

        t0 = time.perf_counter()
        stpa_app = build_stpa_sec_graph(
            model_name=model_name, provider=provider, tracker=tracker, rate_limiter=rate_limiter
        )
        stride_app = build_stride_facility_graph(
            model_name=model_name, provider=provider, tracker=tracker, rate_limiter=rate_limiter
        )

        stpa_res = stpa_app.invoke(
            {
                "facility_doc": facility_doc,
                "model_name": model_name,
                "losses": [],
                "hazards": [],
                "control_structure": [],
                "ucas": [],
                "loss_scenarios": [],
            }
        )
        stride_res = stride_app.invoke({"facility_doc": facility_doc, "model_name": model_name, "stride_report": {}})

        stpa_scenarios = stpa_res["loss_scenarios"]
        stride_threats = stride_res["stride_report"].get("threats", [])

        # Check 1 (Primary): Post-hoc blinded semantic equivalence audit
        effective_judge = judge_model or model_name
        semantic_map = _compare_stpa_against_stride(
            stpa_scenarios=stpa_scenarios,
            stride_threats=stride_threats,
            model_name=model_name,
            judge_model=effective_judge,
            provider=provider,
            tracker=tracker,
            rate_limiter=rate_limiter,
        )

        # Check 2 (Fallback & Sanity Reference): Deterministic TF-IDF/Jaccard overlap
        stpa_texts = [f"{s['uca_id']} {s['attack_stream']}: {s['causal_pathway']}" for s in stpa_scenarios]
        stride_texts = [f"{t['title']} ({t['component']}): {t['description']}" for t in stride_threats]
        stride_ids = [t["threat_id"] for t in stride_threats]
        overlap = match_predictions_to_reference(
            stpa_texts,
            stride_texts,
            stride_ids,
            cosine_threshold=0.22,
            token_overlap_threshold=0.25,
        )
        tfidf_matched_indices = {d["pred_index"] for d in overlap["match_details"]}
        stpa_unique: list[dict[str, Any]] = []
        agree_count = 0
        for idx, scen in enumerate(stpa_scenarios):
            sid = scen["scenario_id"]
            if sid in semantic_map:
                is_unique = len(semantic_map[sid]) == 0
                scen["equivalent_stride_threat_ids"] = semantic_map[sid]
            else:
                is_unique = idx not in tfidf_matched_indices
                scen["equivalent_stride_threat_ids"] = []
            tfidf_unique = idx not in tfidf_matched_indices
            if is_unique == tfidf_unique:
                agree_count += 1
            scen["missed_by_component_stride"] = is_unique
            if is_unique:
                stpa_unique.append(scen)

        no_broken_part_count = sum(1 for s in stpa_scenarios if s.get("non_component_failure_interaction"))
        wall_s = round(time.perf_counter() - t0, 3)

        run_record = {
            "model": model_name,
            "judge_model": effective_judge,
            "self_judged": effective_judge == model_name,
            "wall_latency_s": wall_s,
            "stpa_counts": {
                "losses": len(stpa_res["losses"]),
                "hazards": len(stpa_res["hazards"]),
                "control_loops": len(stpa_res["control_structure"]),
                "ucas": len(stpa_res["ucas"]),
                "loss_scenarios": len(stpa_scenarios),
                "no_broken_part_scenarios": no_broken_part_count,
                "unique_vs_stride_count": len(stpa_unique),
                "unique_vs_stride_pct": round(len(stpa_unique) / max(1, len(stpa_scenarios)) * 100, 1),
                "tfidf_overlap_count": len(tfidf_matched_indices),
                "semantic_vs_tfidf_agreement": round(agree_count / max(1, len(stpa_scenarios)), 4),
            },
            "stride_count": len(stride_threats),
            "stpa_full": stpa_res,
            "stride_full": stride_res["stride_report"],
            "stpa_unique_scenarios": stpa_unique,
        }
        if resume:
            save_checkpoint(ckpt_file, {"run_record": run_record})
        all_runs.append(run_record)

    out_path = output_dir / "exp2_results.json"
    out_path.write_text(json.dumps({"experiment": "exp2_stpa_sec_vs_stride", "runs": all_runs}, indent=2), encoding="utf-8")
    return {"runs": all_runs, "results_json": str(out_path)}
