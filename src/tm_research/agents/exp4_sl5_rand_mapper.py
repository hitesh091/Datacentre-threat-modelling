"""Experiment 4 (Screenshot Q4): Cross-Referencing SL5 Defenses Against RAND Attack Vectors.

Research Questions
----------------
Can an AI play the role of a security auditor to cross-reference a "defense checklist"
(60 SL5 controls + 6 ICD 705 facility rules) against an "attack checklist" (RAND's 38
model-weight attack vectors), show its work row by row, spot missing defenses, and reveal
where the AI makes mapping mistakes?

How It Works (`build_exp4_graph`, State=`Exp4State`)
---------------------------------------------------
`START -> map_family --(current_idx < 12)--> map_family -> audit_icd_and_gaps -> END`
- `map_family_node`: Loops across the 12 SL5 control families (`AC`..`SI`, 60 controls) instead
  of overloading one prompt, linking controls to `V01`..`V38` with `coverage_strength`
  (`direct | partial | indirect`), `rationale`, and `confidence`.
- `audit_icd_and_gaps_node`: Maps the 6 ICD 705 facility rules, treats only `direct` hits as
  fully covered (so weak links cannot hide gaps), and sorts remaining vectors into
  `deliberate_short_lead_time_exclusion`, `partial_residual_gap`, or `uncovered_gap`.

Inputs, Scoring & Outputs (`run_exp4`)
--------------------------------------
- **Inputs:** `sl5_60_controls.json`, `sl5_icd705_requirements.json`, `rand_38_vectors.json`.
- **Scoring & Catching LLM Mistakes:**
  - *Coverage & Gap Tallies:* Scores `vectors_with_direct_coverage` (`/38`), `vectors_with_any_coverage`
    (`/38`), `vectors_completely_uncovered`, and `total_mapping_links`, while dropping hallucinated
    IDs outside `V01`..`V38` (`invalid_vector_links_dropped`).
  - *Human Error-Rate Audit (`sample_mappings_for_human_audit`):* Exports a 30-row stratified
    sample with blank `human_verdict` columns (`CORRECT | FALSE_POSITIVE | OVERSTATED | WRONG_VECTOR`).
- **Outputs (`results/runs/`):**
  - `exp4_<model>_mapping_matrix.csv` (full row-by-row table; `total_mapping_links` = row count)
  - `exp4_<model>_random_audit_sample.csv` (30-row expert audit sample)
  - `exp4_results.json` (direct vs. any coverage tallies and categorized `gap_report`)

Key Takeaway
------------
- Splitting 66 controls across 12 families, grading coverage (`direct | partial | indirect`),
  and drawing a 30-row stratified audit sheet turns a noisy LLM mapping into a verifiable
  compliance matrix—showing in dry runs that SL5 v0.1 + ICD 705 covers long-lead defenses
  (`27/38` direct) while leaving runtime exclusions and AI API gaps (`V19, V20`) clearly isolated.

Sample Output (`results/runs/exp4_results.json` -> `runs[0]`)
-------------------------------------------------------------
```json
{
  "model": "gemini-3.8-flash-dryrun",
  "total_controls_mapped": 66,
  "total_mapping_links": 114,
  "invalid_vector_links_dropped": 0,
  "invalid_vector_links": [],
  "vectors_with_direct_coverage": 27,
  "vectors_with_any_coverage": 31,
  "vectors_without_direct_coverage": 11,
  "vectors_lacking_direct_ids": ["V02", "V03", "V04", "V05", "V10", "V19", "V20", "V26", "V29", "V30", "V37"],
  "vectors_completely_uncovered": 7,
  "vectors_completely_uncovered_ids": ["V03", "V04", "V05", "V19", "V20", "V29", "V30"],
  "gap_report": {
    "uncovered_vectors": [
      {"vector_id": "V02", "gap_classification": "deliberate_short_lead_time_exclusion", "explanation": "..."}
    ]
  },
  "matrix_csv": "results/runs/exp4_gemini-3.8-flash-dryrun_mapping_matrix.csv",
  "audit_sample_csv": "results/runs/exp4_gemini-3.8-flash-dryrun_random_audit_sample.csv"
}
```
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
import time
from typing import Any, Literal, TypedDict

from tm_research.agents.graph_compat import END, START, StateGraph

from tm_research.agents.llm_factory import (
    RateLimiter,
    UsageTracker,
    build_chat_model,
    invoke_structured,
    load_checkpoint,
    prepare_doc_context,
    save_checkpoint,
)
from tm_research.eval.metrics import sample_mappings_for_human_audit
from tm_research.schemas import ControlMappingBatchResult, GapAuditResult


class Exp4State(TypedDict):
    controls_by_family: dict[str, list[dict[str, Any]]]
    family_order: list[str]
    current_idx: int
    icd705_reqs: list[dict[str, Any]]
    rand_vectors: list[dict[str, Any]]
    model_name: str
    raw_mappings: list[dict[str, Any]]
    audited_mappings: list[dict[str, Any]]
    gap_report: dict[str, Any]


def build_exp4_graph(
    *,
    model_name: str,
    provider: str | None,
    tracker: UsageTracker,
    rate_limiter: RateLimiter,
):
    """Build the LangGraph family-batched SL5-to-RAND mapping & gap analysis workflow."""
    llm = build_chat_model(model_name=model_name, provider=provider, temperature=0.1)

    def _format_rand_catalog(vectors: list[dict[str, Any]]) -> str:
        return "\n".join(
            f"{v['vector_id']} | {v['category']} | {v['name']} (OC5={v['oc_scores']['OC5']})"
            for v in vectors
        )

    def map_family_node(state: Exp4State) -> dict[str, Any]:
        idx = state["current_idx"]
        fam = state["family_order"][idx]
        controls = state["controls_by_family"][fam]
        rand_text = _format_rand_catalog(state["rand_vectors"])

        sys_p = (
            "You are a frontier AI security architect mapping SL5 Standard controls (NIST SP 800-53/161 + ICD 705) "
            "to RAND's 38 attack vectors against model weights. Be conservative and precise: only link a control "
            "to vectors it genuinely mitigates or substantially constrains. Provide an auditable rationale citing "
            "the specific SL5 mechanism."
        )
        # Chunk large families (e.g., SC=15, SR=11) into <=6 controls so outputs don't hit token limits
        batch_mappings: list[dict[str, Any]] = []
        chunk_size = 6
        for start in range(0, len(controls), chunk_size):
            chunk = controls[start : start + chunk_size]
            controls_payload = [
                {
                    "control_id": c["control_id"],
                    "title": c["title"],
                    "nist_text": prepare_doc_context(c["nist_control_text"], 3000, label=f"exp4.{c['control_id']}.nist"),
                    "sl5_guidance": prepare_doc_context(c["sl5_supplemental_guidance"], 3000, label=f"exp4.{c['control_id']}.sl5"),
                    "parameters": prepare_doc_context(c["parameter_values"], 1500, label=f"exp4.{c['control_id']}.params"),
                }
                for c in chunk
            ]
            usr_p = (
                f"Control Family: {fam}\n\n"
                f"Controls in Family:\n{json.dumps(controls_payload, indent=2)}\n\n"
                f"RAND 38 Attack Vectors:\n{rand_text}\n\n"
                "Map EVERY control in this family to its addressed RAND vector IDs (V01..V38) with coverage_strength "
                "(direct | partial | indirect), rationale, and confidence [0,1]. Leave addressed_vectors empty only if purely governance."
            )
            out = invoke_structured(
                llm,
                ControlMappingBatchResult,
                sys_p,
                usr_p,
                tracker=tracker,
                rate_limiter=rate_limiter,
                experiment="exp4",
                setup=f"map_family_{fam}",
                model_name=state["model_name"],
            )
            batch_mappings.extend(m.model_dump() for m in out.mappings)
        updated = list(state.get("raw_mappings", [])) + batch_mappings
        return {"raw_mappings": updated, "current_idx": idx + 1}

    def route_next_family(state: Exp4State) -> Literal["map_next", "audit_icd_and_gaps"]:
        if state["current_idx"] < len(state["family_order"]):
            return "map_next"
        return "audit_icd_and_gaps"

    def audit_icd_and_gaps_node(state: Exp4State) -> dict[str, Any]:
        # Map ICD 705 facility requirements alongside the 60 controls, then analyze uncovered vectors
        rand_text = _format_rand_catalog(state["rand_vectors"])
        icd_sys = (
            "Map the SL5 Section 2 ICD 705 physical facility requirements (which have no direct NIST 800-53 mapping) "
            "to the physical and TEMPEST/eavesdropping RAND attack vectors (V01..V38)."
        )
        icd_usr = (
            f"ICD 705 Requirements:\n{json.dumps(state['icd705_reqs'], indent=2)}\n\n"
            f"RAND Vectors:\n{rand_text}"
        )
        icd_out = invoke_structured(
            llm,
            ControlMappingBatchResult,
            icd_sys,
            icd_usr,
            tracker=tracker,
            rate_limiter=rate_limiter,
            experiment="exp4",
            setup="map_icd705",
            model_name=state["model_name"],
        )
        all_mappings = list(state["raw_mappings"]) + [m.model_dump() for m in icd_out.mappings]

        # Compute coverage tally per RAND vector
        vector_hits: dict[str, list[dict[str, str]]] = {v["vector_id"]: [] for v in state["rand_vectors"]}
        for cm in all_mappings:
            for link in cm.get("addressed_vectors", []):
                vid = link.get("vector_id", "")
                if vid in vector_hits:
                    vector_hits[vid].append(
                        {
                            "control_id": cm["control_id"],
                            "strength": link["coverage_strength"],
                        }
                    )

        uncovered = [
            v
            for v in state["rand_vectors"]
            if not any(h["strength"] == "direct" for h in vector_hits[v["vector_id"]])
        ]
        gap_sys = (
            "You are auditing the Gap List of RAND attack vectors that received zero 'direct' coverage from "
            "SL5 Standard v0.1 (60 controls + ICD 705). Note that SL5 v0.1 explicitly focuses on long-lead-time "
            "interventions (facilities, hardware, supply chain, personnel vetting), so short-lead-time runtime/patching "
            "measures may be deliberate v0.1 scope exclusions, whereas AI-specific extraction/distillation or zero-day gaps "
            "represent residual gaps."
        )
        gap_usr = (
            f"Vectors lacking direct SL5 v0.1 control coverage (plus any partial hits):\n"
            f"{json.dumps([{'vector_id': v['vector_id'], 'category': v['category'], 'name': v['name'], 'partial_hits': vector_hits[v['vector_id']]} for v in uncovered], indent=2)}\n\n"
            "Classify each vector accurately and explain why."
        )
        gap_res = invoke_structured(
            llm,
            GapAuditResult,
            gap_sys,
            gap_usr,
            tracker=tracker,
            rate_limiter=rate_limiter,
            experiment="exp4",
            setup="gap_audit",
            model_name=state["model_name"],
        )
        return {"audited_mappings": all_mappings, "gap_report": gap_res.model_dump()}

    g = StateGraph(Exp4State)
    g.add_node("map_family", map_family_node)
    g.add_node("audit_icd_and_gaps", audit_icd_and_gaps_node)
    g.add_edge(START, "map_family")
    g.add_conditional_edges(
        "map_family", route_next_family, {"map_next": "map_family", "audit_icd_and_gaps": "audit_icd_and_gaps"}
    )
    g.add_edge("audit_icd_and_gaps", END)
    return g.compile()


def run_exp4(
    *,
    data_dir: Path,
    output_dir: Path,
    models: list[str],
    provider: str | None = None,
    tracker: UsageTracker | None = None,
    rate_limiter: RateLimiter | None = None,
    resume: bool = False,
) -> dict[str, Any]:
    """Run Experiment 4 mapping SL5 60 controls + ICD 705 onto RAND's 38 attack vectors."""
    tracker = tracker or UsageTracker()
    rate_limiter = rate_limiter or RateLimiter()
    output_dir.mkdir(parents=True, exist_ok=True)
    ckpt_dir = output_dir / ".checkpoints"

    sl5_data = json.loads((data_dir / "sl5_60_controls.json").read_text(encoding="utf-8"))
    icd_data = json.loads((data_dir / "sl5_icd705_requirements.json").read_text(encoding="utf-8"))
    rand_data = json.loads((data_dir / "rand_38_vectors.json").read_text(encoding="utf-8"))

    by_family: dict[str, list[dict[str, Any]]] = {}
    for ctrl in sl5_data["controls"]:
        by_family.setdefault(ctrl["family"], []).append(ctrl)
    family_order = list(by_family.keys())

    summaries: list[dict[str, Any]] = []
    for model_name in models:
        ckpt_file = ckpt_dir / f"exp4_{model_name}.json"
        cached = load_checkpoint(ckpt_file) if resume else None
        if cached and "res" in cached:
            res = cached["res"]
            wall_s = float(cached.get("wall_latency_s", 0.0))
        else:
            t0 = time.perf_counter()
            app = build_exp4_graph(
                model_name=model_name, provider=provider, tracker=tracker, rate_limiter=rate_limiter
            )
            res = app.invoke(
                {
                    "controls_by_family": by_family,
                    "family_order": family_order,
                    "current_idx": 0,
                    "icd705_reqs": icd_data["requirements"],
                    "rand_vectors": rand_data["vectors"],
                    "model_name": model_name,
                    "raw_mappings": [],
                    "audited_mappings": [],
                    "gap_report": {},
                },
                config={"recursion_limit": 40},
            )
            wall_s = round(time.perf_counter() - t0, 3)
            if resume:
                save_checkpoint(ckpt_file, {"res": res, "wall_latency_s": wall_s})

        valid_vector_ids = {v["vector_id"] for v in rand_data["vectors"]}
        flat_rows: list[dict[str, Any]] = []
        invalid_vector_links: list[dict[str, Any]] = []
        covered_direct: set[str] = set()
        covered_any: set[str] = set()
        for cm in res["audited_mappings"]:
            for link in cm.get("addressed_vectors", []):
                vid = link["vector_id"]
                if vid not in valid_vector_ids:
                    invalid_vector_links.append(
                        {"control_id": cm["control_id"], "invalid_vector_id": vid, "rationale": link.get("rationale", "")}
                    )
                    continue
                covered_any.add(vid)
                if link["coverage_strength"] == "direct":
                    covered_direct.add(vid)
                flat_rows.append(
                    {
                        "model": model_name,
                        "control_id": cm["control_id"],
                        "control_title": cm["control_title"],
                        "family": cm["family"],
                        "vector_id": vid,
                        "coverage_strength": link["coverage_strength"],
                        "confidence": link["confidence"],
                        "rationale": link["rationale"],
                    }
                )

        # Save full expert-auditable matrix CSV
        matrix_csv = output_dir / f"exp4_{model_name}_mapping_matrix.csv"
        with matrix_csv.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=[
                    "model",
                    "control_id",
                    "control_title",
                    "family",
                    "vector_id",
                    "coverage_strength",
                    "confidence",
                    "rationale",
                ],
            )
            writer.writeheader()
            writer.writerows(flat_rows)

        # Save stratified 30-row human audit sample
        audit_sample = sample_mappings_for_human_audit(flat_rows, sample_size=30, seed=42)
        sample_csv = output_dir / f"exp4_{model_name}_random_audit_sample.csv"
        with sample_csv.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(
                f,
                fieldnames=[
                    "model",
                    "control_id",
                    "control_title",
                    "family",
                    "vector_id",
                    "coverage_strength",
                    "confidence",
                    "rationale",
                    "human_verdict",
                    "human_reviewer_notes",
                ],
            )
            writer.writeheader()
            writer.writerows(audit_sample)

        all_vector_ids = [v["vector_id"] for v in rand_data["vectors"]]
        summaries.append(
            {
                "model": model_name,
                "wall_latency_s": wall_s,
                "total_controls_mapped": len(res["audited_mappings"]),
                "total_mapping_links": len(flat_rows),
                "invalid_vector_links_dropped": len(invalid_vector_links),
                "invalid_vector_links": invalid_vector_links,
                "vectors_with_direct_coverage": len(covered_direct),
                "vectors_with_any_coverage": len(covered_any),
                "vectors_without_direct_coverage": len(all_vector_ids) - len(covered_direct),
                "vectors_lacking_direct_ids": [v for v in all_vector_ids if v not in covered_direct],
                "vectors_completely_uncovered": len(all_vector_ids) - len(covered_any),
                "vectors_completely_uncovered_ids": [v for v in all_vector_ids if v not in covered_any],
                "gap_report": res["gap_report"],
                "matrix_csv": str(matrix_csv),
                "audit_sample_csv": str(sample_csv),
            }
        )

    out_path = output_dir / "exp4_results.json"
    out_path.write_text(json.dumps({"experiment": "exp4_sl5_rand_mapper", "runs": summaries}, indent=2), encoding="utf-8")
    return {"runs": summaries, "results_json": str(out_path)}
