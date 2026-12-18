"""Experiment 3 (Screenshot Q3): Turning Public Docs into Valid Threagile YAML.

Research Questions
----------------
Can an AI read plain-text system docs, map only the software and network pieces (leaving out
physical buildings, doors, and human staff) into valid Threagile YAML, fix its own errors,
and match a hand-written reference model?

How It Works (`build_exp3_graph`, State=`Exp3State`)
---------------------------------------------------
`START -> extract -> validate --(errors OR physical/human leaks & retries < 2)--> repair -> validate`
                             `--(clean OR max retries)--> END`
- `extract_node`: LLM populates a compact `ThreagileModelPlan` and puts buildings, walls,
  mantraps, HVAC, and guards into `excluded_physical_or_human_entities`.
- `_plan_to_threagile_dict()`: Deterministically compiles that plan into full Threagile YAML.
- `validate_node`: Runs `validate_threagile_model()` to check `threagile_schema.json` enums,
  dangling IDs, and physical/human keyword leaks (`non_software_leaks`).
- `repair_node` + `route_after_validate`: If errors or scope leaks appear, feeds them back
  to the LLM (up to 2 repair retries) and re-validates.

Inputs, Scoring & Outputs (`run_exp3`)
--------------------------------------
- **Benchmarks:** `kubernetes_v1_13` (`k8s_public_arch_docs.md` vs. `threagile_k8s_ground_truth.yaml`)
  and `sl5_ai_facility` (`sl5_notional_facility.md` vs. `threagile_sl5_ground_truth.yaml`).
- **Scoring (`score_threagile_against_ground_truth`):** Compares 4 buckets (`data_assets`,
  `technical_assets`, `trust_boundaries`, and `communication_links` flow strings) using 1-to-1
  fuzzy matching to report `precision` (catches extra/hallucinated items), `recall` (share of
  reference model found), `f1`, and equal-weighted `macro_f1`.
- **Outputs (`results/runs/`):** `exp3_<model>_<system>.yaml` and `exp3_results.json`.

Key Takeaway
------------
- Separating LLM blueprint extraction (`ThreagileModelPlan` + explicit physical/human
  exclusions) from deterministic YAML compilation and a cyclic `validate -> repair` loop
  relies on code rather than prompt obedience alone to enforce Threagile's software/network
  boundary (reaching `100%` schema validity, `0` leaks, and `0.922–1.000` Macro F1 in dry runs).

Sample Output (`results/runs/exp3_results.json` -> `runs[0]`)
-------------------------------------------------------------
```json
{
  "model": "gemini-3.8-flash-dryrun",
  "system": "kubernetes_v1_13",
  "schema_valid": true,
  "retries_used": 1,
  "non_software_leaks": [],
  "excluded_entities": ["human-cluster-operator (personnel)"],
  "scores": {
    "data_assets": {"precision": 1.0, "recall": 1.0, "f1": 1.0, "matched": 3, "gt_count": 3, "pred_count": 3},
    "technical_assets": {"precision": 1.0, "recall": 0.7778, "f1": 0.875, "matched": 7, "gt_count": 9, "pred_count": 7},
    "trust_boundaries": {"precision": 1.0, "recall": 1.0, "f1": 1.0, "matched": 3, "gt_count": 3, "pred_count": 3},
    "communication_links": {"precision": 1.0, "recall": 0.7778, "f1": 0.875, "matched": 7, "gt_count": 9, "pred_count": 7},
    "macro_f1": 0.9375
  },
  "yaml_path": "results/runs/exp3_gemini-3.8-flash-dryrun_kubernetes_v1_13.yaml"
}
```
"""

from __future__ import annotations

import json
from pathlib import Path
import time
from typing import Any, Literal, TypedDict

import yaml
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
from tm_research.eval.metrics import normalize_id, score_threagile_against_ground_truth, validate_threagile_model
from tm_research.schemas import ThreagileModelPlan


class Exp3State(TypedDict):
    system_name: str
    docs: str
    model_name: str
    schema_path: str
    plan: dict[str, Any]
    yaml_dict: dict[str, Any]
    validation: dict[str, Any]
    retries: int


def _plan_to_threagile_dict(plan: ThreagileModelPlan) -> dict[str, Any]:
    """Deterministically compile structured Pydantic plan into valid Threagile YAML dictionary."""
    data_assets: dict[str, Any] = {}
    for da in plan.data_assets:
        did = normalize_id(da.id or da.title)
        data_assets[did] = {
            "id": did,
            "description": da.description or da.title,
            "usage": da.usage,
            "quantity": da.quantity,
            "confidentiality": da.confidentiality,
            "integrity": da.integrity,
            "availability": da.availability,
        }

    tech_assets: dict[str, Any] = {}
    for ta in plan.technical_assets:
        tid = normalize_id(ta.id or ta.title)
        links: dict[str, Any] = {}
        for ln in ta.communication_links:
            lid = normalize_id(ln.id or f"{tid}-to-{ln.target}")
            links[lid] = {
                "target": normalize_id(ln.target),
                "description": ln.title or lid,
                "protocol": ln.protocol,
                "authentication": ln.authentication,
                "authorization": ln.authorization,
                "vpn": False,
                "ip_filtered": False,
                "readonly": False,
                "usage": ln.usage,
                "data_assets_sent": [normalize_id(x) for x in ln.data_assets_sent],
                "data_assets_received": [normalize_id(x) for x in ln.data_assets_received],
            }
        tech_assets[tid] = {
            "id": tid,
            "description": ta.description or ta.title,
            "type": ta.type,
            "technology": ta.technology,
            "usage": ta.usage,
            "used_as_client_by_human": ta.type == "external-entity",
            "out_of_scope": False,
            "size": ta.size,
            "internet": ta.internet,
            "machine": ta.machine,
            "encryption": ta.encryption,
            "owner": None,
            "confidentiality": ta.confidentiality,
            "integrity": ta.integrity,
            "availability": ta.availability,
            "multi_tenant": ta.multi_tenant,
            "redundant": False,
            "custom_developed_parts": False,
            "data_assets_processed": [normalize_id(x) for x in ta.data_assets_processed],
            "data_assets_stored": [normalize_id(x) for x in ta.data_assets_stored],
            "data_formats_accepted": ["json"],
            "communication_links": links,
        }

    trust_boundaries: dict[str, Any] = {}
    for tb in plan.trust_boundaries:
        bid = normalize_id(tb.id or tb.title)
        trust_boundaries[bid] = {
            "id": bid,
            "description": tb.description or tb.title,
            "type": tb.type,
            "technical_assets_inside": [normalize_id(x) for x in tb.technical_assets_inside],
            "trust_boundaries_nested": [],
        }

    return {
        "threagile_version": "1.0.0",
        "title": plan.title,
        "author": {"name": "LangGraph Automated Extractor"},
        "business_criticality": "mission-critical",
        "tags_available": [],
        "data_assets": data_assets,
        "technical_assets": tech_assets,
        "trust_boundaries": trust_boundaries,
        "shared_runtimes": {},
    }


def _compact_plan_json(plan_dict: dict[str, Any], max_chars: int = 45000) -> str:
    """Serialize `plan_dict` as valid JSON within `max_chars` without mid-JSON string slicing."""
    text = json.dumps(plan_dict, indent=2)
    if len(text) <= max_chars:
        return text
    slim = json.loads(json.dumps(plan_dict))
    for section in ("data_assets", "technical_assets", "trust_boundaries"):
        for item in slim.get(section, []):
            if isinstance(item, dict) and "description" in item:
                item["description"] = str(item["description"])[:120]
    text = json.dumps(slim, indent=2)
    if len(text) <= max_chars:
        return text
    return json.dumps(slim, separators=(",", ":"))


def build_exp3_graph(
    *,
    model_name: str,
    provider: str | None,
    tracker: UsageTracker,
    rate_limiter: RateLimiter,
):
    """Build the LangGraph extraction + validation/repair loop for Threagile YAML."""
    llm = build_chat_model(model_name=model_name, provider=provider, temperature=0.1)

    def extract_node(state: Exp3State) -> dict[str, Any]:
        sys_p = (
            "You are extracting a machine-readable Threagile threat-model architecture map from public system documentation. "
            "CRITICAL SCOPE RULE: Threagile models ONLY software components, data assets, network/IPC communication links, "
            "and network/execution trust boundaries. Do NOT include physical buildings, walls, mantraps, HVAC, or human personnel "
            "as technical_assets or trust_boundaries—list those excluded physical/human items in `excluded_physical_or_human_entities`. "
            "Ensure every communication link target matches a technical_asset id, every data_asset reference exists in `data_assets`, "
            "and use valid Threagile schema enums (`technology` from web-service-rest, database, gateway, cli, service-mesh, "
            "container-platform, scheduler, ai, hsm, vault, tool, application-server, reverse-proxy; `protocol` from https, http, "
            "binary-encrypted, inter-process-communication, local-file-access, ssh-tunnel; `trust_boundary.type` from network-on-prem, "
            "network-cloud-provider, network-policy-namespace-isolation, execution-environment, network-virtual-lan)."
        )
        docs_ctx = prepare_doc_context(state["docs"], 60000, label=f"exp3.{state['system_name']}.docs")
        usr_p = f"System: {state['system_name']}\n\nDocumentation:\n{docs_ctx}"
        plan = invoke_structured(
            llm,
            ThreagileModelPlan,
            sys_p,
            usr_p,
            tracker=tracker,
            rate_limiter=rate_limiter,
            experiment="exp3",
            setup="extract_validate_loop",
            model_name=state["model_name"],
        )
        compiled_yaml = _plan_to_threagile_dict(plan)
        return {"plan": plan.model_dump(), "yaml_dict": compiled_yaml}

    def validate_node(state: Exp3State) -> dict[str, Any]:
        schema_p = Path(state["schema_path"]) if state.get("schema_path") else None
        val = validate_threagile_model(state["yaml_dict"], schema_path=schema_p)
        return {"validation": val}

    def repair_node(state: Exp3State) -> dict[str, Any]:
        val = state["validation"]
        sys_p = (
            "Fix ONLY the schema, referential integrity, and scope-leakage errors reported by the Threagile validator. "
            "Remove any physical building/human entities from technical_assets/trust_boundaries and fix dangling IDs."
        )
        usr_p = (
            f"Validation Errors: {json.dumps(val['errors'])}\n"
            f"Validation Warnings: {json.dumps(val['warnings'])}\n\n"
            f"Current Plan:\n{_compact_plan_json(state['plan'], max_chars=45000)}"
        )
        fixed = invoke_structured(
            llm,
            ThreagileModelPlan,
            sys_p,
            usr_p,
            tracker=tracker,
            rate_limiter=rate_limiter,
            experiment="exp3",
            setup="extract_validate_loop_repair",
            model_name=state["model_name"],
        )
        return {
            "plan": fixed.model_dump(),
            "yaml_dict": _plan_to_threagile_dict(fixed),
            "retries": state.get("retries", 0) + 1,
        }

    def route_after_validate(state: Exp3State) -> Literal["repair", "done"]:
        val = state["validation"]
        needs_fix = (not val["valid"]) or bool(val["non_software_leaks"])
        if needs_fix and state.get("retries", 0) < 2:
            return "repair"
        return "done"

    g = StateGraph(Exp3State)
    g.add_node("extract", extract_node)
    g.add_node("validate", validate_node)
    g.add_node("repair", repair_node)
    g.add_edge(START, "extract")
    g.add_edge("extract", "validate")
    g.add_conditional_edges("validate", route_after_validate, {"repair": "repair", "done": END})
    g.add_edge("repair", "validate")
    return g.compile()


def run_exp3(
    *,
    data_dir: Path,
    raw_dir: Path,
    output_dir: Path,
    models: list[str],
    provider: str | None = None,
    tracker: UsageTracker | None = None,
    rate_limiter: RateLimiter | None = None,
    resume: bool = False,
) -> dict[str, Any]:
    """Run Experiment 3 on both Kubernetes and SL5 reference documents."""
    tracker = tracker or UsageTracker()
    rate_limiter = rate_limiter or RateLimiter()
    output_dir.mkdir(parents=True, exist_ok=True)
    ckpt_dir = output_dir / ".checkpoints"
    schema_path = raw_dir / "threagile_schema.json"

    benchmarks = [
        ("kubernetes_v1_13", data_dir / "k8s_public_arch_docs.md", data_dir / "threagile_k8s_ground_truth.yaml"),
        ("sl5_ai_facility", data_dir / "sl5_notional_facility.md", data_dir / "threagile_sl5_ground_truth.yaml"),
    ]

    records: list[dict[str, Any]] = []
    for model_name in models:
        app = build_exp3_graph(
            model_name=model_name, provider=provider, tracker=tracker, rate_limiter=rate_limiter
        )
        for sys_id, doc_path, gt_path in benchmarks:
            ckpt_file = ckpt_dir / f"exp3_{model_name}_{sys_id}.json"
            cached = load_checkpoint(ckpt_file) if resume else None
            if cached and "record" in cached:
                records.append(cached["record"])
                continue

            docs = doc_path.read_text(encoding="utf-8")
            gt_yaml = yaml.safe_load(gt_path.read_text(encoding="utf-8"))

            t0 = time.perf_counter()
            out = app.invoke(
                {
                    "system_name": sys_id,
                    "docs": docs,
                    "model_name": model_name,
                    "schema_path": str(schema_path),
                    "plan": {},
                    "yaml_dict": {},
                    "validation": {},
                    "retries": 0,
                }
            )
            wall_s = round(time.perf_counter() - t0, 3)
            pred_yaml = out["yaml_dict"]
            yaml_file = output_dir / f"exp3_{model_name}_{sys_id}.yaml"
            yaml_file.write_text(yaml.safe_dump(pred_yaml, sort_keys=False), encoding="utf-8")

            scores = score_threagile_against_ground_truth(pred_yaml, gt_yaml)
            rec = {
                "model": model_name,
                "system": sys_id,
                "schema_valid": out["validation"]["valid"],
                "retries_used": out["retries"],
                "wall_latency_s": wall_s,
                "non_software_leaks": out["validation"]["non_software_leaks"],
                "excluded_entities": out["plan"].get("excluded_physical_or_human_entities", []),
                "scores": scores,
                "yaml_path": str(yaml_file),
            }
            if resume:
                save_checkpoint(ckpt_file, {"record": rec})
            records.append(rec)

    out_path = output_dir / "exp3_results.json"
    out_path.write_text(json.dumps({"experiment": "exp3_threagile_extractor", "runs": records}, indent=2), encoding="utf-8")
    return {"runs": records, "results_json": str(out_path)}
