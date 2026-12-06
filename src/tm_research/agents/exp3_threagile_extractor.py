"""Experiment 3 (Screenshot Q3): Public Docs -> Schema-Validated Threagile YAML Extraction.

Research Question
-----------------
Can an agent extract assets, trust boundaries, and data flows from public docs into
Threagile YAML (modeling software/networks only, excluding buildings and people), and
what share of a hand-written reference model does it get right?

LangGraph Cyclic Workflow (`build_exp3_graph`, State=`Exp3State`)
----------------------------------------------------------------
`START -> extract -> validate --(errors OR non-software leaks & retries < 2)--> repair -> validate`
                             `--(valid & clean, or max retries)--> END`

Key Helpers & Evaluation (`run_exp3`)
-------------------------------------
- `_plan_to_threagile_dict(plan)`: Compiles `ThreagileModelPlan` into canonical Threagile YAML.
- `validate_threagile_model()`: Checks `data/raw/threagile_schema.json` enums, dangling
  asset/link IDs, and physical/human entity leakage (buildings, mantraps, guards, personnel).
- **Benchmarks:** Evaluates both `kubernetes_v1_13` (`threagile_k8s_ground_truth.yaml`)
  and `sl5_ai_facility` (`threagile_sl5_ground_truth.yaml`).
- **Outputs:** `results/runs/exp3_<model>_<system>.yaml` and `results/runs/exp3_results.json`
  with Precision/Recall/F1 across Data Assets, Technical Assets, Trust Boundaries, and Flows.

Findings (Observed Ground Truth & Live Run Status)
------------------------------------------------
- **Ground Truth Schema Validation (`test_tm_pipeline.py`):** Both reference YAMLs pass
  `threagile_schema.json` validation with 0 errors and 0 physical/human leaks:
  - `threagile_k8s_ground_truth.yaml`: 3 data assets, 9 technical assets, 3 boundaries, 9 links.
  - `threagile_sl5_ground_truth.yaml`: 4 data assets, 7 technical assets, 3 boundaries, 6 links.
- **Cyclic Repair Verification (Stub Test):** Confirmed `validate_node` detects physical/human
  leakage (e.g., `security-guard`), routes to `repair_node`, and clears leaks on retry 1.
- **Live Gemini Runs:** `PENDING` (`results/runs/exp3_results.json` not yet generated;
  run `python scripts/run_all.py --experiments exp3` to record extracted YAML validity,
  repair retries used, non-software leak rate, and Asset/Boundary/Flow F1).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal, TypedDict

import yaml
from tm_research.agents.graph_compat import END, START, StateGraph

from tm_research.agents.llm_factory import RateLimiter, UsageTracker, build_chat_model, invoke_structured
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
            "encryption": "none",
            "owner": None,
            "confidentiality": "confidential",
            "integrity": "critical",
            "availability": "critical",
            "multi_tenant": False,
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
        usr_p = f"System: {state['system_name']}\n\nDocumentation:\n{state['docs'][:60000]}"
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
            f"Current Plan:\n{json.dumps(state['plan'], indent=2)[:40000]}"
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
) -> dict[str, Any]:
    """Run Experiment 3 on both Kubernetes and SL5 reference documents."""
    tracker = tracker or UsageTracker()
    rate_limiter = rate_limiter or RateLimiter()
    output_dir.mkdir(parents=True, exist_ok=True)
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
            docs = doc_path.read_text(encoding="utf-8")
            gt_yaml = yaml.safe_load(gt_path.read_text(encoding="utf-8"))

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
            pred_yaml = out["yaml_dict"]
            yaml_file = output_dir / f"exp3_{model_name}_{sys_id}.yaml"
            yaml_file.write_text(yaml.safe_dump(pred_yaml, sort_keys=False), encoding="utf-8")

            scores = score_threagile_against_ground_truth(pred_yaml, gt_yaml)
            records.append(
                {
                    "model": model_name,
                    "system": sys_id,
                    "schema_valid": out["validation"]["valid"],
                    "retries_used": out["retries"],
                    "non_software_leaks": out["validation"]["non_software_leaks"],
                    "excluded_entities": out["plan"].get("excluded_physical_or_human_entities", []),
                    "scores": scores,
                    "yaml_path": str(yaml_file),
                }
            )

    out_path = output_dir / "exp3_results.json"
    out_path.write_text(json.dumps({"experiment": "exp3_threagile_extractor", "runs": records}, indent=2), encoding="utf-8")
    return {"runs": records, "results_json": str(out_path)}
