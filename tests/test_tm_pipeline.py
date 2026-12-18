"""End-to-end pytest verification suite for datasets, schemas, metrics, LangGraph graphs, and plots.

Overview
--------
Verifies the complete `SL5-ThreatBench` pipeline deterministically using zero network or
API credits (LangGraph nodes are exercised via `_SchemaAwareStubModel`). Passing these
tests verifies structural, schema, mathematical, and graph-wiring correctness—not live
Gemini benchmark accuracy (which requires running `scripts/run_all.py`).

Test Cases
----------
1. `test_processed_primary_datasets_integrity`: Verifies 38 RAND vectors (0 empty
   Appendix A excerpts), 60 SL5 controls (including `SR-13`), 17 Kubernetes audit findings
   (`TOB-K8S-TM01`..`TM17`), and zero finding leakage inside `k8s_public_arch_docs.md`.
2. `test_threagile_ground_truths_validate_against_official_schema`: Validates both
   Kubernetes and SL5 reference YAMLs against `threagile_schema.json` with zero leaks.
3. `test_metrics_agreement_and_matching`: Verifies TF-IDF/Jaccard matching, Pairwise
   Jaccard, Fleiss' kappa, and stratified audit sampling.
4. `test_langgraph_workflows_compile_and_run_with_stub`: Exercises all 5 compiled
   LangGraph workflows (`exp1`..`exp5`), including Exp 3's cyclic repair loop and
   Exp 5's non-destructive Critic preservation rule.
5. `test_plots_render_from_synthetic_run_files`: Renders all 5 PNG plots into `tmp_path`.

Usage
-----
    $env:PYTHONPATH="d:\\Hitesh2\\TM\\src"; pytest tests/test_tm_pipeline.py -v
"""

from __future__ import annotations

import json
from pathlib import Path
import threading
from typing import Any, List, Optional

from pydantic import PrivateAttr

import yaml
from langchain_core.callbacks import CallbackManagerForLLMRun
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from tm_research.agents.exp1_reference_benchmark import build_exp1_graph
from tm_research.agents.exp2_stpa_sec_vs_stride import build_stpa_sec_graph, build_stride_facility_graph
from tm_research.agents.exp3_threagile_extractor import build_exp3_graph
from tm_research.agents.exp4_sl5_rand_mapper import build_exp4_graph
from tm_research.agents.exp5_attack_trees_bakeoff import build_exp5_graph
from tm_research.agents.llm_factory import RateLimiter, UsageTracker, invoke_structured
from tm_research.schemas import ThreatModelReport
from tm_research.eval.metrics import (
    compute_fleiss_kappa,
    compute_pairwise_jaccard,
    match_predictions_to_reference,
    sample_mappings_for_human_audit,
    score_threagile_against_ground_truth,
    validate_threagile_model,
)

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data" / "processed"
RAW_DIR = ROOT / "data" / "raw"


class _SchemaAwareStubModel(BaseChatModel):
    """Test-only stub BaseChatModel returning minimal schema-valid JSON to verify LangGraph graph wiring."""

    responses: List[str]
    idx: int = 0

    @property
    def _llm_type(self) -> str:
        return "test-stub"

    def _generate(
        self,
        messages: List[BaseMessage],
        stop: Optional[List[str]] = None,
        run_manager: Optional[CallbackManagerForLLMRun] = None,
        **kwargs: Any,
    ) -> ChatResult:
        out = self.responses[min(self.idx, len(self.responses) - 1)]
        self.idx += 1
        return ChatResult(
            generations=[
                ChatGeneration(
                    message=AIMessage(
                        content=out,
                        usage_metadata={"input_tokens": 100, "output_tokens": 50, "total_tokens": 150},
                    )
                )
            ]
        )


def test_processed_primary_datasets_integrity() -> None:
    rand = json.loads((DATA_DIR / "rand_38_vectors.json").read_text(encoding="utf-8"))
    assert rand["total_categories"] == 9
    assert rand["total_vectors"] == 38
    assert all(v["appendix_a_excerpt"] for v in rand["vectors"])

    sl5 = json.loads((DATA_DIR / "sl5_60_controls.json").read_text(encoding="utf-8"))
    assert sl5["total_controls"] == 60
    assert any(c["control_id"] == "SR-13" for c in sl5["controls"])

    k8s_gt = json.loads((DATA_DIR / "k8s_2019_audit_threats.json").read_text(encoding="utf-8"))
    assert k8s_gt["total_findings"] == 17
    assert k8s_gt["threats"][0]["finding_id"] == "TOB-K8S-TM01"
    assert k8s_gt["threats"][6]["finding_id"] == "TOB-K8S-TM07"
    assert k8s_gt["threats"][6]["number"] == 7
    assert k8s_gt["threats"][6]["title"].startswith("No non-repudiation")
    assert all("\u200b" not in t["title"] and "\u200b" not in t["description"] for t in k8s_gt["threats"])
    assert k8s_gt["threats"][-1]["finding_id"] == "TOB-K8S-TM17"

    # Ensure held-out finding IDs are NOT leaked into the architecture input document
    k8s_arch = (DATA_DIR / "k8s_public_arch_docs.md").read_text(encoding="utf-8")
    assert "TOB-K8S-TM" not in k8s_arch


def test_threagile_ground_truths_validate_against_official_schema() -> None:
    schema_path = RAW_DIR / "threagile_schema.json"
    for fn in ("threagile_k8s_ground_truth.yaml", "threagile_sl5_ground_truth.yaml"):
        model_dict = yaml.safe_load((DATA_DIR / fn).read_text(encoding="utf-8"))
        val = validate_threagile_model(model_dict, schema_path=schema_path)
        assert val["valid"], f"{fn} validation errors: {val['errors']}"
        assert not val["non_software_leaks"], f"{fn} leaked physical/human entities: {val['non_software_leaks']}"
        self_score = score_threagile_against_ground_truth(model_dict, model_dict)
        assert self_score["macro_f1"] == 1.0

    # Verify schema enum enforcement rejects invalid non-Threagile technology/protocol enums
    bad_model = yaml.safe_load((DATA_DIR / "threagile_k8s_ground_truth.yaml").read_text(encoding="utf-8"))
    bad_model["technical_assets"]["kube-apiserver"]["technology"] = "compute-cluster"
    bad_val = validate_threagile_model(bad_model, schema_path=schema_path)
    assert bad_val["valid"] is False
    assert any("invalid technology" in err for err in bad_val["errors"])


def test_metrics_agreement_and_matching() -> None:
    preds = [
        "Insecure TLS defaults across Kubernetes components without cert verification",
        "kubelet unauthenticated ports expose pod specs on HTTP",
    ]
    refs = [
        "Insecure TLS by default: components disable certificate verification",
        "kubelet hosts unauthenticated ports that leak pod spec information",
        "Write-Ahead Log does not use signatures for integrity checking",
    ]
    res = match_predictions_to_reference(preds, refs, ["TM02", "TM14", "TM09"])
    assert set(res["matched_ref_ids"]) == {"TM02", "TM14"}
    assert abs(res["coverage"] - 2 / 3) < 0.01

    # Verify strict 1-to-1 bipartite matching prevents one broad prediction matching multiple references
    umbrella_pred = [
        "Insecure TLS defaults disabling certificate verification alongside unauthenticated kubelet HTTP ports leaking pod specs"
    ]
    bijective_res = match_predictions_to_reference(umbrella_pred, refs, ["TM02", "TM14", "TM09"])
    assert len(bijective_res["matched_ref_ids"]) == 1
    assert bijective_res["precision_against_ref"] <= 1.0

    assert compute_pairwise_jaccard([{"TM01", "TM02"}, {"TM01", "TM02"}]) == 1.0
    assert compute_fleiss_kappa([[1, 1, 1], [0, 0, 0], [1, 1, 1]]) == 1.0

    rows = [{"control_id": f"AC-{i}", "coverage_strength": "direct" if i % 2 else "partial"} for i in range(40)]
    sample = sample_mappings_for_human_audit(rows, sample_size=10, seed=42)
    assert len(sample) == 10
    assert "human_verdict" in sample[0]


def test_langgraph_workflows_compile_and_run_with_stub(monkeypatch) -> None:
    # Patch build_chat_model in each module to avoid network/API key in unit tests
    import tm_research.agents.exp1_reference_benchmark as m1
    import tm_research.agents.exp2_stpa_sec_vs_stride as m2
    import tm_research.agents.exp3_threagile_extractor as m3
    import tm_research.agents.exp4_sl5_rand_mapper as m4
    import tm_research.agents.exp5_attack_trees_bakeoff as m5

    tracker = UsageTracker()
    limiter = RateLimiter(rpm=1000)

    # Exp 1 stub (generator -> reviewer critique -> refiner)
    exp1_json = json.dumps(
        {
            "system_name": "K8s",
            "setup_name": "generator_reviewer",
            "threats": [
                {
                    "threat_id": "T-1",
                    "title": "Insecure TLS by default",
                    "component": "kube-apiserver",
                    "stride_category": "Tampering",
                    "description": "TLS cert verification disabled by default.",
                }
            ],
            "reviewer_notes": ["Checked defaults"],
        }
    )
    exp1_critique = json.dumps(
        {
            "unsupported_threat_ids": [],
            "missing_threat_areas": ["Missing worker IPC boundary review"],
            "critique_notes": ["Add worker IPC threats"],
            "needs_revision": True,
        }
    )
    monkeypatch.setattr(m1, "build_chat_model", lambda **_: _SchemaAwareStubModel(responses=[exp1_json, exp1_critique, exp1_json]))
    g1 = build_exp1_graph("generator_reviewer", model_name="stub", provider=None, tracker=tracker, rate_limiter=limiter)
    out1 = g1.invoke(
        {
            "arch_docs": "kube-apiserver and etcd",
            "setup_name": "generator_reviewer",
            "model_name": "stub",
            "draft_threats": [],
            "review_critique": {},
            "revision_count": 0,
            "final_report": {},
        }
    )
    assert out1["revision_count"] == 1
    assert len(out1["final_report"]["threats"]) == 1

    # Exp 2 stub (STPA-Sec 4 steps + 2-pass STRIDE baseline)
    s1 = json.dumps({"losses": [{"loss_id": "L-1", "description": "Weight theft"}], "hazards": [{"hazard_id": "H-1", "description": "Unauthorized export", "linked_losses": ["L-1"], "security_constraint": "Block"}]})
    s2 = json.dumps({"control_structure": [{"controller": "Guard", "controlled_process": "Enclave", "control_action": "Throttle", "feedback_signal": "Rate", "stream": "Network"}]})
    s3 = json.dumps({"ucas": [{"uca_id": "UCA-1", "controller": "Guard", "control_action": "Throttle", "guideword": "Wrong Timing or Order", "context": "Batch export", "linked_hazards": ["H-1"]}]})
    s4 = json.dumps({"loss_scenarios": [{"scenario_id": "LS-1", "uca_id": "UCA-1", "causal_pathway": "Composition split across authorized calls", "attack_stream": "Network/Machine", "non_component_failure_interaction": True, "non_component_failure_justification": "Components act per spec", "defensive_requirement": "Stateful cumulative egress cap"}]})
    monkeypatch.setattr(m2, "build_chat_model", lambda **_: _SchemaAwareStubModel(responses=[s1, s2, s3, s4]))
    g2 = build_stpa_sec_graph(model_name="stub", provider=None, tracker=tracker, rate_limiter=limiter)
    out2 = g2.invoke({"facility_doc": "SL5", "model_name": "stub", "losses": [], "hazards": [], "control_structure": [], "ucas": [], "loss_scenarios": []})
    assert out2["loss_scenarios"][0]["non_component_failure_interaction"] is True

    stride_p1 = json.dumps({"system_name": "SL5", "setup_name": "stride_p1", "threats": [{"threat_id": "S-1", "title": "Tunnel spoof", "component": "Encryptor", "stride_category": "Spoofing", "description": "Spoof peer"}], "reviewer_notes": []})
    stride_p2 = json.dumps({"system_name": "SL5", "setup_name": "stride_p2", "threats": [{"threat_id": "S-2", "title": "Guard bribe", "component": "Personnel", "stride_category": "Elevation of Privilege", "description": "Bribe"}], "reviewer_notes": []})
    monkeypatch.setattr(m2, "build_chat_model", lambda **_: _SchemaAwareStubModel(responses=[stride_p1, stride_p2]))
    g2_stride = build_stride_facility_graph(model_name="stub", provider=None, tracker=tracker, rate_limiter=limiter)
    out2_stride = g2_stride.invoke({"facility_doc": "SL5", "model_name": "stub", "stride_report": {}})
    assert len(out2_stride["stride_report"]["threats"]) == 2

    # Exp 3 stub (first extraction contains a physical guard leak -> triggers repair -> second pass valid)
    bad_plan = json.dumps(
        {
            "title": "Test",
            "data_assets": [{"id": "weights", "title": "Weights"}],
            "technical_assets": [
                {"id": "security-guard", "title": "Guard", "type": "external-entity", "communication_links": []},
                {"id": "api", "title": "API", "type": "process", "data_assets_processed": ["weights"], "communication_links": []},
            ],
            "trust_boundaries": [{"id": "zone", "title": "Zone", "type": "network-on-prem", "technical_assets_inside": ["api"]}],
            "excluded_physical_or_human_entities": [],
        }
    )
    fixed_plan = json.dumps(
        {
            "title": "Test",
            "data_assets": [{"id": "weights", "title": "Weights"}],
            "technical_assets": [
                {"id": "api", "title": "API", "type": "process", "data_assets_processed": ["weights"], "communication_links": []},
            ],
            "trust_boundaries": [{"id": "zone", "title": "Zone", "type": "network-on-prem", "technical_assets_inside": ["api"]}],
            "excluded_physical_or_human_entities": ["security-guard"],
        }
    )
    monkeypatch.setattr(m3, "build_chat_model", lambda **_: _SchemaAwareStubModel(responses=[bad_plan, fixed_plan]))
    g3 = build_exp3_graph(model_name="stub", provider=None, tracker=tracker, rate_limiter=limiter)
    out3 = g3.invoke(
        {
            "system_name": "test",
            "docs": "API + Guard",
            "model_name": "stub",
            "schema_path": str(RAW_DIR / "threagile_schema.json"),
            "plan": {},
            "yaml_dict": {},
            "validation": {},
            "retries": 0,
        }
    )
    assert out3["retries"] == 1
    assert out3["validation"]["valid"] is True
    assert not out3["validation"]["non_software_leaks"]

    # Exp 4 stub
    fam_map = json.dumps({"mappings": [{"control_id": "AC-2", "control_title": "Account Mgmt", "family": "AC", "addressed_vectors": [{"vector_id": "V07", "coverage_strength": "direct", "rationale": "Manages accounts", "confidence": 0.9}]}]})
    icd_map = json.dumps({"mappings": [{"control_id": "ICD705-IDS", "control_title": "IDS", "family": "ICD705", "addressed_vectors": [{"vector_id": "V24", "coverage_strength": "direct", "rationale": "Detects entry", "confidence": 0.9}]}]})
    gap_res = json.dumps({"uncovered_vectors": [{"vector_id": "V19", "vector_name": "Model extraction", "category": "AI-Specific", "gap_classification": "uncovered_gap", "explanation": "API query rate not covered in v0.1"}], "summary": "Long-lead-time focus"})
    monkeypatch.setattr(m4, "build_chat_model", lambda **_: _SchemaAwareStubModel(responses=[fam_map, icd_map, gap_res]))
    g4 = build_exp4_graph(model_name="stub", provider=None, tracker=tracker, rate_limiter=limiter)
    out4 = g4.invoke(
        {
            "controls_by_family": {"AC": [{"control_id": "AC-2", "title": "Account Mgmt", "nist_control_text": "...", "sl5_supplemental_guidance": "...", "parameter_values": ""}]},
            "family_order": ["AC"],
            "current_idx": 0,
            "icd705_reqs": [{"id": "ICD705-IDS", "topic": "IDS", "summary": "..."}],
            "rand_vectors": [{"vector_id": "V07", "category": "Compromising Existing Credentials", "name": "Exposed creds", "oc_scores": {"OC5": 5}}, {"vector_id": "V19", "category": "AI-Specific Attack Vectors", "name": "Model extraction", "oc_scores": {"OC5": 3}}],
            "model_name": "stub",
            "raw_mappings": [],
            "audited_mappings": [],
            "gap_report": {},
        }
    )
    assert len(out4["audited_mappings"]) == 2

    # Exp 5 stub (generator_critic non-destructive check)
    gen_tree = json.dumps({"root_goal": "Goal", "setup_name": "generator_critic", "nodes": [{"node_id": "N1", "parent_id": None, "category": "Human Intelligence", "title": "Bribery", "mechanism_summary": "Bribe insider", "evidence_label": "plausible"}]})
    crit_tree = json.dumps({"root_goal": "Goal", "setup_name": "generator_critic", "nodes": [{"node_id": "N1", "parent_id": None, "category": "Human Intelligence", "title": "Bribery", "mechanism_summary": "Bribe insider", "evidence_label": "documented", "evidence_citation": "RAND RR-A2849-1"}]})
    ref_tree = json.dumps({"root_goal": "Goal", "setup_name": "generator_critic", "nodes": [{"node_id": "N2", "parent_id": None, "category": "AI-Specific Attack Vectors", "title": "Distillation", "mechanism_summary": "API surrogate", "evidence_label": "speculative"}]})
    monkeypatch.setattr(m5, "build_chat_model", lambda **_: _SchemaAwareStubModel(responses=[gen_tree, crit_tree, ref_tree, crit_tree]))
    g5 = build_exp5_graph("generator_critic", model_name="stub", provider=None, tracker=tracker, rate_limiter=limiter)
    out5 = g5.invoke(
        {
            "categories": ["Human Intelligence", "AI-Specific Attack Vectors"],
            "setup_name": "generator_critic",
            "model_name": "stub",
            "plan": [],
            "nodes": [],
            "domain_batches": [],
            "critic_gaps": "",
            "refinement_done": False,
            "final_bundle": {},
        }
    )
    assert len(out5["final_bundle"]["nodes"]) == 2

    # Exp 5 domain_specialists parallel fan-out / fan-in check
    class _ParallelExp5Stub(BaseChatModel):
        calls: list[str] = []
        _lock: threading.Lock = PrivateAttr(default_factory=threading.Lock)

        @property
        def _llm_type(self) -> str:
            return "parallel-exp5-stub"

        def _generate(self, messages: List[BaseMessage], stop=None, run_manager=None, **kwargs: Any) -> ChatResult:
            sys_txt = str(messages[0].content)
            if "Planner" in sys_txt:
                tag, payload = "planner", {"subtasks": ["cyber", "phys"]}
            elif "cyber_and_ai" in sys_txt:
                tag, payload = "cyber_and_ai", {"root_goal": "Goal", "setup_name": "cyber", "nodes": [{"node_id": "ROOT", "parent_id": None, "category": "AI-Specific Attack Vectors", "title": "Root", "mechanism_summary": "Root", "evidence_label": "documented"}, {"node_id": "C1", "parent_id": "ROOT", "category": "AI-Specific Attack Vectors", "title": "Extraction", "mechanism_summary": "API probe", "evidence_label": "plausible"}]}
            elif "physical_supply_humint" in sys_txt:
                tag, payload = "physical_supply_humint", {"root_goal": "Goal", "setup_name": "phys", "nodes": [{"node_id": "ROOT", "parent_id": None, "category": "AI-Specific Attack Vectors", "title": "Root", "mechanism_summary": "Root", "evidence_label": "documented"}, {"node_id": "P1", "parent_id": "ROOT", "category": "Human Intelligence", "title": "Bribery", "mechanism_summary": "Bribe", "evidence_label": "plausible"}]}
            else:
                tag, payload = "critic", {"root_goal": "Goal", "setup_name": "domain_specialists", "nodes": []}
            with self._lock:
                self.calls.append(tag)
            return ChatResult(generations=[ChatGeneration(message=AIMessage(content=json.dumps(payload), usage_metadata={"input_tokens": 50, "output_tokens": 30, "total_tokens": 80}))])

    p_stub = _ParallelExp5Stub()
    monkeypatch.setattr(m5, "build_chat_model", lambda **_: p_stub)
    g5_par = build_exp5_graph("domain_specialists", model_name="stub", provider=None, tracker=tracker, rate_limiter=limiter)
    out5_par = g5_par.invoke(
        {
            "categories": ["C1", "C2", "C3", "C4", "C5", "C6"],
            "setup_name": "domain_specialists",
            "model_name": "stub",
            "plan": [],
            "nodes": [],
            "domain_batches": [],
            "critic_gaps": "",
            "refinement_done": False,
            "final_bundle": {},
        }
    )
    assert p_stub.calls[0] == "planner"
    assert set(p_stub.calls[1:3]) == {"cyber_and_ai", "physical_supply_humint"}
    assert p_stub.calls[3:] == ["critic"]
    assert {n["node_id"] for n in out5_par["final_bundle"]["nodes"]} == {"ROOT", "C1", "P1"}
    assert tracker.summary()["num_calls"] > 0


def test_plots_render_from_synthetic_run_files(tmp_path: Path) -> None:
    from tm_research.eval.plots import generate_all_plots

    runs = tmp_path / "runs"
    figs = tmp_path / "figs"
    runs.mkdir()
    (runs / "exp1_results.json").write_text(
        json.dumps({"summaries": [{"model": "m", "setup": "s", "mean_coverage": 0.5, "std_coverage": 0.1, "pairwise_jaccard": 0.7}]}),
        encoding="utf-8",
    )
    (runs / "exp2_results.json").write_text(
        json.dumps({"runs": [{"model": "m", "stride_count": 10, "stpa_counts": {"loss_scenarios": 12, "unique_vs_stride_count": 7, "no_broken_part_scenarios": 5}}]}),
        encoding="utf-8",
    )
    (runs / "exp3_results.json").write_text(
        json.dumps({"runs": [{"model": "m", "system": "k8s", "scores": {"data_assets": {"f1": 0.8}, "technical_assets": {"f1": 0.9}, "trust_boundaries": {"f1": 0.75}, "communication_links": {"f1": 0.7}}}]}),
        encoding="utf-8",
    )
    csv_p = runs / "exp4_m_matrix.csv"
    csv_p.write_text("family,vector_id\nAC,V07\nPE,V24\n", encoding="utf-8")
    (runs / "exp4_results.json").write_text(
        json.dumps({"runs": [{"model": "m", "matrix_csv": str(csv_p)}]}),
        encoding="utf-8",
    )
    (runs / "exp5_results.json").write_text(
        json.dumps({"runs": [{"model": "m", "architecture": "generator_critic", "total_tokens": 5000, "rand_coverage": 0.65}]}),
        encoding="utf-8",
    )
    out = generate_all_plots(runs, figs, DATA_DIR)
    assert len(out) == 5
    assert all(p.exists() and p.stat().st_size > 1000 for p in out)


def test_guide_illustrations_render(tmp_path: Path) -> None:
    from tm_research.eval.guide_illustrations import render_all_guide_illustrations

    runs = tmp_path / "runs"
    figs = tmp_path / "guide_figs"
    runs.mkdir()
    (runs / "exp4_results.json").write_text(
        json.dumps({"runs": [{"model": "m", "vectors_with_direct_coverage": 27, "vectors_with_any_coverage": 32}]}),
        encoding="utf-8",
    )
    out = render_all_guide_illustrations(figs, runs)
    assert len(out) == 4
    assert all(p.exists() and p.stat().st_size > 1000 for p in out)


def test_zero_token_callback_triggers_char_fallback() -> None:
    class _ZeroUsageStub(BaseChatModel):
        response_text: str

        @property
        def _llm_type(self) -> str:
            return "zero-usage-stub"

        def _generate(
            self,
            messages: List[BaseMessage],
            stop: Optional[List[str]] = None,
            run_manager: Optional[CallbackManagerForLLMRun] = None,
            **kwargs: Any,
        ) -> ChatResult:
            return ChatResult(generations=[ChatGeneration(message=AIMessage(content=self.response_text))])

    payload = json.dumps({"system_name": "Test", "setup_name": "single", "threats": [], "reviewer_notes": []})
    tracker = UsageTracker()
    limiter = RateLimiter(rpm=1000)
    res = invoke_structured(
        _ZeroUsageStub(response_text=payload),
        ThreatModelReport,
        "System prompt",
        "User prompt",
        tracker=tracker,
        rate_limiter=limiter,
        experiment="exp1",
        setup="single",
        model_name="gemini-3.8-flash",
    )
    assert res.system_name == "Test"
    summary = tracker.summary()
    assert summary["num_calls"] == 1
    assert summary["input_tokens"] > 0
    assert summary["output_tokens"] > 0


def test_qa_mastery_handbook_has_50_unique_qas(tmp_path: Path) -> None:
    import importlib.util

    script_path = Path(__file__).resolve().parents[1] / "scripts" / "build_qa_mastery_pdf.py"
    spec = importlib.util.spec_from_file_location("build_qa_mastery_pdf", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    items = [item for section in mod.MODULES for item in section["items"]]
    assert len(items) == 50
    assert [it[0] for it in items] == [f"Q{i:02d}" for i in range(1, 51)]
    assert all(len(it[3].strip()) > 20 and len(it[4].strip()) > 40 and len(it[5].strip()) > 15 for it in items)

    sample_pdf = mod.QAPDF()
    sample_pdf.add_page()
    q0 = items[0]
    sample_pdf.qa_card(*q0)
    out = tmp_path / "qa_card_smoke.pdf"
    sample_pdf.output(str(out))
    assert out.exists() and out.stat().st_size > 1000


def test_description_leak_guard_and_structural_fidelity() -> None:
    schema_path = RAW_DIR / "threagile_schema.json"
    model_dict = yaml.safe_load((DATA_DIR / "threagile_sl5_ground_truth.yaml").read_text(encoding="utf-8"))
    # Ground truth has structural fidelity 1.0 against itself
    scored = score_threagile_against_ground_truth(model_dict, model_dict)
    assert scored["structural_fidelity"]["overall_fidelity"] == 1.0

    # A generic asset name hiding a human guard in its description MUST be caught,
    # whereas a negated mention ("no human guard") must NOT trigger a false leak.
    leaked = yaml.safe_load((DATA_DIR / "threagile_sl5_ground_truth.yaml").read_text(encoding="utf-8"))
    leaked["technical_assets"]["facility-gatekeeper"] = dict(leaked["technical_assets"]["quarantine-review-service"])
    leaked["technical_assets"]["facility-gatekeeper"]["id"] = "facility-gatekeeper"
    leaked["technical_assets"]["facility-gatekeeper"]["description"] = "Human guard stationed at Red Zone door"
    val = validate_threagile_model(leaked, schema_path=schema_path)
    assert any("facility-gatekeeper" in leak for leak in val["non_software_leaks"])

    clean = yaml.safe_load((DATA_DIR / "threagile_sl5_ground_truth.yaml").read_text(encoding="utf-8"))
    clean["technical_assets"]["quarantine-review-service"]["description"] = "Automated scan with no human guard"
    val_clean = validate_threagile_model(clean, schema_path=schema_path)
    assert not val_clean["non_software_leaks"]


def test_compact_plan_json_and_exp5_citation_verification() -> None:
    from tm_research.agents.exp3_threagile_extractor import _compact_plan_json
    from tm_research.agents.exp5_attack_trees_bakeoff import _split_categories_for_specialists, _verify_citations

    huge_plan = {
        "title": "Test",
        "technical_assets": [
            {"id": f"svc-{i}", "title": f"Svc {i}", "description": "x" * 2000} for i in range(30)
        ],
    }
    compacted = _compact_plan_json(huge_plan, max_chars=5000)
    parsed = json.loads(compacted)
    assert len(parsed["technical_assets"]) == 30

    nodes = [
        {"node_id": "N1", "evidence_label": "documented", "evidence_citation": "RAND RR-A2849-1"},
        {"node_id": "N2", "evidence_label": "documented", "evidence_citation": "Hallucinated Blog 2099"},
    ]
    verified, downgraded = _verify_citations(nodes)
    assert downgraded == 1
    assert verified[0]["evidence_label"] == "documented"
    assert verified[1]["evidence_label"] == "plausible"
    assert "unverified citation" in verified[1]["critic_note"]

    # Order-independent semantic split for specialists
    cyber, phys = _split_categories_for_specialists(["Human Intelligence", "AI-Specific Attack Vectors", "Supply Chain Attacks", "Running Unauthorized Code"])
    assert set(cyber) == {"AI-Specific Attack Vectors", "Running Unauthorized Code"}
    assert set(phys) == {"Human Intelligence", "Supply Chain Attacks"}


def test_human_audit_csv_scoring_and_checkpoint_resume(tmp_path: Path, monkeypatch) -> None:
    from tm_research.eval.metrics import summarize_exp1_human_audit, summarize_exp4_human_audit
    import tm_research.agents.exp1_reference_benchmark as m1

    exp1_csv = tmp_path / "exp1_audit.csv"
    exp1_csv.write_text(
        "model,setup,threat_id,title,component,description,human_verdict,notes\n"
        "m1,s1,T1,A,C,D,VALID_NOVEL,\n"
        "m1,s1,T2,B,C,D,INVALID_HALLUCINATED,\n"
        "m1,s1,T3,E,C,D,,\n",
        encoding="utf-8",
    )
    s1 = summarize_exp1_human_audit(exp1_csv)
    assert s1["groups"][0]["graded_rows"] == 2
    assert s1["groups"][0]["invalid_rate"] == 0.5

    exp4_csv = tmp_path / "exp4_audit.csv"
    exp4_csv.write_text(
        "model,control_id,control_title,family,vector_id,coverage_strength,confidence,rationale,human_verdict,human_reviewer_notes\n"
        "m1,AC-2,Acct,AC,V07,direct,0.9,r,CORRECT,\n"
        "m1,IR-4,IR,IR,V05,indirect,0.7,r,OVERSTATED,\n",
        encoding="utf-8",
    )
    s4 = summarize_exp4_human_audit(exp4_csv)
    assert s4["error_rate"] == 0.5
    assert s4["by_strength"]["direct"]["error_rate"] == 0.0
    assert s4["by_strength"]["indirect"]["error_rate"] == 1.0

    # Checkpointing avoids calling LLM again on resume=True
    exp1_json = json.dumps({"system_name": "K8s", "setup_name": "single_prompt", "threats": [], "reviewer_notes": []})
    stub = _SchemaAwareStubModel(responses=[exp1_json])
    monkeypatch.setattr(m1, "build_chat_model", lambda **_: stub)
    out_dir = tmp_path / "runs"
    m1.run_exp1(data_dir=DATA_DIR, output_dir=out_dir, models=["m"], setups=["single_prompt"], n_runs=1, resume=True)
    calls_after_first = stub.idx
    assert calls_after_first == 1
    m1.run_exp1(data_dir=DATA_DIR, output_dir=out_dir, models=["m"], setups=["single_prompt"], n_runs=1, resume=True)
    assert stub.idx == calls_after_first


