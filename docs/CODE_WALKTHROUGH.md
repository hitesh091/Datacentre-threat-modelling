# Detailed Code Walkthrough: Every File in `TM/` Explained

This document explains **what is going on inside every single script and module** in the `TM/` repository, how the LangGraph `StateGraph` agents pass state, and how evaluations compute quantitative metrics.

---

## 1. Data Ingestion & Primary Source Builders (`scripts/`)

### `scripts/fetch_primary_sources.py`
- **Purpose:** Downloads verbatim public artifacts from official Track 2 sources cited in the Hackathon PDF into `data/raw/`.
- **What happens inside:**
  1. Uses `certifi`-verified HTTPS contexts (`SSL_CTX`) to download:
     - `standard.sl5.org/SL5-Standard.pdf`, `/sl5-profile.json`, `/icd-705`, `/security-architecture`, `/threat-model`, and all 12 `/controls/*` HTML pages.
     - `rand.org/.../RAND_RRA2849-1.pdf` (RAND RR-A2849-1 *Securing AI Model Weights*).
     - GitHub repository trees for `trailofbits/audit-kubernetes` (fetching `Kubernetes_Threat_Model.pdf`) and `Threagile/threagile` (fetching `schema.json`, `threagile.yaml`, `technologies.yaml`).
  2. Writes `data/raw/fetch_manifest.json` logging exact URLs and download byte counts for auditability.

### `scripts/build_datasets.py`
- **Purpose:** Parses the raw PDFs/HTMLs into clean, zero-leakage structured datasets inside `data/processed/`.
- **What happens inside:**
  1. **`build_rand_dataset()`:** Pairs all 38 canonical attack vectors across 9 categories (with exact OC1–OC5 feasibility scores from Table 5.2 of `rand_rra2849_1.pdf`) with their verbatim Appendix A descriptions into `rand_38_vectors.json`.
  2. **`build_sl5_datasets()`:** Uses regex header matching on `sl5_standard.pdf` (pages 21–68) to extract all **60 SL5 v0.1.3 controls** (`AC-2` through `SI-7(15)`, including `SR-13` from NIST SP 800-161), storing `nist_control_text`, `parameter_values`, and `sl5_supplemental_guidance` in `sl5_60_controls.json`. Extracts Section 2 ICD 705 rules into `sl5_icd705_requirements.json` and synthesizes the notional SL5 facility specification into `sl5_notional_facility.md`.
  3. **`build_k8s_datasets()`:** Splits `Kubernetes_Threat_Model.pdf` cleanly into **two non-overlapping artifacts**:
     - `k8s_public_arch_docs.md` (pages 8–26: architecture, components, planes, trust zones, data flows — *strictly excluding findings*).
     - `k8s_2019_audit_threats.json` (pages 28–53: all 17 held-out findings `TOB-K8S-TM01`..`TM17`).
  4. **`build_threagile_ground_truths()`:** Produces two hand-authored, schema-verified reference Threagile YAML models (`threagile_k8s_ground_truth.yaml` and `threagile_sl5_ground_truth.yaml`), scoped strictly to software and networks.

---

## 2. Shared Schemas & Gemini/LangChain Model Factory (`src/tm_research/`)

### `src/tm_research/schemas.py`
- **Purpose:** Defines Pydantic v2 data contracts enforced on every LangGraph node output (`ThreatModelReport`, `STPASecOutput`, `ThreagileModelPlan`, `ControlMappingBatchResult`, `GapAuditResult`, `AttackTreeBundle`). Ensures outputs are never unstructured prose and can be scored programmatically.

### `src/tm_research/agents/llm_factory.py`
- **Purpose:** Unified LLM provider layer powering all LangGraph nodes with rate-limit protection and cost telemetry.
- **Key Components:**
  1. **`UsageTracker`:** Thread-safe logger recording input/output tokens, latency (seconds), and normalized USD cost per experiment & architecture (`MODEL_PRICING_PER_1M`).
  2. **`RateLimiter`:** Token-spacing throttle (`TM_RPM_LIMIT`) plus exponential backoff (`tenacity`) on HTTP `429 RESOURCE_EXHAUSTED` responses so free-tier API keys and Google AI Pro OAuth pools run reliably.
  3. **`GeminiCLIChatModel(BaseChatModel)`:** Custom LangChain chat wrapper that invokes `@google/gemini-cli` (`gemini -m <model> -p <prompt> --output-format json`) so Google AI Pro subscribers can execute LangGraph workflows via Google OAuth login.
  4. **`build_chat_model()` & `invoke_structured()`:** Selects either `ChatGoogleGenerativeAI` (`google_ai_studio`) or `GeminiCLIChatModel` (`gemini_cli`), tries native `.with_structured_output(schema)`, and automatically falls back to strict JSON-Schema prompting + Pydantic validation + 1 self-repair call on malformed JSON.

---

## 3. The Five LangGraph Agentic Workflows (`src/tm_research/agents/`)

### `exp1_reference_benchmark.py` (Screenshot Q1)
- **Graph Topologies (`StateGraph(Exp1State)`):**
  - `single_prompt`: `START -> generate -> END`
  - `stride_checklist`: `START -> control_plane_stride -> worker_stride -> END`
  - `generator_reviewer`: `START -> generator -> reviewer --(conditional: revision_count < 1)--> reviewer -> END`
- **Evaluation:** Runs `N` repeated passes (`n_runs=3`) per model & setup over `k8s_public_arch_docs.md`, scores coverage against the 17 held-out Trail of Bits findings, computes repeated-run **Pairwise Jaccard** & **Fleiss' kappa**, and exports all unmatched threats to `exp1_extra_threats_hand_audit.csv` for manual `invalid_rate` inspection.

### `exp2_stpa_sec_vs_stride.py` (Screenshot Q2)
- **Graph Topologies:**
  - `stride_baseline`: Single-pass component STRIDE (`START -> stride_analyze -> END`).
  - `stpa_sec`: Faithful 4-stage sequential Young & Leveson (2014) pipeline:
    `START -> step1_losses_hazards -> step2_control_structure -> step3_ucas (4 guidewords) -> step4_loss_scenarios -> END`
- **What makes it unique:** Step 4 explicitly models feedback spoofing, timing races, and authorized-operation composition across the 5 SL5 streams, flagging `non_component_failure_interaction` ("no broken part") paths and comparing them against STRIDE's output to quantify unique discovery.

### `exp3_threagile_extractor.py` (Screenshot Q3)
- **Graph Topology (Cyclic Extraction + Repair):**
  `START -> extract -> validate --(if schema errors OR physical-entity leaks and retries < 2)--> repair -> validate -> END`
- **What happens inside:**
  - `extract_node` prompts the LLM to populate `ThreagileModelPlan` while explicitly separating physical buildings/guards/staff into `excluded_physical_or_human_entities`.
  - `_plan_to_threagile_dict` compiles the Pydantic model into Threagile YAML.
  - `validate_node` checks schema structure, dangling target/asset IDs, and physical/human keyword leaks.
  - `run_exp3` evaluates the final YAML against hand-written Kubernetes and SL5 ground-truth YAML models (`Precision`, `Recall`, `F1` across `data_assets`, `technical_assets`, `trust_boundaries`, `communication_links`).

### `exp4_sl5_rand_mapper.py` (Screenshot Q4)
- **Graph Topology (Iterative Family Loop + Auditor):**
  `START -> map_family --(next family if current_idx < 12)--> map_family -> audit_icd_and_gaps -> END`
- **What happens inside:**
  - Processes the 60 SL5 controls family by family (preventing context overload and mapping hallucinations), then maps Section 2 ICD 705 facility requirements.
  - Identifies all RAND vectors lacking `direct` control coverage and classifies them into deliberate SL5 v0.1 short-lead-time exclusions vs. genuine gaps.
  - Exports `exp4_<model>_mapping_matrix.csv` (full row-by-row table) and `exp4_<model>_random_audit_sample.csv` (30 stratified random rows for expert human error-rate auditing).

### `exp5_attack_trees_bakeoff.py` (Screenshot Q5 + Architecture Bake-Off)
- **Graph Topologies Compared on the Exact Same Task:**
  1. `single_prompt`: `START -> single_prompt -> END`
  2. `plan_and_execute`: `START -> planner -> executor -> END`
  3. `generator_critic` (*Attack Trees That Argue Back*): `START -> generator -> critic -> refiner -> critic -> END`
  4. `d_cipher_planner_executors` (D-CIPHER pattern): `START -> planner -> exec_cyber_ai -> exec_phys_supply_humint -> critic_merge -> END`
- **Safety & Integrity Guarantees:** Generators receive *only* RAND's 9 category names (zero leakage of the 38 target vectors) and stay strictly at RAND's conceptual defensive level. The Critic preserves *all* nodes (never deletes speculative ideas) and labels each `documented | plausible | speculative`. Exports Mermaid trees (`.mmd`) and Pareto cost-vs-quality data.

---

## 4. Metrics, Plotting & Report Automation (`src/tm_research/eval/` & `scripts/`)

- **`src/tm_research/eval/metrics.py`:** Pure Python + NumPy implementation of unigram+bigram TF-IDF cosine similarity + token Jaccard matching, Pairwise Jaccard, exact Fleiss' kappa, Threagile referential integrity & F1 scoring, and stratified random sampling.
- **`src/tm_research/eval/plots.py`:** Pure Matplotlib 300 DPI generator outputting numbered Figures 1–5 from real run JSONs (`results/figures/`).
- **`scripts/run_all.py`:** Unified CLI entrypoint supporting `--experiments`, `--models`, `--provider`, `--n-runs`, and `--rpm`.
- **`scripts/build_report.py`:** Compiles `report/Apart_Track2_Submission.md`, `.docx`, `.html`, and validates Abstract word count (150–250 words), Theory of Change, Required Dual-Use Appendix, and LLM Usage Statement directly from real run outputs.
- **`tests/test_tm_pipeline.py`:** Automated `pytest` suite verifying primary dataset completeness, Threagile schema compliance, metric math, LangGraph workflow compilation/execution with a deterministic stub, and Matplotlib figure generation.
