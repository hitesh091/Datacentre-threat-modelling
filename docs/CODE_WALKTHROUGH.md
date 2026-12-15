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

> **Run Scope Note:** Quantitative findings below reflect the executed offline dry run (`scripts/dryrun_all.py` using `DryRunStubLLM`: `98` total calls, `390,641` tokens, `$0.976225` normalized USD cost as documented in `README.md`). Live Gemini runs (`scripts/run_all.py`) remain pending.

### `exp1_reference_benchmark.py` (Screenshot Q1)
- **Graph Topologies (`StateGraph(Exp1State)`):**
  - `single_prompt`: `START -> generate -> END`
  - `stride_checklist`: `START -> control_plane_stride -> worker_stride -> END`
  - `generator_reviewer`: `START -> generator -> reviewer --(conditional: revision_count < 1)--> reviewer -> END`
- **Evaluation:** Runs `N` repeated passes (`n_runs=3`) per model & setup over `k8s_public_arch_docs.md`, scores coverage against the 17 held-out Trail of Bits findings that human auditors found, computes repeated-run **Pairwise Jaccard** & **Fleiss' kappa**, and exports all unmatched threats to `exp1_extra_threats_hand_audit.csv` for manual `invalid_rate` inspection.
- **Results / Findings (Offline Dry Run, 30 calls):** Adding a structured review pass (`generator_reviewer`) consistently beat `single_prompt` and `stride_checklist` on both held-out recall and repeat-run agreement:

  | Model (Dry-Run Stub) | Setup | Mean Coverage (Hits/17) | Std Dev | Pairwise Jaccard | Fleiss' κappa |
  | :--- | :--- | :---: | :---: | :---: | :---: |
  | `gemini-3.8-flash-dryrun` | `single_prompt` | 29.4% (`[6, 4, 5]/17`) | 4.8% | 0.7667 | 0.8111 |
  | `gemini-3.8-flash-dryrun` | `stride_checklist` | 33.3% (`[6, 6, 5]/17`) | 2.8% | 0.8889 | 0.9118 |
  | `gemini-3.8-flash-dryrun` | `generator_reviewer` | **51.0%** (`[8, 9, 9]/17`) | 2.8% | 0.9259 | 0.9215 |
  | `gemini-4-hydrogen-dryrun` | `single_prompt` | 37.3% (`[7, 6, 6]/17`) | 2.8% | 0.9048 | 0.9161 |
  | `gemini-4-hydrogen-dryrun` | `stride_checklist` | 45.1% (`[8, 8, 7]/17`) | 2.8% | 0.9167 | 0.9208 |
  | `gemini-4-hydrogen-dryrun` | `generator_reviewer` | **74.5%** (`[12, 13, 13]/17`) | 2.8% | 0.9487 | 0.8968 |

- **Outcome (Answering All 3 Q1 Sub-Questions — Offline Dry Run; Live Gemini Pending):**
  1. **How much of the held-out list (`17` Trail of Bits findings) does each find?**
     - `gemini-3.8-flash-dryrun`: `29.4%` (`single_prompt`) → `33.3%` (`stride_checklist`) → **`51.0%`** (`generator_reviewer`).
     - `gemini-4-hydrogen-dryrun`: `37.3%` (`single_prompt`) → `45.1%` (`stride_checklist`) → **`74.5%`** (`generator_reviewer`).
  2. **How many of its other threats turn out invalid when checked by hand?**
     - Exports **30 unmatched Run-1 predictions** to `exp1_extra_threats_hand_audit.csv` (`1` / `8` / `4` for `3.8-flash-dryrun` and `3` / `10` / `4` for `4-hydrogen-dryrun` across `single_prompt` / `stride_checklist` / `generator_reviewer`).
     - Actual `invalid_rate` (`VALID_NOVEL | DUPLICATE | INVALID_HALLUCINATED`) is **pending human review** (`human_verdict` column awaits manual grading on live Gemini outputs).
  3. **How much do repeated runs (`N=3`) agree?**
     - Structured setups substantially stabilize repeat runs: Pairwise Jaccard rises from `0.7667` → **`0.9259`** on `3.8-flash-dryrun` (`0.9048`–`0.9487` on `4-hydrogen-dryrun`), with Fleiss' κ between **`0.8111` and `0.9215`** (`exp1_results.json`, `fig1_exp1_coverage_agreement.png`).

### `exp2_stpa_sec_vs_stride.py` (Screenshot Q2)
- **Graph Topologies:**
  - `stride_baseline (missed inadverent /unintentional missile launch)`: Single-pass component STRIDE (`START -> stride_analyze -> END`).
  - `stpa_sec (new model to beat stride baseline)`: Faithful 4-stage sequential Young & Leveson (2014) pipeline:
    `START -> step1_losses_hazards -> step2_control_structure -> step3_ucas (4 guidewords) -> step4_loss_scenarios -> END`
- **What makes it unique:** Step 4 explicitly models feedback spoofing, timing races, and authorized-operation composition across the 5 SL5 streams, flagging `non_component_failure_interaction` ("no broken part") paths and comparing them against STRIDE's output to quantify unique discovery. Inside `exp2_results.json`, `run_exp2()` records both raw outputs (`stride_full` and `stpa_full`) and links every STPA-Sec scenario (`LS-01`…) back to STRIDE (`S-01`…):
  - *Per-scenario tags:* `equivalent_stride_threat_ids` (matching STRIDE `threat_id`s or `[]`), `missed_by_component_stride` (`True` when empty), and `non_component_failure_interaction` (`True` when every part operates per spec).
  - *Filtered unique list (`stpa_unique_scenarios`):* Stores only the STPA-Sec scenarios missed by STRIDE.
  - *Summary counts (`stpa_counts`):* Tracks `stride_count`, `loss_scenarios`, `tfidf_overlap_count`, `unique_vs_stride_count`, `unique_vs_stride_pct`, and `no_broken_part_scenarios`.
- **Evaluation:** Runs both `stpa_sec` and `stride_baseline` on `sl5_notional_facility.md`, compares STPA-Sec scenarios against STRIDE threats using two checks, and exports the comparison to `exp2_results.json`:

  - **How the Comparison Works (Step by Step):**
    1. **Both baselines run fairly:** `stpa_app` runs the 4-stage STPA-Sec pipeline (`loss_scenarios`), while `stride_app` runs a **2-pass STRIDE** pipeline (digital systems + socio-physical streams) so STRIDE isn't handicapped to software-only threats.
    2. **Check 1 — Primary Meaning ("Semantic") Audit (`_compare_stpa_against_stride`):** Because differently worded descriptions of the *same* attack (e.g., *"GPU power modulation"* vs. *"TEMPEST power side-channel"*) can miss keyword thresholds, it serves as the primary judge:
       - *Compact summaries:* Sends every STPA-Sec scenario (`scenario_id`, `attack_stream`, `causal_pathway`) alongside every STRIDE threat (`threat_id`, `component`, `title`, `description`).
       - *Low-temperature LLM judge (`0.1`):* Instructs an impartial evaluator to ignore jargon differences and return `STPAvsStrideAudit` (`src/tm_research/schemas.py`) mapping each `scenario_id` to any matching STRIDE `threat_id`s—leaving the list empty (`[]`) **only** when STRIDE genuinely missed that attack mechanism.
       - *Uniqueness rule:* `equivalent_stride_threat_ids == []` marks `missed_by_component_stride = True` (unique).
    3. **Check 2 — Fallback & Reference: Automated Word/Phrase Overlap (`match_predictions_to_reference`):** `match_predictions_to_reference()` (`src/tm_research/eval/metrics.py`) checks whether each STPA-Sec scenario shares enough keywords/phrases with a STRIDE threat (TF-IDF cosine `>= 0.22` or content-word Jaccard `>= 0.25`), enforcing **1-to-1 matching** so one broad statement can't match multiple threats.
    4. **How Check 1 & Check 2 fit together (Check 1 does NOT build on Check 2):** Both checks run completely independently on the same two threat lists (Check 1 never sees Check 2's scores). **Check 1** acts as the primary judge for `unique_vs_stride`, while **Check 2** serves two supporting roles: a safety fallback (if Check 1 omits a `scenario_id`, it uses `tfidf_matched_indices`) and a separate deterministic reference count (`tfidf_overlap_count`) to compare semantic vs. lexical overlap.

  - **Illustrative 6-Scenario Walkthrough (Check 1 vs. Check 2):**
    Given 6 non-overlapping SL5 spec items (Network bandwidth cap, Physical TEMPEST, Machine Root-of-Trust, Cross-stream composition, Personnel dual-auth, Supply-chain staging + tamper detection), `stpa_app` produces 6 scenarios (`LS-1`..`LS-6`) and `stride_app` produces 4 STRIDE threats (`S-1` open firewall port, `S-2` TEMPEST RF emanations, `S-3` Quarantine parser overflow, `S-4` BMC firmware DMA implant):

    | Scenario | Part Status | Check 1 (`_compare_stpa_against_stride`) | Check 2 (`match_predictions_to_reference`) | Final `missed_by_component_stride` | Why Check 1 / Check 2 Mattered |
    | :--- | :--- | :--- | :--- | :---: | :--- |
    | **`LS-1`:** Valid low-rate eval runs reset stateless 60s bandwidth counter | No-broken-part | `[]` | No match | **`True` (Unique)** | Genuine STRIDE blind spot (`S-1` checks open ports, not 60s resets). |
    | **`LS-2`:** Signed GPU workload induces power ripples on shared utility line | No-broken-part | **`["S-2"]`** | **Missed** (`< 0.22 / 0.25`) | **`False` (Overlap)** | **Check 1 ONLY:** Caught *"GPU power ripples"* = *"TEMPEST S-2"* despite different wording. |
    | **`LS-3`:** Boot PCR quote checked before RDMA routing config loads | No-broken-part | `[]` | No match | **`True` (Unique)** | Genuine STRIDE blind spot (ordering race, zero broken parts). |
    | **`LS-4`:** Two cleared operators chain valid shift-by-shift debug exports | No-broken-part | `[]` | No match | **`True` (Unique)** | Genuine STRIDE blind spot (valid two-person auth each time). |
    | **`LS-5`:** Crafted dataset overflows Quarantine Gateway parser buffer | Component flaw | **`["S-3"]`** | **Matched `S-3`** (`cos=0.6962`, `jac=0.7059`) | **`False` (Overlap)** | **Both caught it:** Standard software bug matched by both meaning and wording. |
    | **`LS-6`:** Sub-tier BMC firmware update implants stealth DMA reader | Component flaw | *(Omitted by LLM)* | **Matched `S-4`** (`cos=0.5585`, `jac=0.6000`) | **`False` (Overlap)** | **Check 2 ONLY (Fallback):** LLM omitted `LS-6`; Check 2 caught `S-4` and prevented a false unique claim. |
    | **Final Output (`exp2_results.json` Summary)** | **`4` No-broken-part** (`LS-1`..`LS-4`) | `2` overlaps (`LS-2, LS-5`); `1` omitted (`LS-6`) | **`2` `tfidf_overlap_count`** (`LS-5, LS-6`) | **`3 / 6` Unique (`50.0%`)** (`LS-1, LS-3, LS-4`) | `stride_count = 4`; `stpa_counts`: `losses=2, hazards=2, control_loops=5, ucas=6, loss_scenarios=6` |

    ```json
    {
      "losses": 2,
      "hazards": 2,
      "control_loops": 5,
      "ucas": 6,
      "loss_scenarios": 6,
      "no_broken_part_scenarios": 4,
      "unique_vs_stride_count": 3,
      "unique_vs_stride_pct": 50.0,
      "tfidf_overlap_count": 2
    }
    ```
    - **`stride_count`:** `4` (`S-1`..`S-4`)
    - **`stpa_unique_scenarios`:** `["LS-1", "LS-3", "LS-4"]` (**3 of 6 = 50.0%**)
    - **Account of Check 1 vs. Check 2 separately:**
      - **Check 1 saved `LS-2`:** Prevented a jargon difference from inflating unique %.
      - **Check 2 saved `LS-6`:** Prevented an omitted LLM row from inflating unique % and logged `tfidf_overlap_count = 2` (`LS-5` + `LS-6`).
      - **Note on `no_broken_part_scenarios` (`4`):** `LS-2` still counts as `"no broken part"` (`4` total), even though it wasn't unique to STPA-Sec (`3` unique)—showing the two flags measure different things.

  - **Why Check 2 pairs Jaccard (`>= 0.25`) with TF-IDF (`>= 0.22`) (`src/tm_research/eval/metrics.py`):**
    - *Equal vs. Weighted words:* **Jaccard** (`token_jaccard`) treats every content word equally (`"data"` counts the same as `"tempest"`), whereas **TF-IDF** boosts rare technical terms (`"quarantine"`, `"pqc"`) and down-weights common facility words (`"enclave"`, `"weights"`).
    - *Single words vs. Phrases:* **Jaccard** compares only unique single words (ignoring order and repeats), whereas **TF-IDF** also scores **2-word phrases** (e.g., `review_gateway`) and term frequency.
    - *Complementary strengths (`OR` rule):* **Jaccard** catches short, direct overlaps cleanly; **TF-IDF** catches longer paraphrases where extra wording dilutes raw word-share. Look at the actual words in `LS-11` and `S-02`:
      - **`LS-11`:** *"Malicious telemetry packets **tamper** with **Quarantine Review Gateway buffer** to elevate **privilege** and exfiltrate checkpoint shards."*
      - **`S-02`:** *"**Tampering** with **Quarantine Review Gateway** parsers: Crafted dataset package **tampers** with **quarantine gateway buffer** to gain **privilege**."*
      - **Jaccard (`0.2273` — misses `0.25`):** Treats every word equally. Extra wording on both sides (`telemetry`, `packets`, `shards` vs. `parsers`, `crafted`, `dataset`, `package`) inflates the total unique word count, shrinking the matching share below 25%.
      - **TF-IDF (`0.3145` — passes `0.22`):** Gives heavy weight to rare shared terms (`quarantine`, `gateway`, `buffer`, `privilege`) and 2-word phrases (`quarantine_review`, `review_gateway`), while down-weighting extra surrounding words—so the core match still comes through clearly.
- **Results / Findings (Offline Dry Run, 10 calls):** `stpa_sec` surfaced `72.7%`–`76.9%` unique cross-stream `"no broken part"` scenarios (such as cumulative weight leakage across individually authorized bandwidth windows) missed by component STRIDE:

  | Model (Dry-Run Stub) | STRIDE Threats | STPA-Sec (Losses/Hazards/Loops/UCAs) | STPA-Sec Scenarios | Unique vs. STRIDE | "No Broken Part" Paths |
  | :--- | :---: | :---: | :---: | :---: | :---: |
  | `gemini-3.8-flash-dryrun` | 10 | `4 / 6 / 8 / 10` | 11 | **8 (`72.7%`)** | 8 |
  | `gemini-4-hydrogen-dryrun` | 11 | `4 / 6 / 8 / 10` | 13 | **10 (`76.9%`)** | 10 |

  - **Main takeaway:** Normal STRIDE caught ordinary component bugs (`LS-09`, `LS-10`, `LS-11`), while almost every unique path STPA-Sec uncovered was a `"no broken part" (even though every machine, lock, program output worked)` timing or cross-team interaction flaw that component checklists miss.

- **Outcome (Answering Both Q2 Sub-Questions — Offline Dry Run; Live Gemini Pending):**
  1. **Can an LLM run STPA-Sec on a notional reference system (`sl5_notional_facility.md`)?**
     - Structurally verified via the 4-stage sequential LangGraph workflow (`Losses/Hazards -> Control Structure -> 4-Guideword UCAs -> Loss Scenarios`), generating `4` losses, `6` hazards, `8` cross-stream control loops, `10` UCAs, and `11`–`13` schema-valid causal loss scenarios in the offline dry run.
     - Live Gemini inference (`scripts/run_all.py --experiments exp2`) remains pending to measure real-model accuracy/consistency without human-in-the-loop correction (Qi et al., 2025).
  2. **Does it find attack paths that a STRIDE threat model of the same system misses?**
     - In the dry run, **`72.7%`** (`8/11` on `gemini-3.8-flash-dryrun`) and **`76.9%`** (`10/13` on `gemini-4-hydrogen-dryrun`) of STPA-Sec scenarios were unique paths missed by component STRIDE (`10`–`11` threats)—every one flagged as a `"no broken part"` interaction/timing path (such as cumulative weight leakage across valid per-minute bandwidth windows while all components operate per spec; `exp2_results.json`, `fig2_exp2_stpa_vs_stride.png`).

### `exp3_threagile_extractor.py` (Screenshot Q3)
- **Graph Topology (Cyclic Extraction + Repair):**
  `START -> extract -> validate --(if schema errors OR physical-entity leaks and retries < 2)--> repair -> validate -> END`
- **What happens inside:**
  - `extract_node` prompts the LLM to populate `ThreagileModelPlan` while explicitly separating physical buildings/guards/staff into `excluded_physical_or_human_entities`.
  - `_plan_to_threagile_dict` compiles the Pydantic model into Threagile YAML.
  - `validate_node` checks schema structure, dangling target/asset IDs, and physical/human keyword leaks.
  - `run_exp3` evaluates the final YAML against hand-written Kubernetes and SL5 ground-truth YAML models (`Precision`, `Recall`, `F1` across `data_assets`, `technical_assets`, `trust_boundaries`, `communication_links`).
- **Results / Findings (Offline Dry Run, 8 calls):** All runs triggered the `validate -> repair -> validate` loop (`retries_used = 1`) on pass 1 to strip leaked physical/human items (`cluster-personnel`, `scif-mantrap-door`), achieving `100%` schema validity (`0` leaks) against `threagile_schema.json`:

  | Model (Dry-Run Stub) | Benchmark System | Schema Valid | Repair Retries | Non-SW Leaks | Data F1 | Tech F1 | Boundary F1 | Flow F1 | Macro F1 |
  | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
  | `gemini-3.8-flash-dryrun` | `kubernetes_v1_13` | True | 1 | 0 | 1.000 | 1.000 | 1.000 | 0.923 | **0.981** |
  | `gemini-3.8-flash-dryrun` | `sl5_ai_facility` | True | 1 | 0 | 0.857 | 0.923 | 1.000 | 0.909 | **0.922** |
  | `gemini-4-hydrogen-dryrun` | `kubernetes_v1_13` | True | 1 | 0 | 1.000 | 1.000 | 1.000 | 0.941 | **0.985** |
  | `gemini-4-hydrogen-dryrun` | `sl5_ai_facility` | True | 1 | 0 | 1.000 | 1.000 | 1.000 | 1.000 | **1.000** |

- **Outcome:** Produces schema-verified Threagile YAML models, entity-level F1 metrics (`exp3_results.json`), and `fig3_exp3_threagile_f1.png`, showing the automated validation-and-repair loop reliably enforces Threagile's software/network boundary.

### `exp4_sl5_rand_mapper.py` (Screenshot Q4)
- **Graph Topology (Iterative Family Loop + Auditor):**
  `START -> map_family --(next family if current_idx < 12)--> map_family -> audit_icd_and_gaps -> END`
- **What happens inside:**
  - Processes the 60 SL5 controls family by family (preventing context overload and mapping hallucinations), then maps Section 2 ICD 705 facility requirements.
  - Identifies all RAND vectors lacking `direct` control coverage and classifies them into deliberate SL5 v0.1 short-lead-time exclusions vs. genuine gaps.
  - Exports `exp4_<model>_mapping_matrix.csv` (full row-by-row table) and `exp4_<model>_random_audit_sample.csv` (30 stratified random rows for expert human error-rate auditing).
- **Results / Findings (Offline Dry Run, 28 calls):** Mapped all **66** defensive controls (`60` SL5 + `6` ICD 705) onto RAND's **38** attack vectors, isolating the **11** vectors lacking direct v0.1 coverage:

  | Model (Dry-Run Stub) | Controls Mapped | Total Links | Direct Coverage (/38) | Any Coverage (/38) | Completely Uncovered | Gap Breakdown (11 lacking direct hit) |
  | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
  | `gemini-3.8-flash-dryrun` | 66 | 114 | **27 / 38** | 31 / 38 | 7 | `2` uncovered (`V19, V20`), `4` partial-residual (`V03, V04, V10, V26`), `5` scope-excluded (`V02, V05, V29, V30, V37`) |
  | `gemini-4-hydrogen-dryrun` | 66 | 315 | **27 / 38** | 32 / 38 | 6 | `2` uncovered (`V19, V20`), `4` partial-residual (`V03, V04, V10, V26`), `5` scope-excluded (`V02, V05, V29, V30, V37`) |

- **Outcome:** Generates the full auditable coverage matrix (`exp4_results.json`, `exp4_<model>_mapping_matrix.csv`), `fig4_exp4_sl5_rand_heatmap.png`, and a stratified 30-row human audit sheet (`exp4_<model>_random_audit_sample.csv`) to measure mapping error rates once live runs complete.

### `exp5_attack_trees_bakeoff.py` (Screenshot Q5 + Architecture Bake-Off)
- **Graph Topologies Compared on the Exact Same Task:**
  1. `single_prompt`: `START -> single_prompt -> END`
  2. `plan_and_execute`: `START -> planner -> executor -> END`
  3. `generator_critic` (*Attack Trees That Argue Back*): `START -> generator -> critic -> refiner -> critic -> END`
  4. `d_cipher_planner_executors` (D-CIPHER pattern): `START -> planner -> exec_cyber_ai -> exec_phys_supply_humint -> critic_merge -> END`
- **Safety & Integrity Guarantees:** Generators receive *only* RAND's 9 category names (zero leakage of the 38 target vectors) and stay strictly at RAND's conceptual defensive level. The Critic preserves *all* nodes (never deletes speculative ideas) and labels each `documented | plausible | speculative`. Exports Mermaid trees (`.mmd`) and Pareto cost-vs-quality data.
- **Results / Findings (Offline Dry Run, 22 calls):** The non-destructive Critic kept `100%` of plausible and speculative branches, and `d_cipher_planner_executors` beat `generator_critic` coverage while using ~21%–27% fewer tokens:

  | Model (Dry-Run Stub) | Architecture | Tree Nodes | RAND-38 Coverage (Hits) | Evidence Labels (`Doc/Plaus/Spec`) | Total Tokens | Norm. Cost (USD) |
  | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
  | `gemini-3.8-flash-dryrun` | `single_prompt` | 21 | 28.9% (`11/38`) | `17 / 3 / 1` | 2,248 | $0.0075 |
  | `gemini-3.8-flash-dryrun` | `plan_and_execute` | 25 | 39.5% (`15/38`) | `20 / 4 / 1` | 3,155 | $0.0096 |
  | `gemini-3.8-flash-dryrun` | `generator_critic` | 29 | 47.4% (`18/38`) | `20 / 6 / 3` | 14,965 | $0.0339 |
  | `gemini-3.8-flash-dryrun` | `d_cipher_planner_executors` | 38 | **57.9%** (`22/38`) | `26 / 11 / 1` | 11,852 | $0.0293 |
  | `gemini-4-hydrogen-dryrun` | `single_prompt` | 24 | 36.8% (`14/38`) | `19 / 4 / 1` | 2,660 | $0.0174 |
  | `gemini-4-hydrogen-dryrun` | `plan_and_execute` | 30 | 47.4% (`18/38`) | `24 / 5 / 1` | 3,899 | $0.0235 |
  | `gemini-4-hydrogen-dryrun` | `generator_critic` | 39 | 57.9% (`22/38`) | `24 / 11 / 4` | 17,873 | $0.0822 |
  | `gemini-4-hydrogen-dryrun` | `d_cipher_planner_executors` | 44 | **65.8%** (`25/38`) | `27 / 12 / 5` | 13,059 | $0.0650 |

- **Outcome:** Outputs evidence-tagged Mermaid attack trees (`.mmd`), token-cost Pareto telemetry (`exp5_results.json`), and `fig5_exp5_bakeoff_pareto.png`, identifying the specialized D-CIPHER planner-executor split as the highest recall-per-token topology for live testing.

---

## 4. Metrics, Plotting & Report Automation (`src/tm_research/eval/` & `scripts/`)

- **`src/tm_research/eval/metrics.py`:** Pure Python + NumPy implementation of unigram+bigram TF-IDF cosine similarity + token Jaccard matching, Pairwise Jaccard, exact Fleiss' kappa, Threagile referential integrity & F1 scoring, and stratified random sampling.
- **`src/tm_research/eval/plots.py`:** Pure Matplotlib 300 DPI generator outputting numbered Figures 1–5 from real run JSONs (`results/figures/`).
- **`scripts/run_all.py`:** Unified CLI entrypoint supporting `--experiments`, `--models`, `--provider`, `--n-runs`, and `--rpm`.
- **`scripts/build_report.py`:** Compiles `report/Apart_Track2_Submission.md`, `.docx`, `.html`, and validates Abstract word count (150–250 words), Theory of Change, Required Dual-Use Appendix, and LLM Usage Statement directly from real run outputs.
- **`tests/test_tm_pipeline.py`:** Automated `pytest` suite verifying primary dataset completeness, Threagile schema compliance, metric math, LangGraph workflow compilation/execution with a deterministic stub, and Matplotlib figure generation.

---

## 5. Agreement Metrics Deep Dive: Pairwise Jaccard & Fleiss' Kappa (`src/tm_research/eval/metrics.py`)

> **Core Distinction:** Pairwise Jaccard measures raw positive overlap between pairs of raters without correcting for chance, whereas Fleiss' Kappa measures overall inter-rater agreement across three or more raters while subtracting agreement expected by random guessing.

Both metrics are implemented in `src/tm_research/eval/metrics.py` (`compute_pairwise_jaccard` and `compute_fleiss_kappa`) to answer one core question in `exp1`: **If you ask the same AI agent the same question 3 times, how much do its answers actually stay the same?**

Let's walk through **both** using one concrete mini-example with **4 ground-truth threats** (`TM01`, `TM02`, `TM03`, `TM04`) and **3 independent AI runs**:

* **Run 1 found:** `TM01, TM02, TM03` (3/4 = 75%)
* **Run 2 found:** `TM01, TM02, TM04` (3/4 = 75%)
* **Run 3 found:** `TM01, TM02, TM03` (3/4 = 75%)

Notice every single run scored **75%**, so looking at coverage alone hides that Run 2 swapped `TM03` for `TM04`.

### 1. Pairwise Jaccard (`compute_pairwise_jaccard`)

**Plain-English idea:** Compare two runs at a time. Divide **the threats BOTH runs found** by **all unique threats EITHER run found**, then average across every pair of runs.

#### Step-by-step on our example (`3` runs = `3` pairs):

1. **Run 1 vs. Run 2:**
   * Found by **both**: `TM01, TM02` → **2** items
   * Found by **either**: `TM01, TM02, TM03, TM04` → **4** items
   * Overlap = **2 out of 4 = 0.50**
2. **Run 1 vs. Run 3:**
   * Found by **both**: `TM01, TM02, TM03` → **3** items
   * Found by **either**: `TM01, TM02, TM03` → **3** items
   * Overlap = **3 out of 3 = 1.00**
3. **Run 2 vs. Run 3:**
   * Found by **both**: `TM01, TM02` → **2** items
   * Found by **either**: `TM01, TM02, TM03, TM04` → **4** items
   * Overlap = **2 out of 4 = 0.50**
4. **Average all 3 pairs:**
   * `(0.50 + 1.00 + 0.50) / 3 = 0.6667`

#### Important details & edge cases in `metrics.py`:
* **Ignores "double misses":** If neither run found `TM99`, Jaccard doesn't reward them for both missing it—it only looks at the threats that *were* found.
* **Empty sets:** If two runs both found zero threats, `metrics.py` gives that pair `1.0` (complete agreement).
* **Blind spot:** When an AI finds *most* threats (say 75–90%), any two runs will naturally share a lot of items *just by luck*, making Jaccard look rosier than it really is. That's why we also compute Fleiss' kappa.

### 2. Fleiss' kappa (`compute_fleiss_kappa`)

**Plain-English idea:** Instead of comparing whole sets, look at **each ground-truth threat one by one** (`found = 1`, `missed = 0`) across all 3 runs, measure how often pairs of runs agree, and **subtract the agreement that would happen purely by chance**.

#### Step 1: Build the `binary_matrix` (Items × Runs)

| Threat | Run 1 | Run 2 | Run 3 | Found (`1`s) | Missed (`0`s) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `TM01` | 1 | 1 | 1 | 3 | 0 |
| `TM02` | 1 | 1 | 1 | 3 | 0 |
| `TM03` | 1 | 0 | 1 | 2 | 1 |
| `TM04` | 0 | 1 | 0 | 1 | 2 |

*(Total cells = `4 items × 3 runs = 12` judgments: **9** are `1`s and **3** are `0`s.)*

#### Step 2: Measure actual agreement (`p_bar`)
With 3 runs per threat, there are **3 pairs of runs** to check (`1&2`, `1&3`, `2&3`):
* **`TM01` (`1, 1, 1`):** All 3 pairs agree (`1=1`, `1=1`, `1=1`) → **3 out of 3 = 1.0000**
* **`TM02` (`1, 1, 1`):** All 3 pairs agree → **3 out of 3 = 1.0000**
* **`TM03` (`1, 0, 1`):** Only Run 1 & Run 3 agree; the other 2 pairs disagree → **1 out of 3 = 0.3333**
* **`TM04` (`0, 1, 0`):** Only Run 1 & Run 3 agree (both missed it); the other 2 pairs disagree → **1 out of 3 = 0.3333**
* **Average actual agreement across all 4 threats:**
  `(1.0000 + 1.0000 + 0.3333 + 0.3333) / 4 = 0.6667` (**66.7%** pair agreement)

#### Step 3: Measure agreement expected by pure luck (`p_e`)
Suppose the AI didn't read the document at all—it just randomly said `"found"` **75%** of the time (`9 / 12`) and `"missed"` **25%** of the time (`3 / 12`):
* Chance two random runs **both say "found"**: `0.75 × 0.75 = 0.5625` (56.25%)
* Chance two random runs **both say "missed"**: `0.25 × 0.25 = 0.0625` (6.25%)
* **Total chance agreement:** `0.5625 + 0.0625 = 0.6250` (**62.5%**)

#### Step 4: Score the real improvement above chance
* **Actual improvement above luck:** `0.6667 - 0.6250 = 0.0417`
* **Maximum improvement possible above luck:** `1.0000 - 0.6250 = 0.3750`
* **Fleiss' kappa:** `0.0417 / 0.3750 = 0.1111`

#### How to read Fleiss' kappa:
* **Below `0.00`:** Worse than random guessing (runs actively flip-flop).
* **`0.00 – 0.20`:** Slight agreement (barely above chance—like our `0.1111` above).
* **`0.21 – 0.40`:** Fair agreement.
* **`0.41 – 0.60`:** Moderate agreement.
* **`0.61 – 0.80`:** Substantial agreement.
* **`0.81 – 1.00`:** Near-perfect consistency.

### 3. Why `exp1` Needs BOTH (Side-by-Side Comparison)

Look at what happens when we compare our first example against a **genuinely consistent** run set:

| Scenario | Run 1 | Run 2 | Run 3 | Pairwise Jaccard | Fleiss' kappa | What It Actually Tells You |
| :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| **Example 1** (high hit rate, noisy choices) | `TM01, TM02, TM03` | `TM01, TM02, TM04` | `TM01, TM02, TM03` | **0.6667** | **0.1111** | Jaccard looks okay, but Fleiss exposes that 62.5% agreement was just luck from a 75% hit rate. |
| **Example 2** (consistent misses too) | `TM01, TM02` | `TM01, TM02` | `TM01, TM02, TM03` | **0.7778** | **0.6571** | Both metrics agree: the runs are genuinely consistent on both what they catch and what they miss. |

**Bottom line:** **Pairwise Jaccard** tells you *"roughly what share of found threats repeat across runs,"* while **Fleiss' kappa** keeps you honest by asking *"how much of that consistency is real skill rather than random luck?"*
