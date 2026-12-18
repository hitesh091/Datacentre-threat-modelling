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
- **Purpose:** Unified LLM provider layer powering all LangGraph nodes with rate-limit protection, checkpointing, and cost telemetry.
- **Key Components:**
  1. **`UsageTracker`:** Thread-safe logger recording input/output tokens, latency (seconds), and normalized USD cost per experiment & architecture (`MODEL_PRICING_PER_1M`), warning once on unknown model names instead of silent default billing.
  2. **`RateLimiter`:** Token-spacing throttle (`TM_RPM_LIMIT`) plus exponential backoff (`tenacity`) on HTTP `429 RESOURCE_EXHAUSTED` responses so free-tier API keys and Google AI Pro OAuth pools run reliably.
  3. **`GeminiCLIChatModel(BaseChatModel)`:** Custom LangChain chat wrapper that invokes `@google/gemini-cli` (`gemini -m <model> -p <prompt> --output-format json`) so Google AI Pro subscribers can execute LangGraph workflows via Google OAuth login.
  4. **`build_chat_model()` & `invoke_structured()`:** Selects either `ChatGoogleGenerativeAI` (`google_ai_studio`) or `GeminiCLIChatModel` (`gemini_cli`), tries native `.with_structured_output(schema)`, and falls back to strict JSON-Schema prompting + Pydantic validation + 1 self-repair call (including schema-token estimation when provider usage metadata is omitted).
  5. **`prepare_doc_context()` & Checkpointing (`load_checkpoint` / `save_checkpoint`):** Replaces silent slicing with explicit truncation warnings and supports atomic per-run JSON checkpointing under `results/runs/.checkpoints/`.

---

## 3. The Five LangGraph Agentic Workflows (`src/tm_research/agents/`)

> **Run Scope Note (Stub vs. Live Data):** Sections below distinguish **[CODE ARCHITECTURE]** (the real LangGraph pipelines), **[DRY-RUN STUB TELEMETRY]** (deterministic offline verification via `DryRunStubLLM` in `scripts/dryrun_all.py`: `118` calls, `615,929` tokens, `$1.263811` normalized USD cost in `results/runs/usage_telemetry.json`), and **[ILLUSTRATIVE TOY EXAMPLE]** (`LS-1`..`LS-6` in `exp2`). Stub numbers validate pipeline wiring and scoring—**not** live model accuracy. Live Gemini runs (`scripts/run_all.py`) remain pending.

### `exp1_reference_benchmark.py` (Screenshot Q1)
- **Graph Topologies (`StateGraph(Exp1State)`):**
  - `single_prompt`: `START -> generate -> END`
  - `stride_checklist`: `START -> control_plane_stride -> worker_stride -> END`
  - `generator_reviewer`: `START -> generator -> reviewer --(needs_revision & revision_count < 1)--> refiner -> END` (else `--(done)--> END`)
- **Evaluation:** Runs `N` repeated passes (`n_runs=3`) per model & setup over `k8s_public_arch_docs.md`, scores coverage against the 17 held-out Trail of Bits findings that human auditors found, computes repeated-run **Pairwise Jaccard** & **Fleiss' kappa**, and exports all unmatched threats to `exp1_extra_threats_hand_audit.csv` for manual `invalid_rate` inspection.
- **Results / Findings ([DRY-RUN STUB TELEMETRY], 36 calls):** Adding a structured review pass (`generator_reviewer`) consistently beat `single_prompt` and `stride_checklist` on held-out recall:

  | Model (Dry-Run Stub) | Setup | Mean Coverage (Hits/17) | Std Dev | Pairwise Jaccard | Fleiss' κappa |
  | :--- | :--- | :---: | :---: | :---: | :---: |
  | `gemini-3.8-flash-dryrun` | `single_prompt` | 29.4% (`[6, 4, 5]/17`) | 4.8% | 0.7667 | 0.8111 |
  | `gemini-3.8-flash-dryrun` | `stride_checklist` | 39.2% (`[7, 7, 6]/17`) | 2.8% | 0.9048 | 0.9177 |
  | `gemini-3.8-flash-dryrun` | `generator_reviewer` | **56.9%** (`[10, 9, 10]/17`) | 2.8% | 0.9333 | 0.9201 |
  | `gemini-4-hydrogen-dryrun` | `single_prompt` | 47.1% (`[9, 7, 8]/17`) | 4.8% | 0.8472 | 0.8426 |
  | `gemini-4-hydrogen-dryrun` | `stride_checklist` | 51.0% (`[9, 9, 8]/17`) | 2.8% | 0.9259 | 0.9215 |
  | `gemini-4-hydrogen-dryrun` | `generator_reviewer` | **86.3%** (`[15, 14, 15]/17`) | 2.8% | 0.9556 | 0.8344 |

- **Outcome (Answering All 3 Q1 Sub-Questions — Offline Dry Run; Live Gemini Pending):**
  1. **How much of the held-out list (`17` Trail of Bits findings) does each find?**
     - `gemini-3.8-flash-dryrun`: `29.4%` (`single_prompt`) → `39.2%` (`stride_checklist`) → **`56.9%`** (`generator_reviewer`).
     - `gemini-4-hydrogen-dryrun`: `47.1%` (`single_prompt`) → `51.0%` (`stride_checklist`) → **`86.3%`** (`generator_reviewer`).
  2. **How many of its other threats turn out invalid when checked by hand?**
     - Exports **23 unmatched Run-1 predictions** to `exp1_extra_threats_hand_audit.csv` (`1` / `7` / `3` for `3.8-flash-dryrun` and `1` / `9` / `2` for `4-hydrogen-dryrun` across `single_prompt` / `stride_checklist` / `generator_reviewer`).
     - Actual `invalid_rate` (`VALID_NOVEL | DUPLICATE | INVALID_HALLUCINATED`) is computed via `scripts/score_audits.py` once human verdicts are filled in on live Gemini outputs.
  3. **How much do repeated runs (`N=3`) agree?**
     - Structured setups reach Pairwise Jaccard up to **`0.9333`** on `3.8-flash-dryrun` (`0.8472`–`0.9556` on `4-hydrogen-dryrun`), with Fleiss' κ between **`0.8111` and `0.9215`** (`exp1_results.json`, `fig1_exp1_coverage_agreement.png`).
- **Known Limitations & Guardrails:**
  - *Lexical matching caveats:* `match_predictions_to_reference()` uses plural-normalized TF-IDF + Jaccard rather than semantic embeddings; precision/recall on extra threats still requires grading `exp1_extra_threats_hand_audit.csv`.
  - *Small sample size (`n_runs=3`):* Default 3 runs limit statistical confidence intervals; increase `--n-runs` for live significance testing. Checkpointing (`resume=True`) and `prepare_doc_context()` warnings prevent silent truncation or lost runs.

### `exp2_stpa_sec_vs_stride.py` (Screenshot Q2)
- **Graph Topologies:**
  - `stride_baseline`: Two-pass STRIDE baseline covering digital/machine and socio-physical streams (`START -> stride_digital -> stride_socio_physical -> END`).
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
       - *Blinded LLM judge (`temperature=0.1`, configurable `--judge-model`):* Compares anonymized `Scenario Set A` vs. `Threat Set B` (supporting a separate cross-model `judge_model` to reduce self-judging bias), mapping each `scenario_id` to any matching `threat_id`s—leaving the list empty (`[]`) **only** when Set B genuinely missed that mechanism.
       - *Uniqueness rule:* `equivalent_stride_threat_ids == []` marks `missed_by_component_stride = True` (unique).
    3. **Check 2 — Fallback & Reference: Automated Word/Phrase Overlap (`match_predictions_to_reference`):** `match_predictions_to_reference()` (`src/tm_research/eval/metrics.py`) checks whether each STPA-Sec scenario shares enough keywords/phrases with a STRIDE threat (TF-IDF cosine `>= 0.22` or content-word Jaccard `>= 0.25`), enforcing **1-to-1 matching** so one broad statement can't match multiple threats.
    4. **How Check 1 & Check 2 fit together (Check 1 does NOT build on Check 2):** Both checks run completely independently on the same two threat lists (Check 1 never sees Check 2's scores). **Check 1** acts as the primary judge for `unique_vs_stride`, while **Check 2** serves two supporting roles: a safety fallback (if Check 1 omits a `scenario_id`, it uses `tfidf_matched_indices`) and a separate deterministic reference count (`tfidf_overlap_count`) to compare semantic vs. lexical overlap.

  - **[ILLUSTRATIVE TOY EXAMPLE — NOT ACTUAL RUN DATA] 6-Scenario Walkthrough (Check 1 vs. Check 2):**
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
- **Results / Findings (Offline Dry Run, 14 calls):** `stpa_sec` surfaced `63.6%`–`69.2%` unique cross-stream `"no broken part"` scenarios (such as cumulative weight leakage across individually authorized bandwidth windows) missed by component STRIDE:

  | Model (Dry-Run Stub) | STRIDE Threats | STPA-Sec (Losses/Hazards/Loops/UCAs) | STPA-Sec Scenarios | Unique vs. STRIDE | "No Broken Part" Paths |
  | :--- | :---: | :---: | :---: | :---: | :---: |
  | `gemini-3.8-flash-dryrun` | 10 | `4 / 6 / 8 / 10` | 11 | **7 (`63.6%`)** | 8 |
  | `gemini-4-hydrogen-dryrun` | 11 | `4 / 6 / 8 / 10` | 13 | **9 (`69.2%`)** | 10 |

  - **Main takeaway:** Normal STRIDE caught ordinary component bugs (`LS-09`, `LS-10`, `LS-11`) plus the TEMPEST power side-channel (`LS-05`), while every unique path STPA-Sec uncovered (`7` on Flash, `9` on Hydrogen) was a `"no broken part"` timing or cross-team interaction flaw that component checklists miss.

- **Outcome (Answering Both Q2 Sub-Questions — Offline Dry Run; Live Gemini Pending):**
  1. **Can an LLM run STPA-Sec on a notional reference system (`sl5_notional_facility.md`)?**
     - Structurally verified via the 4-stage sequential LangGraph workflow (`Losses/Hazards -> Control Structure -> 4-Guideword UCAs -> Loss Scenarios`), generating `4` losses, `6` hazards, `8` cross-stream control loops, `10` UCAs, and `11`–`13` schema-valid causal loss scenarios in the offline dry run.
     - Live Gemini inference (`scripts/run_all.py --experiments exp2`) remains pending to measure real-model accuracy/consistency without human-in-the-loop correction (Qi et al., 2025).
  2. **Does it find attack paths that a STRIDE threat model of the same system misses?**
     - In the dry run, **`63.6%`** (`7/11` on `gemini-3.8-flash-dryrun`) and **`69.2%`** (`9/13` on `gemini-4-hydrogen-dryrun`) of STPA-Sec scenarios were unique paths missed by 2-pass STRIDE (`10`–`11` threats)—every one flagged as a `"no broken part"` interaction/timing path (such as cumulative weight leakage across valid per-minute bandwidth windows while all components operate per spec; `exp2_results.json`, `fig2_exp2_stpa_vs_stride.png`).
- **Known Limitations & Guardrails:**
  - *Judge bias & single-run variance:* `_compare_stpa_against_stride` defaults to the evaluated model if `--judge-model` is not supplied (`self_judged: true`), and `exp2` runs once per model (`n=1`). Records `semantic_vs_tfidf_agreement` alongside `judge_model` so disagreement between semantic and lexical checks is auditable.

### `exp3_threagile_extractor.py` (Screenshot Q3)
- **Graph Topology (Cyclic Extraction + Repair):**
  `START -> extract -> validate --(if schema errors OR physical-entity leaks and retries < 2)--> repair -> validate -> END`
- **What happens inside:**
  - `extract_node` prompts the LLM to populate `ThreagileModelPlan` while explicitly separating physical buildings/guards/staff into `excluded_physical_or_human_entities`.
  - `_plan_to_threagile_dict` compiles the Pydantic model into Threagile YAML.
  - `validate_node` checks schema structure, dangling target/asset IDs, and physical/human keyword leaks.
  - `run_exp3` evaluates the final YAML against hand-written Kubernetes and SL5 ground-truth YAML models (`Precision`, `Recall`, `F1` across `data_assets`, `technical_assets`, `trust_boundaries`, `communication_links`).
- **How the Repair Retry Works (`retries < 2`):**
  - `extract_node` runs once (`retries = 0`); if `validate_node` reports zero schema `errors` and zero `non_software_leaks`, `repair_node` is skipped completely (`retries_used = 0`).
  - If either fails and `retries < 2`, `repair_node` feeds the validator's errors/warnings back to the LLM, recompiles `yaml_dict`, increments `retries`, and re-runs `validate_node` (so `Schema Valid` in the table reflects the **final post-repair** check, not pass 1).
  - *Why `Repair Retries = 1` in the dry run:* `DryRunStubLLM` intentionally injects one pass-1 physical/human leak (`cluster-personnel` / `scif-mantrap-door`) so the `validate -> repair -> validate` cycle is genuinely exercised rather than bypassed.
- **How Scoring Works (`score_threagile_against_ground_truth` in `src/tm_research/eval/metrics.py`):**
  1. **Pull 4 string lists from both `pred_yaml` and `gt_yaml` (Ground truth yaml):** Dictionary keys for `data_assets`, `technical_assets`, and `trust_boundaries`, plus formatted flow strings (`"{src} to {tgt} {link_name} {protocol}"`) for `communication_links` (ignoring boilerplate fields like `machine` or `owner`).
  2. **Fuzzy 1-to-1 matching (`_prf` → `match_predictions_to_reference`):** Replaces `-` with spaces and matches each predicted item to at most one ground-truth item if TF-IDF cosine `>= 0.25` **or** content-word Jaccard `>= 0.33` (so minor naming differences like `k8s-api-server` vs. `kube-apiserver` still match, without letting one broad item claim multiple targets).
  3. **Precision, Recall, F1 & Macro F1:** Calculated separately for each of the 4 buckets (`data_assets`, `technical_assets`, `trust_boundaries`, and `communication_links`):
     - `precision = matched / pred_count` — catches hallucinated, over-split, or out-of-scope entities by measuring how many predicted items belong in the reference model.
     - `recall = matched / gt_count` — directly answers Q3 ("what share of a hand-written model does it get right?") by measuring ground-truth coverage.
     - `f1 = 2 * precision * recall / (precision + recall)` — balances completeness against noise so a model cannot game recall by spamming items or precision by listing only one obvious item.
     - `macro_f1` = unweighted average of the 4 bucket F1 scores (`data_assets`, `technical_assets`, `trust_boundaries`, `communication_links`) — gives each structural layer equal weight so larger buckets (links/assets) do not drown out smaller ones (boundaries).
     - `structural_fidelity` (`overall_fidelity`): Averages `asset_type_accuracy` (`process | external-entity | datastore`), `boundary_membership_accuracy` (Jaccard on `technical_assets_inside`), and `link_attribute_accuracy` (protocol + `data_assets_sent` overlap) so ID-only F1 `1.0` cannot mask wrong boundaries or protocols.
  4. **Mini-Example (`sl5_ai_facility` on `gemini-3.8-flash-dryrun`):** `pred_yaml` found `3` of `4` `data_assets` (missing `signed-ml-code`): `precision = 3/3 = 1.0`, `recall = 3/4 = 0.75`, `f1 = 0.8571`. Averaged with Tech (`0.9231`), Boundary (`1.0`), and Flow (`0.9091`), `macro_f1 = 0.9223` (`structural_fidelity = 0.963`).
- **Results / Findings ([DRY-RUN STUB TELEMETRY], 8 calls):** All runs triggered the `validate -> repair -> validate` loop (`retries_used = 1`) on pass 1 to strip leaked physical/human items (`cluster-personnel`, `scif-mantrap-door`), achieving `100%` schema validity (`0` leaks) against `threagile_schema.json`:

  | Model (Dry-Run Stub) | Benchmark System | Schema Valid | Repair Retries | Non-SW Leaks | Data F1 | Tech F1 | Boundary F1 | Flow F1 | Macro F1 | Structural Fidelity |
  | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
  | `gemini-3.8-flash-dryrun` | `kubernetes_v1_13` | True | 1 | 0 | 1.000 | 0.875 | 1.000 | 0.875 | **0.938** | 0.941 |
  | `gemini-3.8-flash-dryrun` | `sl5_ai_facility` | True | 1 | 0 | 0.857 | 0.923 | 1.000 | 0.909 | **0.922** | 0.963 |
  | `gemini-4-hydrogen-dryrun` | `kubernetes_v1_13` | True | 1 | 0 | 1.000 | 1.000 | 1.000 | 1.000 | **1.000** | 1.000 |
  | `gemini-4-hydrogen-dryrun` | `sl5_ai_facility` | True | 1 | 0 | 1.000 | 1.000 | 1.000 | 1.000 | **1.000** | 0.972 |

- **Outcome:** Produces schema-verified Threagile YAML models, entity-level F1 + `structural_fidelity` metrics (`exp3_results.json`), and `fig3_exp3_threagile_f1.png`, showing the automated validation-and-repair loop reliably enforces Threagile's software/network boundary.
- **Known Limitations & Guardrails:**
  - *Valid-JSON repair compaction (`_compact_plan_json`):* Repair prompts compact long descriptions rather than slicing JSON mid-string, preventing malformed JSON on large systems.
  - *Negation-aware description leak scanning:* `validate_threagile_model()` checks both asset keys and non-negated physical/human phrases inside `description` (`facility-gatekeeper` with `"human guard"` is caught; `"no human guard"` is not).
  - *Extracted security posture:* `ThreagileTechnicalAsset` captures `encryption`, `confidentiality`, `integrity`, `availability`, and `multi_tenant` (defaulting safely when omitted by stubs; `structural_fidelity` on `4-hydrogen-dryrun` SL5 caught a `0.972` protocol mismatch masked by `1.000` Macro F1).

### `exp4_sl5_rand_mapper.py` (Screenshot Q4)
> **In plain English:** Can an AI play the role of a security auditor to cross-reference a "defense checklist" against an "attack checklist," show its work step by step, and spot what defenses are missing?

- **Graph Topology (Iterative Family Loop + Auditor):**
  `START -> map_family --(next family if current_idx < 12)--> map_family -> audit_icd_and_gaps -> END`
- **What happens inside (Cross-Referencing Defense Controls vs. Attack Vectors):**
  - **Two checklists compared:** Maps the **66 SL5 defenses** (60 NIST SP 800-53 overlay controls + 6 ICD 705 facility rules) onto **RAND's 38 model-weight attack vectors** (`V01`–`V38`).
  - **1. Map controls → attacks (family by family):** Processes the 60 SL5 controls across 12 families (`AC`–`SI`, avoiding 60-control context overload) plus the 6 ICD 705 blocks, tagging each link with `coverage_strength` (`direct | partial | indirect`), `rationale`, and `confidence`.
  - **2. Separate deliberate exclusions from real gaps:** Lists every RAND vector lacking `direct` coverage and classifies whether it is a deliberate SL5 v0.1 long-lead-time scope choice (e.g., short-lead API/runtime attacks) or a genuine blind spot (`exp4_results.json`).
  - **3. Measure where the AI goes wrong:** Exports the full auditable table (`exp4_<model>_mapping_matrix.csv`) alongside a **30-row stratified sample** (`exp4_<model>_random_audit_sample.csv`) with blank `human_verdict` columns (`CORRECT | FALSE_POSITIVE | OVERSTATED | WRONG_VECTOR`) for expert error-rate checking.
- **Where LLMs Go Wrong & How `exp4` Catches It:**
  - *Overstating weak links (`OVERSTATED`):* Labeling broad governance/detection controls (`PM-12`, `IR-4`) as `direct` blocks; mitigated by only counting `direct` hits as covered in `audit_icd_and_gaps_node` and stratifying `sample_mappings_for_human_audit` across `coverage_strength`.
  - *Wishful/confused mappings (`FALSE_POSITIVE` / `WRONG_VECTOR`):* Keyword-matching on-prem controls onto API attacks (`V19`/`V20`) or mixing similar vectors (`V01` vs. `V02`, `V34`–`V36`); surfaced in the 30-row expert audit sheet.
  - *Scope vs. gap confusion:* Treating intentional SL5 v0.1 long-lead omissions as blind spots; separated explicitly into `deliberate_short_lead_time_exclusion`, `partial_residual_gap`, and `uncovered_gap` (`GapAuditResult`).
  - *Hallucinated IDs & long-context drops:* Mitigated by looping over 12 families (`map_family_node`) and stripping/logging any ID outside `V01`–`V38` (`invalid_vector_links_dropped`).
- **Results / Findings ([DRY-RUN STUB TELEMETRY], 38 calls):** Mapped all **66** defensive controls (`60` SL5 + `6` ICD 705, chunked to `<= 6` controls per call for large families `AC`, `SR`, `SC`, `SI`) onto RAND's **38** attack vectors, isolating the **11** vectors lacking direct v0.1 coverage:

  | Model (Dry-Run Stub) | Controls Mapped | Total Links | Direct Coverage (/38) | Any Coverage (/38) | Completely Uncovered | Gap Breakdown (11 lacking direct hit) |
  | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
  | `gemini-3.8-flash-dryrun` | 66 | 119 | **27 / 38** | 31 / 38 | 7 | `2` uncovered (`V19, V20`), `4` partial-residual (`V03, V04, V10, V26`), `5` scope-excluded (`V02, V05, V29, V30, V37`) |
  | `gemini-4-hydrogen-dryrun` | 66 | 315 | **27 / 38** | 32 / 38 | 6 | `2` uncovered (`V19, V20`), `4` partial-residual (`V03, V04, V10, V26`), `5` scope-excluded (`V02, V05, V29, V30, V37`) |

  - **What `Total Links` means:** `total_mapping_links` (`exp4_sl5_rand_mapper.py#L329`) is the total count of valid `(control_id, vector_id)` mapping rows generated across all `66` controls (`60` SL5 + `6` ICD 705)—which is also the exact number of rows written into `exp4_<model>_mapping_matrix.csv`. Because the relationship is many-to-many (one control can mitigate several RAND vectors, and one RAND vector can be mitigated by several controls), `Total Links` (`119` / `315`) is larger than both `66` controls and `38` vectors.

- **Outcome:** Generates the full auditable coverage matrix (`exp4_results.json`, `exp4_<model>_mapping_matrix.csv`), `fig4_exp4_sl5_rand_heatmap.png`, and a stratified 30-row human audit sheet (`exp4_<model>_random_audit_sample.csv`) scored via `scripts/score_audits.py` once live runs are graded.
- **Key Takeaway (Making Control-to-Threat Mapping Auditable):**
  - *Workflow design:* Splitting 66 controls across 12 families + requiring graded `direct | partial | indirect` strength + rationales turns a noisy one-shot LLM dump into a verifiable compliance matrix.
  - *SL5 v0.1 security picture (dry run):* SL5 + ICD 705 directly covers long-lead-time physical, cryptographic, supply-chain, and personnel vectors (`27/38`), while the remaining `11` split into deliberate short-lead exclusions, partial-residual risks (`V03, V04, V10, V26`), and genuine AI-specific gaps like API extraction/distillation (`V19, V20`).
  - *Built-in skepticism:* Because LLMs can still overstate weak controls or confuse vector IDs, the pipeline pairs automated gap auditing with a 30-row stratified human audit sample to measure the actual mapping error rate on live runs.

### `exp5_attack_trees_bakeoff.py` (Screenshot Q5 + Architecture Bake-Off)
> **In plain English:** If you ask AI agents to brainstorm all the ways an attacker could steal AI model weights from a data center, does a multi-agent setup (like one agent drafting an "attack tree" and a second agent critiquing/expanding it) catch real threats that a single AI prompt misses?

- **How the Test Works (Zero Answer-Key Leakage):**
  - **What's an attack tree?** A branching diagram starting with one goal at the top (*"Steal AI model weights"*) and splitting into every step/path an attacker could take to pull it off.
  - **Why add a Critic & withhold the 38 answers:** Generators are given **only RAND's 9 broad category names** (never the 38 specific vector names, preventing test leakage), while `evidence_critic_node` labels every branch `documented | plausible | speculative` without deleting speculative ideas.
  - **How it's graded:** Each topology's final tree is scored against RAND's held-out **38 attack vectors** (`RAND-38 Coverage`) alongside total tokens and USD cost.
- **Graph Topologies Compared on the Exact Same Task:**
  1. `single_prompt`: `START -> single_prompt -> END`
  2. `plan_and_execute`: `START -> planner -> executor -> END`
  3. `generator_critic` (*Attack Trees That Argue Back*): `START -> generator -> critic -> refiner -> critic -> END`
  4. `domain_specialists` (D-CIPHER pattern): `START -> planner -> [exec_cyber_ai || exec_phys_supply_humint] -> critic_merge -> END`
- **Evaluation (`run_exp5`):**
  1. **RAND-38 Recall (`match_predictions_to_reference` in `src/tm_research/eval/metrics.py`):** Formats each generated tree node as `"{category} - {title}: {mechanism_summary}"` and matches it 1-to-1 against the 38 held-out RAND vector descriptions (`"{category} - {name}: {appendix_a_excerpt[:300]}"` from `rand_38_vectors.json`) using TF-IDF cosine `>= 0.18` or content-token Jaccard `>= 0.20`, returning `rand_coverage` and `matched_vector_count / 38`.
  2. **Evidence-Label Audit:** Counts how many nodes `evidence_critic_node` preserved under each tag (`documented`, `plausible`, `speculative`) to verify zero speculative pruning.
  3. **Cost & Latency Telemetry:** Sums `total_tokens`, `estimated_cost_usd`, and `total_latency_s` across every LLM call made for that architecture (`tracker.calls`) to plot the Quality-vs.-Cost Pareto frontier (`fig5_exp5_bakeoff_pareto.png`), and exports Mermaid trees (`.mmd`) for `generator_critic` and `domain_specialists`.
- **Results / Findings ([DRY-RUN STUB TELEMETRY], 22 calls):** The non-destructive Critic kept `100%` of plausible and speculative branches, and `domain_specialists` beat `generator_critic` coverage while using ~16%–22% fewer tokens:

  | Model (Dry-Run Stub) | Architecture | Tree Nodes | RAND-38 Coverage (Hits) | Evidence Labels (`Doc/Plaus/Spec`) | Total Tokens | Norm. Cost (USD) |
  | :--- | :--- | :---: | :---: | :---: | :---: | :---: |
  | `gemini-3.8-flash-dryrun` | `single_prompt` | 21 | 34.2% (`13/38`) | `17 / 3 / 1` | 2,248 | $0.0075 |
  | `gemini-3.8-flash-dryrun` | `plan_and_execute` | 25 | 42.1% (`16/38`) | `20 / 4 / 1` | 3,155 | $0.0096 |
  | `gemini-3.8-flash-dryrun` | `generator_critic` | 29 | 52.6% (`20/38`) | `20 / 6 / 3` | 15,046 | $0.0340 |
  | `gemini-3.8-flash-dryrun` | `domain_specialists` | 38 | **60.5%** (`23/38`) | `26 / 11 / 1` | 12,608 | $0.0310 |
  | `gemini-4-hydrogen-dryrun` | `single_prompt` | 24 | 39.5% (`15/38`) | `19 / 4 / 1` | 2,660 | $0.0174 |
  | `gemini-4-hydrogen-dryrun` | `plan_and_execute` | 30 | 50.0% (`19/38`) | `24 / 5 / 1` | 3,899 | $0.0235 |
  | `gemini-4-hydrogen-dryrun` | `generator_critic` | 39 | 65.8% (`25/38`) | `24 / 11 / 4` | 19,212 | $0.0876 |
  | `gemini-4-hydrogen-dryrun` | `domain_specialists` | 44 | **71.1%** (`27/38`) | `27 / 12 / 5` | 15,012 | $0.0735 |

- **Outcome:** Outputs evidence-tagged Mermaid attack trees (`.mmd`), token-cost Pareto telemetry (`exp5_results.json`), and `fig5_exp5_bakeoff_pareto.png`, identifying the specialized D-CIPHER planner-executor split as the highest recall-per-token topology for live testing.
- **Key Takeaway (Structure Beats Single-Pass Prompting — With Specialization Winning the Cost/Quality Tradeoff):**
  - *Multi-agent structure unlocks missed paths:* In the offline dry run, moving from a single prompt to multi-step topologies boosted RAND-38 recall from `34.2% → 60.5%` (`3.8-flash-dryrun`) and `39.5% → 71.1%` (`4-hydrogen-dryrun`) even with zero vector names leaked.
  - *Non-destructive critique keeps speculative value:* Because `evidence_critic_node` labels rather than deletes branches (`documented | plausible | speculative`), plausible/speculative ideas survive for human review instead of being filtered out prematurely.
  - *Domain-split executors beat brute-force loops:* `domain_specialists` outperformed `generator_critic` on recall (`+5.3%` to `+7.9%`) **and** used ~16%–22% fewer tokens because it fans out cyber/AI vs. physical/supply-chain/HUMINT upfront in parallel and runs the Critic only once at the end (whereas `generator_critic` runs the Critic twice). Live Gemini runs (`scripts/run_all.py --experiments exp5`) remain pending to confirm this Pareto curve on real inference.
- **Known Limitations & Guardrails:**
  - *Citation verification (`_verify_citations`):* Any `"documented"` node whose `evidence_citation` lacks a recognized source marker from `PUBLIC_EVIDENCE_DIGEST` is automatically downgraded to `"plausible"` and logged via `unverified_citations_downgraded`.
  - *Semantic routing & tree connectivity:* `_split_categories_for_specialists()` routes by category semantics rather than fixed list indices, and `_tree_to_mermaid()` anchors any missing `parent_id` to `ROOT` instead of dropping edges.

---

## 4. Metrics, Plotting & Report Automation (`src/tm_research/eval/` & `scripts/`)

- **`src/tm_research/eval/metrics.py`:** Pure Python + NumPy implementation of plural-normalized unigram+bigram TF-IDF cosine similarity + token Jaccard matching, Pairwise Jaccard, exact Fleiss' kappa, Threagile referential integrity, negation-aware leak detection, `structural_fidelity` + F1 scoring, stratified random sampling, and graded CSV audit summarization.
- **`src/tm_research/eval/plots.py`:** Pure Matplotlib 300 DPI generator outputting numbered Figures 1–5 from real run JSONs (`results/figures/`).
- **`scripts/run_all.py`:** Unified CLI entrypoint supporting `--experiments`, `--models`, `--provider`, `--n-runs`, `--rpm`, `--judge-model`, and `--no-resume` (per-run JSON checkpointing + incremental `usage_telemetry.json` flushing).
- **`scripts/score_audits.py`:** Reads graded `exp1_extra_threats_hand_audit.csv` and `exp4_*_random_audit_sample.csv` files and computes `invalid_rate` and `mapping_error_rate` into `results/runs/human_audit_summary.json`.
- **`scripts/build_report.py`:** Compiles `report/Apart_Track2_Submission.md`, `.docx`, `.html`, and validates Abstract word count (150–250 words), Theory of Change, Required Dual-Use Appendix, and LLM Usage Statement directly from real run outputs.
- **`tests/test_tm_pipeline.py`:** Automated 11-test `pytest` suite verifying primary dataset completeness, Threagile schema & leak guardrails, `structural_fidelity`, metric math, parallel/cyclic LangGraph execution, JSON compaction, citation verification, graded CSV scoring, checkpoint resume, and Matplotlib figure generation.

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
