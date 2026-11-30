# SL5-ThreatBench: A Plain-English Research Paper & Engineering Guide for Track 2 Threat Modelling

> **Apart Research × Security Level 5 (SL5) Sprint — Track 2: Threat Modelling**  
> **Workspace:** `d:\Hitesh2\TM` | **Agent Stack:** LangGraph + LangChain + Gemini | **Data Policy:** 100% Public Primary Artifacts

---

## 1. Front Matter

### Abstract
Securing frontier AI data centres against top-priority nation-state adversaries (**Security Level 5 / SL5**) requires whole-system threat models spanning software, hardware accelerators, physical SCIF-grade facilities, supply chains, and insider personnel. Existing LLM threat-modelling tools focus predominantly on single-application STRIDE checklists and remain largely uncalibrated against held-out expert audits or physical-plus-digital security standards. **SL5-ThreatBench** is an open-source **LangGraph** evaluation suite answering all five Track 2 research questions using strictly public primary artifacts: (1) benchmarking `single_prompt`, `stride_checklist`, and `generator_reviewer` agents over repeated runs against the **17 held-out findings** of the 2019 Trail of Bits Kubernetes security audit; (2) contrasting 4-step **STPA-Sec** control-loop analysis against component **STRIDE** on a notional five-stream SL5 facility to uncover *"no broken part"* interaction flaws; (3) compiling public architecture documentation into schema-verified **Threagile YAML** while filtering out physical buildings and personnel; (4) mapping all **60 SL5 v0.1.3 controls** plus **6 ICD 705 facility blocks** onto **RAND's 38 model-weight attack vectors** with stratified human error-rate auditing; and (5) evaluating a non-destructive **Generator + Evidence-Critic** attack-tree workflow (*"attack trees that argue back"*) against three competing agent architectures on quality versus token cost. All datasets, unit tests, and submission pipelines are verified; live Gemini empirical metrics await API/OAuth execution via your Google AI Pro / Google AI Studio setup.

### Final Numbers at a Glance (Verified Corpus & Live Benchmark Status)

**A. Verified Primary Corpus & Pipeline Checks (Observed Locally)**

| Artifact / Check | Observed Verified Count | Source / Verification |
| :--- | :--- | :--- |
| Held-out Kubernetes Expert Threats (Q1) | **17 / 17 findings** (`TOB-K8S-TM01`–`TM17`), **0 leaks** in arch doc | [k8s_2019_audit_threats.json](data/processed/k8s_2019_audit_threats.json) |
| SL5 Standard v0.1.3 Controls & Facility (Q2, Q4) | **60 / 60 controls** (12 NIST families) + **6 ICD 705 blocks** | [sl5_60_controls.json](data/processed/sl5_60_controls.json) |
| RAND RR-A2849-1 Model-Weight Threats (Q4, Q5) | **38 / 38 vectors** across **9 categories** (**9** OC4/5-only vectors) | [rand_38_vectors.json](data/processed/rand_38_vectors.json) |
| Threagile Hand-Written Reference YAMLs (Q3) | K8s (**3** DA, **9** TA, **3** TB, **9** flows); SL5 (**4** DA, **7** TA, **3** TB, **6** flows); **0** schema errors | [threagile_k8s_ground_truth.yaml](data/processed/threagile_k8s_ground_truth.yaml), [threagile_sl5_ground_truth.yaml](data/processed/threagile_sl5_ground_truth.yaml) |
| Automated Verification Suite (`pytest`) | **5 / 5 tests passing** (3.57s–4.12s, offline stub graphs + 5 test plots) | [test_tm_pipeline.py](tests/test_tm_pipeline.py) |
| Apart Submission Report Validator | **199-word abstract** (target 150–250), **4 main pages** (cap 8), **5 PDF pages total** | [build_report.py](scripts/build_report.py) |

**B. Empirical Gemini Benchmark Numbers (`exp1`–`exp5`)**
- **Current Run Status:** `PENDING LIVE GEMINI RUN` (`results/runs/` contains only `.gitkeep` because no live `GEMINI_API_KEY` or `gemini` OAuth session is configured in this offline workspace).
- Once you run `scripts/run_all.py`, all live numbers (Coverage %, Hand-Checked Invalid Rate %, Fleiss' κ, STPA-Sec Unique %, Threagile Macro-F1, RAND-38 Gap Count, Mapping Error Rate %, and Cost-vs-Recall Pareto values) populate automatically into `results/runs/*.json`, `results/figures/fig1..fig5.png`, and `report/Apart_Track2_Submission.pdf`.

### Theory of Change: How This Verification Pipeline Defends Frontier AI Data Centres
Single-pass LLM threat models fail silently: they miss subtle default-configuration bugs, hallucinate threats that waste analyst time, ignore physical or organizational interactions, and delete speculative attack ideas prematurely. **SL5-ThreatBench** defends frontier AI data centres by shifting AI threat modelling from *unverified prose generation* to **mechanically checkable verification pipelines**:
1. **Separation of Proposal and Audit:** Every LangGraph pipeline separates drafting (`Generator` / `Extractor` / `Mapper`) from checking (`Reviewer` / `Schema Validator` / `Evidence Critic` / `Stratified Audit Sampler`).
2. **Assurance Step-by-Step:** Just as a formal proof lets a verifier catch a faulty step, our typed Pydantic schemas, Threagile referential-integrity repairs, row-by-row SL5↔RAND rationales, and non-destructive Critic labels (`documented | plausible | speculative`) expose *where* an LLM is wrong or overconfident before engineers commit billions to facility concrete and hardware procurement.
3. **Focusing Scarcest Resource (Cleared Human Experts):** Instead of reading 40 pages of raw prose, human defenders audit concise, targeted artifacts—unmatched threats (`exp1_extra_threats_hand_audit.csv`), a stratified 30-row control mapping sample (`exp4_*_random_audit_sample.csv`), and cross-stream STPA-Sec loss scenarios (`exp2`).

---

## 2. Introduction and Related Work

### Defining the Whole-Facility SL5 Threat Model
Most software threat modelling assumes a **criminal-level attacker** targeting **one web or network application**. By contrast, the **SL5 Standard for AI Security (v0.1.3)**—named after Security Level 5 in RAND's *Securing AI Model Weights* (Nevo et al., 2024)—targets **Operational Capacity OC5**: top-priority operations by the world's most cyber-capable nation-state institutions (up to 1,000+ specialists, budgets approaching \$1B, state legal/intelligence infrastructure, and expertise years ahead of the public state of the art).

Protecting frontier model weights and cryptographic keys against an OC5 adversary requires modelling **an entire facility across five coupled security streams** (Thiergart et al., 2026):
1. **Network:** Air-gapped SL5 Network, single-facility Weight Enclaves with hard outbound bandwidth limits, and dual inline post-quantum encryptors.
2. **Physical (ICD 705):** Six-sided SCIF-grade Red Zones, mantraps, acoustic attenuation, 100 dB rack shielding, TEMPEST countermeasures, and Protected Distribution Systems (PDS).
3. **Machine:** Accelerators with integrated root-of-trust, device-controlled memory isolation (excluding host CPU from the trusted computing base), interconnect encryption, and signed code execution.
4. **Personnel:** Graduated Sensitivity Levels (SenL 1–5), two-person dual authorization, and insider-threat monitoring.
5. **Supply Chain:** Hardware authenticity inspection, diverse supplier bases, sub-tier flow-down, and NIST SP 800-161 `SR-13` supplier inventories.

### Our Main Contributions
1. **Unified Five-Question Track 2 Benchmark (`SL5-ThreatBench`):** Operationalizes all five Sprint Track 2 questions into reproducible LangGraph `StateGraph` workflows backed by curated, zero-leakage primary datasets (Kubernetes 2019 Audit, SL5 v0.1.3, RAND RR-A2849-1, and Threagile).
2. **Whole-System Methodology Comparison:** Pairs component-centric STRIDE against a 4-stage **STPA-Sec** control-loop pipeline to surface *"no broken part"* cross-stream attack paths, alongside a four-topology **Architecture Bake-Off** (`single_prompt`, `plan_and_execute`, `generator_critic`, `d_cipher_planner_executors`) trading off recall against token cost.
3. **Auditable Verification Artifacts & Non-Destructive Critique:** Implements automated Threagile schema/scope enforcement (separating physical buildings/people from software/networks), expert-auditable SL5↔RAND mapping matrices with stratified 30-row error-rate sampling, and non-destructive attack-tree evidence tagging (`documented | plausible | speculative`).

### Contrast with Application-Only Tools & Prior Benchmarks

| Existing Tool / Benchmark | What It Does | Key Limitation vs. Whole-Facility SL5 | How `SL5-ThreatBench` Differs |
| :--- | :--- | :--- | :--- |
| **STRIDE GPT** (`mrwadams`, n.d.) | Prompts LLMs to emit STRIDE threats & attack trees for an app description. | Single-application scope; no held-out ground-truth scoring, variance checks, or facility/physical/HUMINT streams. | Benchmarks 3 setups across `N=3` runs against **17 held-out K8s audit findings** + adds whole-facility STPA-Sec & RAND-38 evaluation. |
| **Threagile** (`Schneider, 2020`) | Threat-Modelling-as-Code YAML engine analyzing software DFDs and trust zones. | Models **software and networks only**—excludes physical buildings, guards, HVAC, and personnel; YAML must be written by hand. | Automates public-doc → Threagile YAML extraction via cyclic validation/repair while logging excluded physical/human entities & scoring F1. |
| **5G STRIDE Benchmarks** (`AbdulGhaffar & Matrawy, 2025`; `Pourhanifeh et al., 2026`) | Evaluates LLMs sorting pre-known 5G threats into the 6 STRIDE letters. | Tests *classification of given threats*, not end-to-end discovery from system docs; domain-adapted models didn't reliably beat general LLMs. | Measures **end-to-end threat discovery recall**, extra-threat `invalid_rate`, and repeated-run **Fleiss' κ** on raw architecture specs. |
| **ASTRIDE** (`Bandara et al., 2025`) & **OWASP Agentic Top 10** (`2025`) | Extends STRIDE to agentic-AI software architectures and DFDs. | Focuses on agent application software rather than air-gapped data centres, TEMPEST, supply chain, and ICD 705 controls. | Integrates all **60 SL5 controls + 6 ICD 705 blocks** and evaluates coverage against RAND's 38 cyber+physical+HUMINT weight-theft vectors. |
| **ChatGPT STPA** (`Qi et al., 2025`) & **D-CIPHER** (`Udeshi et al., 2025`) | Case study of ChatGPT on car braking STPA (unreliable solo); Planner-Executor agents for CTFs. | STPA case covered safety (not adversarial security across 5 facility streams); D-CIPHER targeted offensive CTFs, not defensive architecture trees. | Adapts 4-stage **STPA-Sec** (Young & Leveson, 2014) to SL5 security and tests a defensive D-CIPHER-style Planner-Executor topology in `exp5`. |

👉 *See [docs/RESEARCH_GUIDE.md](docs/RESEARCH_GUIDE.md) for a plain-English walkthrough of every Screenshot question (Q1–Q5).*

---

## 3. Methods and Results

### Exact Model Versions, Decoding Parameters & Replicability Protocol
All workflows run through our unified factory ([llm_factory.py](src/tm_research/agents/llm_factory.py)) supporting both `google_ai_studio` (`ChatGoogleGenerativeAI` with `GEMINI_API_KEY`) and `gemini_cli` (`GeminiCLIChatModel` wrapping `@google/gemini-cli --output-format json` for Google AI Pro OAuth):

| Parameter / Setting | Exact Configured Value | Where Set |
| :--- | :--- | :--- |
| **Target Gemini Models** | `gemini-3.8-flash` (`$0.75/$3.75` per 1M tok), `gemini-4-hydrogen` (`$1.50/$7.50` per 1M tok) | `.env.example`, `llm_factory.py` (`MODEL_PRICING_PER_1M`) |
| **Decoding Temperatures** | `exp1`: **0.3** (to measure multi-run variance); `exp2`: **0.2**; `exp3`: **0.1** (strict schema fidelity); `exp4`: **0.1** (deterministic control mapping); `exp5`: **0.3** (creative tree exploration); factory default: **0.2** | `exp1`..`exp5`, `build_chat_model()` |
| **Repeated Runs & Loops** | `exp1` `n_runs`: **3**; `exp3` max repair retries: **2** (`retries < 2`); `exp4` `recursion_limit`: **40** (12 NIST families + ICD705); `exp5` `recursion_limit`: **20** | `run_all.py`, `exp1`..`exp5` |
| **Rate-Limit & Retry Guard** | `RateLimiter(rpm=3)` default (`TM_RPM_LIMIT=3`), `max_retries=3` (`TM_MAX_RETRIES=3`), exponential backoff `4s..60s` on `429 RESOURCE_EXHAUSTED` | `.env.example`, `llm_factory.py` |
| **Structured Output Parsing** | Native `.with_structured_output(schema)` first (for AI Studio), automatic JSON-Schema prompt + Pydantic v2 validation + **1 self-repair retry** fallback | `invoke_structured()` |
| **Pre-Registered Matching** | Pure-NumPy unigram+bigram TF-IDF cosine `>= 0.18` **OR** content-token Jaccard `>= 0.20` (for Threagile entity names: `0.25` / `0.33`) | [metrics.py](src/tm_research/eval/metrics.py) |
| **Human Audit Sampling** | Stratified random sample `sample_size=30`, `seed=42` proportional across `direct`, `partial`, `indirect` links | `exp4_sl5_rand_mapper.py`, `sample_mappings_for_human_audit()` |

### Failed Experiments & Engineering Pivots (Documented for Replicability)
1. **C-Extension DLL Blocking in Windows Sandbox (`sklearn` / `scipy` / `pandas`):** Importing `TfidfVectorizer` and `seaborn` triggered `ImportError: DLL load failed while importing _gufuncs` / `hashtable` under Windows Application Control. **Fix:** Replaced `sklearn`/`scipy` TF-IDF with a pure-Python + NumPy unigram/bigram TF-IDF matrix in `metrics.py`, and replaced `seaborn` crosstab heatmaps with pure `matplotlib` + `csv` in `plots.py` (dropping runtime dependencies cleanly and cutting test execution to ~3.6s).
2. **Headless Browser PDF Export Failure Inside Sandbox (`msedge` / `chrome`):** `msedge --headless --print-to-pdf` failed silently when spawned from a restricted sandbox without emitting a PDF file. **Fix:** Built a deterministic pure-Python Letter-size renderer (`_render_pdf_fpdf` using `fpdf2`) in `build_report.py` with programmatic page-count auditing via `pypdf`.
3. **Multi-Line Heading Wrapping Dropping `TOB-K8S-TM05`:** Our initial single-line PDF regex captured 16/17 Kubernetes findings because Finding 5 (*"Credentials exposed in environment variables and command-line / arguments"*) wrapped across two lines. **Fix:** Updated the regex in `build_datasets.py` to match up to 3 lines before `Severity:`, recovering **17/17** findings cleanly.
4. **False-Positive Threagile Scope Filter on `"guard"`:** Matching bare substring `"guard"` flagged `enclave-bandwidth-guard` (a valid software/hardware boundary component) as a human security guard. **Fix:** Narrowed `NON_SOFTWARE_KEYWORDS` in `metrics.py` to explicit physical/human phrases (`"security guard"`, `"human guard"`, `"security-guard"`, `"mantrap"`, `"building"`, `"hvac"`, etc.).
5. **CLI OAuth Structured Output Compatibility:** `GeminiCLIChatModel` wraps subprocess stdout JSON rather than native LangChain tool-calling bindings, so `.with_structured_output()` is bypassed for CLI mode in favor of explicit JSON-Schema injection + Pydantic validation + 1 self-repair turn (`invoke_structured`).

### Numbered Figures & Empirical Comparison Tables

> **Transparency Notice:** Figures 1–5 are rendered automatically into `results/figures/` by [plots.py](src/tm_research/eval/plots.py) (`test_plots_render_from_synthetic_run_files` verifies all 5 PNG plotters succeed cleanly). Until you run `scripts/run_all.py` with a live Gemini key or OAuth session, live benchmark cells below are explicitly marked `[PENDING LIVE RUN]`.

- **Figure 1 (`results/figures/fig1_exp1_coverage_agreement.png`) — Held-Out Threat Coverage, Hand-Checked Invalid Rate & Variance (Q1):** Compares `single_prompt`, `stride_checklist`, and `generator_reviewer` across `N=3` runs against the 17 held-out Trail of Bits Kubernetes findings.

| Model | LangGraph Setup | Mean Coverage (/17) | Std Dev (Variance) | Pairwise Jaccard | Fleiss' κ | Hand-Checked Invalid Rate (`exp1_extra_threats_hand_audit.csv`) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `gemini-3.8-flash` / `gemini-4-hydrogen` | `single_prompt` | `[PENDING LIVE RUN]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING HUMAN AUDIT]` |
| `gemini-3.8-flash` / `gemini-4-hydrogen` | `stride_checklist` | `[PENDING LIVE RUN]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING HUMAN AUDIT]` |
| `gemini-3.8-flash` / `gemini-4-hydrogen` | `generator_reviewer` | `[PENDING LIVE RUN]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING HUMAN AUDIT]` |

- **Figure 2 (`results/figures/fig2_exp2_stpa_vs_stride.png`) — STPA-Sec vs. Component STRIDE on SL5 Facility (Q2):** Quantifies total STRIDE threats vs. 4-step STPA-Sec loss scenarios, paths unique to STPA-Sec, and *"no broken part"* cross-stream interactions.
- **Figure 3 (`results/figures/fig3_exp3_threagile_f1.png`) — Threagile YAML Extraction F1 (Q3):** Reports Precision/Recall/F1 across `data_assets`, `technical_assets`, `trust_boundaries`, and `communication_links`, plus repair retries and physical-entity leak count (against our verified 3/9/3/9 K8s and 4/7/3/6 SL5 ground truths).
- **Figure 4 (`results/figures/fig4_exp4_sl5_rand_heatmap.png`) — SL5 (60 Controls + 6 ICD 705) ↔ RAND (38 Vectors) Heatmap & Mapping Error Rate (Q4):** Displays control-to-vector density across the 12 SL5 families × 9 RAND categories, separating deliberate v0.1 long-lead-time scope exclusions from residual gaps, alongside the hand-checked error rate from the 30-row stratified audit CSV (`exp4_*_random_audit_sample.csv`).
- **Figure 5 (`results/figures/fig5_exp5_bakeoff_pareto.png`) — Attack Trees & 4-Architecture Bake-Off Pareto Curve (Q5):** Plots RAND-38 coverage (%) against total tokens consumed across `single_prompt`, `plan_and_execute`, `generator_critic` (non-destructive `documented | plausible | speculative` labels), and `d_cipher_planner_executors`.

---

## 4. Discussion, Limitations, and Appendices

### Methodological Assumptions (and What Happens If They Fail)
1. **TF-IDF / Token Jaccard Equivalence Assumption:** Experiments 1, 2, 3, and 5 use deterministic TF-IDF cosine + token Jaccard matching against reference titles/descriptions. *If an LLM phrases an identical threat with completely non-overlapping terminology*, recall is understated (false negative); *if two distinct threats share generic security buzzwords*, recall is overstated (false positive). Therefore, automated scores must be paired with manual inspection of `exp1_extra_threats_hand_audit.csv` and `exp4_*_random_audit_sample.csv`.
2. **Held-Out Completeness Assumption:** Scoring against the 17 Trail of Bits Kubernetes findings or RAND's 38 vectors treats those published lists as our evaluation denominator. Valid novel threats discovered outside those lists are *not* errors—they require human labeling (`VALID_NOVEL` vs. `INVALID_HALLUCINATED`) rather than assuming `1 - precision_against_ref` equals hallucination rate.
3. **Notional Public Facility Assumption:** Experiments 2 and 3 model the public SL5 v0.1.3 architectural specification rather than an operational AI lab's classified/proprietary cluster; real deployment telemetry, vendor firmware specifics, and physical floorplans could alter absolute coverage figures.
4. **Normalized Cost Equivalence:** Because Google AI Pro OAuth and AI Studio free tiers do not bill per call identically to enterprise Vertex/AI Studio, `UsageTracker` estimates equivalent USD cost using public `MODEL_PRICING_PER_1M` rates for apples-to-apples Bake-Off Pareto comparison.

### Mandatory Limitations and Dual-Use / Ethical Considerations

#### Limitations
- **Live Run Dependency:** As of this release, all LangGraph workflows, primary datasets, evaluation metrics, plotting code, and report compilers are verified via deterministic offline unit tests, while live Gemini model runs (`exp1`–`exp5`) and human error-rate grading (`exp1_extra_threats_hand_audit.csv`, `exp4_*_random_audit_sample.csv`) remain pending user API/OAuth execution.
- **Rate-Limit & Quota Constraints:** Free-tier daily request and RPM caps constrain large-`N` variance sweeps unless throttled (`TM_RPM_LIMIT=3`) across sessions.
- **No Automated Threat-Engine Execution of Threagile Docker:** Experiment 3 validates generated YAML against official `threagile_schema.json` and referential integrity in Python rather than invoking the Go/Docker `threagile` binary directly.

#### Dual-Use & Ethical Considerations (Why This Pipeline Favors Defenders Over Attackers)
1. **Strict Defensive Framing & Abstraction Ceiling:** Following the Sprint Ground Rules and *"Keep the tree at the level of detail RAND itself publishes"* (PDF 1, p. 26), system prompts in `exp5_attack_trees_bakeoff.py` and `exp2_stpa_sec_vs_stride.py` explicitly forbid exploit payloads, zero-day discovery scripts, credential-stealing tooling, or actionable facility bypass procedures. Outputs remain strictly at the taxonomic/architectural level already published in RAND RR-A2849-1 and SL5 v0.1.3.
2. **Asymmetric Defender Advantage:** Auditing **control-to-vector gaps** (`exp4`), exposing **unhandled non-component interactions** before data centres are built (`exp2`), and validating **software-vs-physical modeling boundaries** (`exp3`) directly help security architects close long-lead-time vulnerabilities without providing an attacker any new offensive capability against any specific real-world facility.
3. **100% Public Primary Data:** Every benchmark artifact originates from open standards and published reports (`standard.sl5.org`, `rand.org/t/RRA2849-1`, `trailofbits/audit-kubernetes`, `threagile.io`).

### Required LLM Usage Statement & Prior Work Disclosure
- **LLM Usage Statement:** AI coding and research assistants (Antigravity / Gemini) were used to design the LangGraph `StateGraph` harnesses, parse public primary PDFs/HTMLs into `data/processed/`, debug compatibility issues (pure-NumPy metrics and `fpdf2` PDF generation), and draft documentation. Every code path was verified via automated `pytest` and `compileall` checks, every primary count was verified directly against `data/processed/`, and no unexecuted empirical LLM numbers were fabricated or claimed.
- **Prior Work Disclosure (Hackathon PDF p. 31):** All code, datasets, and evaluation harnesses under `d:\Hitesh2\TM` were authored from scratch for this December 2026 Sprint project. If executed during the Dec 4–6, 2026 Sprint weekend, clearly mark this pre-sprint engineering harness as preexisting scaffolding in your submission while highlighting weekend live Gemini runs, human error-rate audits, and empirical findings as your sprint contribution.

---

## 5. Quickstart (Using Your Google AI Pro Plan / AI Studio)

Full setup details and quota guidance are in [docs/GEMINI_SETUP.md](docs/GEMINI_SETUP.md).

### Step 1: Verify the Local Environment Offline (Zero API Quota Used)
```powershell
.\run_pipeline.ps1 -Mode test
```

### Step 2: Connect Gemini Using Your Google Account (Choose Option A or Option B)
- **Option A — Google AI Studio Free-Tier `GEMINI_API_KEY` (Recommended for LangGraph Python):**
  1. Sign into [Google AI Studio](https://aistudio.google.com/apikey) with your Google account and create an API key.
  2. Copy `.env.example` to `.env` and set `TM_PROVIDER=google_ai_studio` and `GEMINI_API_KEY=...`.
  3. Run all 5 experiments:
     ```powershell
     .\run_pipeline.ps1 -Mode run -Provider google_ai_studio -Models gemini-3.8-flash,gemini-4-hydrogen -Rpm 3 -NRuns 3
     ```
- **Option B — Google AI Pro OAuth via `@google/gemini-cli`:**
  1. Install Node.js LTS + `npm install -g @google/gemini-cli`, run `gemini` once, and choose **Login with Google**.
  2. Run LangGraph natively over your OAuth pool:
     ```powershell
     .\run_pipeline.ps1 -Mode run -Provider gemini_cli -Models gemini-3.8-flash,gemini-4-hydrogen -Rpm 3
     ```

### Step 3: Complete Human Audits & Compile Submission Package
1. Grade `results/runs/exp1_extra_threats_hand_audit.csv` (`invalid_rate`) and `results/runs/exp4_*_random_audit_sample.csv` (`mapping_error_rate`)—you can also use `gemini.google.com` Pro web UI as a second-opinion reviewer alongside your own reading.
2. Build the publication-ready Apart Research report (`.md`, `.docx`, `.html`, `.pdf`):
   ```powershell
   .\run_pipeline.ps1 -Mode report -Author "Your Name" -Affiliation "Your Affiliation" -RepoUrl "https://github.com/hitesh091/datacenter-threat-modelling"
   ```

---

## 6. Repository Layout and Code Guide

```text
TM/
├── README.md                              # Research-paper master guide (this file)
├── run_pipeline.ps1                       # One-command PowerShell launcher (test | run | report | all)
├── pyproject.toml / requirements.txt      # Dependencies (LangGraph, LangChain, Gemini, NumPy, Matplotlib, fpdf2)
├── .env.example                           # Config template for AI Studio API key or Gemini CLI OAuth
├── data/
│   ├── raw/                               # Verbatim public PDFs, HTMLs, JSONs + fetch_manifest.json
│   └── processed/                         # Zero-leakage benchmark datasets (60 SL5, 38 RAND, 17 K8s, YAML GT)
├── docs/
│   ├── RESEARCH_GUIDE.md                  # Plain-English answers to all 5 Screenshot questions (Q1–Q5)
│   ├── GEMINI_SETUP.md                    # Step-by-step Gemini Pro & AI Studio execution guide
│   └── CODE_WALKTHROUGH.md                # Detailed explanation of every module, state, and edge
├── src/tm_research/
│   ├── __init__.py                        # Package metadata & module index
│   ├── schemas.py                         # Typed Pydantic v2 data contracts for Q1–Q5
│   ├── agents/
│   │   ├── __init__.py                    # Agent workflow package index
│   │   ├── llm_factory.py                 # ChatGoogleGenerativeAI + GeminiCLIChatModel + RateLimiter + UsageTracker
│   │   ├── exp1_reference_benchmark.py    # Q1: K8s held-out benchmark (3 setups x N runs + audit CSV)
│   │   ├── exp2_stpa_sec_vs_stride.py     # Q2: 4-step STPA-Sec vs. component STRIDE on SL5 facility
│   │   ├── exp3_threagile_extractor.py    # Q3: Cyclic Extract -> Validate -> Repair Threagile YAML pipeline
│   │   ├── exp4_sl5_rand_mapper.py        # Q4: 12-family SL5 + ICD 705 -> RAND 38 mapper & 30-row sampler
│   │   └── exp5_attack_trees_bakeoff.py   # Q5: Evidence-critic attack trees + 4-architecture Bake-Off
│   └── eval/
│       ├── __init__.py                    # Evaluation package index
│       ├── metrics.py                     # Pure-NumPy TF-IDF/Jaccard matcher, Fleiss' κ, YAML validator, F1
│       └── plots.py                       # 300 DPI Matplotlib plotters (Figures 1–5)
├── scripts/
│   ├── fetch_primary_sources.py           # Downloads official public artifacts via certifi TLS
│   ├── build_datasets.py                  # Parses raw PDFs/HTMLs into data/processed/ without leakage
│   ├── run_all.py                         # Master CLI runner for exp1..exp5 + usage telemetry + plots
│   └── build_report.py                    # Apart template compiler (MD/DOCX/HTML/PDF) + checklist validator
├── results/
│   ├── runs/                              # Experiment JSONs, audit CSVs, .mmd trees, usage_telemetry.json
│   └── figures/                           # Generated 300 DPI PNG charts (fig1..fig5)
├── report/                                # Compiled Apart Research submission files
└── tests/
    └── test_tm_pipeline.py                # 5 automated offline tests (corpus, schema, math, graphs, plots)
```

👉 Read **[docs/CODE_WALKTHROUGH.md](docs/CODE_WALKTHROUGH.md)** for a module-by-module code guide, and check the top docstring of every `.py` file for self-contained overviews, symbols, and baseline findings.
