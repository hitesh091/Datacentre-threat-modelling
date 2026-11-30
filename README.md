# SL5-ThreatBench: Plain-English Research Guide for AI Data Centre Threat Modelling

> **Repository:** [github.com/hitesh091/Datacentre-threat-modelling](https://github.com/hitesh091/Datacentre-threat-modelling) | **Stack:** LangGraph + LangChain + Gemini | **Data:** 100% Public Sources

---

## 1. Front Matter

### Abstract (In Plain English)
Imagine a company builds a massive AI data centre holding a frontier AI model ("model weights" — the billion-dollar brain of the AI). A top nation-state spy agency wants to steal it. Normally, human security experts spend **months** writing a **threat model** (a map of *everything that can go wrong* and *how defenses stop it*). Existing AI threat-modelling tools mostly check single web apps with basic checklists and don't tell you when the AI misses real attacks or hallucinates fake ones.

**SL5-ThreatBench** is an open-source **LangGraph** test suite that puts AI threat-modelling agents through **five real tests (`exp1`–`exp5`)** using strictly public data:
1. **`exp1`:** Can AI find **17 real human-discovered Kubernetes bugs** without hallucinating fake ones or changing its answer every run?
2. **`exp2`:** Can AI run **STPA-Sec** (a control-loop safety/security method) to catch data-centre attacks where *no single part is broken* that normal **STRIDE** checklists miss?
3. **`exp3`:** Can AI read messy system docs and extract a valid **Threagile YAML** architecture map while kicking out physical buildings and people?
4. **`exp4`:** Can AI map **60 SL5 security rules (+ 6 building rules)** onto **38 real ways to steal AI weights**, list the gaps, and let a human check its error rate?
5. **`exp5`:** Does an **attack-tree AI that argues with a Critic** (without deleting creative guesses) beat a single prompt, and how do 4 agent setups compare on quality vs. token cost?

### Final Numbers at a Glance

**A. Verified Datasets & Offline Pipeline Checks (Observed Today)**

| What We Verified | Exact Verified Number | Where It Lives |
| :--- | :--- | :--- |
| **Kubernetes Real Bugs (Held-Out Truth for `exp1`)** | **17 / 17 findings** (`TOB-K8S-TM01`–`TM17`), **0 leaked** in input docs | [k8s_2019_audit_threats.json](data/processed/k8s_2019_audit_threats.json) |
| **SL5 Security Rules (`exp2`, `exp4`)** | **60 / 60 controls** (12 families) + **6 ICD 705 building blocks** | [sl5_60_controls.json](data/processed/sl5_60_controls.json) |
| **RAND Model-Weight Attacks (`exp4`, `exp5`)** | **38 / 38 attack vectors** across **9 categories** (**9** state-level-only vectors) | [rand_38_vectors.json](data/processed/rand_38_vectors.json) |
| **Threagile Reference Maps (`exp3`)** | K8s (**3** data, **9** tech, **3** zones, **9** flows); SL5 (**4** data, **7** tech, **3** zones, **6** flows); **0** schema errors | [threagile_k8s_ground_truth.yaml](data/processed/threagile_k8s_ground_truth.yaml), [threagile_sl5_ground_truth.yaml](data/processed/threagile_sl5_ground_truth.yaml) |
| **Automated Code & Graph Checks (`pytest`)** | **5 / 5 tests passing** (offline stub graphs, metrics, schema, 5 PNG plots) | [test_tm_pipeline.py](tests/test_tm_pipeline.py) |
| **Apart Submission Paper Builder** | **199-word abstract** (target 150–250), **4 main pages** (cap 8), **5 PDF pages total** | [build_report.py](scripts/build_report.py) |

**B. Live Gemini Experiment Results (`exp1`–`exp5`)**
- **Status:** `PENDING LIVE GEMINI RUN` (`results/runs/` holds only `.gitkeep` because no live `GEMINI_API_KEY` or `gemini` OAuth login has run yet).
- **What happens when you run `run_all.py`:** All live scores (Coverage %, Human-Checked Invalid Rate %, Fleiss' κ, STPA-Sec Unique %, Threagile F1, Gap List, Mapping Error Rate %, and Cost-vs-Recall plots) are automatically saved into `results/runs/*.json`, `results/figures/fig1..fig5.png`, and `report/Apart_Track2_Submission.pdf`.

### Theory of Change: How This Verification Pipeline Defends Frontier AI Data Centres
Asking one AI prompt to "threat-model a data centre" is risky—it misses silent bugs, makes up fake threats, ignores physical/human tricks, and gives different answers every time. Our pipeline protects frontier AI data centres in three simple ways:
1. **Never Trust One Pass — Separate Builder from Checker:** Every LangGraph workflow pairs an AI that *proposes* (`Generator`, `Extractor`, `Mapper`) with a checker (`Reviewer`, `Schema Validator`, `Evidence Critic`, or `Human Audit Sampler`).
2. **Catch Mistakes Before Concrete Is Poured:** Just like checking math step-by-step, our YAML validator, row-by-row control tables, and non-destructive Critic tags (`documented | plausible | speculative`) show *where* an AI is right or wrong while teams still have years to design buildings and hardware.
3. **Save Human Experts for What Only Humans Can Do:** Instead of reading 40 pages of AI fluff, human security engineers only spend 20–30 minutes grading the tricky edge cases (`exp1_extra_threats_hand_audit.csv` and the 30-row `exp4_*_random_audit_sample.csv`).

---

## 2. Introduction and Related Work

### Defining the Whole-Facility SL5 Threat Model
Normal software security assumes a **criminal hacker** attacking **one app** (like a website).
In **Security Level 5 (SL5)**, the attacker is a **top-priority nation-state intelligence agency (OC5)**—with hundreds of specialists, huge budgets, and years of preparation—and the target is an **entire AI data centre** across **5 coupled layers ("streams")**:
1. **Network:** Air-gapped internal network, isolated Weight Enclaves with hard bandwidth caps, and post-quantum encryptors.
2. **Physical (ICD 705):** Concrete SCIF-style "Red Zones", mantrap doors, RF shielding (TEMPEST), and alarmed fiber conduits.
3. **Machine (Hardware):** AI chips with built-in roots of trust, encrypted chip-to-chip links, and signed-only code execution.
4. **Personnel:** Background vetting (Sensitivity Levels) and two-person rules so no single insider can steal weights.
5. **Supply Chain:** Verified server/chip vendors (`SR-13`) so spy hardware isn't planted before delivery.

### What You Should Know vs. What You Can Ignore
- **Know this:** You are only evaluating *how well LangGraph + Gemini performs* on those 5 tests (`exp1`–`exp5`), including checking a small CSV sample by hand so you can honestly report where the AI got things wrong.
- **Ignore this:** You do **not** need to memorize all 60 NIST/SL5 control codes, all 38 RAND vectors, or LangGraph/TF-IDF plumbing code—the scripts load and score everything automatically.

### Our Main Contributions
1. **All 5 Track 2 Questions in One Runnable Benchmark:** Turns the Sprint's 5 open questions into working LangGraph workflows backed by real public ground-truth datasets.
2. **Whole-System Comparison (`STRIDE` vs. `STPA-Sec` + 4-Agent Bake-Off):** Tests whether control-loop thinking catches *"no broken part"* facility attacks and measures which agent design gives the best threat recall per token.
3. **Honest Human-in-the-Loop Verification:** Automatically exports unmatched threats, Threagile scope leaks, and a 30-row stratified mapping sample so humans can measure true AI error rates instead of guessing.

### How This Differs from Application-Only Tools & Prior Studies

| Existing Tool / Paper | What It Does | Why It's Not Enough for SL5 | What `SL5-ThreatBench` Adds |
| :--- | :--- | :--- | :--- |
| **STRIDE GPT** (`mrwadams`) | Asks an LLM for STRIDE threats on one software app. | No held-out grading, no variance check, and ignores buildings/chips/insiders. | Tests 3 agent setups × 3 runs against **17 real K8s bugs** + adds whole-facility STPA-Sec & RAND-38. |
| **Threagile** (`Schneider, 2020`) | Checks a YAML architecture diagram for security risks. | Only models **software & networks** (not buildings/people), and humans must write the YAML by hand. | Uses a LangGraph loop to write, validate, and fix Threagile YAML while stripping out physical buildings/people. |
| **5G STRIDE Papers** (`AbdulGhaffar & Matrawy, 2025`; `Pourhanifeh et al., 2026`) | Tests LLMs sorting *already-known* 5G threats into STRIDE labels. | Sorting given threats is much easier than discovering threats from raw system docs. | Measures **end-to-end threat discovery**, hallucinated extras (`invalid_rate`), and repeat-run agreement. |
| **ASTRIDE** (`Bandara et al., 2025`) & **OWASP Agentic** (`2025`) | Threat-models AI agent apps and their data-flow diagrams. | Focuses on agent app software, not air-gapped data centres, TEMPEST, or supply chains. | Covers all **60 SL5 controls + 6 ICD 705 blocks** mapped onto RAND's **38 cyber + physical + insider attacks**. |
| **ChatGPT STPA** (`Qi et al., 2025`) & **D-CIPHER** (`Udeshi et al., 2025`) | Tested ChatGPT on car braking STPA (unreliable solo); Planner-Executor agents for CTFs. | Car braking is safety (not spies); D-CIPHER targeted offensive CTFs, not defensive trees. | Adapts 4-step **STPA-Sec** to SL5 security and tests a defensive Planner-Executor setup in `exp5`. |

👉 *For full plain-English Q&A on each Screenshot question, see [docs/RESEARCH_GUIDE.md](docs/RESEARCH_GUIDE.md).*

---

## 3. Methods and Results

### Exact Model Versions, Decoding Settings & Replicability
Every experiment calls Gemini through one shared factory ([llm_factory.py](src/tm_research/agents/llm_factory.py)) supporting both `google_ai_studio` (`GEMINI_API_KEY`) and `gemini_cli` (`@google/gemini-cli` OAuth):

| Setting | Exact Value in Code | Why We Chose It |
| :--- | :--- | :--- |
| **Gemini Models** | `gemini-3.8-flash` (`$0.75/$3.75` per 1M tok), `gemini-4-hydrogen` (`$1.50/$7.50` per 1M tok) | Fast vs. frontier agentic models, both available on Google AI Studio Free Tier |
| **Temperatures** | `exp1`: **0.3**, `exp2`: **0.2**, `exp3`: **0.1**, `exp4`: **0.1**, `exp5`: **0.3** (default `0.2`) | Low (`0.1`) for strict YAML/control mapping; `0.3` to test variance & tree breadth |
| **Runs & Retries** | `exp1`: **3 runs** (`n_runs=3`); `exp3`: max **2** YAML repair loops; `exp4` limit `40`; `exp5` limit `20` | Measures agreement across runs while preventing infinite loops |
| **Rate-Limit Guard** | `RateLimiter(rpm=3)`, `max_retries=3`, backoff `4s–60s` on `429 RESOURCE_EXHAUSTED` | Keeps free-tier / OAuth runs reliable without hitting quota crashes |
| **Structured JSON** | Native `.with_structured_output()` first, JSON-Schema + Pydantic + **1 auto-repair** fallback | Works cleanly across both Python API keys and CLI OAuth |
| **Matching & Audit** | TF-IDF cosine `>= 0.18` or token Jaccard `>= 0.20`; `exp4` audit sample `n=30, seed=42` | Reproducible scoring + fair human check across `direct / partial / indirect` |

### What Broke & What We Fixed (So You Can Replicate Easily)
1. **`sklearn` / `scipy` / `pandas` DLL Block on Windows:** Windows Application Control blocked C-extension DLLs (`_gufuncs`, `hashtable`) inside `sklearn` and `pandas`. **Fix:** Rewrote TF-IDF matching in pure Python + NumPy ([metrics.py](src/tm_research/eval/metrics.py)) and heatmaps in pure Matplotlib ([plots.py](src/tm_research/eval/plots.py)).
2. **Browser PDF Export Blocked in Sandbox:** Headless Edge/Chrome failed to write PDFs inside the sandbox. **Fix:** Built a pure-Python PDF generator with `fpdf2` in [build_report.py](scripts/build_report.py) plus automatic page counting with `pypdf`.
3. **Kubernetes PDF Multi-Line Title Bug:** Finding 5 (`TOB-K8S-TM05`) wrapped across two lines in the PDF, causing our first regex to find 16/17 bugs. **Fix:** Updated [build_datasets.py](scripts/build_datasets.py) to match multi-line titles cleanly (recovering **17/17**).
4. **Threagile `"guard"` False Positive:** Checking for `"guard"` accidentally flagged `enclave-bandwidth-guard` (a real network component) as a human security guard. **Fix:** Restricted `NON_SOFTWARE_KEYWORDS` to human/physical phrases (`"security guard"`, `"human guard"`, `"mantrap"`, etc.).
5. **CLI OAuth JSON Support:** `@google/gemini-cli` prints JSON over stdout rather than supporting `.with_structured_output()`, so `invoke_structured()` automatically uses schema prompting + 1-pass repair.

### Numbered Figures & Comparison Tables

> **Transparency Note:** Figures 1–5 are generated automatically into `results/figures/` by [plots.py](src/tm_research/eval/plots.py) once live runs complete (`test_plots_render_from_synthetic_run_files` already verifies all 5 charts render cleanly). Until you run `run_all.py`, live metric cells say `[PENDING LIVE RUN]`.

- **Figure 1 (`results/figures/fig1_exp1_coverage_agreement.png`) — `exp1` Coverage, Invalid Rate & Variance:** Shows how many of the 17 real Kubernetes bugs each setup finds, how consistent it is across 3 runs (Std Dev, Jaccard, Fleiss' κ), and the hand-checked invalid rate.

| Model | LangGraph Setup | Mean Coverage (/17) | Std Dev (Variance) | Pairwise Jaccard | Fleiss' κ | Hand-Checked Invalid Rate (`exp1_extra_threats_hand_audit.csv`) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `gemini-3.8-flash` / `gemini-4-hydrogen` | `single_prompt` | `[PENDING LIVE RUN]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING HUMAN AUDIT]` |
| `gemini-3.8-flash` / `gemini-4-hydrogen` | `stride_checklist` | `[PENDING LIVE RUN]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING HUMAN AUDIT]` |
| `gemini-3.8-flash` / `gemini-4-hydrogen` | `generator_reviewer` | `[PENDING LIVE RUN]` | `[PENDING]` | `[PENDING]` | `[PENDING]` | `[PENDING HUMAN AUDIT]` |

- **Figure 2 (`results/figures/fig2_exp2_stpa_vs_stride.png`) — `exp2` STPA-Sec vs. STRIDE:** Compares total STRIDE threats vs. STPA-Sec scenarios, attacks unique to STPA-Sec, and *"no broken part"* paths.
- **Figure 3 (`results/figures/fig3_exp3_threagile_f1.png`) — `exp3` Threagile YAML Extraction:** Reports F1 score on Data Assets, Technical Assets, Trust Boundaries, and Flows against our verified K8s (3/9/3/9) and SL5 (4/7/3/6) ground truths.
- **Figure 4 (`results/figures/fig4_exp4_sl5_rand_heatmap.png`) — `exp4` SL5 ↔ RAND Coverage & Human Error Rate:** Shows which SL5 families cover which RAND attack categories, lists uncovered gaps, and measures the AI's error rate on your 30-row hand-checked sample (`exp4_*_random_audit_sample.csv`).
- **Figure 5 (`results/figures/fig5_exp5_bakeoff_pareto.png`) — `exp5` Attack Trees & 4-Setup Bake-Off:** Plots RAND-38 recall (%) against total tokens across `single_prompt`, `plan_and_execute`, `generator_critic`, and `d_cipher_planner_executors`.

---

## 4. Discussion, Limitations, and Appendices

### Key Assumptions (and What Happens If They Break)
1. **Keyword/TF-IDF Matching:** Our automated scorer checks word overlap against ground truth. *If the AI describes a real threat using completely different words*, automated recall looks lower than reality—that's why human inspection of the exported CSVs is essential.
2. **Ground-Truth Scope:** Scoring against the 17 Kubernetes bugs or 38 RAND vectors treats those lists as the yardstick. Extra threats found by the AI might be *valid new threats* rather than hallucinations—your hand audit separates `VALID_NOVEL` from `INVALID_HALLUCINATED`.
3. **Public Blueprints Only:** `exp2` and `exp3` use the public SL5 specification, not a private lab's real floorplan or hardware firmware.
4. **Normalized Cost:** `UsageTracker` uses public `MODEL_PRICING_PER_1M` rates so you can compare agent cost fairly even when running on free tier or Google AI Pro OAuth.

### Mandatory Limitations and Dual-Use / Ethical Considerations

#### Limitations
- **Live Gemini Runs & Human Audits Pending:** All datasets, graphs, tests, and PDF builders are verified offline; live Gemini numbers (`exp1`–`exp5`) and human CSV checks remain to be run with your API key/OAuth login.
- **Free-Tier Rate Limits:** Free-tier RPM/daily caps require throttling (`TM_RPM_LIMIT=3`) when running multi-run sweeps across both models.
- **Python Schema Check vs. Threagile Binary:** `exp3` validates generated YAML against `threagile_schema.json` and link integrity in Python rather than running the Go/Docker `threagile` binary.

#### Dual-Use & Ethical Considerations (Why This Pipeline Favors Defenders Over Attackers)
1. **High-Level Defensive Abstraction Only:** Following the Sprint rules (*"Keep the tree at the level of detail RAND itself publishes"*), prompts in `exp5` and `exp2` strictly block exploit code, zero-day steps, or physical break-in tactics. Nothing goes beyond high-level defensive categories already published by RAND and SL5.
2. **Helps Defenders Fix Blind Spots Early:** Finding control gaps (`exp4`), cross-stream control flaws (`exp2`), and diagram mistakes (`exp3`) helps engineers strengthen data centres *before* building them, without targeting any real company or helping attackers.
3. **100% Public Data:** Every file comes from open standards and published papers (`standard.sl5.org`, `rand.org`, `trailofbits/audit-kubernetes`, `threagile.io`).

### Required LLM Usage Statement & Prior Work Disclosure
- **LLM Usage Statement:** AI coding assistants were used to help build the LangGraph workflows, parse public primary PDFs/HTMLs into `data/processed/`, debug Windows compatibility issues, and write documentation. All code was verified with automated `pytest` and `compileall` checks, all dataset numbers were verified directly from saved files, and no unrun empirical results were invented.
- **Prior Work Disclosure (Hackathon PDF p. 31):** All code and datasets in `d:\Hitesh2\TM` were built cleanly for this December 2026 Sprint. When submitting on Dec 4–6, 2026, mark any pre-weekend code scaffolding as preexisting in the README/report while highlighting your weekend Gemini runs, human CSV audits, and final analysis as your sprint work.

---

## 5. Quickstart (4 Simple Steps to Finish & Submit)

See [docs/GEMINI_SETUP.md](docs/GEMINI_SETUP.md) for extra tips on free-tier and Google AI Pro quotas.

1. **Test everything offline right now (0 API calls):**
   ```powershell
   .\run_pipeline.ps1 -Mode test
   ```
2. **Run all 5 experiments with Gemini:**
   - Copy `.env.example` to `.env`, get a free key from [Google AI Studio](https://aistudio.google.com/apikey), paste it into `GEMINI_API_KEY=...`, and run:
     ```powershell
     .\run_pipeline.ps1 -Mode run -Provider google_ai_studio -Models gemini-3.8-flash,gemini-4-hydrogen -Rpm 3 -NRuns 3
     ```
   - *(Or with Google AI Pro OAuth via `@google/gemini-cli`: install Node.js + `npm install -g @google/gemini-cli`, run `gemini` once to sign in, then run with `-Provider gemini_cli`.)*
3. **Do the 2 quick human checks (~20–30 minutes):**
   - Open `results/runs/exp1_extra_threats_hand_audit.csv` and grade extra threats (`VALID_NOVEL` vs `INVALID_HALLUCINATED`).
   - Open `results/runs/exp4_*_random_audit_sample.csv` (30 rows) and grade whether each control-to-attack link makes sense.
4. **Build your final Apart Research PDF:**
   ```powershell
   .\run_pipeline.ps1 -Mode report -Author "Your Name" -Affiliation "Your Org" -RepoUrl "https://github.com/hitesh091/Datacentre-threat-modelling"
   ```
   Upload [report/Apart_Track2_Submission.pdf](report/Apart_Track2_Submission.pdf) to the Apart Research submission form!

---

## 6. Repository Layout and Code Guide

```text
TM/
├── README.md                              # Plain-English research guide (this file)
├── run_pipeline.ps1                       # One-command PowerShell launcher (test | run | report | all)
├── pyproject.toml / requirements.txt      # Dependencies (LangGraph, LangChain, Gemini, NumPy, Matplotlib, fpdf2)
├── .env.example                           # Config template (gemini-3.8-flash, gemini-4-hydrogen, RPM=3)
├── data/
│   ├── raw/                               # Downloaded public specs/schemas + fetch_manifest.json
│   └── processed/                         # Clean benchmark datasets (60 SL5, 38 RAND, 17 K8s, YAML GT)
├── docs/
│   ├── RESEARCH_GUIDE.md                  # Plain-English answers to all 5 Screenshot questions (Q1–Q5)
│   ├── GEMINI_SETUP.md                    # Step-by-step Gemini API key & OAuth setup guide
│   └── CODE_WALKTHROUGH.md                # File-by-file breakdown of every script & LangGraph state
├── src/tm_research/
│   ├── __init__.py                        # Package index
│   ├── schemas.py                         # Typed Pydantic output formats for exp1–exp5
│   ├── agents/
│   │   ├── __init__.py                    # Agents package index
│   │   ├── llm_factory.py                 # Gemini API & CLI OAuth wrapper + RPM limiter + cost tracker
│   │   ├── exp1_reference_benchmark.py    # exp1: Held-out K8s benchmark + repeat-run agreement
│   │   ├── exp2_stpa_sec_vs_stride.py     # exp2: 4-step STPA-Sec vs. STRIDE on SL5 facility
│   │   ├── exp3_threagile_extractor.py    # exp3: Docs -> Threagile YAML extract/validate/repair loop
│   │   ├── exp4_sl5_rand_mapper.py        # exp4: 60 SL5 controls + ICD705 -> 38 RAND vectors
│   │   └── exp5_attack_trees_bakeoff.py   # exp5: Critic attack trees + 4-architecture Bake-Off
│   └── eval/
│       ├── __init__.py                    # Eval package index
│       ├── metrics.py                     # Pure-NumPy TF-IDF/Jaccard, Fleiss' κ, YAML validator, F1
│       └── plots.py                       # 300 DPI Matplotlib charts (Figures 1–5)
├── scripts/
│   ├── fetch_primary_sources.py           # Downloads official public PDFs/HTMLs/schemas
│   ├── build_datasets.py                  # Builds zero-leakage datasets under data/processed/
│   ├── run_all.py                         # Master CLI runner for exp1..exp5 + plots
│   └── build_report.py                    # Apart template compiler (MD/DOCX/HTML/PDF) + validator
├── results/
│   ├── runs/                              # JSON outputs, audit CSVs, .mmd trees, usage_telemetry.json
│   └── figures/                           # Generated PNG plots (fig1..fig5)
├── report/                                # Compiled Apart Research submission files (PDF/DOCX/MD/HTML)
└── tests/
    └── test_tm_pipeline.py                # 5 offline pytest checks (datasets, schema, metrics, graphs, plots)
```

👉 Check **[docs/CODE_WALKTHROUGH.md](docs/CODE_WALKTHROUGH.md)** or the top docstring of any `.py` file for a quick overview of what each script does.
