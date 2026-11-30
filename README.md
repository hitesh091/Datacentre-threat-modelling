# SL5-ThreatBench: Plain-English Research Guide for AI Data Centre Threat Modelling

> **Repository:** [github.com/hitesh091/Datacentre-threat-modelling](https://github.com/hitesh091/Datacentre-threat-modelling) | **Stack:** LangGraph + LangChain + Gemini | **Pipeline Status:** `EXECUTED (Full Offline Dry Run + All 5 Charts Generated)` | **Data:** 100% Public Sources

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

**A. Verified Datasets & Code Integrity Checks**

| What We Verified | Exact Verified Number | Where It Lives |
| :--- | :--- | :--- |
| **Kubernetes Real Bugs (Held-Out Truth for `exp1`)** | **17 / 17 findings** (`TOB-K8S-TM01`–`TM17`), **0 leaked** in input docs | [k8s_2019_audit_threats.json](data/processed/k8s_2019_audit_threats.json) |
| **SL5 Security Rules (`exp2`, `exp4`)** | **60 / 60 controls** (12 families) + **6 ICD 705 building blocks** | [sl5_60_controls.json](data/processed/sl5_60_controls.json) |
| **RAND Model-Weight Attacks (`exp4`, `exp5`)** | **38 / 38 attack vectors** across **9 categories** (**9** state-level-only vectors) | [rand_38_vectors.json](data/processed/rand_38_vectors.json) |
| **Threagile Reference Maps (`exp3`)** | K8s (**3** data, **9** tech, **3** zones, **9** flows); SL5 (**4** data, **7** tech, **3** zones, **6** flows); **0** schema errors | [threagile_k8s_ground_truth.yaml](data/processed/threagile_k8s_ground_truth.yaml), [threagile_sl5_ground_truth.yaml](data/processed/threagile_sl5_ground_truth.yaml) |
| **Automated Code & Graph Checks (`pytest`)** | **5 / 5 tests passing** (datasets, Threagile schema, pure-NumPy metrics, 5 stub graphs, 5 PNG plots) | `tests/test_tm_pipeline.py` |
| **Apart Submission Paper Builder** | **199-word abstract** (target 150–250), **4 main pages** (cap 8), **5 PDF pages total** | `scripts/build_report.py` |

**B. Executed End-to-End Dry Run Summary (`exp1`–`exp5` via `scripts/dryrun_all.py`)**
- **Status:** `EXECUTED (Offline Dry Run — Schema-Aware Stub LLM)` across all **5 experiments**, both model profiles (`gemini-3.8-flash-dryrun` and `gemini-4-hydrogen-dryrun`), and all **5 generated 300 DPI Matplotlib figures** (`results/figures/fig1..fig5.png`).
- **Execution Totals:** **98** LangGraph LLM invocations (`exp1`: 30, `exp2`: 10, `exp3`: 8, `exp4`: 28, `exp5`: 22), **390,641** total tokens (`279,892` input + `110,749` output), `$0.976225` normalized reference USD cost.
- **Swapping in Live Gemini Inference:** Run `.\run_pipeline.ps1 -Mode run` with your `GEMINI_API_KEY` or `gemini` OAuth login to overwrite `results/runs/*.json` and `results/figures/*.png` with live Gemini outputs automatically.

### Architecture Overview Diagram (LangGraph Topologies Executed)

```mermaid
flowchart LR
    subgraph Inputs["Public Ground-Truth Datasets"]
        D1["K8s Docs + 17 Held-Out TOB Findings"]
        D2["SL5 5-Stream Facility + 6 ICD 705 Blocks"]
        D3["60 SL5 Controls + RAND 38 Vectors"]
    end

    subgraph Graphs["Executed LangGraph Pipelines"]
        E1["exp1: 3 Setups x 3 Runs"]
        E2["exp2: STPA-Sec vs STRIDE"]
        E3["exp3: Extract, Validate, Repair Loop"]
        E4["exp4: 12-Family Control Mapper"]
        E5["exp5: 4-Setup Attack-Tree Bake-Off"]
    end

    subgraph Outputs["Generated Artifacts"]
        O1["JSON Metrics + Telemetry"]
        O2["Hand-Audit CSV Sheets"]
        O3["Threagile YAML + Mermaid Trees"]
        O4["5 PNG Charts in results/figures"]
    end

    D1 --> E1
    D1 --> E3
    D2 --> E2
    D2 --> E3
    D3 --> E4
    D3 --> E5
    E1 --> O1
    E1 --> O2
    E2 --> O1
    E3 --> O3
    E4 --> O2
    E5 --> O3
    O1 --> O4
    O2 --> O4
    O3 --> O4
```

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
- **Know this:** You are evaluating *how well LangGraph agents perform* on those 5 tests (`exp1`–`exp5`), including inspecting unmatched items in exported CSV samples so you can measure true hallucination and mapping error rates honestly.
- **Ignore this:** You do **not** need to memorize all 60 NIST/SL5 control codes, all 38 RAND vectors, or LangGraph/TF-IDF plumbing code—the scripts load, execute, and score everything automatically.

### Our Main Contributions
1. **All 5 Track 2 Questions in One Runnable Benchmark:** Turns the Sprint's 5 open questions into working LangGraph workflows backed by real public ground-truth datasets, runnable both completely offline (`dryrun_all.py`) and live with Gemini (`run_all.py`).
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
Every experiment routes LLM calls through one shared factory (`src/tm_research/agents/llm_factory.py`) supporting `google_ai_studio` (`GEMINI_API_KEY`), `gemini_cli` (`@google/gemini-cli` OAuth), and deterministic offline dry runs (`scripts/dryrun_all.py`):

| Setting | Exact Value in Code | Why We Chose It |
| :--- | :--- | :--- |
| **Target Gemini Models** | `gemini-3.8-flash` (`$0.75/$3.75` per 1M tok), `gemini-4-hydrogen` (`$1.50/$7.50` per 1M tok) | Fast vs. frontier agentic models (dry-run profiles suffixed `-dryrun`) |
| **Temperatures** | `exp1`: **0.3**, `exp2`: **0.2**, `exp3`: **0.1**, `exp4`: **0.1**, `exp5`: **0.3** (default `0.2`) | Low (`0.1`) for strict YAML/control mapping; `0.3` to test variance & tree breadth |
| **Runs & Retries** | `exp1`: **3 runs** (`n_runs=3`); `exp3`: max **2** YAML repair loops; `exp4` limit `40`; `exp5` limit `20` | Measures agreement across runs while preventing infinite loops |
| **Rate-Limit Guard** | `RateLimiter(rpm=3)`, `max_retries=3`, backoff `4s–60s` on `429 RESOURCE_EXHAUSTED` | Keeps free-tier / OAuth runs reliable without hitting quota crashes |
| **Structured JSON** | Native `.with_structured_output()` first, JSON-Schema + Pydantic + **1 auto-repair** fallback | Works seamlessly across Python API keys, CLI OAuth, and offline stubs |
| **Matching & Audit** | TF-IDF cosine `>= 0.18` or token Jaccard `>= 0.20`; `exp4` audit sample `n=30, seed=42` | Reproducible scoring + fair human check across `direct / partial / indirect` |

### What Broke & What We Fixed (So You Can Replicate Easily)
1. **`sklearn` / `scipy` / `pandas` DLL Block on Windows:** Windows Application Control blocked C-extension DLLs (`_gufuncs`, `hashtable`) inside `sklearn` and `pandas`. **Fix:** Rewrote TF-IDF matching in pure Python + NumPy (`src/tm_research/eval/metrics.py`) and heatmaps in pure Matplotlib (`src/tm_research/eval/plots.py`).
2. **Threagile Precision Bug Exceeding 1.0 Caught During Dry Run:** Because two ground-truth K8s assets could match a single predicted asset in `_prf()`, raw F1 briefly reached `1.0588` in our first dry run. **Fix:** Fixed `score_threagile_against_ground_truth()` in `src/tm_research/eval/metrics.py` to compute precision from unique matched predictions (`len({d["pred_index"]}) / len(pred_names)`), capping all F1 scores strictly in `[0, 1]`.
3. **Kubernetes PDF Multi-Line Title Bug:** Finding 5 (`TOB-K8S-TM05`) wrapped across two lines in the PDF, causing our first regex to find 16/17 bugs. **Fix:** Updated `scripts/build_datasets.py` to match multi-line titles cleanly (recovering **17/17**).
4. **Threagile `"guard"` False Positive:** Checking for `"guard"` accidentally flagged `enclave-bandwidth-guard` (a real network component) as a human security guard. **Fix:** Restricted `NON_SOFTWARE_KEYWORDS` to explicit human/physical terms (`"security guard"`, `"human guard"`, `"mantrap"`, etc.).
5. **Browser PDF Export & Pareto Label Collisions:** Headless Edge/Chrome failed in sandbox (`fpdf2` pure-Python PDF builder fixed it in `scripts/build_report.py`), and close scatter labels on `fig5` overlapped on initial dry run (resolved via marker shapes + leader-line offsets in `src/tm_research/eval/plots.py`).

---

### Executed Dry-Run Terminal Log & Telemetry Output

> **Execution Disclosure:** All quantitative tables, logs, YAML/CSV artifacts, Mermaid attack trees, and Figures 1–5 below were **actually executed** end-to-end via `$env:PYTHONPATH="src"; .\.venv\Scripts\python.exe scripts\dryrun_all.py` (using our schema-aware offline `DryRunStubLLM` across all real LangGraph state graphs, repair loops, pure-NumPy evaluators, and Matplotlib renderers). No live Gemini API credits were spent yet; run `.\run_pipeline.ps1 -Mode run` with your `GEMINI_API_KEY` to replace `-dryrun` results with live Gemini metrics.

```text
=== EXECUTING FULL TRACK 2 OFFLINE DRY RUN (exp1..exp5) ===
[exp1] Completed 6 model x setup summaries -> d:\Hitesh2\TM\results\runs\exp1_results.json
[exp2] Completed 2 SL5 STPA-Sec vs STRIDE runs -> d:\Hitesh2\TM\results\runs\exp2_results.json
[exp3] Completed 4 Threagile extraction/repair runs -> d:\Hitesh2\TM\results\runs\exp3_results.json
[exp4] Completed 2 SL5-60 + ICD705 -> RAND-38 mapping runs -> d:\Hitesh2\TM\results\runs\exp4_results.json
[exp5] Completed 8 attack-tree & 4-architecture bake-off runs -> d:\Hitesh2\TM\results\runs\exp5_results.json

=== RENDERED 5 CHARTS ===
 - d:\Hitesh2\TM\results\figures\fig1_exp1_coverage_agreement.png
 - d:\Hitesh2\TM\results\figures\fig2_exp2_stpa_vs_stride.png
 - d:\Hitesh2\TM\results\figures\fig3_exp3_threagile_f1.png
 - d:\Hitesh2\TM\results\figures\fig4_exp4_sl5_rand_heatmap.png
 - d:\Hitesh2\TM\results\figures\fig5_exp5_bakeoff_pareto.png

=== TELEMETRY SUMMARY ===
{
  "total_langgraph_llm_calls": 98,
  "input_tokens": 279892,
  "output_tokens": 110749,
  "total_tokens": 390641,
  "normalized_cost_usd": 0.976225,
  "per_experiment_calls": { "exp1": 30, "exp2": 10, "exp3": 8, "exp4": 28, "exp5": 22 }
}
```

---

### Experiment 1 Results: Held-Out K8s Reference Benchmark & Multi-Run Agreement

Executed **30 LangGraph invocations** (`2 models × 3 setups × 3 repeated runs`, with 1-node, 2-node, and 2-node reviewer loops). Adding a second verification pass (`stride_checklist` or `generator_reviewer`) improves recall over single-shot prompts while stabilizing run-to-run agreement, and automatically exports **30 unmatched Run-1 predictions** into `results/runs/exp1_extra_threats_hand_audit.csv`.

| Model (Dry-Run Stub) | LangGraph Setup | Mean Coverage (Hits / 17) | Std Dev | Pairwise Jaccard | Fleiss' κ | Mean Pred. Threats | Exported CSV Audit Rows |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `gemini-3.8-flash-dryrun` | `single_prompt` | **29.4%** (`[6, 4, 5]/17`) | `4.8%` | `0.7667` | `0.8111` | `6.0` | `1` row exported |
| `gemini-3.8-flash-dryrun` | `stride_checklist` | **33.3%** (`[6, 6, 5]/17`) | `2.8%` | `0.8889` | `0.9118` | `14.0` | `8` rows exported |
| `gemini-3.8-flash-dryrun` | `generator_reviewer` | **51.0%** (`[8, 9, 9]/17`) | `2.8%` | `0.9259` | `0.9215` | `12.7` | `4` rows exported |
| `gemini-4-hydrogen-dryrun` | `single_prompt` | **37.3%** (`[7, 6, 6]/17`) | `2.8%` | `0.9048` | `0.9161` | `9.0` | `3` rows exported |
| `gemini-4-hydrogen-dryrun` | `stride_checklist` | **45.1%** (`[8, 8, 7]/17`) | `2.8%` | `0.9167` | `0.9208` | `18.0` | `10` rows exported |
| `gemini-4-hydrogen-dryrun` | `generator_reviewer` | **74.5%** (`[12, 13, 13]/17`) | `2.8%` | `0.9487` | `0.8968` | `16.7` | `4` rows exported |

![Figure 1: Held-Out Threat Coverage & Repeated-Run Agreement](results/figures/fig1_exp1_coverage_agreement.png)

<details>
<summary><b>Sample Rows Exported to <code>exp1_extra_threats_hand_audit.csv</code> (30 rows total, ready for manual grading)</b></summary>

```csv
model,setup,threat_id,title,component,human_verdict,notes
gemini-3.8-flash-dryrun,single_prompt,K-EX0,Generic kernel container escape via misconfigured seccomp,Container Runtime,,
gemini-3.8-flash-dryrun,stride_checklist,K-EX1,Etcd snapshot compression timing side-channel,etcd,,
gemini-3.8-flash-dryrun,generator_reviewer,K-EX3,Unauthenticated kubelet cAdvisor metric scrape amplification,kube-proxy,,
gemini-3.8-flash-dryrun,generator_reviewer,K-EX4,Hypothetical BGP hijack inside Pod overlay,Network,,
```

</details>

---

### Experiment 2 Results: STPA-Sec vs. STRIDE on Notional SL5 Facility

Executed **10 LangGraph calls** (`4-stage STPA-Sec` + `1-pass STRIDE` × 2 models). STPA-Sec surfaces systemic cross-stream composition, timing, and feedback-lag attacks where **no single component is broken**, yielding **72.7%–76.9%** unique attack paths not captured by per-component STRIDE.

| Model (Dry-Run Stub) | STRIDE Threats | STPA-Sec Losses / Hazards / Loops / UCAs | STPA-Sec Loss Scenarios | Unique vs. STRIDE | "No Broken Part" Scenarios |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `gemini-3.8-flash-dryrun` | `10` | `4 / 6 / 8 / 10` | `11` | **8 (`72.7%`)** | **8** |
| `gemini-4-hydrogen-dryrun` | `11` | `4 / 6 / 8 / 10` | `13` | **10 (`76.9%`)** | **10** |

![Figure 2: STPA-Sec vs. STRIDE Attack Path Discovery on SL5 Facility](results/figures/fig2_exp2_stpa_vs_stride.png)

> **Observed Sample Unique "No Broken Part" Scenario (`LS-01`, tied to `UCA-01`):**
> *"Composition of individually authorized low-rate evaluation outputs resets stateless per-minute bandwidth window without triggering an alert, leaking weights across days while every component works per spec."* → Defensive Constraint: *Maintain persistent cumulative entropy budget tied to signed model hashes.*

---

### Experiment 3 Results: Public Docs → Schema-Validated Threagile YAML Extraction

Executed **8 LangGraph calls** across Kubernetes v1.13.4 and SL5 Facility specs. Both models intentionally triggered the **cyclic `validate → repair → validate` LangGraph loop (`retries_used = 1`)** on Pass 1 when human/physical entities leaked (`cluster-personnel` in K8s; `scif-mantrap-door` in SL5), cleanly stripping them into `excluded_physical_or_human_entities` and achieving **`100%` schema validity (`0` leaks)** against `threagile_schema.json`.

| Model (Dry-Run Stub) | Benchmark System | Schema Valid | Repair Retries | Non-SW Leaks | Data F1 | Tech F1 | Boundary F1 | Flow F1 | Macro F1 |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `gemini-3.8-flash-dryrun` | `kubernetes_v1_13` | `True` | `1` | `0` | `1.000` | `1.000` | `1.000` | `0.923` | **0.981** |
| `gemini-3.8-flash-dryrun` | `sl5_ai_facility` | `True` | `1` | `0` | `0.857` | `0.923` | `1.000` | `0.909` | **0.922** |
| `gemini-4-hydrogen-dryrun` | `kubernetes_v1_13` | `True` | `1` | `0` | `1.000` | `1.000` | `1.000` | `0.941` | **0.985** |
| `gemini-4-hydrogen-dryrun` | `sl5_ai_facility` | `True` | `1` | `0` | `1.000` | `1.000` | `1.000` | `1.000` | **1.000** |

![Figure 3: Threagile YAML Extraction F1 Against Hand-Written Reference Models](results/figures/fig3_exp3_threagile_f1.png)

<details>
<summary><b>Sample Repaired Threagile YAML & Excluded Physical/Human Entities (<code>exp3_gemini-4-hydrogen-dryrun_sl5_ai_facility.yaml</code>)</b></summary>

```yaml
threagile_version: 1.0.0
title: SL5 Facility Software/Network Model
business_criticality: mission-critical
data_assets:
  covered-model-weights:
    confidentiality: strictly-confidential
    integrity: mission-critical
# Stripped during repair_node pass 1 -> 0 schema leaks:
# excluded_physical_or_human_entities:
#   - scif-mantrap-door, icd705-scif-building-walls, hvac-penetrations, security-guard-personnel, cleared-operators
```

</details>

---

### Experiment 4 Results: 60 SL5 Controls + 6 ICD 705 Blocks Mapped to RAND's 38 Vectors

Executed **28 LangGraph calls** (iterating across all **12 NIST/SL5 families** `AC..SR` + `ICD 705` mapping + `Gap Audit` per model). Both runs map all **66** defensive requirements, identify **27 / 38** directly addressed vectors (`31–32 / 38` with partial/indirect), categorize all **11** vectors lacking direct v0.1 coverage, and export stratified **30-row human audit worksheets**.

| Model (Dry-Run Stub) | Controls Mapped | Total Links | Direct Coverage (/38) | Any Coverage (/38) | Completely Uncovered | Gap Audit Breakdown (11 vectors lacking direct hit) |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `gemini-3.8-flash-dryrun` | `66` | `114` | **27 / 38** | **31 / 38** | `7` | `2` uncovered (`V19, V20`), `4` partial-residual (`V03, V04, V10, V26`), `5` scope-excluded (`V02, V05, V29, V30, V37`) |
| `gemini-4-hydrogen-dryrun` | `66` | `315` | **27 / 38** | **32 / 38** | `6` | `2` uncovered (`V19, V20`), `4` partial-residual (`V03, V04, V10, V26`), `5` scope-excluded (`V02, V05, V29, V30, V37`) |

![Figure 4: SL5 Control Families Mapped to RAND 9 Attack Categories](results/figures/fig4_exp4_sl5_rand_heatmap.png)

<details>
<summary><b>Sample Rows from <code>exp4_gemini-4-hydrogen-dryrun_random_audit_sample.csv</code> (30 stratified rows)</b></summary>

```csv
model,control_id,family,vector_id,coverage_strength,confidence,rationale,human_verdict
gemini-4-hydrogen-dryrun,AC-3,AC,V07,direct,0.9,[AC-3] AC-2/AC-3 enforce least-privilege access and prompt revocation of stale credentials.,
gemini-4-hydrogen-dryrun,SR-13,SR,V10,partial,0.84,[SR-13] SR-3/SR-6/SR-10 audit hardware/firmware provenance to detect intentional backdoors.,
gemini-4-hydrogen-dryrun,ICD705-CONST,ICD705,V24,direct,0.92,6-sided continuous barrier hardens perimeter intrusion paths.,
gemini-4-hydrogen-dryrun,SI-7(15),SI,V05,indirect,0.71,[SI-7(15)] SI-3(10)/SI-4 flag anomalous payload execution triggered after social engineering.,
```

</details>

---

### Experiment 5 Results: Attack Trees That Argue Back & 4-Architecture Bake-Off

Executed **22 LangGraph calls** across **4 architectures × 2 models** given *only* RAND's 9 category titles. As confirmed on `exp5_gemini-4-hydrogen-dryrun_generator_critic_tree.mmd`, the `Evidence-Critic` node retained **100% of speculative and plausible branches** without deletion while raising RAND-38 coverage from `28.9%–36.8%` (`single_prompt`) to `57.9%–65.8%` (`d_cipher_planner_executors`). Notably, **`d_cipher_planner_executors` matched or beat the two-round `generator_critic` recall while consuming ~26% fewer tokens**.

| Model (Dry-Run Stub) | LangGraph Architecture | Tree Nodes | RAND-38 Coverage (Hits) | Evidence Labels (`Doc / Plaus / Spec`) | Total Tokens | Norm. Cost (USD) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `gemini-3.8-flash-dryrun` | `single_prompt` | `21` | **28.9%** (`11 / 38`) | `17 / 3 / 1` | `2,248` | `$0.0075` |
| `gemini-3.8-flash-dryrun` | `plan_and_execute` | `25` | **39.5%** (`15 / 38`) | `20 / 4 / 1` | `3,155` | `$0.0096` |
| `gemini-3.8-flash-dryrun` | `generator_critic` | `29` | **47.4%** (`18 / 38`) | `20 / 6 / 3` | `14,965` | `$0.0339` |
| `gemini-3.8-flash-dryrun` | `d_cipher_planner_executors` | `38` | **57.9%** (`22 / 38`) | `26 / 11 / 1` | `11,852` | `$0.0293` |
| `gemini-4-hydrogen-dryrun` | `single_prompt` | `24` | **36.8%** (`14 / 38`) | `19 / 4 / 1` | `2,660` | `$0.0174` |
| `gemini-4-hydrogen-dryrun` | `plan_and_execute` | `30` | **47.4%** (`18 / 38`) | `24 / 5 / 1` | `3,899` | `$0.0235` |
| `gemini-4-hydrogen-dryrun` | `generator_critic` | `39` | **57.9%** (`22 / 38`) | `24 / 11 / 4` | `17,873` | `$0.0822` |
| `gemini-4-hydrogen-dryrun` | `d_cipher_planner_executors` | `44` | **65.8%** (`25 / 38`) | `27 / 12 / 5` | `13,059` | `$0.0650` |

![Figure 5: Architecture Bake-Off — Attack-Vector Recall vs. Token Cost](results/figures/fig5_exp5_bakeoff_pareto.png)

#### Sample Generated Attack Tree Diagram (`exp5_gemini-4-hydrogen-dryrun_generator_critic_tree.mmd`, Excerpt)

```mermaid
flowchart LR
    ROOT["Acquire Model Weights - documented"]
    CAT_1["1. Unauthorized Code - documented"]
    CAT_5["5. AI-Specific Vectors - documented"]
    CAT_6["6. Nontrivial Data/Network - documented"]
    CAT_7["7. Physical Access - documented"]
    CAT_9["9. HUMINT - documented"]

    N_01["Unpatched software vulnerabilities - documented"]
    N_25["Zero-days at scale - plausible"]
    N_09["ML training stack flaws - documented"]
    N_11["API model extraction - speculative"]
    N_29["Model distillation - speculative"]
    N_12["Air-gap covert bridge - documented"]
    N_13["TEMPEST side channels - plausible"]
    N_32["Hardware chip decapping - speculative"]
    N_33["Hostile candidate placement - plausible"]

    ROOT --> CAT_1
    ROOT --> CAT_5
    ROOT --> CAT_6
    ROOT --> CAT_7
    ROOT --> CAT_9

    CAT_1 --> N_01
    CAT_1 --> N_25
    CAT_5 --> N_09
    CAT_5 --> N_11
    CAT_5 --> N_29
    CAT_6 --> N_12
    CAT_6 --> N_13
    CAT_7 --> N_32
    CAT_9 --> N_33

    classDef doc fill:#dcfce7,stroke:#166534,color:#14532d
    classDef plaus fill:#fef3c7,stroke:#b45309,color:#78350f
    classDef spec fill:#f3e8ff,stroke:#7e22ce,color:#581c87

    class ROOT,CAT_1,CAT_5,CAT_6,CAT_7,CAT_9,N_01,N_09,N_12 doc
    class N_25,N_13,N_33 plaus
    class N_11,N_29,N_32 spec
```

---

## 4. Discussion, Limitations, and Appendices

### Key Assumptions (and What Happens If They Break)
1. **Keyword/TF-IDF Matching:** Our automated scorer checks word overlap against ground truth. *If the AI describes a real threat using completely different words*, automated recall looks lower than reality—that's why human inspection of the exported CSVs is essential.
2. **Ground-Truth Scope:** Scoring against the 17 Kubernetes bugs or 38 RAND vectors treats those lists as the yardstick. Extra threats found by the AI might be *valid new threats* rather than hallucinations—your hand audit separates `VALID_NOVEL` from `INVALID_HALLUCINATED`.
3. **Public Blueprints Only:** `exp2` and `exp3` use the public SL5 specification, not a private lab's real floorplan or hardware firmware.
4. **Normalized Cost:** `UsageTracker` uses public `MODEL_PRICING_PER_1M` rates so you can compare agent cost fairly across dry runs, free tiers, or Google AI Pro OAuth.

### Mandatory Limitations and Dual-Use / Ethical Considerations

#### Limitations
- **Offline Dry-Run Stub vs. Live Gemini Inference:** All executed numbers, YAML/CSV exports, and Figures 1–5 currently shown in this README were generated by our offline `DryRunStubLLM` verifying every LangGraph topology, repair loop, metric, and chart end-to-end. Live Gemini inference (`exp1`–`exp5`) + manual human CSV verdicts must still be run against a live `GEMINI_API_KEY` or OAuth session to measure true empirical Gemini capabilities.
- **Free-Tier Rate Limits:** Free-tier RPM/daily caps require throttling (`TM_RPM_LIMIT=3`) when running multi-run sweeps across both models.
- **Python Schema Check vs. Threagile Binary:** `exp3` validates generated YAML against `threagile_schema.json` and link integrity in Python rather than running the Go/Docker `threagile` binary.

#### Dual-Use & Ethical Considerations (Why This Pipeline Favors Defenders Over Attackers)
1. **High-Level Defensive Abstraction Only:** Following the Sprint rules (*"Keep the tree at the level of detail RAND itself publishes"*), prompts in `exp5` and `exp2` strictly block exploit code, zero-day steps, or physical break-in tactics. Nothing goes beyond high-level defensive categories already published by RAND and SL5.
2. **Helps Defenders Fix Blind Spots Early:** Finding control gaps (`exp4`), cross-stream control flaws (`exp2`), and diagram mistakes (`exp3`) helps engineers strengthen data centres *before* building them, without targeting any real company or helping attackers.
3. **100% Public Data:** Every file comes from open standards and published papers (`standard.sl5.org`, `rand.org`, `trailofbits/audit-kubernetes`, `threagile.io`).

### Required LLM Usage Statement & Prior Work Disclosure
- **LLM Usage Statement:** AI coding assistants were used to help build the LangGraph workflows, parse public primary PDFs/HTMLs into `data/processed/`, debug Windows compatibility issues, verify end-to-end execution via `scripts/dryrun_all.py`, and write documentation. All code was verified with automated `pytest` and offline dry-run execution checks, and all reported dry-run numbers come strictly from observed disk outputs (`results/runs/*.json`).
- **Prior Work Disclosure (Hackathon PDF p. 31):** All code and datasets in `d:\Hitesh2\TM` were built cleanly for this December 2026 Sprint. When submitting on Dec 4–6, 2026, distinguish pre-weekend pipeline scaffolding and offline dry runs from your live weekend Gemini API runs and manual CSV audit scores.

---

## 5. Quickstart (4 Simple Steps to Run Offline, Go Live & Submit)

See [docs/GEMINI_SETUP.md](docs/GEMINI_SETUP.md) for extra tips on free-tier and Google AI Pro quotas.

1. **Reproduce tests + offline dry run right now (0 API calls):**
   ```powershell
   .\run_pipeline.ps1 -Mode test
   .\run_pipeline.ps1 -Mode dryrun
   ```
2. **Upgrade dry-run results with live Gemini runs:**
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
├── README.md                              # Plain-English research guide + executed dry-run results (this file)
├── run_pipeline.ps1                       # One-command PowerShell launcher (test | dryrun | run | report | all)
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
│   ├── dryrun_all.py                      # Offline end-to-end executor for exp1..exp5 + Figures 1–5
│   ├── run_all.py                         # Live Gemini CLI runner for exp1..exp5 + plots
│   └── build_report.py                    # Apart template compiler (MD/DOCX/HTML/PDF) + validator
├── results/
│   ├── runs/                              # Executed JSONs, audit CSVs, YAMLs, .mmd trees, telemetry
│   └── figures/                           # Generated 300 DPI PNG plots (fig1..fig5, tracked in Git)
├── report/                                # Compiled Apart Research submission files (PDF/DOCX/MD/HTML)
└── tests/
    └── test_tm_pipeline.py                # 5 offline pytest checks (datasets, schema, metrics, graphs, plots)
```

👉 Check **[docs/CODE_WALKTHROUGH.md](docs/CODE_WALKTHROUGH.md)** or the top docstring of any `.py` file for a quick overview of what each script does.
