# Plain-English Guide to Track 2: Threat Modelling (All 5 Screenshot Questions Answered)

This guide translates the Apart Research × Security Level 5 (SL5) Sprint overview and Track 2 research questions into intuitive, easy-to-understand explanations—showing **what each question asks**, **why existing AI security research struggles with it**, and **how our LangGraph pipeline tests and answers it end-to-end**.

---

## The Big Picture: Why Is Frontier AI Threat Modelling Different?

Traditional software threat modelling usually looks at **one app** (e.g., a web server or 5G protocol) and assumes a **criminal hacker**.
In **SL5 (Security Level 5)**, the target is an entire **frontier AI data centre** (holding multi-billion-dollar model weights), and the attacker is a **top-priority nation-state intelligence operation (OC5)** that can attack:
1. **Software & Networks** (zero-days, misconfigurations, AI/ML frameworks)
2. **Hardware & Accelerators** (GPU firmware, chip tampering, side channels)
3. **Physical Buildings** (break-ins, RF/TEMPEST emanations, rogue USBs)
4. **Supply Chains** (compromised servers, third-party dependencies, vendors)
5. **People / HUMINT** (bribery, extortion, planted insiders)

If an LLM only prints a generic STRIDE checklist for a web API, it misses most of the ways a nation-state actually steals frontier AI weights. Track 2 asks **five concrete empirical questions** to figure out where LLMs help, where they fail, and which agentic structures work best.

---

## Question-by-Question Breakdown (From Your Screenshot)

### Question 1: Benchmarking Threat Models Against a Held-Out Expert Audit
> *"If several models and agent setups threat-model the same reference system, how much of a held-out list of threats does each one find, how many of its other threats turn out invalid when checked by hand, and how much do repeated runs agree?"*

- **Why it matters:** Prior papers (AbdulGhaffar & Matrawy, 2025; Pourhanifeh et al., 2026) mostly asked LLMs to *sort already-known 5G threats* into STRIDE boxes. That does not tell us whether an LLM can **discover threats from scratch** on a real complex system, nor whether it hallucinates fake threats or gives completely different answers if you ask twice.
- **How we test & answer it (`exp1_reference_benchmark.py`):**
  - **Reference System:** Kubernetes v1.13.4 from the famous **2019 CNCF Security Audit by Trail of Bits**. We give the AI *only* the architecture/component/dataflow pages (pages 8–26) and **hold out** the 17 official expert findings (`TOB-K8S-TM01` to `TOB-K8S-TM17` on pages 28–53).
  - **Three LangGraph Setups Compared:**
    1. `single_prompt`: One LLM call generates threats directly.
    2. `stride_checklist`: Two-pass sweep (Control Plane STRIDE → Worker/Runtime STRIDE).
    3. `generator_reviewer`: Generator drafts threats → skeptical Reviewer checks defaults, silent policy failures, and unauthenticated local ports → refines once.
  - **Three Metrics Reported:**
    1. **Coverage (%):** Share of the 17 held-out Trail of Bits findings recovered.
    2. **Invalid Rate (%):** All *extra* threats not in the 17 held-out list are automatically exported to `exp1_extra_threats_hand_audit.csv` so you can label each as `VALID_NOVEL`, `DUPLICATE`, or `INVALID_HALLUCINATED`.
    3. **Run-to-Run Agreement:** Running each setup `N=3` times measures **Pairwise Jaccard** and **Fleiss' kappa**—proving whether results are reproducible or random luck.

---

### Question 2: STPA-Sec vs. STRIDE on a Notional Reference System
> *"Can an LLM run STPA-Sec on a notional reference system, and does it find attack paths that a STRIDE threat model of the same system misses?"*

- **Easy Intuition — STRIDE vs. STPA-Sec:**
  - **STRIDE** looks at **individual boxes and arrows** (e.g., *"Can someone spoof this API? Can someone tamper with this database?"*). It is great at finding broken/vulnerable components.
  - **STPA-Sec** (Young & Leveson, 2014) treats security as a **control-loop problem**, originally proven on the US Missile Defense System (Thomas et al., 2012) where analysts found paths to an accidental missile launch **even when every single hardware and software part worked properly ("no broken part")**!
  - In an SL5 AI data centre, an example of a *"no broken part"* attack path is **composition / timing exploitation**: e.g., an authorized researcher sends small, individually approved code runs whose cumulative outputs leak weight statistics below the bandwidth-guard threshold, or an emergency maintenance override opens physical access while IDS alarm verification is delayed.
- **How we test & answer it (`exp2_stpa_sec_vs_stride.py`):**
  - Both workflows read the same **Notional SL5 Facility Spec** (`sl5_notional_facility.md`, spanning Network, Physical, Machine, Personnel, and Supply Chain).
  - Our 4-stage LangGraph **STPA-Sec pipeline** explicitly models:
    1. **Losses & Hazards** (what unacceptable weight/key losses must never occur)
    2. **5-Stream Control Structure** (Controllers, Control Actions, Feedback Loops)
    3. **Unsafe Control Actions (UCAs)** using all 4 STPA guidewords (*Not Providing*, *Providing Causes Hazard*, *Wrong Timing/Order*, *Stopped Too Soon/Applied Too Long*)
    4. **Causal Attack Scenarios**, flagging paths where *no component is broken* and counting how many paths component-level STRIDE misses!

---

### Question 3: Extracting Public Docs into Threagile YAML
> *"Can an agent extract that map from the public documentation of a system into a machine-readable model, such as Threagile's YAML format (Schneider, 2020), and what share of the assets, trust boundaries and data flows in a hand-written model does it get right? (Threagile models software and networks, not buildings or people.)"*

- **Why it matters:** Automated threat-modelling-as-code tools like **Threagile** only work once someone writes a clean YAML architecture graph (`data_assets`, `technical_assets`, `communication_links`, `trust_boundaries`). Writing that YAML manually is slow, and LLMs frequently make two mistakes: (a) broken YAML references (dangling link targets), and (b) **scope violations** (putting physical buildings, HVAC, mantraps, or security guards into a software-only tool).
- **How we test & answer it (`exp3_threagile_extractor.py`):**
  - Our cyclic LangGraph agent **Extracts → Compiles YAML → Deterministically Validates** against the official `threagile_schema.json` + a **Non-Software Scope Filter** (automatically moving buildings/people into `excluded_physical_or_human_entities`) → **Repairs** any errors up to 2 times!
  - We score Precision, Recall, and F1 on all 4 sections (`data_assets`, `technical_assets`, `trust_boundaries`, `communication_links`) against two hand-authored ground-truth YAML models (`threagile_k8s_ground_truth.yaml` and `threagile_sl5_ground_truth.yaml`).

---

### Question 4: Mapping SL5 Controls to RAND's 38 Attack Vectors (+ Gap Analysis)
> *"Taking RAND's approximately 38 attack vectors against model weights as the list of threats, can an LLM map each SL5 control to the vectors it addresses and list the vectors no control covers, in a form an expert can check mapping by mapping? Where does it go wrong?"*

- **Why it matters:** The **SL5 Standard v0.1.3** contains **60 tailored controls** across 12 NIST SP 800-53 / 800-161 families plus **ICD 705 facility construction requirements**. **RAND RR-A2849-1** defines **38 meaningfully distinct attack vectors** across 9 categories. Defenders need to know: *Which of the 38 ways to steal weights are actually stopped by SL5, and which remain uncovered?* Crucially, SL5 v0.1 intentionally prioritizes **long-lead-time measures** (buildings, hardware RoT, supply chain), so some gaps are deliberate while others are real blind spots (e.g., API model extraction/distillation or runtime patch gaps).
- **How we test & answer it (`exp4_sl5_rand_mapper.py`):**
  - Loops cleanly by NIST family (`AC`, `CM`, `IA`, `IR`, `PE`, `PM`, `PS`, `RA`, `SA`, `SR`, `SC`, `SI`) + ICD 705 requirements, producing a row-by-row auditable CSV (`control_id → vector_id`, `coverage_strength`, `rationale`, `confidence`).
  - Produces the **Gap List** classifying uncovered vectors into `deliberate_short_lead_time_exclusion`, `partial_residual_gap`, or `uncovered_gap`.
  - Automatically draws a **stratified random sample of 30 mappings** (`exp4_*_random_audit_sample.csv`) so an expert checks them one by one to measure the LLM's **empirical mapping error rate** (catching common mistakes like over-claiming that physical access controls stop API extraction).

---

### Question 5: Attack Trees That Argue Back + Architecture Bake-Off
> *"Can LLM agents find attack vectors against a data centre that a single pass misses, for example with one agent generating attack trees (Schneier, 1999) and another critiquing them? RAND's full list of vectors offers one way to measure how much an approach finds."*

- **Why the "Do-Not-Delete" Rule Matters:** If a Critic agent deletes speculative branches, it creates blind spots against *novel* state-level attacks (like Stuxnet-style air-gap jumps before they were widely known). Instead, the Critic **preserves every node** and attaches an evidence tag:
  - **`documented`**: Backed by cited public incidents/standards (CISA, GTIG, Anthropic, SL5, RAND).
  - **`plausible`**: Technically sound mechanism without a cited public weight-theft incident.
  - **`speculative`**: Hypothetical or weak path kept visible for red-team awareness.
- **How we test & answer it (`exp5_attack_trees_bakeoff.py`):**
  - **Leakage-Free Setup:** The Generator receives **ONLY RAND's 9 category names**—never the 38 specific vector names—and operates strictly at RAND's conceptual defensive level (zero exploit payloads!).
  - **4-Architecture Bake-Off (Track 2 / Either Track, PDF p. 27):** Compares `single_prompt` vs. `plan_and_execute` vs. `generator_critic` vs. `d_cipher_planner_executors` (D-CIPHER Planner + specialized Cyber/AI and Physical/Supply/HUMINT Executors + Critic) and plots **Coverage of RAND's 38 Vectors (Quality) vs. Token Cost & Latency**!
