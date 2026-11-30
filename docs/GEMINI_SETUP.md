# Running Experiments & Evaluations with Google AI Pro / Google AI Studio

Here is an exact guide to how **Google AI Pro** accounts interact with developer APIs—and **three practical ways** to run all LangGraph experiments and evaluations using your Google account.

---

## 1. How Google AI Pro Accounts Work with APIs (Important Distinction)

- A **Google AI Pro** subscription upgrades your **consumer Google account** (`gemini.google.com`, NotebookLM, 2 TB storage, etc.).
- **Google AI Studio (`GEMINI_API_KEY`)** manages developer API keys separately from consumer subscriptions—meaning generating an API key in Google AI Studio without a Cloud billing account runs on the **AI Studio Free Tier**, even if your Google account holds a consumer Pro plan.
- **HOWEVER**, Google's official **`@google/gemini-cli`** supports **"Sign in with Google" (OAuth)**, which connects directly to your Google account / Code Assist quota pool.
- Therefore, our LangGraph factory (`src/tm_research/agents/llm_factory.py`) natively supports **BOTH** paths—zero code edits required.

---

## 2. Option A (Fastest & Most Reliable): Google AI Studio Free-Tier `GEMINI_API_KEY`

Works out of the box with Python (`langchain-google-genai`)—no Node.js required.

1. Sign into **Google AI Studio** (`https://aistudio.google.com/apikey`) using your Google account.
2. Click **Create API Key** and copy it.
3. In `d:\Hitesh2\TM\`, copy `.env.example` to `.env`:
   ```powershell
   Copy-Item .env.example .env
   ```
4. Set inside `.env`:
   ```env
   TM_PROVIDER=google_ai_studio
   GEMINI_API_KEY=AIza...your_key...
   TM_MODELS=gemini-3.8-flash,gemini-4-hydrogen
   TM_RPM_LIMIT=3
   TM_MAX_RETRIES=3
   TM_REPEATED_RUNS=3
   ```
5. Run the experiments with built-in RPM throttling (safe for free-tier limits):
   ```powershell
   d:\Hitesh2\TM\.venv\Scripts\python.exe scripts\run_all.py --models gemini-3.8-flash gemini-4-hydrogen --rpm 3 --n-runs 3
   ```
   > **Tip for pacing quotas:** Run `gemini-3.8-flash` across all 5 experiments first, then run `--models gemini-4-hydrogen --experiments exp1 exp2 exp5 --rpm 3 --n-runs 3` if you want to pace daily free-tier RPD limits across models.

---

## 3. Option B (Using Google AI Pro OAuth Quota): `@google/gemini-cli` Adapter

If you want LangGraph to invoke Gemini through your **Google Account OAuth session** instead of an AI Studio API key:

1. Install **Node.js (LTS)** from `https://nodejs.org/`.
2. Install Google's official Gemini CLI globally:
   ```powershell
   npm install -g @google/gemini-cli
   ```
3. Run `gemini` once in PowerShell and choose **"Login with Google"** to sign in with your Google AI Pro account:
   ```powershell
   gemini
   ```
4. Switch `.env` to `gemini_cli`:
   ```env
   TM_PROVIDER=gemini_cli
   TM_MODELS=gemini-3.8-flash,gemini-4-hydrogen
   TM_RPM_LIMIT=3
   ```
5. Run the exact same LangGraph pipeline:
   ```powershell
   d:\Hitesh2\TM\.venv\Scripts\python.exe scripts\run_all.py --provider gemini_cli --models gemini-3.8-flash gemini-4-hydrogen
   ```
   Under the hood, `GeminiCLIChatModel` in `llm_factory.py` implements LangChain's `BaseChatModel`, invokes `gemini -m <model> -p <prompt> --output-format json`, parses token counts from CLI stats, and validates outputs through Pydantic + self-repair.

---

## 4. Option C (Hybrid Workflow): Using `gemini.google.com` Pro Web UI for Human Audits

Apart Research judges reward **verified human audits** alongside automated LLM runs (especially for Q1 `invalid_rate` and Q4 `mapping_error_rate`):
1. Run `scripts/run_all.py` via Option A or B to produce:
   - `results/runs/exp1_extra_threats_hand_audit.csv` (Q1 extra threats)
   - `results/runs/exp4_<model>_random_audit_sample.csv` (Q4 30-row mapping sample)
2. Use your **Google AI Pro web app (`gemini.google.com`)** as an independent second-opinion reviewer alongside your own domain reading to verify each row in those CSVs, fill in `human_verdict` and `human_reviewer_notes`, and compute the exact empirical error rate.
3. Re-run `scripts/build_report.py` to compile updated tables, Figures 1–5, `.docx`, and `.pdf`.

---

## 5. Exact Cost & Quota Budget Estimate (Full End-to-End Suite)

| Experiment | Approximate LLM Calls (`1 model`) | Notes |
| :--- | :---: | :--- |
| **Exp 1** (`3 setups x 3 runs`) | ~18 calls | Set `--n-runs 1` first for a smoke test (~6 calls) |
| **Exp 2** (`STPA-Sec 4 steps + STRIDE`) | 5 calls | Lightweight & fast |
| **Exp 3** (`2 systems x extract + up to 2 repairs`) | 2–6 calls | Stops immediately if valid on Pass 1 |
| **Exp 4** (`12 SL5 families + ICD 705 + gap audit`) | 14 calls | Maps all 60 controls + 6 ICD 705 blocks |
| **Exp 5** (`4 architectures Bake-Off`) | ~11 calls | Logs exact token cost per architecture |
| **Total (Full Benchmark, 1 Model)** | **~50–54 calls** | Comfortably fits inside a single day's free Flash / OAuth quota |
