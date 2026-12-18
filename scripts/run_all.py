"""Master CLI orchestrator for executing all 5 Track 2 LangGraph experiments & figures.

Overview
--------
Runs any subset of `exp1`..`exp5` across one or more Gemini models using either
Google AI Studio (`GEMINI_API_KEY`) or `@google/gemini-cli` OAuth (`gemini_cli` for
Google AI Pro), enforces RPM rate-limiting via `RateLimiter`, logs token/cost/latency
telemetry via `UsageTracker`, and renders Figures 1-5 via `generate_all_plots()`.

CLI Options (`main()`)
----------------------
- `--experiments`: Subset from `{exp1, exp2, exp3, exp4, exp5}` (default: all 5)
- `--models`: Space-separated Gemini model IDs (e.g., `gemini-3.8-flash gemini-4-hydrogen`)
- `--provider`: `google_ai_studio` (API key) or `gemini_cli` (OAuth CLI subprocess)
- `--n-runs`: Repeated independent runs for Exp 1 agreement statistics (default: 3)
- `--rpm`: Requests-per-minute throttle to prevent free-tier 429 errors (default: 3)

Outputs (`results/`)
--------------------
- `results/runs/exp1_results.json` .. `exp5_results.json` + human-audit CSVs & `.mmd` trees
- `results/runs/usage_telemetry.json` (total tokens, latency, normalized USD cost)
- `results/figures/fig1_exp1_coverage_agreement.png` .. `fig5_exp5_bakeoff_pareto.png`

Usage
-----
    python scripts/run_all.py --provider google_ai_studio --models gemini-3.8-flash gemini-4-hydrogen --rpm 3 --n-runs 3
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from dotenv import load_dotenv

from tm_research.agents.exp1_reference_benchmark import run_exp1
from tm_research.agents.exp2_stpa_sec_vs_stride import run_exp2
from tm_research.agents.exp3_threagile_extractor import run_exp3
from tm_research.agents.exp4_sl5_rand_mapper import run_exp4
from tm_research.agents.exp5_attack_trees_bakeoff import run_exp5
from tm_research.agents.llm_factory import RateLimiter, UsageTracker
from tm_research.eval.plots import generate_all_plots

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data" / "processed"
RAW_DIR = ROOT / "data" / "raw"
RUNS_DIR = ROOT / "results" / "runs"
FIG_DIR = ROOT / "results" / "figures"


def main() -> None:
    load_dotenv(ROOT / ".env")
    parser = argparse.ArgumentParser(description="Run Track 2 Threat Modelling LangGraph Experiments")
    parser.add_argument(
        "--experiments",
        nargs="+",
        default=["exp1", "exp2", "exp3", "exp4", "exp5"],
        choices=["exp1", "exp2", "exp3", "exp4", "exp5"],
        help="Subset of experiments to run",
    )
    parser.add_argument(
        "--models",
        nargs="+",
        default=[m.strip() for m in os.getenv("TM_MODELS", "gemini-3.8-flash,gemini-4-hydrogen").split(",") if m.strip()],
        help="Gemini model IDs to evaluate (e.g., gemini-3.8-flash gemini-4-hydrogen)",
    )
    parser.add_argument(
        "--provider",
        default=os.getenv("TM_PROVIDER", "google_ai_studio"),
        choices=["google_ai_studio", "gemini_cli"],
        help="google_ai_studio (GEMINI_API_KEY) or gemini_cli (Google AI Pro OAuth)",
    )
    parser.add_argument("--n-runs", type=int, default=int(os.getenv("TM_REPEATED_RUNS", "3")))
    parser.add_argument("--rpm", type=int, default=int(os.getenv("TM_RPM_LIMIT", "3")))
    parser.add_argument(
        "--judge-model",
        default=os.getenv("TM_JUDGE_MODEL") or None,
        help="Optional separate judge model for Exp 2 semantic comparison (avoids self-judging bias)",
    )
    parser.add_argument(
        "--no-resume",
        action="store_false",
        dest="resume",
        default=True,
        help="Disable per-run checkpoint resume and recompute all runs from scratch",
    )
    args = parser.parse_args()

    RUNS_DIR.mkdir(parents=True, exist_ok=True)
    FIG_DIR.mkdir(parents=True, exist_ok=True)

    tracker = UsageTracker()
    limiter = RateLimiter(rpm=args.rpm)
    telemetry_path = RUNS_DIR / "usage_telemetry.json"

    def _flush_telemetry() -> None:
        telemetry_path.write_text(json.dumps(tracker.summary(), indent=2), encoding="utf-8")

    print(
        f"Running {args.experiments} | provider={args.provider} | models={args.models} "
        f"| rpm={args.rpm} | resume={args.resume}"
    )

    if "exp1" in args.experiments:
        print("\n=== Running Experiment 1: Held-Out Kubernetes Reference Benchmark ===")
        run_exp1(
            data_dir=DATA_DIR,
            output_dir=RUNS_DIR,
            models=args.models,
            n_runs=args.n_runs,
            provider=args.provider,
            tracker=tracker,
            rate_limiter=limiter,
            resume=args.resume,
        )
        _flush_telemetry()

    if "exp2" in args.experiments:
        print("\n=== Running Experiment 2: STPA-Sec vs STRIDE on SL5 Facility ===")
        run_exp2(
            data_dir=DATA_DIR,
            output_dir=RUNS_DIR,
            models=args.models,
            judge_model=args.judge_model,
            provider=args.provider,
            tracker=tracker,
            rate_limiter=limiter,
            resume=args.resume,
        )
        _flush_telemetry()

    if "exp3" in args.experiments:
        print("\n=== Running Experiment 3: Public Docs -> Threagile YAML Extraction ===")
        run_exp3(
            data_dir=DATA_DIR,
            raw_dir=RAW_DIR,
            output_dir=RUNS_DIR,
            models=args.models,
            provider=args.provider,
            tracker=tracker,
            rate_limiter=limiter,
            resume=args.resume,
        )
        _flush_telemetry()

    if "exp4" in args.experiments:
        print("\n=== Running Experiment 4: SL5 60 Controls -> RAND 38 Vectors Mapping ===")
        run_exp4(
            data_dir=DATA_DIR,
            output_dir=RUNS_DIR,
            models=args.models,
            provider=args.provider,
            tracker=tracker,
            rate_limiter=limiter,
            resume=args.resume,
        )
        _flush_telemetry()

    if "exp5" in args.experiments:
        print("\n=== Running Experiment 5: Attack Trees That Argue Back + Architecture Bake-Off ===")
        run_exp5(
            data_dir=DATA_DIR,
            output_dir=RUNS_DIR,
            models=args.models,
            provider=args.provider,
            tracker=tracker,
            rate_limiter=limiter,
            resume=args.resume,
        )
        _flush_telemetry()

    _flush_telemetry()
    figs = generate_all_plots(RUNS_DIR, FIG_DIR, DATA_DIR)
    print(f"\nDone! Usage telemetry -> {telemetry_path}")
    print(f"Generated {len(figs)} figure(s): {[str(f) for f in figs]}")


if __name__ == "__main__":
    main()
