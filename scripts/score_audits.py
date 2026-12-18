"""Score graded human-audit CSVs for Experiment 1 (`invalid_rate`) and Experiment 4 (`error_rate`).

Usage:
    $env:PYTHONPATH="src"; python scripts/score_audits.py
"""

from __future__ import annotations

import json
from pathlib import Path

from tm_research.eval.metrics import summarize_exp1_human_audit, summarize_exp4_human_audit

ROOT = Path(__file__).resolve().parents[1]
RUNS_DIR = ROOT / "results" / "runs"


def score_all_audits(runs_dir: Path = RUNS_DIR) -> dict[str, object]:
    """Read graded Exp 1 and Exp 4 human-audit CSVs and save `human_audit_summary.json`."""
    exp1_csv = runs_dir / "exp1_extra_threats_hand_audit.csv"
    exp1_summary = summarize_exp1_human_audit(exp1_csv)

    exp4_summaries: list[dict[str, object]] = []
    for p in sorted(runs_dir.glob("exp4_*_random_audit_sample.csv")):
        item = summarize_exp4_human_audit(p)
        item["file"] = p.name
        exp4_summaries.append(item)

    payload = {"exp1_invalid_rate": exp1_summary, "exp4_mapping_error_rate": exp4_summaries}
    out_path = runs_dir / "human_audit_summary.json"
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


if __name__ == "__main__":
    summary = score_all_audits()
    print(json.dumps(summary, indent=2))
