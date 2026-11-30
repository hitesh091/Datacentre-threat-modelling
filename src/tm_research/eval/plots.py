"""Generate publication-grade 300 DPI PNG figures from verified JSON experiment outputs.

Overview
--------
Uses headless Matplotlib (`Agg` backend, isolated `MPLCONFIGDIR`) with pure NumPy/CSV
inputs to render numbered, report-ready charts corresponding to Figures 1-5 in
`report/Apart_Track2_Submission.*`. Missing run JSONs are skipped cleanly without error.

Functions & Generated Figures (`results/figures/`)
--------------------------------------------------
- `plot_exp1(runs_dir, fig_dir)` -> `fig1_exp1_coverage_agreement.png`:
  Grouped bars showing Held-Out Kubernetes Coverage (% +/- std) & Jaccard Agreement (%).
- `plot_exp2(runs_dir, fig_dir)` -> `fig2_exp2_stpa_vs_stride.png`:
  STRIDE threats vs. STPA-Sec scenarios, unique discoveries, and no-broken-part paths.
- `plot_exp3(runs_dir, fig_dir)` -> `fig3_exp3_threagile_f1.png`:
  Threagile YAML extraction F1 across Data Assets, Technical Assets, Boundaries, and Flows.
- `plot_exp4(runs_dir, fig_dir, data_dir)` -> `fig4_exp4_sl5_rand_heatmap.png`:
  12x9 heatmap mapping SL5 NIST/ICD-705 control families onto RAND's 9 attack categories.
- `plot_exp5(runs_dir, fig_dir)` -> `fig5_exp5_bakeoff_pareto.png`:
  Architecture Bake-Off scatter plot comparing RAND-38 coverage (%) vs. tokens consumed.
- `generate_all_plots(runs_dir, fig_dir, data_dir)`: Runs all 5 plotters and returns paths.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

os.environ.setdefault("MPLCONFIGDIR", str(Path(tempfile.gettempdir()) / "tm_mplcache"))
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

plt.rcParams.update({"axes.grid": True, "grid.alpha": 0.3, "font.size": 10})


def plot_exp1(runs_dir: Path, fig_dir: Path) -> Path | None:
    p = runs_dir / "exp1_results.json"
    if not p.exists():
        return None
    data = json.loads(p.read_text(encoding="utf-8")).get("summaries", [])
    if not data:
        return None

    labels = [f"{r['model']}\n({r['setup']})" for r in data]
    covs = [r["mean_coverage"] * 100 for r in data]
    stds = [r["std_coverage"] * 100 for r in data]
    jaccards = [r["pairwise_jaccard"] * 100 for r in data]

    x = np.arange(len(labels))
    w = 0.36
    fig, ax = plt.subplots(figsize=(10, 4.8))
    ax.bar(x - w / 2, covs, w, yerr=stds, capsize=4, label="Held-Out K8s Coverage (%)", color="#1f6f50")
    ax.bar(x + w / 2, jaccards, w, label="Run-to-Run Jaccard Agreement (%)", color="#3b82f6")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=18, ha="right", fontsize=9)
    ax.set_ylim(0, 105)
    ax.set_ylabel("Percentage (%)")
    ax.set_title("Figure 1: Held-Out Threat Coverage & Repeated-Run Agreement (2019 K8s Audit)")
    ax.legend(frameon=True)
    fig.tight_layout()
    out = fig_dir / "fig1_exp1_coverage_agreement.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def plot_exp2(runs_dir: Path, fig_dir: Path) -> Path | None:
    p = runs_dir / "exp2_results.json"
    if not p.exists():
        return None
    runs = json.loads(p.read_text(encoding="utf-8")).get("runs", [])
    if not runs:
        return None

    models = [r["model"] for r in runs]
    stride_cnt = [r["stride_count"] for r in runs]
    stpa_total = [r["stpa_counts"]["loss_scenarios"] for r in runs]
    stpa_unique = [r["stpa_counts"]["unique_vs_stride_count"] for r in runs]
    no_broken = [r["stpa_counts"]["no_broken_part_scenarios"] for r in runs]

    x = np.arange(len(models))
    w = 0.2
    fig, ax = plt.subplots(figsize=(9, 4.6))
    ax.bar(x - 1.5 * w, stride_cnt, w, label="STRIDE Threats", color="#64748b")
    ax.bar(x - 0.5 * w, stpa_total, w, label="STPA-Sec Loss Scenarios", color="#0ea5e9")
    ax.bar(x + 0.5 * w, stpa_unique, w, label="Unique to STPA-Sec (Missed by STRIDE)", color="#10b981")
    ax.bar(x + 1.5 * w, no_broken, w, label="No-Broken-Part Interactions", color="#f59e0b")
    ax.set_xticks(x)
    ax.set_xticklabels(models)
    ax.set_ylabel("Count of Attack Paths")
    ax.set_title("Figure 2: STPA-Sec vs. STRIDE Attack Path Discovery on SL5 Facility")
    ax.legend(frameon=True)
    fig.tight_layout()
    out = fig_dir / "fig2_exp2_stpa_vs_stride.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def plot_exp3(runs_dir: Path, fig_dir: Path) -> Path | None:
    p = runs_dir / "exp3_results.json"
    if not p.exists():
        return None
    runs = json.loads(p.read_text(encoding="utf-8")).get("runs", [])
    if not runs:
        return None

    labels = [f"{r['model']}\n({r['system']})" for r in runs]
    cats = ["data_assets", "technical_assets", "trust_boundaries", "communication_links"]
    x = np.arange(len(labels))
    w = 0.19
    fig, ax = plt.subplots(figsize=(10, 4.6))
    colors = ["#2563eb", "#059669", "#d97706", "#7c3aed"]
    for idx, cat in enumerate(cats):
        vals = [r["scores"][cat]["f1"] * 100 for r in runs]
        ax.bar(x + (idx - 1.5) * w, vals, w, label=cat.replace("_", " ").title(), color=colors[idx])
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=12, ha="right")
    ax.set_ylim(0, 108)
    ax.set_ylabel("F1 Score (%)")
    ax.set_title("Figure 3: Threagile YAML Extraction F1 Against Hand-Written Reference Models")
    ax.legend(frameon=True, ncol=2)
    fig.tight_layout()
    out = fig_dir / "fig3_exp3_threagile_f1.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def plot_exp4(runs_dir: Path, fig_dir: Path, data_dir: Path) -> Path | None:
    p = runs_dir / "exp4_results.json"
    if not p.exists():
        return None
    runs = json.loads(p.read_text(encoding="utf-8")).get("runs", [])
    if not runs:
        return None

    first = runs[0]
    matrix_path = Path(first["matrix_csv"])
    if not matrix_path.exists():
        return None
    import csv

    rand = json.loads((data_dir / "rand_38_vectors.json").read_text(encoding="utf-8"))
    vec_to_cat = {v["vector_id"]: v["category"] for v in rand["vectors"]}
    cats = list(rand["categories"])
    counts: dict[str, dict[str, int]] = {}
    with matrix_path.open(encoding="utf-8") as f:
        for row in csv.DictReader(f):
            fam = row.get("family", "OTHER")
            cat = vec_to_cat.get(row.get("vector_id", ""), "Other")
            counts.setdefault(fam, {})[cat] = counts.setdefault(fam, {}).get(cat, 0) + 1
    families = sorted(counts.keys())
    vals = np.array([[counts[fam].get(cat, 0) for cat in cats] for fam in families], dtype=int)

    fig, ax = plt.subplots(figsize=(11, 5.5))
    im = ax.imshow(vals, cmap="YlGnBu", aspect="auto")
    fig.colorbar(im, ax=ax, label="Control-to-Vector Links")
    ax.set_xticks(np.arange(len(cats)))
    ax.set_yticks(np.arange(len(families)))
    ax.set_xticklabels(cats, rotation=25, ha="right", fontsize=8.5)
    ax.set_yticklabels(families, fontsize=9)
    max_val = max(1, int(vals.max()))
    for i in range(vals.shape[0]):
        for j in range(vals.shape[1]):
            cell = int(vals[i, j])
            txt_color = "white" if cell > max_val * 0.55 else "black"
            ax.text(j, i, str(cell), ha="center", va="center", color=txt_color, fontsize=8)
    ax.set_title(f"Figure 4: SL5 Control Families Mapped to RAND 9 Attack Categories ({first['model']})")
    ax.set_xlabel("RAND RR-A2849-1 Attack Category")
    ax.set_ylabel("SL5 NIST / ICD 705 Family")
    fig.tight_layout()
    out = fig_dir / "fig4_exp4_sl5_rand_heatmap.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def plot_exp5(runs_dir: Path, fig_dir: Path) -> Path | None:
    p = runs_dir / "exp5_results.json"
    if not p.exists():
        return None
    runs = json.loads(p.read_text(encoding="utf-8")).get("runs", [])
    if not runs:
        return None

    fig, ax = plt.subplots(figsize=(10.5, 5.4))
    palette = {
        "single_prompt": "#64748b",
        "plan_and_execute": "#2563eb",
        "generator_critic": "#059669",
        "d_cipher_planner_executors": "#dc2626",
    }
    markers = ["o", "D", "^", "s"]
    unique_models = list(dict.fromkeys(r["model"] for r in runs))
    model_marker = {m: markers[i % len(markers)] for i, m in enumerate(unique_models)}
    max_x = max((r["total_tokens"] / 1000.0 for r in runs), default=10.0)
    sorted_runs = sorted(runs, key=lambda r: (r["total_tokens"], r["rand_coverage"]))

    # Non-overlapping annotation anchor slots relative to point
    slot_offsets = [(10, -20), (20, 4), (32, -20), (12, 18), (-12, -20), (-12, 14), (8, -24), (10, 14)]
    for idx, r in enumerate(sorted_runs):
        arch = r["architecture"]
        mdl = r["model"]
        xk = r["total_tokens"] / 1000.0
        yk = r["rand_coverage"] * 100
        ax.scatter(
            xk,
            yk,
            s=145,
            marker=model_marker[mdl],
            color=palette.get(arch, "#111827"),
            alpha=0.90,
            edgecolors="black",
            zorder=4,
        )
        dx, dy = slot_offsets[idx % len(slot_offsets)]
        # Never push labels left across the y-axis when x is small
        if xk < max_x * 0.25 and dx < 0:
            dx = abs(dx)
        ha = "right" if dx < 0 else "left"
        short_model = mdl.replace("gemini-", "").replace("-dryrun", "")
        short_arch = {
            "single_prompt": "single",
            "plan_and_execute": "plan+exec",
            "generator_critic": "gen+critic",
            "d_cipher_planner_executors": "D-CIPHER",
        }.get(arch, arch)
        ax.annotate(
            f"{short_model} | {short_arch} ({yk:.0f}%)",
            (xk, yk),
            textcoords="offset points",
            xytext=(dx, dy),
            ha=ha,
            fontsize=8.2,
            bbox={"boxstyle": "round,pad=0.2", "facecolor": "white", "alpha": 0.88, "edgecolor": "#cbd5e1"},
            arrowprops={"arrowstyle": "-", "color": "#94a3b8", "lw": 0.8},
            zorder=5,
        )

    from matplotlib.lines import Line2D
    arch_handles = [
        Line2D([0], [0], marker="o", color="w", markerfacecolor=c, markeredgecolor="black", markersize=9, label=a)
        for a, c in palette.items()
        if any(r["architecture"] == a for r in runs)
    ]
    model_handles = [
        Line2D([0], [0], marker=model_marker[m], color="w", markerfacecolor="#e2e8f0", markeredgecolor="black", markersize=8.5, label=m)
        for m in unique_models
    ]
    leg1 = ax.legend(handles=arch_handles, loc="lower right", frameon=True, fontsize=8.2, title="Architecture")
    ax.add_artist(leg1)
    ax.legend(handles=model_handles, loc="upper left", frameon=True, fontsize=8.2, title="Model")

    ax.set_xlabel("Total Tokens Consumed (Thousands)")
    ax.set_ylabel("Coverage of RAND 38 Attack Vectors (%)")
    ax.set_xlim(0, max(5.0, max_x * 1.24))
    ax.set_ylim(0, 108)
    ax.set_title("Figure 5: Architecture Bake-Off — Attack-Vector Recall vs. Token Cost")
    fig.tight_layout()
    out = fig_dir / "fig5_exp5_bakeoff_pareto.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def generate_all_plots(runs_dir: Path, fig_dir: Path, data_dir: Path) -> list[Path]:
    fig_dir.mkdir(parents=True, exist_ok=True)
    outputs: list[Path] = []
    for fn in (
        lambda: plot_exp1(runs_dir, fig_dir),
        lambda: plot_exp2(runs_dir, fig_dir),
        lambda: plot_exp3(runs_dir, fig_dir),
        lambda: plot_exp4(runs_dir, fig_dir, data_dir),
        lambda: plot_exp5(runs_dir, fig_dir),
    ):
        res = fn()
        if res is not None:
            outputs.append(res)
    return outputs
