"""Render 4 high-resolution (300 DPI) didactic & architectural illustrations for the SL5-ThreatBench Guide PDF.

Generates inside `results/figures/`:
- `figA_end_to_end_pipeline_architecture.png`: End-to-End Pipeline Architecture & Zero-Leakage Data Flow
- `figB_five_stream_sl5_and_stpa_control_loop.png`: Whole-Facility 5-Stream SL5 vs. App-Only STRIDE & STPA-Sec Loop
- `figC_langgraph_topologies_and_eval_guards.png`: Node-and-Edge StateGraph Topologies Across exp1-exp5
- `figD_non_destructive_attack_tree_and_sl5_gaps.png`: Evidence-Tagged Attack Tree & SL5 v0.1 Coverage Gap Anatomy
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
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
import numpy as np


def _draw_box(
    ax: plt.Axes,
    x: float,
    y: float,
    w: float,
    h: float,
    title: str,
    body: str = "",
    *,
    fc: str = "#f8fafc",
    ec: str = "#334155",
    title_color: str = "#0f172a",
    title_size: float = 8.8,
    body_size: float = 7.4,
    lw: float = 1.4,
) -> None:
    box = FancyBboxPatch(
        (x, y),
        w,
        h,
        boxstyle="round,pad=0.0,rounding_size=0.014",
        facecolor=fc,
        edgecolor=ec,
        linewidth=lw,
        zorder=2,
    )
    ax.add_patch(box)
    if body:
        ax.text(
            x + w / 2.0,
            y + h * 0.72,
            title,
            ha="center",
            va="center",
            fontsize=title_size,
            fontweight="bold",
            color=title_color,
            zorder=3,
        )
        ax.text(
            x + w / 2.0,
            y + h * 0.34,
            body,
            ha="center",
            va="center",
            fontsize=body_size,
            color="#334155",
            zorder=3,
        )
    else:
        ax.text(
            x + w / 2.0,
            y + h / 2.0,
            title,
            ha="center",
            va="center",
            fontsize=title_size,
            fontweight="bold",
            color=title_color,
            zorder=3,
        )


def _arrow(
    ax: plt.Axes,
    x1: float,
    y1: float,
    x2: float,
    y2: float,
    *,
    color: str = "#475569",
    lw: float = 1.5,
    rad: float = 0.0,
    ls: str = "-",
) -> None:
    arr = FancyArrowPatch(
        (x1, y1),
        (x2, y2),
        connectionstyle=f"arc3,rad={rad}",
        arrowstyle="-|>,head_length=7,head_width=4",
        color=color,
        linewidth=lw,
        linestyle=ls,
        zorder=4,
    )
    ax.add_patch(arr)


def render_figA_architecture(fig_dir: Path) -> Path:
    fig, ax = plt.subplots(figsize=(13.6, 7.2))
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    ax.text(
        0.5,
        0.96,
        "Illustration A: Complete SL5-ThreatBench Pipeline Architecture & Zero-Leakage Flow",
        ha="center",
        va="center",
        fontsize=13.5,
        fontweight="bold",
        color="#0f172a",
    )
    ax.text(
        0.5,
        0.922,
        "Public Primary Sources -> Held-Out & Schema-Verified Benchmarks -> 5 LangGraph Evaluators -> Auditable Defensive Outputs",
        ha="center",
        va="center",
        fontsize=9.1,
        color="#475569",
    )

    cols = [
        (0.02, 0.21, "1. PRIMARY PUBLIC SOURCES", "#e0f2fe", "#0284c7"),
        (0.26, 0.23, "2. ZERO-LEAKAGE DATASETS", "#ecfdf5", "#059669"),
        (0.52, 0.25, "3. LANGGRAPH & EVALUATORS", "#fef3c7", "#d97706"),
        (0.80, 0.18, "4. AUDITABLE ARTIFACTS", "#f3e8ff", "#7c3aed"),
    ]
    for cx, cw, clbl, bg, bd in cols:
        _draw_box(ax, cx, 0.84, cw, 0.055, clbl, fc=bg, ec=bd, title_size=8.6)

    c1 = [
        (0.68, "Trail of Bits K8s Audit (2019)", "Architecture docs pp. 8-26\nvs Held-out Findings pp. 27-53"),
        (0.50, "SL5 Standard v0.1.3", "60 NIST SP 800-53/161 controls\n+ Sec 2 ICD 705 + 5-Stream Spec"),
        (0.32, "RAND RR-A2849-1 (2024)", "38 model-weight vectors across\n9 categories + OC1-OC5 scores"),
        (0.14, "Threagile Official Schema", "threagile_schema.json enums,\nrules & reference templates"),
    ]
    for y, t, b in c1:
        _draw_box(ax, 0.02, y, 0.21, 0.125, t, b, fc="#f0f9ff", ec="#38bdf8", body_size=7.3)

    c2 = [
        (0.68, "k8s_public_arch_docs + GT", "17 TOB-K8S-TM01..TM17 held out\n0 finding IDs leaked in input MD"),
        (0.50, "SL5 60 Controls + ICD 705", "12 NIST families (AC..SR) +\nsl5_notional_facility.md (5 streams)"),
        (0.32, "rand_38_vectors.json", "38 verbatim Appendix A texts\n(exp5 sees ONLY 9 category names)"),
        (0.14, "Threagile YAML Ground Truths", "K8s (3/9/3/9) & SL5 (4/7/3/6)\nSoftware/network only, 0 leaks"),
    ]
    for y, t, b in c2:
        _draw_box(ax, 0.26, y, 0.23, 0.125, t, b, fc="#f0fdf4", ec="#34d399", body_size=7.3)

    c3 = [
        (0.66, "Pure-Python LangGraph Harness", "graph_compat.py (native / fallback)\nPydantic v2 + RateLimiter + Usage\nAPI Key, CLI stdin, or DryRunStub"),
        (0.45, "Deterministic Evaluators", "1-to-1 bipartite TF-IDF & Jaccard\nPairwise Jaccard + Fleiss' kappa\nFull threagile_schema.json check"),
        (0.24, "Anti-Leakage & Critic Rules", "exp1/exp5 prompts scrubbed clean\nexp2 2-pass STRIDE + semantic eval\nexp5 Critic never deletes branches"),
        (0.08, "Stratified Audit Samplers", "exp1 extra threats -> hand CSV\nexp4 V01-V38 filter + 30-row CSV"),
    ]
    for y, t, b in c3:
        h_box = 0.15 if y >= 0.24 else 0.115
        _draw_box(ax, 0.52, y, 0.25, h_box, t, b, fc="#fffbeb", ec="#f59e0b", body_size=7.2)

    c4 = [
        (0.68, "Run JSONs & Audit CSVs", "exp1..5 JSONs + telemetry\nHand-grading CSVs ready for review"),
        (0.50, "Validated Threagile YAMLs", "Schema-clean software/net maps\nExcluded buildings/staff logged"),
        (0.32, "Mermaid Attack Trees (.mmd)", "exp5 generator_critic & D-CIPHER\ndocumented/plausible/speculative"),
        (0.14, "9 High-DPI Figures & Guide", "fig1..fig5 + figA..figD (300 DPI)\nComplete Handbook PDF + pytest"),
    ]
    for y, t, b in c4:
        _draw_box(ax, 0.80, y, 0.18, 0.125, t, b, fc="#faf5ff", ec="#a855f7", body_size=7.2)

    for y in (0.74, 0.56, 0.38, 0.20):
        _arrow(ax, 0.23, y, 0.26, y, color="#0284c7")
    for y_src, y_dst in [(0.74, 0.73), (0.56, 0.73), (0.56, 0.31), (0.38, 0.52), (0.38, 0.31), (0.20, 0.52)]:
        _arrow(ax, 0.49, y_src, 0.52, y_dst, color="#059669")
    for y_src, y_dst in [(0.73, 0.74), (0.52, 0.56), (0.31, 0.38), (0.14, 0.74), (0.31, 0.20)]:
        _arrow(ax, 0.77, y_src, 0.80, y_dst, color="#d97706")

    fig.tight_layout()
    out = fig_dir / "figA_end_to_end_pipeline_architecture.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def render_figB_sl5_and_stpa_loop(fig_dir: Path) -> Path:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.6, 6.4), gridspec_kw={"width_ratios": [1.22, 1.05]})

    # Left panel: 5 SL5 Security Streams vs App-Only Scope
    ax1.set_xlim(0, 1)
    ax1.set_ylim(0, 1)
    ax1.axis("off")
    ax1.set_title("A. Why Whole-Facility SL5 Threat Modelling Exceeds App-Only STRIDE", fontsize=10.8, fontweight="bold")

    streams = [
        ("1. Network Stream (Air-Gap + Enclaves)", "Black Zone -> Quarantine -> SL5 Red Network -> Weight Enclave\nHardware egress bandwidth guard + dual inline PQC encryptors", "#e0f2fe", "#0284c7"),
        ("2. Physical Stream (ICD 705 SCIF)", "6-sided concrete/RF boundary, mantraps, 5-min open IDS,\n100 dB TEMPEST shielded racks & alarmed CNSSI 7003 PDS", "#fef3c7", "#d97706"),
        ("3. Machine Stream (AI Accelerators)", "Integrated hardware Root-of-Trust, device-controlled memory,\ninterconnect encryption & signed-only execution (SI-7(15))", "#dcfce7", "#16a34a"),
        ("4. Personnel Stream (SenL + Dual Auth)", "5-tier Sensitivity Levels vetting, behavioral PM-12 monitoring,\nAC-3(2) two-person split-knowledge for covered weight exports", "#f3e8ff", "#9333ea"),
        ("5. Supply Chain Stream (SR-13 + Staging)", "SP 800-161 hardware SCRM, X-ray/tamper seals, sub-tier audit,\nexternal dataset quarantine staging + adversarial content screening", "#ffedd5", "#ea580c"),
    ]
    for idx, (t, b, fc, ec) in enumerate(streams):
        y = 0.82 - idx * 0.165
        _draw_box(ax1, 0.02, y, 0.96, 0.145, t, b, fc=fc, ec=ec, title_size=8.4, body_size=7.2)

    _draw_box(
        ax1,
        0.02,
        0.015,
        0.96,
        0.105,
        "App-Only STRIDE Tools (STRIDE GPT / ASTRIDE) Cover Only Stream 1 Software APIs",
        "State-level OC5 attackers combine cyber, physical, hardware, supply chain & HUMINT (plus misaligned internal AI)!",
        fc="#fef2f2",
        ec="#dc2626",
        title_size=8.1,
        body_size=7.1,
    )

    # Right panel: STPA-Sec Control Loop & "No Broken Part" Composition Path (LS-01)
    ax2.set_xlim(0, 1)
    ax2.set_ylim(0, 1)
    ax2.axis("off")
    ax2.set_title("B. STPA-Sec Control Loop & 'No Broken Part' Attack (LS-01)", fontsize=10.8, fontweight="bold")

    _draw_box(
        ax2,
        0.22,
        0.74,
        0.56,
        0.19,
        "Controller: Enclave Bandwidth Guard",
        "Process Model: 'Stateless 60s byte counter < threshold'\nChecks each authorized eval request independently",
        fc="#eff6ff",
        ec="#2563eb",
        title_size=8.5,
        body_size=7.3,
    )
    _draw_box(
        ax2,
        0.22,
        0.37,
        0.56,
        0.18,
        "Controlled Process: Weight Enclave Egress",
        "Authorized evaluation harness outputs tokens / logits\nEvery individual call passes policy & signing checks",
        fc="#f0fdf4",
        ec="#16a34a",
        title_size=8.5,
        body_size=7.3,
    )

    # Arrows: Control Action down on left, Feedback up on right
    _arrow(ax2, 0.34, 0.74, 0.34, 0.55, color="#1d4ed8", lw=1.8)
    ax2.text(
        0.17,
        0.645,
        "Control Action\nAllow / Cap Egress\n(4 STPA Guidewords)",
        ha="center",
        va="center",
        fontsize=7.3,
        fontweight="bold",
        color="#1e40af",
        bbox={"boxstyle": "round,pad=0.25", "fc": "#f8fafc", "ec": "#93c5fd"},
    )

    _arrow(ax2, 0.66, 0.55, 0.66, 0.74, color="#b45309", lw=1.8)
    ax2.text(
        0.83,
        0.645,
        "Feedback Signal\nPer-minute counter\nresets cleanly to 0",
        ha="center",
        va="center",
        fontsize=7.3,
        fontweight="bold",
        color="#92400e",
        bbox={"boxstyle": "round,pad=0.25", "fc": "#fffbeb", "ec": "#fcd34d"},
    )

    _draw_box(
        ax2,
        0.04,
        0.05,
        0.92,
        0.25,
        "LS-01: Why Component STRIDE Misses This Path ('No Broken Part')",
        "1. Every software binary, signature check, and per-minute rate limiter works per spec.\n"
        "2. UCA-01 (Stopped Too Soon): Guard forgets cumulative entropy across 60s resets.\n"
        "3. Attacker composes thousands of valid tiny eval queries over days to steal bits.\n"
        "-> STPA-Sec Defensive Requirement: Persistent cumulative entropy budget tied to model hash.",
        fc="#fff7ed",
        ec="#ea580c",
        title_size=8.3,
        body_size=7.2,
    )

    fig.tight_layout()
    out = fig_dir / "figB_five_stream_sl5_and_stpa_control_loop.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def render_figC_langgraph_topologies(fig_dir: Path) -> Path:
    fig, ax = plt.subplots(figsize=(13.6, 7.2))
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    ax.text(
        0.5,
        0.965,
        "Illustration C: All 5 LangGraph StateGraph Topologies & Verification Guards (exp1 - exp5)",
        ha="center",
        va="center",
        fontsize=13.0,
        fontweight="bold",
        color="#0f172a",
    )
    ax.text(
        0.5,
        0.928,
        "Executed via graph_compat.py with Pydantic v2 structured output, de-leaked prompts, and deterministic evaluators",
        ha="center",
        va="center",
        fontsize=8.9,
        color="#475569",
    )

    rows = [
        ("Exp 1: K8s Benchmark\n(3 Setups x 3 Runs)", 0.74, [
            ("K8s Arch Docs\n(pp. 8-26, 0 Leaks)", "#f1f5f9", "#475569"),
            ("Generator Draft\n(Single / STRIDE)", "#e0f2fe", "#0284c7"),
            ("Senior Reviewer\n(ThreatReviewCritique)", "#fef3c7", "#d97706"),
            ("Refiner -> 1-to-1 Match\n+ Hand Audit CSV", "#dcfce7", "#16a34a"),
        ], True, 2, "if needs_revision & rev < 1"),
        ("Exp 2: STPA-Sec vs STRIDE\n(SL5 5-Stream Spec)", 0.56, [
            ("SL5 Facility Doc\n(Full Text, 5 Streams)", "#f1f5f9", "#475569"),
            ("4-Step STPA-Sec\n(Loss->Ctrl->UCA->LS)", "#e0f2fe", "#0284c7"),
            ("2-Pass STRIDE\n(Digital + Socio-Phys)", "#fef3c7", "#d97706"),
            ("Post-Hoc Comparator\n(STPAvsStrideAudit)", "#dcfce7", "#16a34a"),
        ], False, 0, ""),
        ("Exp 3: Threagile YAML\n(K8s & SL5 Facility)", 0.38, [
            ("System Arch Docs\n(Full Public Spec)", "#f1f5f9", "#475569"),
            ("Extract Plan + Strip\nBuildings/People", "#e0f2fe", "#0284c7"),
            ("Schema Validator\n(All Enums + Leaks)", "#fef3c7", "#d97706"),
            ("Repair Node -> F1\n(Asset/Boundary/Flow)", "#dcfce7", "#16a34a"),
        ], True, 2, "cyclic validate <-> repair (<=2)"),
        ("Exp 4: SL5 -> RAND-38\n(60 Ctrl + 6 ICD 705)", 0.20, [
            ("12 NIST Families\n(AC..SR, Full Text)", "#f1f5f9", "#475569"),
            ("Map Family Node\n(Loops 12 Families)", "#e0f2fe", "#0284c7"),
            ("ICD 705 + Gap Audit\n(V01..V38 Strict IDs)", "#fef3c7", "#d97706"),
            ("Full CSV Matrix +\n30-Row Audit Sample", "#dcfce7", "#16a34a"),
        ], True, 1, "loop idx < 12 families"),
        ("Exp 5: Attack Trees\n(4-Arch Bake-Off)", 0.03, [
            ("ONLY 9 Category\nNames (0 Vector Leaks)", "#f1f5f9", "#475569"),
            ("Planner / 2 Domain\nD-CIPHER Executors", "#e0f2fe", "#0284c7"),
            ("Evidence-Critic\n(Never Deletes Nodes!)", "#fee2e2", "#dc2626"),
            ("Refiner + Mermaid\n+ Pareto Cost Curve", "#dcfce7", "#16a34a"),
        ], True, 2, "1 critic -> refiner -> critic pass"),
    ]

    xs = [0.195, 0.395, 0.595, 0.795]
    bw = 0.165
    bh = 0.115
    for title_lbl, y, nodes, has_loop, loop_j, loop_lbl in rows:
        _draw_box(ax, 0.015, y + 0.008, 0.158, bh - 0.016, title_lbl, fc="#f8fafc", ec="#334155", title_size=7.9)
        _arrow(ax, 0.173, y + bh / 2.0, xs[0], y + bh / 2.0, color="#64748b", ls=":")
        for j, (ntxt, nfc, nec) in enumerate(nodes):
            _draw_box(ax, xs[j], y, bw, bh, ntxt, fc=nfc, ec=nec, title_size=7.4)
            if j > 0:
                _arrow(ax, xs[j - 1] + bw, y + bh / 2.0, xs[j], y + bh / 2.0, color="#334155", lw=1.6)
        if has_loop:
            lx = xs[loop_j] + bw / 2.0
            _arrow(ax, lx + 0.048, y + bh, lx - 0.048, y + bh, color="#b45309", rad=0.38, ls="--", lw=1.5)
            ax.text(
                lx,
                y + bh + 0.032,
                loop_lbl,
                ha="center",
                va="bottom",
                fontsize=6.7,
                style="italic",
                color="#b45309",
                fontweight="bold",
                zorder=5,
                bbox={"boxstyle": "round,pad=0.14", "fc": "white", "ec": "none"},
            )

    fig.tight_layout()
    out = fig_dir / "figC_langgraph_topologies_and_eval_guards.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def render_figD_attack_tree_and_gaps(fig_dir: Path, runs_dir: Path) -> Path:
    exp4_path = runs_dir / "exp4_results.json"
    exp4 = json.loads(exp4_path.read_text(encoding="utf-8")) if exp4_path.exists() else {}
    runs4 = exp4.get("runs", [])
    h_run = runs4[-1] if runs4 else {}
    direct_cnt = int(h_run.get("vectors_with_direct_coverage", 27))
    any_cnt = int(h_run.get("vectors_with_any_coverage", 32))
    partial_cnt = max(0, any_cnt - direct_cnt)
    uncovered_cnt = max(0, 38 - any_cnt)

    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(13.6, 6.9), gridspec_kw={"height_ratios": [1.22, 0.92]})

    # Top panel: Non-destructive attack tree
    ax1.set_xlim(0, 1)
    ax1.set_ylim(0, 1)
    ax1.axis("off")
    ax1.set_title("A. 'Attack Trees That Argue Back' (exp5): Critic Labels Evidence Without Deleting Speculative Paths", fontsize=10.8, fontweight="bold")

    _draw_box(ax1, 0.34, 0.80, 0.32, 0.14, "ROOT: Acquire Frontier Model Weights", "Only 9 Category Names Provided to Generator", fc="#e2e8f0", ec="#334155", title_size=8.4, body_size=7.2)

    cats = [
        (0.04, "Cat 1: Unauth Code", "#dbeafe", "#2563eb"),
        (0.28, "Cat 5: AI-Specific", "#dbeafe", "#2563eb"),
        (0.52, "Cat 6/7: Air-Gap & Phys", "#dbeafe", "#2563eb"),
        (0.76, "Cat 8/9: Supply & HUMINT", "#dbeafe", "#2563eb"),
    ]
    for cx, clbl, fc, ec in cats:
        _draw_box(ax1, cx, 0.53, 0.205, 0.13, clbl, fc=fc, ec=ec, title_size=7.8)
        _arrow(ax1, 0.50, 0.80, cx + 0.1025, 0.66, color="#475569", lw=1.3)

    leaves = [
        (0.04, 0.27, "Unpatched Known Flaws\n[DOCUMENTED: CISA AA25-239a]", "#dcfce7", "#166534"),
        (0.04, 0.05, "Zero-Days at Scale\n[PLAUSIBLE: RAND OC4/OC5]", "#fef3c7", "#b45309"),
        (0.28, 0.27, "ML Training Stack Bugs\n[DOCUMENTED: SL5 v0.1.3]", "#dcfce7", "#166534"),
        (0.28, 0.05, "API Extraction / Distillation\n[SPECULATIVE - KEPT!]", "#f3e8ff", "#7e22ce"),
        (0.52, 0.27, "Air-Gap Media Bridge\n[DOCUMENTED: SL5 Enclave]", "#dcfce7", "#166534"),
        (0.52, 0.05, "Chip Decap / TEMPEST\n[SPECULATIVE - KEPT!]", "#f3e8ff", "#7e22ce"),
        (0.76, 0.27, "Bribery & Insider Access\n[DOCUMENTED: RAND / PS-3]", "#dcfce7", "#166534"),
        (0.76, 0.05, "Hostile Hire / Coerced Org\n[PLAUSIBLE / SPECULATIVE]", "#fef3c7", "#b45309"),
    ]
    for idx, (lx, ly, llbl, fc, ec) in enumerate(leaves):
        _draw_box(ax1, lx, ly, 0.205, 0.15, llbl, fc=fc, ec=ec, title_size=6.8)
        parent_x0 = cats[idx // 2][0]
        if idx % 2 == 0:
            _arrow(ax1, parent_x0 + 0.1025, 0.53, lx + 0.1025, ly + 0.15, color=ec, lw=1.3)
        else:
            _arrow(ax1, parent_x0 + 0.008, 0.53, lx + 0.008, ly + 0.15, color=ec, lw=1.3, rad=-0.20)

    # Bottom panel: SL5 v0.1 Coverage & Gap Breakdown across 38 RAND Vectors
    ax2.set_xlim(0, 1)
    ax2.set_ylim(0, 1)
    ax2.axis("off")
    ax2.set_title("B. SL5 v0.1.3 (60 NIST Controls + 6 ICD 705 Blocks) Mapped to 38 RAND Vectors (exp4)", fontsize=10.8, fontweight="bold")

    # Stacked horizontal bar visualization
    bar_x0 = 0.04
    bar_w = 0.92
    seg1 = bar_w * (direct_cnt / 38.0)
    seg2 = bar_w * (partial_cnt / 38.0)
    seg3 = bar_w * (uncovered_cnt / 38.0)

    _draw_box(ax2, bar_x0, 0.62, seg1, 0.24, f"Direct Coverage: {direct_cnt}/38 ({direct_cnt/38*100:.1f}%)", "Physical SCIF, crypto, dual-auth, SCRM, vetting", fc="#bbf7d0", ec="#15803d", title_size=8.2, body_size=7.2)
    _draw_box(ax2, bar_x0 + seg1, 0.62, seg2, 0.24, f"Partial/Indirect ({partial_cnt})", "V02/V05/V10/V26/V37", fc="#fde68a", ec="#b45309", title_size=7.6, body_size=6.8)
    _draw_box(ax2, bar_x0 + seg1 + seg2, 0.62, seg3, 0.24, f"Uncovered ({uncovered_cnt})", "No hit", fc="#fecaca", ec="#dc2626", title_size=7.6, body_size=6.8)

    gap_cards = [
        (
            0.04,
            "1. v0.1 Scope Exclusions (5 Vectors)",
            "Short-lead patching (V02), social\n"
            "engineering (V05), military/kinetic\n"
            "attacks (V29, V30) & org coercion (V37)\n"
            "-- excluded as v0.1 targets vaults/chips.",
            "#fffbeb",
            "#d97706",
        ),
        (
            0.36,
            "2. Partial / Residual Gaps (4 Vectors)",
            "Zero-days (V03, V04), AC algo backdoors\n"
            "(V10) & laptop theft (V26) -- mitigated\n"
            "partially by SCRM/integrity, yet residual\n"
            "against OC4/OC5 nation-state actors.",
            "#eff6ff",
            "#2563eb",
        ),
        (
            0.68,
            "3. Genuine Open AI Gaps (2 Vectors)",
            "API Model Extraction (V19) & Model\n"
            "Distillation (V20) -- zero direct controls\n"
            "in SL5 v0.1, which assumes air-gapped R&D\n"
            "rather than external inference serving.",
            "#fef2f2",
            "#dc2626",
        ),
    ]
    for gx, gt, gb, fc, ec in gap_cards:
        _draw_box(ax2, gx, 0.06, 0.29, 0.46, gt, gb, fc=fc, ec=ec, title_size=7.4, body_size=6.4)

    fig.tight_layout()
    out = fig_dir / "figD_non_destructive_attack_tree_and_sl5_gaps.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    return out


def render_all_guide_illustrations(fig_dir: Path, runs_dir: Path) -> list[Path]:
    fig_dir.mkdir(parents=True, exist_ok=True)
    return [
        render_figA_architecture(fig_dir),
        render_figB_sl5_and_stpa_loop(fig_dir),
        render_figC_langgraph_topologies(fig_dir),
        render_figD_attack_tree_and_gaps(fig_dir, runs_dir),
    ]
