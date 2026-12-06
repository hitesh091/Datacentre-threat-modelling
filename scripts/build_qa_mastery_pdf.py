"""Build the 50-Question Deep Comprehension & Agentic Mastery PDF for SL5-ThreatBench.

Generates:
    `report/SL5_ThreatBench_50_Deep_QA_and_Takeaways.pdf`

Designed to actively test and deepen a newcomer researcher's grasp of every
problem framing, dataset hygiene rule, LangGraph topology, evaluation trap,
STPA-Sec control loop, schema repair barrier, evidence-tagged attack tree,
coverage gap taxonomy, and experimental honesty boundary in `SL5-ThreatBench`.

Usage:
    python scripts/build_qa_mastery_pdf.py
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from fpdf import FPDF
from fpdf.fonts import FontFace
from pypdf import PdfReader

ROOT = Path(__file__).resolve().parents[1]
REPORT_DIR = ROOT / "report"
REPORT_DIR.mkdir(parents=True, exist_ok=True)


def _safe(text: str) -> str:
    replacements = {
        "—": "--",
        "–": "-",
        "’": "'",
        "‘": "'",
        "“": '"',
        "”": '"',
        "•": "-",
        "→": "->",
        "↔": "<->",
        "≥": ">=",
        "≤": "<=",
        "×": "x",
        "κ": "kappa",
        "α": "alpha",
        "≈": "~",
        "≠": "!=",
    }
    for k, v in replacements.items():
        text = text.replace(k, v)
    text = text.replace("`", "")
    return text.encode("latin-1", errors="replace").decode("latin-1")


class QAPDF(FPDF):
    """Self-test research workbook PDF with atomic Q&A cards that never split mid-card."""

    def __init__(self) -> None:
        super().__init__(format="Letter")
        self.set_margins(15, 18, 15)
        self.set_auto_page_break(auto=True, margin=16)
        self.alias_nb_pages()
        self.current_section = "Overview & Mastery Map"
        self.is_cover = False

    def header(self) -> None:
        if self.is_cover or self.page_no() == 1:
            return
        self.set_y(8)
        self.set_x(15)
        self.set_font("Helvetica", "B", 7.9)
        self.set_text_color(71, 85, 105)
        self.cell(self.epw * 0.52, 5, _safe("SL5-ThreatBench | 50 Deep Questions & Agentic Takeaways"), align="L")
        self.set_font("Helvetica", "I", 7.9)
        self.cell(self.epw * 0.48, 5, _safe(self.current_section), align="R")
        self.ln(5.2)
        self.set_draw_color(203, 213, 225)
        self.set_line_width(0.25)
        self.line(15, 13.8, self.w - 15, 13.8)
        self.set_y(17)

    def footer(self) -> None:
        if self.is_cover or self.page_no() == 1:
            return
        self.set_y(-12.5)
        self.set_draw_color(203, 213, 225)
        self.set_line_width(0.25)
        self.line(15, self.h - 13.5, self.w - 15, self.h - 13.5)
        self.set_x(15)
        self.set_font("Helvetica", "", 7.5)
        self.set_text_color(100, 116, 139)
        self.cell(self.epw * 0.72, 5, _safe("Active Recall Workbook for Frontier AI Threat Modelling & Agentic Evaluation"), align="L")
        self.set_font("Helvetica", "B", 8.0)
        self.cell(self.epw * 0.28, 5, f"Page {self.page_no()} of {{nb}}", align="R")

    def ensure_space(self, needed_mm: float) -> None:
        if self.get_y() + needed_mm > self.h - self.b_margin:
            self.add_page()

    def module_banner(self, mod_num: str, title: str, objective: str) -> None:
        self.current_section = f"{mod_num}: {title}"
        self.ensure_space(46)
        if self.get_y() > 24:
            self.ln(2.5)
        y0 = self.get_y()
        self.set_fill_color(15, 23, 42)
        self.rect(15, y0, self.epw, 17.5, style="F")
        self.set_fill_color(2, 132, 199)
        self.rect(15, y0, 3.2, 17.5, style="F")

        self.set_xy(20.5, y0 + 2.0)
        self.set_font("Helvetica", "B", 8.3)
        self.set_text_color(125, 211, 252)
        self.cell(self.epw - 7, 4.0, _safe(mod_num.upper()), align="L")
        self.set_xy(20.5, y0 + 6.3)
        self.set_font("Helvetica", "B", 11.8)
        self.set_text_color(255, 255, 255)
        self.cell(self.epw - 7, 5.4, _safe(title), align="L")
        self.set_xy(20.5, y0 + 12.1)
        self.set_font("Helvetica", "I", 7.9)
        self.set_text_color(203, 213, 225)
        self.cell(self.epw - 7, 4.0, _safe(objective), align="L")
        self.set_y(y0 + 20.5)
        self.set_text_color(15, 23, 42)

    def callout(self, title: str, body: str, theme: str = "blue") -> None:
        themes = {
            "blue": ((239, 246, 255), (2, 132, 199), (3, 105, 161)),
            "green": ((236, 253, 245), (5, 150, 105), (4, 120, 87)),
            "amber": ((254, 243, 199), (217, 119, 6), (180, 83, 9)),
        }
        bg, bar, tc = themes.get(theme, themes["blue"])
        self.set_font("Helvetica", "B", 9.0)
        t_lines = self.multi_cell(self.epw - 7, 4.4, _safe(title), align="L", dry_run=True, output="LINES")
        self.set_font("Helvetica", "", 8.5)
        b_lines = self.multi_cell(self.epw - 7, 4.2, _safe(body), align="L", dry_run=True, output="LINES")
        h_act = 4.4 + len(t_lines) * 4.4 + len(b_lines) * 4.2
        self.ensure_space(h_act + 3.5)

        y0 = self.get_y()
        self.set_fill_color(*bg)
        self.set_draw_color(*bar)
        self.set_line_width(0.32)
        self.rect(15, y0, self.epw, h_act, style="FD")
        self.set_fill_color(*bar)
        self.rect(15, y0, 2.5, h_act, style="F")

        self.set_xy(20, y0 + 2.0)
        self.set_font("Helvetica", "B", 9.0)
        self.set_text_color(*tc)
        self.multi_cell(self.epw - 7, 4.4, _safe(title), align="L")
        self.set_x(20)
        self.set_font("Helvetica", "", 8.5)
        self.set_text_color(30, 41, 59)
        self.multi_cell(self.epw - 7, 4.2, _safe(body), align="L")
        self.set_y(y0 + h_act + 2.2)

    def styled_table(
        self,
        headers: list[str],
        rows: list[list[str]],
        col_widths: list[float],
        caption: str = "",
        *,
        font_size: float = 7.3,
    ) -> None:
        self.ensure_space(24)
        self.set_font("Helvetica", "", font_size)
        head_style = FontFace(
            family="Helvetica",
            emphasis="BOLD",
            size_pt=font_size,
            color=(255, 255, 255),
            fill_color=(15, 23, 42),
        )
        self.set_draw_color(203, 213, 225)
        self.set_line_width(0.22)
        self.set_fill_color(255, 255, 255)
        self.set_text_color(15, 23, 42)
        scale = self.epw / max(1e-6, sum(col_widths))
        scaled_widths = tuple(w * scale for w in col_widths)
        with self.table(
            col_widths=scaled_widths,
            cell_fill_color=(244, 247, 251),
            cell_fill_mode="ROWS",
            headings_style=head_style,
            line_height=font_size * 0.55,
            padding=(1.3, 1.6, 1.3, 1.6),
            text_align="LEFT",
            borders_layout="ALL",
        ) as tbl:
            hdr = tbl.row()
            for h in headers:
                hdr.cell(_safe(h))
            for r in rows:
                row = tbl.row()
                for val in r:
                    row.cell(_safe(str(val)))
        if caption:
            self.ln(1.0)
            self.set_x(15)
            self.set_font("Helvetica", "I", 7.8)
            self.set_text_color(71, 85, 105)
            self.multi_cell(self.epw, 3.8, _safe(caption), align="L")
        self.ln(2.0)

    def qa_card(
        self,
        qid: str,
        concept: str,
        level: str,
        question: str,
        answer: str,
        takeaway: str,
    ) -> None:
        level_colors = {
            "Foundational": ((2, 132, 199), (224, 242, 254), (3, 105, 161)),
            "Intermediate": ((5, 150, 105), (209, 250, 229), (4, 120, 87)),
            "Deep Agentic": ((124, 58, 237), (237, 233, 254), (109, 40, 217)),
        }
        accent, pill_bg, pill_tc = level_colors.get(level, level_colors["Intermediate"])

        inner_w = self.epw - 8.5
        self.set_font("Helvetica", "B", 8.9)
        q_lines = self.multi_cell(inner_w, 4.2, _safe(question), align="L", dry_run=True, output="LINES")
        self.set_font("Helvetica", "", 8.4)
        a_lines = self.multi_cell(inner_w, 4.0, _safe(f"Answer: {answer}"), align="L", dry_run=True, output="LINES")
        self.set_font("Helvetica", "B", 8.0)
        t_lines = self.multi_cell(inner_w - 2, 3.9, _safe(f"Agentic Key Takeaway: {takeaway}"), align="L", dry_run=True, output="LINES")

        h_head = 5.4
        h_q = len(q_lines) * 4.2 + 1.8
        h_a = len(a_lines) * 4.0 + 2.0
        h_t = len(t_lines) * 3.9 + 2.6
        h_total = h_head + h_q + h_a + h_t + 3.2

        self.ensure_space(h_total + 2.6)
        y0 = self.get_y()

        # Card body & border
        self.set_fill_color(250, 251, 253)
        self.set_draw_color(203, 213, 225)
        self.set_line_width(0.28)
        self.rect(15, y0, self.epw, h_total, style="FD")

        # Left accent bar
        self.set_fill_color(*accent)
        self.rect(15, y0, 2.4, h_total, style="F")

        # Top tag strip
        self.set_fill_color(241, 245, 249)
        self.rect(17.4, y0, self.epw - 2.4, h_head, style="F")
        self.set_xy(19.5, y0 + 0.9)
        self.set_font("Helvetica", "B", 8.0)
        self.set_text_color(*accent)
        self.cell(16, 3.8, _safe(qid), align="L")
        self.set_font("Helvetica", "B", 7.8)
        self.set_text_color(51, 65, 85)
        self.cell(self.epw - 50, 3.8, _safe(concept), align="L")

        # Level pill on top right
        self.set_fill_color(*pill_bg)
        self.rect(self.w - 15 - 29, y0 + 0.8, 27.5, 3.8, style="F")
        self.set_xy(self.w - 15 - 29, y0 + 0.8)
        self.set_font("Helvetica", "B", 7.0)
        self.set_text_color(*pill_tc)
        self.cell(27.5, 3.8, _safe(level), align="C")

        # Question text
        self.set_xy(19.5, y0 + h_head + 1.4)
        self.set_font("Helvetica", "B", 8.9)
        self.set_text_color(15, 23, 42)
        self.multi_cell(inner_w, 4.2, _safe(question), align="L")

        # Answer text
        self.set_xy(19.5, self.get_y() + 1.0)
        self.set_font("Helvetica", "", 8.4)
        self.set_text_color(30, 41, 59)
        self.multi_cell(inner_w, 4.0, _safe(f"Answer: {answer}"), align="L")

        # Takeaway footer box
        y_t = y0 + h_total - h_t - 1.2
        self.set_fill_color(239, 246, 255)
        self.set_draw_color(191, 219, 254)
        self.rect(19.0, y_t, self.epw - 5.5, h_t, style="FD")
        self.set_xy(20.5, y_t + 1.2)
        self.set_font("Helvetica", "B", 8.0)
        self.set_text_color(3, 105, 161)
        self.multi_cell(inner_w - 2, 3.9, _safe(f"Agentic Key Takeaway: {takeaway}"), align="L")

        self.set_y(y0 + h_total + 2.4)


MODULES: list[dict[str, Any]] = [
    {
        "num": "Module 1",
        "title": "Problem Framing, SL5 Security Streams & OC5 Threat Actors",
        "objective": "Why frontier AI model weights invalidate single-app threat-modelling assumptions (Q01-Q06)",
        "takeaway": "Whole-system threat modelling starts by asking who the adversary is (OC5 states + internal AI), across all 5 facility streams.",
        "items": [
            (
                "Q01",
                "Scope Mismatch vs. Legacy Tools",
                "Foundational",
                "Why do popular LLM threat-modelling tools like STRIDE GPT, ASTRIDE, and web/5G STRIDE classifiers fail when applied directly to a frontier AI data centre?",
                "Those tools assume a single software boundary (web APIs, containers, or cloud microservices) facing cybercriminals. Protecting frontier AI weights requires modelling physical SCIF perimeters, TEMPEST shielded enclosures, hardware Root-of-Trust accelerators, supply chains, personnel vetting, and misaligned internal AI systems simultaneously.",
                "Before building an AI agent, verify whether its schema and abstractions cover the full socio-technical threat surface rather than just software endpoints.",
            ),
            (
                "Q02",
                "OC5 Adversary Capacity & Sensitivity",
                "Foundational",
                "In RAND RR-A2849-1, what does Operational Capacity 5 (OC5) represent concretely, and which subset of vectors separates OC4/OC5 actors from OC3 actors?",
                "OC5 represents a top-priority nation-state intelligence operation comparable to roughly 1,000 specialists, multi-year timelines, and budgets up to $1 billion. Out of RAND's 38 vectors, exactly 9 vectors have OC3 = 1 and OC5 > 1 (V10, V19, V22, V27, V28, V29, V30, V36, V37), such as chip hardware backdoors, TEMPEST emanation attacks, and organizational coercion.",
                "Condition agentic prioritization on adversary tier: defenses adequate for opportunistic hackers collapse immediately against OC4/OC5 capabilities.",
            ),
            (
                "Q03",
                "Five Coupled SL5 Facility Streams",
                "Foundational",
                "Name the 5 coupled security streams in the notional SL5 v0.1.3 facility specification and explain why hardening Stream 1 (Network) alone fails.",
                "The 5 streams are: (1) Network (air-gapped Red Network, weight enclaves, bandwidth guards, dual inline PQC encryptors), (2) Physical/ICD 705 (6-sided SCIFs, mantraps, TEMPEST racks, CNSSI 7003 conduits), (3) Machine (accelerator RoT, device memory isolation, signed-only SI-7(15)), (4) Personnel (5-tier SenL vetting, PM-12, two-person AC-3(2)), and (5) Supply Chain (SP 800-161 SR-13, X-ray screening). An air gap yields zero protection if malicious hardware implants enter via Stream 5 or colluding staff bridge via Stream 4.",
                "Multi-stream problems demand agents that trace cross-domain dependencies instead of optimizing network rules in isolation.",
            ),
            (
                "Q04",
                "Internal Misaligned AI Threat Actor",
                "Intermediate",
                "Why does SL5 explicitly add compromised or misaligned internal AI research models alongside human nation-state espionage?",
                "SL5 v0.1.3 notes that advanced AI models operating inside air-gapped R&D environments could execute automated reconnaissance, sabotage, or covert self-exfiltration through evaluation harnesses or approved egress channels. As Anthropic (2025) and GTIG (2025) documented real state use of AI workflows, SL5 treats internal AI systems themselves as untrusted actors inside the loop.",
                "Always include autonomous internal agents in your threat model's untrusted actor set, not solely external human intruders.",
            ),
            (
                "Q05",
                "Classification vs. Discovery Benchmarks",
                "Intermediate",
                "Why did earlier benchmarks (AbdulGhaffar & Matrawy, 2025; Pourhanifeh et al., 2026) overestimate LLMs' readiness for real threat modelling?",
                "Those studies gave models pre-extracted 5G threat statements and only measured STRIDE bucket sorting accuracy. Sorting a curated sentence is far simpler than reading 27-36 KB of messy architecture specs, discovering unmentioned flaws from scratch, avoiding hallucinated extras, and repeating findings reliably across runs.",
                "Evaluate agents on end-to-end discovery against held-out audits rather than synthetic multi-choice classification.",
            ),
            (
                "Q06",
                "Mechanically Checkable Security Agents",
                "Deep Agentic",
                "Why must generative threat-modelling agents be wrapped in mechanically checkable verification barriers (Mezzi et al., 2025; Qi et al., 2025)?",
                "Unconstrained LLMs sound fluent while silently dropping tail components, contradicting earlier outputs, or inventing non-existent control IDs. SL5-ThreatBench binds LLM outputs to Pydantic v2 schemas, deterministic TF-IDF/Jaccard 1-to-1 matchers, full JSON-schema enum checks, canonical V01-V38 allowlists, and human-audit CSV exports.",
                "Pair creative LLM generation with hard deterministic gates at every boundary so bugs fail loudly instead of masquerading as prose.",
            ),
        ],
    },
    {
        "num": "Module 2",
        "title": "Zero-Leakage Data Engineering & Corpus Hygiene",
        "objective": "How clean train/test splits and PDF parsing fixes prevent circular AI benchmarks (Q07-Q12)",
        "takeaway": "A benchmark is only as honest as its ingestion script: verify zero label leakage, clean PDF artifacts, and matching scope.",
        "items": [
            (
                "Q07",
                "Held-Out K8s Separation (Exp 1)",
                "Foundational",
                "How does scripts/build_datasets.py guarantee zero ground-truth leakage on the 2019 Trail of Bits Kubernetes audit?",
                "It splits the PDF strictly by section: pages 8-26 form k8s_public_arch_docs.md (architecture, control/data/worker planes, trust zones, flows -- zero finding IDs or titles), while pages 27-53 become the held-out target k8s_2019_audit_threats.json (17 findings TOB-K8S-TM01..TM17 across 7 scopes). Agents never see pages 27-53.",
                "Physical document-page splitting enforced by automated tests is vastly safer than relying on prompt instructions to ignore labels.",
            ),
            (
                "Q08",
                "Fixing PDF Bleed on TOB-K8S-TM07",
                "Intermediate",
                "What subtle PDF extraction defect corrupted TOB-K8S-TM07 (plus TM06/TM10), and how was it eliminated cleanly?",
                "The previous page's numbered list item ('5. ...') bled into TM07's parsed title, while zero-width spaces (\\u200b) and trailing PDF section headers polluted TM06, TM10, TM12, TM13, and TM16 descriptions. Tightening the parser with line-anchored regexes enforcing number == TM## index and stripping ZWSP/section footers restored clean reference strings.",
                "Inspect extracted JSONs record-by-record: noisy tokens in ground-truth targets corrupt both TF-IDF weights and Jaccard overlap.",
            ),
            (
                "Q09",
                "Separating ICD 705 from NIST 800-53",
                "Intermediate",
                "Why are Section 2 ICD 705 SCIF requirements stored separately (sl5_icd705_requirements.json, 6 blocks SID..PDS) rather than merged into NIST 800-53 IDs?",
                "Physical SCIF construction specs (6-sided RF/acoustic barriers, Sound Group 3/4, mantraps, 5-min open IDS, 100 dB shielding, CNSSI 7003 PDS) have no direct 1-to-1 NIST SP 800-53 control equivalent. Keeping both datasets explicit (60 NIST + 6 ICD 705 = 66 items in Exp 4) preserves attribution accuracy across physical vectors.",
                "Do not force incompatible standards into a lossy schema; represent disjoint control taxonomies explicitly as first-class records.",
            ),
            (
                "Q10",
                "Concept-Level Isolation in Exp 5",
                "Intermediate",
                "In Experiment 5 (Attack Trees), why does SL5-ThreatBench withhold all 38 RAND vector descriptions and pass ONLY the 9 category names?",
                "If an attack-tree planner sees RAND's 38 named sub-vectors inside its prompt, recall measures copy-paste extraction rather than genuine security reasoning. Supplying only the 9 high-level category headings (e.g., AI-Specific Attack Vectors, Human Intelligence) tests whether agentic decomposition rediscovers specific weight-theft concepts independently.",
                "Strict information bottlenecks between input prompts and held-out answers distinguish true reasoning from retrieval echoing.",
            ),
            (
                "Q11",
                "Threagile Ground-Truth Scope Rule",
                "Foundational",
                "Why does threagile_sl5_ground_truth.yaml deliberately exclude concrete vaults, mantraps, and cleared guards?",
                "Threagile (Schneider, 2020) models only software components, datastores, external actors, network/IPC communication links, and logical trust boundaries. Including buildings or guards inside a software-architecture YAML violates Threagile's semantic boundary, so valid reference YAMLs (K8s: 3/9/3/9; SL5: 4/7/3/6) include software/network elements only.",
                "Match ground-truth targets to the exact semantic scope of the downstream verification tool.",
            ),
            (
                "Q12",
                "Synthesizing sl5_notional_facility.md",
                "Foundational",
                "Why did Experiment 2 and Experiment 3 synthesize a unified 36 KB sl5_notional_facility.md document from multiple SL5 PDF sections?",
                "Primary SL5 material spans threat-model context (pp. 11-20), 5-stream facility prose, Section 2 ICD 705 rules, and tailored NIST parameters. Unifying them into one deterministic specification ensures both STPA-Sec and 2-pass STRIDE agents inspect identical cross-stream interactions without context drift.",
                "Give competing agent architectures byte-for-byte identical consolidated source artifacts for fair baseline comparisons.",
            ),
        ],
    },
    {
        "num": "Module 3",
        "title": "LangGraph Agentic Topologies & Control Flow Design",
        "objective": "How graph structure, critique loops, batching, and planner-executors drive recall & cost (Q13-Q19)",
        "takeaway": "Prompt wording is only half the lever; graph topology governs whether agents audit, repair, scale across families, or specialize.",
        "items": [
            (
                "Q13",
                "Topology Controlled Experiments",
                "Foundational",
                "Why does SL5-ThreatBench compare multiple LangGraph topologies (single_prompt, stride_checklist, generator_reviewer, plan_and_execute, D-CIPHER) on the same model and inputs?",
                "Holding the model weights, temperature (0.3), and architecture docs constant isolates the causal effect of agentic orchestration -- structured sweeps, critique-refinement cycles, schema-repair feedback, or domain-specialized executors -- from underlying model capability differences.",
                "Always vary orchestration topology separately from model choice so gains can be attributed cleanly.",
            ),
            (
                "Q14",
                "Fixing Exp 1 Dead Self-Loop",
                "Deep Agentic",
                "Explain the Exp 1 dead self-loop bug and why converting it into generator -> reviewer (ThreatReviewCritique) -> refiner fixed agent refinement.",
                "Originally, Exp 1's reviewer node incremented revision_count prematurely and routed directly to END, making refinement unreachable, while generator and reviewer lacked separate schemas. Rebuilding it into distinct generator -> reviewer (outputting ThreatReviewCritique with missed_components and needs_revision) -> refiner nodes ensures missed attack surfaces actually trigger a targeted second pass.",
                "Write unit tests asserting multi-hop graph state transitions actually execute the refinement edge rather than silently short-circuiting.",
            ),
            (
                "Q15",
                "Bounded Cyclic Schema Repair (Exp 3)",
                "Intermediate",
                "Why does Experiment 3 use a cyclic extract -> validate -> repair loop (max 2 repairs) instead of a single mega-prompt listing every Threagile JSON rule?",
                "LLMs reliably overlook strict nested enum constraints ('web-service-rest', 'end-user-identity-propagation') or leak physical concepts ('cluster-personnel') under long instructions. Feeding concrete deterministic validator error strings directly into a small repair node fixes only broken fields in 1 cycle (`Macro F1 1.000` in hydrogen dry-run).",
                "Deterministic validator feedback inside a short bounded retry loop dramatically outperforms overloaded single-shot constraints.",
            ),
            (
                "Q16",
                "Family-Batched Graph Iteration (Exp 4)",
                "Intermediate",
                "Why does Experiment 4 map 60 SL5 controls across a 12-iteration StateGraph loop (family-by-family) instead of one prompt containing all 60 controls?",
                "Putting 60 NIST controls (up to 3,000 chars each plus parameter values and supplemental guidance) in one prompt induces lost-in-the-middle omissions. Looping over one NIST family per graph step keeps attention sharp per control (`AC:7, ..., SR:11, SC:15, SI:7`) while aggregating an auditable full CSV matrix.",
                "Chunk large normative corpora along natural domain boundaries using explicit state counters (`idx < 12`) to eliminate context fatigue.",
            ),
            (
                "Q17",
                "D-CIPHER Planner-Executor Gains",
                "Deep Agentic",
                "How does Experiment 5's D-CIPHER architecture differ from 2-round generator_critic, and why did it dominate in the dry-run Pareto curve?",
                "Instead of running a second full-tree generation pass (`generator_critic`: 19,212 tokens / 57.9% recall on hydrogen), D-CIPHER (`Udeshi et al., 2025`) splits execution across a lightweight Planner plus two specialized Executors (`Cyber/AI` vs `Physical/Supply/HUMINT`), reaching `65.8%` (25/38) in fewer tokens (`15,012`).",
                "Parallel/split domain executors beat brute-force whole-context retries on both depth of coverage and token efficiency.",
            ),
            (
                "Q18",
                "Executor Output Deduplication",
                "Intermediate",
                "What failure occurs if outputs from heterogeneous D-CIPHER executors (Cyber/AI and Physical/Supply/HUMINT) are merged without deduplication?",
                "Boundary threats -- like firmware supply-chain implants or insider-assisted network bridges -- are independently proposed by both domain executors. Without node-level deduplication before Critic scoring and export, node counts artificially inflate and attack trees contain redundant branches.",
                "Any scatter-gather multi-agent architecture needs a deterministic merge/deduplication barrier before downstream scoring.",
            ),
            (
                "Q19",
                "Pure-Python Graph Compatibility Layer",
                "Intermediate",
                "How does src/tm_research/agents/graph_compat.py handle Windows Application Control blocking native ormsgpack .pyd extensions safely?",
                "Rather than weakening host OS security or skipping LangGraph structures, `graph_compat.py` imports `langgraph.graph` first and transparently falls back to a pure-Python `StateGraph` mirror implementing identical `START`, `END`, `add_node`, `add_edge`, `add_conditional_edges`, and `recursion_limit` enforcement.",
                "Abstract orchestration runtimes behind a thin compatibility contract so restricted environments run identically without policy bypasses.",
            ),
        ],
    },
    {
        "num": "Module 4",
        "title": "Preventing Agentic Evaluation Traps, Leakage & Metric Inflation",
        "objective": "How to stop prompts, matchers, truncations, and invalid IDs from lying about agent performance (Q20-Q26)",
        "takeaway": "Most 'impressive' benchmark scores collapse under adversarial inspection; audit matchers, caps, and prompts ruthlessly.",
        "items": [
            (
                "Q20",
                "Catching Subtle Prompt Hint Leakage",
                "Deep Agentic",
                "What hint leakage bugs were scrubbed from Exp 1 and Exp 5 prompts, and why is subtle hint phrasing just as fatal as pasting target IDs?",
                "Original Exp 1 reviewer prompts explicitly listed 7 Kubernetes flaw patterns matching pages 27-53, while Exp 5's public digest and Critic named held-out RAND vectors ('zero-days at scale', 'distillation', 'off-site laptops'). Hints collapse evaluation into instruction-following rather than independent threat discovery.",
                "Audit system, reviewer, and critic prompts with the same strict zero-leakage standard applied to raw datasets.",
            ),
            (
                "Q21",
                "Stopping Precision > 1.0 & Umbrella Gaming",
                "Deep Agentic",
                "How did naive many-to-one matching push Threagile Precision above 1.0, and how does greedy 1-to-1 bipartite matching stop umbrella threats?",
                "Previously, summing all ground-truth hits allowed one broad prediction ('every Kubernetes service lacks auth') to match multiple held-out threats, producing `matched_count > pred_count` (Precision > 1.0). Sorting candidate pairs by `max(cos, jac)` descending and enforcing unique `p_idx` and `r_idx` restricts precision strictly to `[0, 1]` and credits one prediction for one target.",
                "Every generative recall metric should use 1-to-1 bipartite assignment so vague catch-all bullets cannot farm held-out recall.",
            ),
            (
                "Q22",
                "Why Dual TF-IDF + Token Jaccard",
                "Intermediate",
                "Why does the metric matcher trigger on `TF-IDF cosine >= 0.18 OR content-token Jaccard >= 0.20` rather than only one similarity score?",
                "Unigram+bigram TF-IDF rewards shared technical phrases across verbose paragraphs (`kube-apiserver anonymous auth`), whereas content-token Jaccard catches short concise bullet matches whose exact rare security nouns overlap even when phrasing differs. Combining both with 1-to-1 sorting balances precision against formatting variation.",
                "Combine complementary lexical signals while keeping thresholds calibrated and backed by exported human-audit CSVs.",
            ),
            (
                "Q23",
                "The 'bandwidth-guard' Regex Bug",
                "Foundational",
                "Explain how substring leak checking flagged SL5's legitimate software component `enclave-bandwidth-guard` as a physical human security guard.",
                "Because the validator checked whether substring `'guard'` appeared in component IDs/descriptions, network asset `enclave-bandwidth-guard` triggered a physical scope leak alongside actual violations like `security guard`. Switching to whole-word regexes on explicit human/physical terms (`security guard`, `mantrap`) eliminated false positives.",
                "Never use bare substring matching on security terminology; overloaded technical words (`guard`, `wall`, `bridge`) require word-boundary patterns.",
            ),
            (
                "Q24",
                "Silent Truncation Confounds (60k Caps)",
                "Intermediate",
                "Why did raising context caps from 450/8,000/18,000 chars up to 3,000 chars/control and 60,000 chars/doc change scientific validity?",
                "Tail-truncating K8s docs dropped lower components (`kubelet`, Container Runtime), and capping NIST/SL5 controls at 450 chars stripped entire `parameter_values` and `sl5_supplemental_guidance` clauses. Any recall comparison would actually have measured document truncation rather than model reasoning.",
                "Log actual token/char prompt truncation ratios across runs; silent context slicing invalidates long-document agent benchmarks.",
            ),
            (
                "Q25",
                "Canonical V01-V38 Allowlist Filtering",
                "Foundational",
                "Why must Experiment 4 filter predicted `vector_id` values against `V01..V38` and log `invalid_vector_links_dropped`?",
                "When structured outputs hallucinate non-existent IDs like `V39` or typos, naive set counting either crashes downstream heatmaps or inflates link counts. Dropping out-of-catalog IDs while logging `invalid_vector_links_dropped` preserves valid `/38` fractions and measures schema discipline directly.",
                "Never silently drop or trust LLM-generated foreign keys: validate against canonical allowlists and count violations as telemetry.",
            ),
            (
                "Q26",
                "Pairwise Jaccard & Exact Fleiss' kappa",
                "Deep Agentic",
                "In Experiment 1 (`N=3` runs at `temp=0.3`), why are Mean Pairwise Jaccard AND exact Fleiss' kappa needed alongside Mean Recall?",
                "Mean Recall can stay 50% across runs even if Run 1 finds threats #1-8 and Run 2 finds totally disjoint threats #9-16! Mean Pairwise Jaccard measures overlap of matched ID sets across run pairs, while exact Fleiss' kappa over the `17 x 3` binary hit matrix measures chance-corrected multi-rater consistency.",
                "Report repeatability agreement alongside average accuracy whenever evaluating stochastic agents above temperature 0.",
            ),
        ],
    },
    {
        "num": "Module 5",
        "title": "Systems Theory (STPA-Sec) vs. Component Checklists (STRIDE)",
        "objective": "Mastering non-component failure interactions, 4 UCA guidewords, and fair comparator design (Q27-Q33)",
        "takeaway": "Component-broken checklists miss emergent timing, state-reset, and feedback-lag attacks across human and machine loops.",
        "items": [
            (
                "Q27",
                "Missile Defense 'No Broken Part' Lesson",
                "Foundational",
                "What counterintuitive discovery from the 2005 US Ballistic Missile Defense analysis motivates STPA-Sec in SL5-ThreatBench?",
                "Leveson & Thomas showed a missile system could suffer catastrophic uncommanded actions even when every hardware chip and software module operated strictly according to its component specification. Failures emerged from unsafe interactions, missing feedback, and stale process models -- the exact gap component STRIDE overlooks.",
                "Secure architectures require analyzing control-loop interactions over time, not merely scanning each component box for bugs.",
            ),
            (
                "Q28",
                "4-Stage Sequential STPA-Sec Graph",
                "Intermediate",
                "Why does `exp2_stpa_sec_vs_stride.py` split STPA-Sec into 4 sequential StateGraph stages instead of asking one prompt for causal scenarios?",
                "The pipeline forces explicit state propagation: (1) System Losses & Hazards (`4L / 6H`), (2) 5-Stream Hierarchical Control Structure (`8` loops), (3) Unsafe Control Actions across 4 guidewords (`10` UCAs), and (4) Causal Loss Scenarios (`11-13` scenarios). Building the control diagram first prevents the agent from regressing into generic CVE lists.",
                "Enforce intermediate systems-engineering artifacts inside agent state so final hypotheses trace cleanly to control-loop flaws.",
            ),
            (
                "Q29",
                "LS-01 Bandwidth Guard & UCA Guidewords",
                "Deep Agentic",
                "Using the 4 STPA UCA guidewords (`Not Provided`, `Provided Incorrectly`, `Wrong Timing/Order`, `Stopped Too Soon`), explain why LS-01 defeats stateless checks.",
                "In LS-01 (`Controller: Enclave Bandwidth Guard` -> `Controlled Process: Weight Enclave Egress`), every 60-second egress window resets cleanly to 0, while each eval signature and rate cap works per spec (`No Broken Part = True`). Because enforcement STOPPED TOO SOON (`UCA-01`), stateless checks ignore cumulative cross-window leakage.",
                "Classify timing and horizon flaws with explicit UCA guidewords so stateless threshold resets become obvious architectural bugs.",
            ),
            (
                "Q30",
                "LS-02 HR/IAM Feedback Lag",
                "Intermediate",
                "Trace scenario LS-02 (`Cross-Stream: Personnel + Network`) and explain how air-gap constraints amplify asynchronous feedback lags.",
                "LS-02 models a 72-hour feedback lag between an HR/CSO PM-12 personnel risk downgrade in Stream 4 and physical/air-gapped enclave IAM revocation inside Stream 1. No password hash breaks and no firewall fails, yet stale controller process models leave high-risk staff holding active credentials inside the enclave.",
                "Wherever human vetting or HR state governs isolated enclaves, model synchronization delay as an explicit feedback-lag vulnerability.",
            ),
            (
                "Q31",
                "Why LS-05 Matched STRIDE S-08",
                "Intermediate",
                "Why did STRIDE threat `S-08` successfully catch STPA-Sec `LS-05` (shared power-line side channel) even though it missed `LS-01..LS-04`?",
                "`LS-05` traces benign signed code modulating GPU power draw across utility lines -- a physical TEMPEST emanation surface directly captured once STRIDE was given a dedicated socio-physical pass (`S-08`). By contrast, `LS-01..LS-04` arise purely from multi-actor timing, cumulative counters, or boot-vs-runtime TOCTOU composition.",
                "Component-level STRIDE catches emanation hazards at fixed physical interfaces (`S-08`), whereas STPA-Sec dominates composition & lag hazards.",
            ),
            (
                "Q32",
                "Fair 2-Pass STRIDE & External Audit",
                "Deep Agentic",
                "What two methodology flaws plagued naive STPA-vs-STRIDE comparisons, and how did Exp 2 resolve both cleanly?",
                "First, comparing 4 LLM calls of STPA-Sec against 1 call of STRIDE created a 4-vs-1 compute unfairness confound; Exp 2 upgraded STRIDE to 2 structured passes (Digital/Machine + Physical/Personnel/Supply). Second, asking the STPA generator to self-certify uniqueness biased results; adding a separate post-hoc `STPAvsStrideAudit` comparator (`LS-05 -> S-08`) ended self-grading.",
                "Equalize compute budgets across baselines and separate generation from comparative novelty auditing using an independent judge node.",
            ),
            (
                "Q33",
                "Vocabulary Mismatch in Overlap Audits",
                "Deep Agentic",
                "In Exp 2 hydrogen dry-run, STPA-Sec found `9/13` (69.2%) semantically unique scenarios, yet TF-IDF only detected `3` overlaps. What causes this divergence?",
                "TF-IDF sees phrasing differences ('Controller fails to revoke token after HR notice' vs STRIDE 'Spoofing stale enclave identity') and under-matches true semantic equivalents, while naive LLM self-reports over-claim uniqueness. Recording BOTH deterministic TF-IDF overlap (`3`) and structured `STPAvsStrideAudit` equivalence (`LS-05 -> S-08`) keeps analysis honest.",
                "Report dual lexical and semantic-comparator overlap side by side rather than trusting one automated proxy.",
            ),
        ],
    },
    {
        "num": "Module 6",
        "title": "Structured Contracts, Threagile Repair & Telemetry Integrity",
        "objective": "Building crash-free Pydantic contracts, enum validators, stdin bridges, and uncorrupted token logs (Q34-Q40)",
        "takeaway": "Research engineering reliability determines whether your agentic benchmark measures cognition or crashes silently on OS edge cases.",
        "items": [
            (
                "Q34",
                "Pydantic v2 Output Contracts",
                "Foundational",
                "What concrete failures are eliminated by requiring `ThreatModelReport`, `ThreatReviewCritique`, `STPAvsStrideAudit`, and `ThreagileModelPlan` Pydantic v2 models?",
                "Free-form Markdown parsing breaks on bullet variations, drops required justification fields (`non_component_failure_justification`), and invents ad-hoc labels. Typed Pydantic contracts guarantee field presence, nested list types, and clean JSON serialization directly from LangChain `invoke_structured`.",
                "Enforce schema-first structured outputs at every LLM call boundary so evaluators consume typed data objects, not brittle regex prose.",
            ),
            (
                "Q35",
                "Full threagile_schema.json Enum Validation",
                "Intermediate",
                "Why was adding required defaults (`quantity`, `size`, `machine`, `usage`) and all JSON-schema enums critical for valid Threagile evaluation?",
                "Early YAML generators emitted invented strings like `'local-ipc'` or `'hardware'` and omitted schema-required keys, falsely reporting schema validity when checks were shallow. Upgrading `validate_threagile_model()` to verify EVERY official `threagile_schema.json` enum (`web-service-rest`, `end-user-identity-propagation`, etc.) and referential link ensures true interoperability.",
                "Validate generated DSLs against the upstream standard's complete official JSON schema rather than your own simplified subset.",
            ),
            (
                "Q36",
                "Pass-1 Leaks -> Retry-1 Clean YAML",
                "Foundational",
                "Why is it informative in Exp 3 that Pass 1 hits physical leaks (`cluster-personnel`, `scif-mantrap-door`) and Retry 1 lands at 0 leaks & valid YAML?",
                "That 1-retry trajectory (`retries_used = 1`, `schema_valid = True`, `non_software_leaks = []`) verifies the cyclic repair edge actually catches scope violations, routes validator diagnostics to the repair node, removes non-software artifacts cleanly, and converges without exceeding `max_repairs`.",
                "In dry-run validation, deliberately seed realistic Pass-1 errors to prove your repair loop executes and converges.",
            ),
            (
                "Q37",
                "The Zero-Token Callback Bug",
                "Deep Agentic",
                "Trace how `_TrackerCallback.on_llm_end` silently corrupted token telemetry and how fixing it without double counting was unit-tested.",
                "When LangChain structured-output wrappers returned an empty `usage_metadata` dictionary (`0` tokens), `_TrackerCallback` still appended a `0`-token row, blocking the downstream character-length fallback estimator (`num_calls` looked >0 while tokens showed 0). Skipping empty 0-token metadata lets the fallback fire cleanly once per call (verified by `test_zero_token_callback_triggers_char_fallback`).",
                "Explicitly unit-test fallback telemetry on `0`-token provider responses so cost-vs-quality Pareto plots never render misleading zeros.",
            ),
            (
                "Q38",
                "Windows 8,191-Char Stdin Guard",
                "Intermediate",
                "Why did `GeminiCLIChatModel` risk silent failure on SL5 facility prompts on Windows, and how does `stdin` piping fix it?",
                "Windows `cmd.exe` caps CLI command-line arguments at `8,191` characters, whereas SL5 architecture and NIST family prompts easily exceed `20,000-40,000` characters. Detecting prompts `> 7,000` characters and piping them cleanly through subprocess `stdin` avoids OS command-line truncation completely.",
                "Never pass large research documents over CLI flags; stream prompts above OS shell limits via `stdin`.",
            ),
            (
                "Q39",
                "Non-Mutating Stratified Sampling",
                "Foundational",
                "Why must `sample_mappings_for_human_audit()` (`seed=42`, `30` rows) avoid mutating caller lists and cleanly pad undersized strata?",
                "Exp 4 computes full coverage metrics and heatmaps on the complete control-to-vector list while also exporting a balanced 30-row human review sample. Shuffling lists in-place corrupts deterministic downstream hashing/CSVs, and fixed per-family quotas can fall short of 30 when sparse families have few links, requiring reproducible remainder padding.",
                "Keep sampling helpers purely functional (no in-place list mutation) with fixed PRNG seeds (`seed=42`) for reproducible human audits.",
            ),
            (
                "Q40",
                "Zero C-DLL Windows Compatibility",
                "Intermediate",
                "How does SL5-ThreatBench compute TF-IDF, Fleiss' kappa, PNG dimensions, and 300-DPI charts when Windows blocks C-extension DLLs (`sklearn`, `pandas`)?",
                "`metrics.py` implements sparse unigram+bigram TF-IDF, cosine matrices, Jaccard overlap, and exact Fleiss' kappa purely in NumPy (`python` standard dicts + `numpy` arrays), `plots.py` & `guide_illustrations.py` render purely via Matplotlib + `csv`, and `build_complete_guide_pdf.py` parses PNG dimensions directly from the 24-byte IHDR header (`_png_size`).",
                "Minimizing heavy binary C-extension dependencies yields fast, portable research pipelines resilient to locked-down enterprise workstations.",
            ),
        ],
    },
    {
        "num": "Module 7",
        "title": "Non-Destructive Attack Trees, Gap Taxonomy & Dual-Use Safety",
        "objective": "Preserving speculative warning signals, explaining SL5's 11 gaps, and enforcing defensive abstraction (Q41-Q46)",
        "takeaway": "A Critic that deletes 'speculative' paths destroys strategic early warning; label evidence confidence while keeping every branch visible.",
        "items": [
            (
                "Q41",
                "Why Critics Must Not Delete Leaves",
                "Deep Agentic",
                "Contrast a pruning Critic against SL5-ThreatBench's non-destructive Evidence-Critic (`documented` / `plausible` / `speculative`) in Experiment 5.",
                "Prudent frontier security requires spotting rare high-impact attack classes before public advisories exist. When a Critic deletes unverified leaves, `speculative` paths (like nation-state chip decapping or API model extraction) disappear cleanly from reports. Forbidding deletion while forcing evidence-tier tags preserves full tree recall without misleading confidence.",
                "Separate epistemological labeling (`how well evidenced?`) from branch existence (`could an OC5 actor try this?`) inside Critique loops.",
            ),
            (
                "Q42",
                "Closing the Loop Between Exp 4 & Exp 5",
                "Deep Agentic",
                "How does `[speculative]` node `N_11` ('API model extraction / probing') in Exp 5 corroborate Exp 4's `SL5 -> RAND-38` gap audit?",
                "In Exp 4, mapping 60 NIST controls + 6 ICD 705 blocks revealed zero direct SL5 v0.1 controls on `V19` (API Model Extraction) and `V20` (Model Distillation). Independently, Exp 5's non-destructive Critic preserved `N_11` (API probing/extraction) as `[speculative]`. Two orthogonal pipelines converge on the exact same blind spot!",
                "Triangulating defensive control gaps (top-down mapping) against offensive tree leaves (bottom-up generation) confirms blind spots rigorously.",
            ),
            (
                "Q43",
                "Taxonomy of the 11 SL5 v0.1 Gaps",
                "Foundational",
                "Why is it scientifically misleading to label all 11 vectors lacking direct SL5 v0.1 coverage as 'SL5 defects', and what is the true 3-way breakdown?",
                "SL5 v0.1 deliberately scopes to long-lead-time facility/hardware architecture. Accordingly, 5 of the 11 are DELIBERATE v0.1 EXCLUSIONS (`V02` short-lead patching, `V05` social engineering, `V29/V30` military/kinetic attacks, `V37` organizational coercion); 4 are PARTIAL/RESIDUAL (`V03/V04` zero-days, `V10` AC backdoors, `V26` off-site laptops); and 2 are GENUINE OPEN AI BLIND SPOTS (`V19` extraction, `V20` distillation).",
                "Distinguish intentional scope exclusions from residual risk and unaddressed blind spots before recommending policy fixes.",
            ),
            (
                "Q44",
                "Interpreting Exp 4 Heatmap Density",
                "Foundational",
                "In Figure 4 (`SC, PE, ICD 705, SR` vs 9 RAND categories), why do `SC` (`15` links) and `SR` (`11` links) dominate specific columns?",
                "`SC` (System & Communications Protection: air-gapped Red Network, weight enclaves, dual encryptors, TEMPEST shielding) anchors 'Undermining Access Control' & 'Nontrivial Data/Network Access', while `SR` (Supply Chain Risk Management per SP 800-161: sub-tier audits, X-ray inspection, QML) directly covers 'Supply Chain Attacks', with `ICD 705` & `PE` securing 'Unauthorized Physical Access'.",
                "Heatmap visual clustering acts as a rapid sanity check that security mappings align logically with domain control responsibilities.",
            ),
            (
                "Q45",
                "Quality-vs-Token Cost Frontiers",
                "Intermediate",
                "What broader agentic budget lesson emerges from Figure 5 comparing `plan_and_execute`, `generator_critic`, and `D-CIPHER`?",
                "`plan_and_execute` delivers strong gains cheaply (`39.5%-47.4%` at `3.1k-3.9k` tokens). Brute-force `generator_critic` burns massive output/re-read tokens (`15k-19k`) to reach `47.4%-57.9%`. Splitting work by domain (`D-CIPHER`) breaks the ceiling (`57.9%-65.8%`) while costing ~22% fewer tokens than 2-pass refinement (`15,012` vs `19,212` for hydrogen).",
                "Do not pay full-context reflection costs repeatedly when partitioned domain experts can produce superior recall on one budget.",
            ),
            (
                "Q46",
                "Strict Defensive Abstraction Rules",
                "Foundational",
                "How do Experiments 2 and 5 explore weight-exfiltration attacks cleanly while upholding dual-use safety guardrails?",
                "Prompts explicitly restrict outputs to RAND RR-A2849-1 policy/conceptual abstraction using public standards only, forbidding functional exploit scripts, weaponized zero-day chains, credential dumping commands, or tactical physical-intrusion bypass steps. Outputs remain architectural diagnostics for defenders.",
                "Safety constraints belong inside system prompts, Pydantic field descriptions, and data provenance -- never bolted on post-hoc.",
            ),
        ],
    },
    {
        "num": "Module 8",
        "title": "Experimental Epistemology, Honest Limits & Next Research Steps",
        "objective": "Separating dry-run verification from live empirical proof and planning publishable extensions (Q47-Q50)",
        "takeaway": "Dry runs prove software engineering correctness (`8/8 pytest`); only blinded live multi-run inference + human audits yield empirical claims.",
        "items": [
            (
                "Q47",
                "DryRunStubLLM vs. Empirical Proof",
                "Deep Agentic",
                "Look at the dry-run summary (`108` calls, `601,153` tokens, `$1.2407`). What DOES this prove conclusively, and what can it NEVER prove?",
                "Dry runs prove all 5 LangGraph topologies execute end-to-end without loops/crashes, zero-leakage datasets match schemas, 1-to-1 matchers compute bounds strictly in `[0, 1]`, Threagile repair loops emit 100% enum-valid YAML, CSV/Mermaid exporters work, and all 9 charts render. It proves NOTHING about real Gemini capability (`DryRunStubLLM` is scripted) until live inference runs.",
                "Never conflate pipeline verification (`does the harness work?`) with scientific evaluation (`how well does the model reason?`).",
            ),
            (
                "Q48",
                "Mandatory Human CSV Grading Loop",
                "Intermediate",
                "Why does SL5-ThreatBench automatically export unmatched K8s rows (`exp1_extra_threats_hand_audit.csv`) and 30 Exp 4 links (`seed=42`) for human grading?",
                "Fast pure-NumPy lexical matching (`TF-IDF/Jaccard`) can miss genuine novel threats expressed in unexpected phrasing or fail to flag subtly plausible hallucinations inside rationale prose. Exporting standardized CSVs (`VALID_NOVEL | DUPLICATE | INVALID_HALLUCINATED`) lets human researchers measure honest `invalid_rate` and `mapping_error_rate`.",
                "Whenever automated lexical/LLM judges hit diminishing precision, build zero-friction CSV sampling directly into your eval pipeline.",
            ),
            (
                "Q49",
                "Python Schema vs. Go Threagile Risk Rules",
                "Intermediate",
                "What boundary separates Python `validate_threagile_model()` from running the official external Go/Docker Threagile engine in Experiment 3?",
                "Python checks structural syntax, required fields, referential links (`source`/`target` IDs), zero physical/human leaks, and EVERY `threagile_schema.json` enum. However, only the external Threagile Go binary executes downstream STRIDE risk rules over that YAML graph to produce risk findings.",
                "Document exact tool verification boundaries honestly (`schema-valid graph` vs `downstream Go risk-engine run`).",
            ),
            (
                "Q50",
                "Live Evaluation Research Protocol",
                "Deep Agentic",
                "Suppose you now enable a Google AI Studio key or `@google/gemini-cli`. Describe the exact protocol to produce rigorous empirical results.",
                "Run `run_pipeline.ps1 -Mode run -Models gemini-2.5-flash,gemini-2.5-pro -Rpm 3 -NRuns 3` across all 5 experiments; confirm `invalid_vector_links_dropped` and retry distributions; blind model/setup names inside the exported Exp 1 & Exp 4 CSVs; have two reviewers score `invalid_rate` & `mapping_error_rate` with Cohen's kappa; then re-run `build_complete_guide_pdf.py` to update all charts with live measurements.",
                "Blinded human grading + `N>=3` repeated stochastic runs + unchanged evaluation code completes the leap from benchmark engineering to science.",
            ),
        ],
    },
]


def build_qa_pdf() -> dict[str, Any]:
    pdf = QAPDF()

    # =========================================================================
    # COVER PAGE
    # =========================================================================
    pdf.is_cover = True
    pdf.add_page()
    pdf.set_fill_color(15, 23, 42)
    pdf.rect(0, 0, pdf.w, 84, style="F")
    pdf.set_fill_color(2, 132, 199)
    pdf.rect(0, 84, pdf.w, 2.5, style="F")

    pdf.set_xy(15, 17)
    pdf.set_font("Helvetica", "B", 10.0)
    pdf.set_text_color(125, 211, 252)
    pdf.cell(pdf.epw, 5.5, _safe("ACTIVE RECALL WORKBOOK & AGENTIC THREAT-MODELLING MASTERY"), align="L")

    pdf.set_xy(15, 26)
    pdf.set_font("Helvetica", "B", 20.5)
    pdf.set_text_color(255, 255, 255)
    pdf.multi_cell(pdf.epw, 8.8, _safe("SL5-ThreatBench: 50 Deep Questions, Model Answers & Key Takeaways"), align="L")

    pdf.set_xy(15, 55)
    pdf.set_font("Helvetica", "", 10.0)
    pdf.set_text_color(203, 213, 225)
    pdf.multi_cell(
        pdf.epw,
        4.9,
        _safe("A Structured Self-Check Curriculum Covering Frontier AI Security Streams, Zero-Leakage Datasets, LangGraph Topologies, Evaluation Trap Fixes, STPA-Sec Control Loops, Schema Repair, and Dual-Use Epistemology"),
        align="L",
    )

    pdf.set_y(92)
    pdf.set_x(15)
    pdf.set_font("Helvetica", "B", 9.4)
    pdf.set_text_color(15, 23, 42)
    pdf.multi_cell(pdf.epw, 4.8, _safe("Companion Workbook to: SL5_ThreatBench_Complete_Research_Guide.pdf | Question Count: 50 Deep Diagnostic Q&As"), align="L")
    pdf.ln(3.5)

    pdf.callout(
        "How a Newbie Researcher Should Use This 50-Question Workbook",
        "1. Read each question first and pause for 30 seconds before reading the Answer block -- try predicting which LangGraph node, metric bias, or control-loop interaction would fail.\n"
        "2. Compare your intuition against the detailed Answer grounded directly in verified SL5-ThreatBench artifacts (datasets, schemas, bug fixes, and dry-run runs).\n"
        "3. Extract the highlighted Agentic Key Takeaway at the bottom of each card -- these 50 engineering patterns generalize directly to every reliable multi-agent AI system you build next.",
        theme="blue",
    )

    curr_rows = [
        ["Module 1", "Q01 - Q06", "Problem Framing, 5 SL5 Streams & OC5 Actors", "Foundational / Interm."],
        ["Module 2", "Q07 - Q12", "Zero-Leakage Datasets & PDF Corpus Hygiene", "Foundational / Interm."],
        ["Module 3", "Q13 - Q19", "LangGraph Topologies, Loops & D-CIPHER", "Deep Agentic / Interm."],
        ["Module 4", "Q20 - Q26", "Evaluation Trap Prevention, Leakage & Matching", "Deep Agentic / Interm."],
        ["Module 5", "Q27 - Q33", "Systems Theory (STPA-Sec) vs. STRIDE Baselines", "Deep Agentic / Interm."],
        ["Module 6", "Q34 - Q40", "Pydantic Contracts, Schema Repair & Telemetry", "Deep Agentic / Interm."],
        ["Module 7", "Q41 - Q46", "Non-Destructive Critics, Gaps & Dual-Use Rules", "Deep Agentic / Found."],
        ["Module 8", "Q47 - Q50", "Epistemic Limits, Human Audits & Live Runs", "Deep Agentic / Interm."],
        ["Capstone", "Rules 1-12", "12 Golden Agentic Principles & Code Map", "Synthesis"],
    ]
    pdf.styled_table(
        ["Section", "Range", "Core Competency Checked", "Depth Mix"],
        curr_rows,
        [24, 24, 98, 38],
        caption="Table 0: Complete 8-Module curriculum covering all 50 comprehension questions and capstone synthesis.",
        font_size=7.3,
    )

    pdf.callout(
        "Self-Grading Mastery Scale (Score Yourself After Attempting All 50)",
        "- 45-50 / 50 (Research Architect): You can independently spot silent evaluation leakage, design bounded cyclic repair & Critic graphs, and audit socio-technical control loops.\n"
        "- 35-44 / 50 (Agentic Practitioner): Strong grasp of topologies and schema validation; review Modules 4-5 on bipartite 1-to-1 matching and UCA feedback lag traps.\n"
        "- < 35 / 50 (Onboarding Researcher): Pair each missed card with its chapter in SL5_ThreatBench_Complete_Research_Guide.pdf and trace the corresponding code in src/tm_research/.",
        theme="green",
    )

    # =========================================================================
    # MODULES 1 .. 8 (50 Q&A CARDS)
    # =========================================================================
    pdf.add_page()
    pdf.is_cover = False

    for mod in MODULES:
        pdf.module_banner(mod["num"], mod["title"], mod["objective"])
        for qid, concept, level, question, answer, takeaway in mod["items"]:
            pdf.qa_card(qid, concept, level, question, answer, takeaway)
        pdf.callout(
            f"{mod['num']} Core Synthesis",
            mod["takeaway"],
            theme="amber",
        )

    # =========================================================================
    # CAPSTONE SYNTHESIS
    # =========================================================================
    pdf.module_banner(
        "Capstone",
        "The 12 Golden Agentic & Threat-Modelling Rules",
        "Distilled transferable laws from all 50 Q&As for future research & engineering",
    )

    golden_rows = [
        ["1. Split Physically", "Separate public specs & held-out answers by page/file before prompts ever load (Exp 1, 5).", "Q07, Q10"],
        ["2. Audit Prompts for Hints", "Scrub reviewer, critic, and digest prompts with zero-leakage checks identical to data.", "Q20"],
        ["3. Match Strictly 1-to-1", "Use greedy bipartite assignment on max(cos, jac) so catch-all threats cannot farm recall.", "Q21, Q22"],
        ["4. Verify Graph Edges Run", "Unit-test multi-hop conditional edges so dead self-loops cannot silently skip refinement.", "Q14, Q36"],
        ["5. Replace Mega-Prompts w/ Loops", "Pair structured schemas + deterministic error strings inside short bounded retry cycles.", "Q15, Q35"],
        ["6. Chunk Along Domain Seams", "Iterate NIST families or split Cyber vs Physical executors instead of flooding context.", "Q16, Q17, Q24"],
        ["7. Deduplicate Scatter-Gather", "Merge heterogeneous executor branches deterministically before scoring node counts.", "Q18"],
        ["8. Never Prune Speculative Leaves", "Label branches documented/plausible/speculative rather than deleting rare OC5 risks.", "Q41, Q42"],
        ["9. Equalize Baseline Compute", "Give STRIDE socio-physical passes and an external comparator instead of LLM self-grading.", "Q32, Q33"],
        ["10. Guard Telemetry & Shells", "Unit-test 0-token fallback estimators, allowlists (V01-V38), and stdin >7k char piping.", "Q25, Q37, Q38"],
        ["11. Model Interaction Loops", "Trace feedback lags & stateless counter resets ('no broken part') via STPA-Sec guidewords.", "Q27, Q29, Q30"],
        ["12. Respect Stub vs Live Limits", "Use dry runs to validate pipelines (8/8 tests), then run blinded CSV audits on live LLMs.", "Q47, Q48, Q50"],
    ]
    pdf.styled_table(
        ["Golden Rule", "Transferable Agentic Engineering Principle", "Linked Q&As"],
        golden_rows,
        [44, 118, 22],
        caption="Table 1: Master 12-rule synthesis bridging all 8 modules of SL5-ThreatBench.",
        font_size=7.2,
    )

    pdf.callout(
        "Verify Concepts Hands-On Inside D:\\Hitesh2\\TM",
        "Run `.\\run_pipeline.ps1 -Mode test` to execute all 8 offline invariant checks (datasets, full Threagile enums, 1-to-1 matching, StateGraphs, matplotlib plots, guide diagrams, zero-token telemetry fallback, and this 50-Q&A workbook), or `.\\run_pipeline.ps1 -Mode dryrun` to inspect all 108 scripted LangGraph transitions and exported CSV/YAML/Mermaid artifacts.",
        theme="green",
    )

    out_pdf = REPORT_DIR / "SL5_ThreatBench_50_Deep_QA_and_Takeaways.pdf"
    pdf.output(str(out_pdf))
    total_pages = len(PdfReader(out_pdf).pages)
    info = {
        "qa_pdf": str(out_pdf),
        "total_pages": total_pages,
        "size_kb": round(out_pdf.stat().st_size / 1024.0, 1),
        "question_count": sum(len(m["items"]) for m in MODULES),
    }
    print(json.dumps(info, indent=2))
    return info


def main() -> None:
    parser = argparse.ArgumentParser(description="Build 50-Question Deep Q&A Mastery PDF for SL5-ThreatBench")
    parser.parse_args()
    build_qa_pdf()


if __name__ == "__main__":
    main()
