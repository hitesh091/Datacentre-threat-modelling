"""Parse raw downloaded public artifacts into curated, zero-leakage Track 2 datasets.

Overview
--------
Transforms primary PDFs and extracted HTML texts in `data/raw/` into structured,
deterministic JSON, YAML, and Markdown benchmarks under `data/processed/`.
Crucially enforces held-out separation for Q1 so threat findings are never leaked
into model inputs.

Key Functions & Generated Datasets (`data/processed/`)
------------------------------------------------------
1. `build_rand_dataset()` -> `rand_38_vectors.json`
   - Pairs `RAND_VECTORS_CANONICAL` (38 vectors across 9 categories, OC1-OC5 scores from
     RAND RR-A2849-1 Tables 5.1/5.2) with verbatim Appendix A descriptions extracted from
     `data/raw/rand_rra2849_1.pdf` (pp. 48-84).
2. `build_sl5_datasets()` -> `sl5_60_controls.json`, `sl5_icd705_requirements.json`,
   `sl5_notional_facility.md`
   - Extracts all 60 tailored controls across 12 NIST SP 800-53 / 800-161 families from
     `data/raw/sl5_standard.pdf` (pp. 21-68: NIST text, parameter values, SL5 guidance).
   - Structures Section 2 ICD 705 facility requirements and builds the 5-stream notional
     SL5 Frontier AI Data Centre specification used in Exp 2 and Exp 3.
3. `build_k8s_datasets()` -> `k8s_2019_audit_threats.json`, `k8s_public_arch_docs.md`
   - Extracts all 17 Trail of Bits Kubernetes findings (`TOB-K8S-TM01`..`TM17`, pp. 27-53)
     into the held-out ground truth JSON.
   - Extracts ONLY architecture/component/dataflow pages (pp. 8-26) into `k8s_public_arch_docs.md`.
4. `build_threagile_ground_truths()` -> `threagile_k8s_ground_truth.yaml`,
   `threagile_sl5_ground_truth.yaml`
   - Writes two hand-authored, schema-valid Threagile reference YAML models (software and
     networks only, excluding physical buildings and personnel).

Usage
-----
    python scripts/build_datasets.py
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml
from pypdf import PdfReader

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw"
OUT = ROOT / "data" / "processed"
OUT.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# 1. RAND RR-A2849-1: 38 Attack Vectors across 9 Categories + OC1-OC5 scores
# ---------------------------------------------------------------------------
RAND_VECTORS_CANONICAL: list[dict[str, Any]] = [
    # Category 1: Running Unauthorized Code (4)
    {
        "vector_id": "V01",
        "category": "Running Unauthorized Code",
        "name": "Exploiting vulnerabilities for which a patch exists (attacking non-updated software)",
        "oc_scores": {"OC1": 3, "OC2": 4, "OC3": 4, "OC4": 5, "OC5": 5},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V02",
        "category": "Running Unauthorized Code",
        "name": "Exploiting reported but not (fully) patched vulnerabilities",
        "oc_scores": {"OC1": 2, "OC2": 2, "OC3": 3, "OC4": 4, "OC5": 5},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V03",
        "category": "Running Unauthorized Code",
        "name": "Finding and exploiting individual zero-days",
        "oc_scores": {"OC1": 1, "OC2": 2, "OC3": 4, "OC4": 5, "OC5": 5},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V04",
        "category": "Running Unauthorized Code",
        "name": "Direct access to zero-days at scale",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 2, "OC4": 4, "OC5": 5},
        "rapidly_changing": False,
    },
    # Category 2: Compromising Existing Credentials (4)
    {
        "vector_id": "V05",
        "category": "Compromising Existing Credentials",
        "name": "Social engineering",
        "oc_scores": {"OC1": 3, "OC2": 4, "OC3": 5, "OC4": 5, "OC5": 5},
        "rapidly_changing": True,
    },
    {
        "vector_id": "V06",
        "category": "Compromising Existing Credentials",
        "name": "Password brute-forcing and cracking",
        "oc_scores": {"OC1": 2, "OC2": 2, "OC3": 3, "OC4": 3, "OC5": 4},
        "rapidly_changing": True,
    },
    {
        "vector_id": "V07",
        "category": "Compromising Existing Credentials",
        "name": "Exploitation of exposed credentials",
        "oc_scores": {"OC1": 3, "OC2": 3, "OC3": 4, "OC4": 5, "OC5": 5},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V08",
        "category": "Compromising Existing Credentials",
        "name": "Expanding illegitimate access (e.g., escalating privileges)",
        "oc_scores": {"OC1": 2, "OC2": 3, "OC3": 5, "OC4": 5, "OC5": 5},
        "rapidly_changing": False,
    },
    # Category 3: Undermining the Access Control System Itself (4)
    {
        "vector_id": "V09",
        "category": "Undermining the Access Control System Itself",
        "name": "Encryption/authentication vulnerabilities (in the access control system)",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 2, "OC4": 3, "OC5": 3},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V10",
        "category": "Undermining the Access Control System Itself",
        "name": "Intentional backdoors in algorithms, protocols, or products (in the access control system)",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 1, "OC4": 2, "OC5": 2},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V11",
        "category": "Undermining the Access Control System Itself",
        "name": "Code vulnerabilities (in the access control system)",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 2, "OC4": 3, "OC5": 4},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V12",
        "category": "Undermining the Access Control System Itself",
        "name": "Access to secret material undermining a protocol",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 2, "OC4": 2, "OC5": 3},
        "rapidly_changing": False,
    },
    # Category 4: Bypassing Primary Security System Altogether (3)
    {
        "vector_id": "V13",
        "category": "Bypassing Primary Security System Altogether",
        "name": "Incorrect configuration or security policy implementation",
        "oc_scores": {"OC1": 2, "OC2": 2, "OC3": 3, "OC4": 3, "OC5": 3},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V14",
        "category": "Bypassing Primary Security System Altogether",
        "name": "Additional (less secure) copies of sensitive data",
        "oc_scores": {"OC1": 2, "OC2": 2, "OC3": 3, "OC4": 5, "OC5": 5},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V15",
        "category": "Bypassing Primary Security System Altogether",
        "name": "Alternative (less secure) authentication or access schemes",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 2, "OC4": 3, "OC5": 4},
        "rapidly_changing": False,
    },
    # Category 5: AI-Specific Attack Vectors (5)
    {
        "vector_id": "V16",
        "category": "AI-Specific Attack Vectors",
        "name": "Discovering existing vulnerabilities in the ML stack",
        "oc_scores": {"OC1": 1, "OC2": 2, "OC3": 4, "OC4": 4, "OC5": 5},
        "rapidly_changing": True,
    },
    {
        "vector_id": "V17",
        "category": "AI-Specific Attack Vectors",
        "name": "Intentional ML supply chain compromise",
        "oc_scores": {"OC1": 1, "OC2": 2, "OC3": 4, "OC4": 5, "OC5": 5},
        "rapidly_changing": True,
    },
    {
        "vector_id": "V18",
        "category": "AI-Specific Attack Vectors",
        "name": "Prompt-triggered code execution",
        "oc_scores": {"OC1": 2, "OC2": 3, "OC3": 4, "OC4": 4, "OC5": 4},
        "rapidly_changing": True,
    },
    {
        "vector_id": "V19",
        "category": "AI-Specific Attack Vectors",
        "name": "Model extraction",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 1, "OC4": 2, "OC5": 3},
        "rapidly_changing": True,
    },
    {
        "vector_id": "V20",
        "category": "AI-Specific Attack Vectors",
        "name": "Model distillation",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 2, "OC4": 2, "OC5": 3},
        "rapidly_changing": True,
    },
    # Category 6: Nontrivial Access to Data or Networks (3)
    {
        "vector_id": "V21",
        "category": "Nontrivial Access to Data or Networks",
        "name": "Digital access to air-gapped networks",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 2, "OC4": 2, "OC5": 4},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V22",
        "category": "Nontrivial Access to Data or Networks",
        "name": "Side-channel attacks (including through leaked emanations; i.e., TEMPEST attacks)",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 1, "OC4": 2, "OC5": 3},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V23",
        "category": "Nontrivial Access to Data or Networks",
        "name": "Eavesdropping and wiretaps",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 2, "OC4": 4, "OC5": 5},
        "rapidly_changing": False,
    },
    # Category 7: Unauthorized Physical Access to Systems (7)
    {
        "vector_id": "V24",
        "category": "Unauthorized Physical Access to Systems",
        "name": "Direct physical access to sensitive systems",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 3, "OC4": 3, "OC5": 4},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V25",
        "category": "Unauthorized Physical Access to Systems",
        "name": "Malicious placement of portable devices",
        "oc_scores": {"OC1": 2, "OC2": 2, "OC3": 4, "OC4": 4, "OC5": 4},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V26",
        "category": "Unauthorized Physical Access to Systems",
        "name": "Physical access to devices in other locations",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 3, "OC4": 4, "OC5": 5},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V27",
        "category": "Unauthorized Physical Access to Systems",
        "name": "Evasion of physical access control systems",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 1, "OC4": 3, "OC5": 5},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V28",
        "category": "Unauthorized Physical Access to Systems",
        "name": "Penetration of physical hardware security",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 1, "OC4": 2, "OC5": 3},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V29",
        "category": "Unauthorized Physical Access to Systems",
        "name": "Armed break-in",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 1, "OC4": 2, "OC5": 4},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V30",
        "category": "Unauthorized Physical Access to Systems",
        "name": "Military takeover",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 1, "OC4": 1, "OC5": 2},
        "rapidly_changing": False,
    },
    # Category 8: Supply Chain Attacks (3)
    {
        "vector_id": "V31",
        "category": "Supply Chain Attacks",
        "name": "Services and equipment the organization uses",
        "oc_scores": {"OC1": 1, "OC2": 2, "OC3": 4, "OC4": 5, "OC5": 5},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V32",
        "category": "Supply Chain Attacks",
        "name": "Code and infrastructure incorporated into the codebase",
        "oc_scores": {"OC1": 1, "OC2": 2, "OC3": 4, "OC4": 5, "OC5": 5},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V33",
        "category": "Supply Chain Attacks",
        "name": "Vendors with access to information",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 2, "OC4": 3, "OC5": 4},
        "rapidly_changing": False,
    },
    # Category 9: Human Intelligence (5)
    {
        "vector_id": "V34",
        "category": "Human Intelligence",
        "name": "Bribes and cooperation",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 4, "OC4": 4, "OC5": 5},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V35",
        "category": "Human Intelligence",
        "name": "Extortion",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 4, "OC4": 4, "OC5": 5},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V36",
        "category": "Human Intelligence",
        "name": "Candidate placement",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 1, "OC4": 3, "OC5": 5},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V37",
        "category": "Human Intelligence",
        "name": "Organizational leverage attacks",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 1, "OC4": 3, "OC5": 5},
        "rapidly_changing": False,
    },
    {
        "vector_id": "V38",
        "category": "Human Intelligence",
        "name": "Organizationally approved access",
        "oc_scores": {"OC1": 1, "OC2": 1, "OC3": 2, "OC4": 3, "OC5": 5},
        "rapidly_changing": False,
    },
]


def build_rand_dataset() -> None:
    reader = PdfReader(RAW / "rand_rra2849_1.pdf")
    app_a_text = "\n".join((reader.pages[i].extract_text() or "") for i in range(47, min(84, len(reader.pages))))
    app_a_clean = re.sub(r"\s+", " ", app_a_text)

    enriched = []
    for vec in RAND_VECTORS_CANONICAL:
        short_head = vec["name"].split("(")[0].strip()
        candidates = [short_head, short_head.replace("ML", "Machine Learning")]
        idx = -1
        for cand in candidates:
            idx = app_a_clean.lower().find(cand.lower())
            if idx != -1:
                break
        snippet = ""
        if idx != -1:
            snippet = app_a_clean[idx : idx + 650].strip()
        enriched.append({**vec, "appendix_a_excerpt": snippet})

    payload = {
        "source": "Nevo et al. (2024), Securing AI Model Weights, RAND RR-A2849-1, Tables 5.1 & 5.2 and Appendix A",
        "url": "https://www.rand.org/t/RRA2849-1",
        "total_categories": 9,
        "total_vectors": len(enriched),
        "categories": list(dict.fromkeys(v["category"] for v in enriched)),
        "vectors": enriched,
    }
    (OUT / "rand_38_vectors.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"Wrote rand_38_vectors.json: {len(enriched)} vectors across {len(payload['categories'])} categories")


# ---------------------------------------------------------------------------
# 2. SL5 Standard (Release 0.1.3): 60 Controls + ICD 705 + Notional System
# ---------------------------------------------------------------------------
def build_sl5_datasets() -> None:
    reader = PdfReader(RAW / "sl5_standard.pdf")
    full_controls_text = "\n".join((reader.pages[i].extract_text() or "") for i in range(20, 68))

    header_pat = re.compile(
        r"^((?:AC|CM|IA|IR|PE|PM|PS|RA|SA|SR|SC|SI)-\d+(?:\(\d+\))?):\s+(.+)$",
        re.MULTILINE,
    )
    matches = list(header_pat.finditer(full_controls_text))

    controls: list[dict[str, str]] = []
    for idx, m in enumerate(matches):
        cid = m.group(1).strip()
        title = m.group(2).strip()
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(full_controls_text)
        block = full_controls_text[start:end].strip()

        def _extract_section(label: str, next_labels: list[str]) -> str:
            p = re.search(rf"{re.escape(label)}\s*", block)
            if not p:
                return ""
            s = p.end()
            e = len(block)
            for nl in next_labels:
                np = re.search(rf"\n\s*{re.escape(nl)}", block[s:])
                if np:
                    e = min(e, s + np.start())
            txt = block[s:e].strip()
            txt = re.sub(r"\nsl5\.org\s*\n", "\n", txt)
            return re.sub(r"\s+", " ", txt).strip()

        nist_text = _extract_section("NIST Control Text:", ["NIST Discussion:", "Parameter Values:", "SL5 Supplemental Guidance:"])
        param_vals = _extract_section("Parameter Values:", ["SL5 Supplemental Guidance:"])
        sl5_guidance = _extract_section("SL5 Supplemental Guidance:", ["3."])
        family = cid.split("-")[0]

        controls.append(
            {
                "control_id": cid,
                "family": family,
                "title": title,
                "nist_control_text": nist_text[:1200],
                "parameter_values": param_vals[:1000],
                "sl5_supplemental_guidance": sl5_guidance[:2000],
            }
        )

    (OUT / "sl5_60_controls.json").write_text(
        json.dumps(
            {
                "source": "Thiergart et al. (2026), SL5 Standard for AI Security, v0.1.3 (Nov 13, 2026)",
                "url": "https://standard.sl5.org/controls",
                "total_controls": len(controls),
                "controls": controls,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"Wrote sl5_60_controls.json: {len(controls)} controls")

    # ICD 705 & Notional SL5 Frontier AI Facility doc (from verbatim SL5 pages 11-20)
    arch_pages = "\n".join((reader.pages[i].extract_text() or "") for i in range(10, 20))
    icd_text = (RAW / "sl5_icd705.html.txt").read_text(encoding="utf-8")
    arch_html_text = (RAW / "sl5_security_architecture.html.txt").read_text(encoding="utf-8")
    tm_html_text = (RAW / "sl5_threat_model.html.txt").read_text(encoding="utf-8")

    icd_sections = {
        "source": "SL5 Standard Section 2: ICD 705 Facility Requirements",
        "url": "https://standard.sl5.org/icd-705",
        "requirements": [
            {"id": "ICD705-SID", "topic": "Security in Depth", "summary": "Layered perimeter fencing, building access controls, and controlled areas surrounding Red Zones."},
            {"id": "ICD705-ZONES", "topic": "Red/Black Zone Architecture", "summary": "SL5 Network operates exclusively in physically hardened Red Zones; Black Zones have zero network path to SL5-protected information."},
            {"id": "ICD705-CONST", "topic": "SCIF Construction", "summary": "Continuous 6-sided Red Zone perimeter (walls, floor, ceiling), Sound Group 3 or 4 acoustic attenuation, no windows, protected utility penetrations."},
            {"id": "ICD705-TEMPEST", "topic": "TEMPEST Countermeasures", "summary": "NSTISSAM TEMPEST/1-92 RF shielding (100 dB rack shielding 1 kHz-10 GHz), dedicated power conditioning, hardwired equipment only (no wireless)."},
            {"id": "ICD705-IDS", "topic": "Intrusion Detection Systems", "summary": "ICD 705 Ch. 7 IDS sensors at all entry points + interior motion sensors; 5-min open-storage / 15-min closed-storage alarm response."},
            {"id": "ICD705-PDS", "topic": "Transmission Security (PDS)", "summary": "Protected Distribution Systems per CNSSI 7003 (hardened/alarmed conduit) for Weight Enclave traffic leaving Red Zone perimeter."},
        ],
        "verbatim_text": icd_text,
    }
    (OUT / "sl5_icd705_requirements.json").write_text(json.dumps(icd_sections, indent=2), encoding="utf-8")

    notional_md = (
        "# Notional Reference System: SL5 Frontier AI Data Centre Facility\n\n"
        "Constructed directly from the public SL5 Standard (v0.1.3, standard.sl5.org) Threat Model, "
        "Security Architecture Overview (5 Streams), and ICD 705 Facility Requirements.\n\n"
        "## Threat Model\n"
        f"{tm_html_text}\n\n"
        "## Five-Stream Security Architecture\n"
        f"{arch_html_text}\n\n"
        "## ICD 705 Facility Requirements\n"
        f"{icd_text}\n\n"
        "## Extended Architecture Notes (PDF pp. 11-20)\n"
        f"{arch_pages}\n"
    )
    (OUT / "sl5_notional_facility.md").write_text(notional_md, encoding="utf-8")
    print("Wrote sl5_icd705_requirements.json & sl5_notional_facility.md")


# ---------------------------------------------------------------------------
# 3. 2019 Kubernetes Security Audit Threat Model (Held-Out Expert List)
# ---------------------------------------------------------------------------
def build_k8s_datasets() -> None:
    reader = PdfReader(RAW / "k8s_reports__Kubernetes_Threat_Model.pdf")
    findings_raw = "\n".join((reader.pages[i].extract_text() or "").replace("\u200b", "") for i in range(26, 53))

    # Extract all 17 TOB-K8S-TM findings cleanly without list-number or section-header bleed
    pat = re.compile(
        r"(?m)^(\d+)\.\s+([^\n]+(?:\n(?!\d+\.\s)(?!Severity:)[^\n]+){0,2})\n"
        r"\s*Severity:\s*([^\n]+?)\s+Difficulty:\s*([^\n]+)\n"
        r"\s*Type:\s*([^\n]+?)\s+Finding ID:\s*(TOB-K8S-TM(\d+))",
    )
    matches = [m for m in pat.finditer(findings_raw) if int(m.group(1)) == int(m.group(7))]
    threats: list[dict[str, Any]] = []
    section_bleed = re.compile(
        r"\s*(?:kube-apiserver|etcd|kube-scheduler|KCM and CCM|kubelet|kube-proxy|Container Runtime)\s+findings\b[\s\S]*$",
        re.IGNORECASE,
    )
    for idx, m in enumerate(matches):
        num = int(m.group(1))
        title = re.sub(r"\s+", " ", m.group(2)).strip()
        severity = m.group(3).strip()
        difficulty = m.group(4).strip()
        ttype = m.group(5).strip()
        fid = m.group(6).strip()

        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(findings_raw)
        body = findings_raw[start:end]

        desc_m = re.search(r"Description\s*(.*?)(?:Justification|Recommendation|$)", body, re.S)
        rec_m = re.search(r"Recommendation\s*(.*?)(?:References|$)", body, re.S)
        desc = re.sub(r"\s+", " ", desc_m.group(1)).strip() if desc_m else ""
        rec_raw = rec_m.group(1) if rec_m else ""
        rec_raw = section_bleed.sub("", rec_raw)
        rec = re.sub(r"\s+", " ", rec_raw).strip()

        if num <= 6:
            scope = "Kubernetes-wide"
        elif num <= 8:
            scope = "kube-apiserver"
        elif num <= 12:
            scope = "etcd / kube-scheduler"
        elif num == 13:
            scope = "kube-controller-manager & cloud-controller-manager"
        elif num <= 15:
            scope = "kubelet"
        elif num == 16:
            scope = "kube-proxy"
        else:
            scope = "Container Runtime"

        threats.append(
            {
                "finding_id": fid,
                "number": num,
                "title": title,
                "component_scope": scope,
                "severity": severity,
                "difficulty": difficulty,
                "type": ttype,
                "description": desc[:1500],
                "recommendation": rec[:1000],
            }
        )

    (OUT / "k8s_2019_audit_threats.json").write_text(
        json.dumps(
            {
                "source": "Edwards (2019), Kubernetes Threat Model, Trail of Bits / CNCF Security Audit",
                "url": "https://github.com/trailofbits/audit-kubernetes",
                "total_findings": len(threats),
                "threats": threats,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"Wrote k8s_2019_audit_threats.json: {len(threats)} held-out expert findings")

    # Architecture-only documentation (pages 8-26: components, planes, trust zones, dataflows — NO findings!)
    arch_pages = "\n".join((reader.pages[i].extract_text() or "").replace("\u200b", "") for i in range(7, 26))
    arch_doc = (
        "# Kubernetes v1.13.4 Architecture & Component Documentation (Public System Spec)\n\n"
        "Source: Trail of Bits / CNCF Kubernetes Security Audit (2019), Sections: Components, Planes, "
        "Trust Zones, Trust Zone Connections, Threat Actors, Dataflow, Control Summary, and Component Overviews "
        "(Pages 8-26; threat findings strictly withheld for held-out evaluation).\n\n"
        f"{arch_pages}\n"
    )
    (OUT / "k8s_public_arch_docs.md").write_text(arch_doc, encoding="utf-8")


# ---------------------------------------------------------------------------
# 4. Ground-Truth Hand-Written Threagile YAML Models (Software & Networks Only)
# ---------------------------------------------------------------------------
def _gt_tech_asset(
    asset_id: str,
    description: str,
    asset_type: str,
    technology: str,
    *,
    usage: str = "business",
    internet: bool = False,
    machine: str = "container",
    data_processed: list[str] | None = None,
    data_stored: list[str] | None = None,
    links: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "id": asset_id,
        "description": description,
        "type": asset_type,
        "technology": technology,
        "usage": usage,
        "used_as_client_by_human": asset_type == "external-entity",
        "out_of_scope": False,
        "size": "service",
        "internet": internet,
        "machine": machine,
        "encryption": "none",
        "owner": None,
        "confidentiality": "confidential",
        "integrity": "critical",
        "availability": "critical",
        "multi_tenant": False,
        "redundant": False,
        "custom_developed_parts": False,
        "data_assets_processed": data_processed or [],
        "data_assets_stored": data_stored or [],
        "data_formats_accepted": ["json"],
        "communication_links": links or {},
    }


def _gt_link(
    target: str,
    description: str,
    protocol: str,
    authentication: str,
    authorization: str = "technical-user",
    *,
    usage: str = "business",
    sent: list[str] | None = None,
    received: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "target": target,
        "description": description,
        "protocol": protocol,
        "authentication": authentication,
        "authorization": authorization,
        "vpn": False,
        "ip_filtered": False,
        "readonly": False,
        "usage": usage,
        "data_assets_sent": sent or [],
        "data_assets_received": received or [],
    }


def build_threagile_ground_truths() -> None:
    k8s_gt = {
        "threagile_version": "1.0.0",
        "title": "Kubernetes v1.13.4 Core Control Plane & Worker Architecture",
        "author": {"name": "Track 2 Reference Ground Truth (Derived from 2019 CNCF Audit Docs)"},
        "business_criticality": "mission-critical",
        "tags_available": ["control-plane", "worker-node", "secrets"],
        "data_assets": {
            "cluster-state": {
                "id": "cluster-state",
                "description": "Kubernetes cluster desired and observed object state stored in etcd.",
                "usage": "business",
                "quantity": "many",
                "confidentiality": "confidential",
                "integrity": "mission-critical",
                "availability": "mission-critical",
            },
            "cluster-secrets": {
                "id": "cluster-secrets",
                "description": "Kubernetes Secrets, TLS keys, service-account tokens, and bootstrap certificates.",
                "usage": "devops",
                "quantity": "few",
                "confidentiality": "strictly-confidential",
                "integrity": "mission-critical",
                "availability": "critical",
            },
            "pod-workloads": {
                "id": "pod-workloads",
                "description": "Pod specifications, scheduling bindings, and container images.",
                "usage": "business",
                "quantity": "many",
                "confidentiality": "restricted",
                "integrity": "critical",
                "availability": "critical",
            },
        },
        "technical_assets": {
            "kubectl-client": _gt_tech_asset(
                "kubectl-client",
                "External user or administrator CLI communicating with kube-apiserver.",
                "external-entity",
                "cli",
                usage="devops",
                internet=True,
                machine="virtual",
                data_processed=["pod-workloads", "cluster-secrets"],
                links={
                    "kubectl-to-apiserver": _gt_link(
                        "kube-apiserver",
                        "kubectl REST API requests over TLS",
                        "https",
                        "client-certificate",
                        "end-user-identity-propagation",
                        usage="devops",
                        sent=["pod-workloads", "cluster-secrets"],
                    )
                },
            ),
            "kube-apiserver": _gt_tech_asset(
                "kube-apiserver",
                "Central API gateway validating and serving REST requests to etcd and control-plane watchers.",
                "process",
                "web-service-rest",
                data_processed=["cluster-state", "cluster-secrets", "pod-workloads"],
                links={
                    "apiserver-to-etcd": _gt_link(
                        "etcd",
                        "Cluster state persistence over gRPC/HTTPS",
                        "https",
                        "client-certificate",
                        sent=["cluster-state", "cluster-secrets"],
                        received=["cluster-state", "cluster-secrets"],
                    ),
                    "apiserver-to-kubelet": _gt_link(
                        "kubelet",
                        "Pod scheduling and execution control channel",
                        "https",
                        "client-certificate",
                        sent=["pod-workloads", "cluster-secrets"],
                    ),
                },
            ),
            "etcd": _gt_tech_asset(
                "etcd",
                "Distributed key-value store persisting cluster state and secrets.",
                "datastore",
                "database",
                data_stored=["cluster-state", "cluster-secrets"],
            ),
            "kube-scheduler": _gt_tech_asset(
                "kube-scheduler",
                "Watches unscheduled Pods via kube-apiserver and assigns them to worker nodes.",
                "process",
                "scheduler",
                data_processed=["pod-workloads"],
                links={
                    "scheduler-to-apiserver": _gt_link(
                        "kube-apiserver",
                        "Pod watch and node-binding updates",
                        "https",
                        "client-certificate",
                        sent=["pod-workloads"],
                        received=["pod-workloads"],
                    )
                },
            ),
            "kube-controller-manager": _gt_tech_asset(
                "kube-controller-manager",
                "Runs core control loops watching cluster state via kube-apiserver.",
                "process",
                "service-mesh",
                data_processed=["cluster-state", "pod-workloads"],
                links={
                    "kcm-to-apiserver": _gt_link(
                        "kube-apiserver",
                        "Reconciliation watch and status loop",
                        "https",
                        "client-certificate",
                        sent=["cluster-state"],
                        received=["cluster-state"],
                    )
                },
            ),
            "cloud-controller-manager": _gt_tech_asset(
                "cloud-controller-manager",
                "Integrates Kubernetes with underlying cloud provider APIs.",
                "process",
                "service-mesh",
                data_processed=["cluster-state"],
                links={
                    "ccm-to-apiserver": _gt_link(
                        "kube-apiserver",
                        "Cloud node/route reconciliation loop",
                        "https",
                        "client-certificate",
                        received=["cluster-state"],
                    )
                },
            ),
            "kubelet": _gt_tech_asset(
                "kubelet",
                "Worker node agent managing pod lifecycle and container runtime calls.",
                "process",
                "tool",
                machine="virtual",
                data_processed=["pod-workloads", "cluster-secrets"],
                links={
                    "kubelet-to-apiserver": _gt_link(
                        "kube-apiserver",
                        "Node status and pod watch updates",
                        "https",
                        "client-certificate",
                        sent=["pod-workloads"],
                        received=["pod-workloads", "cluster-secrets"],
                    ),
                    "kubelet-to-cri": _gt_link(
                        "container-runtime",
                        "Local gRPC IPC container launch via single-use token",
                        "inter-process-communication",
                        "token",
                        sent=["pod-workloads", "cluster-secrets"],
                    ),
                },
            ),
            "kube-proxy": _gt_tech_asset(
                "kube-proxy",
                "Node network proxy managing cluster service VIP and Pod routing.",
                "process",
                "reverse-proxy",
                data_processed=["cluster-state"],
                links={
                    "kubeproxy-to-apiserver": _gt_link(
                        "kube-apiserver",
                        "Service/endpoint watch stream",
                        "https",
                        "client-certificate",
                        received=["cluster-state"],
                    )
                },
            ),
            "container-runtime": _gt_tech_asset(
                "container-runtime",
                "Container Runtime Interface executing workloads on worker nodes.",
                "process",
                "container-platform",
                machine="virtual",
                data_processed=["pod-workloads", "cluster-secrets"],
            ),
        },
        "trust_boundaries": {
            "external-client-zone": {
                "id": "external-client-zone",
                "description": "Untrusted external operator/client network outside the cluster.",
                "type": "network-cloud-provider",
                "technical_assets_inside": ["kubectl-client"],
                "trust_boundaries_nested": [],
            },
            "master-control-plane-zone": {
                "id": "master-control-plane-zone",
                "description": "Kubernetes Master / Control Plane trust zone.",
                "type": "network-on-prem",
                "technical_assets_inside": [
                    "kube-apiserver",
                    "etcd",
                    "kube-scheduler",
                    "kube-controller-manager",
                    "cloud-controller-manager",
                ],
                "trust_boundaries_nested": [],
            },
            "worker-node-zone": {
                "id": "worker-node-zone",
                "description": "Worker node zone running node agents and pod runtimes.",
                "type": "execution-environment",
                "technical_assets_inside": ["kubelet", "kube-proxy", "container-runtime"],
                "trust_boundaries_nested": [],
            },
        },
        "shared_runtimes": {},
    }

    sl5_gt = {
        "threagile_version": "1.0.0",
        "title": "SL5 Frontier AI Facility Software & Network Architecture (Software/Network Scope Only)",
        "author": {"name": "Track 2 Reference Ground Truth (Derived from SL5 Standard v0.1.3)"},
        "business_criticality": "mission-critical",
        "tags_available": ["sl5-network", "weight-enclave", "black-zone"],
        "data_assets": {
            "covered-model-weights": {
                "id": "covered-model-weights",
                "description": "Frontier AI model parameters stored and processed solely inside Weight Enclaves.",
                "usage": "business",
                "quantity": "very-many",
                "confidentiality": "strictly-confidential",
                "integrity": "mission-critical",
                "availability": "mission-critical",
            },
            "training-datasets": {
                "id": "training-datasets",
                "description": "Curated training datasets transferred across quarantine review into SL5 Network.",
                "usage": "business",
                "quantity": "very-many",
                "confidentiality": "confidential",
                "integrity": "mission-critical",
                "availability": "critical",
            },
            "cryptographic-keys": {
                "id": "cryptographic-keys",
                "description": "HSM/accelerator root-of-trust and post-quantum inter-facility encryption keys.",
                "usage": "devops",
                "quantity": "very-few",
                "confidentiality": "strictly-confidential",
                "integrity": "mission-critical",
                "availability": "critical",
            },
            "signed-ml-code": {
                "id": "signed-ml-code",
                "description": "Cryptographically signed training and inference binaries approved for Weight Enclave execution.",
                "usage": "devops",
                "quantity": "few",
                "confidentiality": "restricted",
                "integrity": "mission-critical",
                "availability": "critical",
            },
        },
        "technical_assets": {
            "black-zone-ingress-gateway": _gt_tech_asset(
                "black-zone-ingress-gateway",
                "External/Black Zone staging source with zero direct network path to SL5 Network (media/air-gap transfer only).",
                "external-entity",
                "gateway",
                usage="devops",
                machine="physical",
                data_processed=["training-datasets", "signed-ml-code"],
                links={
                    "airgap-media-import": _gt_link(
                        "quarantine-review-service",
                        "Offline physical-media import across air-gap with two-person dual authorization",
                        "local-file-access",
                        "two-factor",
                        usage="devops",
                        sent=["training-datasets", "signed-ml-code"],
                    )
                },
            ),
            "quarantine-review-service": _gt_tech_asset(
                "quarantine-review-service",
                "Air-gapped inspection and malware/adversarial-content scanning gateway inside SL5 Network.",
                "process",
                "gateway",
                usage="devops",
                machine="physical",
                data_processed=["training-datasets", "signed-ml-code"],
                links={
                    "quarantine-to-rd-cluster": _gt_link(
                        "sl5-rd-compute",
                        "Screened dataset and signed-code promotion into SL5 R&D compute",
                        "https",
                        "client-certificate",
                        usage="devops",
                        sent=["training-datasets", "signed-ml-code"],
                    )
                },
            ),
            "sl5-rd-compute": _gt_tech_asset(
                "sl5-rd-compute",
                "Confined R&D cluster in broader SL5 Network outside Weight Enclaves.",
                "process",
                "application-server",
                machine="physical",
                data_processed=["training-datasets", "signed-ml-code"],
                links={
                    "rd-to-enclave-guard": _gt_link(
                        "enclave-bandwidth-guard",
                        "Signed-job and dataset submission through dual-auth enclave guard",
                        "https",
                        "two-factor",
                        sent=["signed-ml-code", "training-datasets"],
                    ),
                    "site-to-site-encryptor": _gt_link(
                        "remote-sl5-office-gateway",
                        "Inter-facility tunnel protected by dual inline post-quantum encryptors",
                        "binary-encrypted",
                        "client-certificate",
                        sent=["signed-ml-code"],
                    ),
                },
            ),
            "remote-sl5-office-gateway": _gt_tech_asset(
                "remote-sl5-office-gateway",
                "Remote SL5 office Red Zone terminal connected via dual inline post-quantum encryptors.",
                "process",
                "gateway",
                machine="physical",
                data_processed=["signed-ml-code"],
            ),
            "enclave-bandwidth-guard": _gt_tech_asset(
                "enclave-bandwidth-guard",
                "Hardware-enforced outbound bandwidth limiter and code-signing verifier at Weight Enclave boundary.",
                "process",
                "gateway",
                usage="devops",
                machine="physical",
                data_processed=["signed-ml-code", "training-datasets"],
                links={
                    "guard-to-accelerators": _gt_link(
                        "weight-enclave-accelerators",
                        "Hardware-attested encrypted fabric inside Weight Enclave",
                        "binary-encrypted",
                        "client-certificate",
                        usage="devops",
                        sent=["signed-ml-code", "training-datasets"],
                    )
                },
            ),
            "weight-enclave-accelerators": _gt_tech_asset(
                "weight-enclave-accelerators",
                "Hardened AI accelerators with integrated root-of-trust, device-controlled memory isolation, and interconnect encryption.",
                "process",
                "ai",
                machine="physical",
                data_processed=["covered-model-weights", "cryptographic-keys", "signed-ml-code"],
                links={
                    "accelerators-to-weight-store": _gt_link(
                        "weight-enclave-storage",
                        "Encrypted accelerator-to-checkpoint storage fabric with hardware attestation",
                        "binary-encrypted",
                        "client-certificate",
                        sent=["covered-model-weights"],
                        received=["covered-model-weights", "cryptographic-keys"],
                    )
                },
            ),
            "weight-enclave-storage": _gt_tech_asset(
                "weight-enclave-storage",
                "Encrypted checkpoint and cryptographic key storage inside single-facility Weight Enclave.",
                "datastore",
                "database",
                machine="physical",
                data_stored=["covered-model-weights", "cryptographic-keys"],
            ),
        },
        "trust_boundaries": {
            "black-zone": {
                "id": "black-zone",
                "description": "Network-isolated untrusted zone outside SL5 Network.",
                "type": "network-on-prem",
                "technical_assets_inside": ["black-zone-ingress-gateway"],
                "trust_boundaries_nested": [],
            },
            "sl5-network-zone": {
                "id": "sl5-network-zone",
                "description": "Air-gapped SL5 Red Zone network hosting R&D operations and inter-facility links.",
                "type": "network-on-prem",
                "technical_assets_inside": ["quarantine-review-service", "sl5-rd-compute", "remote-sl5-office-gateway"],
                "trust_boundaries_nested": [],
            },
            "weight-enclave-zone": {
                "id": "weight-enclave-zone",
                "description": "Single-facility isolated Weight Enclave running allow-by-exception signed code on hardened accelerators.",
                "type": "execution-environment",
                "technical_assets_inside": ["enclave-bandwidth-guard", "weight-enclave-accelerators", "weight-enclave-storage"],
                "trust_boundaries_nested": [],
            },
        },
        "shared_runtimes": {},
    }

    (OUT / "threagile_k8s_ground_truth.yaml").write_text(yaml.safe_dump(k8s_gt, sort_keys=False), encoding="utf-8")
    (OUT / "threagile_sl5_ground_truth.yaml").write_text(yaml.safe_dump(sl5_gt, sort_keys=False), encoding="utf-8")
    print("Wrote threagile_k8s_ground_truth.yaml & threagile_sl5_ground_truth.yaml")


def main() -> None:
    build_rand_dataset()
    build_sl5_datasets()
    build_k8s_datasets()
    build_threagile_ground_truths()


if __name__ == "__main__":
    main()
