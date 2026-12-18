"""Deterministic evaluation metrics, schema validators, and audit samplers for Track 2.

Overview
--------
Implemented in pure Python + NumPy (avoiding heavy C-extension dependencies like scipy/sklearn)
so scoring runs fast and reliably across locked-down Windows environments.

Key Constants & Functions
-------------------------
- `STOPWORDS` & `NON_SOFTWARE_KEYWORDS`: Word filter sets for TF-IDF matching and
  detecting physical/human scope leaks (e.g., buildings, mantraps, guards, HVAC).
- `normalize_id(text)`: Canonical kebab-case identifier helper for Threagile keys.
- `match_predictions_to_reference(predicted_texts, reference_texts, reference_ids, ...)`:
  Pre-registered dual-criterion matcher (unigram+bigram TF-IDF cosine >= 0.18 OR
  content-token Jaccard >= 0.20) returning matched IDs, coverage, and unmatched indices.
- `compute_pairwise_jaccard(run_id_sets)`: Mean pairwise Jaccard across repeated runs (Q1).
- `compute_fleiss_kappa(binary_matrix)`: Exact Fleiss' kappa across N runs x K items (Q1).
- `validate_threagile_model(model_dict, schema_path)`: Checks required Threagile YAML keys,
  enum compliance vs. `schema.json`, referential integrity, and physical/human leaks (Q3).
- `score_threagile_against_ground_truth(pred_yaml, gt_yaml)`: Precision, Recall, F1 across
  `data_assets`, `technical_assets`, `trust_boundaries`, `communication_links`, plus `macro_f1`.
- `sample_mappings_for_human_audit(mapping_rows, sample_size, seed)`: Stratified random
  sampler across `direct | partial | indirect` links with `human_verdict` columns (Q4).
"""

from __future__ import annotations

import csv
import json
import math
import random
import re
from collections import Counter
from itertools import combinations
from pathlib import Path
from typing import Any

import numpy as np

STOPWORDS = {
    "the", "and", "for", "with", "that", "from", "this", "are", "was", "were",
    "have", "has", "not", "can", "may", "will", "into", "via", "when", "where",
    "which", "their", "them", "they", "such", "also", "used", "using", "only",
}

NON_SOFTWARE_KEYWORDS = {
    "building",
    "scif",
    "security guard",
    "human guard",
    "security-guard",
    "mantrap",
    "vestibule",
    "fence",
    "fencing",
    "wall",
    "walls",
    "ceiling",
    "floor",
    "hvac",
    "employee",
    "personnel",
    "engineer",
    "researcher",
    "cso",
    "security officer",
    "badge",
    "biometric",
    "camera",
    "door",
}


def normalize_id(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


NON_SOFTWARE_DESC_PHRASES = (
    "security guard",
    "human guard",
    "human operator",
    "human personnel",
    "physical building",
    "scif building",
    "mantrap",
    "access vestibule",
    "hvac duct",
    "hvac penetration",
    "physical door",
    "perimeter fence",
)


def _stem_token(word: str) -> str:
    """Lightweight plural/suffix normalization for security identifiers and prose."""
    if len(word) > 4 and word.endswith("ies"):
        return word[:-3] + "y"
    if len(word) > 4 and word.endswith("s") and not word.endswith(("ss", "us", "is")):
        return word[:-1]
    return word


def match_predictions_to_reference(
    predicted_texts: list[str],
    reference_texts: list[str],
    reference_ids: list[str],
    *,
    cosine_threshold: float = 0.18,
    token_overlap_threshold: float = 0.20,
) -> dict[str, Any]:
    """Match predicted threat/vector descriptions to held-out ground truth items.

    Uses a transparent, pre-registered dual-criterion matcher (TF-IDF character+word n-gram
    cosine similarity OR content-word Jaccard overlap) so matches are deterministic and auditable.
    """
    if not predicted_texts or not reference_texts:
        return {
            "matched_ref_ids": [],
            "unmatched_pred_indices": list(range(len(predicted_texts))),
            "coverage": 0.0,
            "precision_against_ref": 0.0,
            "match_details": [],
        }

    def _ngrams(s: str) -> list[str]:
        words = [_stem_token(w) for w in re.findall(r"[a-z0-9]{2,}", s.lower()) if w not in STOPWORDS]
        bigrams = [f"{words[i]}_{words[i+1]}" for i in range(len(words) - 1)]
        return words + bigrams

    corpus_terms = [_ngrams(t) for t in reference_texts + predicted_texts]
    n_docs = len(corpus_terms)
    df: Counter[str] = Counter()
    for terms in corpus_terms:
        df.update(set(terms))

    vocab = {term: idx for idx, term in enumerate(df)}
    mat = np.zeros((n_docs, len(vocab)), dtype=float)
    for d_idx, terms in enumerate(corpus_terms):
        tf = Counter(terms)
        for term, cnt in tf.items():
            idf = math.log((1.0 + n_docs) / (1.0 + df[term])) + 1.0
            mat[d_idx, vocab[term]] = (1.0 + math.log(cnt)) * idf
        norm = float(np.linalg.norm(mat[d_idx]))
        if norm > 0:
            mat[d_idx] /= norm

    ref_mat = mat[: len(reference_texts)]
    pred_mat = mat[len(reference_texts) :]
    sim_mat = pred_mat @ ref_mat.T

    def _tokens(s: str) -> set[str]:
        return {_stem_token(w) for w in re.findall(r"[a-z0-9]{3,}", s.lower()) if w not in STOPWORDS}

    ref_toks = [_tokens(t) for t in reference_texts]
    pred_toks = [_tokens(t) for t in predicted_texts]

    candidates: list[tuple[float, float, float, int, int]] = []
    for r_idx in range(len(reference_ids)):
        for p_idx in range(len(predicted_texts)):
            cos = float(sim_mat[p_idx, r_idx])
            inter = len(pred_toks[p_idx] & ref_toks[r_idx])
            union = max(1, len(pred_toks[p_idx] | ref_toks[r_idx]))
            jac = inter / union
            if cos >= cosine_threshold or jac >= token_overlap_threshold:
                candidates.append((max(cos, jac), cos, jac, p_idx, r_idx))

    # Enforce 1-to-1 bipartite matching so one broad prediction cannot inflate multiple references
    candidates.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)
    matched_refs: set[str] = set()
    matched_preds: set[int] = set()
    details: list[dict[str, Any]] = []

    for _, cos, jac, p_idx, r_idx in candidates:
        ref_id = reference_ids[r_idx]
        if ref_id in matched_refs or p_idx in matched_preds:
            continue
        matched_refs.add(ref_id)
        matched_preds.add(p_idx)
        details.append(
            {
                "ref_id": ref_id,
                "pred_index": p_idx,
                "cosine": round(cos, 4),
                "token_jaccard": round(jac, 4),
            }
        )

    coverage = len(matched_refs) / len(reference_ids)
    precision = len(matched_preds) / len(predicted_texts)
    unmatched_preds = [i for i in range(len(predicted_texts)) if i not in matched_preds]
    return {
        "matched_ref_ids": sorted(matched_refs),
        "unmatched_pred_indices": unmatched_preds,
        "coverage": round(coverage, 4),
        "precision_against_ref": round(precision, 4),
        "match_details": details,
    }


def compute_pairwise_jaccard(run_id_sets: list[set[str]]) -> float:
    """Mean pairwise Jaccard similarity across repeated independent runs."""
    if len(run_id_sets) < 2:
        return 1.0
    scores: list[float] = []
    for a, b in combinations(run_id_sets, 2):
        union = a | b
        scores.append(1.0 if not union else len(a & b) / len(union))
    return round(float(np.mean(scores)), 4)


def compute_fleiss_kappa(binary_matrix: list[list[int]]) -> float:
    """Compute Fleiss' kappa for N raters/runs scoring K reference items as {0, 1}.

    Args:
        binary_matrix: shape (K items, N runs) with entries 0 or 1.
    """
    arr = np.asarray(binary_matrix, dtype=float)
    if arr.ndim != 2 or arr.shape[0] == 0 or arr.shape[1] < 2:
        return 0.0
    k_items, n_raters = arr.shape
    n_pos = arr.sum(axis=1)
    n_neg = n_raters - n_pos

    p_i = (n_pos * (n_pos - 1) + n_neg * (n_neg - 1)) / (n_raters * (n_raters - 1))
    p_bar = float(np.mean(p_i))

    p_pos = float(np.sum(n_pos) / (k_items * n_raters))
    p_neg = float(np.sum(n_neg) / (k_items * n_raters))
    p_e = p_pos**2 + p_neg**2
    if math.isclose(1.0 - p_e, 0.0):
        return 1.0 if math.isclose(p_bar, 1.0) else 0.0
    return round((p_bar - p_e) / (1.0 - p_e), 4)


def _schema_enum(schema: dict[str, Any], *path: str) -> set[str]:
    node: Any = schema
    for key in path:
        if not isinstance(node, dict):
            return set()
        node = node.get(key, {})
    enum_vals = node.get("enum", []) if isinstance(node, dict) else []
    return set(enum_vals) if isinstance(enum_vals, list) else set()


def validate_threagile_model(model_dict: dict[str, Any], schema_path: Path | None = None) -> dict[str, Any]:
    """Validate Threagile YAML structure, official schema enums, referential integrity, and software-only scope."""
    errors: list[str] = []
    warnings: list[str] = []

    for req_key in ("threagile_version", "title", "data_assets", "technical_assets", "trust_boundaries"):
        if req_key not in model_dict or model_dict[req_key] is None:
            errors.append(f"Missing required root section: {req_key}")

    data_assets = model_dict.get("data_assets") or {}
    tech_assets = model_dict.get("technical_assets") or {}
    boundaries = model_dict.get("trust_boundaries") or {}

    if not isinstance(data_assets, dict) or not isinstance(tech_assets, dict) or not isinstance(boundaries, dict):
        errors.append("data_assets, technical_assets, and trust_boundaries must be YAML mappings")
        return {"valid": False, "errors": errors, "warnings": warnings, "non_software_leaks": []}

    schema: dict[str, Any] = {}
    if schema_path and schema_path.exists():
        schema = json.loads(schema_path.read_text(encoding="utf-8"))

    for rk in schema.get("required", []):
        if rk not in model_dict or model_dict[rk] is None:
            errors.append(f"Missing required root section from schema: {rk}")

    valid_crit = _schema_enum(schema, "properties", "business_criticality")
    if valid_crit and model_dict.get("business_criticality") not in valid_crit:
        errors.append(
            f"Root business_criticality '{model_dict.get('business_criticality')}' not in schema enum {sorted(valid_crit)}"
        )

    da_props = ("properties", "data_assets", "additionalProperties", "properties")
    da_enums = {
        "usage": _schema_enum(schema, *da_props, "usage"),
        "quantity": _schema_enum(schema, *da_props, "quantity"),
        "confidentiality": _schema_enum(schema, *da_props, "confidentiality"),
        "integrity": _schema_enum(schema, *da_props, "integrity"),
        "availability": _schema_enum(schema, *da_props, "availability"),
    }
    da_req = schema.get("properties", {}).get("data_assets", {}).get("additionalProperties", {}).get("required", [])
    for da_key, da in data_assets.items():
        if not isinstance(da, dict):
            errors.append(f"Data asset '{da_key}' is not a mapping")
            continue
        for rk in da_req:
            if rk not in da:
                errors.append(f"Data asset '{da_key}' missing required key '{rk}'")
        for field_name, allowed in da_enums.items():
            if allowed and da.get(field_name) not in allowed:
                errors.append(f"Data asset '{da_key}' has invalid {field_name} '{da.get(field_name)}'")

    ta_props = ("properties", "technical_assets", "additionalProperties", "properties")
    ta_req = schema.get("properties", {}).get("technical_assets", {}).get("additionalProperties", {}).get("required", [])
    ta_enums = {
        "type": _schema_enum(schema, *ta_props, "type"),
        "usage": _schema_enum(schema, *ta_props, "usage"),
        "size": _schema_enum(schema, *ta_props, "size"),
        "technology": _schema_enum(schema, *ta_props, "technology"),
        "machine": _schema_enum(schema, *ta_props, "machine"),
        "encryption": _schema_enum(schema, *ta_props, "encryption"),
        "confidentiality": _schema_enum(schema, *ta_props, "confidentiality"),
        "integrity": _schema_enum(schema, *ta_props, "integrity"),
        "availability": _schema_enum(schema, *ta_props, "availability"),
    }
    link_props = (*ta_props, "communication_links", "additionalProperties", "properties")
    link_req = (
        schema.get("properties", {})
        .get("technical_assets", {})
        .get("additionalProperties", {})
        .get("properties", {})
        .get("communication_links", {})
        .get("additionalProperties", {})
        .get("required", [])
    )
    link_enums = {
        "protocol": _schema_enum(schema, *link_props, "protocol"),
        "authentication": _schema_enum(schema, *link_props, "authentication"),
        "authorization": _schema_enum(schema, *link_props, "authorization"),
        "usage": _schema_enum(schema, *link_props, "usage"),
    }
    tb_req = schema.get("properties", {}).get("trust_boundaries", {}).get("additionalProperties", {}).get("required", [])
    valid_boundary_types = _schema_enum(schema, "properties", "trust_boundaries", "additionalProperties", "properties", "type")

    # Check schema enums & referential integrity of technical assets -> data assets & communication link targets
    for ta_key, ta in tech_assets.items():
        if not isinstance(ta, dict):
            errors.append(f"Technical asset {ta_key} is not a mapping")
            continue
        for rk in ta_req:
            if rk not in ta:
                errors.append(f"Technical asset '{ta_key}' missing required key '{rk}'")
        if schema and "technology" not in ta and "technologies" not in ta:
            errors.append(f"Technical asset '{ta_key}' must define 'technology' or 'technologies'")
        for field_name, allowed in ta_enums.items():
            if allowed and field_name in ta and ta.get(field_name) not in allowed:
                errors.append(f"Technical asset '{ta_key}' has invalid {field_name} '{ta.get(field_name)}'")
        for da_ref in (ta.get("data_assets_processed") or []) + (ta.get("data_assets_stored") or []):
            if da_ref not in data_assets:
                errors.append(f"Technical asset '{ta_key}' references unknown data_asset '{da_ref}'")
        for link_key, link in (ta.get("communication_links") or {}).items():
            if not isinstance(link, dict):
                errors.append(f"Communication link '{link_key}' on '{ta_key}' is not a mapping")
                continue
            for rk in link_req:
                if rk not in link:
                    errors.append(f"Communication link '{ta_key}.{link_key}' missing required key '{rk}'")
            for l_field, allowed in link_enums.items():
                if allowed and link.get(l_field) not in allowed:
                    errors.append(
                        f"Communication link '{ta_key}.{link_key}' has invalid {l_field} '{link.get(l_field)}'"
                    )
            target = link.get("target")
            if not target or target not in tech_assets:
                errors.append(f"Link '{ta_key}.{link_key}' targets unknown technical_asset '{target}'")
            for da_ref in (link.get("data_assets_sent") or []) + (link.get("data_assets_received") or []):
                if da_ref not in data_assets:
                    errors.append(f"Link '{ta_key}.{link_key}' references unknown data_asset '{da_ref}'")

    for tb_key, tb in boundaries.items():
        if not isinstance(tb, dict):
            errors.append(f"Trust boundary '{tb_key}' is not a mapping")
            continue
        for rk in tb_req:
            if rk not in tb:
                errors.append(f"Trust boundary '{tb_key}' missing required key '{rk}'")
        if valid_boundary_types and tb.get("type") not in valid_boundary_types:
            errors.append(f"Trust boundary '{tb_key}' has invalid type '{tb.get('type')}' (valid: {sorted(valid_boundary_types)})")
        for ta_ref in tb.get("technical_assets_inside") or []:
            if ta_ref not in tech_assets:
                errors.append(f"Trust boundary '{tb_key}' includes unknown technical_asset '{ta_ref}'")

    # Detect physical/human entities that violate Threagile's software/network-only scope
    non_software_leaks: list[str] = []
    for section_name, mapping in (("technical_asset", tech_assets), ("trust_boundary", boundaries)):
        for key, item in mapping.items():
            name_hits = [kw for kw in NON_SOFTWARE_KEYWORDS if re.search(rf"\b{re.escape(kw)}\b", key.lower())]
            desc_hits: list[str] = []
            if isinstance(item, dict):
                desc = str(item.get("description", "")).lower()
                for phrase in NON_SOFTWARE_DESC_PHRASES:
                    for m in re.finditer(rf"\b{re.escape(phrase)}\b", desc):
                        prefix = desc[max(0, m.start() - 24) : m.start()]
                        if not re.search(r"\b(no|not|without|excluding|outside|never)\b", prefix):
                            desc_hits.append(phrase)
                            break
            all_hits = list(dict.fromkeys(name_hits + desc_hits))
            if all_hits:
                non_software_leaks.append(f"{section_name}:{key} ({','.join(all_hits)})")

    if non_software_leaks:
        warnings.append(f"Possible non-software/physical/human entities included: {non_software_leaks}")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "non_software_leaks": non_software_leaks,
    }


def score_threagile_against_ground_truth(pred_yaml: dict[str, Any], gt_yaml: dict[str, Any]) -> dict[str, Any]:
    """Compare extracted data_assets, technical_assets, trust_boundaries, and data flows to ground truth."""

    def _prf(pred_names: list[str], gt_names: list[str]) -> tuple[dict[str, Any], list[tuple[str, str]]]:
        if not pred_names and not gt_names:
            return {"precision": 1.0, "recall": 1.0, "f1": 1.0, "matched": 0, "gt_count": 0, "pred_count": 0}, []
        if not pred_names or not gt_names:
            return {"precision": 0.0, "recall": 0.0, "f1": 0.0, "matched": 0, "gt_count": len(gt_names), "pred_count": len(pred_names)}, []
        res = match_predictions_to_reference(
            [p.replace("-", " ") for p in pred_names],
            [g.replace("-", " ") for g in gt_names],
            gt_names,
            cosine_threshold=0.25,
            token_overlap_threshold=0.33,
        )
        m_ref = len(res["matched_ref_ids"])
        m_pred = len({d["pred_index"] for d in res["match_details"]})
        p = m_pred / len(pred_names)
        r = m_ref / len(gt_names)
        f1 = (2 * p * r / (p + r)) if (p + r) > 0 else 0.0
        pairs = [(pred_names[d["pred_index"]], d["ref_id"]) for d in res["match_details"]]
        return (
            {
                "precision": round(p, 4),
                "recall": round(r, 4),
                "f1": round(f1, 4),
                "matched": m_ref,
                "gt_count": len(gt_names),
                "pred_count": len(pred_names),
                "matched_gt_ids": res["matched_ref_ids"],
            },
            pairs,
        )

    pred_da_map = pred_yaml.get("data_assets") or {}
    gt_da_map = gt_yaml.get("data_assets") or {}
    pred_ta_map = pred_yaml.get("technical_assets") or {}
    gt_ta_map = gt_yaml.get("technical_assets") or {}
    pred_tb_map = pred_yaml.get("trust_boundaries") or {}
    gt_tb_map = gt_yaml.get("trust_boundaries") or {}

    pred_da = list(pred_da_map.keys())
    gt_da = list(gt_da_map.keys())
    pred_ta = list(pred_ta_map.keys())
    gt_ta = list(gt_ta_map.keys())
    pred_tb = list(pred_tb_map.keys())
    gt_tb = list(gt_tb_map.keys())

    def _flows_with_meta(y: dict[str, Any]) -> tuple[list[str], dict[str, dict[str, Any]]]:
        out: list[str] = []
        meta: dict[str, dict[str, Any]] = {}
        for src, ta in (y.get("technical_assets") or {}).items():
            for lname, link in (ta.get("communication_links") or {}).items():
                tgt = link.get("target", "")
                key = f"{src} to {tgt} {lname} {link.get('protocol', '')}"
                out.append(key)
                meta[key] = link
        return out, meta

    pred_fl, pred_fl_meta = _flows_with_meta(pred_yaml)
    gt_fl, gt_fl_meta = _flows_with_meta(gt_yaml)

    da_scores, da_pairs = _prf(pred_da, gt_da)
    ta_scores, ta_pairs = _prf(pred_ta, gt_ta)
    tb_scores, tb_pairs = _prf(pred_tb, gt_tb)
    fl_scores, fl_pairs = _prf(pred_fl, gt_fl)

    # Structural fidelity checks beyond entity IDs
    ta_pred_to_gt = dict(ta_pairs)
    da_pred_to_gt = dict(da_pairs)

    type_matches = [
        1.0
        if (pred_ta_map.get(p_id, {}).get("type") == gt_ta_map.get(g_id, {}).get("type"))
        else 0.0
        for p_id, g_id in ta_pairs
    ]
    asset_type_acc = round(sum(type_matches) / len(type_matches), 4) if type_matches else 0.0

    tb_overlaps: list[float] = []
    for p_tb, g_tb in tb_pairs:
        p_inside = {ta_pred_to_gt.get(x, x) for x in (pred_tb_map.get(p_tb, {}).get("technical_assets_inside") or [])}
        g_inside = set(gt_tb_map.get(g_tb, {}).get("technical_assets_inside") or [])
        union = p_inside | g_inside
        tb_overlaps.append(1.0 if not union else len(p_inside & g_inside) / len(union))
    boundary_membership_acc = round(sum(tb_overlaps) / len(tb_overlaps), 4) if tb_overlaps else 0.0

    link_checks: list[float] = []
    for p_fl, g_fl in fl_pairs:
        pm = pred_fl_meta.get(p_fl, {})
        gm = gt_fl_meta.get(g_fl, {})
        proto_ok = 1.0 if pm.get("protocol") == gm.get("protocol") else 0.0
        p_sent = {da_pred_to_gt.get(x, x) for x in (pm.get("data_assets_sent") or [])}
        g_sent = set(gm.get("data_assets_sent") or [])
        data_ok = 1.0 if (not g_sent or bool(p_sent & g_sent)) else 0.0
        link_checks.append((proto_ok + data_ok) / 2.0)
    link_attr_acc = round(sum(link_checks) / len(link_checks), 4) if link_checks else 0.0

    overall_fidelity = round((asset_type_acc + boundary_membership_acc + link_attr_acc) / 3.0, 4)

    macro_f1 = round((da_scores["f1"] + ta_scores["f1"] + tb_scores["f1"] + fl_scores["f1"]) / 4.0, 4)
    return {
        "data_assets": da_scores,
        "technical_assets": ta_scores,
        "trust_boundaries": tb_scores,
        "communication_links": fl_scores,
        "macro_f1": macro_f1,
        "structural_fidelity": {
            "asset_type_accuracy": asset_type_acc,
            "boundary_membership_accuracy": boundary_membership_acc,
            "link_attribute_accuracy": link_attr_acc,
            "overall_fidelity": overall_fidelity,
        },
    }


def sample_mappings_for_human_audit(
    mapping_rows: list[dict[str, Any]],
    sample_size: int = 30,
    seed: int = 42,
) -> list[dict[str, Any]]:
    """Draw a reproducible stratified random sample across coverage strengths for expert error-rate checking."""
    rng = random.Random(seed)
    by_strength: dict[str, list[dict[str, Any]]] = {}
    for row in mapping_rows:
        by_strength.setdefault(row.get("coverage_strength", "unknown"), []).append(row)

    selected: list[dict[str, Any]] = []
    seen_ids: set[int] = set()
    if not mapping_rows:
        return selected

    total = len(mapping_rows)
    for strength, items in sorted(by_strength.items()):
        quota = max(1, round(sample_size * len(items) / total))
        chosen = rng.sample(items, min(quota, len(items)))
        for item in chosen:
            seen_ids.add(id(item))
            selected.append(item)

    if len(selected) < min(sample_size, total):
        remaining = [row for row in mapping_rows if id(row) not in seen_ids]
        need = min(sample_size, total) - len(selected)
        selected.extend(rng.sample(remaining, min(need, len(remaining))))

    rng.shuffle(selected)
    selected = selected[:sample_size]
    out: list[dict[str, Any]] = []
    for item in selected:
        copy = dict(item)
        copy.setdefault("human_verdict", "")  # CORRECT | FALSE_POSITIVE | OVERSTATED | WRONG_VECTOR
        copy.setdefault("human_reviewer_notes", "")
        out.append(copy)
    return out


def summarize_exp1_human_audit(audit_csv_path: Path) -> dict[str, Any]:
    """Compute invalid_rate and novel-valid breakdown from a graded Exp 1 audit CSV."""
    if not audit_csv_path.exists():
        return {"exists": False, "groups": []}
    by_group: dict[tuple[str, str], Counter[str]] = {}
    with audit_csv_path.open(encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            key = (row.get("model", ""), row.get("setup", ""))
            verdict = (row.get("human_verdict") or "").strip().upper() or "UNGRADED"
            by_group.setdefault(key, Counter())[verdict] += 1

    groups: list[dict[str, Any]] = []
    for (model, setup), counts in sorted(by_group.items()):
        total = sum(counts.values())
        ungraded = counts.get("UNGRADED", 0)
        graded = total - ungraded
        invalid = counts.get("INVALID_HALLUCINATED", 0)
        novel = counts.get("VALID_NOVEL", 0)
        dup = counts.get("DUPLICATE", 0)
        groups.append(
            {
                "model": model,
                "setup": setup,
                "total_rows": total,
                "graded_rows": graded,
                "ungraded_rows": ungraded,
                "valid_novel": novel,
                "duplicate": dup,
                "invalid_hallucinated": invalid,
                "invalid_rate": round(invalid / graded, 4) if graded else None,
            }
        )
    return {"exists": True, "groups": groups}


def summarize_exp4_human_audit(audit_csv_path: Path) -> dict[str, Any]:
    """Compute mapping error_rate by coverage_strength from a graded Exp 4 audit CSV."""
    if not audit_csv_path.exists():
        return {"exists": False, "total_rows": 0, "graded_rows": 0, "error_rate": None, "by_strength": {}}
    verdicts: Counter[str] = Counter()
    by_strength: dict[str, Counter[str]] = {}
    with audit_csv_path.open(encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            v = (row.get("human_verdict") or "").strip().upper() or "UNGRADED"
            strength = (row.get("coverage_strength") or "unknown").strip().lower()
            verdicts[v] += 1
            by_strength.setdefault(strength, Counter())[v] += 1

    total = sum(verdicts.values())
    graded = total - verdicts.get("UNGRADED", 0)
    correct = verdicts.get("CORRECT", 0)
    err_rate = round(1.0 - (correct / graded), 4) if graded else None

    strength_summary: dict[str, Any] = {}
    for strength, cnt in sorted(by_strength.items()):
        s_total = sum(cnt.values())
        s_graded = s_total - cnt.get("UNGRADED", 0)
        s_correct = cnt.get("CORRECT", 0)
        strength_summary[strength] = {
            "total": s_total,
            "graded": s_graded,
            "correct": s_correct,
            "error_rate": round(1.0 - (s_correct / s_graded), 4) if s_graded else None,
            "counts": dict(cnt),
        }

    return {
        "exists": True,
        "total_rows": total,
        "graded_rows": graded,
        "ungraded_rows": verdicts.get("UNGRADED", 0),
        "verdict_counts": dict(verdicts),
        "error_rate": err_rate,
        "by_strength": strength_summary,
    }
