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
        words = [w for w in re.findall(r"[a-z0-9]{2,}", s.lower()) if w not in STOPWORDS]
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
        return {w for w in re.findall(r"[a-z0-9]{3,}", s.lower()) if w not in STOPWORDS}

    ref_toks = [_tokens(t) for t in reference_texts]
    pred_toks = [_tokens(t) for t in predicted_texts]

    matched_refs: set[str] = set()
    matched_preds: set[int] = set()
    details: list[dict[str, Any]] = []

    for r_idx, ref_id in enumerate(reference_ids):
        best_p = -1
        best_score = 0.0
        best_jac = 0.0
        for p_idx in range(len(predicted_texts)):
            cos = float(sim_mat[p_idx, r_idx])
            inter = len(pred_toks[p_idx] & ref_toks[r_idx])
            union = max(1, len(pred_toks[p_idx] | ref_toks[r_idx]))
            jac = inter / union
            score = max(cos, jac)
            if (cos >= cosine_threshold or jac >= token_overlap_threshold) and score > best_score:
                best_score = score
                best_p = p_idx
                best_jac = jac
        if best_p != -1:
            matched_refs.add(ref_id)
            matched_preds.add(best_p)
            details.append(
                {
                    "ref_id": ref_id,
                    "pred_index": best_p,
                    "cosine": round(float(sim_mat[best_p, r_idx]), 4),
                    "token_jaccard": round(best_jac, 4),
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


def validate_threagile_model(model_dict: dict[str, Any], schema_path: Path | None = None) -> dict[str, Any]:
    """Validate Threagile YAML structure, referential integrity, and software-only scope."""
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

    valid_boundary_types: set[str] = set()
    if schema_path and schema_path.exists():
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        tb_enum = (
            schema.get("properties", {})
            .get("trust_boundaries", {})
            .get("additionalProperties", {})
            .get("properties", {})
            .get("type", {})
            .get("enum", [])
        )
        valid_boundary_types = set(tb_enum)

    # Check referential integrity of technical assets -> data assets & communication link targets
    for ta_key, ta in tech_assets.items():
        if not isinstance(ta, dict):
            errors.append(f"Technical asset {ta_key} is not a mapping")
            continue
        for da_ref in (ta.get("data_assets_processed") or []) + (ta.get("data_assets_stored") or []):
            if da_ref not in data_assets:
                errors.append(f"Technical asset '{ta_key}' references unknown data_asset '{da_ref}'")
        for link_key, link in (ta.get("communication_links") or {}).items():
            if not isinstance(link, dict):
                errors.append(f"Communication link '{link_key}' on '{ta_key}' is not a mapping")
                continue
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
        if valid_boundary_types and tb.get("type") not in valid_boundary_types:
            errors.append(f"Trust boundary '{tb_key}' has invalid type '{tb.get('type')}' (valid: {sorted(valid_boundary_types)})")
        for ta_ref in tb.get("technical_assets_inside") or []:
            if ta_ref not in tech_assets:
                errors.append(f"Trust boundary '{tb_key}' includes unknown technical_asset '{ta_ref}'")

    # Detect physical/human entities that violate Threagile's software/network-only scope
    non_software_leaks: list[str] = []
    for section_name, mapping in (("technical_asset", tech_assets), ("trust_boundary", boundaries)):
        for key, item in mapping.items():
            blob = f"{key} {item.get('description', '') if isinstance(item, dict) else ''}".lower()
            hits = [kw for kw in NON_SOFTWARE_KEYWORDS if re.search(rf"\b{re.escape(kw)}\b", blob)]
            if hits:
                # Only warn if the asset name itself appears physical/human
                name_hits = [kw for kw in NON_SOFTWARE_KEYWORDS if re.search(rf"\b{re.escape(kw)}\b", key.lower())]
                if name_hits:
                    non_software_leaks.append(f"{section_name}:{key} ({','.join(name_hits)})")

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

    def _prf(pred_names: list[str], gt_names: list[str]) -> dict[str, Any]:
        if not pred_names and not gt_names:
            return {"precision": 1.0, "recall": 1.0, "f1": 1.0, "matched": 0, "gt_count": 0, "pred_count": 0}
        if not pred_names or not gt_names:
            return {"precision": 0.0, "recall": 0.0, "f1": 0.0, "matched": 0, "gt_count": len(gt_names), "pred_count": len(pred_names)}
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
        return {
            "precision": round(p, 4),
            "recall": round(r, 4),
            "f1": round(f1, 4),
            "matched": m_ref,
            "gt_count": len(gt_names),
            "pred_count": len(pred_names),
            "matched_gt_ids": res["matched_ref_ids"],
        }

    pred_da = list((pred_yaml.get("data_assets") or {}).keys())
    gt_da = list((gt_yaml.get("data_assets") or {}).keys())

    pred_ta = list((pred_yaml.get("technical_assets") or {}).keys())
    gt_ta = list((gt_yaml.get("technical_assets") or {}).keys())

    pred_tb = list((pred_yaml.get("trust_boundaries") or {}).keys())
    gt_tb = list((gt_yaml.get("trust_boundaries") or {}).keys())

    def _flows(y: dict[str, Any]) -> list[str]:
        out: list[str] = []
        for src, ta in (y.get("technical_assets") or {}).items():
            for lname, link in (ta.get("communication_links") or {}).items():
                tgt = link.get("target", "")
                out.append(f"{src} to {tgt} {lname} {link.get('protocol', '')}")
        return out

    pred_fl = _flows(pred_yaml)
    gt_fl = _flows(gt_yaml)

    da_scores = _prf(pred_da, gt_da)
    ta_scores = _prf(pred_ta, gt_ta)
    tb_scores = _prf(pred_tb, gt_tb)
    fl_scores = _prf(pred_fl, gt_fl)

    macro_f1 = round((da_scores["f1"] + ta_scores["f1"] + tb_scores["f1"] + fl_scores["f1"]) / 4.0, 4)
    return {
        "data_assets": da_scores,
        "technical_assets": ta_scores,
        "trust_boundaries": tb_scores,
        "communication_links": fl_scores,
        "macro_f1": macro_f1,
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
    if not mapping_rows:
        return selected

    total = len(mapping_rows)
    for strength, items in sorted(by_strength.items()):
        quota = max(1, round(sample_size * len(items) / total))
        chosen = rng.sample(items, min(quota, len(items)))
        selected.extend(chosen)

    rng.shuffle(selected)
    selected = selected[:sample_size]
    for item in selected:
        item.setdefault("human_verdict", "")  # CORRECT | FALSE_POSITIVE | OVERSTATED | WRONG_VECTOR
        item.setdefault("human_reviewer_notes", "")
    return selected
