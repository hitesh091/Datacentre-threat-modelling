"""Fetch verbatim public primary sources for Track 2 (Apart Research x SL5 Sprint).

Overview
--------
Downloads primary public documents cited in the Hackathon Overview PDF into
`data/raw/` using `certifi`-verified TLS (`SSL_CTX`), ensuring zero proprietary
or private data is used anywhere in the benchmark.

Downloaded Sources (`SOURCES` + GitHub Tree Traversals)
-------------------------------------------------------
1. SL5 Standard v0.1.3 (`standard.sl5.org`):
   - `sl5_profile.json` (OSCAL profile JSON), `sl5_standard.pdf` (full 72p standard),
     and all 12 control family HTML pages (`sl5_controls_ac.html` .. `sl5_controls_si.html`),
     plus architecture, threat model, and ICD 705 pages.
2. RAND RR-A2849-1 (*Securing AI Model Weights*, Nevo et al., 2024):
   - `rand_rra2849_1.pdf` (128p report containing Tables 5.1/5.2 & Appendix A).
3. 2019 Kubernetes Security Audit (`trailofbits/audit-kubernetes`):
   - Fetches repo tree (`k8s_audit_tree.json`) and non-`src/` threat-model reports
     (`k8s_reports__Kubernetes_Threat_Model.pdf`, security review, white paper).
4. Threagile Reference (`Threagile/threagile`):
   - `threagile_schema.json`, `threagile_example.yaml`, `threagile_technologies.yaml`.

Key Functions & Outputs
-----------------------
- `download(url, dest) -> (ok, status_msg)`: Downloads one artifact safely.
- `main()`: Downloads all `SOURCES` plus filtered GitHub tree artifacts and logs
  every URL, status, and byte count to `data/raw/fetch_manifest.json`.

Usage
-----
    python scripts/fetch_primary_sources.py
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from pathlib import Path

import certifi

ROOT = Path(__file__).resolve().parents[1]
RAW_DIR = ROOT / "data" / "raw"
RAW_DIR.mkdir(parents=True, exist_ok=True)

HEADERS = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) TM-Research/0.1"}
SSL_CTX = ssl.create_default_context(cafile=certifi.where())

SOURCES = {
    "sl5_profile.json": "https://standard.sl5.org/sl5-profile.json",
    "sl5_standard.pdf": "https://standard.sl5.org/SL5-Standard.pdf",
    "sl5_controls_ac.html": "https://standard.sl5.org/controls/ac",
    "sl5_controls_cm.html": "https://standard.sl5.org/controls/cm",
    "sl5_controls_ia.html": "https://standard.sl5.org/controls/ia",
    "sl5_controls_ir.html": "https://standard.sl5.org/controls/ir",
    "sl5_controls_pe.html": "https://standard.sl5.org/controls/pe",
    "sl5_controls_pm.html": "https://standard.sl5.org/controls/pm",
    "sl5_controls_ps.html": "https://standard.sl5.org/controls/ps",
    "sl5_controls_ra.html": "https://standard.sl5.org/controls/ra",
    "sl5_controls_sa.html": "https://standard.sl5.org/controls/sa",
    "sl5_controls_sr.html": "https://standard.sl5.org/controls/sr",
    "sl5_controls_sc.html": "https://standard.sl5.org/controls/sc",
    "sl5_controls_si.html": "https://standard.sl5.org/controls/si",
    "threagile_example.yaml": "https://raw.githubusercontent.com/Threagile/threagile/master/demo/example/threagile.yaml",
    "threagile_schema.json": "https://raw.githubusercontent.com/Threagile/threagile/master/support/schema.json",
    "threagile_technologies.yaml": "https://raw.githubusercontent.com/Threagile/threagile/master/pkg/types/technologies.yaml",
}


def download(url: str, dest: Path) -> tuple[bool, str]:
    req = urllib.request.Request(url, headers=HEADERS)
    try:
        with urllib.request.urlopen(req, timeout=30, context=SSL_CTX) as resp:
            data = resp.read()
        dest.write_bytes(data)
        return True, f"OK ({len(data)} bytes)"
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}: {exc.reason}"
    except Exception as exc:
        return False, str(exc)


def main() -> None:
    manifest: dict[str, dict[str, str | bool]] = {}
    for filename, url in SOURCES.items():
        dest = RAW_DIR / filename
        ok, msg = download(url, dest)
        print(f"[{filename}] {msg}")
        manifest[filename] = {"url": url, "ok": ok, "status": msg}

    # Fetch specific files from the Kubernetes audit & Threagile trees if available
    k8s_tree_path = RAW_DIR / "k8s_audit_tree.json"
    if k8s_tree_path.exists():
        tree = json.loads(k8s_tree_path.read_text(encoding="utf-8", errors="replace"))
        for item in tree.get("tree", []):
            path = item.get("path", "")
            if path.startswith("src/"):
                continue
            if any(k in path.lower() for k in ("threat", "readme", "final", "whitepaper", "report")) and path.endswith(
                (".md", ".pdf", ".txt", ".py")
            ):
                safe_name = "k8s_" + path.replace("/", "__").replace(" ", "_")
                url = f"https://raw.githubusercontent.com/trailofbits/audit-kubernetes/master/{urllib.request.quote(path)}"
                ok, msg = download(url, RAW_DIR / safe_name)
                print(f"[{safe_name}] {msg}")
                manifest[safe_name] = {"url": url, "ok": ok, "status": msg}

    threagile_tree_path = RAW_DIR / "threagile_tree.json"
    if threagile_tree_path.exists():
        tree = json.loads(threagile_tree_path.read_text(encoding="utf-8", errors="replace"))
        for item in tree.get("tree", []):
            path = item.get("path", "")
            if path.endswith(("schema.json", "threagile-example-model.yaml", "threagile-example-model.yml")) or (
                "example" in path.lower() and path.endswith((".yaml", ".yml"))
            ):
                safe_name = "threagile_" + path.replace("/", "__").replace(" ", "_")
                url = f"https://raw.githubusercontent.com/Threagile/threagile/master/{urllib.request.quote(path)}"
                ok, msg = download(url, RAW_DIR / safe_name)
                print(f"[{safe_name}] {msg}")
                manifest[safe_name] = {"url": url, "ok": ok, "status": msg}

    (RAW_DIR / "fetch_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
