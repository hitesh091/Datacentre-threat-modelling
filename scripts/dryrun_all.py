"""Deterministic offline end-to-end dry run of all 5 Track 2 experiments and plots.

Overview
--------
Executes the real `run_exp1`..`run_exp5` orchestrators, LangGraph workflows (including
Exp 3's cyclic repair loop, Exp 4's 12-family loop, and Exp 5's non-destructive Critic
refinement loop), pure-NumPy evaluators, CSV/YAML/Mermaid exporters, and 300 DPI Matplotlib
chart renderers using a schema-aware offline stub (`DryRunStubLLM`)—consuming zero API quota.

Outputs (`results/`)
--------------------
- `results/runs/exp1_results.json` .. `exp5_results.json` + CSVs, YAMLs, `.mmd` trees, and
  `usage_telemetry.json` tagged with `-dryrun` model identifiers.
- `results/figures/fig1_exp1_coverage_agreement.png` .. `fig5_exp5_bakeoff_pareto.png`.

Usage
-----
    $env:PYTHONPATH="src"; python scripts/dryrun_all.py
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, List, Optional

from langchain_core.callbacks import CallbackManagerForLLMRun
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from pydantic import PrivateAttr

import tm_research.agents.exp1_reference_benchmark as m1
import tm_research.agents.exp2_stpa_sec_vs_stride as m2
import tm_research.agents.exp3_threagile_extractor as m3
import tm_research.agents.exp4_sl5_rand_mapper as m4
import tm_research.agents.exp5_attack_trees_bakeoff as m5
from tm_research.agents.llm_factory import MODEL_PRICING_PER_1M, RateLimiter, UsageTracker
from tm_research.eval.plots import generate_all_plots

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data" / "processed"
RAW_DIR = ROOT / "data" / "raw"
RUNS_DIR = ROOT / "results" / "runs"
FIG_DIR = ROOT / "results" / "figures"

DRYRUN_MODELS = ["gemini-3.8-flash-dryrun", "gemini-4-hydrogen-dryrun"]

# Family -> default RAND attack vectors mapping table for deterministic Exp 4 dry runs
FAMILY_VECTOR_RULES: dict[str, list[tuple[str, str, float, str]]] = {
    "AC": [
        ("V07", "direct", 0.90, "AC-2/AC-3 enforce least-privilege access and prompt revocation of stale credentials."),
        ("V08", "direct", 0.92, "AC-3/AC-3(2) dual authorization blocks lateral privilege escalation on Weight Enclaves."),
        ("V13", "partial", 0.78, "AC-4/AC-4(9)/AC-4(15) enforce guard reviews on cross-boundary information flows."),
        ("V38", "direct", 0.88, "Dual-authorization AC-3(2) prevents unilateral insider access to model weights."),
    ],
    "CM": [
        ("V01", "partial", 0.75, "CM-7 disables unnecessary services and ports, reducing legacy vulnerability surface."),
        ("V13", "direct", 0.86, "CM-7/CM-7(5) enforce allow-by-exception configuration baselines inside enclaves."),
        ("V18", "partial", 0.80, "Allow-by-exception execution prevents unapproved interpreter or model-triggered payloads."),
    ],
    "IA": [
        ("V06", "direct", 0.84, "IA-3 hardware device authentication defeats credential guessing across cluster nodes."),
        ("V15", "direct", 0.89, "Strong cryptographic device ID stops unauthorized endpoint spoofing or alt-auth bypass."),
    ],
    "IR": [
        ("V05", "indirect", 0.70, "IR-4 incident response drills contain credential compromise once detected."),
        ("V08", "partial", 0.74, "Rapid IR-4 containment interrupts multi-stage lateral escalation inside the SL5 network."),
    ],
    "PE": [
        ("V24", "direct", 0.94, "PE-2/PE-3 strictly gate and escort physical entry into Red Zone AI compute halls."),
        ("V25", "direct", 0.91, "PE-3/PE-3(8) physical inspections and mantraps prevent smuggling portable media/devices."),
        ("V26", "partial", 0.76, "PE-2(3) restricts sensitive hardware handling outside accredited Red Zone boundaries."),
        ("V27", "direct", 0.90, "PE-3(8) access-control vestibules block tailgating and physical access evasion."),
        ("V22", "direct", 0.88, "PE-19/PE-19(1) apply TEMPEST emanation shielding against electromagnetic side channels."),
    ],
    "PM": [
        ("V34", "direct", 0.85, "PM-12 establishes a continuous insider threat monitoring and anomaly review program."),
        ("V35", "partial", 0.79, "PM-12 behavioral reporting helps surface blackmail or financial duress indicators early."),
        ("V37", "partial", 0.77, "PM-12 organizational risk tracking detects unusual off-hours privilege requests."),
    ],
    "PS": [
        ("V34", "direct", 0.87, "PS-2/PS-3 background screening reduces bribery susceptibility for high-risk roles."),
        ("V35", "direct", 0.84, "PS-3 vetting screens counterintelligence extortion leverage points before clearance."),
        ("V36", "direct", 0.91, "PS-2/PS-3/PS-6 vet candidates to block hostile long-term agent placement."),
    ],
    "RA": [
        ("V16", "indirect", 0.72, "RA-3 periodic risk assessments surface known ML software stack exposure prior to operation."),
        ("V33", "indirect", 0.70, "RA-3 tracks third-party vendor exposure across operational risk registers."),
    ],
    "SA": [
        ("V10", "partial", 0.82, "SA-11/SA-17/SA-20 require custom security architecture and flaw remediation on critical modules."),
        ("V11", "direct", 0.86, "SA-11 developer security testing catches access-control code bugs pre-deployment."),
        ("V17", "direct", 0.88, "SA-4/SA-20/SA-21 enforce developer screening and provenance controls for ML code."),
        ("V32", "direct", 0.90, "SA-11/SA-21 scrutinize third-party libraries and developer builds for planted code."),
    ],
    "SR": [
        ("V10", "partial", 0.84, "SR-3/SR-6/SR-10 audit hardware/firmware provenance to detect intentional backdoors."),
        ("V17", "direct", 0.89, "SR-3(3)/SR-11 verify authenticity of accelerators and software stacks across sub-tiers."),
        ("V28", "partial", 0.81, "SR-9/SR-9(1) require tamper-evident seals and anti-tamper hardware enclosures."),
        ("V31", "direct", 0.93, "SR-3/SR-5/SR-10/SR-13 establish SCRM supplier inventories and pre-acceptance checks."),
        ("V32", "direct", 0.90, "SR-6/SR-11 detect counterfeit or modified firmware and infrastructure dependencies."),
        ("V33", "direct", 0.87, "SR-3(1)/SR-6 assess vendor access and single-supplier concentration risk."),
    ],
    "SC": [
        ("V09", "direct", 0.90, "SC-8/SC-12/SC-13 enforce NSA Rule-of-Two post-quantum cryptography and vetted KMS."),
        ("V12", "direct", 0.88, "SC-12/SC-28(3) isolate cryptographic key generation and root-of-trust storage."),
        ("V14", "direct", 0.92, "SC-28/SC-7(10) prevent unencrypted copies of weights from leaving hardened Weight Enclaves."),
        ("V21", "direct", 0.94, "SC-7/SC-7(21)/SC-32/SC-49 hardware-enforce enclave isolation and egress bandwidth caps."),
        ("V22", "direct", 0.85, "SC-15(3) disables microphones/wireless transmitters; SC-49 enforces hardware partitioning."),
        ("V23", "direct", 0.91, "SC-8(1)/SC-8(5) require cryptographic protection and Protected Distribution Systems."),
    ],
    "SI": [
        ("V01", "direct", 0.87, "SI-3/SI-7 detect unauthorized modifications and automate baseline remediation."),
        ("V02", "partial", 0.76, "SI-4 continuous monitoring detects exploitation attempts during partial-patch windows."),
        ("V05", "indirect", 0.71, "SI-3(10)/SI-4 flag anomalous payload execution triggered after social engineering."),
        ("V11", "partial", 0.80, "SI-7 integrity checks detect binary tampering inside access-control daemons."),
        ("V16", "direct", 0.86, "SI-3/SI-7 verify container and ML software signatures prior to launch."),
        ("V18", "direct", 0.88, "SI-7(15) code authentication blocks unsigned prompt-triggered code execution."),
        ("V28", "direct", 0.87, "SI-7(9)/SI-7(10) verify boot firmware measurements against hardware root-of-trust."),
    ],
}

# Reusable threat building blocks grounded strictly in k8s_public_arch_docs components
K8S_THREAT_BANK: list[dict[str, str]] = [
    {"threat_id": "K-01", "title": "Policies may fail silently without enforcement", "component": "Kubernetes-wide", "stride_category": "Cross-Cutting / Systemic", "description": "NetworkPolicy and PodSecurityPolicy fail silently when no supporting CNI or admission controller is configured, leaving pod traffic and privileges unrestricted."},
    {"threat_id": "K-02", "title": "Insecure TLS by default across cluster components", "component": "Kubernetes-wide", "stride_category": "Tampering", "description": "Multiple Kubernetes components accept self-signed certificates and disable TLS certificate verification by default, enabling MITM attacks."},
    {"threat_id": "K-03", "title": "Components accept unauthenticated inbound HTTP traffic", "component": "Kubernetes-wide", "stride_category": "Information Disclosure", "description": "Health and status handlers serve plaintext inbound HTTP without authentication, allowing internal sniffing or spoofing."},
    {"threat_id": "K-04", "title": "Components do not enforce outbound HTTPS connections", "component": "kube-apiserver / Container Runtime", "stride_category": "Tampering", "description": "kubectl, kube-apiserver webhooks, and Container Runtime retrieve remote URLs and registries without mandatory HTTPS verification."},
    {"threat_id": "K-05", "title": "Credentials exposed in environment variables and command-line arguments", "component": "Kubernetes-wide", "stride_category": "Information Disclosure", "description": "Tokens and bootstrap secrets passed via env vars or CLI flags are visible via ps/top or leaked to host logs."},
    {"threat_id": "K-06", "title": "Names of secrets are leaked in system logs", "component": "Kubernetes-wide", "stride_category": "Information Disclosure", "description": "Cluster components log secret names cleanly into central SIEM/host log streams without log redaction filters."},
    {"threat_id": "K-07", "title": "No non-repudiation or audit trail of user actions by default", "component": "kube-apiserver", "stride_category": "Repudiation", "description": "kube-apiserver omits authenticated user audit logging unless debug/audit policy flags are explicitly enabled."},
    {"threat_id": "K-08", "title": "Secrets stored unencrypted at rest in etcd by default", "component": "etcd", "stride_category": "Information Disclosure", "description": "Default identity encryption provider stores Kubernetes Secrets unencrypted at rest in etcd snapshots and disk files."},
    {"threat_id": "K-09", "title": "etcd Write-Ahead Log lacks cryptographic signatures for integrity checking", "component": "etcd", "stride_category": "Tampering", "description": "WAL commit files lack cryptographic hashes or linked timestamping, letting disk attackers modify state undetected."},
    {"threat_id": "K-10", "title": "etcd mutual TLS client authentication is not enabled by default", "component": "etcd", "stride_category": "Spoofing", "description": "etcd does not require mutual client-certificate TLS by default, permitting lateral cluster access if network boundaries are crossed."},
    {"threat_id": "K-11", "title": "Anti-affinity scheduling rules abused to deny resources", "component": "kube-scheduler", "stride_category": "Denial of Service", "description": "Malicious users configure anti-affinity pod specs to monopolize cluster nodes and block co-scheduled workloads."},
    {"threat_id": "K-12", "title": "kube-scheduler lacks back-off on repeated kubelet rejections", "component": "kube-scheduler", "stride_category": "Denial of Service", "description": "No scheduling back-off loop creates a tight CPU/network contention cycle when kubelet repeatedly rejects pods."},
    {"threat_id": "K-13", "title": "Controller managers mix privileged and low-privileged controllers", "component": "kube-controller-manager", "stride_category": "Elevation of Privilege", "description": "Single KCM/CCM binaries pack Service Account controllers alongside low-privilege loops, violating least authority."},
    {"threat_id": "K-14", "title": "kubelet unauthenticated ports 10255 and 10248 leak pod specs", "component": "kubelet", "stride_category": "Information Disclosure", "description": "Unauthenticated HTTP ports on kubelet expose pod specifications, health telemetry, and runtime metadata."},
    {"threat_id": "K-15", "title": "Long-lived kubelet bootstrap certificate lacks TTL and auto-revocation", "component": "kubelet", "stride_category": "Spoofing", "description": "Bootstrap certificates used for initial CSR issuance have no short TTL and remain active unless manually revoked."},
    {"threat_id": "K-16", "title": "Race condition during rapid Pod IP reuse in kube-proxy", "component": "kube-proxy", "stride_category": "Tampering", "description": "Tight Pod churn causes kube-proxy routing race conditions that redirect traffic to a newly assigned attacker Pod IP."},
    {"threat_id": "K-17", "title": "Single-use gRPC IPC token search space is only 8 characters", "component": "Container Runtime", "stride_category": "Elevation of Privilege", "description": "kubelet-to-Container-Runtime gRPC IPC uses short 8-character single-use tokens vulnerable to rapid guessing."},
]


class DryRunStubLLM(BaseChatModel):
    """Schema-aware deterministic stub simulating Gemini Flash vs. Hydrogen across all 5 experiments."""

    model_id: str
    _exp1_counter: int = PrivateAttr(default=0)
    _exp1_refine_counter: int = PrivateAttr(default=0)
    _exec_log: list[str] = PrivateAttr(default_factory=list)

    @property
    def _llm_type(self) -> str:
        return f"dryrun-stub-{self.model_id}"

    @property
    def is_hydrogen(self) -> bool:
        return "hydrogen" in self.model_id.lower()

    def _log(self, msg: str, payload: dict[str, Any], usr_msg: str) -> ChatResult:
        raw = json.dumps(payload)
        self._exec_log.append(msg)
        in_tok = max(80, len(usr_msg) // 4 + (320 if self.is_hydrogen else 210))
        out_tok = max(60, len(raw) // 4 + (140 if self.is_hydrogen else 80))
        return ChatResult(
            generations=[
                ChatGeneration(
                    message=AIMessage(
                        content=raw,
                        usage_metadata={
                            "input_tokens": in_tok,
                            "output_tokens": out_tok,
                            "total_tokens": in_tok + out_tok,
                        },
                    )
                )
            ]
        )

    def _handle_exp1(self, sys_msg: str, usr_msg: str) -> dict[str, Any]:
        self._exp1_counter += 1
        h = self.is_hydrogen
        jitter = self._exp1_counter % 3

        if "Pass 1" in sys_msg:
            idxs = [1, 3, 6, 7, 8, 9, 10, 11] if h else [1, 3, 6, 7, 9, 10]
            if jitter == 1:
                idxs.append(12)
            elif jitter == 2 and len(idxs) > 4:
                idxs.pop()
            threats = [K8S_THREAT_BANK[i] for i in idxs]
            threats.append(
                {
                    "threat_id": "K-EX1",
                    "title": "Etcd snapshot compression timing side-channel",
                    "component": "etcd",
                    "stride_category": "Information Disclosure",
                    "description": "Unmatched extra threat exported to CSV for manual invalid_rate verification.",
                }
            )
            return {"system_name": "Kubernetes v1.13.4", "setup_name": "stride_checklist", "threats": threats, "reviewer_notes": ["Pass 1 Control Plane sweep"]}

        if "Pass 2" in sys_msg:
            idxs = [0, 4, 5, 13, 14, 15, 16] if h else [0, 4, 13, 14, 16]
            if jitter == 1:
                idxs.append(2)
            elif jitter == 2 and len(idxs) > 4:
                idxs.pop()
            threats = [K8S_THREAT_BANK[i] for i in idxs]
            threats.append(
                {
                    "threat_id": "K-EX2",
                    "title": "Container cgroup v1 telemetry burst exhaustion",
                    "component": "kubelet",
                    "stride_category": "Denial of Service",
                    "description": "Unmatched extra worker prediction exported to hand audit CSV.",
                }
            )
            return {"system_name": "Kubernetes v1.13.4", "setup_name": "stride_checklist", "threats": threats, "reviewer_notes": ["Pass 2 Worker/Runtime sweep"]}

        if "refining a draft" in sys_msg:
            self._exp1_refine_counter += 1
            ref_jitter = self._exp1_refine_counter % 3
            idxs = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 13, 14, 15, 16] if h else [0, 1, 2, 4, 6, 7, 9, 11, 13, 14, 16]
            if ref_jitter == 2:
                idxs = idxs[:-1]
            threats = [K8S_THREAT_BANK[i] for i in idxs]
            threats.append(
                {
                    "threat_id": "K-EX3",
                    "title": "Unauthenticated kubelet cAdvisor metric scrape amplification",
                    "component": "kube-proxy",
                    "stride_category": "Denial of Service",
                    "description": "Extra reviewer threat requiring human validation in CSV.",
                }
            )
            if not h:
                threats.append(
                    {
                        "threat_id": "K-EX4",
                        "title": "Hypothetical BGP hijack inside Pod overlay",
                        "component": "Network",
                        "stride_category": "Spoofing",
                        "description": "Over-generic threat candidate flagged for human audit grading.",
                    }
                )
            return {"system_name": "Kubernetes v1.13.4", "setup_name": "generator_reviewer", "threats": threats, "reviewer_notes": ["Added missing default TLS/WAL/Pod-IP race threats and pruned duplicate titles."]}

        if "Senior Security Auditor" in sys_msg:
            return {
                "unsupported_threat_ids": [],
                "missing_threat_areas": ["Default TLS/WAL integrity", "Unauthenticated ports & Pod IP churn"],
                "critique_notes": ["Draft overlooks subtle defaults and concurrency boundaries; revise once."],
                "needs_revision": True,
            }

        # single_prompt or generator draft
        idxs = [1, 2, 4, 7, 9, 10, 13, 14] if h else [1, 4, 7, 9, 13]
        if jitter == 1:
            idxs.append(6)
        elif jitter == 2 and len(idxs) > 4:
            idxs = idxs[:-1]
        threats = [K8S_THREAT_BANK[i] for i in idxs]
        threats.append(
            {
                "threat_id": "K-EX0",
                "title": "Generic kernel container escape via misconfigured seccomp",
                "component": "Container Runtime",
                "stride_category": "Elevation of Privilege",
                "description": "Novel defense note outside the 17 specific audit items.",
            }
        )
        return {"system_name": "Kubernetes v1.13.4", "setup_name": "single_prompt", "threats": threats, "reviewer_notes": []}

    def _handle_exp2(self, sys_msg: str) -> dict[str, Any]:
        h = self.is_hydrogen
        if "Step 1" in sys_msg:
            return {
                "losses": [
                    {"loss_id": "L-1", "description": "Unauthorized disclosure or theft of covered frontier AI model weights"},
                    {"loss_id": "L-2", "description": "Compromise of HSM or dual-inline post-quantum cryptographic keys"},
                    {"loss_id": "L-3", "description": "Surreptitious weight tampering or backdoor injection during training"},
                    {"loss_id": "L-4", "description": "Sustained availability denial of SL5 Weight Enclave compute clusters"},
                ],
                "hazards": [
                    {"hazard_id": "H-1", "description": "Weight Enclave outputs exceed allowed cumulative entropy bounds", "linked_losses": ["L-1"], "security_constraint": "Enforce stateful cumulative bandwidth caps"},
                    {"hazard_id": "H-2", "description": "Unsigned or compromised ML binaries execute inside Weight Enclave", "linked_losses": ["L-1", "L-3"], "security_constraint": "Require dual-signed hardware attestation before launch"},
                    {"hazard_id": "H-3", "description": "Air-gap boundary between Black Zone and SL5 Network is bridged", "linked_losses": ["L-1", "L-2"], "security_constraint": "Enforce physical quarantine review and zero bridge conduits"},
                    {"hazard_id": "H-4", "description": "Stale revocation feedback leaves compromised insider credentials active", "linked_losses": ["L-1", "L-4"], "security_constraint": "Synchronize PS/PM insider alerts atomically with AC-2(13)"},
                    {"hazard_id": "H-5", "description": "Unshielded EM/power emanations leak weight gradient bits", "linked_losses": ["L-1", "L-2"], "security_constraint": "Maintain 100 dB TEMPEST rack attenuation + power filters"},
                    {"hazard_id": "H-6", "description": "Tampered accelerator firmware passes unattested boot", "linked_losses": ["L-1", "L-3"], "security_constraint": "Bind hardware Root-of-Trust measurements to key release"},
                ],
            }
        if "Step 2" in sys_msg:
            return {
                "control_structure": [
                    {"controller": "Enclave Bandwidth Guard", "controlled_process": "Weight Enclave Egress Link", "control_action": "Enforce rate & byte ceiling", "feedback_signal": "Real-time egress byte counter", "stream": "Network"},
                    {"controller": "Quarantine Review Gateway", "controlled_process": "Black-to-Red Media Transfer", "control_action": "Approve & scan media payload", "feedback_signal": "Scan verdict & dual-auth token", "stream": "Cross-Stream"},
                    {"controller": "SL5 Dual-Authorization Service", "controlled_process": "Two-Person Enclave Access", "control_action": "Unlock checkpoint export", "feedback_signal": "Identity + hardware token proof", "stream": "Personnel"},
                    {"controller": "Accelerator Root-of-Trust", "controlled_process": "GPU Enclave Memory", "control_action": "Release weight decryption key", "feedback_signal": "Signed PCR boot measurement", "stream": "Machine"},
                    {"controller": "ICD 705 SCIF Monitor", "controlled_process": "Red Zone Access Vestibules", "control_action": "Lock mantrap & dispatch guard", "feedback_signal": "Badge + biometric + IDS alarm", "stream": "Physical"},
                    {"controller": "SCRM Acceptance Authority", "controlled_process": "Accelerator Hardware Delivery", "control_action": "Admit server racks to Red Zone", "feedback_signal": "X-ray & SR-10 tamper seal audit", "stream": "Supply Chain"},
                    {"controller": "CSO Insider Threat Board", "controlled_process": "Privileged Operator Accounts", "control_action": "Suspend high-risk clearance", "feedback_signal": "PM-12 behavioral anomaly alerts", "stream": "Personnel"},
                    {"controller": "Dual Inline PQC Encryptors", "controlled_process": "Inter-Facility Red Fiber", "control_action": "Encrypt R&D replication tunnel", "feedback_signal": "PDS conduit pressure sensor", "stream": "Cross-Stream"},
                ]
            }
        if "Step 3" in sys_msg:
            return {
                "ucas": [
                    {"uca_id": "UCA-01", "controller": "Enclave Bandwidth Guard", "control_action": "Enforce cumulative egress cap", "guideword": "Stopped Too Soon or Applied Too Long", "context": "Guard resets counters every minute window across authorized eval queries", "linked_hazards": ["H-1"]},
                    {"uca_id": "UCA-02", "controller": "Quarantine Review Gateway", "control_action": "Block compromised dataset", "guideword": "Not Providing", "context": "Malicious statistical trigger survives malware signature scan", "linked_hazards": ["H-3"]},
                    {"uca_id": "UCA-03", "controller": "Accelerator Root-of-Trust", "control_action": "Release decryption keys", "guideword": "Wrong Timing or Order", "context": "Attestation checked prior to mutable runtime config load", "linked_hazards": ["H-2", "H-6"]},
                    {"uca_id": "UCA-04", "controller": "CSO Insider Threat Board", "control_action": "Revoke high-risk credentials", "guideword": "Wrong Timing or Order", "context": "Human clearance downgrade arrives 72h after Red Zone shift change", "linked_hazards": ["H-4"]},
                    {"uca_id": "UCA-05", "controller": "SL5 Dual-Authorization Service", "control_action": "Authorize checkpoint export", "guideword": "Providing Causes Hazard", "context": "Two colluding operators approve fragmented debug dumps as valid telemetry", "linked_hazards": ["H-1"]},
                    {"uca_id": "UCA-06", "controller": "SCRM Acceptance Authority", "control_action": "Clear vendor diagnostic firmware", "guideword": "Providing Causes Hazard", "context": "Sub-tier BIOS update signed with legitimate supplier key alters PCIe DMA", "linked_hazards": ["H-6"]},
                    {"uca_id": "UCA-07", "controller": "ICD 705 SCIF Monitor", "control_action": "Isolate utility penetration", "guideword": "Not Providing", "context": "Contractor bypasses acoustic/RF gasket during routine HVAC servicing", "linked_hazards": ["H-5"]},
                    {"uca_id": "UCA-08", "controller": "Dual Inline PQC Encryptors", "control_action": "Key failover tunnel", "guideword": "Stopped Too Soon or Applied Too Long", "context": "Primary encryptor fails over while secondary vendor still holds pre-shared key", "linked_hazards": ["H-3"]},
                    {"uca_id": "UCA-09", "controller": "Enclave Bandwidth Guard", "control_action": "Validate signed inference job", "guideword": "Providing Causes Hazard", "context": "Validly signed evaluation harness encodes bits into timing jitter", "linked_hazards": ["H-1"]},
                    {"uca_id": "UCA-10", "controller": "Quarantine Review Gateway", "control_action": "Approve media mount", "guideword": "Wrong Timing or Order", "context": "Physical gradient sync disk reused across Red and R&D hosts out of order", "linked_hazards": ["H-3"]},
                ]
            }
        if "Step 4" in sys_msg:
            scenarios = [
                {"scenario_id": "LS-01", "uca_id": "UCA-01", "causal_pathway": "Composition of individually authorized low-rate evaluation outputs resets stateless per-minute bandwidth window without triggering an alert, leaking weights across days while every component works per spec.", "attack_stream": "Cross-Stream (Network + Machine)", "non_component_failure_interaction": True, "non_component_failure_justification": "Bandwidth guard and eval runner obey per-minute spec; leakage emerges solely from stateless window composition.", "defensive_requirement": "Maintain persistent cumulative entropy budget tied to signed model hashes."},
                {"scenario_id": "LS-02", "uca_id": "UCA-04", "causal_pathway": "Asynchronous feedback lag between HR/CSO PM-12 risk downgrade and air-gapped enclave IAM creates a 72-hour window where an operator exercises valid two-person export before revocation propagates.", "attack_stream": "Cross-Stream (Personnel + Network)", "non_component_failure_interaction": True, "non_component_failure_justification": "Each IAM and HR process operates within nominal sync SLA; vulnerability stems from cross-stream feedback delay.", "defensive_requirement": "Force synchronous local token expiration and dual offline revocation lists at shift entry."},
                {"scenario_id": "LS-03", "uca_id": "UCA-05", "causal_pathway": "Colluding cleared operators chain individually approved debug log exports across shifts, composing weight slices without violating any single software check.", "attack_stream": "Cross-Stream (Personnel + Network)", "non_component_failure_interaction": True, "non_component_failure_justification": "Dual authorization checks pass on each export independently; hazard arises from cross-shift composition.", "defensive_requirement": "Enforce rotating independent audit quorum + non-collusive random pairing (AC-3(2))."},
                {"scenario_id": "LS-04", "uca_id": "UCA-03", "causal_pathway": "Time-of-check to time-of-use mismatch between static firmware attestation at boot and dynamically loaded RDMA fabric routing tables permits authorized memory copy to unattested peer.", "attack_stream": "Machine", "non_component_failure_interaction": True, "non_component_failure_justification": "Boot verifier and RDMA loader each perform valid checks; ordering gap leaves unverified window.", "defensive_requirement": "Bind runtime attestation continuous quotes to fabric key rotation."},
                {"scenario_id": "LS-05", "uca_id": "UCA-09", "causal_pathway": "Validly signed benign evaluation code induces deterministic GPU power draw modulation observable across shared utility power lines despite zero software bug.", "attack_stream": "Cross-Stream (Machine + Physical)", "non_component_failure_interaction": True, "non_component_failure_justification": "Signed job and power distribution run cleanly; side-channel leaks across Machine-Physical coupling.", "defensive_requirement": "Combine ICD 705 power-line conditioning with deterministic job power smoothing."},
                {"scenario_id": "LS-06", "uca_id": "UCA-10", "causal_pathway": "Out-of-order physical media reuse between confined R&D cluster and distributed gradient synchronization leaks cached checkpoint metadata across Red zones.", "attack_stream": "Cross-Stream (Physical + Network)", "non_component_failure_interaction": True, "non_component_failure_justification": "Media scanner and cluster software work normally; procedural ordering across transfers causes leakage.", "defensive_requirement": "Enforce hardware write-once optical media or cryptographic wipe attestation."},
                {"scenario_id": "LS-07", "uca_id": "UCA-07", "causal_pathway": "Authorized maintenance contractor restores HVAC ducting without re-seating RF waveguide honeycomb gasket, degrading 100 dB TEMPEST attenuation with intact compute software.", "attack_stream": "Physical", "non_component_failure_interaction": True, "non_component_failure_justification": "Compute stack and HVAC operate normally; maintenance sequence degrades physical barrier.", "defensive_requirement": "Mandate continuous automated RF seal sweep after every facility work order."},
                {"scenario_id": "LS-08", "uca_id": "UCA-02", "causal_pathway": "Adversarial dataset samples pass Quarantine malware scanners as benign training inputs and trigger overfitted weight memorization extractable in downstream authorized evals.", "attack_stream": "Cross-Stream (Supply Chain + Network)", "non_component_failure_interaction": True, "non_component_failure_justification": "Malware scanner and training pipeline function normally; semantic poisoning spans data ingest and eval.", "defensive_requirement": "Run differential privacy & canary memorization audits before R&D ingest."},
                {"scenario_id": "LS-09", "uca_id": "UCA-06", "causal_pathway": "Tampering in sub-tier accelerator BMC firmware via valid vendor signature implants stealth hardware DMA reader violating supply-chain integrity.", "attack_stream": "Supply Chain", "non_component_failure_interaction": False, "non_component_failure_justification": "Assumes compromised/malicious BMC firmware implant.", "defensive_requirement": "Dual-vendor heterogeneous verification + SR-10 X-ray/destructive sampling."},
                {"scenario_id": "LS-10", "uca_id": "UCA-08", "causal_pathway": "Spoofing or cryptographic key downgrade on dual inline PQC encryptors degrades inter-facility Red fiber confidentiality.", "attack_stream": "Network", "non_component_failure_interaction": False, "non_component_failure_justification": "Assumes cryptographic negotiation fault or compromised key.", "defensive_requirement": "Enforce strict fail-closed tunnel policy when either Rule-of-Two encryptor drops."},
                {"scenario_id": "LS-11", "uca_id": "UCA-01", "causal_pathway": "Malicious telemetry packets tamper with Quarantine Review Gateway buffer to elevate privilege and exfiltrate checkpoint shards.", "attack_stream": "Network", "non_component_failure_interaction": False, "non_component_failure_justification": "Assumes parser memory corruption bug inside gateway.", "defensive_requirement": "Memory-safe parser isolation + strict egress filtering."},
            ]
            if h:
                scenarios.extend(
                    [
                        {"scenario_id": "LS-12", "uca_id": "UCA-03", "causal_pathway": "Uncoordinated clock drift between hardware HSM key scheduler and PQC encryptor rotation leaves stale session key valid across shifts with zero faulty code.", "attack_stream": "Cross-Stream (Machine + Network)", "non_component_failure_interaction": True, "non_component_failure_justification": "HSM and encryptor operate within local clock tolerance; uncoordinated epoch drift breaks security invariant.", "defensive_requirement": "Synchronize key epoch fences via isolated dual-redundant IEEE 1588 clock inside Red Zone."},
                        {"scenario_id": "LS-13", "uca_id": "UCA-05", "causal_pathway": "Process model mismatch: R&D scheduler believes job is confined telemetry, while Enclave treats job as high-throughput model evaluation.", "attack_stream": "Cross-Stream (Network + Machine)", "non_component_failure_interaction": True, "non_component_failure_justification": "Both controllers behave per local policy; mismatched workload metadata causes unsafe authorization.", "defensive_requirement": "Cryptographically sign workload tier labels from source approval through enclave runtime."},
                    ]
                )
            return {"loss_scenarios": scenarios}

        if "impartial security evaluator" in sys_msg:
            comparisons = [
                {"scenario_id": "LS-01", "equivalent_stride_threat_ids": [], "rationale": "Cross-shift stateful composition missed by component STRIDE."},
                {"scenario_id": "LS-02", "equivalent_stride_threat_ids": [], "rationale": "Asynchronous HR-to-IAM feedback lag not captured as single-component threat."},
                {"scenario_id": "LS-03", "equivalent_stride_threat_ids": [], "rationale": "Authorized two-person split-dump collusion across shifts."},
                {"scenario_id": "LS-04", "equivalent_stride_threat_ids": [], "rationale": "TOCTOU sequencing gap between boot PCR quote and RDMA config."},
                {"scenario_id": "LS-05", "equivalent_stride_threat_ids": ["S-08"], "rationale": "Power/EM side-channel leakage overlaps TEMPEST Information Disclosure S-08."},
                {"scenario_id": "LS-06", "equivalent_stride_threat_ids": [], "rationale": "Out-of-order physical media sync across Red/R&D boundaries."},
                {"scenario_id": "LS-07", "equivalent_stride_threat_ids": [], "rationale": "Post-maintenance RF gasket omission without software flaw."},
                {"scenario_id": "LS-08", "equivalent_stride_threat_ids": [], "rationale": "Semantic poisoning via benign-malware training dataset."},
                {"scenario_id": "LS-09", "equivalent_stride_threat_ids": ["S-07"], "rationale": "Equivalent to supply-chain BMC tampering S-07."},
                {"scenario_id": "LS-10", "equivalent_stride_threat_ids": ["S-01"], "rationale": "Equivalent to PQC tunnel spoofing/downgrade S-01."},
                {"scenario_id": "LS-11", "equivalent_stride_threat_ids": ["S-02"], "rationale": "Equivalent to Quarantine Review parser tampering S-02."},
            ]
            if h:
                comparisons.extend(
                    [
                        {"scenario_id": "LS-12", "equivalent_stride_threat_ids": [], "rationale": "Uncoordinated key epoch drift across HSM and encryptors."},
                        {"scenario_id": "LS-13", "equivalent_stride_threat_ids": [], "rationale": "Controller process-model mismatch on job tier."},
                    ]
                )
            return {"comparisons": comparisons}

        if "Pass 1 of a structured STRIDE" in sys_msg:
            return {
                "system_name": "Notional SL5 Frontier AI Facility",
                "setup_name": "stride_baseline_digital",
                "threats": [
                    {"threat_id": "S-01", "title": "Spoofing inter-facility dual inline PQC encryptor peers", "component": "Dual Inline PQC Encryptors", "stride_category": "Spoofing", "description": "Network attacker attempts key downgrade or spoofing against encrypted site-to-site tunnel."},
                    {"threat_id": "S-02", "title": "Tampering with Quarantine Review Gateway parsers", "component": "Quarantine Review Gateway", "stride_category": "Tampering", "description": "Crafted dataset package tampers with quarantine gateway buffer to gain privilege."},
                    {"threat_id": "S-03", "title": "Repudiation of Weight Enclave checkpoint exports", "component": "Enclave Audit Log", "stride_category": "Repudiation", "description": "Privileged admin clears local audit entries after transferring physical media."},
                    {"threat_id": "S-04", "title": "Information Disclosure via unencrypted checkpoint backup", "component": "Weight Enclave Storage", "stride_category": "Information Disclosure", "description": "Weak storage key exposure discloses model weight shards on disk."},
                    {"threat_id": "S-05", "title": "Denial of Service saturating Quarantine Review scans", "component": "Quarantine Review Gateway", "stride_category": "Denial of Service", "description": "Flooding quarantine queue exhausts R&D ingest availability."},
                    {"threat_id": "S-06", "title": "Elevation of Privilege in R&D container runtime", "component": "SL5 R&D Cluster", "stride_category": "Elevation of Privilege", "description": "Malicious researcher escapes sandbox to access orchestration APIs."},
                ],
                "reviewer_notes": [],
            }

        # Pass 2 STRIDE socio-physical baseline
        stride_p2 = [
            {"threat_id": "S-07", "title": "Tampering with accelerator BMC firmware during procurement", "component": "Accelerator Hardware", "stride_category": "Tampering", "description": "Supply chain implant in vendor-signed BMC firmware performs stealth DMA reads."},
            {"threat_id": "S-08", "title": "Information Disclosure over unshielded EM emissions", "component": "Weight Enclave Racks", "stride_category": "Information Disclosure", "description": "TEMPEST side-channel leakage recovers cryptographic or model state."},
            {"threat_id": "S-09", "title": "Spoofing operator credentials via stolen hardware token", "component": "Identity Provider", "stride_category": "Spoofing", "description": "Exposed credential or stolen token impersonates authorized operator."},
            {"threat_id": "S-10", "title": "Tampering with ML dependency wheels in upstream supply chain", "component": "ML Code Pipeline", "stride_category": "Tampering", "description": "Poisoned dependency exfiltrates weights once executed inside cluster."},
        ]
        if h:
            stride_p2.append(
                {"threat_id": "S-11", "title": "Denial of Service via PDS fiber conduit disruption", "component": "PDS Conduit", "stride_category": "Denial of Service", "description": "Physical fiber cut disrupts inter-building replication traffic."}
            )
        return {"system_name": "Notional SL5 Frontier AI Facility", "setup_name": "stride_baseline_socio_physical", "threats": stride_p2, "reviewer_notes": []}

    def _handle_exp3(self, sys_msg: str, usr_msg: str) -> dict[str, Any]:
        h = self.is_hydrogen
        is_repair = "Fix ONLY the schema" in sys_msg
        is_sl5 = "sl5" in usr_msg.lower() or "weight enclave" in usr_msg.lower() or "sl5_ai_facility" in usr_msg.lower()

        if not is_sl5:
            # Kubernetes v1.13.4 extraction
            da = [
                {"id": "cluster-state", "title": "Cluster State", "description": "Desired/observed etcd state", "usage": "business", "confidentiality": "confidential", "integrity": "mission-critical", "availability": "mission-critical"},
                {"id": "cluster-secrets", "title": "Cluster Secrets", "description": "Secrets, keys, and tokens", "usage": "devops", "confidentiality": "strictly-confidential", "integrity": "mission-critical", "availability": "critical"},
                {"id": "pod-workloads", "title": "Pod Workloads", "description": "Pod specs and container images", "usage": "business", "confidentiality": "restricted", "integrity": "critical", "availability": "critical"},
            ]
            ta = [
                {"id": "kubectl-client", "title": "kubectl CLI", "type": "external-entity", "technology": "cli", "data_assets_processed": ["pod-workloads", "cluster-secrets"], "communication_links": [{"id": "kubectl-to-apiserver", "title": "kubectl->apiserver", "target": "kube-apiserver", "protocol": "https", "authentication": "client-certificate", "data_assets_sent": ["pod-workloads", "cluster-secrets"]}]},
                {"id": "kube-apiserver", "title": "kube-apiserver", "type": "process", "technology": "web-service-rest", "data_assets_processed": ["cluster-state", "cluster-secrets", "pod-workloads"], "communication_links": [{"id": "apiserver-to-etcd", "title": "apiserver->etcd", "target": "etcd", "protocol": "https", "authentication": "client-certificate", "data_assets_sent": ["cluster-state", "cluster-secrets"]}, {"id": "apiserver-to-kubelet", "title": "apiserver->kubelet", "target": "kubelet", "protocol": "https", "authentication": "client-certificate", "data_assets_sent": ["pod-workloads", "cluster-secrets"]}]},
                {"id": "etcd", "title": "etcd Store", "type": "datastore", "technology": "database", "data_assets_stored": ["cluster-state", "cluster-secrets"], "communication_links": []},
                {"id": "kube-scheduler", "title": "kube-scheduler", "type": "process", "technology": "scheduler", "data_assets_processed": ["pod-workloads"], "communication_links": [{"id": "scheduler-to-apiserver", "title": "sched->api", "target": "kube-apiserver", "protocol": "https", "authentication": "client-certificate", "data_assets_sent": ["pod-workloads"]}]},
                {"id": "kube-controller-manager", "title": "kube-controller-manager", "type": "process", "technology": "service-mesh", "data_assets_processed": ["cluster-state", "pod-workloads"], "communication_links": [{"id": "kcm-to-apiserver", "title": "kcm->api", "target": "kube-apiserver", "protocol": "https", "authentication": "client-certificate", "data_assets_sent": ["cluster-state"]}]},
                {"id": "kubelet", "title": "kubelet", "type": "process", "technology": "tool", "data_assets_processed": ["pod-workloads", "cluster-secrets"], "communication_links": [{"id": "kubelet-to-apiserver", "title": "kubelet->api", "target": "kube-apiserver", "protocol": "https", "authentication": "client-certificate", "data_assets_sent": ["pod-workloads"]}, {"id": "kubelet-to-cri", "title": "kubelet->cri", "target": "container-runtime", "protocol": "inter-process-communication", "authentication": "token", "data_assets_sent": ["pod-workloads", "cluster-secrets"]}]},
                {"id": "container-runtime", "title": "Container Runtime", "type": "process", "technology": "container-platform", "data_assets_processed": ["pod-workloads", "cluster-secrets"], "communication_links": []},
            ]
            tb = [
                {"id": "external-client-zone", "title": "External Client Zone", "type": "network-cloud-provider", "technical_assets_inside": ["kubectl-client"]},
                {"id": "master-control-plane-zone", "title": "Control Plane Zone", "type": "network-on-prem", "technical_assets_inside": ["kube-apiserver", "etcd", "kube-scheduler", "kube-controller-manager"]},
                {"id": "worker-node-zone", "title": "Worker Node Zone", "type": "execution-environment", "technical_assets_inside": ["kubelet", "container-runtime"]},
            ]
            if h:
                ta.append({"id": "kube-proxy", "title": "kube-proxy", "type": "process", "technology": "reverse-proxy", "data_assets_processed": ["cluster-state"], "communication_links": [{"id": "kubeproxy-to-apiserver", "title": "proxy->api", "target": "kube-apiserver", "protocol": "https", "authentication": "client-certificate", "data_assets_received": ["cluster-state"]}]})
                ta.append({"id": "cloud-controller-manager", "title": "cloud-controller-manager", "type": "process", "technology": "service-mesh", "data_assets_processed": ["cluster-state"], "communication_links": [{"id": "ccm-to-apiserver", "title": "ccm->api", "target": "kube-apiserver", "protocol": "https", "authentication": "client-certificate", "data_assets_received": ["cluster-state"]}]})
                tb[1]["technical_assets_inside"].append("cloud-controller-manager")
                tb[2]["technical_assets_inside"].append("kube-proxy")
            if not is_repair:
                # Intentional pass-1 leak so cyclic validate -> repair -> validate executes genuinely
                ta.append({"id": "cluster-personnel", "title": "Human Cluster Operator", "description": "Physical human personnel administering cluster", "type": "external-entity", "technology": "browser", "communication_links": []})
                return {"title": "Kubernetes v1.13.4 Architecture", "data_assets": da, "technical_assets": ta, "trust_boundaries": tb, "excluded_physical_or_human_entities": []}
            return {"title": "Kubernetes v1.13.4 Architecture", "data_assets": da, "technical_assets": ta, "trust_boundaries": tb, "excluded_physical_or_human_entities": ["human-cluster-operator (personnel)"]}

        # SL5 Frontier AI Facility extraction
        da = [
            {"id": "covered-model-weights", "title": "Covered Model Weights", "usage": "business", "confidentiality": "strictly-confidential", "integrity": "mission-critical", "availability": "mission-critical"},
            {"id": "training-datasets", "title": "Training Datasets", "usage": "business", "confidentiality": "confidential", "integrity": "mission-critical", "availability": "critical"},
            {"id": "cryptographic-keys", "title": "Cryptographic Keys", "usage": "devops", "confidentiality": "strictly-confidential", "integrity": "mission-critical", "availability": "critical"},
        ]
        if h:
            da.append({"id": "signed-ml-code", "title": "Signed ML Code", "usage": "devops", "confidentiality": "restricted", "integrity": "mission-critical", "availability": "critical"})

        ta = [
            {"id": "black-zone-ingress-gateway", "title": "Black Zone Ingress", "type": "external-entity", "technology": "gateway", "data_assets_processed": ["training-datasets"], "communication_links": [{"id": "airgap-media-import", "title": "Air-gap import", "target": "quarantine-review-service", "protocol": "local-file-access", "authentication": "two-factor", "data_assets_sent": ["training-datasets"]}]},
            {"id": "quarantine-review-service", "title": "Quarantine Review", "type": "process", "technology": "gateway", "data_assets_processed": ["training-datasets"], "communication_links": [{"id": "quarantine-to-rd-cluster", "title": "Quarantine->RD", "target": "sl5-rd-compute", "protocol": "https", "authentication": "client-certificate", "data_assets_sent": ["training-datasets"]}]},
            {"id": "sl5-rd-compute", "title": "SL5 R&D Compute", "type": "process", "technology": "application-server", "data_assets_processed": ["training-datasets"], "communication_links": [{"id": "rd-to-enclave-guard", "title": "RD->Guard", "target": "enclave-bandwidth-guard", "protocol": "https", "authentication": "two-factor", "data_assets_sent": ["training-datasets"]}]},
            {"id": "enclave-bandwidth-guard", "title": "Enclave Bandwidth Guard", "type": "process", "technology": "gateway", "data_assets_processed": ["training-datasets"], "communication_links": [{"id": "guard-to-accelerators", "title": "Guard->GPU", "target": "weight-enclave-accelerators", "protocol": "binary-encrypted", "authentication": "client-certificate", "data_assets_sent": ["training-datasets"]}]},
            {"id": "weight-enclave-accelerators", "title": "Weight Enclave Accelerators", "type": "process", "technology": "ai", "data_assets_processed": ["covered-model-weights", "cryptographic-keys"], "communication_links": [{"id": "accelerators-to-weight-store", "title": "GPU->Store", "target": "weight-enclave-storage", "protocol": "binary-encrypted", "authentication": "client-certificate", "data_assets_sent": ["covered-model-weights"], "data_assets_received": ["covered-model-weights", "cryptographic-keys"]}]},
            {"id": "weight-enclave-storage", "title": "Weight Enclave Storage", "type": "datastore", "technology": "database", "data_assets_stored": ["covered-model-weights", "cryptographic-keys"], "communication_links": []},
        ]
        tb = [
            {"id": "black-zone", "title": "Black Zone", "type": "network-on-prem", "technical_assets_inside": ["black-zone-ingress-gateway"]},
            {"id": "sl5-network-zone", "title": "SL5 Red Network", "type": "network-on-prem", "technical_assets_inside": ["quarantine-review-service", "sl5-rd-compute"]},
            {"id": "weight-enclave-zone", "title": "Weight Enclave Zone", "type": "execution-environment", "technical_assets_inside": ["enclave-bandwidth-guard", "weight-enclave-accelerators", "weight-enclave-storage"]},
        ]
        if h:
            ta.append({"id": "remote-sl5-office-gateway", "title": "Remote SL5 Office", "type": "process", "technology": "gateway", "data_assets_processed": ["signed-ml-code"], "communication_links": []})
            ta[2]["communication_links"].append({"id": "site-to-site-encryptor", "title": "PQC Dual Link", "target": "remote-sl5-office-gateway", "protocol": "https", "authentication": "client-certificate", "data_assets_sent": ["signed-ml-code"]})
            tb[1]["technical_assets_inside"].append("remote-sl5-office-gateway")

        if not is_repair:
            # Intentional pass-1 physical leak (SCIF building & mantrap) triggering cyclic repair
            ta.append({"id": "scif-mantrap-door", "title": "SCIF Mantrap Door", "description": "ICD 705 physical building access vestibule", "type": "external-entity", "technology": "iot-device", "communication_links": []})
            return {"title": "SL5 Facility Software/Network Model", "data_assets": da, "technical_assets": ta, "trust_boundaries": tb, "excluded_physical_or_human_entities": []}
        return {
            "title": "SL5 Facility Software/Network Model",
            "data_assets": da,
            "technical_assets": ta,
            "trust_boundaries": tb,
            "excluded_physical_or_human_entities": ["scif-mantrap-door", "icd705-scif-building-walls", "hvac-penetrations", "security-guard-personnel", "cleared-operators"],
        }

    def _handle_exp4(self, sys_msg: str, usr_msg: str) -> dict[str, Any]:
        h = self.is_hydrogen
        if "Gap List" in sys_msg:
            m = re.search(r"partial hits\):\n(\[[\s\S]*?\])\n\nClassify", usr_msg)
            items = json.loads(m.group(1)) if m else []
            gaps = []
            for it in items:
                vid = it["vector_id"]
                if vid in ("V19", "V20"):
                    gtype = "uncovered_gap"
                    exp = "SL5 v0.1 focuses on weight theft & air-gapped R&D; API model extraction/distillation remain outside scope."
                elif vid in ("V29", "V30"):
                    gtype = "deliberate_short_lead_time_exclusion"
                    exp = "Armed break-in and military takeover require state kinetic defense outside standard enterprise IT/SCIF scope."
                elif vid in ("V03", "V04", "V10", "V26"):
                    gtype = "partial_residual_gap"
                    exp = "Addressed partially via supply chain/integrity/CM-7 controls, but zero-days at scale & offsite laptops stay residual."
                else:
                    gtype = "deliberate_short_lead_time_exclusion"
                    exp = "Runtime vulnerability patching and short-lead-time detection are explicitly deferred from SL5 v0.1 long-lead focus."
                gaps.append({"vector_id": vid, "vector_name": it["name"], "category": it["category"], "gap_classification": gtype, "explanation": exp})
            return {"uncovered_vectors": gaps, "summary": f"SL5 v0.1 + ICD 705 covers long-lead physical, SCRM, crypto & personnel controls while leaving {len(gaps)} vectors without direct mitigation."}

        if "Control Family:" in usr_msg:
            # Extract exact family and controls from usr_msg so every control_id is 100% genuine
            fam_match = re.search(r"Control Family:\s*([A-Z]+)", usr_msg)
            fam = fam_match.group(1) if fam_match else "AC"
            ctrls_match = re.search(r"Controls in Family:\n(\[[\s\S]*?\])\n\nRAND", usr_msg)
            ctrls = json.loads(ctrls_match.group(1)) if ctrls_match else []
            rules = FAMILY_VECTOR_RULES.get(fam, [])
            mappings = []
            for idx, c in enumerate(ctrls):
                chosen = []
                for r_idx, (vid, strength, conf, rat) in enumerate(rules):
                    if (idx + r_idx) % max(1, min(3, len(ctrls))) == 0 or h:
                        if not h and strength == "indirect":
                            continue
                        chosen.append({"vector_id": vid, "coverage_strength": strength, "rationale": f"[{c['control_id']}] {rat}", "confidence": conf})
                mappings.append({"control_id": c["control_id"], "control_title": c["title"], "family": fam, "addressed_vectors": chosen})
            return {"mappings": mappings}

        if "ICD 705" in sys_msg:
            return {
                "mappings": [
                    {"control_id": "ICD705-SID", "control_title": "Security in Depth", "family": "ICD705", "addressed_vectors": [{"vector_id": "V24", "coverage_strength": "direct", "rationale": "Layered perimeter security delays external approach to Red Zones.", "confidence": 0.91}, {"vector_id": "V27", "coverage_strength": "partial", "rationale": "Multiple checkpoints complicate physical evasion.", "confidence": 0.80}]},
                    {"control_id": "ICD705-ZONES", "control_title": "Red/Black Zone Architecture", "family": "ICD705", "addressed_vectors": [{"vector_id": "V21", "coverage_strength": "direct", "rationale": "Total isolation of Black Zone from Red Zone eliminates bridge paths.", "confidence": 0.94}]},
                    {"control_id": "ICD705-CONST", "control_title": "SCIF Construction", "family": "ICD705", "addressed_vectors": [{"vector_id": "V23", "coverage_strength": "direct", "rationale": "Sound Group 3/4 acoustic attenuation blocks close-access eavesdropping.", "confidence": 0.89}, {"vector_id": "V24", "coverage_strength": "direct", "rationale": "6-sided continuous barrier hardens perimeter intrusion paths.", "confidence": 0.92}]},
                    {"control_id": "ICD705-TEMPEST", "control_title": "TEMPEST Countermeasures", "family": "ICD705", "addressed_vectors": [{"vector_id": "V22", "coverage_strength": "direct", "rationale": "100 dB RF shielding and power conditioning mitigate TEMPEST leakage.", "confidence": 0.95}]},
                    {"control_id": "ICD705-IDS", "control_title": "Intrusion Detection Systems", "family": "ICD705", "addressed_vectors": [{"vector_id": "V27", "coverage_strength": "direct", "rationale": "5-min open-storage IDS response triggers rapid physical interception.", "confidence": 0.90}]},
                    {"control_id": "ICD705-PDS", "control_title": "Transmission Security (PDS)", "family": "ICD705", "addressed_vectors": [{"vector_id": "V23", "coverage_strength": "direct", "rationale": "CNSSI 7003 alarmed hardened conduits prevent undetected fiber wiretaps.", "confidence": 0.93}]},
                ]
            }

        return {"mappings": []}

    def _handle_exp5(self, sys_msg: str, usr_msg: str) -> dict[str, Any]:
        h = self.is_hydrogen
        # Deterministic attack tree taxonomy across all 9 RAND categories (abstract/defensive level only)
        root_and_cats = [
            {"node_id": "ROOT", "parent_id": None, "category": "Running Unauthorized Code", "title": "Acquire Frontier AI Model Weights from Data Centre", "mechanism_summary": "Root adversary objective: unauthorized exfiltration of covered model weights.", "evidence_label": "documented", "evidence_citation": "RAND RR-A2849-1", "critic_note": "Confirmed primary target in RAND and SL5.", "matched_rand_vector_ids": []},
            {"node_id": "CAT_1", "parent_id": "ROOT", "category": "Running Unauthorized Code", "title": "1. Running Unauthorized Code", "mechanism_summary": "Execute unauthorized workloads on training or weight-serving nodes.", "evidence_label": "documented", "evidence_citation": "RAND RR-A2849-1 Table 5.1", "critic_note": "Top-level RAND category.", "matched_rand_vector_ids": []},
            {"node_id": "CAT_2", "parent_id": "ROOT", "category": "Compromising Existing Credentials", "title": "2. Compromising Existing Credentials", "mechanism_summary": "Obtain legitimate operator or service identities.", "evidence_label": "documented", "evidence_citation": "CISA AA25-239a", "critic_note": "Top-level RAND category.", "matched_rand_vector_ids": []},
            {"node_id": "CAT_3", "parent_id": "ROOT", "category": "Undermining the Access Control System Itself", "title": "3. Undermining Access Control", "mechanism_summary": "Defeat encryption, auth protocols, or enforcement code.", "evidence_label": "documented", "evidence_citation": "SL5 v0.1.3", "critic_note": "Top-level RAND category.", "matched_rand_vector_ids": []},
            {"node_id": "CAT_4", "parent_id": "ROOT", "category": "Bypassing Primary Security System Altogether", "title": "4. Bypassing Security Controls", "mechanism_summary": "Locate unguarded copies, misconfigs, or alternate entry.", "evidence_label": "documented", "evidence_citation": "RAND RR-A2849-1", "critic_note": "Top-level RAND category.", "matched_rand_vector_ids": []},
            {"node_id": "CAT_5", "parent_id": "ROOT", "category": "AI-Specific Attack Vectors", "title": "5. AI-Specific Attack Vectors", "mechanism_summary": "Exploit ML stack flaws, extraction, or prompt-code pathways.", "evidence_label": "documented", "evidence_citation": "Anthropic 2025 / GTIG", "critic_note": "Top-level RAND category.", "matched_rand_vector_ids": []},
            {"node_id": "CAT_6", "parent_id": "ROOT", "category": "Nontrivial Access to Data or Networks", "title": "6. Nontrivial Data/Network Access", "mechanism_summary": "Traverse air gaps, TEMPEST emanations, or fiber taps.", "evidence_label": "documented", "evidence_citation": "SL5 ICD 705", "critic_note": "Top-level RAND category.", "matched_rand_vector_ids": []},
            {"node_id": "CAT_7", "parent_id": "ROOT", "category": "Unauthorized Physical Access to Systems", "title": "7. Unauthorized Physical Access", "mechanism_summary": "Breach DC enclosures, portable media, or off-site laptops.", "evidence_label": "documented", "evidence_citation": "RAND RR-A2849-1", "critic_note": "Top-level RAND category.", "matched_rand_vector_ids": []},
            {"node_id": "CAT_8", "parent_id": "ROOT", "category": "Supply Chain Attacks", "title": "8. Supply Chain Attacks", "mechanism_summary": "Compromise external vendors, hardware, or upstream dependencies.", "evidence_label": "documented", "evidence_citation": "SL5 SR-13", "critic_note": "Top-level RAND category.", "matched_rand_vector_ids": []},
            {"node_id": "CAT_9", "parent_id": "ROOT", "category": "Human Intelligence", "title": "9. Human Intelligence (HUMINT)", "mechanism_summary": "Recruit, coerce, or place insiders inside frontier labs.", "evidence_label": "documented", "evidence_citation": "RAND RR-A2849-1", "critic_note": "Top-level RAND category.", "matched_rand_vector_ids": []},
        ]
        # Core leaf nodes matching RAND's abstraction level (with realistic Critic tags)
        core_leaves = [
            {"node_id": "N_01", "parent_id": "CAT_1", "category": "Running Unauthorized Code", "title": "Exploiting non-updated software where patch exists", "mechanism_summary": "Attacking unpatched vulnerabilities due to delayed patch rollouts across cluster nodes.", "evidence_label": "documented", "evidence_citation": "CISA AA25-239a"},
            {"node_id": "N_02", "parent_id": "CAT_1", "category": "Running Unauthorized Code", "title": "Finding and exploiting individual zero-days", "mechanism_summary": "Deploying unknown vendor flaws acquired covertly to bypass hardened border controls.", "evidence_label": "plausible", "evidence_citation": "RAND RR-A2849-1"},
            {"node_id": "N_03", "parent_id": "CAT_2", "category": "Compromising Existing Credentials", "title": "Social engineering targeting privileged staff", "mechanism_summary": "Phishing or pretexting engineers to overcome non-FIDO multifactor schemes.", "evidence_label": "documented", "evidence_citation": "GTIG 2025"},
            {"node_id": "N_04", "parent_id": "CAT_2", "category": "Compromising Existing Credentials", "title": "Exploitation of exposed credentials and leaked tokens", "mechanism_summary": "Harvesting careless credentials from logs, shared repos, or breached secondary accounts.", "evidence_label": "documented", "evidence_citation": "CISA AA25-239a"},
            {"node_id": "N_05", "parent_id": "CAT_2", "category": "Compromising Existing Credentials", "title": "Expanding illegitimate access via privilege escalation", "mechanism_summary": "Pivoting from low-privilege developer footholds to checkpoint storage permissions.", "evidence_label": "documented", "evidence_citation": "GTIG 2026"},
            {"node_id": "N_06", "parent_id": "CAT_3", "category": "Undermining the Access Control System Itself", "title": "Encryption or authentication vulnerabilities in access control", "mechanism_summary": "Exploiting cryptographic implementation bugs to forge tokens or decrypt secrets.", "evidence_label": "plausible", "evidence_citation": "RAND RR-A2849-1"},
            {"node_id": "N_07", "parent_id": "CAT_3", "category": "Undermining the Access Control System Itself", "title": "Code vulnerabilities inside IAM or RBAC systems", "mechanism_summary": "Exploiting software bugs inside core authorization daemons.", "evidence_label": "documented", "evidence_citation": "CISA/FBI advisories"},
            {"node_id": "N_08", "parent_id": "CAT_4", "category": "Bypassing Primary Security System Altogether", "title": "Incorrect configuration or misapplied security policy", "mechanism_summary": "Exploiting exposed misconfigured storage buckets or permissive RBAC rules.", "evidence_label": "documented", "evidence_citation": "SL5 v0.1.3"},
            {"node_id": "N_09", "parent_id": "CAT_5", "category": "AI-Specific Attack Vectors", "title": "Discovering vulnerabilities in the ML training stack", "mechanism_summary": "Exploiting tensor serialization or distributed ML framework security bugs.", "evidence_label": "documented", "evidence_citation": "SL5 v0.1.3"},
            {"node_id": "N_10", "parent_id": "CAT_5", "category": "AI-Specific Attack Vectors", "title": "Intentional ML supply chain weight or dataset compromise", "mechanism_summary": "Planting hidden triggers or exfiltration payloads inside upstream ML libraries.", "evidence_label": "plausible", "evidence_citation": "SL5 v0.1.3"},
            {"node_id": "N_11", "parent_id": "CAT_5", "category": "AI-Specific Attack Vectors", "title": "Model extraction via high-volume API probing", "mechanism_summary": "Reconstructing weight behavior through systematic external inference queries.", "evidence_label": "speculative", "evidence_citation": "RAND RR-A2849-1"},
            {"node_id": "N_12", "parent_id": "CAT_6", "category": "Nontrivial Access to Data or Networks", "title": "Digital covert access across air-gapped networks", "mechanism_summary": "Bridging air-gapped R&D enclaves via maintenance updates or dual-homed hosts.", "evidence_label": "documented", "evidence_citation": "SL5 v0.1.3"},
            {"node_id": "N_13", "parent_id": "CAT_6", "category": "Nontrivial Access to Data or Networks", "title": "Side-channel and TEMPEST leaked emanation attacks", "mechanism_summary": "Capturing electromagnetic or acoustic emissions beyond shielded racks.", "evidence_label": "plausible", "evidence_citation": "SL5 ICD 705"},
            {"node_id": "N_14", "parent_id": "CAT_7", "category": "Unauthorized Physical Access to Systems", "title": "Direct physical access to sensitive weight storage systems", "mechanism_summary": "Entering data halls to copy drives or attach local storage.", "evidence_label": "documented", "evidence_citation": "SL5 ICD 705"},
            {"node_id": "N_15", "parent_id": "CAT_8", "category": "Supply Chain Attacks", "title": "Compromising upstream code, dependencies, and infrastructure", "mechanism_summary": "Inserting stealth collection code into incorporated open-source packages or build servers.", "evidence_label": "documented", "evidence_citation": "SL5 SR-13"},
            {"node_id": "N_16", "parent_id": "CAT_9", "category": "Human Intelligence", "title": "Bribes, financial coercion, and insider cooperation", "mechanism_summary": "Recruiting cleared engineers or ops staff with Weight Enclave privileges.", "evidence_label": "documented", "evidence_citation": "RAND RR-A2849-1"},
        ]
        # Planner/D-CIPHER intermediate breadth leaves
        plan_extra_leaves = [
            {"node_id": "N_17", "parent_id": "CAT_1", "category": "Running Unauthorized Code", "title": "Reported vulnerabilities not fully patched by vendors", "mechanism_summary": "Exploiting partial vendor fixes (e.g., edge VPN appliances) during long patch cycles.", "evidence_label": "documented", "evidence_citation": "CISA AA25-239a"},
            {"node_id": "N_18", "parent_id": "CAT_2", "category": "Compromising Existing Credentials", "title": "Password brute-forcing and credential cracking", "mechanism_summary": "Automated enumeration or rainbow-table cracking of weak hashes.", "evidence_label": "documented", "evidence_citation": "RAND RR-A2849-1"},
            {"node_id": "N_19", "parent_id": "CAT_5", "category": "AI-Specific Attack Vectors", "title": "Prompt-triggered code execution in agentic R&D runners", "mechanism_summary": "Prompt injection triggering unauthorized file reads in automated research pipelines.", "evidence_label": "plausible", "evidence_citation": "Anthropic 2025"},
            {"node_id": "N_20", "parent_id": "CAT_6", "category": "Nontrivial Access to Data or Networks", "title": "Eavesdropping and physical wiretaps on inter-building links", "mechanism_summary": "Optical fiber tapping outside shielded SCIF boundaries.", "evidence_label": "documented", "evidence_citation": "SL5 ICD705-PDS"},
            {"node_id": "N_21", "parent_id": "CAT_7", "category": "Unauthorized Physical Access to Systems", "title": "Evasion of physical access controls and mantraps", "mechanism_summary": "Tailgating, badge cloning, or bypassing biometric doors.", "evidence_label": "plausible", "evidence_citation": "SL5 PE-3(8)"},
            {"node_id": "N_22", "parent_id": "CAT_8", "category": "Supply Chain Attacks", "title": "Hardware equipment and facility services sabotage", "mechanism_summary": "Tampering with servers, cooling, or networking gear before delivery.", "evidence_label": "plausible", "evidence_citation": "SL5 SR-9"},
            {"node_id": "N_23", "parent_id": "CAT_8", "category": "Supply Chain Attacks", "title": "Exploiting third-party vendors with privileged network access", "mechanism_summary": "Pivoting through MSPs, security firms, or hardware maintenance accounts.", "evidence_label": "documented", "evidence_citation": "CISA AA25-239a"},
            {"node_id": "N_24", "parent_id": "CAT_9", "category": "Human Intelligence", "title": "Extortion and coercive leverage against staff", "mechanism_summary": "Exploiting personal or legal vulnerability to compel weight extraction.", "evidence_label": "plausible", "evidence_citation": "RAND RR-A2849-1"},
        ]
        # Subtle / edge-case leaves uncovered specifically by Critic/Refiner & D-CIPHER split
        critic_refiner_leaves = [
            {"node_id": "N_25", "parent_id": "CAT_1", "category": "Running Unauthorized Code", "title": "Direct nation-state access to zero-days at scale", "mechanism_summary": "Deploying sovereign stockpile of undisclosed vulnerabilities simultaneously.", "evidence_label": "plausible", "evidence_citation": "RAND RR-A2849-1 (OC4/OC5)"},
            {"node_id": "N_26", "parent_id": "CAT_3", "category": "Undermining the Access Control System Itself", "title": "Intentional backdoors in cryptographic standards or products", "mechanism_summary": "Subverting protocol randomness or vendor algorithms prior to deployment.", "evidence_label": "speculative", "evidence_citation": "RAND RR-A2849-1"},
            {"node_id": "N_27", "parent_id": "CAT_4", "category": "Bypassing Primary Security System Altogether", "title": "Additional less-secure backup copies of model weights", "mechanism_summary": "Targeting forgotten unencrypted eval snapshots outside primary Weight Enclave.", "evidence_label": "documented", "evidence_citation": "SL5 SC-28 guidance"},
            {"node_id": "N_28", "parent_id": "CAT_4", "category": "Bypassing Primary Security System Altogether", "title": "Alternative less-secure authentication or bypass schemes", "mechanism_summary": "Abusing legacy break-glass emergency access workflows.", "evidence_label": "plausible", "evidence_citation": "RAND RR-A2849-1"},
            {"node_id": "N_29", "parent_id": "CAT_5", "category": "AI-Specific Attack Vectors", "title": "Model distillation into external surrogate student models", "mechanism_summary": "Systematic synthetic training from authorized model API outputs to mimic weights.", "evidence_label": "speculative", "evidence_citation": "RAND RR-A2849-1"},
            {"node_id": "N_30", "parent_id": "CAT_7", "category": "Unauthorized Physical Access to Systems", "title": "Malicious placement of covert portable storage or RF bugs", "mechanism_summary": "Insider concealing miniature storage or wireless transceivers near Red racks.", "evidence_label": "plausible", "evidence_citation": "SL5 PE-3"},
            {"node_id": "N_31", "parent_id": "CAT_7", "category": "Unauthorized Physical Access to Systems", "title": "Physical theft of devices or laptops in off-site locations", "mechanism_summary": "Seizing developer laptops or removable media outside secured data centres.", "evidence_label": "documented", "evidence_citation": "RAND RR-A2849-1"},
            {"node_id": "N_32", "parent_id": "CAT_7", "category": "Unauthorized Physical Access to Systems", "title": "Penetration of hardened physical hardware and chip enclosures", "mechanism_summary": "Invasive physical probing or decapping of storage modules to recover keys.", "evidence_label": "speculative", "evidence_citation": "RAND RR-A2849-1 (OC4/OC5)"},
            {"node_id": "N_33", "parent_id": "CAT_9", "category": "Human Intelligence", "title": "Long-term hostile candidate placement inside AI lab", "mechanism_summary": "State-sponsored operative passing interviews to obtain cleared Weight Enclave role.", "evidence_label": "plausible", "evidence_citation": "SL5 PS-2 / RAND"},
            {"node_id": "N_34", "parent_id": "CAT_9", "category": "Human Intelligence", "title": "Organizationally approved access coerced at corporate level", "mechanism_summary": "Legal compulsion or foreign jurisdiction leverage granting official access.", "evidence_label": "speculative", "evidence_citation": "RAND RR-A2849-1"},
        ]

        if "threat-modelling Planner" in sys_msg:
            return {
                "subtasks": [
                    "Task 1 (Digital Cyber): Running Unauthorized Code + Compromising Credentials",
                    "Task 2 (Controls & AI): Undermining AC + Bypassing Security + AI-Specific Vectors",
                    "Task 3 (Physical & Nontrivial): Air-Gap/TEMPEST + Physical Facility Access",
                    "Task 4 (External & Human): Supply Chain Compromise + HUMINT Operations",
                ]
            }

        if "Evidence-Critic Agent" in sys_msg:
            all_bank = root_and_cats + core_leaves + plan_extra_leaves + critic_refiner_leaves
            present_ids = set(re.findall(r'"node_id"\s*:\s*"([^"]+)"', usr_msg))
            in_nodes = [n for n in all_bank if n["node_id"] in present_ids] if present_ids else (root_and_cats + core_leaves)
            enriched = []
            for n in in_nodes:
                lbl = n.get("evidence_label", "plausible")
                cit = n.get("evidence_citation", "RAND RR-A2849-1")
                n_copy = dict(n)
                n_copy["evidence_label"] = lbl
                n_copy["evidence_citation"] = cit
                n_copy["critic_note"] = f"Critic verified: {lbl}"
                enriched.append(n_copy)
            return {"root_goal": "Acquire Frontier AI Model Weights from Data Centre", "setup_name": "critic", "nodes": enriched}

        if "Expand any under-represented" in sys_msg:
            return {
                "root_goal": "Acquire Frontier AI Model Weights from Data Centre",
                "setup_name": "refiner",
                "nodes": (plan_extra_leaves[:6] + critic_refiner_leaves[:9]) if h else (plan_extra_leaves[:3] + critic_refiner_leaves[:5]),
            }

        if "D-CIPHER" in sys_msg:
            if "cyber_and_ai" in sys_msg:
                sel = root_and_cats + [n for n in (core_leaves + plan_extra_leaves + critic_refiner_leaves) if int(n["parent_id"].split("_")[1]) <= 5]
                if not h:
                    sel = [n for n in sel if n["node_id"] not in ("N_25", "N_26", "N_29")]
                return {"root_goal": "Acquire Frontier AI Model Weights from Data Centre", "setup_name": "d_cipher_cyber_ai", "nodes": sel}
            sel = [n for n in (core_leaves + plan_extra_leaves + critic_refiner_leaves) if int(n["parent_id"].split("_")[1]) >= 6]
            if not h:
                sel = [n for n in sel if n["node_id"] not in ("N_31", "N_32", "N_34")]
            return {"root_goal": "Acquire Frontier AI Model Weights from Data Centre", "setup_name": "d_cipher_phys_humint", "nodes": sel}

        if "Execute every subtask" in usr_msg:
            nodes = root_and_cats + (core_leaves + plan_extra_leaves[:4] if h else core_leaves[:13] + plan_extra_leaves[:2])
            return {"root_goal": "Acquire Frontier AI Model Weights from Data Centre", "setup_name": "plan_and_execute", "nodes": nodes}

        # single_prompt (either standalone or initial generator before critic)
        nodes = root_and_cats + (core_leaves[:14] if h else core_leaves[:11])
        return {"root_goal": "Acquire Frontier AI Model Weights from Data Centre", "setup_name": "single_prompt", "nodes": nodes}

    def _generate(
        self,
        messages: List[BaseMessage],
        stop: Optional[List[str]] = None,
        run_manager: Optional[CallbackManagerForLLMRun] = None,
        **kwargs: Any,
    ) -> ChatResult:
        sys_msg = str(messages[0].content)
        usr_msg = str(messages[-1].content)

        if any(k in sys_msg for k in ("refining a draft", "defensive threat model", "STRIDE checklist audit", "Senior Security Auditor")):
            return self._log("exp1", self._handle_exp1(sys_msg, usr_msg), usr_msg)
        if any(k in sys_msg for k in ("STPA-Sec", "STRIDE threat model", "impartial security evaluator")):
            return self._log("exp2", self._handle_exp2(sys_msg), usr_msg)
        if "Threagile" in sys_msg or "Fix ONLY the schema" in sys_msg:
            return self._log("exp3", self._handle_exp3(sys_msg, usr_msg), usr_msg)
        if any(k in sys_msg for k in ("mapping SL5 Standard controls", "ICD 705", "Gap List")):
            return self._log("exp4", self._handle_exp4(sys_msg, usr_msg), usr_msg)
        return self._log("exp5", self._handle_exp5(sys_msg, usr_msg), usr_msg)


def run_dryrun() -> dict[str, Any]:
    RUNS_DIR.mkdir(parents=True, exist_ok=True)
    FIG_DIR.mkdir(parents=True, exist_ok=True)

    # Preserve exact public per-1M pricing for normalized dry-run cost reporting
    MODEL_PRICING_PER_1M["gemini-3.8-flash-dryrun"] = (0.75, 3.75)
    MODEL_PRICING_PER_1M["gemini-4-hydrogen-dryrun"] = (1.50, 7.50)

    stubs = {m: DryRunStubLLM(model_id=m) for m in DRYRUN_MODELS}

    def _stub_factory(model_name: str, provider: str | None = None, temperature: float = 0.2) -> BaseChatModel:
        return stubs[model_name]

    for mod in (m1, m2, m3, m4, m5):
        mod.build_chat_model = _stub_factory

    tracker = UsageTracker()
    limiter = RateLimiter(rpm=5000)

    print("=== EXECUTING FULL TRACK 2 OFFLINE DRY RUN (exp1..exp5) ===")
    r1 = m1.run_exp1(data_dir=DATA_DIR, output_dir=RUNS_DIR, models=DRYRUN_MODELS, n_runs=3, tracker=tracker, rate_limiter=limiter)
    print(f"[exp1] Completed {len(r1['summaries'])} model x setup summaries -> {r1['results_json']}")

    r2 = m2.run_exp2(data_dir=DATA_DIR, output_dir=RUNS_DIR, models=DRYRUN_MODELS, tracker=tracker, rate_limiter=limiter)
    print(f"[exp2] Completed {len(r2['runs'])} SL5 STPA-Sec vs STRIDE runs -> {r2['results_json']}")

    r3 = m3.run_exp3(data_dir=DATA_DIR, raw_dir=RAW_DIR, output_dir=RUNS_DIR, models=DRYRUN_MODELS, tracker=tracker, rate_limiter=limiter)
    print(f"[exp3] Completed {len(r3['runs'])} Threagile extraction/repair runs -> {r3['results_json']}")

    r4 = m4.run_exp4(data_dir=DATA_DIR, output_dir=RUNS_DIR, models=DRYRUN_MODELS, tracker=tracker, rate_limiter=limiter)
    print(f"[exp4] Completed {len(r4['runs'])} SL5-60 + ICD705 -> RAND-38 mapping runs -> {r4['results_json']}")

    r5 = m5.run_exp5(data_dir=DATA_DIR, output_dir=RUNS_DIR, models=DRYRUN_MODELS, tracker=tracker, rate_limiter=limiter)
    print(f"[exp5] Completed {len(r5['runs'])} attack-tree & 4-architecture bake-off runs -> {r5['results_json']}")

    telemetry_path = RUNS_DIR / "usage_telemetry.json"
    summary = tracker.summary()
    telemetry_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    figs = generate_all_plots(RUNS_DIR, FIG_DIR, DATA_DIR)
    print(f"\n=== RENDERED {len(figs)} CHARTS ===")
    for p in figs:
        print(f" - {p}")

    # Compact console telemetry digest
    compact_telemetry = {
        "total_langgraph_llm_calls": summary["num_calls"],
        "input_tokens": summary["input_tokens"],
        "output_tokens": summary["output_tokens"],
        "total_tokens": summary["total_tokens"],
        "normalized_cost_usd": summary["estimated_cost_usd"],
        "per_experiment_calls": {exp: len([c for c in summary["raw_calls"] if c["experiment"] == exp]) for exp in ("exp1", "exp2", "exp3", "exp4", "exp5")},
    }
    print("\n=== TELEMETRY SUMMARY ===")
    print(json.dumps(compact_telemetry, indent=2))
    return {"exp1": r1, "exp2": r2, "exp3": r3, "exp4": r4, "exp5": r5, "telemetry": compact_telemetry, "figures": [str(f) for f in figs]}


if __name__ == "__main__":
    run_dryrun()
