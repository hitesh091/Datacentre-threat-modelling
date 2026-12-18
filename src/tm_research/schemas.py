"""Typed Pydantic v2 output schemas shared across all 5 Track 2 LangGraph pipelines.

Overview
--------
Defines strict JSON-serializable data contracts passed into `invoke_structured()` so
every LLM output validates cleanly and can be deterministically scored, exported to CSV/YAML,
and tracked across runs without brittle free-text scraping.

Schema Groups by Experiment
---------------------------
- **Q1 (Reference Benchmark):** `ThreatEntry`, `ThreatModelReport`
  Structured threats tagged with STRIDE/Cross-Cutting category, component, preconditions,
  mitigation, and optional reviewer notes.
- **Q2 (STPA-Sec vs. STRIDE):** `STPALoss`, `STPAHazard`, `ControlLoopLink`,
  `UnsafeControlAction` (4 official STPA guidewords), `STPALossScenario` (includes
  `non_component_failure_interaction` and `missed_by_component_stride` flags), `STPASecOutput`.
- **Q3 (Threagile Extraction):** `ThreagileDataAsset`, `ThreagileCommLink`,
  `ThreagileTechnicalAsset`, `ThreagileTrustBoundary`, `ThreagileModelPlan` (explicitly
  logs `excluded_physical_or_human_entities` outside Threagile's software/network scope).
- **Q4 (SL5 <-> RAND Mapping):** `VectorCoverageLink` (`direct | partial | indirect` +
  confidence), `ControlMappingEntry`, `ControlMappingBatchResult`, `UncoveredVectorGap`,
  `GapAuditResult`.
- **Q5 (Attack Trees & Bake-Off):** `AttackTreeNode` (carries Critic `evidence_label`:
  `documented | plausible | speculative`, citation, and note), `AttackTreeBundle`.
"""

from __future__ import annotations

from typing import Literal, Optional
from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Q1: Reference System Threat Modelling Benchmark
# ---------------------------------------------------------------------------
class ThreatEntry(BaseModel):
    threat_id: str = Field(description="Short unique ID such as T-01")
    title: str = Field(description="Concise threat title")
    component: str = Field(description="Target component or boundary")
    stride_category: Literal[
        "Spoofing",
        "Tampering",
        "Repudiation",
        "Information Disclosure",
        "Denial of Service",
        "Elevation of Privilege",
        "Cross-Cutting / Systemic",
    ]
    description: str = Field(description="How the threat arises and why it matters")
    preconditions: str = Field(default="", description="Assumed attacker position or defaults")
    mitigation: str = Field(default="", description="Concrete defensive control")


class ThreatModelReport(BaseModel):
    system_name: str
    setup_name: str
    threats: list[ThreatEntry] = Field(default_factory=list)
    reviewer_notes: list[str] = Field(default_factory=list)


class ThreatReviewCritique(BaseModel):
    unsupported_threat_ids: list[str] = Field(
        default_factory=list,
        description="Draft threat IDs judged physically impossible, duplicated, or unsupported by system architecture",
    )
    missing_threat_areas: list[str] = Field(
        default_factory=list,
        description="Architectural components, trust boundaries, defaults, or failure modes missed in the draft",
    )
    critique_notes: list[str] = Field(default_factory=list)
    needs_revision: bool = Field(default=True, description="Whether the draft requires refinement")


# ---------------------------------------------------------------------------
# Q2: STPA-Sec vs STRIDE on Notional SL5 Frontier AI Facility
# ---------------------------------------------------------------------------
class STPALoss(BaseModel):
    loss_id: str = Field(description="e.g., L-1")
    description: str


class STPAHazard(BaseModel):
    hazard_id: str = Field(description="e.g., H-1")
    description: str
    linked_losses: list[str]
    security_constraint: str


class ControlLoopLink(BaseModel):
    controller: str
    controlled_process: str
    control_action: str
    feedback_signal: str
    stream: Literal["Network", "Physical", "Machine", "Personnel", "Supply Chain", "Cross-Stream"]


class UnsafeControlAction(BaseModel):
    uca_id: str = Field(description="e.g., UCA-1")
    controller: str
    control_action: str
    guideword: Literal[
        "Not Providing",
        "Providing Causes Hazard",
        "Wrong Timing or Order",
        "Stopped Too Soon or Applied Too Long",
    ]
    context: str
    linked_hazards: list[str]


class STPALossScenario(BaseModel):
    scenario_id: str = Field(description="e.g., LS-1")
    uca_id: str
    causal_pathway: str = Field(description="How an adversary manipulates feedback, process models, or timing")
    attack_stream: str
    non_component_failure_interaction: bool = Field(
        description="True only if the scenario succeeds with every individual component operating within its intended spec"
    )
    non_component_failure_justification: str = Field(
        default="",
        description="Why no individual component failure is required (or which component bug is assumed)",
    )
    missed_by_component_stride: bool = Field(
        default=False,
        description="Populated post-hoc by comparing against the actual generated STRIDE threat list",
    )
    defensive_requirement: str


class STPAvsStrideItemComparison(BaseModel):
    scenario_id: str
    equivalent_stride_threat_ids: list[str] = Field(
        default_factory=list,
        description="IDs from the STRIDE baseline describing the same underlying attack path, or empty if none match",
    )
    rationale: str = Field(description="Brief reason why this STPA-Sec scenario matches or differs from STRIDE")


class STPAvsStrideAudit(BaseModel):
    comparisons: list[STPAvsStrideItemComparison] = Field(default_factory=list)


class STPASecOutput(BaseModel):
    system_name: str
    losses: list[STPALoss] = Field(default_factory=list)
    hazards: list[STPAHazard] = Field(default_factory=list)
    control_structure: list[ControlLoopLink] = Field(default_factory=list)
    ucas: list[UnsafeControlAction] = Field(default_factory=list)
    loss_scenarios: list[STPALossScenario] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Q3: Public Documentation -> Threagile YAML Extraction
# ---------------------------------------------------------------------------
class ThreagileDataAsset(BaseModel):
    id: str
    title: str
    description: str = ""
    usage: Literal["business", "devops"] = "business"
    quantity: Literal["very-few", "few", "many", "very-many"] = "many"
    confidentiality: Literal["public", "internal", "restricted", "confidential", "strictly-confidential"] = "confidential"
    integrity: Literal["archive", "operational", "important", "critical", "mission-critical"] = "critical"
    availability: Literal["archive", "operational", "important", "critical", "mission-critical"] = "important"


class ThreagileCommLink(BaseModel):
    id: str
    title: str
    target: str
    protocol: str = Field(
        default="https",
        description="Threagile protocol enum (e.g., https, http, binary-encrypted, inter-process-communication, local-file-access, ssh-tunnel)",
    )
    authentication: Literal[
        "none",
        "credentials",
        "session-id",
        "token",
        "client-certificate",
        "two-factor",
        "externalized",
    ] = "none"
    authorization: Literal["none", "technical-user", "end-user-identity-propagation"] = "none"
    usage: Literal["business", "devops"] = "business"
    data_assets_sent: list[str] = Field(default_factory=list)
    data_assets_received: list[str] = Field(default_factory=list)


class ThreagileTechnicalAsset(BaseModel):
    id: str
    title: str
    description: str = ""
    type: Literal["external-entity", "process", "datastore"] = "process"
    technology: str = Field(
        default="web-service-rest",
        description="Threagile technology enum (e.g., web-service-rest, database, gateway, cli, service-mesh, container-platform, scheduler, ai, hsm, vault, tool)",
    )
    usage: Literal["business", "devops"] = "business"
    size: Literal["system", "service", "application", "component"] = "service"
    machine: Literal["physical", "virtual", "container", "serverless"] = "virtual"
    internet: bool = False
    encryption: Literal[
        "none",
        "transparent",
        "data-with-symmetric-shared-key",
        "data-with-asymmetric-shared-key",
        "data-with-enduser-individual-key",
    ] = "none"
    confidentiality: Literal["public", "internal", "restricted", "confidential", "strictly-confidential"] = "confidential"
    integrity: Literal["archive", "operational", "important", "critical", "mission-critical"] = "critical"
    availability: Literal["archive", "operational", "important", "critical", "mission-critical"] = "critical"
    multi_tenant: bool = False
    trust_boundary: str = ""
    data_assets_processed: list[str] = Field(default_factory=list)
    data_assets_stored: list[str] = Field(default_factory=list)
    communication_links: list[ThreagileCommLink] = Field(default_factory=list)


class ThreagileTrustBoundary(BaseModel):
    id: str
    title: str
    description: str = ""
    type: Literal[
        "network-on-prem",
        "network-dedicated-hoster",
        "network-virtual-lan",
        "network-cloud-provider",
        "network-cloud-security-group",
        "network-policy-namespace-isolation",
        "execution-environment",
    ] = "network-on-prem"
    technical_assets_inside: list[str] = Field(default_factory=list)


class ThreagileModelPlan(BaseModel):
    title: str
    data_assets: list[ThreagileDataAsset] = Field(default_factory=list)
    technical_assets: list[ThreagileTechnicalAsset] = Field(default_factory=list)
    trust_boundaries: list[ThreagileTrustBoundary] = Field(default_factory=list)
    excluded_physical_or_human_entities: list[str] = Field(
        default_factory=list,
        description="Buildings, rooms, guards, or people explicitly excluded because Threagile models software/networks only",
    )


# ---------------------------------------------------------------------------
# Q4: SL5 Controls <-> RAND ~38 Attack Vectors Mapping
# ---------------------------------------------------------------------------
class VectorCoverageLink(BaseModel):
    vector_id: str = Field(description="ID from RAND catalog, e.g., V01")
    coverage_strength: Literal["direct", "partial", "indirect"]
    rationale: str = Field(description="Concise justification auditable by a security expert")
    confidence: float = Field(ge=0.0, le=1.0)


class ControlMappingEntry(BaseModel):
    control_id: str
    control_title: str
    family: str
    addressed_vectors: list[VectorCoverageLink] = Field(default_factory=list)


class UncoveredVectorGap(BaseModel):
    vector_id: str
    vector_name: str
    category: str
    gap_classification: Literal[
        "deliberate_short_lead_time_exclusion",
        "partial_residual_gap",
        "uncovered_gap",
    ]
    explanation: str


class ControlMappingBatchResult(BaseModel):
    mappings: list[ControlMappingEntry] = Field(default_factory=list)


class GapAuditResult(BaseModel):
    uncovered_vectors: list[UncoveredVectorGap] = Field(default_factory=list)
    summary: str = ""


# ---------------------------------------------------------------------------
# Q5: Attack Trees That Argue Back + Architecture Bake-off
# ---------------------------------------------------------------------------
class AttackTreeNode(BaseModel):
    node_id: str = Field(description="Hierarchical ID like ROOT, C1, C1.1, C1.1.a")
    parent_id: Optional[str] = None
    category: str = Field(description="One of RAND's 9 attack-vector categories")
    title: str = Field(description="Abstract node title at RAND's level of generality (no weaponized exploit steps)")
    mechanism_summary: str = Field(description="High-level defensive threat description")
    evidence_label: Literal["documented", "plausible", "speculative"] = "plausible"
    evidence_citation: str = Field(default="", description="Public source or standard supporting/assessing this node")
    critic_note: str = Field(default="", description="Critic agent assessment explaining why documented/plausible/speculative")
    matched_rand_vector_ids: list[str] = Field(default_factory=list)


class AttackTreeBundle(BaseModel):
    root_goal: str = "Unauthorized acquisition or exfiltration of frontier AI model weights from an AI data centre"
    setup_name: str
    nodes: list[AttackTreeNode] = Field(default_factory=list)
