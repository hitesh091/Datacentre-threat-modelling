# Notional Reference System: SL5 Frontier AI Data Centre Facility

Constructed directly from the public SL5 Standard (v0.1.3, standard.sl5.org) Threat Model, Security Architecture Overview (5 Streams), and ICD 705 Facility Requirements.

## Threat Model
SL5 Standard
Threat Model
Threat Model
Primary adversaries, targets, and attack vectors for SL5 systems
Next
Security Architecture
The primary adversaries for SL5 systems are the top-priority operations of the world's most cyber-capable institutions—operations comparable to 1,000 individuals with expertise years ahead of the public state of the art, spending years with budgets up to $1 billion, backed by state-level infrastructure and access developed over decades. A primary use case for SL5 is an AI lab approaching fully automated AI R&D. OpenAI has already announced they expect to have automated researchers by 2028
[
23
]
. Anthropic's CEO has similarly noted that AI "may be only 1–2 years away from a point where the current generation of AI autonomously builds the next"
[
24
]
. At this stage, the economic value of frontier AI models derives increasingly from conducting internal automated R&D and accelerating scientific advances, more so than from serving the model to customers. Models capable of automating AI research could enable rapid recursive improvement in AI capabilities, with huge economic potential and significant implications for geopolitics. Nation-state adversaries have strong incentives to acquire such capabilities or prevent rivals from doing so.
The targets of SL5 protection are critical assets held by the frontier AI labs. These critical assets include “covered models”—frontier AI models passing capability thresholds designated by the organization as requiring SL5 protection, AI research and software that could enable adversaries to develop comparable capabilities, inputs (which could be used to poison or backdoor) and outputs (which could be used to distill or reverse engineer). The security objectives are the confidentiality, integrity, and availability of these critical assets.
The standard also addresses risks from misaligned or compromised AI models that may attempt to sabotage research or exfiltrate themselves, which constitute a distinct form of insider threat. Mitigations for this threat class substantially overlap with nation-state defenses; this revision does not include mitigations specific to misaligned AI, though future revisions will likely address this threat class more directly.
Attack vectors include insider threats, supply chain compromise, physical intrusion, network exploitation, side-channel attacks, and adversarial inputs designed to compromise AI systems.
Was this section helpful?
Helpful
Not helpful
Leave feedback
Next
Security Architecture

## Five-Stream Security Architecture
SL5 Standard
Security Architecture
Security Architecture Overview
Five security streams: network, physical, machine, personnel, and supply chain
Previous
Threat Model
Next
Open Questions
This section summarizes the SL5 security architecture across five security streams: network, physical, machine, personnel, and supply chain.
Network Security
The SL5 Network is air-gapped from external networks and supports model development, training, and internal deployment operations. The SL5 Network may span multiple geographically distributed facilities, including remote office locations (such as in San Francisco) and other datacenters connected via encrypted inter-facility links. All facilities must comply with all SL5 requirements including applicable ICD 705 guidance for physical security
[
6
]
,
[
7
]
,
[
18
]
,
[
19
]
.
Fig. 1. SL5 Network Architecture showing the relationship between Weight Enclaves, the broader SL5 Network, and inter-facility connections.
Weight Enclaves provide additional isolation within the SL5 Network for systems with direct access to covered models. This separation enables stricter controls on the most sensitive assets—covered model weights—while supporting R&D operations and remote work locations in the broader SL5 Network. Systems requiring direct weight access (training, inference, fine-tuning, mechanistic interpretability) operate within Weight Enclaves under strict allow-by-exception code execution; all code must complete testing and signing before deployment. Research experiments conducted by AI models are executed in confined environments in the broader SL5 Network (see Figure 1), outside the Weight Enclaves. Each Weight Enclave resides in a single physical facility. Transfers exceeding the Weight Enclave outbound bandwidth limit must occur via encrypted physical media. This has significant implications for geographically distributed training: such training may prove infeasible under this constraint, or may require substantially different approaches than current practice. One speculative example is distributed RL training with daily gradient synchronization via physical media transfer. Section 1.3 highlights this as a key open question.
Key interventions:
Air-gapped SL5 Network with no external network connections
Weight Enclaves isolated within SL5 Network, containing only minimal necessary software with strict allow-by-exception code execution
Single-facility restriction for Weight Enclaves; inter-enclave transfers exceeding bandwidth limits require encrypted physical media
Dual inline network encryptors from different suppliers (per NSA “Rule of Two”) for inter-facility SL5 Network connections
[
11
]
Post-quantum (quantum-resistant) cryptographic algorithms for network encryptors, with specific algorithms selected per recognized national cryptographic guidance
[
25
]
,
[
26
]
Physical bandwidth limitation on Weight Enclave boundaries preventing weight exfiltration even if other security measures fail
See Section 3.11 for detailed control specifications.
Physical Security
SL5 facilities are constructed to an applicable subset of ICD 705, providing physical access control, emanations protection, and transmission security
[
6
]
,
[
7
]
,
[
18
]
,
[
19
]
. The applicable subset depends on whether the prioritized threat model covers theft of model weights and cryptographic keys alone or extends to sabotage, autonomy threats, and algorithmic IP theft. SL5-level security may warrant an updated version of ICD 705 plus AI-datacenter- and AI-SCIF-specific overlays. Following SCIF terminology, Red Zones are areas where SL5-protected information may be processed or stored; Black Zones are areas with no network path to SL5-protected information. All SL5 Network hardware and access locations reside within Red Zones.
Key interventions:
ICD 705 facility construction with applicable TEMPEST countermeasures (RF shielding, power conditioning)
[
6
]
,
[
7
]
,
[
9
]
,
[
19
]
Access control vestibules (mantraps) at all entry points to prevent tailgating
Protected Distribution Systems (PDS) per CNSSI 7003 for nearby connections
[
8
]
Shielded rack enclosures with at least 100 dB attenuation at NSA 94-106 test frequencies (1 kHz–10 GHz) for Weight Enclave systems processing covered models
[
10
]
See Section 2 for detailed facility requirements and Section 3.5 for related control specifications.
Machine Security
AI accelerators require hardware security features that enable protection of covered models even when the host system is compromised, when data traversing physical interconnects is intercepted, or when the hardware itself is physically attacked. Only authorized, cryptographically signed code executes on Weight Enclave accelerators (see SI-7(15)), reducing the attack surface. These capabilities enable end-to-end encrypted data paths where data arrives encrypted from origin, is decrypted only within the accelerator, and is re-encrypted before any host-accessible export.
Fig. 2. AI Accelerator Security Architecture showing the accelerator as an independent security domain with device-controlled memory isolation and end-to-end encrypted data paths.
Key interventions:
Integrated root-of-trust with hardware-provisioned identity, secure key storage, and attestation capability
Device-controlled memory isolation allowing accelerators to deny host access independent of host software
Interconnect encryption protecting data transmitted between accelerators during distributed operation
Tamper protection for compute cores and accelerator memory where data exists unencrypted during computation
Execution integrity verification ensuring only authorized code executes on accelerators
Current commercial AI accelerators vary in confidential computing capabilities
[
12
]
, and gaps remain relative to SL5 requirements. For example, NVIDIA Blackwell's memory isolation and code verification depend on a CPU TEE rather than being accelerator-controlled, and commercial threat models exclude physical attacks
[
13
]
,
[
20
]
.
Current implementations also lack mechanisms preventing composition attacks, where individually-authorized operations are combined to exfiltrate data. Two approaches show promise. The Ascend-CC research architecture (2024) demonstrates confidential computing that excludes the CPU from the trusted computing base, using device-controlled memory isolation and firmware-level task sequence attestation
[
14
]
. Alternatively, restricting workloads to fused kernels verified to not exfiltrate data individually or through composition avoids the need for vendor engagement but may increase implementation complexity for organizations.
Organizations must engage accelerator vendors during architecture phases—hardware security features require years to develop, and influence over roadmaps cannot be gained retroactively.
See Sections 3.3 and 3.12 for related control specifications.
Personnel Security
Security Level 5 is developing the Sensitivity Levels (SenL) Framework, and organizations can use it today
[
21
]
. SenL is one of two vetting paths (PS-3), with five levels of graduated vetting and monitoring. It is an industry model, not a government clearance.
Key interventions:
Position risk designation based on access to covered models and critical infrastructure
Vetting depth scales with access, from baseline checks to verified subject and reference interviews for the most sensitive positions
Monitoring intensity scales from periodic checks to intensive monitoring of compartmented system interactions
Access agreements get stricter as access grows
Dual authorization for critical operations involving covered models
Formal physical-access authorization and vetting in proportion to access required for unescorted Red Zone access, with two-person integrity
Organizations may need to pursue government involvement (through classified contract pathways, information sharing arrangements, or new statutory authority) to achieve personnel security sufficient for the stated threat model. Section 1.3 highlights this as a key open question.
See Sections 3.6 and 3.7 for detailed control specifications.
Fig. 3. Personnel Security Program showing the organizational investment required to vet the most sensitive positions: vetting pipeline, continuous operations, legal navigation, ICD 705 facilities, and potential government pathways [21].
Supply Chain Security
Hardware supply chain integrity requirements address risks from compromised components. Hardware supply chain requirements follow NIST SP 800-161 Rev. 1 Update 1 guidance directly
[
3
]
.
Data entering the SL5 environment from external sources must be screened for adversarial content—poisoning attacks, jailbreak attempts, and adversarial examples that could compromise AI systems or sabotage research. External data is a critical input to AI system development, analogous to hardware components; both can carry embedded attacks from upstream sources, and correlated attacks targeting both software and training data could amplify impact.
Robust adversarial content detection remains an open research problem; best-available defensive measures are insufficient against sophisticated adversaries
[
15
]
,
[
16
]
. This standard mandates staging isolation and investment in detection research, understanding that breakthroughs in adversarial robustness are necessary to fully address this threat. Section 1.3 highlights this as a key open question.
Key interventions:
Adversarial content screening for all external data, with staging isolation until data completes automated detection and human review
Supplier governance: criticality-based inventory, continuous assessment against security baseline, qualified bidders/manufacturers lists, supply base diversity where feasible, requirements flow-down to sub-tier contractors
Component integrity assurance: comprehensive testing including counterfeit detection, physical inspection, tamper detection, developer screening
See Sections 3.1 and 3.10 for detailed control specifications.
Fig. 4. Adversarial Robustness threat model showing how external data can carry attacks that activate at training time or test time, the mitigations required (staging isolation, automated detection, human review), and the consequence if defenses fail.
Was this section helpful?
Helpful
Not helpful
Leave feedback
Previous
Threat Model
Next
Open Questions

## ICD 705 Facility Requirements
SL5 Standard
ICD 705 Facility Requirements
Previous
Open Questions
Next
Control Specifications
ICD 705 Facility Requirements
Physical security facility construction requirements with no direct NIST SP 800-53 equivalent
Physical security forms the foundation for all other SL5 protections
[
6
]
,
[
7
]
,
[
18
]
,
[
19
]
. This section specifies facility construction requirements that have no direct NIST SP 800-53 equivalent. These requirements draw on an applicable subset of ICD 705 and ICS 705-1 (Physical and Technical Standards for Sensitive Compartmented Information Facilities), published by the Office of the Director of National Intelligence
[
6
]
,
[
7
]
,
[
18
]
,
[
19
]
. The particular subset is determined by whether the threat model being prioritized is theft of model weights and cryptographic keys, or also extends to sabotage, autonomy threats, and algorithmic IP theft. SL5-level security may generally warrant an updated version of ICD 705 plus potential additional AI-datacenter and AI-SCIF specific overlays. ICD 705 provides detailed specifications for perimeter construction, intrusion detection, access control, acoustic protection, and TEMPEST countermeasures; this section summarizes key requirements and SL5-specific adaptations.
Adaptation for SL5:
“SL5-protected information” (covered models and secrets) replaces “Classified Information”
[
21
]
Chief Security Officer (CSO) or Site Security Manager serves as accreditation authority
Security in Depth
Facility design implements Security in Depth (SID)—layered security controls that increase the probability of detecting unauthorized access attempts before reaching the Red Zone perimeter. Layers may include perimeter fencing, building access controls, and controlled areas surrounding Red Zones. SID considerations should inform site selection and building layout.
Zone Architecture
Red Zone: The SL5 Network operates within Red Zones—physically hardened environments constructed to ICD 705/ICS 705-1 standards. Any system with network access to SL5-protected information must be within a Red Zone. Red Zones may span multiple geographically distributed facilities.
Black Zone: Areas with no network path to SL5-protected information. Black Zones may exist within the same facility as Red Zones but are completely network-isolated.
Construction
Red Zones form complete physical enclosures per ICS 705-1—walls, floor, and ceiling create a continuous barrier with no gaps. Acoustic attenuation (Sound Group 3 or 4) prevents eavesdropping through the perimeter
[
7
]
,
[
19
]
. Windows are prohibited; where required by safety codes, they must be non-opening with RF/optical shielding. All utility penetrations (HVAC, power, fire suppression) must maintain perimeter integrity.
TEMPEST
Red Zones require TEMPEST countermeasures per NSTISSAM TEMPEST/1‑92, pre-engineered into construction to the maximum extent practicable
[
9
]
,
[
17
]
. RF shielding prevents electromagnetic signal egress from the perimeter, dedicated power conditioning prevents power-line analysis, and all equipment must be hardwired—no wireless devices permitted.
Intrusion Detection
Red Zones require intrusion detection systems (IDS) per ICD 705 Chapter 7, with sensors covering all perimeter entry points and motion detection within the space. Alarm response time requirements depend on storage type: 5 minutes for open storage (Sensitive compartmented information (SCI) material accessible outside containers), 15 minutes for closed storage (SCI material secured in General Services Administration (GSA)-approved containers when unoccupied)
[
6
]
,
[
7
]
,
[
19
]
.
Transmission Security
All Weight Enclave traffic leaving the Red Zone perimeter requires Protected Distribution Systems (PDS) per CNSSI 7003—including encrypted inter-building connections
[
8
]
. PDS provides physical protection through hardened conduit and alarmed carriers.
Was this section helpful?
Helpful
Not helpful
Leave feedback
Previous
Open Questions
Next
Control Specifications

## Extended Architecture Notes (PDF pp. 11-20)
sl5.org
1. Introduction
1.1 Threat Model
The primary adversaries for SL5 systems are the top-priority operations of the world's 
most cyber-capable institutions—operations comparable to 1,000 individuals with 
expertise years ahead of the public state of the art, spending years with budgets up to $1 
billion, backed by state-level infrastructure and access developed over decades. A 
primary use case for SL5 is an AI lab approaching fully automated AI R&D. OpenAI has 
already announced they expect to have automated researchers by 2028 [23]. Anthropic's 
CEO has similarly noted that AI "may be only 1–2 years away from a point where the 
current generation of AI autonomously builds the next" [24]. At this stage, the economic 
value of frontier AI models derives increasingly from conducting internal automated R&D 
and accelerating scientific advances, more so than from serving the model to customers. 
Models capable of automating AI research could enable rapid recursive improvement in 
AI capabilities, with huge economic potential and significant implications for geopolitics. 
Nation-state adversaries have strong incentives to acquire such capabilities or prevent 
rivals from doing so.
The targets of SL5 protection are critical assets held by the frontier AI labs. These critical 
assets include “covered models”—frontier AI models passing capability thresholds 
designated by the organization as requiring SL5 protection, AI research and software that 
could enable adversaries to develop comparable capabilities, inputs (which could be used 
to poison or backdoor) and outputs (which could be used to distill or reverse engineer). 
The security objectives are the confidentiality, integrity, and availability of these critical 
assets.
The standard also addresses risks from misaligned or compromised AI models that may 
attempt to sabotage research or exfiltrate themselves, which constitute a distinct form of 
insider threat. Mitigations for this threat class substantially overlap with nation-state 
defenses; this revision does not include mitigations specific to misaligned AI, though 
future revisions will likely address this threat class more directly.
Attack vectors include insider threats, supply chain compromise, physical intrusion, 
network exploitation, side-channel attacks, and adversarial inputs designed to 
compromise AI systems.
1.2 Security Architecture Overview
This section summarizes the SL5 security architecture across five security streams: 
network, physical, machine, personnel, and supply chain.
sl5.org
Network Security
The SL5 Network is air-gapped from external networks and supports model development, 
training, and internal deployment operations. The SL5 Network may span multiple 
geographically distributed facilities, including remote office locations (such as in San 
Francisco) and other datacenters connected via encrypted inter-facility links. All facilities 
must comply with all SL5 requirements including applicable ICD 705 guidance for physical 
security [6], [7], [18], [19].
Fig. 1. SL5 Network Architecture showing the relationship between Weight Enclaves, the 
broader SL5 Network, and inter-facility connections.
Weight Enclaves provide additional isolation within the SL5 Network for systems with 
direct access to covered models. This separation enables stricter controls on the most 
sensitive assets—covered model weights—while supporting R&D operations and remote 
work locations in the broader SL5 Network. Systems requiring direct weight access 
(training, inference, fine-tuning, mechanistic interpretability) operate within Weight 
Enclaves under strict allow-by-exception code execution; all code must complete testing 
and signing before deployment. Research experiments conducted by AI models are 
executed in confined environments in the broader SL5 Network (see Figure 1), outside the 
Weight Enclaves. Each Weight Enclave resides in a single physical facility. Transfers 
sl5.org
exceeding the Weight Enclave outbound bandwidth limit must occur via encrypted 
physical media. This has significant implications for geographically distributed training: 
such training may prove infeasible under this constraint, or may require substantially 
different approaches than current practice. One speculative example is distributed RL 
training with daily gradient synchronization via physical media transfer. Section 1.3 
highlights this as a key open question.
Key interventions:
● Air-gapped SL5 Network with no external network connections
● Weight Enclaves isolated within SL5 Network, containing only minimal necessary 
software with strict allow-by-exception code execution
● Single-facility restriction for Weight Enclaves; inter-enclave transfers exceeding 
bandwidth limits require encrypted physical media
● Dual inline network encryptors from different suppliers (per NSA “Rule of Two”) for 
inter-facility SL5 Network connections [11]
● Post-quantum (quantum-resistant) cryptographic algorithms for network 
encryptors, with specific algorithms selected per recognized national 
cryptographic guidance [25], [26]
● Physical bandwidth limitation on Weight Enclave boundaries preventing weight 
exfiltration even if other security measures fail
See Section 3.11 for detailed control specifications.
Physical Security
SL5 facilities are constructed to an applicable subset of ICD 705, providing physical 
access control, emanations protection, and transmission security [6], [7], [18], [19]. The 
applicable subset depends on whether the prioritized threat model covers theft of model 
weights and cryptographic keys alone or extends to sabotage, autonomy threats, and 
algorithmic IP theft. SL5-level security may warrant an updated version of ICD 705 plus 
AI-datacenter- and AI-SCIF-specific overlays. Following SCIF terminology, Red Zones are 
areas where SL5-protected information may be processed or stored; Black Zones are 
areas with no network path to SL5-protected information. All SL5 Network hardware and 
access locations reside within Red Zones.
Key interventions:
● ICD 705 facility construction with applicable TEMPEST countermeasures (RF 
shielding, power conditioning) [6], [7], [9], [19]
● Access control vestibules (mantraps) at all entry points to prevent tailgating
● Protected Distribution Systems (PDS) per CNSSI 7003 for nearby connections [8]
● Shielded rack enclosures with at least 100 dB attenuation at NSA 94-106 test 
frequencies (1 kHz–10 GHz) for Weight Enclave systems processing covered 
models [10]
sl5.org
See Section 2 for detailed facility requirements and Section 3.5 for related control 
specifications.
Machine Security
AI accelerators require hardware security features that enable protection of covered 
models even when the host system is compromised, when data traversing physical 
interconnects is intercepted, or when the hardware itself is physically attacked. Only 
authorized, cryptographically signed code executes on Weight Enclave accelerators (see 
SI-7(15)), reducing the attack surface. These capabilities enable end-to-end encrypted 
data paths where data arrives encrypted from origin, is decrypted only within the 
accelerator, and is re-encrypted before any host-accessible export.
Fig. 2. AI Accelerator Security Architecture showing the accelerator as an independent 
security domain with device-controlled memory isolation and end-to-end encrypted data 
paths.
Key interventions:
● Integrated root-of-trust with hardware-provisioned identity, secure key storage, 
and attestation capability
● Device-controlled memory isolation allowing accelerators to deny host access 
independent of host software
sl5.org
● Interconnect encryption protecting data transmitted between accelerators during 
distributed operation
● Tamper protection for compute cores and accelerator memory where data exists 
unencrypted during computation
● Execution integrity verification ensuring only authorized code executes on 
accelerators
Current commercial AI accelerators vary in confidential computing capabilities [12], and 
gaps remain relative to SL5 requirements. For example, NVIDIA Blackwell's memory 
isolation and code verification depend on a CPU TEE rather than being accelerator-
controlled, and commercial threat models exclude physical attacks [13], [20].
Current implementations also lack mechanisms preventing composition attacks, where 
individually-authorized operations are combined to exfiltrate data. Two approaches show 
promise. The Ascend-CC research architecture (2024) demonstrates confidential 
computing that excludes the CPU from the trusted computing base, using device-
controlled memory isolation and firmware-level task sequence attestation [14]. 
Alternatively, restricting workloads to fused kernels verified to not exfiltrate data 
individually or through composition avoids the need for vendor engagement but may 
increase implementation complexity for organizations.
Organizations must engage accelerator vendors during architecture phases—hardware 
security features require years to develop, and influence over roadmaps cannot be 
gained retroactively.
See Sections 3.3 and 3.12 for related control specifications.
Personnel Security
Security Level 5 is developing the Sensitivity Levels (SenL) Framework, and organizations 
can use it today [21]. SenL is one of two vetting paths (PS-3), with five levels of 
graduated vetting and monitoring. It is an industry model, not a government clearance.
Key interventions:
● Position risk designation based on access to covered models and critical 
infrastructure
● Vetting depth scales with access, from baseline checks to verified subject and 
reference interviews for the most sensitive positions
● Monitoring intensity scales from periodic checks to intensive monitoring of 
compartmented system interactions
● Access agreements get stricter as access grows
● Dual authorization for critical operations involving covered models
● Formal physical-access authorization and vetting in proportion to access required 
for unescorted Red Zone access, with two-person integrity
sl5.org
Organizations may need to pursue government involvement (through classified contract 
pathways, information sharing arrangements, or new statutory authority) to achieve 
personnel security sufficient for the stated threat model. Section 1.3 highlights this as a 
key open question.
See Sections 3.6 and 3.7 for detailed control specifications.
Fig. 3. Personnel Security Program showing the organizational investment required to vet 
the most sensitive positions: vetting pipeline, continuous operations, legal navigation, 
ICD 705 facilities, and potential government pathways [21].
Supply Chain Security
Hardware supply chain integrity requirements address risks from compromised 
components. Hardware supply chain requirements follow NIST SP 800-161 Rev. 1 Update 
1 guidance directly [3].
Data entering the SL5 environment from external sources must be screened for 
adversarial content—poisoning attacks, jailbreak attempts, and adversarial examples that 
could compromise AI systems or sabotage research. External data is a critical input to AI 
system development, analogous to hardware components; both can carry embedded 
attacks from upstream sources, and correlated attacks targeting both software and 
training data could amplify impact.
Robust adversarial content detection remains an open research problem; best-available 
defensive measures are insufficient against sophisticated adversaries [15], [16]. This 
standard mandates staging isolation and investment in detection research, understanding 
that breakthroughs in adversarial robustness are necessary to fully address this threat. 
Section 1.3 highlights this as a key open question.
sl5.org
Key interventions:
● Adversarial content screening for all external data, with staging isolation until data 
completes automated detection and human review
● Supplier governance: criticality-based inventory, continuous assessment against 
security baseline, qualified bidders/manufacturers lists, supply base diversity 
where feasible, requirements flow-down to sub-tier contractors
● Component integrity assurance: comprehensive testing including counterfeit 
detection, physical inspection, tamper detection, developer screening
See Sections 3.1 and 3.10 for detailed control specifications.
Fig. 4. Adversarial Robustness threat model showing how external data can carry 
attacks that activate at training time or test time, the mitigations required (staging 
isolation, automated detection, human review), and the consequence if defenses fail.
1.3 Open Questions
This is a first draft and we value transparency about areas of genuine uncertainty, 
whether due to conflicting expert perspectives or limited access to relevant information. 
Our goal is to achieve both strong security and operational effectiveness. We seek input 
to resolve these uncertainties directly—evidence that changes our assessment may 
change the requirements—as well as creative approaches that accomplish both. The 
following questions have significant architectural or policy implications:
● Personnel vetting limitations: Whether private-sector vetting is sufficient for SL5, 
or whether government involvement (through classified contract pathways, 
sl5.org
information sharing, or new legal authority) is required to achieve adequate 
personnel security. We welcome input from organizations with experience in either 
approach.
● Adversarial detection feasibility: Whether robust detection of adversarial content is 
achievable against sophisticated adversaries, given that this remains an active 
research problem. This standard mandates staging isolation and investment in 
detection research, but it is uncertain whether breakthroughs sufficient to address 
the threat will materialize. We welcome detection approaches or architectural 
mitigations.
● Inter-enclave network security: Whether long-distance network connections can 
be adequately secured against nation-state adversaries, even with multiple 
validated inline encryptors in series. If such connections cannot be secured, the 
physical media requirement for high-bandwidth transfers would significantly 
constrain or preclude geographically distributed training. We seek both security 
analysis on network connection viability and, if the constraint stands, creative 
approaches to distributed training under physical media requirements.
Additional open questions are documented in Appendix A.
sl5.org
2. ICD 705 Facility Requirements
Physical security forms the foundation for all other SL5 protections [6], [7], [18], [19]. This 
section specifies facility construction requirements that have no direct NIST SP 800-53 
equivalent. These requirements draw on an applicable subset of ICD 705 and ICS 705-1 
(Physical and Technical Standards for Sensitive Compartmented Information Facilities), 
published by the Office of the Director of National Intelligence [6], [7], [18], [19]. The 
particular subset is determined by whether the threat model being prioritized is theft of 
model weights and cryptographic keys, or also extends to sabotage, autonomy threats, 
and algorithmic IP theft. SL5-level security may generally warrant an updated version of 
ICD 705 plus potential additional AI-datacenter and AI-SCIF specific overlays. ICD 705 
provides detailed specifications for perimeter construction, intrusion detection, access 
control, acoustic protection, and TEMPEST countermeasures; this section summarizes 
key requirements and SL5-specific adaptations.
Adaptation for SL5:
● “SL5-protected information” (covered models and secrets) replaces “Classified 
Information” [21]
● Chief Security Officer (CSO) or Site Security Manager serves as accreditation 
authority
Security in Depth
Facility design implements Security in Depth (SID)—layered security controls that 
increase the probability of detecting unauthorized access attempts before reaching the 
Red Zone perimeter. Layers may include perimeter fencing, building access controls, and 
controlled areas surrounding Red Zones. SID considerations should inform site selection 
and building layout.
Zone Architecture
Red Zone: The SL5 Network operates within Red Zones—physically hardened 
environments constructed to ICD 705/ICS 705-1 standards. Any system with network 
access to SL5-protected information must be within a Red Zone. Red Zones may span 
multiple geographically distributed facilities.
Black Zone: Areas with no network path to SL5-protected information. Black Zones may 
exist within the same facility as Red Zones but are completely network-isolated.
Construction
Red Zones form complete physical enclosures per ICS 705-1—walls, floor, and ceiling 
create a continuous barrier with no gaps. Acoustic attenuation (Sound Group 3 or 4) 
sl5.org
prevents eavesdropping through the perimeter [7], [19]. Windows are prohibited; where 
required by safety codes, they must be non-opening with RF/optical shielding. All utility 
penetrations (HVAC, power, fire suppression) must maintain perimeter integrity.
TEMPEST
Red Zones require TEMPEST countermeasures per NSTISSAM TEMPEST/1‑92, pre-
engineered into construction to the maximum extent practicable [9], [17]. RF shielding 
prevents electromagnetic signal egress from the perimeter, dedicated power conditioning 
prevents power-line analysis, and all equipment must be hardwired—no wireless devices 
permitted.
Intrusion Detection
Red Zones require intrusion detection systems (IDS) per ICD 705 Chapter 7, with sensors 
covering all perimeter entry points and motion detection within the space. Alarm response 
time requirements depend on storage type: 5 minutes for open storage (Sensitive 
compartmented information (SCI) material accessible outside containers), 15 minutes for 
closed storage (SCI material secured in General Services Administration (GSA)-approved 
containers when unoccupied) [6], [7], [19].
Transmission Security
All Weight Enclave traffic leaving the Red Zone perimeter requires Protected Distribution 
Systems (PDS) per CNSSI 7003—including encrypted inter-building connections [8]. PDS 
provides physical protection through hardened conduit and alarmed carriers.
