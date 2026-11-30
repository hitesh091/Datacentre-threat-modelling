# Kubernetes v1.13.4 Architecture & Component Documentation (Public System Spec)

Source: Trail of Bits / CNCF Kubernetes Security Audit (2019), Sections: Components, Planes, Trust Zones, Trust Zone Connections, Threat Actors, Dataflow, Control Summary, and Component Overviews (Pages 8-26; threat findings strictly withheld for held-out evaluation).

Components 
The Kubernetes architecture is composed of multiple components, many of which are 
stand-alone binaries written in Go. The following table describes the eight selected 
Kubernetes components: 
 
Component  Description 
kube-apiserver  A RESTful web server that handles coördination of all aspects 
of a cluster. Specifically, it accepts client requests for 
updating all other components within a cluster. These 
requests are authenticated, authorized, processed, and then 
stored within etcd for further processing and use. Clients 
may subscribe to topics in order to be notified of changes 
that are relevant to their interests; for example, a kubelet 
may listen for Pod scheduling events that require the 
kubelet’s action. 
etcd  A key-value store that leverages gPRC and TLS (potentially 
with two-way, or client-authenticated TLS), used to store the 
most sensitive data within a cluster. Access to etcd should be 
restricted to as few users as possible. Generally, 
unrestrained access to etcd is considered “root” (or 
administrative) access to the cluster itself. 
kube-scheduler  A component that reads from Pod descriptions and 
schedules the Pods to nodes based on a scheduling 
algorithm and resource constraints. In practice, this means 
the scheduler “listens” to new Pod creation on the API server, 
reviews the node list for potential resource allocation and 
rules, and updates the Pod to be assigned to a specific node 
within the API server. A further process, namely the kubelet, 
will actually handle the task of instructing the container 
runtime to run and execute the Pod. 
kube-controller-manager 
 
A daemon that listens for specific updates within the API 
server, taking action, and storing its own updates within the 
API server itself. The purpose of the daemon is to run 
“controllers” within an infinite loop, with each controller 
attempting to keep the state of the cluster consistent. This 
works by way of a call-back listener loop, and comparison of 
current cluster state with the desired state of the cluster as 
described by developers and administrators. 
cloud-controller-manager 
 
 
A daemon with similar purpose to kube-controller-manager, 
but instead of focusing on generic components within 
Kubernetes, it focuses on maintaining consistency with 
cloud-platform-specific components that back a Kubernetes 
cluster. 
kubelet  A worker component tasked with all aspects of node 
operations within a worker. It interacts with the Container 
Runtime, listens for Pod scheduling and related events on 
the API server, and updates the API server as to Pod 
availability, resource usage, and general status. It is also the 
endpoint the API server reaches out to for logs and other 
updates from nodes and Pods within the cluster. 
kube-proxy  A component to help, along with the Container Networking 
Interface (CNI), facilitate Kubernetes’ transparent model of 
networking. Kubernetes requires that all Nodes and Pods be 
able to communicate without a (visible) Network Address 
Translation (NAT). kube-proxy utilizes items such as iptables 
and also serves to proxy or pass-thru traffic in order to 
ensure that all containers, Pods, and nodes are able to 
communicate with one another as if they were on a single 
network. 
Container Runtime  A group of components that allow for the direct execution of 
containers within a cluster. This includes the necessary 
operating system integrations (such as control groups on 
Linux), configuration settings, and Kubernetes interfaces to a 
container system, e.g. Docker, cri-o, containerd, ... 
   
Planes 
Kubernetes itself is divided (roughly) into two “planes,” or groupings of components. The 
following table describes each plane, and groups the aforementioned components: 
 
Plane  Description  Components 
Control Plane 
 
 
The Control Plane (CP) controls the state of 
the cluster and ensures that the desired 
components are running as specified by the 
end user. Generally, these are grouped as 
Masters (technically, API server, etcd, and 
related components) as well as the kubelet 
(which, whilst part of the CP, actually runs 
on every  Node). 
kube-apiserver, 
kube-scheduler, 
kube-controller-manager, 
cloud-controller-manager
, 
kubelet, 
etcd 
Data Plane  The worker, on the other hand, executes 
the actual Pods and containers that make 
up a client’s applications. These 
components focus on running and 
networking Pods and their associated 
containers. 
Kube-proxy, 
CNI, 
CRI, 
Pods 
   
Trust Zones 
Systems include logical “trust boundaries” or “zones” in which components may have 
different criticality or sensitivity. Therefore, in order to further analyze the system, we 
decompose components into zones based on shared criticality, rather than physical 
placement in the system. Trust zones capture logical boundaries where controls should or 
could be enforced by the system, and allow designers to implement interstitial controls and 
policies between zones of components as needed. 
 
Zone  Description  Included Components 
Internet  The externally facing, wider internet 
zone. 
kubectl, 
application clients 
API Server  The central coordinator for the 
system, exposed only as much as 
needed for access from 
administrators with kubectl. 
kube-apiserver 
Master Components  Internal portions of the Master 
node that work via callbacks and 
subscriptions to the API server. 
kube-controller-manager 
cloud-controller-manager 
Master Data  The data layer of the API server and 
master server(s) themselves. This 
boundary contains items such as 
Consul or etcd, and is tantamount 
to “root” or administrative access to 
the cluster when accessed in an 
uncontrolled fashion. 
etcd 
Worker  The worker zone within a cluster 
includes all the components 
required to run and network 
containers. 
kubelet, 
kubeproxy 
 
Container  The container zone includes the 
actualLinux containers. 
Container Runtime 
 
 
   
Trust Zone Connections 
Trust zones are only useful when we understand the data that flows between zones, and 
why. 
 
Originating 
Zone 
Destination 
Zone 
Data Description  Connection 
Type 
Authentication 
Type 
Internet 
 
 
API Server 
 
kubectl 
administration 
functionality, which 
could be a VPN or 
other bastion host 
with direct access to 
the API server. 
HTTPS 
 
 
Verified and 
possibly 
two-way TLS 
 
 
Internet  Container  Clients of the actual 
applications within 
the Kubernetes 
Worker Nodes. 
Various (based 
on application) 
 
 
N/A 
 
 
API Server 
 
Master Data 
 
 
kube-apiserver 
retrieving and storing 
data from a 
key-value store such 
as etcd or Consul. 
HTTPS 
 
 
Verified 
 
 
Master 
Components 
API Server 
 
Items such as the 
Scheduler, Controller 
Managers, 
Replication Manager, 
retrieving and 
updating items 
managed by the API 
server. 
HTTPS/Internal 
Callbacks 
 
 
Verified 
 
 
API Server 
 
 
Worker 
 
 
Log and status 
retrieval from the API 
server to the 
individual Worker 
Node’s kubelet. 
HTTP 
 
 
Unverified 
Worker   API Server 
 
 
Worker nodes’ kublet 
must communicate 
with the API server 
for new Pod 
HTTPS 
 
 
Verified and 
possibly 
two-way TLS 
 
allocations, to 
update status Pods, 
and so on. 
 
Worker  Container  Scheduling 
containers for 
execution, handled 
by the kubelet, within 
a host node. 
Interprocess 
Communications 
 
N/A 
 
 
   
Threat Actors 
Similarly to Trust Zones, defining malicious actors ahead of time is useful in determining 
which protections, if any, are necessary to mitigate or remediate a vulnerability. 
We will use these actors in all subsequent findings from the threat model. Additionally, we 
define other “users” of the system, who may be impacted by, or enticed 
to undertake, an attack. For example, a Confused Deputy attack such as Cross-Site Request 
Forgery would have a normal user as both the victim and the potential direct attacker, 
even though a secondary attacker enticed the user to undertake the action. 
 
Actor  Description 
Malicious Internal User  A user, such as an administrator or developer, who uses their 
privileged position maliciously against the system, or stolen 
credentials used for the same. 
Internal Attacker  An attacker who had transited one or more trust boundaries, 
such as an attacker with container access. 
External Attacker  An attacker who is external to the cluster and is 
unauthenticated. 
Administrator  An actual administrator of the system, tasked with operating 
and maintaining the cluster as a whole. 
Developer  An application developer who is deploying an application to a 
cluster, either directly or via another user (such as an 
Administrator). 
End User  An external user of an application hosted by a cluster. 
 
   
Additionally, defining attackers’ paths through the various zones is useful when analyzing 
potential controls, remediations, and mitigations that exist within the current architecture: 
 
Actor  Originating 
Zone 
Destination 
Zone(s) 
Description 
Malicious 
Internal User 
 
 
Any  Any  Malicious Internal Users are often 
privileged and have access to a wide 
range of resources. Therefore, 
controls must be in place to ensure 
users are authorized to undertake an 
action and log all actions within the 
system, for strong non-repudiation of 
actions. 
Internal 
Attacker 
Container  Containers in 
another 
namespace, 
Worker, 
API Server, 
Master 
Components, 
Master Data 
Attackers who transit external 
boundaries and attain position on an 
internal container will seek to 
escalate privileges by accessing items 
in the API Server or Master Data 
zones, or parlay their access to other 
internal components of other Worker 
nodes. 
External 
Attacker 
 
 
Internet  Container, 
Worker, 
API Server 
 
 
External Attackers will seek to transit 
network edges in order to become 
Internal Attackers, or use exposed 
API Server functionality to escalate 
privileges. 
 
 
 
   
Dataflow
 

Control Summary 
Committee on National Security Systems (CNSS) Instruction (CNSSI 4009​ defines “security 
control” as: ​The management, operational, and technical controls (i.e., 
safeguards or countermeasures) prescribed for an information system to 
protect the confidentiality, integrity, and availability of the system and 
its information.​ Controls are grouped by type or ​family​, which collect controls along 
logical groupings, such as Authentication or Cryptography. This assessment will focus on 
six primary control families, per the request of the Security Working Group: 
 
Family Name  Description 
Authorization  Related to authorization of users and assessment of rights. 
Authentication  Related to the identification of users. 
Cryptography  Related to protecting the privacy or integrity of data. 
Secrets Management  Related to the handling of sensitive application secrets such as 
passwords. 
Networking  Related to the protocols and connections between cluster and 
application components. 
Multi-tenancy  Related to the safe handling of two or more separate 
organizational groups within a cluster. 
 
Additionally, we will keep the following families in mind throughout our review: 
 
Family Name  Description 
Auditing and Logging  Related to auditing of actions or logging of potential security 
events. 
Configuration 
 
Related to secure configurations of servers, devices or software. 
Data Exposure  Related to unintended exposure of sensitive information. 
Data Validation 
 
Related to improper reliance on the structure or values of data. 
Denial of Service  Related to causing system failure. 
Error Reporting  Related to the reporting of error conditions in a secure fashion. 
Patching 
 
Related to keeping software up to date. 
Session Management  Related to the identification of authenticated users. 
Timing  Related to race conditions, locking or order of operations. 
Undefined Behavior  Related to undefined behavior triggered by the program. 
 
Our review assessed the controls along the following criteria: 
 
● Strong: controls were well implemented, centrally located, non-bypassable, and 
robustly designed. 
● Satisfactory: controls were well implemented, but may be weakened by 
vulnerabilities or are diffuse in location. 
● Adequate: controls were implemented to industry-standard best practice guidelines. 
● Weak: controls were either partially unimplemented, applied, or contained flaws in 
their design or location. 
● Missing: an entire family of control was missing from a component. 
● Not Applicable: this control family is not needed for protecting the current 
component. 
   
kube-apiserver 
Control Family  Strength  Description 
Authorization 
 
 
Satisfactory 
 
 
kube-apiserver authorizes requests as a part of the 
normal request pipeline, in a centralized fashion. So 
long as outdated modes of authorization, namely 
ABAC, are not used, the authorization controls within 
this core component are relatively strong. One other 
central concern aside from ABAC’s inclusion is the 
presence of webhooks, which may reach out to other, 
third-party components without much visibility to the 
kube-apiserver itself.  
Authentication 
 
 
Strong  kube-apiserver authenticates requests as part of the 
normal request pipeline, in a centralized fashion. So 
long as outdated modes of authentication are not 
used, the authentication controls within its core and 
critical subcomponents are relatively strong. 
Cryptography  Adequate 
 
 
kube-apiserver employs many cryptographic systems: 
from TLS connections all the way through to being 
the root Certificate Authority for at least two Public 
Key Infrastructures within a cluster. However, 
multiple connections within the system avoid using 
TLS for communication secrecy by default and some 
services do not authenticate their connections when 
they do so. For example, by default kubelet’s 
connections do not utilize a certificate generated by 
the kube-apiserver, but rather an unvalidated 
self-signed one. 
Secrets 
Management 
 
Adequate  kube-apiserver is the heart of all information flow 
within a cluster: all information must be passed 
through and processed by the kube-apiserver. For 
the most part, secrets are safely handed by the 
kube-apiserver to etcd in a secure fashion. However, 
encryption of secrets is not a default action of the 
server, and must be configured by a command line 
switch, providing the perception of security, rather 
than actual security to the system. 
Networking 
 
 
Weak  kube-apiserver is a highly-networked component: all 
other components within the cluster communicate 
with it, and it must communicate with external 
services, like webhooks and components’ own health 
reporters. However, there are no controls limiting 
egress and ingress to the kube-apiserver itself, and 
ancillary protections must be used in order to ensure 
that it is not communicating with external third 
parties in a fashion unintended by cluster 
administrators. 
Multi-tenancy 
 
 
Satisfactory 
 
 
kube-apiserver is the arbiter of tenant interactions 
within a cluster. However, the general consensus of 
teams during the assessment was that isolation was 
strong enough for intra-organizational segmentation, 
but not for true multi-tenant situations. For example, 
minimal protections are in place for “noisy neighbor” 
and similar scenarios within a cluster. 
   
etcd 
Control Family  Strength  Description 
Authorization 
 
 
Not Applicable 
 
 
etcd, as deployed by Kubernetes, does not support 
authorization to separate out user actions. It 
should only be accessed by kube-apiserver and 
components of similar sensitivity. 
Authentication  Satisfactory  etcd can be configured to use two-way (or 
client-side) TLS as an authentication mechanism. 
However, as it is intended to be run from its own 
cluster accessible only to kube-apiserver(s), minimal 
authentication requirements are needed other than 
network segmentation. 
Cryptography  Not Applicable 
 
 
etcd does not store data encrypted at rest, and 
instead relies on kube-apiserver to enforce 
cryptographic constraints. However, 
recommendations are made within the report to 
strengthen cryptographically-secure hashing 
operations within file system operations, such as 
the Write-Ahead Log (WAL). 
Secrets 
Management 
 
 
Not Applicable 
 
 
While etcd stores secrets for the cluster, etcd only 
processes credentials sufficient to communicate 
with kube-apiserver. All other secrets are handled 
by kube-apiserver itself, and merely stored within 
etcd. 
Networking 
 
 
Not Applicable  Any etcd process is intended to be segmented by 
network and security controls from the rest of the 
Kubernetes cluster. These controls are external to 
etcd, and thus outside of the scope of this review. 
Multi-tenancy 
 
 
Not Applicable 
 
 
etcd maintains no awareness of multiple tenants 
within the system, which is instead handled by 
kube-apiserver. 
   
Kube-scheduler 
Control Family  Strength  Description 
Authorization 
 
 
Not Applicable 
 
 
kube-scheduler includes concepts that must be 
restricted by role or attribute to specific users. 
However, enforcement is the domain of the 
kube-apiserver, rather than kube-scheduler. 
Authentication 
 
 
Not Applicable 
 
 
kube-scheduler does not handle authentication 
directly, but rather relies on kube-apiserver to be 
the arbiter of authentication. The sole item of 
authentication is the handling of client credentials, 
which are handled in the standard way: credentials 
are passed in via command line argument to the 
kube-scheduler binary on initial execution. 
Cryptography 
 
 
Not Applicable 
 
 
kube-scheduler does not handle cryptography 
directly, but rather relies on kube-apiserver to be 
the arbiter of cryptography. 
Secrets 
Management 
 
 
Not Applicable 
 
 
kube-scheduler does not handle secrets directly, 
but rather relies on kube-apiserver to be the arbiter 
for their correct storage. The sole exception is 
authentication credentials, which are passed in via 
command line argument to the binary on initial 
execution, and is a general finding in Kubernetes as 
a whole, rather than specific to kube-scheduler. 
Networking 
 
 
Adequate 
 
 
kube-scheduler should mainly communicate with 
kube-apiserver, and thus minimal controls are 
required. However, ingress and egress controls are 
maintained externally to kube-scheduler. Attackers 
may be able to access health reporting and related 
information from internal positions within the 
cluster. 
Multi-tenancy  Satisfactory 
 
kube-scheduler makes heavy use of namespaces 
and other multi-tenant items (such as Pods for 
isolation boundaries, and RBAC for authorization 
controls) when scheduling cluster workloads. 
However, attackers may be able to abuse items 
such as anti-affinity within the cluster to control 
more than their fair share of cluster resources. 
 
 
kube-controller-manager and cloud-controller-manager 
Control Family  Strength  Description 
Authorization  Adequate  KCM and CCM are actually a passel of components 
with various levels of authority. Items such as 
service account controller have permission to write 
to their policies, which may be used to escalate 
privileges. Additionally, further segmentation 
should be added to separate out sensitive 
functionality from functionality at a lower privilege 
level, so as to ensure that sensitive functions are 
not maliciously or mistakenly interacted with by 
other components. 
Authentication  Not Applicable  KCM and CCM do not handle authentication directly, 
but rather rely on kube-apiserver to be the arbiter 
of authentication. 
Cryptography 
 
Not Applicable  KCM and CCM do not handle cryptography directly, 
but rather rely on kube-apiserver to be the arbiter 
of cryptography. 
Secrets 
Management 
Weak  KCM and CCM handle a wide number of secrets, 
which may be shared with the KCM and CCM 
systems by various means. These include 
environment variables, command-line arguments, 
and Kubernetes secrets. However, controls are 
diffuse, being written in situ for each KCM or CCM 
component. 
Networking  Adequate  KCM and CCM must be able to talk to a large 
number of external-to-the-cluster components, 
such as cloud providers’ infrastructure. However, 
controls themselves are diffuse, and implemented 
in situ within each KCM or CCM module.  
Multi-tenancy  Not Applicable  KCM and CCM do not directly handle multi-tenant 
isolation. This could be problematic going forward, 
as KCM and CCM components could interact with 
namespaces that were not intended to have access 
to cloud or other provider boundaries. 
 
kubelet 
Control Family  Strength  Description 
Authorization  Strong  Unless configured improperly, kubelet delegates all 
authorization requests to the kube-apiserver(s) of 
the cluster. This allows all requests that must 
access privileged information served by the 
kubelet’s HTTP(S) servers to be authorized by the 
central authority within the system. 
Authentication  Strong  Unless configured improperly, kubelet also 
delegates all authentication requests to the 
kube-apiserver(s) of the cluster. This allows all 
requests that must access privileged information 
served by the kubelet’s HTTP(S) servers to be 
authenticated by the central authority within the 
system. 
Cryptography  Not Applicable 
 
kubelet does not handle cryptography directly, but 
rather relies on kube-apiserver to be the arbiter of 
cryptography. 
Secrets 
Management 
 
 
Adequate  kubelet is, like kube-apiserver, uniquely privileged 
within the system to see a large amount of secret 
information in an unencrypted form. For the most 
part, this information is handled safely with strong 
controls. However, bootstrap certificates are 
written unencrypted to the file system, and are not 
removed automatically. 
Networking  Weak  kubelet includes a large number of services that are 
neither ingress-restricted nor controlled by 
delegated authentication. This is problematic as 
these services reveal information such as Pod 
specifications to any attacker capable of accessing 
the port. 
Multi-tenancy 
 
 
Not Applicable 
 
kubelet does not handle multi-tenancy directly, but 
rather relies on kube-apiserver to be the arbiter of 
multi-tenant isolation. 
   
kube-proxy 
Control Family  Strength  Description 
Authorization 
 
 
Not Applicable 
 
 
kube-proxy does not handle authorization directly, 
but rather relies on kube-apiserver to be the arbiter 
of authorization. 
Authentication 
 
 
Not Applicable 
 
 
kube-proxy does not handle authentication directly, 
but rather relies on kube-apiserver to be the arbiter 
of authentication. 
Cryptography  Not Applicable 
 
 
kube-proxy does not handle cryptography directly, 
nor does it need access to sensitive information in 
general. 
Secrets 
Management 
 
Not Applicable 
 
 
kube-proxy does not handle secrets directly, but 
rather relies on kube-apiserver to be the arbiter for 
their correct storage. The sole exception is 
authentication credentials, which are passed in via 
command-line arguments to the binary on initial 
execution. This is a general finding for Kubernetes 
as a whole, rather than specific to kube-proxy. 
Networking 
 
Strong  kube-proxy has strong, centralized controls that 
ensure correct interaction with both the Linux 
kernel (via iptables or ivps) and the networking 
configuration specified by cluster clients. 
Multi-tenancy  Not Applicable 
 
 
kube-proxy does not handle multi-tenancy directly, 
but rather relies on kube-apiserver to be the arbiter 
of multi-tenant isolation. 
   
Container Runtime 
Control Family  Strength  Description 
Authorization  Not Applicable  Container Runtime does not handle authorization 
directly, but rather relies on kube-apiserver and 
kubelet to be the arbiters of authorization. 
Authentication  Satisfactory  Container Runtime largely relies on kube-apiserver 
and kubelet to be the arbiter of authentication. 
However, there is a single control that relies on a 
slightly weakened authentication mechanism with 
a short lifetime, which slightly impacts the strength 
of the authentication control. 
Cryptography  Not Applicable  Container Runtime does not handle cryptography 
directly, but rather relies on kube-apiserver and 
kubelet to be the arbiters of cryptography. 
Secrets 
Management 
Adequate  Container Runtime largely relies on kubelet to 
handle secrets. However, authenticated Pod 
repositories’ credentials are exposed to the wider 
host, despite being secret within the Pod 
specification itself.  
Networking  Adequate  Container Runtime is responsible for handling 
image retrieval within the cluster. However, it does 
not have egress filtering, which could be used to 
impact the cluster itself, especially when HTTP is 
used. 
Multi-tenancy  Not Applicable  Container Runtime does not handle multi-tenancy 
directly, but rather relies on kube-apiserver and 
kubelet to be the arbiters of multi-tenant isolation. 
   
