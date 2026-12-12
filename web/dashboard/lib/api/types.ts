// Named aliases for the generated OpenAPI types (api/openapi/parallelf.v1.yaml).

import type { components } from "./schema.gen";

type Schemas = components["schemas"];

export type Me = Schemas["Me"];
export type Project = Schemas["Project"];
export type ProjectPage = Schemas["ProjectPage"];
export type ProjectCreate = Schemas["ProjectCreate"];
export type SystemStatus = Schemas["SystemStatus"];
export type Component = Schemas["Component"];
export type AIInfo = Schemas["AIInfo"];
export type Capability = Schemas["Capability"];

// Cloud
export type Node = Schemas["Node"];
export type NodeList = Schemas["NodeList"];
export type Resources = Schemas["Resources"];
export type MetricPoint = Schemas["MetricPoint"];
export type Metrics = Schemas["Metrics"];
export type Flavor = Schemas["Flavor"];
export type FlavorList = Schemas["FlavorList"];
export type Template = Schemas["Template"];
export type TemplateList = Schemas["TemplateList"];
export type Network = Schemas["Network"];
export type NetworkList = Schemas["NetworkList"];
export type NetworkCreate = Schemas["NetworkCreate"];
export type NetworkKind = Schemas["NetworkKind"];
export type Workload = Schemas["Workload"];
export type WorkloadList = Schemas["WorkloadList"];
export type WorkloadCreate = Schemas["WorkloadCreate"];
export type WorkloadState = Schemas["WorkloadState"];
export type WorkloadEventList = Schemas["WorkloadEventList"];
export type QuotaStatus = Schemas["QuotaStatus"];
export type AuditEntry = Schemas["AuditEntry"];
export type AuditPage = Schemas["AuditPage"];
export type AuditVerification = Schemas["AuditVerification"];

// VPN
export type VPNGateway = Schemas["VPNGateway"];
export type VPNGatewayList = Schemas["VPNGatewayList"];
export type VPNDevice = Schemas["VPNDevice"];
export type VPNDeviceList = Schemas["VPNDeviceList"];
export type VPNDeviceCreate = Schemas["VPNDeviceCreate"];
export type VPNClientConfig = Schemas["VPNClientConfig"];
export type VPNEnrolment = Schemas["VPNEnrolment"];
export type VPNPolicy = Schemas["VPNPolicy"];
export type VPNPolicyList = Schemas["VPNPolicyList"];
export type VPNPolicyCreate = Schemas["VPNPolicyCreate"];
export type VPNMetrics = Schemas["VPNMetrics"];

// NetGuard
export type NetworkOverview = Schemas["NetworkOverview"];
export type NetworkSensor = Schemas["NetworkSensor"];
export type NetworkSensorList = Schemas["NetworkSensorList"];
export type NetworkEvent = Schemas["NetworkEvent"];
export type NetworkEventPage = Schemas["NetworkEventPage"];
export type NetworkParty = Schemas["NetworkParty"];
export type NetworkAlert = Schemas["NetworkAlert"];
export type NetworkAlertList = Schemas["NetworkAlertList"];
export type NetworkAlertDetail = Schemas["NetworkAlertDetail"];
export type NetworkAlertStatusChange = Schemas["NetworkAlertStatusChange"];
export type NetworkIncident = Schemas["NetworkIncident"];
export type NetworkIncidentList = Schemas["NetworkIncidentList"];
export type NetworkIncidentDetail = Schemas["NetworkIncidentDetail"];
export type NetworkIncidentCreate = Schemas["NetworkIncidentCreate"];
export type NetworkIncidentUpdate = Schemas["NetworkIncidentUpdate"];
export type NetworkEvidence = Schemas["NetworkEvidence"];
export type NetworkEvidenceCreate = Schemas["NetworkEvidenceCreate"];
export type NetworkEvidenceVerification = Schemas["NetworkEvidenceVerification"];
export type NetworkAsset = Schemas["NetworkAsset"];
export type NetworkAssetList = Schemas["NetworkAssetList"];
export type NetworkScope = Schemas["NetworkScope"];
export type NetworkScopeList = Schemas["NetworkScopeList"];
export type NetworkScopeCreate = Schemas["NetworkScopeCreate"];

// Security Lab
export type LabTarget = Schemas["LabTarget"];
export type LabTargetList = Schemas["LabTargetList"];
export type LabIsolationCheck = Schemas["LabIsolationCheck"];
export type LabWorkload = Schemas["LabWorkload"];
export type LabEnvironment = Schemas["LabEnvironment"];
export type LabEnvironmentList = Schemas["LabEnvironmentList"];
export type LabEnvironmentCreate = Schemas["LabEnvironmentCreate"];
export type LabExperiment = Schemas["LabExperiment"];
export type LabExperimentList = Schemas["LabExperimentList"];
export type LabExperimentDetail = Schemas["LabExperimentDetail"];
export type LabExperimentCreate = Schemas["LabExperimentCreate"];
export type LabExperimentUpdate = Schemas["LabExperimentUpdate"];
export type LabFinding = Schemas["LabFinding"];
export type LabFindingList = Schemas["LabFindingList"];
export type LabFindingCreate = Schemas["LabFindingCreate"];
export type LabFindingUpdate = Schemas["LabFindingUpdate"];

// AI Investigator
export type AIUsage = Schemas["AIUsage"];
export type AIReport = Schemas["AIReport"];
export type AIValidation = Schemas["AIValidation"];
export type AIStep = Schemas["AIStep"];
export type AIInvestigation = Schemas["AIInvestigation"];
export type AIInvestigationDetail = Schemas["AIInvestigationDetail"];
export type AIInvestigationList = Schemas["AIInvestigationList"];
export type AIInvestigationCreate = Schemas["AIInvestigationCreate"];
export type AIApproval = Schemas["AIApproval"];
