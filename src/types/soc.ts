export type UserRole =
  | 'super_admin'
  | 'org_admin'
  | 'soc_manager'
  | 'security_analyst'
  | 'read_only_auditor';

export type DataMode = 'demo' | 'live';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational';

export type AlertStatus =
  | 'open'
  | 'acknowledged'
  | 'escalated'
  | 'false_positive'
  | 'closed';

export type IncidentStatus =
  | 'new'
  | 'investigating'
  | 'contained'
  | 'resolved'
  | 'closed';

export type IncidentPriority = 'p1' | 'p2' | 'p3' | 'p4';

export type CaseStatus = 'open' | 'in_progress' | 'pending_review' | 'closed';

export type RemediationStatus =
  | 'open'
  | 'in_progress'
  | 'mitigated'
  | 'patched'
  | 'accepted_risk';

export type AssetType =
  | 'desktop'
  | 'laptop'
  | 'windows_server'
  | 'linux_server'
  | 'network_device'
  | 'cloud_resource';

export type IntegrationProvider =
  | 'wazuh'
  | 'suricata'
  | 'opensearch'
  | 'mitre'
  | 'threat_intel'
  | 'email';

export interface SocUser {
  uid: string;
  email: string;
  displayName: string;
  orgId: string;
  orgName: string;
  role: UserRole;
  department: string;
  authProvider: 'google' | 'password' | 'demo';
  emailVerified: boolean;
}

export interface SecurityEvent {
  id: string;
  orgId: string;
  eventCode: string;
  source: 'Wazuh' | 'Suricata' | 'OpenSearch' | 'Active Directory' | 'CloudTrail' | 'Firewall';
  category: 'Brute Force' | 'Malware' | 'Phishing' | 'Exploitation' | 'Suspicious Network' | 'Authentication' | 'File Integrity' | 'DNS Anomaly';
  severity: Severity;
  sourceIp: string;
  destinationIp: string;
  sourceCountry?: string;
  destinationCountry?: string;
  hostname: string;
  message: string;
  mitreTechnique?: string;
  protocol?: string;
  port?: number;
  rawPayload?: Record<string, string | number | boolean>;
  timestamp: string;
  isDemo?: boolean;
}

export interface AlertNote {
  id: string;
  author: string;
  content: string;
  timestamp: string;
}

export interface AlertItem {
  id: string;
  orgId: string;
  alertCode: string;
  title: string;
  description: string;
  severity: Severity;
  status: AlertStatus;
  sourceIp: string;
  destinationIp: string;
  affectedAsset: string;
  detectionRule: string;
  mitreTechnique: string;
  assignedAnalyst: string;
  notes: AlertNote[];
  timestamp: string;
  updatedAt: string;
  isDemo?: boolean;
}

export interface IncidentTimelineEntry {
  id: string;
  timestamp: string;
  author: string;
  action: string;
  details: string;
}

export interface EvidenceAttachment {
  id: string;
  filename: string;
  sha256: string;
  sizeBytes: number;
  uploadedBy: string;
  uploadedAt: string;
  notes: string;
}

export interface IncidentItem {
  id: string;
  orgId: string;
  incidentCode: string;
  title: string;
  description: string;
  severity: Exclude<Severity, 'informational'>;
  priority: IncidentPriority;
  status: IncidentStatus;
  assignedAnalyst: string;
  sourceAlertId?: string;
  affectedAssets: string[];
  mitreTechniques: string[];
  rootCause: string;
  resolutionNotes: string;
  closureReport: string;
  timeline: IncidentTimelineEntry[];
  evidence: EvidenceAttachment[];
  comments: AlertNote[];
  createdAt: string;
  updatedAt: string;
  isDemo?: boolean;
}

export interface InvestigationCase {
  id: string;
  orgId: string;
  caseCode: string;
  title: string;
  summary: string;
  status: CaseStatus;
  assignedAnalyst: string;
  attachedAlertIds: string[];
  evidence: EvidenceAttachment[];
  comments: AlertNote[];
  timeline: IncidentTimelineEntry[];
  findings: string;
  createdAt: string;
  updatedAt: string;
  isDemo?: boolean;
}

export interface EndpointAgent {
  id: string;
  orgId: string;
  agentCode: string;
  hostname: string;
  platform: 'windows' | 'linux' | 'server';
  os: string;
  ipAddress: string;
  status: 'active' | 'disconnected' | 'pending' | 'never_connected';
  version: string;
  lastCheckIn: string;
  cpuPercent: number;
  memoryPercent: number;
  fimEventsCount: number;
  malwareAlertsCount: number;
  vulnerabilitiesCount: number;
  recentActivity: { timestamp: string; event: string; severity: Severity }[];
  isDemo?: boolean;
}

export interface NetworkWatchEvent {
  id: string;
  timestamp: string;
  signatureId: string;
  signatureName: string;
  category: 'IDS Signature' | 'Port Scan' | 'DNS Anomaly' | 'Suspicious Connection' | 'Protocol Violation';
  severity: Severity;
  sourceIp: string;
  sourcePort: number;
  destinationIp: string;
  destinationPort: number;
  protocol: 'TCP' | 'UDP' | 'DNS' | 'TLS' | 'HTTP' | 'ICMP';
  dnsQuery?: string;
  bytesTransferred: number;
  action: 'alert' | 'observed' | 'blocked_by_firewall';
  isDemo?: boolean;
}

export interface ThreatIndicator {
  id: string;
  orgId: string;
  indicatorType: 'ip' | 'domain' | 'sha256' | 'url';
  value: string;
  classification: string;
  confidence: number;
  severity: Exclude<Severity, 'informational'>;
  provider: string;
  threatActor?: string;
  malwareFamily?: string;
  mitreTechnique: string;
  lastSeen: string;
  isDemo?: boolean;
}

export interface ThreatLookupResult {
  query: string;
  indicatorType: 'ip' | 'domain' | 'sha256';
  status: 'verified_live' | 'demo_data' | 'not_configured' | 'not_found' | 'error';
  provider: string;
  checkedAt: string;
  reputation?: 'malicious' | 'suspicious' | 'benign' | 'unknown';
  confidence?: number;
  classification?: string;
  threatActor?: string;
  mitreTechnique?: string;
  summary: string;
}

export interface VulnerabilityItem {
  id: string;
  orgId: string;
  cveId: string;
  software: string;
  affectedAssets: string[];
  cvssScore: number;
  severity: Exclude<Severity, 'informational'>;
  remediationStatus: RemediationStatus;
  patchRecommendation: string;
  publishedDate: string;
  updatedAt: string;
  isDemo?: boolean;
}

export interface AssetItem {
  id: string;
  orgId: string;
  assetCode: string;
  hostname: string;
  assetType: AssetType;
  ipAddress: string;
  macAddress: string;
  os: string;
  owner: string;
  department: string;
  location: string;
  criticality: Exclude<Severity, 'informational'>;
  monitoringStatus: 'active' | 'degraded' | 'offline' | 'unmonitored';
  lastSeen: string;
  isDemo?: boolean;
}

export interface PlaybookActionStep {
  id: string;
  type:
    | 'send_email_notification'
    | 'escalate_alert'
    | 'create_incident'
    | 'assign_analyst'
    | 'request_analyst_approval'
    | 'propose_ip_block'
    | 'propose_account_disable'
    | 'propose_host_isolation';
  label: string;
  highImpact: boolean;
  configSummary: string;
}

export interface PlaybookItem {
  id: string;
  orgId: string;
  name: string;
  description: string;
  triggerType:
    | 'suspicious_login'
    | 'brute_force_alert'
    | 'malware_detection'
    | 'critical_vulnerability'
    | 'manual';
  triggerCondition: string;
  enabled: boolean;
  requiresApproval: boolean;
  actions: PlaybookActionStep[];
  lastRunAt?: string;
  isDemo?: boolean;
}

export interface PlaybookRunItem {
  id: string;
  orgId: string;
  playbookId: string;
  playbookName: string;
  triggeredBy: string;
  targetSummary: string;
  status: 'pending_approval' | 'approved' | 'completed' | 'rejected' | 'failed';
  requiresApproval: boolean;
  approvedBy?: string;
  startedAt: string;
  completedAt?: string;
  logs: string[];
  errorMessage?: string;
  isDemo?: boolean;
}

export interface AuditLogEntry {
  id: string;
  orgId: string;
  actorUid: string;
  actorName: string;
  actorRole: UserRole;
  action: string;
  resourceType: string;
  resourceId: string;
  details: string;
  ipAddress: string;
  timestamp: string;
  isDemo?: boolean;
}

export interface IntegrationConfigItem {
  provider: IntegrationProvider;
  name: string;
  category: string;
  description: string;
  endpoint: string;
  status: 'connected' | 'not_configured' | 'error';
  envVarsRequired: string[];
  configuredEnvVars: string[];
  lastSyncAt: string | null;
  lastError: string | null;
  errorLogs: { timestamp: string; message: string }[];
  latencyMs?: number;
}

export interface ReportRecord {
  id: string;
  orgId: string;
  title: string;
  category:
    | 'daily'
    | 'weekly'
    | 'monthly'
    | 'incident'
    | 'vulnerability'
    | 'asset'
    | 'threat_intel'
    | 'analyst_activity';
  dateRange: string;
  generatedBy: string;
  generatedAt: string;
  summary: string;
  metrics: Record<string, number | string>;
  isDemo?: boolean;
}

export interface AttackFlow {
  id: string;
  sourceCountry: string;
  sourceCity: string;
  sourceCoords: [number, number]; // [lon, lat]
  destCountry: string;
  destCity: string;
  destCoords: [number, number]; // [lon, lat]
  attackType: 'Brute Force' | 'Malware' | 'Phishing' | 'Exploitation' | 'Suspicious Network';
  severity: Exclude<Severity, 'informational'>;
  sourceIp: string;
  destinationIp: string;
  eventsCount: number;
  timestamp: string;
  mitreTechnique: string;
  isDemo?: boolean;
}

export interface SystemHealthService {
  id: string;
  name: string;
  status: 'healthy' | 'degraded' | 'not_configured' | 'offline';
  detail: string;
  latencyMs?: number;
}

export interface SavedSiemQuery {
  id: string;
  name: string;
  query: string;
  createdBy: string;
  createdAt: string;
}
