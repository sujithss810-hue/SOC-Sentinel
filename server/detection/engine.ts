import type { SecurityEvent, Severity } from '../../src/types/soc';

export interface DetectionMatch {
  ruleId: string;
  ruleName: string;
  severity: Severity;
  mitreTechnique: string;
  recommendedAction: string;
}

interface DetectionRule {
  id: string;
  name: string;
  severity: Severity;
  mitreTechnique: string;
  recommendedAction: string;
  match: (ev: SecurityEvent) => boolean;
}

const DETECTION_RULES: DetectionRule[] = [
  {
    id: 'RULE-BRUTE-001',
    name: 'High-Velocity Credential Spray / Brute Force',
    severity: 'critical',
    mitreTechnique: 'T1110.003',
    recommendedAction: 'Escalate to Tier-2 and request analyst approval for perimeter IP block.',
    match: (ev) =>
      ev.category === 'Brute Force' ||
      /brute\s*force|password\s*spray|failed\s+kerberos/i.test(ev.message),
  },
  {
    id: 'RULE-EXPL-002',
    name: 'Edge Appliance Exploitation Signature',
    severity: 'critical',
    mitreTechnique: 'T1190',
    recommendedAction: 'Create P1 incident, verify firmware build, and inspect lateral flow logs.',
    match: (ev) =>
      ev.category === 'Exploitation' || /cve-\d{4}-\d+|out-of-bounds|rce|exploit/i.test(ev.message),
  },
  {
    id: 'RULE-MAL-003',
    name: 'Obfuscated Script / Malware Stager Execution',
    severity: 'high',
    mitreTechnique: 'T1059.001',
    recommendedAction: 'Review process tree on endpoint and queue host isolation approval request.',
    match: (ev) =>
      ev.category === 'Malware' || /powershell.*-enc|cobalt|macro|dropper/i.test(ev.message),
  },
  {
    id: 'RULE-DNS-004',
    name: 'High-Entropy DNS Tunneling / C2 Beacon',
    severity: 'medium',
    mitreTechnique: 'T1071.004',
    recommendedAction: 'Inspect outbound DNS TXT queries and correlate with Threat Intelligence feed.',
    match: (ev) =>
      ev.category === 'DNS Anomaly' || /dns\s*tunnel|high-entropy\s+txt|beacon/i.test(ev.message),
  },
  {
    id: 'RULE-FIM-005',
    name: 'Critical System File Integrity Modification',
    severity: 'high',
    mitreTechnique: 'T1098.004',
    recommendedAction: 'Verify against approved ITSM change window and compare file checksums.',
    match: (ev) =>
      ev.category === 'File Integrity' || /sshd_config|checksum\s+mismatch|shadow|sudoers/i.test(ev.message),
  },
];

export function evaluateEventAgainstRules(event: SecurityEvent): DetectionMatch[] {
  return DETECTION_RULES.filter((rule) => rule.match(event)).map((rule) => ({
    ruleId: rule.id,
    ruleName: rule.name,
    severity: rule.severity,
    mitreTechnique: rule.mitreTechnique,
    recommendedAction: rule.recommendedAction,
  }));
}

export const MITRE_ATTACK_CATALOG = [
  { id: 'T1110.003', tactic: 'Credential Access', name: 'Brute Force: Password Spraying', coverage: 'Wazuh + AD SIEM' },
  { id: 'T1190', tactic: 'Initial Access', name: 'Exploit Public-Facing Application', coverage: 'Suricata IDS + WAF' },
  { id: 'T1059.001', tactic: 'Execution', name: 'Command and Scripting Interpreter: PowerShell', coverage: 'Wazuh EDR' },
  { id: 'T1566.001', tactic: 'Initial Access', name: 'Phishing: Spearphishing Attachment', coverage: 'Mail Gateway + EDR' },
  { id: 'T1071.004', tactic: 'Command and Control', name: 'Application Layer Protocol: DNS', coverage: 'Suricata DNS' },
  { id: 'T1098.004', tactic: 'Persistence', name: 'Account Manipulation: SSH Authorized Keys / Config', coverage: 'Wazuh FIM' },
  { id: 'T1046', tactic: 'Discovery', name: 'Network Service Discovery', coverage: 'Suricata + Firewall' },
  { id: 'T1078.004', tactic: 'Defense Evasion', name: 'Valid Accounts: Cloud Accounts', coverage: 'CloudTrail SIEM' },
];
