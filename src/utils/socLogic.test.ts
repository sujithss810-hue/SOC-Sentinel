import test from 'node:test';
import assert from 'node:assert/strict';
import {
  calculateAssetRiskPriorities,
  canTransitionIncidentStatus,
  filterSecurityEvents,
  formatExportCsv,
  hasPermission,
  parseSiemQuery,
  requiresAnalystApproval,
  validateAssetInput,
} from './socLogic';
import type { AssetItem, SecurityEvent, VulnerabilityItem } from '../types/soc';

test('RBAC permissions isolate read_only_auditor from mutations', () => {
  assert.equal(hasPermission('read_only_auditor', 'read:all'), true);
  assert.equal(hasPermission('read_only_auditor', 'triage:alerts'), false);
  assert.equal(hasPermission('read_only_auditor', 'manage:assets'), false);
  assert.equal(hasPermission('security_analyst', 'triage:alerts'), true);
  assert.equal(hasPermission('security_analyst', 'approve:playbooks'), false);
  assert.equal(hasPermission('soc_manager', 'approve:playbooks'), true);
  assert.equal(hasPermission('org_admin', 'manage:integrations'), true);
});

test('Incident state machine locks closed incidents for non-admins', () => {
  assert.equal(canTransitionIncidentStatus('new', 'investigating', 'security_analyst'), true);
  assert.equal(canTransitionIncidentStatus('closed', 'investigating', 'security_analyst'), false);
  assert.equal(canTransitionIncidentStatus('closed', 'investigating', 'org_admin'), true);
  assert.equal(canTransitionIncidentStatus('new', 'investigating', 'read_only_auditor'), false);
});

test('SIEM query parser extracts structured tokens and filters events accurately', () => {
  const parsed = parseSiemQuery('severity:critical ip:185.220.101.4 host:dc-01 brute');
  assert.equal(parsed.severity, 'critical');
  assert.equal(parsed.ip, '185.220.101.4');
  assert.equal(parsed.host, 'dc-01');
  assert.deepEqual(parsed.freeText, ['brute']);

  const events: SecurityEvent[] = [
    {
      id: 'ev-1',
      orgId: 'org-1',
      eventCode: 'EVT-9001',
      source: 'Wazuh',
      category: 'Brute Force',
      severity: 'critical',
      sourceIp: '185.220.101.4',
      destinationIp: '10.10.2.5',
      hostname: 'dc-01.corp.local',
      message: 'Repeated Kerberos brute force attempts detected',
      mitreTechnique: 'T1110',
      timestamp: '2026-12-10T22:00:00.000Z',
    },
    {
      id: 'ev-2',
      orgId: 'org-1',
      eventCode: 'EVT-9002',
      source: 'Suricata',
      category: 'DNS Anomaly',
      severity: 'medium',
      sourceIp: '10.10.4.19',
      destinationIp: '8.8.8.8',
      hostname: 'ws-fin-09',
      message: 'High entropy DNS tunneling query',
      mitreTechnique: 'T1071.004',
      timestamp: '2026-12-10T21:00:00.000Z',
    },
  ];

  const matched = filterSecurityEvents(events, {
    query: 'severity:critical ip:185.220.101.4 brute',
  });
  assert.equal(matched.length, 1);
  assert.equal(matched[0].id, 'ev-1');
});

test('SOAR high-impact actions always require analyst approval', () => {
  assert.equal(
    requiresAnalystApproval([
      {
        id: 's1',
        type: 'send_email_notification',
        label: 'Email SOC team',
        highImpact: false,
        configSummary: 'Notify soc@company.com',
      },
    ]),
    false,
  );
  assert.equal(
    requiresAnalystApproval([
      {
        id: 's2',
        type: 'propose_host_isolation',
        label: 'Isolate endpoint',
        highImpact: true,
        configSummary: 'Requires analyst authorization',
      },
    ]),
    true,
  );
});

test('Asset risk prioritization weights criticality and open CVSS scores', () => {
  const assets: AssetItem[] = [
    {
      id: 'a1',
      orgId: 'org-1',
      assetCode: 'AST-001',
      hostname: 'prod-db-01',
      assetType: 'linux_server',
      ipAddress: '10.0.1.10',
      macAddress: '00:1A:2B:3C:4D:5E',
      os: 'Ubuntu 22.04',
      owner: 'Infra',
      department: 'Engineering',
      location: 'us-east-1',
      criticality: 'critical',
      monitoringStatus: 'active',
      lastSeen: '2026-12-10T22:00:00.000Z',
    },
    {
      id: 'a2',
      orgId: 'org-1',
      assetCode: 'AST-002',
      hostname: 'dev-laptop-12',
      assetType: 'laptop',
      ipAddress: '10.0.5.42',
      macAddress: '00:1A:2B:3C:4D:99',
      os: 'Windows 11',
      owner: 'Dev',
      department: 'Engineering',
      location: 'Remote',
      criticality: 'low',
      monitoringStatus: 'active',
      lastSeen: '2026-12-10T22:00:00.000Z',
    },
  ];
  const vulns: VulnerabilityItem[] = [
    {
      id: 'v1',
      orgId: 'org-1',
      cveId: 'CVE-2024-6387',
      software: 'OpenSSH 9.2',
      affectedAssets: ['prod-db-01'],
      cvssScore: 8.1,
      severity: 'high',
      remediationStatus: 'open',
      patchRecommendation: 'Upgrade to OpenSSH 9.8p1',
      publishedDate: '2024-07-01',
      updatedAt: '2026-12-10T22:00:00.000Z',
    },
  ];

  const ranked = calculateAssetRiskPriorities(assets, vulns);
  assert.equal(ranked[0].hostname, 'prod-db-01');
  assert.ok(ranked[0].riskScore > ranked[1].riskScore);
});

test('Asset validation rejects invalid IPs and empty fields, and CSV export neutralizes formulas', () => {
  const invalid = validateAssetInput({
    hostname: 'a',
    ipAddress: '999.999.1.1',
    os: '',
    owner: '',
    department: '',
    location: '',
  });
  assert.equal(invalid.valid, false);
  assert.ok(invalid.errors.hostname);
  assert.ok(invalid.errors.ipAddress);

  const csv = formatExportCsv(
    [{ name: '=CMD|calc', host: 'srv-01' }],
    [
      { key: 'name', label: 'Alert' },
      { key: 'host', label: 'Host' },
    ],
  );
  assert.equal(csv.includes("'=CMD|calc"), true);
});
