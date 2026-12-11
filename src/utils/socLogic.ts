import type {
  AssetItem,
  IncidentStatus,
  PlaybookActionStep,
  SecurityEvent,
  Severity,
  UserRole,
  VulnerabilityItem,
} from '../types/soc';

export type SocPermission =
  | 'read:all'
  | 'triage:alerts'
  | 'manage:incidents'
  | 'manage:cases'
  | 'manage:assets'
  | 'delete:assets'
  | 'manage:playbooks'
  | 'approve:playbooks'
  | 'manage:integrations'
  | 'manage:users'
  | 'export:reports';

const ROLE_PERMISSION_MAP: Record<UserRole, SocPermission[]> = {
  super_admin: [
    'read:all',
    'triage:alerts',
    'manage:incidents',
    'manage:cases',
    'manage:assets',
    'delete:assets',
    'manage:playbooks',
    'approve:playbooks',
    'manage:integrations',
    'manage:users',
    'export:reports',
  ],
  org_admin: [
    'read:all',
    'triage:alerts',
    'manage:incidents',
    'manage:cases',
    'manage:assets',
    'delete:assets',
    'manage:playbooks',
    'approve:playbooks',
    'manage:integrations',
    'manage:users',
    'export:reports',
  ],
  soc_manager: [
    'read:all',
    'triage:alerts',
    'manage:incidents',
    'manage:cases',
    'manage:assets',
    'delete:assets',
    'manage:playbooks',
    'approve:playbooks',
    'export:reports',
  ],
  security_analyst: [
    'read:all',
    'triage:alerts',
    'manage:incidents',
    'manage:cases',
    'manage:assets',
    'export:reports',
  ],
  read_only_auditor: ['read:all', 'export:reports'],
};

export function hasPermission(role: UserRole, permission: SocPermission): boolean {
  return ROLE_PERMISSION_MAP[role]?.includes(permission) ?? false;
}

export function getRoleLabel(role: UserRole): string {
  switch (role) {
    case 'super_admin':
      return 'Super Administrator';
    case 'org_admin':
      return 'Organization Administrator';
    case 'soc_manager':
      return 'SOC Manager';
    case 'security_analyst':
      return 'Security Analyst';
    case 'read_only_auditor':
      return 'Read-Only Auditor';
  }
}

const VALID_INCIDENT_TRANSITIONS: Record<IncidentStatus, IncidentStatus[]> = {
  new: ['investigating', 'contained', 'closed'],
  investigating: ['contained', 'resolved', 'closed'],
  contained: ['investigating', 'resolved', 'closed'],
  resolved: ['investigating', 'closed'],
  closed: [],
};

export function canTransitionIncidentStatus(
  current: IncidentStatus,
  next: IncidentStatus,
  role: UserRole,
): boolean {
  if (current === next) return true;
  if (!hasPermission(role, 'manage:incidents')) return false;
  if (current === 'closed') {
    return role === 'super_admin' || role === 'org_admin';
  }
  return VALID_INCIDENT_TRANSITIONS[current].includes(next);
}

export interface ParsedSiemQuery {
  ip?: string;
  host?: string;
  severity?: Severity;
  source?: string;
  eventId?: string;
  mitre?: string;
  freeText: string[];
}

export function parseSiemQuery(raw: string): ParsedSiemQuery {
  const result: ParsedSiemQuery = { freeText: [] };
  const tokens = raw
    .trim()
    .split(/\s+/)
    .filter(Boolean);

  for (const token of tokens) {
    const colonIdx = token.indexOf(':');
    if (colonIdx > 0) {
      const key = token.slice(0, colonIdx).toLowerCase();
      const value = token.slice(colonIdx + 1).replace(/^"|"$/g, '').trim();
      if (!value) continue;
      if (key === 'ip' || key === 'src' || key === 'dst') result.ip = value;
      else if (key === 'host' || key === 'hostname') result.host = value;
      else if (
        key === 'severity' &&
        ['critical', 'high', 'medium', 'low', 'informational'].includes(value.toLowerCase())
      ) {
        result.severity = value.toLowerCase() as Severity;
      } else if (key === 'source') result.source = value;
      else if (key === 'event' || key === 'event_id' || key === 'id') result.eventId = value;
      else if (key === 'mitre') result.mitre = value;
      else result.freeText.push(token.toLowerCase());
    } else {
      result.freeText.push(token.toLowerCase());
    }
  }
  return result;
}

export interface SiemFilterOptions {
  query?: string;
  severity?: Severity | 'all';
  source?: string;
  ip?: string;
  hostname?: string;
  eventId?: string;
  timeRangeHours?: number;
  nowMs?: number;
}

export function filterSecurityEvents(
  events: SecurityEvent[],
  options: SiemFilterOptions,
): SecurityEvent[] {
  const parsed = parseSiemQuery(options.query || '');
  const now = options.nowMs ?? Date.now();
  const cutoffMs =
    options.timeRangeHours && options.timeRangeHours > 0
      ? now - options.timeRangeHours * 3600 * 1000
      : 0;

  return events.filter((ev) => {
    if (cutoffMs > 0) {
      const ts = Date.parse(ev.timestamp);
      if (!Number.isNaN(ts) && ts < cutoffMs) return false;
    }

    const sevFilter = options.severity && options.severity !== 'all' ? options.severity : parsed.severity;
    if (sevFilter && ev.severity !== sevFilter) return false;

    const srcFilter = (options.source && options.source !== 'all' ? options.source : parsed.source)?.toLowerCase();
    if (srcFilter && !ev.source.toLowerCase().includes(srcFilter)) return false;

    const ipFilter = (options.ip || parsed.ip)?.toLowerCase();
    if (
      ipFilter &&
      !ev.sourceIp.toLowerCase().includes(ipFilter) &&
      !ev.destinationIp.toLowerCase().includes(ipFilter)
    ) {
      return false;
    }

    const hostFilter = (options.hostname || parsed.host)?.toLowerCase();
    if (hostFilter && !ev.hostname.toLowerCase().includes(hostFilter)) return false;

    const idFilter = (options.eventId || parsed.eventId)?.toLowerCase();
    if (idFilter && !ev.eventCode.toLowerCase().includes(idFilter) && !ev.id.toLowerCase().includes(idFilter)) {
      return false;
    }

    if (parsed.mitre && !(ev.mitreTechnique || '').toLowerCase().includes(parsed.mitre.toLowerCase())) {
      return false;
    }

    if (parsed.freeText.length > 0) {
      const haystack = `${ev.eventCode} ${ev.source} ${ev.category} ${ev.severity} ${ev.sourceIp} ${ev.destinationIp} ${ev.hostname} ${ev.message} ${ev.mitreTechnique || ''}`.toLowerCase();
      for (const term of parsed.freeText) {
        if (!haystack.includes(term)) return false;
      }
    }

    return true;
  });
}

export function requiresAnalystApproval(actions: PlaybookActionStep[]): boolean {
  const highImpactTypes = new Set([
    'propose_ip_block',
    'propose_account_disable',
    'propose_host_isolation',
    'request_analyst_approval',
  ]);
  return actions.some((a) => a.highImpact || highImpactTypes.has(a.type));
}

export interface AssetRiskPriority {
  hostname: string;
  criticality: AssetItem['criticality'];
  openVulnCount: number;
  maxCvss: number;
  riskScore: number;
}

export function calculateAssetRiskPriorities(
  assets: AssetItem[],
  vulnerabilities: VulnerabilityItem[],
): AssetRiskPriority[] {
  const critWeight: Record<AssetItem['criticality'], number> = {
    critical: 1.5,
    high: 1.25,
    medium: 1.0,
    low: 0.75,
  };

  return assets
    .map((asset) => {
      const openVulns = vulnerabilities.filter(
        (v) =>
          v.remediationStatus !== 'patched' &&
          v.remediationStatus !== 'mitigated' &&
          v.affectedAssets.includes(asset.hostname),
      );
      const maxCvss = openVulns.reduce((max, v) => Math.max(max, v.cvssScore), 0);
      const baseSum = openVulns.reduce((sum, v) => sum + v.cvssScore * 4, 0);
      const riskScore = Math.min(100, Math.round(baseSum * critWeight[asset.criticality]));
      return {
        hostname: asset.hostname,
        criticality: asset.criticality,
        openVulnCount: openVulns.length,
        maxCvss,
        riskScore,
      };
    })
    .sort((a, b) => b.riskScore - a.riskScore);
}

export interface AssetValidationResult {
  valid: boolean;
  errors: Record<string, string>;
}

const IPV4_OR_CIDR_REGEX = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\/(?:[0-9]|[12]\d|3[0-2]))?$/;
const HOSTNAME_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9.-]{1,118}$/;

export function validateAssetInput(input: {
  hostname: string;
  ipAddress: string;
  os: string;
  owner: string;
  department: string;
  location: string;
}): AssetValidationResult {
  const errors: Record<string, string> = {};
  if (!input.hostname.trim() || !HOSTNAME_REGEX.test(input.hostname.trim())) {
    errors.hostname = 'Enter a valid hostname (2–119 letters, digits, dots, or hyphens).';
  }
  if (!input.ipAddress.trim() || !IPV4_OR_CIDR_REGEX.test(input.ipAddress.trim())) {
    errors.ipAddress = 'Enter a valid IPv4 address (e.g. 10.24.8.15).';
  }
  if (input.os.trim().length < 2) {
    errors.os = 'Operating system is required.';
  }
  if (input.owner.trim().length < 2) {
    errors.owner = 'Asset owner is required.';
  }
  if (input.department.trim().length < 2) {
    errors.department = 'Department is required.';
  }
  if (input.location.trim().length < 2) {
    errors.location = 'Location is required.';
  }
  return { valid: Object.keys(errors).length === 0, errors };
}

export function sanitizeCsvCell(val: unknown): string {
  const str = String(val ?? '');
  const formulaSafe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  if (/[",\n\r]/.test(formulaSafe)) {
    return `"${formulaSafe.replace(/"/g, '""')}"`;
  }
  return formulaSafe;
}

export function formatExportCsv<T extends Record<string, unknown>>(
  rows: T[],
  columns: { key: keyof T; label: string }[],
): string {
  const header = columns.map((c) => sanitizeCsvCell(c.label)).join(',');
  const lines = rows.map((row) =>
    columns.map((c) => sanitizeCsvCell(row[c.key])).join(','),
  );
  return [header, ...lines].join('\n');
}
