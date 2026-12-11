import type {
  IntegrationConfigItem,
  IntegrationProvider,
  ThreatLookupResult,
} from '../../src/types/soc';
import { DEMO_THREAT_INDICATORS } from '../../src/services/demoData';
import { validateExternalEndpointUrl } from '../middleware/security';

interface ConnectorRuntimeState {
  endpointOverride?: string;
  status: 'connected' | 'not_configured' | 'error';
  lastSyncAt: string | null;
  lastError: string | null;
  latencyMs?: number;
  errorLogs: { timestamp: string; message: string }[];
}

const runtimeState: Record<IntegrationProvider, ConnectorRuntimeState> = {
  wazuh: { status: 'not_configured', lastSyncAt: null, lastError: null, errorLogs: [] },
  suricata: { status: 'not_configured', lastSyncAt: null, lastError: null, errorLogs: [] },
  opensearch: { status: 'not_configured', lastSyncAt: null, lastError: null, errorLogs: [] },
  mitre: {
    status: 'connected',
    lastSyncAt: new Date().toISOString(),
    lastError: null,
    latencyMs: 4,
    errorLogs: [],
  },
  threat_intel: { status: 'not_configured', lastSyncAt: null, lastError: null, errorLogs: [] },
  email: { status: 'not_configured', lastSyncAt: null, lastError: null, errorLogs: [] },
};

const CONNECTOR_META: Record<
  IntegrationProvider,
  {
    name: string;
    category: string;
    description: string;
    envVars: string[];
    defaultEndpointEnv: string;
  }
> = {
  wazuh: {
    name: 'Wazuh SIEM & Endpoint Manager',
    category: 'Endpoint & SIEM',
    description: 'Connects to the Wazuh REST API for agent inventory, FIM alerts, and active vulnerability telemetry.',
    envVars: ['WAZUH_API_URL', 'WAZUH_API_USER', 'WAZUH_API_PASSWORD'],
    defaultEndpointEnv: 'WAZUH_API_URL',
  },
  suricata: {
    name: 'Suricata Network IDS',
    category: 'Network Intrusion Detection',
    description: 'Ingests Suricata EVE JSON alert streams, DNS anomalies, TLS fingerprints, and signature telemetry.',
    envVars: ['SURICATA_API_URL', 'SURICATA_API_KEY'],
    defaultEndpointEnv: 'SURICATA_API_URL',
  },
  opensearch: {
    name: 'OpenSearch SIEM Engine',
    category: 'Log Search & Correlation',
    description: 'Executes distributed SIEM threat hunting queries and index aggregations against OpenSearch clusters.',
    envVars: ['OPENSEARCH_URL', 'OPENSEARCH_USERNAME', 'OPENSEARCH_PASSWORD'],
    defaultEndpointEnv: 'OPENSEARCH_URL',
  },
  mitre: {
    name: 'MITRE ATT&CK Enterprise Framework',
    category: 'Threat Matrix',
    description: 'Built-in Enterprise ATT&CK v15 technique taxonomy with optional TAXII/STIX feed synchronization.',
    envVars: [],
    defaultEndpointEnv: '',
  },
  threat_intel: {
    name: 'Threat Intelligence Provider Adapter',
    category: 'IoC Enrichment',
    description: 'Queries authorized external reputation APIs (e.g. VirusTotal, AbuseIPDB, OTX) via server-side secrets.',
    envVars: ['THREAT_INTEL_PROVIDER', 'THREAT_INTEL_API_URL', 'THREAT_INTEL_API_KEY'],
    defaultEndpointEnv: 'THREAT_INTEL_API_URL',
  },
  email: {
    name: 'Security Email Notification Service',
    category: 'SOAR Alerting',
    description: 'Dispatches analyst escalations, vulnerability advisories, and approval digests via SMTP relay.',
    envVars: ['SMTP_HOST', 'SMTP_PORT', 'SMTP_USER', 'SMTP_PASSWORD'],
    defaultEndpointEnv: 'SMTP_HOST',
  },
};

function getConfiguredEnvVars(envVars: string[]): string[] {
  return envVars.filter((k) => Boolean(process.env[k] && process.env[k]!.trim().length > 0));
}

export function listIntegrations(): IntegrationConfigItem[] {
  return (Object.keys(CONNECTOR_META) as IntegrationProvider[]).map((provider) => {
    const meta = CONNECTOR_META[provider];
    const state = runtimeState[provider];
    const configuredEnvVars = getConfiguredEnvVars(meta.envVars);
    const endpoint =
      state.endpointOverride ||
      (meta.defaultEndpointEnv ? process.env[meta.defaultEndpointEnv] || '' : 'Embedded Enterprise ATT&CK v15');

    return {
      provider,
      name: meta.name,
      category: meta.category,
      description: meta.description,
      endpoint,
      status: state.status,
      envVarsRequired: meta.envVars,
      configuredEnvVars,
      lastSyncAt: state.lastSyncAt,
      lastError: state.lastError,
      errorLogs: state.errorLogs.slice(0, 10),
      latencyMs: state.latencyMs,
    };
  });
}

export function updateIntegrationEndpoint(provider: IntegrationProvider, endpoint: string): IntegrationConfigItem {
  const cleaned = endpoint.trim();
  if (cleaned && provider !== 'mitre' && provider !== 'email') {
    const check = validateExternalEndpointUrl(cleaned);
    if (!check.ok) {
      throw new Error(check.reason);
    }
  }
  runtimeState[provider].endpointOverride = cleaned;
  return listIntegrations().find((i) => i.provider === provider)!;
}

function recordError(provider: IntegrationProvider, message: string): void {
  const now = new Date().toISOString();
  runtimeState[provider].status = 'error';
  runtimeState[provider].lastError = message;
  runtimeState[provider].errorLogs.unshift({ timestamp: now, message });
  runtimeState[provider].errorLogs = runtimeState[provider].errorLogs.slice(0, 15);
}

export async function testIntegrationConnection(
  provider: IntegrationProvider,
  customEndpoint?: string,
): Promise<IntegrationConfigItem> {
  const meta = CONNECTOR_META[provider];
  const configuredEnv = getConfiguredEnvVars(meta.envVars);

  if (provider === 'mitre') {
    runtimeState.mitre.status = 'connected';
    runtimeState.mitre.lastSyncAt = new Date().toISOString();
    runtimeState.mitre.lastError = null;
    runtimeState.mitre.latencyMs = 2;
    return listIntegrations().find((i) => i.provider === 'mitre')!;
  }

  const targetEndpoint =
    (customEndpoint || runtimeState[provider].endpointOverride || process.env[meta.defaultEndpointEnv] || '').trim();

  if (provider === 'email') {
    if (!process.env.SMTP_HOST || !process.env.SMTP_USER || !process.env.SMTP_PASSWORD) {
      runtimeState.email.status = 'not_configured';
      recordError(
        'email',
        'SMTP credentials are not configured in server environment secrets (SMTP_HOST, SMTP_USER, SMTP_PASSWORD).',
      );
      runtimeState.email.status = 'not_configured';
      return listIntegrations().find((i) => i.provider === 'email')!;
    }
    runtimeState.email.status = 'error';
    recordError('email', 'SMTP server configured; live TLS handshake verification requires reachable SMTP relay.');
    return listIntegrations().find((i) => i.provider === 'email')!;
  }

  if (!targetEndpoint) {
    runtimeState[provider].status = 'not_configured';
    const msg = `Endpoint URL not configured. Set ${meta.envVars.join(', ')} in server environment secrets.`;
    runtimeState[provider].lastError = msg;
    runtimeState[provider].errorLogs.unshift({ timestamp: new Date().toISOString(), message: msg });
    return listIntegrations().find((i) => i.provider === provider)!;
  }

  const urlCheck = validateExternalEndpointUrl(targetEndpoint);
  if (!urlCheck.ok) {
    recordError(provider, urlCheck.reason);
    return listIntegrations().find((i) => i.provider === provider)!;
  }

  if (configuredEnv.length < meta.envVars.length) {
    const missing = meta.envVars.filter((k) => !configuredEnv.includes(k));
    recordError(
      provider,
      `Missing required server-side credentials: ${missing.join(', ')}. Real authentication cannot proceed without environment secrets.`,
    );
    return listIntegrations().find((i) => i.provider === provider)!;
  }

  const start = Date.now();
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);

  try {
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (provider === 'opensearch' && process.env.OPENSEARCH_USERNAME && process.env.OPENSEARCH_PASSWORD) {
      const creds = Buffer.from(`${process.env.OPENSEARCH_USERNAME}:${process.env.OPENSEARCH_PASSWORD}`).toString('base64');
      headers.Authorization = `Basic ${creds}`;
    } else if (provider === 'wazuh' && process.env.WAZUH_API_USER && process.env.WAZUH_API_PASSWORD) {
      const creds = Buffer.from(`${process.env.WAZUH_API_USER}:${process.env.WAZUH_API_PASSWORD}`).toString('base64');
      headers.Authorization = `Basic ${creds}`;
    } else if (provider === 'suricata' && process.env.SURICATA_API_KEY) {
      headers['X-API-Key'] = process.env.SURICATA_API_KEY;
    } else if (provider === 'threat_intel' && process.env.THREAT_INTEL_API_KEY) {
      headers['X-API-Key'] = process.env.THREAT_INTEL_API_KEY;
    }

    const resp = await fetch(urlCheck.url.toString(), {
      method: 'GET',
      headers,
      signal: controller.signal,
    });
    const latencyMs = Date.now() - start;

    if (!resp.ok) {
      recordError(provider, `Remote API responded with HTTP ${resp.status} ${resp.statusText}.`);
      runtimeState[provider].latencyMs = latencyMs;
    } else {
      runtimeState[provider].status = 'connected';
      runtimeState[provider].lastSyncAt = new Date().toISOString();
      runtimeState[provider].lastError = null;
      runtimeState[provider].latencyMs = latencyMs;
    }
  } catch (err) {
    const msg =
      err instanceof Error && err.name === 'AbortError'
        ? 'Connection timed out after 5000ms.'
        : err instanceof Error
          ? `Connection failed: ${err.message}`
          : 'Unknown connection error.';
    recordError(provider, msg);
  } finally {
    clearTimeout(timeout);
  }

  return listIntegrations().find((i) => i.provider === provider)!;
}

export async function lookupThreatIndicator(
  indicatorType: 'ip' | 'domain' | 'sha256',
  queryValue: string,
  mode: 'demo' | 'live',
): Promise<ThreatLookupResult> {
  const cleaned = queryValue.trim();
  const checkedAt = new Date().toISOString();

  if (mode === 'live') {
    const apiUrl = process.env.THREAT_INTEL_API_URL?.trim();
    const apiKey = process.env.THREAT_INTEL_API_KEY?.trim();
    const providerName = process.env.THREAT_INTEL_PROVIDER?.trim() || 'Configured Threat Intel Provider';

    if (!apiUrl || !apiKey) {
      return {
        query: cleaned,
        indicatorType,
        status: 'not_configured',
        provider: 'Not Configured',
        checkedAt,
        summary:
          'No live Threat Intelligence API credentials are configured on the server (THREAT_INTEL_API_URL / THREAT_INTEL_API_KEY). Configure credentials in environment secrets or switch to Demo Mode to test sample indicator lookups.',
      };
    }

    const validUrl = validateExternalEndpointUrl(apiUrl);
    if (!validUrl.ok) {
      return {
        query: cleaned,
        indicatorType,
        status: 'error',
        provider: providerName,
        checkedAt,
        summary: `Endpoint blocked: ${validUrl.reason}`,
      };
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 5000);
    try {
      const lookupUrl = new URL(validUrl.url.toString());
      lookupUrl.searchParams.set('type', indicatorType);
      lookupUrl.searchParams.set('indicator', cleaned);

      const resp = await fetch(lookupUrl.toString(), {
        headers: {
          Accept: 'application/json',
          'X-API-Key': apiKey,
        },
        signal: controller.signal,
      });

      if (!resp.ok) {
        return {
          query: cleaned,
          indicatorType,
          status: 'error',
          provider: providerName,
          checkedAt,
          summary: `Provider returned HTTP ${resp.status}. No reputation result fabricated.`,
        };
      }

      const data = (await resp.json()) as Record<string, unknown>;
      return {
        query: cleaned,
        indicatorType,
        status: 'verified_live',
        provider: providerName,
        checkedAt,
        reputation: (data.reputation as ThreatLookupResult['reputation']) || 'unknown',
        confidence: typeof data.confidence === 'number' ? data.confidence : undefined,
        classification: typeof data.classification === 'string' ? data.classification : 'External Feed Record',
        summary: typeof data.summary === 'string' ? data.summary : 'Live provider response retrieved.',
      };
    } catch (err) {
      return {
        query: cleaned,
        indicatorType,
        status: 'error',
        provider: providerName,
        checkedAt,
        summary: err instanceof Error ? `Lookup failed: ${err.message}` : 'Lookup failed.',
      };
    } finally {
      clearTimeout(timeout);
    }
  }

  // Demonstration mode: strictly match known demo indicators, never fabricate arbitrary malicious claims
  const match = DEMO_THREAT_INDICATORS.find(
    (ioc) => ioc.value.toLowerCase() === cleaned.toLowerCase(),
  );

  if (match) {
    return {
      query: cleaned,
      indicatorType,
      status: 'demo_data',
      provider: `${match.provider} — DEMO`,
      checkedAt,
      reputation: match.severity === 'critical' || match.severity === 'high' ? 'malicious' : 'suspicious',
      confidence: match.confidence,
      classification: match.classification,
      threatActor: match.threatActor,
      mitreTechnique: match.mitreTechnique,
      summary: `DEMO DATA: Matched sample threat feed indicator (${match.classification}) attributed to ${match.threatActor || 'Unattributed Cluster'}.`,
    };
  }

  return {
    query: cleaned,
    indicatorType,
    status: 'not_found',
    provider: 'Demo Dataset (No Live Provider Configured)',
    checkedAt,
    reputation: 'unknown',
    summary:
      'No match in the local demonstration IoC dataset. Live external reputation lookup is unavailable until THREAT_INTEL_API_URL and THREAT_INTEL_API_KEY are configured.',
  };
}
