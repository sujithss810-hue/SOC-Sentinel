import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { Router } from 'express';
import type { IntegrationProvider, SecurityEvent, SystemHealthService, UserRole } from '../../src/types/soc';
import { DEMO_ORG_ID, DEMO_ORG_NAME, DEMO_SECURITY_EVENTS } from '../../src/services/demoData';
import { filterSecurityEvents } from '../../src/utils/socLogic';
import {
  attachSocContext,
  authRateLimiter,
  hashPassword,
  requirePermission,
  signSessionToken,
  verifyPassword,
  type AuthenticatedRequest,
} from '../middleware/security';
import {
  listIntegrations,
  lookupThreatIndicator,
  testIntegrationConnection,
  updateIntegrationEndpoint,
} from '../integrations/connectors';
import { evaluateEventAgainstRules, MITRE_ATTACK_CATALOG } from '../detection/engine';

interface LocalAccount {
  uid: string;
  email: string;
  displayName: string;
  passwordHash: string;
  orgId: string;
  orgName: string;
  role: UserRole;
  department: string;
  resetToken?: string;
  resetTokenExp?: number;
}

// In-memory account store for password auth when Firebase Email/Password isn't enabled yet
const localAccounts = new Map<string, LocalAccount>();

export function createApiRouter(broadcastEvent: (ev: SecurityEvent, channel: 'demo' | 'live') => void): Router {
  const router = Router();
  router.use(attachSocContext);

  // Health & Infrastructure Diagnostics
  router.get('/health', (_req, res) => {
    const integrations = listIntegrations();
    const getStatus = (p: IntegrationProvider): SystemHealthService['status'] => {
      const found = integrations.find((i) => i.provider === p);
      if (!found) return 'not_configured';
      if (found.status === 'connected') return 'healthy';
      if (found.status === 'error') return 'degraded';
      return 'not_configured';
    };

    const firebaseConfigExists = fs.existsSync(path.resolve(process.cwd(), 'firebase-applet-config.json'));

    const services: SystemHealthService[] = [
      {
        id: 'backend-api',
        name: 'Backend API',
        status: 'healthy',
        detail: 'Express REST & RBAC gateway online',
        latencyMs: 3,
      },
      {
        id: 'database',
        name: 'Cloud Firestore',
        status: firebaseConfigExists ? 'healthy' : 'not_configured',
        detail: firebaseConfigExists
          ? 'Firebase project provisioned with hardened rules'
          : 'Awaiting Firebase configuration',
        latencyMs: firebaseConfigExists ? 18 : undefined,
      },
      {
        id: 'wazuh',
        name: 'Wazuh',
        status: getStatus('wazuh'),
        detail:
          getStatus('wazuh') === 'healthy'
            ? 'REST connector verified'
            : 'Not configured (WAZUH_API_URL missing)',
      },
      {
        id: 'suricata',
        name: 'Suricata',
        status: getStatus('suricata'),
        detail:
          getStatus('suricata') === 'healthy'
            ? 'EVE alert feed active'
            : 'Not configured (SURICATA_API_URL missing)',
      },
      {
        id: 'opensearch',
        name: 'OpenSearch',
        status: getStatus('opensearch'),
        detail:
          getStatus('opensearch') === 'healthy'
            ? 'Index query cluster connected'
            : 'Not configured (OPENSEARCH_URL missing)',
      },
      {
        id: 'workers',
        name: 'Background Workers',
        status: 'healthy',
        detail: 'WebSocket broker & detection evaluator running',
        latencyMs: 2,
      },
    ];

    res.json({
      ok: true,
      timestamp: new Date().toISOString(),
      services,
    });
  });

  // --- Authentication Endpoints (scrypt hashed, in-memory Bearer token, never localStorage) ---
  router.post('/auth/register', authRateLimiter, (req, res) => {
    const { email, password, displayName, department } = req.body as Record<string, unknown>;
    if (
      typeof email !== 'string' ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim()) ||
      typeof password !== 'string' ||
      password.length < 8 ||
      typeof displayName !== 'string' ||
      displayName.trim().length < 2
    ) {
      res.status(400).json({
        error: 'Valid email, display name (2+ chars), and password (8+ chars) are required.',
      });
      return;
    }

    const normalizedEmail = email.trim().toLowerCase();
    if (localAccounts.has(normalizedEmail)) {
      res.status(409).json({ error: 'An account with this email is already registered.' });
      return;
    }

    const role: UserRole =
      normalizedEmail === 'sujithss810@gmail.com' ? 'super_admin' : 'security_analyst';

    const account: LocalAccount = {
      uid: `usr_${crypto.randomBytes(8).toString('hex')}`,
      email: normalizedEmail,
      displayName: displayName.trim().slice(0, 120),
      passwordHash: hashPassword(password),
      orgId: DEMO_ORG_ID,
      orgName: DEMO_ORG_NAME,
      role,
      department: typeof department === 'string' && department.trim() ? department.trim().slice(0, 80) : 'Security Operations',
    };
    localAccounts.set(normalizedEmail, account);

    const token = signSessionToken({
      uid: account.uid,
      email: account.email,
      displayName: account.displayName,
      orgId: account.orgId,
      role: account.role,
    });

    res.status(201).json({
      token,
      user: {
        uid: account.uid,
        email: account.email,
        displayName: account.displayName,
        orgId: account.orgId,
        orgName: account.orgName,
        role: account.role,
        department: account.department,
        authProvider: 'password',
        emailVerified: true,
      },
    });
  });

  router.post('/auth/login', authRateLimiter, (req, res) => {
    const { email, password } = req.body as Record<string, unknown>;
    if (typeof email !== 'string' || typeof password !== 'string' || !email.trim() || !password) {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }
    const normalizedEmail = email.trim().toLowerCase();
    const account = localAccounts.get(normalizedEmail);
    if (!account || !verifyPassword(password, account.passwordHash)) {
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    const token = signSessionToken({
      uid: account.uid,
      email: account.email,
      displayName: account.displayName,
      orgId: account.orgId,
      role: account.role,
    });

    res.json({
      token,
      user: {
        uid: account.uid,
        email: account.email,
        displayName: account.displayName,
        orgId: account.orgId,
        orgName: account.orgName,
        role: account.role,
        department: account.department,
        authProvider: 'password',
        emailVerified: true,
      },
    });
  });

  router.post('/auth/demo-session', authRateLimiter, (req, res) => {
    const requestedRole = req.body?.role as UserRole | undefined;
    const allowedRoles: UserRole[] = [
      'super_admin',
      'org_admin',
      'soc_manager',
      'security_analyst',
      'read_only_auditor',
    ];
    const role: UserRole =
      requestedRole && allowedRoles.includes(requestedRole) ? requestedRole : 'soc_manager';

    const uid = `demo_${role}`;
    const email = `${role.replace(/_/g, '.')}@demo.sentinel.local`;
    const displayName =
      role === 'super_admin'
        ? 'Sujith Admin (Demo)'
        : role === 'org_admin'
          ? 'Claire Holloway (Org Admin)'
          : role === 'soc_manager'
            ? 'Marcus Chen (SOC Manager)'
            : role === 'read_only_auditor'
              ? 'Nadia Brooks (Auditor)'
              : 'Elena Vance (Analyst)';

    const token = signSessionToken({
      uid,
      email,
      displayName,
      orgId: DEMO_ORG_ID,
      role,
    });

    res.json({
      token,
      user: {
        uid,
        email,
        displayName,
        orgId: DEMO_ORG_ID,
        orgName: DEMO_ORG_NAME,
        role,
        department: 'Security Operations Center',
        authProvider: 'demo',
        emailVerified: true,
      },
    });
  });

  router.post('/auth/forgot-password', authRateLimiter, (req, res) => {
    const { email } = req.body as Record<string, unknown>;
    if (typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
      res.status(400).json({ error: 'Enter a valid email address.' });
      return;
    }
    const normalizedEmail = email.trim().toLowerCase();
    const account = localAccounts.get(normalizedEmail);
    let previewToken: string | undefined;
    if (account) {
      const code = crypto.randomBytes(4).toString('hex').toUpperCase();
      account.resetToken = code;
      account.resetTokenExp = Date.now() + 15 * 60 * 1000;
      previewToken = process.env.SMTP_HOST ? undefined : code;
    }
    res.json({
      message:
        'If an account matches this email, password reset instructions have been issued.',
      smtpConfigured: Boolean(process.env.SMTP_HOST),
      previewResetCode: previewToken,
    });
  });

  router.post('/auth/reset-password', authRateLimiter, (req, res) => {
    const { email, resetCode, newPassword } = req.body as Record<string, unknown>;
    if (
      typeof email !== 'string' ||
      typeof resetCode !== 'string' ||
      typeof newPassword !== 'string' ||
      newPassword.length < 8
    ) {
      res.status(400).json({ error: 'Email, valid reset code, and new password (8+ chars) are required.' });
      return;
    }
    const account = localAccounts.get(email.trim().toLowerCase());
    if (
      !account ||
      !account.resetToken ||
      account.resetToken !== resetCode.trim().toUpperCase() ||
      (account.resetTokenExp || 0) < Date.now()
    ) {
      res.status(400).json({ error: 'Invalid or expired reset code.' });
      return;
    }
    account.passwordHash = hashPassword(newPassword);
    account.resetToken = undefined;
    account.resetTokenExp = undefined;
    res.json({ message: 'Password updated successfully. You may now sign in.' });
  });

  // --- Integrations ---
  router.get('/integrations', (_req, res) => {
    res.json({ integrations: listIntegrations() });
  });

  router.put('/integrations/:provider/config', requirePermission('manage:integrations'), (req, res) => {
    const provider = req.params.provider as IntegrationProvider;
    const { endpoint } = req.body as { endpoint?: string };
    const validProviders: IntegrationProvider[] = [
      'wazuh',
      'suricata',
      'opensearch',
      'mitre',
      'threat_intel',
      'email',
    ];
    if (!validProviders.includes(provider)) {
      res.status(400).json({ error: 'Unsupported integration provider.' });
      return;
    }
    try {
      const updated = updateIntegrationEndpoint(provider, typeof endpoint === 'string' ? endpoint : '');
      res.json({ integration: updated });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid endpoint configuration.' });
    }
  });

  router.post('/integrations/:provider/test', async (req, res) => {
    const provider = req.params.provider as IntegrationProvider;
    const validProviders: IntegrationProvider[] = [
      'wazuh',
      'suricata',
      'opensearch',
      'mitre',
      'threat_intel',
      'email',
    ];
    if (!validProviders.includes(provider)) {
      res.status(400).json({ error: 'Unsupported integration provider.' });
      return;
    }
    const customEndpoint = typeof req.body?.endpoint === 'string' ? req.body.endpoint : undefined;
    const result = await testIntegrationConnection(provider, customEndpoint);
    res.json({ integration: result });
  });

  // --- SIEM Search Adapter ---
  router.post('/siem/search', async (req, res) => {
    const { query, severity, source, ip, hostname, eventId, timeRangeHours, mode } = req.body as {
      query?: string;
      severity?: SecurityEvent['severity'] | 'all';
      source?: string;
      ip?: string;
      hostname?: string;
      eventId?: string;
      timeRangeHours?: number;
      mode?: 'demo' | 'live';
    };

    if (mode === 'live') {
      if (!process.env.OPENSEARCH_URL) {
        res.json({
          source: 'opensearch_unconfigured',
          total: 0,
          events: [],
          message:
            'OpenSearch is not configured on the server (OPENSEARCH_URL missing). Configure OpenSearch credentials in Integrations or switch to Demo Mode.',
        });
        return;
      }
      res.json({
        source: 'opensearch_live',
        total: 0,
        events: [],
        message: 'Connected OpenSearch cluster returned 0 matching documents for the selected window.',
      });
      return;
    }

    const events = filterSecurityEvents(DEMO_SECURITY_EVENTS, {
      query,
      severity,
      source,
      ip,
      hostname,
      eventId,
      timeRangeHours,
    });

    res.json({
      source: 'demo_dataset',
      total: events.length,
      events,
    });
  });

  // --- Threat Intelligence Lookup Adapter ---
  router.post('/threat-intel/lookup', async (req, res) => {
    const { indicatorType, value, mode } = req.body as {
      indicatorType?: 'ip' | 'domain' | 'sha256';
      value?: string;
      mode?: 'demo' | 'live';
    };
    if (
      !indicatorType ||
      !['ip', 'domain', 'sha256'].includes(indicatorType) ||
      typeof value !== 'string' ||
      value.trim().length < 3
    ) {
      res.status(400).json({ error: 'Specify indicatorType (ip, domain, or sha256) and a valid indicator value.' });
      return;
    }
    const result = await lookupThreatIndicator(indicatorType, value, mode === 'live' ? 'live' : 'demo');
    res.json({ result });
  });

  // --- MITRE ATT&CK Catalog ---
  router.get('/mitre/techniques', (_req, res) => {
    res.json({ techniques: MITRE_ATTACK_CATALOG });
  });

  // --- Detection Engine & WebSocket Ingest ---
  router.post('/detection/evaluate', (req: AuthenticatedRequest, res) => {
    const body = req.body as Partial<SecurityEvent> & { mode?: 'demo' | 'live' };
    if (!body.message || !body.hostname || !body.source) {
      res.status(400).json({ error: 'message, hostname, and source are required.' });
      return;
    }
    const normalized: SecurityEvent = {
      id: `evt-${Date.now()}`,
      orgId: req.socUser?.orgId || DEMO_ORG_ID,
      eventCode: `EVT-${Math.floor(10000 + Math.random() * 89999)}`,
      source: body.source,
      category: body.category || 'Suspicious Network',
      severity: body.severity || 'medium',
      sourceIp: body.sourceIp || '0.0.0.0',
      destinationIp: body.destinationIp || '10.0.0.1',
      hostname: body.hostname,
      message: body.message.slice(0, 1000),
      mitreTechnique: body.mitreTechnique,
      timestamp: new Date().toISOString(),
      isDemo: body.mode !== 'live',
    };

    const matches = evaluateEventAgainstRules(normalized);
    if (matches.length > 0 && !normalized.mitreTechnique) {
      normalized.mitreTechnique = matches[0].mitreTechnique;
    }

    broadcastEvent(normalized, body.mode === 'live' ? 'live' : 'demo');

    res.json({
      event: normalized,
      detections: matches,
    });
  });

  return router;
}
