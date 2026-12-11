import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
} from 'react';
import {
  DEMO_ALERTS,
  DEMO_ASSETS,
  DEMO_ATTACK_FLOWS,
  DEMO_AUDIT_LOGS,
  DEMO_CASES,
  DEMO_ENDPOINTS,
  DEMO_INCIDENTS,
  DEMO_NETWORK_EVENTS,
  DEMO_PLAYBOOK_RUNS,
  DEMO_PLAYBOOKS,
  DEMO_REPORTS,
  DEMO_SAVED_QUERIES,
  DEMO_SECURITY_EVENTS,
  DEMO_THREAT_INDICATORS,
  DEMO_VULNERABILITIES,
} from '../services/demoData';
import { socRepository } from '../services/repository';
import type {
  AlertItem,
  AlertStatus,
  AssetItem,
  AttackFlow,
  AuditLogEntry,
  CaseStatus,
  DataMode,
  EndpointAgent,
  EvidenceAttachment,
  IncidentItem,
  IncidentPriority,
  IncidentStatus,
  IntegrationConfigItem,
  IntegrationProvider,
  InvestigationCase,
  NetworkWatchEvent,
  PlaybookItem,
  PlaybookRunItem,
  RemediationStatus,
  ReportRecord,
  SavedSiemQuery,
  SecurityEvent,
  SystemHealthService,
  ThreatIndicator,
  VulnerabilityItem,
} from '../types/soc';
import { useAuth } from './AuthContext';

export interface ToastMessage {
  id: string;
  title: string;
  tone: 'info' | 'success' | 'warning' | 'error';
}

interface SocDataContextValue {
  dataMode: DataMode;
  setDataMode: (mode: DataMode) => void;
  wsStatus: 'connected' | 'connecting' | 'disconnected';
  streamPaused: boolean;
  setStreamPaused: (paused: boolean) => void;

  // Collections
  events: SecurityEvent[];
  alerts: AlertItem[];
  incidents: IncidentItem[];
  cases: InvestigationCase[];
  endpoints: EndpointAgent[];
  networkEvents: NetworkWatchEvent[];
  threatIndicators: ThreatIndicator[];
  vulnerabilities: VulnerabilityItem[];
  assets: AssetItem[];
  playbooks: PlaybookItem[];
  playbookRuns: PlaybookRunItem[];
  reports: ReportRecord[];
  auditLogs: AuditLogEntry[];
  attackFlows: AttackFlow[];
  systemHealth: SystemHealthService[];
  integrations: IntegrationConfigItem[];
  savedQueries: SavedSiemQuery[];
  searchHistory: string[];

  // Toast notifications
  toasts: ToastMessage[];
  pushToast: (title: string, tone?: ToastMessage['tone']) => void;
  dismissToast: (id: string) => void;

  // Actions
  refreshSystemData: () => Promise<void>;
  updateAlertStatus: (alertId: string, status: AlertStatus) => void;
  assignAlertAnalyst: (alertId: string, analyst: string) => void;
  addAlertNote: (alertId: string, content: string) => void;
  convertAlertToIncident: (alertId: string) => IncidentItem | null;

  createIncident: (payload: {
    title: string;
    description: string;
    severity: IncidentItem['severity'];
    priority: IncidentPriority;
    assignedAnalyst: string;
    affectedAssets: string[];
  }) => IncidentItem;
  updateIncident: (
    incidentId: string,
    patch: Partial<Pick<IncidentItem, 'status' | 'priority' | 'assignedAnalyst' | 'rootCause' | 'resolutionNotes' | 'closureReport'>>,
  ) => void;
  addIncidentComment: (incidentId: string, content: string) => void;
  attachIncidentEvidence: (incidentId: string, attachment: Omit<EvidenceAttachment, 'id' | 'uploadedAt' | 'uploadedBy'>) => void;

  createCase: (payload: {
    title: string;
    summary: string;
    assignedAnalyst: string;
    attachedAlertIds: string[];
  }) => InvestigationCase;
  updateCase: (
    caseId: string,
    patch: Partial<Pick<InvestigationCase, 'status' | 'assignedAnalyst' | 'findings' | 'attachedAlertIds'>>,
  ) => void;
  addCaseComment: (caseId: string, content: string) => void;
  attachCaseEvidence: (caseId: string, attachment: Omit<EvidenceAttachment, 'id' | 'uploadedAt' | 'uploadedBy'>) => void;

  createAsset: (payload: Omit<AssetItem, 'id' | 'orgId' | 'assetCode' | 'lastSeen' | 'isDemo'>) => AssetItem;
  updateAsset: (assetId: string, patch: Partial<AssetItem>) => void;
  deleteAsset: (assetId: string) => void;

  updateVulnerabilityStatus: (vulnId: string, status: RemediationStatus) => void;
  addThreatIndicator: (payload: Omit<ThreatIndicator, 'id' | 'orgId' | 'lastSeen' | 'isDemo'>) => void;

  togglePlaybookEnabled: (playbookId: string) => void;
  createPlaybook: (payload: Omit<PlaybookItem, 'id' | 'orgId' | 'isDemo'>) => void;
  triggerPlaybookRun: (playbookId: string, targetSummary: string) => PlaybookRunItem | null;
  decidePlaybookRun: (runId: string, decision: 'approved' | 'rejected') => void;

  generateReport: (payload: {
    title: string;
    category: ReportRecord['category'];
    dateRange: string;
    summary: string;
  }) => ReportRecord;

  saveSiemQuery: (name: string, query: string) => void;
  recordSearchHistory: (query: string) => void;
  testIntegration: (provider: IntegrationProvider, endpoint?: string) => Promise<IntegrationConfigItem>;
  saveIntegrationEndpoint: (provider: IntegrationProvider, endpoint: string) => Promise<void>;
  ingestSimulatedTestEvent: (payload: {
    source: SecurityEvent['source'];
    category: SecurityEvent['category'];
    severity: SecurityEvent['severity'];
    hostname: string;
    sourceIp: string;
    message: string;
  }) => Promise<void>;
}

const SocDataContext = createContext<SocDataContextValue | null>(null);

export const SocDataProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, sessionToken, firebaseAuthenticated } = useAuth();

  const [dataMode, setDataModeState] = useState<DataMode>('demo');
  const [wsStatus, setWsStatus] = useState<'connected' | 'connecting' | 'disconnected'>('connecting');
  const [streamPaused, setStreamPaused] = useState(false);
  const streamPausedRef = useRef(false);
  streamPausedRef.current = streamPaused;

  // Strictly separated Demo vs Live collections
  const [demoEvents, setDemoEvents] = useState<SecurityEvent[]>(DEMO_SECURITY_EVENTS);
  const [liveEvents, setLiveEvents] = useState<SecurityEvent[]>([]);

  const [demoAlerts, setDemoAlerts] = useState<AlertItem[]>(DEMO_ALERTS);
  const [liveAlerts, setLiveAlerts] = useState<AlertItem[]>([]);

  const [demoIncidents, setDemoIncidents] = useState<IncidentItem[]>(DEMO_INCIDENTS);
  const [liveIncidents, setLiveIncidents] = useState<IncidentItem[]>([]);

  const [demoCases, setDemoCases] = useState<InvestigationCase[]>(DEMO_CASES);
  const [liveCases, setLiveCases] = useState<InvestigationCase[]>([]);

  const [demoAssets, setDemoAssets] = useState<AssetItem[]>(DEMO_ASSETS);
  const [liveAssets, setLiveAssets] = useState<AssetItem[]>([]);

  const [demoVulns, setDemoVulns] = useState<VulnerabilityItem[]>(DEMO_VULNERABILITIES);
  const [liveVulns, setLiveVulns] = useState<VulnerabilityItem[]>([]);

  const [demoIndicators, setDemoIndicators] = useState<ThreatIndicator[]>(DEMO_THREAT_INDICATORS);
  const [liveIndicators, setLiveIndicators] = useState<ThreatIndicator[]>([]);

  const [demoPlaybooks, setDemoPlaybooks] = useState<PlaybookItem[]>(DEMO_PLAYBOOKS);
  const [livePlaybooks, setLivePlaybooks] = useState<PlaybookItem[]>([]);

  const [demoRuns, setDemoRuns] = useState<PlaybookRunItem[]>(DEMO_PLAYBOOK_RUNS);
  const [liveRuns, setLiveRuns] = useState<PlaybookRunItem[]>([]);

  const [demoReports, setDemoReports] = useState<ReportRecord[]>(DEMO_REPORTS);
  const [liveReports, setLiveReports] = useState<ReportRecord[]>([]);

  const [demoAudits, setDemoAudits] = useState<AuditLogEntry[]>(DEMO_AUDIT_LOGS);
  const [liveAudits, setLiveAudits] = useState<AuditLogEntry[]>([]);

  const [systemHealth, setSystemHealth] = useState<SystemHealthService[]>([]);
  const [integrations, setIntegrations] = useState<IntegrationConfigItem[]>([]);
  const [savedQueries, setSavedQueries] = useState<SavedSiemQuery[]>(DEMO_SAVED_QUERIES);
  const [searchHistory, setSearchHistory] = useState<string[]>([
    'severity:critical source:Suricata',
    'mitre:T1110 host:dc-prod',
    'ip:185.220.101.42',
  ]);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const pushToast = useCallback((title: string, tone: ToastMessage['tone'] = 'info') => {
    const id = `toast-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    setToasts((prev) => [...prev.slice(-3), { id, title, tone }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4200);
  }, []);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const recordAudit = useCallback(
    (action: string, resourceType: string, resourceId: string, details: string) => {
      if (!user) return;
      const entry: AuditLogEntry = {
        id: `aud-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        orgId: user.orgId,
        actorUid: user.uid,
        actorName: user.displayName,
        actorRole: user.role,
        action,
        resourceType,
        resourceId,
        details,
        ipAddress: '10.24.2.15',
        timestamp: new Date().toISOString(),
        isDemo: dataMode === 'demo',
      };
      if (dataMode === 'demo') {
        setDemoAudits((prev) => [entry, ...prev]);
      } else {
        setLiveAudits((prev) => [entry, ...prev]);
        if (firebaseAuthenticated) {
          void socRepository.appendAuditLog(user.orgId, user.uid, entry).catch(() => {});
        }
      }
    },
    [user, dataMode, firebaseAuthenticated],
  );

  const refreshSystemData = useCallback(async () => {
    try {
      const [healthResp, intResp] = await Promise.all([
        fetch('/api/health'),
        fetch('/api/integrations'),
      ]);
      if (healthResp.ok) {
        const h = (await healthResp.json()) as { services: SystemHealthService[] };
        setSystemHealth(h.services || []);
      }
      if (intResp.ok) {
        const i = (await intResp.json()) as { integrations: IntegrationConfigItem[] };
        setIntegrations(i.integrations || []);
      }
    } catch {
      // keep existing state
    }
  }, []);

  useEffect(() => {
    void refreshSystemData();
  }, [refreshSystemData]);

  // Load persisted Firestore collections when authenticated via Firebase in Live Mode
  useEffect(() => {
    if (!user || !firebaseAuthenticated || dataMode !== 'live') return;
    let cancelled = false;
    const loadLiveFromFirestore = async () => {
      try {
        const [a, inc, ast, cs, v, pb, rep, aud] = await Promise.all([
          socRepository.listAlerts(user.orgId),
          socRepository.listIncidents(user.orgId),
          socRepository.listAssets(user.orgId),
          socRepository.listCases(user.orgId),
          socRepository.listVulnerabilities(user.orgId),
          socRepository.listPlaybooks(user.orgId),
          socRepository.listReports(user.orgId),
          socRepository.listAuditLogs(user.orgId),
        ]);
        if (cancelled) return;
        setLiveAlerts(a);
        setLiveIncidents(inc);
        setLiveAssets(ast);
        setLiveCases(cs);
        setLiveVulns(v);
        setLivePlaybooks(pb);
        setLiveReports(rep);
        setLiveAudits(aud);
      } catch {
        // Structured Firestore error already logged by handleFirestoreError
      }
    };
    void loadLiveFromFirestore();
    return () => {
      cancelled = true;
    };
  }, [user, firebaseAuthenticated, dataMode]);

  // WebSocket client connection for Real-Time Security Monitor
  const wsRef = useRef<WebSocket | null>(null);
  useEffect(() => {
    if (!user) return;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let closedByCleanup = false;

    const connect = () => {
      setWsStatus('connecting');
      const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
      const url = `${proto}://${window.location.host}/ws/events?mode=${dataMode}`;
      const socket = new WebSocket(url);
      wsRef.current = socket;

      socket.onopen = () => {
        setWsStatus('connected');
      };

      socket.onmessage = (evt) => {
        if (streamPausedRef.current) return;
        try {
          const msg = JSON.parse(evt.data) as {
            type?: string;
            channel?: 'demo' | 'live';
            event?: SecurityEvent;
          };
          if (msg.type === 'security_event' && msg.event) {
            const incomingEv = msg.event;
            if (msg.channel === 'live') {
              setLiveEvents((prev) =>
                prev.some((e) => e.id === incomingEv.id) ? prev : [incomingEv, ...prev].slice(0, 200),
              );
            } else {
              setDemoEvents((prev) =>
                prev.some((e) => e.id === incomingEv.id) ? prev : [incomingEv, ...prev].slice(0, 200),
              );
            }
          }
        } catch {
          // ignore malformed frame
        }
      };

      socket.onclose = () => {
        setWsStatus('disconnected');
        if (!closedByCleanup) {
          reconnectTimer = setTimeout(connect, 3500);
        }
      };

      socket.onerror = () => {
        socket.close();
      };
    };

    connect();
    return () => {
      closedByCleanup = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      wsRef.current?.close();
    };
  }, [user, dataMode]);

  const setDataMode = useCallback(
    (mode: DataMode) => {
      setDataModeState(mode);
      pushToast(
        mode === 'demo'
          ? 'Switched to Demonstration Mode (sample data clearly isolated).'
          : 'Switched to Live Integrations Mode (only verified Firestore & connected feeds shown).',
        'info',
      );
    },
    [pushToast],
  );

  // Active mode views
  const events = dataMode === 'demo' ? demoEvents : liveEvents;
  const alerts = dataMode === 'demo' ? demoAlerts : liveAlerts;
  const incidents = dataMode === 'demo' ? demoIncidents : liveIncidents;
  const cases = dataMode === 'demo' ? demoCases : liveCases;
  const endpoints = dataMode === 'demo' ? DEMO_ENDPOINTS : [];
  const networkEvents = dataMode === 'demo' ? DEMO_NETWORK_EVENTS : [];
  const threatIndicators = dataMode === 'demo' ? demoIndicators : liveIndicators;
  const vulnerabilities = dataMode === 'demo' ? demoVulns : liveVulns;
  const assets = dataMode === 'demo' ? demoAssets : liveAssets;
  const playbooks = dataMode === 'demo' ? demoPlaybooks : livePlaybooks;
  const playbookRuns = dataMode === 'demo' ? demoRuns : liveRuns;
  const reports = dataMode === 'demo' ? demoReports : liveReports;
  const auditLogs = dataMode === 'demo' ? demoAudits : liveAudits;
  const attackFlows: AttackFlow[] = dataMode === 'demo' ? DEMO_ATTACK_FLOWS : [];

  const setAlertsForMode = dataMode === 'demo' ? setDemoAlerts : setLiveAlerts;
  const setIncidentsForMode = dataMode === 'demo' ? setDemoIncidents : setLiveIncidents;
  const setCasesForMode = dataMode === 'demo' ? setDemoCases : setLiveCases;
  const setAssetsForMode = dataMode === 'demo' ? setDemoAssets : setLiveAssets;
  const setVulnsForMode = dataMode === 'demo' ? setDemoVulns : setLiveVulns;
  const setIndicatorsForMode = dataMode === 'demo' ? setDemoIndicators : setLiveIndicators;
  const setPlaybooksForMode = dataMode === 'demo' ? setDemoPlaybooks : setLivePlaybooks;
  const setRunsForMode = dataMode === 'demo' ? setDemoRuns : setLiveRuns;
  const setReportsForMode = dataMode === 'demo' ? setDemoReports : setLiveReports;

  // --- Alert Actions ---
  const updateAlertStatus = useCallback(
    (alertId: string, status: AlertStatus) => {
      let updated: AlertItem | undefined;
      setAlertsForMode((prev) =>
        prev.map((a) => {
          if (a.id !== alertId) return a;
          updated = { ...a, status, updatedAt: new Date().toISOString() };
          return updated;
        }),
      );
      if (updated && user && firebaseAuthenticated && dataMode === 'live') {
        void socRepository.saveAlert(user.orgId, user.uid, updated, false).catch(() => {});
      }
      recordAudit('alert.status_change', 'alert', alertId, `Changed alert status to ${status}`);
      pushToast(`Alert updated to ${status.replace('_', ' ')}.`, 'success');
    },
    [setAlertsForMode, user, firebaseAuthenticated, dataMode, recordAudit, pushToast],
  );

  const assignAlertAnalyst = useCallback(
    (alertId: string, analyst: string) => {
      let updated: AlertItem | undefined;
      setAlertsForMode((prev) =>
        prev.map((a) => {
          if (a.id !== alertId) return a;
          updated = { ...a, assignedAnalyst: analyst, updatedAt: new Date().toISOString() };
          return updated;
        }),
      );
      if (updated && user && firebaseAuthenticated && dataMode === 'live') {
        void socRepository.saveAlert(user.orgId, user.uid, updated, false).catch(() => {});
      }
      recordAudit('alert.assign', 'alert', alertId, `Assigned alert to ${analyst}`);
      pushToast(`Alert assigned to ${analyst}.`, 'info');
    },
    [setAlertsForMode, user, firebaseAuthenticated, dataMode, recordAudit, pushToast],
  );

  const addAlertNote = useCallback(
    (alertId: string, content: string) => {
      if (!content.trim() || !user) return;
      const note = {
        id: `note-${Date.now()}`,
        author: user.displayName,
        content: content.trim(),
        timestamp: new Date().toISOString(),
      };
      let updated: AlertItem | undefined;
      setAlertsForMode((prev) =>
        prev.map((a) => {
          if (a.id !== alertId) return a;
          updated = { ...a, notes: [...a.notes, note], updatedAt: new Date().toISOString() };
          return updated;
        }),
      );
      if (updated && firebaseAuthenticated && dataMode === 'live') {
        void socRepository.saveAlert(user.orgId, user.uid, updated, false).catch(() => {});
      }
      recordAudit('alert.note_added', 'alert', alertId, 'Added investigation note.');
      pushToast('Investigation note recorded.', 'success');
    },
    [setAlertsForMode, user, firebaseAuthenticated, dataMode, recordAudit, pushToast],
  );

  const createIncident = useCallback(
    (payload: {
      title: string;
      description: string;
      severity: IncidentItem['severity'];
      priority: IncidentPriority;
      assignedAnalyst: string;
      affectedAssets: string[];
    }): IncidentItem => {
      const nowIso = new Date().toISOString();
      const item: IncidentItem = {
        id: `inc-${Date.now()}`,
        orgId: user?.orgId || 'sentinel-demo-org',
        incidentCode: `INC-2026-${Math.floor(1000 + Math.random() * 8999)}`,
        title: payload.title.trim(),
        description: payload.description.trim(),
        severity: payload.severity,
        priority: payload.priority,
        status: 'new',
        assignedAnalyst: payload.assignedAnalyst || user?.displayName || 'Unassigned',
        affectedAssets: payload.affectedAssets,
        mitreTechniques: [],
        rootCause: '',
        resolutionNotes: '',
        closureReport: '',
        timeline: [
          {
            id: `tl-${Date.now()}`,
            timestamp: nowIso,
            author: user?.displayName || 'SOC Analyst',
            action: 'Incident Created',
            details: payload.title.trim(),
          },
        ],
        evidence: [],
        comments: [],
        createdAt: nowIso,
        updatedAt: nowIso,
        isDemo: dataMode === 'demo',
      };
      setIncidentsForMode((prev) => [item, ...prev]);
      if (user && firebaseAuthenticated && dataMode === 'live') {
        void socRepository.saveIncident(user.orgId, user.uid, item, true).catch(() => {});
      }
      recordAudit('incident.create', 'incident', item.incidentCode, `Created incident "${item.title}"`);
      pushToast(`Incident ${item.incidentCode} created.`, 'success');
      return item;
    },
    [user, dataMode, firebaseAuthenticated, setIncidentsForMode, recordAudit, pushToast],
  );

  const convertAlertToIncident = useCallback(
    (alertId: string): IncidentItem | null => {
      const alert = alerts.find((a) => a.id === alertId);
      if (!alert) return null;
      const sev: IncidentItem['severity'] =
        alert.severity === 'informational' ? 'low' : alert.severity;
      const priority: IncidentPriority =
        sev === 'critical' ? 'p1' : sev === 'high' ? 'p2' : sev === 'medium' ? 'p3' : 'p4';
      const incident = createIncident({
        title: alert.title,
        description: `${alert.description}\n\nConverted from ${alert.alertCode} (${alert.detectionRule}).`,
        severity: sev,
        priority,
        assignedAnalyst: alert.assignedAnalyst === 'Unassigned' ? user?.displayName || 'Unassigned' : alert.assignedAnalyst,
        affectedAssets: alert.affectedAsset ? [alert.affectedAsset] : [],
      });
      updateAlertStatus(alertId, 'escalated');
      return incident;
    },
    [alerts, createIncident, updateAlertStatus, user],
  );

  const updateIncident = useCallback(
    (
      incidentId: string,
      patch: Partial<
        Pick<
          IncidentItem,
          'status' | 'priority' | 'assignedAnalyst' | 'rootCause' | 'resolutionNotes' | 'closureReport'
        >
      >,
    ) => {
      const nowIso = new Date().toISOString();
      let updated: IncidentItem | undefined;
      setIncidentsForMode((prev) =>
        prev.map((inc) => {
          if (inc.id !== incidentId) return inc;
          const nextTimeline = [...inc.timeline];
          if (patch.status && patch.status !== inc.status) {
            nextTimeline.push({
              id: `tl-${Date.now()}`,
              timestamp: nowIso,
              author: user?.displayName || 'Analyst',
              action: `Status changed to ${patch.status}`,
              details: `Transitioned from ${inc.status} to ${patch.status}.`,
            });
          }
          updated = { ...inc, ...patch, timeline: nextTimeline, updatedAt: nowIso };
          return updated;
        }),
      );
      if (updated && user && firebaseAuthenticated && dataMode === 'live') {
        void socRepository.saveIncident(user.orgId, user.uid, updated, false).catch(() => {});
      }
      recordAudit('incident.update', 'incident', incidentId, `Updated incident fields: ${Object.keys(patch).join(', ')}`);
      pushToast('Incident record saved.', 'success');
    },
    [setIncidentsForMode, user, firebaseAuthenticated, dataMode, recordAudit, pushToast],
  );

  const addIncidentComment = useCallback(
    (incidentId: string, content: string) => {
      if (!content.trim() || !user) return;
      const nowIso = new Date().toISOString();
      setIncidentsForMode((prev) =>
        prev.map((inc) =>
          inc.id !== incidentId
            ? inc
            : {
                ...inc,
                comments: [
                  ...inc.comments,
                  { id: `cm-${Date.now()}`, author: user.displayName, content: content.trim(), timestamp: nowIso },
                ],
                timeline: [
                  ...inc.timeline,
                  {
                    id: `tl-${Date.now()}`,
                    timestamp: nowIso,
                    author: user.displayName,
                    action: 'Comment Added',
                    details: content.trim().slice(0, 140),
                  },
                ],
                updatedAt: nowIso,
              },
        ),
      );
      recordAudit('incident.comment', 'incident', incidentId, 'Posted internal investigation comment.');
      pushToast('Comment added to incident timeline.', 'success');
    },
    [setIncidentsForMode, user, recordAudit, pushToast],
  );

  const attachIncidentEvidence = useCallback(
    (incidentId: string, attachment: Omit<EvidenceAttachment, 'id' | 'uploadedAt' | 'uploadedBy'>) => {
      if (!user) return;
      const nowIso = new Date().toISOString();
      const evd: EvidenceAttachment = {
        ...attachment,
        id: `evd-${Date.now()}`,
        uploadedBy: user.displayName,
        uploadedAt: nowIso,
      };
      setIncidentsForMode((prev) =>
        prev.map((inc) =>
          inc.id !== incidentId
            ? inc
            : {
                ...inc,
                evidence: [evd, ...inc.evidence],
                timeline: [
                  ...inc.timeline,
                  {
                    id: `tl-${Date.now()}`,
                    timestamp: nowIso,
                    author: user.displayName,
                    action: 'Evidence Attached',
                    details: `${evd.filename} (SHA-256: ${evd.sha256.slice(0, 16)}...)`,
                  },
                ],
                updatedAt: nowIso,
              },
        ),
      );
      recordAudit('incident.evidence', 'incident', incidentId, `Attached evidence ${evd.filename}`);
      pushToast(`Evidence "${evd.filename}" attached.`, 'success');
    },
    [setIncidentsForMode, user, recordAudit, pushToast],
  );

  // --- Cases ---
  const createCase = useCallback(
    (payload: { title: string; summary: string; assignedAnalyst: string; attachedAlertIds: string[] }) => {
      const nowIso = new Date().toISOString();
      const item: InvestigationCase = {
        id: `case-${Date.now()}`,
        orgId: user?.orgId || 'sentinel-demo-org',
        caseCode: `CASE-2026-${Math.floor(200 + Math.random() * 799)}`,
        title: payload.title.trim(),
        summary: payload.summary.trim(),
        status: 'open',
        assignedAnalyst: payload.assignedAnalyst || user?.displayName || 'Unassigned',
        attachedAlertIds: payload.attachedAlertIds,
        evidence: [],
        comments: [],
        timeline: [
          {
            id: `ctl-${Date.now()}`,
            timestamp: nowIso,
            author: user?.displayName || 'Analyst',
            action: 'Case Opened',
            details: `Linked ${payload.attachedAlertIds.length} alert(s).`,
          },
        ],
        findings: '',
        createdAt: nowIso,
        updatedAt: nowIso,
        isDemo: dataMode === 'demo',
      };
      setCasesForMode((prev) => [item, ...prev]);
      if (user && firebaseAuthenticated && dataMode === 'live') {
        void socRepository.saveCase(user.orgId, user.uid, item, true).catch(() => {});
      }
      recordAudit('case.create', 'case', item.caseCode, `Opened investigation case "${item.title}"`);
      pushToast(`Case ${item.caseCode} created.`, 'success');
      return item;
    },
    [user, dataMode, firebaseAuthenticated, setCasesForMode, recordAudit, pushToast],
  );

  const updateCase = useCallback(
    (
      caseId: string,
      patch: Partial<Pick<InvestigationCase, 'status' | 'assignedAnalyst' | 'findings' | 'attachedAlertIds'>>,
    ) => {
      const nowIso = new Date().toISOString();
      let updated: InvestigationCase | undefined;
      setCasesForMode((prev) =>
        prev.map((c) => {
          if (c.id !== caseId) return c;
          const nextTimeline = [...c.timeline];
          if (patch.status && patch.status !== c.status) {
            nextTimeline.push({
              id: `ctl-${Date.now()}`,
              timestamp: nowIso,
              author: user?.displayName || 'Analyst',
              action: `Status -> ${patch.status}`,
              details: `Case status updated to ${patch.status}.`,
            });
          }
          updated = { ...c, ...patch, timeline: nextTimeline, updatedAt: nowIso };
          return updated;
        }),
      );
      if (updated && user && firebaseAuthenticated && dataMode === 'live') {
        void socRepository.saveCase(user.orgId, user.uid, updated, false).catch(() => {});
      }
      recordAudit('case.update', 'case', caseId, `Updated case fields: ${Object.keys(patch).join(', ')}`);
      pushToast('Investigation case updated.', 'success');
    },
    [setCasesForMode, user, firebaseAuthenticated, dataMode, recordAudit, pushToast],
  );

  const addCaseComment = useCallback(
    (caseId: string, content: string) => {
      if (!content.trim() || !user) return;
      const nowIso = new Date().toISOString();
      setCasesForMode((prev) =>
        prev.map((c) =>
          c.id !== caseId
            ? c
            : {
                ...c,
                comments: [
                  ...c.comments,
                  { id: `cc-${Date.now()}`, author: user.displayName, content: content.trim(), timestamp: nowIso },
                ],
                updatedAt: nowIso,
              },
        ),
      );
      recordAudit('case.comment', 'case', caseId, 'Added comment to investigation case.');
      pushToast('Case note added.', 'success');
    },
    [setCasesForMode, user, recordAudit, pushToast],
  );

  const attachCaseEvidence = useCallback(
    (caseId: string, attachment: Omit<EvidenceAttachment, 'id' | 'uploadedAt' | 'uploadedBy'>) => {
      if (!user) return;
      const nowIso = new Date().toISOString();
      const evd: EvidenceAttachment = {
        ...attachment,
        id: `ce-${Date.now()}`,
        uploadedBy: user.displayName,
        uploadedAt: nowIso,
      };
      setCasesForMode((prev) =>
        prev.map((c) =>
          c.id !== caseId
            ? c
            : {
                ...c,
                evidence: [evd, ...c.evidence],
                updatedAt: nowIso,
              },
        ),
      );
      recordAudit('case.evidence', 'case', caseId, `Attached evidence ${evd.filename}`);
      pushToast(`Evidence "${evd.filename}" attached to case.`, 'success');
    },
    [setCasesForMode, user, recordAudit, pushToast],
  );

  // --- Assets ---
  const createAsset = useCallback(
    (payload: Omit<AssetItem, 'id' | 'orgId' | 'assetCode' | 'lastSeen' | 'isDemo'>): AssetItem => {
      const nowIso = new Date().toISOString();
      const item: AssetItem = {
        ...payload,
        id: `ast-${Date.now()}`,
        orgId: user?.orgId || 'sentinel-demo-org',
        assetCode: `AST-${Math.floor(100 + Math.random() * 899)}`,
        lastSeen: nowIso,
        isDemo: dataMode === 'demo',
      };
      setAssetsForMode((prev) => [item, ...prev]);
      if (user && firebaseAuthenticated && dataMode === 'live') {
        void socRepository.saveAsset(user.orgId, user.uid, item, true).catch(() => {});
      }
      recordAudit('asset.create', 'asset', item.assetCode, `Registered asset ${item.hostname} (${item.ipAddress})`);
      pushToast(`Asset ${item.hostname} registered.`, 'success');
      return item;
    },
    [user, dataMode, firebaseAuthenticated, setAssetsForMode, recordAudit, pushToast],
  );

  const updateAsset = useCallback(
    (assetId: string, patch: Partial<AssetItem>) => {
      let updated: AssetItem | undefined;
      setAssetsForMode((prev) =>
        prev.map((a) => {
          if (a.id !== assetId) return a;
          updated = { ...a, ...patch, lastSeen: new Date().toISOString() };
          return updated;
        }),
      );
      if (updated && user && firebaseAuthenticated && dataMode === 'live') {
        void socRepository.saveAsset(user.orgId, user.uid, updated, false).catch(() => {});
      }
      recordAudit('asset.update', 'asset', assetId, `Updated asset configuration.`);
      pushToast('Asset updated.', 'success');
    },
    [setAssetsForMode, user, firebaseAuthenticated, dataMode, recordAudit, pushToast],
  );

  const deleteAsset = useCallback(
    (assetId: string) => {
      setAssetsForMode((prev) => prev.filter((a) => a.id !== assetId));
      if (user && firebaseAuthenticated && dataMode === 'live') {
        void socRepository.deleteAsset(assetId).catch(() => {});
      }
      recordAudit('asset.delete', 'asset', assetId, 'Removed asset from inventory.');
      pushToast('Asset removed from inventory.', 'warning');
    },
    [setAssetsForMode, user, firebaseAuthenticated, dataMode, recordAudit, pushToast],
  );

  // --- Vulnerabilities ---
  const updateVulnerabilityStatus = useCallback(
    (vulnId: string, status: RemediationStatus) => {
      let updated: VulnerabilityItem | undefined;
      setVulnsForMode((prev) =>
        prev.map((v) => {
          if (v.id !== vulnId) return v;
          updated = { ...v, remediationStatus: status, updatedAt: new Date().toISOString() };
          return updated;
        }),
      );
      if (updated && user && firebaseAuthenticated && dataMode === 'live') {
        void socRepository.updateVulnerabilityStatus(user.uid, updated).catch(() => {});
      }
      recordAudit('vulnerability.remediation', 'vulnerability', vulnId, `Set remediation status to ${status}`);
      pushToast(`Vulnerability marked as ${status.replace('_', ' ')}.`, 'success');
    },
    [setVulnsForMode, user, firebaseAuthenticated, dataMode, recordAudit, pushToast],
  );

  // --- Threat Indicators ---
  const addThreatIndicator = useCallback(
    (payload: Omit<ThreatIndicator, 'id' | 'orgId' | 'lastSeen' | 'isDemo'>) => {
      const item: ThreatIndicator = {
        ...payload,
        id: `ioc-${Date.now()}`,
        orgId: user?.orgId || 'sentinel-demo-org',
        lastSeen: new Date().toISOString(),
        isDemo: dataMode === 'demo',
      };
      setIndicatorsForMode((prev) => [item, ...prev]);
      recordAudit('threat_intel.add_ioc', 'threat_indicator', item.value, `Added ${item.indicatorType} indicator.`);
      pushToast(`Added IoC ${item.value}.`, 'success');
    },
    [user, dataMode, setIndicatorsForMode, recordAudit, pushToast],
  );

  // --- Playbooks ---
  const togglePlaybookEnabled = useCallback(
    (playbookId: string) => {
      setPlaybooksForMode((prev) =>
        prev.map((p) => (p.id === playbookId ? { ...p, enabled: !p.enabled } : p)),
      );
      recordAudit('playbook.toggle', 'playbook', playbookId, 'Toggled playbook activation status.');
      pushToast('Playbook activation updated.', 'info');
    },
    [setPlaybooksForMode, recordAudit, pushToast],
  );

  const createPlaybook = useCallback(
    (payload: Omit<PlaybookItem, 'id' | 'orgId' | 'isDemo'>) => {
      const item: PlaybookItem = {
        ...payload,
        id: `pb-${Date.now()}`,
        orgId: user?.orgId || 'sentinel-demo-org',
        isDemo: dataMode === 'demo',
      };
      setPlaybooksForMode((prev) => [item, ...prev]);
      recordAudit('playbook.create', 'playbook', item.id, `Created playbook "${item.name}"`);
      pushToast(`Playbook "${item.name}" created.`, 'success');
    },
    [user, dataMode, setPlaybooksForMode, recordAudit, pushToast],
  );

  const triggerPlaybookRun = useCallback(
    (playbookId: string, targetSummary: string): PlaybookRunItem | null => {
      const pb = playbooks.find((p) => p.id === playbookId);
      if (!pb) return null;
      const nowIso = new Date().toISOString();
      const needsApproval = pb.requiresApproval || pb.actions.some((a) => a.highImpact);
      const run: PlaybookRunItem = {
        id: `run-${Date.now()}`,
        orgId: user?.orgId || 'sentinel-demo-org',
        playbookId: pb.id,
        playbookName: pb.name,
        triggeredBy: user?.displayName || 'SOC Analyst',
        targetSummary: targetSummary.trim() || 'Manual verification target',
        status: needsApproval ? 'pending_approval' : 'completed',
        requiresApproval: needsApproval,
        startedAt: nowIso,
        completedAt: needsApproval ? undefined : nowIso,
        logs: needsApproval
          ? [
              ...pb.actions
                .filter((a) => !a.highImpact)
                .map((a, idx) => `[Step ${idx + 1}] Executed: ${a.label}`),
              '[Safeguard] PAUSED: High-impact action requires explicit analyst/manager authorization before execution.',
            ]
          : pb.actions.map((a, idx) => `[Step ${idx + 1}] Completed: ${a.label}`),
        isDemo: dataMode === 'demo',
      };
      setRunsForMode((prev) => [run, ...prev]);
      setPlaybooksForMode((prev) =>
        prev.map((p) => (p.id === playbookId ? { ...p, lastRunAt: nowIso } : p)),
      );
      recordAudit('playbook.run', 'playbook_run', run.id, `Triggered "${pb.name}" (${run.status})`);
      pushToast(
        needsApproval
          ? `Playbook "${pb.name}" queued for explicit analyst approval.`
          : `Playbook "${pb.name}" completed.`,
        needsApproval ? 'warning' : 'success',
      );
      return run;
    },
    [playbooks, user, dataMode, setRunsForMode, setPlaybooksForMode, recordAudit, pushToast],
  );

  const decidePlaybookRun = useCallback(
    (runId: string, decision: 'approved' | 'rejected') => {
      const nowIso = new Date().toISOString();
      setRunsForMode((prev) =>
        prev.map((r) =>
          r.id !== runId
            ? r
            : {
                ...r,
                status: decision,
                approvedBy: `${user?.displayName || 'Manager'} (${user?.role || 'soc_manager'})`,
                completedAt: nowIso,
                logs: [
                  ...r.logs,
                  decision === 'approved'
                    ? `[Authorization] Approved by ${user?.displayName || 'Manager'}. Action handoff logged (no external host modified without connected integration).`
                    : `[Authorization] Rejected by ${user?.displayName || 'Manager'}. High-impact action aborted.`,
                ],
              },
        ),
      );
      recordAudit(`playbook.${decision}`, 'playbook_run', runId, `Playbook run ${decision}.`);
      pushToast(`Playbook execution ${decision}.`, decision === 'approved' ? 'success' : 'warning');
    },
    [setRunsForMode, user, recordAudit, pushToast],
  );

  // --- Reports ---
  const generateReport = useCallback(
    (payload: { title: string; category: ReportRecord['category']; dateRange: string; summary: string }): ReportRecord => {
      const item: ReportRecord = {
        id: `rep-${Date.now()}`,
        orgId: user?.orgId || 'sentinel-demo-org',
        title: payload.title.trim(),
        category: payload.category,
        dateRange: payload.dateRange,
        generatedBy: user?.displayName || 'SOC Analyst',
        generatedAt: new Date().toISOString(),
        summary: payload.summary.trim(),
        metrics: {
          totalAlerts: alerts.length,
          criticalAlerts: alerts.filter((a) => a.severity === 'critical').length,
          openIncidents: incidents.filter((i) => i.status !== 'closed' && i.status !== 'resolved').length,
          assetsMonitored: assets.length,
        },
        isDemo: dataMode === 'demo',
      };
      setReportsForMode((prev) => [item, ...prev]);
      if (user && firebaseAuthenticated && dataMode === 'live') {
        void socRepository.saveReport(user.orgId, user.uid, item).catch(() => {});
      }
      recordAudit('report.generate', 'report', item.id, `Generated ${item.category} report "${item.title}"`);
      pushToast(`Report "${item.title}" generated.`, 'success');
      return item;
    },
    [user, dataMode, alerts, incidents, assets, firebaseAuthenticated, setReportsForMode, recordAudit, pushToast],
  );

  // --- SIEM Queries ---
  const saveSiemQuery = useCallback(
    (name: string, queryStr: string) => {
      if (!name.trim() || !queryStr.trim()) return;
      const sq: SavedSiemQuery = {
        id: `sq-${Date.now()}`,
        name: name.trim(),
        query: queryStr.trim(),
        createdBy: user?.displayName || 'Analyst',
        createdAt: new Date().toISOString(),
      };
      setSavedQueries((prev) => [sq, ...prev]);
      pushToast(`Saved SIEM query "${sq.name}".`, 'success');
    },
    [user, pushToast],
  );

  const recordSearchHistory = useCallback((q: string) => {
    const cleaned = q.trim();
    if (!cleaned) return;
    setSearchHistory((prev) => [cleaned, ...prev.filter((x) => x !== cleaned)].slice(0, 12));
  }, []);

  // --- Integrations ---
  const testIntegration = useCallback(
    async (provider: IntegrationProvider, endpoint?: string): Promise<IntegrationConfigItem> => {
      const resp = await fetch(`/api/integrations/${provider}/test`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(sessionToken ? { Authorization: `Bearer ${sessionToken}` } : {}),
        },
        body: JSON.stringify({ endpoint }),
      });
      const data = (await resp.json()) as { integration: IntegrationConfigItem };
      setIntegrations((prev) =>
        prev.map((item) => (item.provider === provider ? data.integration : item)),
      );
      void refreshSystemData();
      recordAudit('integration.test', 'integration', provider, `Tested connection: ${data.integration.status}`);
      return data.integration;
    },
    [sessionToken, refreshSystemData, recordAudit],
  );

  const saveIntegrationEndpoint = useCallback(
    async (provider: IntegrationProvider, endpoint: string) => {
      const resp = await fetch(`/api/integrations/${provider}/config`, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/json',
          ...(sessionToken ? { Authorization: `Bearer ${sessionToken}` } : {}),
        },
        body: JSON.stringify({ endpoint }),
      });
      const data = (await resp.json()) as { integration?: IntegrationConfigItem; error?: string };
      if (!resp.ok || !data.integration) {
        throw new Error(data.error || 'Failed to update endpoint configuration.');
      }
      setIntegrations((prev) =>
        prev.map((item) => (item.provider === provider ? data.integration! : item)),
      );
      recordAudit('integration.config', 'integration', provider, `Updated integration endpoint.`);
      pushToast(`${data.integration.name} endpoint saved.`, 'success');
    },
    [sessionToken, recordAudit, pushToast],
  );

  const ingestSimulatedTestEvent = useCallback(
    async (payload: {
      source: SecurityEvent['source'];
      category: SecurityEvent['category'];
      severity: SecurityEvent['severity'];
      hostname: string;
      sourceIp: string;
      message: string;
    }) => {
      const resp = await fetch('/api/detection/evaluate', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(sessionToken ? { Authorization: `Bearer ${sessionToken}` } : {}),
        },
        body: JSON.stringify({ ...payload, mode: dataMode }),
      });
      if (!resp.ok) {
        throw new Error('Failed to evaluate security event.');
      }
      const data = (await resp.json()) as {
        event: SecurityEvent;
        detections: { ruleName: string; mitreTechnique: string }[];
      };
      if (data.detections.length > 0) {
        pushToast(
          `Detection rule matched: ${data.detections[0].ruleName} (${data.detections[0].mitreTechnique})`,
          'warning',
        );
      } else {
        pushToast(`Event ${data.event.eventCode} ingested via WebSocket stream.`, 'info');
      }
    },
    [sessionToken, dataMode, pushToast],
  );

  return (
    <SocDataContext.Provider
      value={{
        dataMode,
        setDataMode,
        wsStatus,
        streamPaused,
        setStreamPaused,
        events,
        alerts,
        incidents,
        cases,
        endpoints,
        networkEvents,
        threatIndicators,
        vulnerabilities,
        assets,
        playbooks,
        playbookRuns,
        reports,
        auditLogs,
        attackFlows,
        systemHealth,
        integrations,
        savedQueries,
        searchHistory,
        toasts,
        pushToast,
        dismissToast,
        refreshSystemData,
        updateAlertStatus,
        assignAlertAnalyst,
        addAlertNote,
        convertAlertToIncident,
        createIncident,
        updateIncident,
        addIncidentComment,
        attachIncidentEvidence,
        createCase,
        updateCase,
        addCaseComment,
        attachCaseEvidence,
        createAsset,
        updateAsset,
        deleteAsset,
        updateVulnerabilityStatus,
        addThreatIndicator,
        togglePlaybookEnabled,
        createPlaybook,
        triggerPlaybookRun,
        decidePlaybookRun,
        generateReport,
        saveSiemQuery,
        recordSearchHistory,
        testIntegration,
        saveIntegrationEndpoint,
        ingestSimulatedTestEvent,
      }}
    >
      {children}
    </SocDataContext.Provider>
  );
};

export function useSocData(): SocDataContextValue {
  const ctx = useContext(SocDataContext);
  if (!ctx) throw new Error('useSocData must be used inside SocDataProvider');
  return ctx;
}
