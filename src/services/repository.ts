import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
} from 'firebase/firestore';
import { db, handleFirestoreError, OperationType } from './firebase';
import type {
  AlertItem,
  AssetItem,
  AuditLogEntry,
  IncidentItem,
  InvestigationCase,
  PlaybookItem,
  ReportRecord,
  SocUser,
  VulnerabilityItem,
} from '../types/soc';

/**
 * Database-agnostic Data Access Repository interface.
 * Initially implemented with Cloud Firestore; structured so a PostgreSQL adapter
 * (e.g. Drizzle/pg via REST) can drop in without altering UI or workflow code.
 */
export interface ISocRepository {
  ensureUserProfile(user: SocUser): Promise<SocUser>;
  listAlerts(orgId: string): Promise<AlertItem[]>;
  saveAlert(orgId: string, uid: string, alert: AlertItem, isNew: boolean): Promise<void>;
  listIncidents(orgId: string): Promise<IncidentItem[]>;
  saveIncident(orgId: string, uid: string, incident: IncidentItem, isNew: boolean): Promise<void>;
  listAssets(orgId: string): Promise<AssetItem[]>;
  saveAsset(orgId: string, uid: string, asset: AssetItem, isNew: boolean): Promise<void>;
  deleteAsset(assetId: string): Promise<void>;
  listCases(orgId: string): Promise<InvestigationCase[]>;
  saveCase(orgId: string, uid: string, item: InvestigationCase, isNew: boolean): Promise<void>;
  listVulnerabilities(orgId: string): Promise<VulnerabilityItem[]>;
  updateVulnerabilityStatus(
    uid: string,
    vuln: VulnerabilityItem,
  ): Promise<void>;
  listPlaybooks(orgId: string): Promise<PlaybookItem[]>;
  listReports(orgId: string): Promise<ReportRecord[]>;
  saveReport(orgId: string, uid: string, report: ReportRecord): Promise<void>;
  listAuditLogs(orgId: string): Promise<AuditLogEntry[]>;
  appendAuditLog(orgId: string, uid: string, entry: AuditLogEntry): Promise<void>;
}

function sanitizeId(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9_-]/g, '-').slice(0, 120);
}

export class FirestoreSocRepository implements ISocRepository {
  async ensureUserProfile(user: SocUser): Promise<SocUser> {
    const uid = sanitizeId(user.uid);
    const ref = doc(db, 'users', uid);
    try {
      const snap = await getDoc(ref);
      if (snap.exists()) {
        const data = snap.data();
        return {
          ...user,
          displayName: String(data.displayName || user.displayName),
          orgId: String(data.orgId || user.orgId),
          role: (data.role as SocUser['role']) || user.role,
          department: String(data.department || user.department),
        };
      }
      await setDoc(ref, {
        uid,
        email: user.email.slice(0, 160),
        displayName: user.displayName.slice(0, 120),
        orgId: sanitizeId(user.orgId),
        role: user.email === 'sujithss810@gmail.com' ? 'super_admin' : 'security_analyst',
        department: (user.department || 'Security Operations').slice(0, 80),
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
      return user;
    } catch (error) {
      handleFirestoreError(error, OperationType.WRITE, `users/${uid}`);
    }
  }

  async listAlerts(orgId: string): Promise<AlertItem[]> {
    const path = 'alerts';
    try {
      const q = query(collection(db, path), where('orgId', '==', orgId), limit(100));
      const snap = await getDocs(q);
      return snap.docs.map((d) => {
        const x = d.data();
        return {
          id: d.id,
          orgId: String(x.orgId),
          alertCode: String(x.alertCode),
          title: String(x.title),
          description: String(x.description),
          severity: x.severity,
          status: x.status,
          sourceIp: String(x.sourceIp || ''),
          destinationIp: String(x.destinationIp || ''),
          affectedAsset: String(x.affectedAsset || ''),
          detectionRule: String(x.detectionRule || ''),
          mitreTechnique: String(x.mitreTechnique || ''),
          assignedAnalyst: String(x.assignedAnalyst || 'Unassigned'),
          notes: x.notes ? [{ id: 'n-fs', author: 'Analyst', content: String(x.notes), timestamp: new Date().toISOString() }] : [],
          timestamp: x.createdAt?.toDate?.()?.toISOString?.() || new Date().toISOString(),
          updatedAt: x.updatedAt?.toDate?.()?.toISOString?.() || new Date().toISOString(),
          isDemo: false,
        } as AlertItem;
      });
    } catch (error) {
      handleFirestoreError(error, OperationType.LIST, path);
    }
  }

  async saveAlert(orgId: string, uid: string, alert: AlertItem, isNew: boolean): Promise<void> {
    const id = sanitizeId(alert.id);
    const ref = doc(db, 'alerts', id);
    const noteStr = alert.notes.map((n) => `${n.author}: ${n.content}`).join('\n').slice(0, 2000);
    try {
      if (isNew) {
        await setDoc(ref, {
          orgId: sanitizeId(orgId),
          alertCode: alert.alertCode.slice(0, 64),
          title: alert.title.slice(0, 200),
          description: alert.description.slice(0, 2000),
          severity: alert.severity,
          status: alert.status,
          sourceIp: alert.sourceIp.slice(0, 64),
          destinationIp: alert.destinationIp.slice(0, 64),
          affectedAsset: alert.affectedAsset.slice(0, 120),
          detectionRule: alert.detectionRule.slice(0, 160),
          mitreTechnique: alert.mitreTechnique.slice(0, 64),
          assignedAnalyst: alert.assignedAnalyst.slice(0, 120),
          notes: noteStr,
          createdBy: sanitizeId(uid),
          updatedBy: sanitizeId(uid),
          createdAt: serverTimestamp(),
          updatedAt: serverTimestamp(),
        });
      } else {
        await updateDoc(ref, {
          status: alert.status,
          assignedAnalyst: alert.assignedAnalyst.slice(0, 120),
          notes: noteStr,
          severity: alert.severity,
          updatedBy: sanitizeId(uid),
          updatedAt: serverTimestamp(),
        });
      }
    } catch (error) {
      handleFirestoreError(error, isNew ? OperationType.CREATE : OperationType.UPDATE, `alerts/${id}`);
    }
  }

  async listIncidents(orgId: string): Promise<IncidentItem[]> {
    const path = 'incidents';
    try {
      const q = query(collection(db, path), where('orgId', '==', orgId), limit(100));
      const snap = await getDocs(q);
      return snap.docs.map((d) => {
        const x = d.data();
        return {
          id: d.id,
          orgId: String(x.orgId),
          incidentCode: String(x.incidentCode),
          title: String(x.title),
          description: String(x.description || ''),
          severity: x.severity,
          priority: x.priority,
          status: x.status,
          assignedAnalyst: String(x.assignedAnalyst || 'Unassigned'),
          affectedAssets: [],
          mitreTechniques: [],
          rootCause: String(x.rootCause || ''),
          resolutionNotes: String(x.resolutionNotes || ''),
          closureReport: String(x.closureReport || ''),
          timeline: [],
          evidence: [],
          comments: [],
          createdAt: x.createdAt?.toDate?.()?.toISOString?.() || new Date().toISOString(),
          updatedAt: x.updatedAt?.toDate?.()?.toISOString?.() || new Date().toISOString(),
          isDemo: false,
        } as IncidentItem;
      });
    } catch (error) {
      handleFirestoreError(error, OperationType.LIST, path);
    }
  }

  async saveIncident(orgId: string, uid: string, incident: IncidentItem, isNew: boolean): Promise<void> {
    const id = sanitizeId(incident.id);
    const ref = doc(db, 'incidents', id);
    try {
      if (isNew) {
        await setDoc(ref, {
          orgId: sanitizeId(orgId),
          incidentCode: incident.incidentCode.slice(0, 64),
          title: incident.title.slice(0, 200),
          description: incident.description.slice(0, 2500),
          severity: incident.severity,
          priority: incident.priority,
          status: incident.status,
          assignedAnalyst: incident.assignedAnalyst.slice(0, 120),
          rootCause: incident.rootCause.slice(0, 2000),
          resolutionNotes: incident.resolutionNotes.slice(0, 2000),
          closureReport: incident.closureReport.slice(0, 4000),
          createdBy: sanitizeId(uid),
          updatedBy: sanitizeId(uid),
          createdAt: serverTimestamp(),
          updatedAt: serverTimestamp(),
        });
      } else {
        await updateDoc(ref, {
          status: incident.status,
          priority: incident.priority,
          severity: incident.severity,
          assignedAnalyst: incident.assignedAnalyst.slice(0, 120),
          rootCause: incident.rootCause.slice(0, 2000),
          resolutionNotes: incident.resolutionNotes.slice(0, 2000),
          closureReport: incident.closureReport.slice(0, 4000),
          updatedBy: sanitizeId(uid),
          updatedAt: serverTimestamp(),
        });
      }
    } catch (error) {
      handleFirestoreError(error, isNew ? OperationType.CREATE : OperationType.UPDATE, `incidents/${id}`);
    }
  }

  async listAssets(orgId: string): Promise<AssetItem[]> {
    const path = 'assets';
    try {
      const q = query(collection(db, path), where('orgId', '==', orgId), limit(100));
      const snap = await getDocs(q);
      return snap.docs.map((d) => {
        const x = d.data();
        return {
          id: d.id,
          orgId: String(x.orgId),
          assetCode: String(x.assetCode),
          hostname: String(x.hostname),
          assetType: x.assetType,
          ipAddress: String(x.ipAddress),
          macAddress: String(x.macAddress || ''),
          os: String(x.os),
          owner: String(x.owner),
          department: String(x.department),
          location: String(x.location),
          criticality: x.criticality,
          monitoringStatus: x.monitoringStatus,
          lastSeen: x.lastSeen?.toDate?.()?.toISOString?.() || new Date().toISOString(),
          isDemo: false,
        } as AssetItem;
      });
    } catch (error) {
      handleFirestoreError(error, OperationType.LIST, path);
    }
  }

  async saveAsset(orgId: string, uid: string, asset: AssetItem, isNew: boolean): Promise<void> {
    const id = sanitizeId(asset.id);
    const ref = doc(db, 'assets', id);
    try {
      if (isNew) {
        await setDoc(ref, {
          orgId: sanitizeId(orgId),
          assetCode: asset.assetCode.slice(0, 64),
          hostname: asset.hostname.slice(0, 120),
          assetType: asset.assetType,
          ipAddress: asset.ipAddress.slice(0, 64),
          macAddress: asset.macAddress.slice(0, 32),
          os: asset.os.slice(0, 120),
          owner: asset.owner.slice(0, 120),
          department: asset.department.slice(0, 80),
          location: asset.location.slice(0, 120),
          criticality: asset.criticality,
          monitoringStatus: asset.monitoringStatus,
          lastSeen: serverTimestamp(),
          createdBy: sanitizeId(uid),
          updatedBy: sanitizeId(uid),
          createdAt: serverTimestamp(),
          updatedAt: serverTimestamp(),
        });
      } else {
        await updateDoc(ref, {
          hostname: asset.hostname.slice(0, 120),
          assetType: asset.assetType,
          ipAddress: asset.ipAddress.slice(0, 64),
          macAddress: asset.macAddress.slice(0, 32),
          os: asset.os.slice(0, 120),
          owner: asset.owner.slice(0, 120),
          department: asset.department.slice(0, 80),
          location: asset.location.slice(0, 120),
          criticality: asset.criticality,
          monitoringStatus: asset.monitoringStatus,
          updatedBy: sanitizeId(uid),
          updatedAt: serverTimestamp(),
        });
      }
    } catch (error) {
      handleFirestoreError(error, isNew ? OperationType.CREATE : OperationType.UPDATE, `assets/${id}`);
    }
  }

  async deleteAsset(assetId: string): Promise<void> {
    const id = sanitizeId(assetId);
    try {
      await deleteDoc(doc(db, 'assets', id));
    } catch (error) {
      handleFirestoreError(error, OperationType.DELETE, `assets/${id}`);
    }
  }

  async listCases(orgId: string): Promise<InvestigationCase[]> {
    const path = 'cases';
    try {
      const q = query(collection(db, path), where('orgId', '==', orgId), limit(100));
      const snap = await getDocs(q);
      return snap.docs.map((d) => {
        const x = d.data();
        return {
          id: d.id,
          orgId: String(x.orgId),
          caseCode: String(x.caseCode),
          title: String(x.title),
          summary: String(x.summary || ''),
          status: x.status,
          assignedAnalyst: String(x.assignedAnalyst || 'Unassigned'),
          attachedAlertIds: [],
          evidence: [],
          comments: [],
          timeline: [],
          findings: String(x.findings || ''),
          createdAt: x.createdAt?.toDate?.()?.toISOString?.() || new Date().toISOString(),
          updatedAt: x.updatedAt?.toDate?.()?.toISOString?.() || new Date().toISOString(),
          isDemo: false,
        } as InvestigationCase;
      });
    } catch (error) {
      handleFirestoreError(error, OperationType.LIST, path);
    }
  }

  async saveCase(orgId: string, uid: string, item: InvestigationCase, isNew: boolean): Promise<void> {
    const id = sanitizeId(item.id);
    const ref = doc(db, 'cases', id);
    try {
      if (isNew) {
        await setDoc(ref, {
          orgId: sanitizeId(orgId),
          caseCode: item.caseCode.slice(0, 64),
          title: item.title.slice(0, 200),
          summary: item.summary.slice(0, 2500),
          status: item.status,
          assignedAnalyst: item.assignedAnalyst.slice(0, 120),
          findings: item.findings.slice(0, 3000),
          createdBy: sanitizeId(uid),
          updatedBy: sanitizeId(uid),
          createdAt: serverTimestamp(),
          updatedAt: serverTimestamp(),
        });
      } else {
        await updateDoc(ref, {
          status: item.status,
          summary: item.summary.slice(0, 2500),
          assignedAnalyst: item.assignedAnalyst.slice(0, 120),
          findings: item.findings.slice(0, 3000),
          updatedBy: sanitizeId(uid),
          updatedAt: serverTimestamp(),
        });
      }
    } catch (error) {
      handleFirestoreError(error, isNew ? OperationType.CREATE : OperationType.UPDATE, `cases/${id}`);
    }
  }

  async listVulnerabilities(orgId: string): Promise<VulnerabilityItem[]> {
    const path = 'vulnerabilities';
    try {
      const q = query(collection(db, path), where('orgId', '==', orgId), limit(100));
      const snap = await getDocs(q);
      return snap.docs.map((d) => {
        const x = d.data();
        return {
          id: d.id,
          orgId: String(x.orgId),
          cveId: String(x.cveId),
          software: String(x.software),
          affectedAssets: [],
          cvssScore: Number(x.cvssScore || 0),
          severity: x.severity,
          remediationStatus: x.remediationStatus,
          patchRecommendation: String(x.patchRecommendation || ''),
          publishedDate: x.createdAt?.toDate?.()?.toISOString?.()?.slice(0, 10) || '',
          updatedAt: x.updatedAt?.toDate?.()?.toISOString?.() || new Date().toISOString(),
          isDemo: false,
        } as VulnerabilityItem;
      });
    } catch (error) {
      handleFirestoreError(error, OperationType.LIST, path);
    }
  }

  async updateVulnerabilityStatus(uid: string, vuln: VulnerabilityItem): Promise<void> {
    const id = sanitizeId(vuln.id);
    try {
      await updateDoc(doc(db, 'vulnerabilities', id), {
        remediationStatus: vuln.remediationStatus,
        patchRecommendation: vuln.patchRecommendation.slice(0, 1000),
        updatedBy: sanitizeId(uid),
        updatedAt: serverTimestamp(),
      });
    } catch (error) {
      handleFirestoreError(error, OperationType.UPDATE, `vulnerabilities/${id}`);
    }
  }

  async listPlaybooks(orgId: string): Promise<PlaybookItem[]> {
    const path = 'playbooks';
    try {
      const q = query(collection(db, path), where('orgId', '==', orgId), limit(50));
      const snap = await getDocs(q);
      return snap.docs.map((d) => {
        const x = d.data();
        return {
          id: d.id,
          orgId: String(x.orgId),
          name: String(x.name),
          description: String(x.description || ''),
          triggerType: x.triggerType,
          triggerCondition: 'Configured in Firestore',
          enabled: Boolean(x.enabled),
          requiresApproval: Boolean(x.requiresApproval),
          actions: [],
          isDemo: false,
        } as PlaybookItem;
      });
    } catch (error) {
      handleFirestoreError(error, OperationType.LIST, path);
    }
  }

  async listReports(orgId: string): Promise<ReportRecord[]> {
    const path = 'reports';
    try {
      const q = query(collection(db, path), where('orgId', '==', orgId), limit(50));
      const snap = await getDocs(q);
      return snap.docs.map((d) => {
        const x = d.data();
        return {
          id: d.id,
          orgId: String(x.orgId),
          title: String(x.title),
          category: x.category,
          dateRange: 'Persisted Report',
          generatedBy: String(x.createdBy),
          generatedAt: x.createdAt?.toDate?.()?.toISOString?.() || new Date().toISOString(),
          summary: String(x.summary || ''),
          metrics: {},
          isDemo: false,
        } as ReportRecord;
      });
    } catch (error) {
      handleFirestoreError(error, OperationType.LIST, path);
    }
  }

  async saveReport(orgId: string, uid: string, report: ReportRecord): Promise<void> {
    const id = sanitizeId(report.id);
    try {
      await setDoc(doc(db, 'reports', id), {
        orgId: sanitizeId(orgId),
        title: report.title.slice(0, 160),
        category: report.category,
        summary: report.summary.slice(0, 2000),
        createdBy: sanitizeId(uid),
        createdAt: serverTimestamp(),
      });
    } catch (error) {
      handleFirestoreError(error, OperationType.CREATE, `reports/${id}`);
    }
  }

  async listAuditLogs(orgId: string): Promise<AuditLogEntry[]> {
    const path = 'audit_logs';
    try {
      const q = query(collection(db, path), where('orgId', '==', orgId), limit(100));
      const snap = await getDocs(q);
      return snap.docs.map((d) => {
        const x = d.data();
        return {
          id: d.id,
          orgId: String(x.orgId),
          actorUid: String(x.actorUid),
          actorName: String(x.actorName || x.actorUid),
          actorRole: 'security_analyst',
          action: String(x.action),
          resourceType: String(x.resourceType),
          resourceId: String(x.resourceId || ''),
          details: String(x.details || ''),
          ipAddress: 'Firestore Audit',
          timestamp: x.createdAt?.toDate?.()?.toISOString?.() || new Date().toISOString(),
          isDemo: false,
        } as AuditLogEntry;
      });
    } catch (error) {
      handleFirestoreError(error, OperationType.LIST, path);
    }
  }

  async appendAuditLog(orgId: string, uid: string, entry: AuditLogEntry): Promise<void> {
    const id = sanitizeId(entry.id);
    try {
      await setDoc(doc(db, 'audit_logs', id), {
        orgId: sanitizeId(orgId),
        actorUid: sanitizeId(uid),
        actorName: entry.actorName.slice(0, 120),
        action: entry.action.slice(0, 120),
        resourceType: entry.resourceType.slice(0, 64),
        resourceId: entry.resourceId.slice(0, 128),
        details: entry.details.slice(0, 1000),
        createdAt: serverTimestamp(),
      });
    } catch (error) {
      handleFirestoreError(error, OperationType.CREATE, `audit_logs/${id}`);
    }
  }
}

export const socRepository: ISocRepository = new FirestoreSocRepository();
