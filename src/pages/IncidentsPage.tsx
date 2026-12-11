import React, { useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { ArrowLeft, Paperclip, Plus } from 'lucide-react';
import {
  EmptyState,
  formatTimeAgo,
  ModalDialog,
  PageHeader,
  SeverityIndicator,
  StatusLabel,
} from '../components/SocPrimitives';
import { useAuth } from '../contexts/AuthContext';
import { useSocData } from '../contexts/SocDataContext';
import type { IncidentItem, IncidentPriority, IncidentStatus } from '../types/soc';
import { canTransitionIncidentStatus, hasPermission } from '../utils/socLogic';

const ANALYSTS = ['Elena Vance', 'Marcus Chen', 'Priya Nair', 'David Kim'];
const STATUSES: IncidentStatus[] = ['new', 'investigating', 'contained', 'resolved', 'closed'];

export const IncidentsPage: React.FC = () => {
  const { incidentId } = useParams();
  const navigate = useNavigate();
  const { user } = useAuth();
  const {
    incidents,
    createIncident,
    updateIncident,
    addIncidentComment,
    attachIncidentEvidence,
    pushToast,
  } = useSocData();

  const canManage = user ? hasPermission(user.role, 'manage:incidents') : false;

  const [statusFilter, setStatusFilter] = useState<IncidentStatus | 'all'>('all');
  const [createOpen, setCreateOpen] = useState(false);
  const [form, setForm] = useState({
    title: '',
    description: '',
    severity: 'high' as IncidentItem['severity'],
    priority: 'p2' as IncidentPriority,
    assignedAnalyst: 'Marcus Chen',
    affectedAsset: '',
  });

  const [commentText, setCommentText] = useState('');
  const [evidenceOpen, setEvidenceOpen] = useState(false);
  const [evidenceForm, setEvidenceForm] = useState({
    filename: '',
    sha256: '',
    notes: '',
  });

  // --- Detailed Incident Investigation View ---
  if (incidentId) {
    const incident = incidents.find((i) => i.id === incidentId);
    if (!incident) {
      return (
        <div className="space-y-4">
          <button
            type="button"
            onClick={() => navigate('/incidents')}
            className="inline-flex items-center gap-1.5 text-xs text-[#2589FF] hover:underline"
          >
            <ArrowLeft className="w-3.5 h-3.5" /> Back to Incidents
          </button>
          <EmptyState
            title="Incident not found"
            description="The requested incident does not exist in the active workspace mode."
          />
        </div>
      );
    }

    return (
      <div className="space-y-5">
        <button
          type="button"
          onClick={() => navigate('/incidents')}
          className="inline-flex items-center gap-1.5 text-xs text-[#2589FF] hover:underline"
        >
          <ArrowLeft className="w-3.5 h-3.5" /> Back to Incident Queue
        </button>

        <PageHeader
          title={`${incident.incidentCode}: ${incident.title}`}
          subtitle={`Priority ${incident.priority.toUpperCase()} · Assigned to ${incident.assignedAnalyst} · Updated ${formatTimeAgo(incident.updatedAt)}`}
          actions={
            <div className="flex items-center gap-2.5 flex-wrap">
              <SeverityIndicator severity={incident.severity} />
              <label htmlFor="inc-status-select" className="sr-only">Incident status</label>
              <select
                id="inc-status-select"
                disabled={!canManage}
                value={incident.status}
                onChange={(e) => {
                  const next = e.target.value as IncidentStatus;
                  if (user && !canTransitionIncidentStatus(incident.status, next, user.role)) {
                    pushToast('Closed incidents can only be reopened by an administrator.', 'warning');
                    return;
                  }
                  updateIncident(incident.id, { status: next });
                }}
                className="px-3 py-1.5 text-xs rounded-md bg-[#101722] border border-[#202A38] text-[#F4F7FB] disabled:opacity-50"
              >
                {STATUSES.map((s) => (
                  <option key={s} value={s}>
                    Status: {s.toUpperCase()}
                  </option>
                ))}
              </select>
              {canManage && (
                <button
                  type="button"
                  onClick={() => setEvidenceOpen(true)}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium rounded-md bg-[#151D29] text-[#F4F7FB] border border-[#202A38] hover:border-[#2589FF]/60"
                >
                  <Paperclip className="w-3.5 h-3.5" />
                  Attach Evidence
                </button>
              )}
            </div>
          }
        />

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Left Investigation Form & Notes */}
          <div className="lg:col-span-8 space-y-4">
            <section className="bg-[#101722] border border-[#202A38] rounded-lg p-5 space-y-3">
              <h2 className="text-sm font-semibold text-[#F4F7FB]">Incident Summary</h2>
              <p className="text-xs text-[#8995A7] leading-relaxed whitespace-pre-line">
                {incident.description}
              </p>
              {incident.affectedAssets.length > 0 && (
                <div className="text-xs pt-2 border-t border-[#202A38]">
                  <span className="text-[#8995A7]">Affected Assets: </span>
                  <span className="font-mono text-[#2589FF]">
                    {incident.affectedAssets.join(' · ')}
                  </span>
                </div>
              )}
            </section>

            {/* Root Cause, Resolution & Closure Report */}
            <section className="bg-[#101722] border border-[#202A38] rounded-lg p-5 space-y-4">
              <h2 className="text-sm font-semibold text-[#F4F7FB]">
                Root Cause Analysis & Closure Documentation
              </h2>
              <div className="space-y-3 text-xs">
                <div className="space-y-1">
                  <label htmlFor="inc-rc" className="text-[#8995A7] block">Root Cause</label>
                  <textarea
                    id="inc-rc"
                    rows={2}
                    disabled={!canManage}
                    defaultValue={incident.rootCause}
                    onBlur={(e) => {
                      if (e.target.value !== incident.rootCause) {
                        updateIncident(incident.id, { rootCause: e.target.value });
                      }
                    }}
                    placeholder="Document initial vector, exploited weakness, and forensic root cause..."
                    className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] disabled:opacity-60"
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="inc-res" className="text-[#8995A7] block">Resolution Notes</label>
                  <textarea
                    id="inc-res"
                    rows={2}
                    disabled={!canManage}
                    defaultValue={incident.resolutionNotes}
                    onBlur={(e) => {
                      if (e.target.value !== incident.resolutionNotes) {
                        updateIncident(incident.id, { resolutionNotes: e.target.value });
                      }
                    }}
                    placeholder="Containment steps, remediation patches, and verification evidence..."
                    className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] disabled:opacity-60"
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="inc-closure" className="text-[#8995A7] block">Closure Report</label>
                  <textarea
                    id="inc-closure"
                    rows={2}
                    disabled={!canManage}
                    defaultValue={incident.closureReport}
                    onBlur={(e) => {
                      if (e.target.value !== incident.closureReport) {
                        updateIncident(incident.id, { closureReport: e.target.value });
                      }
                    }}
                    placeholder="Executive post-incident summary and lessons learned..."
                    className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] disabled:opacity-60"
                  />
                </div>
              </div>
            </section>

            {/* Internal Comments */}
            <section className="bg-[#101722] border border-[#202A38] rounded-lg p-5 space-y-3">
              <h2 className="text-sm font-semibold text-[#F4F7FB]">
                Internal Responder Comments ({incident.comments.length})
              </h2>
              <div className="space-y-2">
                {incident.comments.map((c) => (
                  <div key={c.id} className="p-3 rounded bg-[#080C12] border border-[#202A38] text-xs">
                    <div className="flex justify-between text-[11px] text-[#8995A7]">
                      <span className="font-medium text-[#F4F7FB]">{c.author}</span>
                      <span className="font-mono">{formatTimeAgo(c.timestamp)}</span>
                    </div>
                    <p className="mt-1 text-[#F4F7FB]">{c.content}</p>
                  </div>
                ))}
                {incident.comments.length === 0 && (
                  <p className="text-xs text-[#8995A7]">No responder comments logged yet.</p>
                )}
              </div>
              {canManage && (
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (!commentText.trim()) return;
                    addIncidentComment(incident.id, commentText);
                    setCommentText('');
                  }}
                  className="flex gap-2"
                >
                  <input
                    aria-label="Add internal comment"
                    type="text"
                    value={commentText}
                    onChange={(e) => setCommentText(e.target.value)}
                    placeholder="Post responder update..."
                    className="flex-1 px-3 py-2 text-xs rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
                  />
                  <button
                    type="submit"
                    className="px-4 py-2 text-xs font-medium rounded bg-[#2589FF] hover:bg-[#1B76E3] text-[#F4F7FB]"
                  >
                    Post
                  </button>
                </form>
              )}
            </section>
          </div>

          {/* Right Column: Evidence & Timeline */}
          <div className="lg:col-span-4 space-y-4">
            <section className="bg-[#101722] border border-[#202A38] rounded-lg p-5 space-y-3">
              <h2 className="text-sm font-semibold text-[#F4F7FB]">
                Forensic Evidence ({incident.evidence.length})
              </h2>
              <div className="space-y-2.5 text-xs">
                {incident.evidence.map((evd) => (
                  <div key={evd.id} className="p-3 rounded bg-[#080C12] border border-[#202A38] space-y-1">
                    <div className="font-mono font-medium text-[#2589FF] break-all">{evd.filename}</div>
                    <div className="font-mono text-[11px] text-[#8995A7] break-all">
                      SHA-256: {evd.sha256}
                    </div>
                    <p className="text-[#8995A7]">{evd.notes}</p>
                    <div className="text-[11px] text-[#8995A7]">
                      Uploaded by {evd.uploadedBy} · {formatTimeAgo(evd.uploadedAt)}
                    </div>
                  </div>
                ))}
                {incident.evidence.length === 0 && (
                  <p className="text-[#8995A7]">No evidence artifacts attached yet.</p>
                )}
              </div>
            </section>

            <section className="bg-[#101722] border border-[#202A38] rounded-lg p-5 space-y-3">
              <h2 className="text-sm font-semibold text-[#F4F7FB]">Investigation Timeline</h2>
              <div className="space-y-3 text-xs">
                {incident.timeline.map((item) => (
                  <div key={item.id} className="pl-3 border-l border-[#202A38] space-y-0.5">
                    <div className="flex justify-between gap-2">
                      <span className="font-medium text-[#F4F7FB]">{item.action}</span>
                      <span className="font-mono text-[11px] text-[#8995A7]">{formatTimeAgo(item.timestamp)}</span>
                    </div>
                    <div className="text-[#8995A7]">{item.details}</div>
                    <div className="text-[11px] text-[#2589FF]">{item.author}</div>
                  </div>
                ))}
              </div>
            </section>
          </div>
        </div>

        {/* Attach Evidence Modal */}
        <ModalDialog
          open={evidenceOpen}
          title="Attach Evidence Metadata"
          onClose={() => setEvidenceOpen(false)}
        >
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (!evidenceForm.filename.trim()) return;
              attachIncidentEvidence(incident.id, {
                filename: evidenceForm.filename.trim(),
                sha256:
                  evidenceForm.sha256.trim() ||
                  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
                sizeBytes: 65536,
                notes: evidenceForm.notes.trim() || 'Uploaded during incident investigation.',
              });
              setEvidenceForm({ filename: '', sha256: '', notes: '' });
              setEvidenceOpen(false);
            }}
            className="space-y-3 text-xs"
          >
            <div className="space-y-1">
              <label htmlFor="evd-name" className="text-[#8995A7] block">Artifact Filename</label>
              <input
                id="evd-name"
                type="text"
                required
                value={evidenceForm.filename}
                onChange={(e) => setEvidenceForm({ ...evidenceForm, filename: e.target.value })}
                placeholder="capture-20261210.pcap"
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] font-mono"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="evd-hash" className="text-[#8995A7] block">SHA-256 Digest</label>
              <input
                id="evd-hash"
                type="text"
                value={evidenceForm.sha256}
                onChange={(e) => setEvidenceForm({ ...evidenceForm, sha256: e.target.value })}
                placeholder="64-character hex digest"
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] font-mono"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="evd-notes" className="text-[#8995A7] block">Chain-of-Custody Notes</label>
              <textarea
                id="evd-notes"
                rows={2}
                value={evidenceForm.notes}
                onChange={(e) => setEvidenceForm({ ...evidenceForm, notes: e.target.value })}
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setEvidenceOpen(false)}
                className="px-3.5 py-2 rounded bg-[#151D29] text-[#F4F7FB] border border-[#202A38]"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-4 py-2 rounded bg-[#2589FF] hover:bg-[#1B76E3] text-[#F4F7FB] font-medium"
              >
                Record Evidence
              </button>
            </div>
          </form>
        </ModalDialog>
      </div>
    );
  }

  // --- Incident Queue View ---
  const filtered = incidents.filter(
    (inc) => statusFilter === 'all' || inc.status === statusFilter,
  );

  return (
    <div className="space-y-5">
      <PageHeader
        title="Incident Management"
        subtitle="Coordinate incident response lifecycle from triage and containment through closure reporting."
        actions={
          canManage && (
            <button
              type="button"
              onClick={() => setCreateOpen(true)}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-md bg-[#2589FF] hover:bg-[#1B76E3] text-[#F4F7FB]"
            >
              <Plus className="w-3.5 h-3.5" />
              New Incident
            </button>
          )
        }
      />

      <div className="flex items-center gap-1 p-0.5 rounded-md bg-[#101722] border border-[#202A38] w-fit flex-wrap">
        {(['all', ...STATUSES] as const).map((st) => (
          <button
            key={st}
            type="button"
            onClick={() => setStatusFilter(st)}
            className={`px-3 py-1.5 text-xs font-medium capitalize rounded transition-colors ${
              statusFilter === st
                ? 'bg-[#151D29] text-[#F4F7FB] border border-[#2589FF]/50'
                : 'text-[#8995A7] hover:text-[#F4F7FB] border border-transparent'
            }`}
          >
            {st === 'all' ? 'All Statuses' : st}
          </button>
        ))}
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          title="No incidents in this status"
          description="Convert an escalated alert or create a new incident to begin structured response."
        />
      ) : (
        <div className="bg-[#101722] border border-[#202A38] rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#202A38] text-[11px] font-medium text-[#8995A7] bg-[#080C12]">
                  <th className="py-2.5 px-4">Incident ID</th>
                  <th className="py-2.5 px-4">Severity</th>
                  <th className="py-2.5 px-4">Priority</th>
                  <th className="py-2.5 px-4">Title</th>
                  <th className="py-2.5 px-4">Assigned Analyst</th>
                  <th className="py-2.5 px-4">Status</th>
                  <th className="py-2.5 px-4 text-right">Updated</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#202A38] text-xs">
                {filtered.map((inc) => (
                  <tr
                    key={inc.id}
                    onClick={() => navigate(`/incidents/${inc.id}`)}
                    className="hover:bg-[#151D29] cursor-pointer transition-colors"
                  >
                    <td className="py-3 px-4 font-mono text-[#2589FF] whitespace-nowrap">
                      {inc.incidentCode}
                    </td>
                    <td className="py-3 px-4">
                      <SeverityIndicator severity={inc.severity} />
                    </td>
                    <td className="py-3 px-4 font-mono uppercase text-[#F4F7FB]">{inc.priority}</td>
                    <td className="py-3 px-4 font-medium text-[#F4F7FB]">{inc.title}</td>
                    <td className="py-3 px-4 text-[#8995A7] whitespace-nowrap">{inc.assignedAnalyst}</td>
                    <td className="py-3 px-4">
                      <StatusLabel status={inc.status} />
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-[#8995A7] whitespace-nowrap">
                      {formatTimeAgo(inc.updatedAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Create Incident Modal */}
      <ModalDialog open={createOpen} title="Create Security Incident" onClose={() => setCreateOpen(false)}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (form.title.trim().length < 3) return;
            const created = createIncident({
              title: form.title,
              description: form.description,
              severity: form.severity,
              priority: form.priority,
              assignedAnalyst: form.assignedAnalyst,
              affectedAssets: form.affectedAsset.trim() ? [form.affectedAsset.trim()] : [],
            });
            setCreateOpen(false);
            setForm({
              title: '',
              description: '',
              severity: 'high',
              priority: 'p2',
              assignedAnalyst: 'Marcus Chen',
              affectedAsset: '',
            });
            navigate(`/incidents/${created.id}`);
          }}
          className="space-y-3.5 text-xs"
        >
          <div className="space-y-1">
            <label htmlFor="new-inc-title" className="text-[#8995A7] block">Incident Title</label>
            <input
              id="new-inc-title"
              type="text"
              required
              minLength={3}
              value={form.title}
              onChange={(e) => setForm({ ...form, title: e.target.value })}
              placeholder="e.g. Suspected lateral movement on Frankfurt DMZ"
              className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
            />
          </div>
          <div className="grid grid-cols-3 gap-3">
            <div className="space-y-1">
              <label htmlFor="new-inc-sev" className="text-[#8995A7] block">Severity</label>
              <select
                id="new-inc-sev"
                value={form.severity}
                onChange={(e) => setForm({ ...form, severity: e.target.value as IncidentItem['severity'] })}
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
            <div className="space-y-1">
              <label htmlFor="new-inc-prio" className="text-[#8995A7] block">Priority</label>
              <select
                id="new-inc-prio"
                value={form.priority}
                onChange={(e) => setForm({ ...form, priority: e.target.value as IncidentPriority })}
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
              >
                <option value="p1">P1</option>
                <option value="p2">P2</option>
                <option value="p3">P3</option>
                <option value="p4">P4</option>
              </select>
            </div>
            <div className="space-y-1">
              <label htmlFor="new-inc-analyst" className="text-[#8995A7] block">Lead Analyst</label>
              <select
                id="new-inc-analyst"
                value={form.assignedAnalyst}
                onChange={(e) => setForm({ ...form, assignedAnalyst: e.target.value })}
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
              >
                {ANALYSTS.map((a) => (
                  <option key={a} value={a}>{a}</option>
                ))}
              </select>
            </div>
          </div>
          <div className="space-y-1">
            <label htmlFor="new-inc-asset" className="text-[#8995A7] block">Affected Asset (optional)</label>
            <input
              id="new-inc-asset"
              type="text"
              value={form.affectedAsset}
              onChange={(e) => setForm({ ...form, affectedAsset: e.target.value })}
              placeholder="edge-vpn-fra02.aegis.corp"
              className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] font-mono"
            />
          </div>
          <div className="space-y-1">
            <label htmlFor="new-inc-desc" className="text-[#8995A7] block">Description</label>
            <textarea
              id="new-inc-desc"
              rows={3}
              required
              value={form.description}
              onChange={(e) => setForm({ ...form, description: e.target.value })}
              className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setCreateOpen(false)}
              className="px-3.5 py-2 rounded bg-[#151D29] text-[#F4F7FB] border border-[#202A38]"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-2 rounded bg-[#2589FF] hover:bg-[#1B76E3] text-[#F4F7FB] font-medium"
            >
              Create Incident
            </button>
          </div>
        </form>
      </ModalDialog>
    </div>
  );
};
