import React, { useState } from 'react';
import { FileDown, Plus } from 'lucide-react';
import {
  EmptyState,
  formatTimeAgo,
  ModalDialog,
  PageHeader,
  StatusLabel,
} from '../components/SocPrimitives';
import { useAuth } from '../contexts/AuthContext';
import { useSocData } from '../contexts/SocDataContext';
import type { CaseStatus } from '../types/soc';
import { hasPermission } from '../utils/socLogic';

export const CasesPage: React.FC = () => {
  const { user } = useAuth();
  const {
    cases,
    alerts,
    createCase,
    updateCase,
    addCaseComment,
    attachCaseEvidence,
    generateReport,
  } = useSocData();

  const canManage = user ? hasPermission(user.role, 'manage:cases') : false;

  const [selectedId, setSelectedId] = useState<string | null>(cases[0]?.id ?? null);
  const [createOpen, setCreateOpen] = useState(false);
  const [comment, setComment] = useState('');
  const [form, setForm] = useState({
    title: '',
    summary: '',
    assignedAnalyst: 'Elena Vance',
    selectedAlertIds: [] as string[],
  });

  const activeCase = cases.find((c) => c.id === selectedId) || cases[0] || null;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Case Management"
        subtitle="Correlate multiple alerts into formal forensic investigation dossiers, record findings, and generate case reports."
        actions={
          canManage && (
            <button
              type="button"
              onClick={() => setCreateOpen(true)}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-md bg-[#2589FF] hover:bg-[#1B76E3] text-[#F4F7FB]"
            >
              <Plus className="w-3.5 h-3.5" />
              New Investigation Case
            </button>
          )
        }
      />

      {cases.length === 0 ? (
        <EmptyState
          title="No investigation cases"
          description="Open a new case to group related alerts, forensic evidence, and analyst findings."
        />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Case List */}
          <div className="lg:col-span-4 space-y-2.5">
            {cases.map((c) => (
              <button
                key={c.id}
                type="button"
                onClick={() => setSelectedId(c.id)}
                className={`w-full text-left p-4 rounded-lg border transition-colors space-y-1.5 ${
                  activeCase?.id === c.id
                    ? 'bg-[#151D29] border-[#2589FF]/60'
                    : 'bg-[#101722] border-[#202A38] hover:border-[#2F3E54]'
                }`}
              >
                <div className="flex items-center justify-between text-xs">
                  <span className="font-mono text-[#2589FF]">{c.caseCode}</span>
                  <StatusLabel status={c.status} />
                </div>
                <div className="text-sm font-medium text-[#F4F7FB]">{c.title}</div>
                <div className="text-xs text-[#8995A7] flex justify-between">
                  <span>{c.assignedAnalyst}</span>
                  <span className="font-mono">{c.attachedAlertIds.length} alerts</span>
                </div>
              </button>
            ))}
          </div>

          {/* Active Case Workspace */}
          {activeCase && (
            <div className="lg:col-span-8 bg-[#101722] border border-[#202A38] rounded-lg p-5 space-y-5 text-xs">
              <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-[#202A38]">
                <div>
                  <div className="font-mono text-[#2589FF]">{activeCase.caseCode}</div>
                  <h2 className="text-base font-semibold text-[#F4F7FB] mt-0.5">{activeCase.title}</h2>
                  <p className="text-[#8995A7] mt-1">{activeCase.summary}</p>
                </div>

                <div className="flex items-center gap-2">
                  <select
                    aria-label="Case status"
                    disabled={!canManage}
                    value={activeCase.status}
                    onChange={(e) => updateCase(activeCase.id, { status: e.target.value as CaseStatus })}
                    className="px-3 py-1.5 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
                  >
                    <option value="open">Open</option>
                    <option value="in_progress">In Progress</option>
                    <option value="pending_review">Pending Review</option>
                    <option value="closed">Closed</option>
                  </select>

                  <button
                    type="button"
                    onClick={() =>
                      generateReport({
                        title: `Case Report: ${activeCase.caseCode} — ${activeCase.title}`,
                        category: 'incident',
                        dateRange: 'Case Snapshot',
                        summary: activeCase.findings || activeCase.summary,
                      })
                    }
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#151D29] text-[#F4F7FB] border border-[#202A38] hover:border-[#2589FF]/60"
                  >
                    <FileDown className="w-3.5 h-3.5" />
                    Generate Report
                  </button>
                </div>
              </div>

              {/* Linked Alerts */}
              <div className="space-y-2">
                <h3 className="font-semibold text-[#F4F7FB]">
                  Attached Alerts ({activeCase.attachedAlertIds.length})
                </h3>
                <div className="space-y-1.5">
                  {activeCase.attachedAlertIds.map((aid) => {
                    const a = alerts.find((al) => al.id === aid);
                    return (
                      <div
                        key={aid}
                        className="p-2.5 rounded bg-[#080C12] border border-[#202A38] flex justify-between gap-2"
                      >
                        <span className="text-[#F4F7FB]">
                          <strong className="font-mono text-[#2589FF] mr-2">{a?.alertCode || aid}</strong>
                          {a?.title || 'Linked alert reference'}
                        </span>
                        <span className="font-mono text-[#8995A7] shrink-0">{a?.mitreTechnique || ''}</span>
                      </div>
                    );
                  })}
                  {activeCase.attachedAlertIds.length === 0 && (
                    <p className="text-[#8995A7]">No alerts attached to this case yet.</p>
                  )}
                </div>
              </div>

              {/* Recorded Findings */}
              <div className="space-y-1.5">
                <label htmlFor="case-findings" className="font-semibold text-[#F4F7FB] block">
                  Investigation Findings
                </label>
                <textarea
                  id="case-findings"
                  rows={3}
                  disabled={!canManage}
                  defaultValue={activeCase.findings}
                  onBlur={(e) => {
                    if (e.target.value !== activeCase.findings) {
                      updateCase(activeCase.id, { findings: e.target.value });
                    }
                  }}
                  placeholder="Document forensic findings, indicators discovered, and attribution..."
                  className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
                />
              </div>

              {/* Evidence + Quick Attach */}
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <h3 className="font-semibold text-[#F4F7FB]">Evidence Artifacts ({activeCase.evidence.length})</h3>
                  {canManage && (
                    <button
                      type="button"
                      onClick={() =>
                        attachCaseEvidence(activeCase.id, {
                          filename: `case-artifact-${Date.now().toString().slice(-4)}.log`,
                          sha256: '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824',
                          sizeBytes: 18432,
                          notes: 'Forensic log bundle exported from SIEM.',
                        })
                      }
                      className="text-[#2589FF] hover:underline"
                    >
                      + Log Artifact Hash
                    </button>
                  )}
                </div>
                {activeCase.evidence.map((evd) => (
                  <div key={evd.id} className="p-2.5 rounded bg-[#080C12] border border-[#202A38]">
                    <div className="font-mono text-[#2589FF]">{evd.filename}</div>
                    <div className="text-[11px] text-[#8995A7] font-mono break-all">SHA-256: {evd.sha256}</div>
                  </div>
                ))}
              </div>

              {/* Comments */}
              <div className="space-y-2 pt-3 border-t border-[#202A38]">
                <h3 className="font-semibold text-[#F4F7FB]">Case Comments ({activeCase.comments.length})</h3>
                {activeCase.comments.map((cm) => (
                  <div key={cm.id} className="p-2.5 rounded bg-[#080C12] border border-[#202A38]">
                    <div className="flex justify-between text-[11px] text-[#8995A7]">
                      <span className="text-[#F4F7FB] font-medium">{cm.author}</span>
                      <span className="font-mono">{formatTimeAgo(cm.timestamp)}</span>
                    </div>
                    <p className="mt-1 text-[#F4F7FB]">{cm.content}</p>
                  </div>
                ))}
                {canManage && (
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      if (!comment.trim()) return;
                      addCaseComment(activeCase.id, comment);
                      setComment('');
                    }}
                    className="flex gap-2"
                  >
                    <input
                      aria-label="Case comment"
                      type="text"
                      value={comment}
                      onChange={(e) => setComment(e.target.value)}
                      placeholder="Add forensic note..."
                      className="flex-1 px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
                    />
                    <button
                      type="submit"
                      className="px-4 py-2 rounded bg-[#2589FF] hover:bg-[#1B76E3] text-[#F4F7FB] font-medium"
                    >
                      Add
                    </button>
                  </form>
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Create Case Modal */}
      <ModalDialog open={createOpen} title="Open Investigation Case" onClose={() => setCreateOpen(false)}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (form.title.trim().length < 3) return;
            const created = createCase({
              title: form.title,
              summary: form.summary,
              assignedAnalyst: form.assignedAnalyst,
              attachedAlertIds: form.selectedAlertIds,
            });
            setSelectedId(created.id);
            setCreateOpen(false);
            setForm({ title: '', summary: '', assignedAnalyst: 'Elena Vance', selectedAlertIds: [] });
          }}
          className="space-y-3.5 text-xs"
        >
          <div className="space-y-1">
            <label htmlFor="case-title" className="text-[#8995A7] block">Case Title</label>
            <input
              id="case-title"
              type="text"
              required
              minLength={3}
              value={form.title}
              onChange={(e) => setForm({ ...form, title: e.target.value })}
              className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
            />
          </div>
          <div className="space-y-1">
            <label htmlFor="case-summary" className="text-[#8995A7] block">Investigation Scope</label>
            <textarea
              id="case-summary"
              rows={2}
              required
              value={form.summary}
              onChange={(e) => setForm({ ...form, summary: e.target.value })}
              className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
            />
          </div>
          <div className="space-y-1">
            <span className="text-[#8995A7] block">Attach Alerts</span>
            <div className="max-h-36 overflow-y-auto space-y-1 p-2 rounded bg-[#080C12] border border-[#202A38]">
              {alerts.map((a) => (
                <label key={a.id} className="flex items-center gap-2 text-[#F4F7FB] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={form.selectedAlertIds.includes(a.id)}
                    onChange={(e) => {
                      const next = e.target.checked
                        ? [...form.selectedAlertIds, a.id]
                        : form.selectedAlertIds.filter((id) => id !== a.id);
                      setForm({ ...form, selectedAlertIds: next });
                    }}
                  />
                  <span className="font-mono text-[#2589FF]">{a.alertCode}</span>
                  <span className="truncate">{a.title}</span>
                </label>
              ))}
            </div>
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
              Create Case
            </button>
          </div>
        </form>
      </ModalDialog>
    </div>
  );
};
