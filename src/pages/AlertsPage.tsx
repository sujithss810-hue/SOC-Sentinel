import React, { useEffect, useMemo, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { ArrowUpDown, Search } from 'lucide-react';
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
import type { AlertItem, AlertStatus, Severity } from '../types/soc';
import { hasPermission } from '../utils/socLogic';

const ANALYST_ROSTER = ['Unassigned', 'Elena Vance', 'Marcus Chen', 'Priya Nair', 'David Kim'];
const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  informational: 1,
};

export const AlertsPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const { user } = useAuth();
  const {
    alerts,
    updateAlertStatus,
    assignAlertAnalyst,
    addAlertNote,
    convertAlertToIncident,
  } = useSocData();

  const canTriage = user ? hasPermission(user.role, 'triage:alerts') : false;

  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>(
    (searchParams.get('severity') as Severity) || 'all',
  );
  const [statusFilter, setStatusFilter] = useState<AlertStatus | 'all'>('all');
  const [sortKey, setSortKey] = useState<'timestamp' | 'severity'>('timestamp');
  const [sortAsc, setSortAsc] = useState(false);
  const [page, setPage] = useState(1);
  const pageSize = 6;

  const [selectedId, setSelectedId] = useState<string | null>(searchParams.get('selected'));
  const [noteInput, setNoteInput] = useState('');

  useEffect(() => {
    const paramSev = searchParams.get('severity') as Severity | null;
    if (paramSev) setSeverityFilter(paramSev);
    const paramSel = searchParams.get('selected');
    if (paramSel) setSelectedId(paramSel);
  }, [searchParams]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = alerts.filter((a) => {
      if (severityFilter !== 'all' && a.severity !== severityFilter) return false;
      if (statusFilter !== 'all' && a.status !== statusFilter) return false;
      if (q) {
        const hay = `${a.alertCode} ${a.title} ${a.description} ${a.sourceIp} ${a.destinationIp} ${a.affectedAsset} ${a.mitreTechnique} ${a.assignedAnalyst}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    return [...list].sort((a, b) => {
      const cmp =
        sortKey === 'severity'
          ? SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]
          : Date.parse(a.timestamp) - Date.parse(b.timestamp);
      return sortAsc ? cmp : -cmp;
    });
  }, [alerts, search, severityFilter, statusFilter, sortKey, sortAsc]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const paginated = filtered.slice((page - 1) * pageSize, page * pageSize);

  const selectedAlert: AlertItem | null =
    alerts.find((a) => a.id === selectedId) || null;

  const handleSort = (key: 'timestamp' | 'severity') => {
    if (sortKey === key) setSortAsc(!sortAsc);
    else {
      setSortKey(key);
      setSortAsc(false);
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Alert Management"
        subtitle="Triage, investigate, assign, escalate, and convert security detections into tracked incidents."
      />

      {/* Severity Segmented Filter + Search */}
      <div className="bg-[#101722] border border-[#202A38] rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-1 p-0.5 rounded-md bg-[#080C12] border border-[#202A38] flex-wrap">
            {(['all', 'critical', 'high', 'medium', 'low', 'informational'] as const).map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => {
                  setSeverityFilter(sev);
                  setPage(1);
                }}
                className={`px-2.5 py-1 text-xs font-medium capitalize rounded transition-colors whitespace-nowrap ${
                  severityFilter === sev
                    ? 'bg-[#151D29] text-[#F4F7FB] border border-[#2589FF]/50'
                    : 'text-[#8995A7] hover:text-[#F4F7FB] border border-transparent'
                }`}
              >
                {sev === 'all' ? 'All Severities' : sev}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-2.5 flex-wrap">
            <div className="relative w-64">
              <label htmlFor="alert-search" className="sr-only">Search alerts</label>
              <Search className="w-4 h-4 text-[#8995A7] absolute left-3 top-2.5" />
              <input
                id="alert-search"
                type="text"
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setPage(1);
                }}
                placeholder="Search ID, IP, asset, rule..."
                className="w-full pl-9 pr-3 py-2 text-xs rounded-md bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
              />
            </div>

            <select
              aria-label="Filter by alert status"
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value as AlertStatus | 'all');
                setPage(1);
              }}
              className="px-3 py-2 text-xs rounded-md bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
            >
              <option value="all">All Statuses</option>
              <option value="open">Open</option>
              <option value="acknowledged">Acknowledged</option>
              <option value="escalated">Escalated</option>
              <option value="false_positive">False Positive</option>
              <option value="closed">Closed</option>
            </select>
          </div>
        </div>
      </div>

      {/* Alerts Table */}
      {paginated.length === 0 ? (
        <EmptyState
          title="No alerts match your current filters"
          description="Clear search filters or switch data mode to inspect active security detections."
        />
      ) : (
        <div className="bg-[#101722] border border-[#202A38] rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#202A38] text-[11px] font-medium text-[#8995A7] bg-[#080C12]">
                  <th className="py-2.5 px-4">Alert ID</th>
                  <th className="py-2.5 px-4">
                    <button
                      type="button"
                      onClick={() => handleSort('severity')}
                      className="inline-flex items-center gap-1 hover:text-[#F4F7FB]"
                    >
                      Severity <ArrowUpDown className="w-3 h-3" />
                    </button>
                  </th>
                  <th className="py-2.5 px-4">Title & Rule</th>
                  <th className="py-2.5 px-4">Source &rarr; Asset</th>
                  <th className="py-2.5 px-4">MITRE</th>
                  <th className="py-2.5 px-4">Analyst</th>
                  <th className="py-2.5 px-4">Status</th>
                  <th className="py-2.5 px-4 text-right">
                    <button
                      type="button"
                      onClick={() => handleSort('timestamp')}
                      className="inline-flex items-center gap-1 hover:text-[#F4F7FB]"
                    >
                      Time <ArrowUpDown className="w-3 h-3" />
                    </button>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#202A38] text-xs">
                {paginated.map((alert) => (
                  <tr
                    key={alert.id}
                    onClick={() => setSelectedId(alert.id)}
                    className="hover:bg-[#151D29] cursor-pointer transition-colors"
                  >
                    <td className="py-3 px-4 font-mono text-[#2589FF] whitespace-nowrap">
                      {alert.alertCode}
                    </td>
                    <td className="py-3 px-4">
                      <SeverityIndicator severity={alert.severity} />
                    </td>
                    <td className="py-3 px-4">
                      <div className="font-medium text-[#F4F7FB]">{alert.title}</div>
                      <div className="text-[11px] text-[#8995A7] truncate max-w-sm">
                        {alert.detectionRule}
                      </div>
                    </td>
                    <td className="py-3 px-4 font-mono text-[#8995A7] whitespace-nowrap">
                      <div>{alert.sourceIp}</div>
                      <div className="text-[11px] text-[#F4F7FB]">{alert.affectedAsset}</div>
                    </td>
                    <td className="py-3 px-4 font-mono text-[#20D69A] whitespace-nowrap">
                      {alert.mitreTechnique}
                    </td>
                    <td className="py-3 px-4 text-[#F4F7FB] whitespace-nowrap">
                      {alert.assignedAnalyst}
                    </td>
                    <td className="py-3 px-4">
                      <StatusLabel status={alert.status} />
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-[#8995A7] whitespace-nowrap">
                      {formatTimeAgo(alert.timestamp)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Pagination */}
          <div className="px-4 py-3 bg-[#080C12] border-t border-[#202A38] flex items-center justify-between text-xs text-[#8995A7]">
            <span>
              Page <strong className="text-[#F4F7FB] font-mono">{page}</strong> of{' '}
              <strong className="text-[#F4F7FB] font-mono">{totalPages}</strong> ({filtered.length} alerts)
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="px-3 py-1 rounded bg-[#151D29] text-[#F4F7FB] border border-[#202A38] disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={page >= totalPages}
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                className="px-3 py-1 rounded bg-[#151D29] text-[#F4F7FB] border border-[#202A38] disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Alert Investigation & Triage Modal */}
      <ModalDialog
        open={Boolean(selectedAlert)}
        title={selectedAlert ? `${selectedAlert.alertCode} — Alert Triage` : 'Alert Detail'}
        onClose={() => setSelectedId(null)}
        maxWidthClass="max-w-2xl"
      >
        {selectedAlert && (
          <div className="space-y-5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-3">
                <SeverityIndicator severity={selectedAlert.severity} />
                <StatusLabel status={selectedAlert.status} />
                <span className="font-mono text-[#20D69A]">{selectedAlert.mitreTechnique}</span>
              </div>
              <span className="font-mono text-[#8995A7]">{selectedAlert.timestamp}</span>
            </div>

            <div>
              <h3 className="text-base font-semibold text-[#F4F7FB]">{selectedAlert.title}</h3>
              <p className="text-xs text-[#8995A7] mt-1.5 leading-relaxed">{selectedAlert.description}</p>
            </div>

            <dl className="grid grid-cols-2 sm:grid-cols-3 gap-3 bg-[#080C12] border border-[#202A38] rounded p-3.5">
              <div>
                <dt className="text-[#8995A7]">Source IP</dt>
                <dd className="font-mono text-[#F4F7FB] mt-0.5">{selectedAlert.sourceIp}</dd>
              </div>
              <div>
                <dt className="text-[#8995A7]">Destination IP</dt>
                <dd className="font-mono text-[#F4F7FB] mt-0.5">{selectedAlert.destinationIp}</dd>
              </div>
              <div>
                <dt className="text-[#8995A7]">Affected Asset</dt>
                <dd className="font-mono text-[#2589FF] mt-0.5">{selectedAlert.affectedAsset}</dd>
              </div>
              <div className="col-span-2 sm:col-span-3">
                <dt className="text-[#8995A7]">Detection Rule</dt>
                <dd className="font-mono text-[#F4F7FB] mt-0.5">{selectedAlert.detectionRule}</dd>
              </div>
            </dl>

            {/* Analyst Assignment + Triage Actions */}
            <div className="space-y-3 pt-2 border-t border-[#202A38]">
              <div className="flex flex-wrap items-center gap-3">
                <label htmlFor="assign-analyst" className="text-[#8995A7]">
                  Assigned Analyst:
                </label>
                <select
                  id="assign-analyst"
                  disabled={!canTriage}
                  value={selectedAlert.assignedAnalyst}
                  onChange={(e) => assignAlertAnalyst(selectedAlert.id, e.target.value)}
                  className="px-3 py-1.5 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] disabled:opacity-50"
                >
                  {ANALYST_ROSTER.map((name) => (
                    <option key={name} value={name}>{name}</option>
                  ))}
                </select>
              </div>

              {canTriage ? (
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => updateAlertStatus(selectedAlert.id, 'acknowledged')}
                    className="px-3 py-1.5 rounded bg-[#151D29] text-[#2589FF] border border-[#2589FF]/40 hover:bg-[#1C2738]"
                  >
                    Acknowledge
                  </button>
                  <button
                    type="button"
                    onClick={() => updateAlertStatus(selectedAlert.id, 'escalated')}
                    className="px-3 py-1.5 rounded bg-[#151D29] text-[#FFA940] border border-[#FFA940]/40 hover:bg-[#1C2738]"
                  >
                    Escalate
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      const inc = convertAlertToIncident(selectedAlert.id);
                      setSelectedId(null);
                      if (inc) navigate(`/incidents/${inc.id}`);
                    }}
                    className="px-3 py-1.5 rounded bg-[#2589FF] hover:bg-[#1B76E3] text-[#F4F7FB] font-medium"
                  >
                    Create Incident
                  </button>
                  <button
                    type="button"
                    onClick={() => updateAlertStatus(selectedAlert.id, 'false_positive')}
                    className="px-3 py-1.5 rounded bg-[#151D29] text-[#8995A7] border border-[#202A38] hover:text-[#F4F7FB]"
                  >
                    Mark False Positive
                  </button>
                  <button
                    type="button"
                    onClick={() => updateAlertStatus(selectedAlert.id, 'closed')}
                    className="px-3 py-1.5 rounded bg-[#151D29] text-[#20D69A] border border-[#20D69A]/40 hover:bg-[#1C2738]"
                  >
                    Close Alert
                  </button>
                </div>
              ) : (
                <p className="text-[#FFA940]">Read-Only Auditor role cannot modify alert status.</p>
              )}
            </div>

            {/* Investigation Notes */}
            <div className="space-y-2.5 pt-3 border-t border-[#202A38]">
              <h4 className="font-semibold text-[#F4F7FB]">Investigation Notes ({selectedAlert.notes.length})</h4>
              <div className="space-y-2 max-h-40 overflow-y-auto">
                {selectedAlert.notes.map((n) => (
                  <div key={n.id} className="p-2.5 rounded bg-[#080C12] border border-[#202A38]">
                    <div className="flex justify-between text-[11px] text-[#8995A7]">
                      <span className="font-medium text-[#F4F7FB]">{n.author}</span>
                      <span className="font-mono">{formatTimeAgo(n.timestamp)}</span>
                    </div>
                    <p className="mt-1 text-[#F4F7FB]">{n.content}</p>
                  </div>
                ))}
                {selectedAlert.notes.length === 0 && (
                  <p className="text-[#8995A7]">No investigation notes recorded yet.</p>
                )}
              </div>

              {canTriage && (
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (!noteInput.trim()) return;
                    addAlertNote(selectedAlert.id, noteInput);
                    setNoteInput('');
                  }}
                  className="flex gap-2"
                >
                  <input
                    aria-label="Add investigation note"
                    type="text"
                    value={noteInput}
                    onChange={(e) => setNoteInput(e.target.value)}
                    placeholder="Add investigation note..."
                    className="flex-1 px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
                  />
                  <button
                    type="submit"
                    className="px-3.5 py-2 rounded bg-[#151D29] text-[#F4F7FB] border border-[#202A38] hover:border-[#2589FF]"
                  >
                    Add Note
                  </button>
                </form>
              )}
            </div>
          </div>
        )}
      </ModalDialog>
    </div>
  );
};
