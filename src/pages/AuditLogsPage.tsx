import React, { useMemo, useState } from 'react';
import { Download, Search } from 'lucide-react';
import { EmptyState, formatTimeAgo, PageHeader } from '../components/SocPrimitives';
import { useSocData } from '../contexts/SocDataContext';
import { formatExportCsv, getRoleLabel } from '../utils/socLogic';

export const AuditLogsPage: React.FC = () => {
  const { auditLogs, pushToast } = useSocData();
  const [search, setSearch] = useState('');
  const [resourceFilter, setResourceFilter] = useState('all');

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return auditLogs.filter((l) => {
      if (resourceFilter !== 'all' && l.resourceType !== resourceFilter) return false;
      if (
        q &&
        !`${l.actorName} ${l.action} ${l.resourceType} ${l.resourceId} ${l.details}`
          .toLowerCase()
          .includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [auditLogs, search, resourceFilter]);

  const handleExport = () => {
    const csv = formatExportCsv(
      filtered.map((l) => ({
        timestamp: l.timestamp,
        actor: l.actorName,
        role: l.actorRole,
        action: l.action,
        resourceType: l.resourceType,
        resourceId: l.resourceId,
        details: l.details,
      })),
      [
        { key: 'timestamp', label: 'Timestamp' },
        { key: 'actor', label: 'Actor' },
        { key: 'role', label: 'Role' },
        { key: 'action', label: 'Action' },
        { key: 'resourceType', label: 'Resource Type' },
        { key: 'resourceId', label: 'Resource ID' },
        { key: 'details', label: 'Details' },
      ],
    );
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `soc-sentinel-audit-logs-${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    pushToast(`Exported ${filtered.length} immutable audit entries.`, 'success');
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Audit Logs"
        subtitle="Append-only record of analyst actions, incident transitions, asset changes, and playbook authorizations."
        actions={
          <button
            type="button"
            onClick={handleExport}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md bg-[#151D29] text-[#F4F7FB] border border-[#202A38] hover:border-[#2589FF]/60"
          >
            <Download className="w-3.5 h-3.5" />
            Export Audit CSV
          </button>
        }
      />

      <div className="bg-[#101722] border border-[#202A38] rounded-lg p-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="relative w-72">
          <label htmlFor="audit-search" className="sr-only">Search audit logs</label>
          <Search className="w-4 h-4 text-[#8995A7] absolute left-3 top-2.5" />
          <input
            id="audit-search"
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search actor, action, resource ID..."
            className="w-full pl-9 pr-3 py-1.5 text-xs rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
          />
        </div>
        <select
          aria-label="Filter by resource type"
          value={resourceFilter}
          onChange={(e) => setResourceFilter(e.target.value)}
          className="px-3 py-1.5 text-xs rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
        >
          <option value="all">All Resource Types</option>
          <option value="alert">Alerts</option>
          <option value="incident">Incidents</option>
          <option value="case">Cases</option>
          <option value="asset">Assets</option>
          <option value="playbook">Playbooks</option>
          <option value="playbook_run">Playbook Approvals</option>
          <option value="integration">Integrations</option>
          <option value="report">Reports</option>
        </select>
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          title="No audit entries found"
          description="Actions performed in the SOC platform are automatically recorded here."
        />
      ) : (
        <div className="bg-[#101722] border border-[#202A38] rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#202A38] text-[11px] font-medium text-[#8995A7] bg-[#080C12]">
                  <th className="py-2.5 px-4">Timestamp</th>
                  <th className="py-2.5 px-4">Actor & Role</th>
                  <th className="py-2.5 px-4">Action</th>
                  <th className="py-2.5 px-4">Resource</th>
                  <th className="py-2.5 px-4">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#202A38] text-xs">
                {filtered.map((log) => (
                  <tr key={log.id} className="hover:bg-[#151D29]">
                    <td className="py-3 px-4 font-mono tabular-nums text-[#8995A7] whitespace-nowrap">
                      {formatTimeAgo(log.timestamp)}
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <div className="text-[#F4F7FB] font-medium">{log.actorName}</div>
                      <div className="text-[11px] text-[#8995A7]">{getRoleLabel(log.actorRole)}</div>
                    </td>
                    <td className="py-3 px-4 font-mono text-[#2589FF] whitespace-nowrap">{log.action}</td>
                    <td className="py-3 px-4 font-mono text-[#8995A7] whitespace-nowrap">
                      {log.resourceType}/{log.resourceId}
                    </td>
                    <td className="py-3 px-4 text-[#F4F7FB]">{log.details}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
