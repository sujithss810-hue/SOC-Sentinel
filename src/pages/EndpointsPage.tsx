import React, { useMemo, useState } from 'react';
import { Cpu, HardDrive, Search, Server } from 'lucide-react';
import {
  EmptyState,
  formatTimeAgo,
  ModalDialog,
  PageHeader,
  SeverityIndicator,
  StatusLabel,
} from '../components/SocPrimitives';
import { useSocData } from '../contexts/SocDataContext';
import type { EndpointAgent } from '../types/soc';

export const EndpointsPage: React.FC = () => {
  const { endpoints, dataMode } = useSocData();
  const [platform, setPlatform] = useState<'all' | 'windows' | 'linux' | 'server'>('all');
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<EndpointAgent | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return endpoints.filter((ep) => {
      if (platform !== 'all' && ep.platform !== platform) return false;
      if (q && !`${ep.hostname} ${ep.agentCode} ${ep.ipAddress} ${ep.os}`.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }, [endpoints, platform, search]);

  const activeCount = endpoints.filter((e) => e.status === 'active').length;
  const totalFim = endpoints.reduce((acc, e) => acc + e.fimEventsCount, 0);
  const totalMalware = endpoints.reduce((acc, e) => acc + e.malwareAlertsCount, 0);

  return (
    <div className="space-y-5">
      <PageHeader
        title="Endpoint Security"
        subtitle="Monitor Windows, Linux, and server agents via Wazuh API telemetry, FIM integrity alerts, and host posture."
      />

      {/* Summary Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {[
          { label: 'Monitored Agents', value: endpoints.length, sub: `${activeCount} active check-ins` },
          { label: 'FIM Integrity Events', value: totalFim, sub: 'File checksum & config changes' },
          { label: 'Endpoint Malware Alerts', value: totalMalware, sub: 'EDR behavioral detections' },
          { label: 'Wazuh Connector', value: dataMode === 'demo' ? 'Demo' : 'Unconfigured', sub: 'Configure in Integrations' },
        ].map((item) => (
          <div key={item.label} className="bg-[#101722] border border-[#202A38] rounded-lg p-4 space-y-1">
            <div className="text-xs text-[#8995A7]">{item.label}</div>
            <div className="text-xl font-semibold font-mono tabular-nums text-[#F4F7FB]">{item.value}</div>
            <div className="text-[11px] text-[#8995A7]">{item.sub}</div>
          </div>
        ))}
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#101722] border border-[#202A38] rounded-lg p-3.5">
        <div className="flex items-center gap-1 p-0.5 rounded bg-[#080C12] border border-[#202A38]">
          {(
            [
              { id: 'all', label: 'All Endpoints' },
              { id: 'windows', label: 'Windows' },
              { id: 'linux', label: 'Linux' },
              { id: 'server', label: 'Servers' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setPlatform(tab.id)}
              className={`px-3 py-1 text-xs font-medium rounded transition-colors ${
                platform === tab.id
                  ? 'bg-[#151D29] text-[#F4F7FB] border border-[#2589FF]/50'
                  : 'text-[#8995A7] hover:text-[#F4F7FB] border border-transparent'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative w-64">
          <label htmlFor="ep-search" className="sr-only">Search endpoints</label>
          <Search className="w-4 h-4 text-[#8995A7] absolute left-3 top-2.5" />
          <input
            id="ep-search"
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search hostname, IP, OS..."
            className="w-full pl-9 pr-3 py-1.5 text-xs rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
          />
        </div>
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          title="No endpoint agents available"
          description={
            dataMode === 'live'
              ? 'Connect your Wazuh Manager API in Integrations to sync live endpoint inventory.'
              : 'No endpoints matched the selected platform or search filter.'
          }
        />
      ) : (
        <div className="bg-[#101722] border border-[#202A38] rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#202A38] text-[11px] font-medium text-[#8995A7] bg-[#080C12]">
                  <th className="py-2.5 px-4">Agent ID</th>
                  <th className="py-2.5 px-4">Hostname & IP</th>
                  <th className="py-2.5 px-4">Operating System</th>
                  <th className="py-2.5 px-4">Status</th>
                  <th className="py-2.5 px-4">CPU / RAM</th>
                  <th className="py-2.5 px-4">FIM / Malware / CVEs</th>
                  <th className="py-2.5 px-4 text-right">Last Check-In</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#202A38] text-xs">
                {filtered.map((ep) => (
                  <tr
                    key={ep.id}
                    onClick={() => setSelected(ep)}
                    className="hover:bg-[#151D29] cursor-pointer transition-colors"
                  >
                    <td className="py-3 px-4 font-mono text-[#2589FF] whitespace-nowrap">
                      {ep.agentCode}
                      <div className="text-[11px] text-[#8995A7]">v{ep.version}</div>
                    </td>
                    <td className="py-3 px-4">
                      <div className="font-mono text-[#F4F7FB]">{ep.hostname}</div>
                      <div className="font-mono text-[11px] text-[#8995A7]">{ep.ipAddress}</div>
                    </td>
                    <td className="py-3 px-4 text-[#F4F7FB]">{ep.os}</td>
                    <td className="py-3 px-4">
                      <StatusLabel status={ep.status} />
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums whitespace-nowrap">
                      <div className="flex items-center gap-2 text-[11px]">
                        <Cpu className="w-3.5 h-3.5 text-[#8995A7]" />
                        <span className="text-[#F4F7FB]">{ep.cpuPercent}%</span>
                        <span className="text-[#202A38]">/</span>
                        <HardDrive className="w-3.5 h-3.5 text-[#8995A7]" />
                        <span className={ep.memoryPercent > 75 ? 'text-[#FFA940]' : 'text-[#F4F7FB]'}>
                          {ep.memoryPercent}%
                        </span>
                      </div>
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums whitespace-nowrap">
                      <span className="text-[#F4F7FB]">{ep.fimEventsCount} FIM</span>
                      <span className="text-[#202A38] mx-1.5">·</span>
                      <span className={ep.malwareAlertsCount > 0 ? 'text-[#FF405A]' : 'text-[#8995A7]'}>
                        {ep.malwareAlertsCount} Mal
                      </span>
                      <span className="text-[#202A38] mx-1.5">·</span>
                      <span className="text-[#FFA940]">{ep.vulnerabilitiesCount} CVE</span>
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-[#8995A7] whitespace-nowrap">
                      {formatTimeAgo(ep.lastCheckIn)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <ModalDialog
        open={Boolean(selected)}
        title={selected ? `Endpoint Telemetry — ${selected.hostname}` : 'Endpoint Detail'}
        onClose={() => setSelected(null)}
      >
        {selected && (
          <div className="space-y-4 text-xs">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Server className="w-4 h-4 text-[#2589FF]" />
                <span className="font-mono text-[#F4F7FB]">{selected.agentCode}</span>
                <span className="text-[#8995A7]">Wazuh Agent v{selected.version}</span>
              </div>
              <StatusLabel status={selected.status} />
            </div>

            <dl className="grid grid-cols-2 gap-3 p-3.5 rounded bg-[#080C12] border border-[#202A38]">
              <div>
                <dt className="text-[#8995A7]">IP Address</dt>
                <dd className="font-mono text-[#F4F7FB] mt-0.5">{selected.ipAddress}</dd>
              </div>
              <div>
                <dt className="text-[#8995A7]">Operating System</dt>
                <dd className="text-[#F4F7FB] mt-0.5">{selected.os}</dd>
              </div>
              <div>
                <dt className="text-[#8995A7]">CPU Utilization</dt>
                <dd className="font-mono text-[#F4F7FB] mt-0.5">{selected.cpuPercent}%</dd>
              </div>
              <div>
                <dt className="text-[#8995A7]">Memory Utilization</dt>
                <dd className="font-mono text-[#F4F7FB] mt-0.5">{selected.memoryPercent}%</dd>
              </div>
            </dl>

            <div className="space-y-2">
              <h3 className="font-semibold text-[#F4F7FB]">Recent Endpoint Activity</h3>
              <div className="space-y-1.5">
                {selected.recentActivity.map((act, i) => (
                  <div key={i} className="p-2.5 rounded bg-[#080C12] border border-[#202A38] flex justify-between gap-2">
                    <div className="space-y-1">
                      <SeverityIndicator severity={act.severity} />
                      <div className="text-[#F4F7FB]">{act.event}</div>
                    </div>
                    <span className="font-mono text-[#8995A7] shrink-0">{formatTimeAgo(act.timestamp)}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </ModalDialog>
    </div>
  );
};
