import React, { useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import {
  EmptyState,
  formatTimeAgo,
  PageHeader,
  SeverityIndicator,
  StatusLabel,
} from '../components/SocPrimitives';
import { useSocData } from '../contexts/SocDataContext';

export const NetworkWatchPage: React.FC = () => {
  const { networkEvents, dataMode } = useSocData();
  const [category, setCategory] = useState('all');
  const [search, setSearch] = useState('');

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return networkEvents.filter((ev) => {
      if (category !== 'all' && ev.category !== category) return false;
      if (
        q &&
        !`${ev.signatureId} ${ev.signatureName} ${ev.sourceIp} ${ev.destinationIp} ${ev.protocol} ${ev.dnsQuery || ''}`
          .toLowerCase()
          .includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [networkEvents, category, search]);

  const protocolChart = useMemo(() => {
    const counts = new Map<string, number>();
    networkEvents.forEach((n) => counts.set(n.protocol, (counts.get(n.protocol) || 0) + 1));
    return Array.from(counts.entries()).map(([protocol, count]) => ({ protocol, count }));
  }, [networkEvents]);

  return (
    <div className="space-y-5">
      <PageHeader
        title="Network Watch (Suricata IDS)"
        subtitle="Passive intrusion detection telemetry, DNS anomaly inspection, protocol breakdown, and port scan alerts."
      />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-5 bg-[#101722] border border-[#202A38] rounded-lg p-5 space-y-3">
          <h2 className="text-sm font-semibold text-[#F4F7FB]">Protocol Analysis</h2>
          <p className="text-xs text-[#8995A7]">Observed IDS events grouped by network protocol</p>
          <div className="h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={protocolChart} margin={{ top: 8, right: 8, left: -24, bottom: 0 }}>
                <XAxis dataKey="protocol" tick={{ fill: '#8995A7', fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fill: '#8995A7', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#090D14',
                    border: '1px solid #202A38',
                    borderRadius: '6px',
                    fontSize: '12px',
                  }}
                />
                <Bar dataKey="count" fill="#2589FF" radius={[4, 4, 0, 0]} isAnimationActive={false} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="lg:col-span-7 bg-[#101722] border border-[#202A38] rounded-lg p-5 space-y-3">
          <h2 className="text-sm font-semibold text-[#F4F7FB]">Network Telemetry Posture</h2>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
            {[
              { label: 'IDS Alerts', value: networkEvents.length },
              {
                label: 'Port Scans',
                value: networkEvents.filter((n) => n.category === 'Port Scan').length,
              },
              {
                label: 'DNS Anomalies',
                value: networkEvents.filter((n) => n.category === 'DNS Anomaly').length,
              },
              {
                label: 'Firewall Drops',
                value: networkEvents.filter((n) => n.action === 'blocked_by_firewall').length,
              },
            ].map((m) => (
              <div key={m.label} className="p-3 rounded bg-[#080C12] border border-[#202A38]">
                <div className="text-[11px] text-[#8995A7]">{m.label}</div>
                <div className="text-lg font-semibold font-mono tabular-nums text-[#F4F7FB] mt-1">
                  {m.value}
                </div>
              </div>
            ))}
          </div>
          <p className="text-xs text-[#8995A7] pt-2 leading-relaxed">
            Suricata monitoring operates in passive sensor ingestion mode. SOC Sentinel never initiates unauthorized active network scanning against external or internal targets.
          </p>
        </div>
      </div>

      {/* Filters */}
      <div className="bg-[#101722] border border-[#202A38] rounded-lg p-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-1 p-0.5 rounded bg-[#080C12] border border-[#202A38] flex-wrap">
          {['all', 'IDS Signature', 'Suspicious Connection', 'DNS Anomaly', 'Port Scan', 'Protocol Violation'].map(
            (cat) => (
              <button
                key={cat}
                type="button"
                onClick={() => setCategory(cat)}
                className={`px-2.5 py-1 text-xs rounded transition-colors whitespace-nowrap ${
                  category === cat
                    ? 'bg-[#151D29] text-[#F4F7FB] border border-[#2589FF]/50'
                    : 'text-[#8995A7] hover:text-[#F4F7FB] border border-transparent'
                }`}
              >
                {cat === 'all' ? 'All Categories' : cat}
              </button>
            ),
          )}
        </div>
        <div className="relative w-64">
          <label htmlFor="net-search" className="sr-only">Search network alerts</label>
          <Search className="w-4 h-4 text-[#8995A7] absolute left-3 top-2.5" />
          <input
            id="net-search"
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search SID, IP, DNS query..."
            className="w-full pl-9 pr-3 py-1.5 text-xs rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
          />
        </div>
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          title="No network IDS alerts"
          description={
            dataMode === 'live'
              ? 'Connect Suricata EVE alert ingestion in Integrations to populate live network watch telemetry.'
              : 'No Suricata records match the selected category or search text.'
          }
        />
      ) : (
        <div className="bg-[#101722] border border-[#202A38] rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#202A38] text-[11px] font-medium text-[#8995A7] bg-[#080C12]">
                  <th className="py-2.5 px-4">Time</th>
                  <th className="py-2.5 px-4">Severity</th>
                  <th className="py-2.5 px-4">Signature</th>
                  <th className="py-2.5 px-4">Flow (Src &rarr; Dst)</th>
                  <th className="py-2.5 px-4">Protocol</th>
                  <th className="py-2.5 px-4">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#202A38] text-xs">
                {filtered.map((ev) => (
                  <tr key={ev.id} className="hover:bg-[#151D29] transition-colors">
                    <td className="py-3 px-4 font-mono tabular-nums text-[#8995A7] whitespace-nowrap">
                      {formatTimeAgo(ev.timestamp)}
                    </td>
                    <td className="py-3 px-4">
                      <SeverityIndicator severity={ev.severity} />
                    </td>
                    <td className="py-3 px-4">
                      <div className="font-medium text-[#F4F7FB]">{ev.signatureName}</div>
                      <div className="font-mono text-[11px] text-[#8995A7]">
                        {ev.signatureId} · {ev.category}
                        {ev.dnsQuery ? ` · query=${ev.dnsQuery}` : ''}
                      </div>
                    </td>
                    <td className="py-3 px-4 font-mono text-[#F4F7FB] whitespace-nowrap">
                      {ev.sourceIp}:{ev.sourcePort} &rarr; {ev.destinationIp}:{ev.destinationPort}
                    </td>
                    <td className="py-3 px-4 font-mono text-[#2589FF]">{ev.protocol}</td>
                    <td className="py-3 px-4">
                      <StatusLabel status={ev.action} />
                    </td>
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
