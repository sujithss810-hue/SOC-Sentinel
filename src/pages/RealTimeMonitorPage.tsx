import React, { useMemo, useState } from 'react';
import {
  Download,
  Pause,
  Play,
  Radio,
  Search,
  Send,
  WifiOff,
} from 'lucide-react';
import {
  EmptyState,
  formatTimeAgo,
  ModalDialog,
  PageHeader,
  SeverityIndicator,
} from '../components/SocPrimitives';
import { useSocData } from '../contexts/SocDataContext';
import type { SecurityEvent, Severity } from '../types/soc';
import { filterSecurityEvents, formatExportCsv } from '../utils/socLogic';

export const RealTimeMonitorPage: React.FC = () => {
  const {
    events,
    wsStatus,
    streamPaused,
    setStreamPaused,
    dataMode,
    ingestSimulatedTestEvent,
    pushToast,
  } = useSocData();

  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState<Severity | 'all'>('all');
  const [source, setSource] = useState('all');
  const [rangeHours, setRangeHours] = useState<number>(24);
  const [selectedEvent, setSelectedEvent] = useState<SecurityEvent | null>(null);
  const [ingestOpen, setIngestOpen] = useState(false);

  const [ingestForm, setIngestForm] = useState({
    source: 'Suricata' as SecurityEvent['source'],
    category: 'Brute Force' as SecurityEvent['category'],
    severity: 'high' as Severity,
    hostname: 'dc-prod-01.aegis.corp',
    sourceIp: '198.51.100.77',
    message: 'Test detection event: repeated authentication failures detected',
  });

  const filtered = useMemo(
    () =>
      filterSecurityEvents(events, {
        query: search,
        severity,
        source,
        timeRangeHours: rangeHours,
      }),
    [events, search, severity, source, rangeHours],
  );

  const handleExportCsv = () => {
    const csv = formatExportCsv(
      filtered.map((e) => ({
        timestamp: e.timestamp,
        eventCode: e.eventCode,
        source: e.source,
        category: e.category,
        severity: e.severity,
        sourceIp: e.sourceIp,
        destinationIp: e.destinationIp,
        hostname: e.hostname,
        mitreTechnique: e.mitreTechnique || '',
        message: e.message,
      })),
      [
        { key: 'timestamp', label: 'Timestamp' },
        { key: 'eventCode', label: 'Event ID' },
        { key: 'source', label: 'Source' },
        { key: 'category', label: 'Category' },
        { key: 'severity', label: 'Severity' },
        { key: 'sourceIp', label: 'Source IP' },
        { key: 'destinationIp', label: 'Destination IP' },
        { key: 'hostname', label: 'Hostname' },
        { key: 'mitreTechnique', label: 'MITRE' },
        { key: 'message', label: 'Details' },
      ],
    );
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `soc-sentinel-events-${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    pushToast(`Exported ${filtered.length} security events to CSV.`, 'success');
  };

  const handleIngest = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await ingestSimulatedTestEvent(ingestForm);
      setIngestOpen(false);
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Failed to ingest event.', 'error');
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Real-Time Security Monitor"
        subtitle="WebSocket telemetry stream with live detection rule evaluation and instant filtering."
        actions={
          <>
            <div
              className="inline-flex items-center gap-2 px-3 py-1.5 rounded-md bg-[#101722] border border-[#202A38] text-xs"
              aria-live="polite"
            >
              {wsStatus === 'connected' ? (
                <>
                  <span className="w-2 h-2 rounded-full bg-[#20D69A]" />
                  <Radio className="w-3.5 h-3.5 text-[#20D69A]" />
                  <span className="text-[#20D69A] font-medium">
                    WebSocket Connected ({dataMode === 'demo' ? 'Demo Stream' : 'Live Channel'})
                  </span>
                </>
              ) : (
                <>
                  <WifiOff className="w-3.5 h-3.5 text-[#FF405A]" />
                  <span className="text-[#FF405A] font-medium capitalize">{wsStatus}</span>
                </>
              )}
            </div>

            <button
              type="button"
              onClick={() => setStreamPaused(!streamPaused)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md bg-[#151D29] text-[#F4F7FB] border border-[#202A38] hover:border-[#2589FF]/60 transition-colors"
            >
              {streamPaused ? <Play className="w-3.5 h-3.5 text-[#20D69A]" /> : <Pause className="w-3.5 h-3.5 text-[#FFA940]" />}
              {streamPaused ? 'Resume Stream' : 'Pause Stream'}
            </button>

            <button
              type="button"
              onClick={() => setIngestOpen(true)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md bg-[#2589FF] hover:bg-[#1B76E3] text-[#F4F7FB] transition-colors"
            >
              <Send className="w-3.5 h-3.5" />
              Send Test Event
            </button>

            <button
              type="button"
              onClick={handleExportCsv}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md bg-[#151D29] text-[#F4F7FB] border border-[#202A38] hover:border-[#2589FF]/60 transition-colors"
            >
              <Download className="w-3.5 h-3.5" />
              Export CSV
            </button>
          </>
        }
      />

      {/* Filter Bar */}
      <div className="bg-[#101722] border border-[#202A38] rounded-lg p-4 grid grid-cols-1 md:grid-cols-12 gap-3">
        <div className="md:col-span-5 relative">
          <label htmlFor="rt-search" className="sr-only">Search events</label>
          <Search className="w-4 h-4 text-[#8995A7] absolute left-3 top-2.5" />
          <input
            id="rt-search"
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search IP, hostname, message, MITRE (e.g. ip:185.220.101.42)..."
            className="w-full pl-9 pr-3 py-2 text-xs rounded-md bg-[#080C12] border border-[#202A38] text-[#F4F7FB] focus:border-[#2589FF] focus:outline-none"
          />
        </div>

        <div className="md:col-span-2">
          <label htmlFor="rt-severity" className="sr-only">Filter by severity</label>
          <select
            id="rt-severity"
            value={severity}
            onChange={(e) => setSeverity(e.target.value as Severity | 'all')}
            className="w-full px-3 py-2 text-xs rounded-md bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="informational">Informational</option>
          </select>
        </div>

        <div className="md:col-span-3">
          <label htmlFor="rt-source" className="sr-only">Filter by source</label>
          <select
            id="rt-source"
            value={source}
            onChange={(e) => setSource(e.target.value)}
            className="w-full px-3 py-2 text-xs rounded-md bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
          >
            <option value="all">All Event Sources</option>
            <option value="Wazuh">Wazuh</option>
            <option value="Suricata">Suricata</option>
            <option value="OpenSearch">OpenSearch</option>
            <option value="Active Directory">Active Directory</option>
            <option value="CloudTrail">CloudTrail</option>
            <option value="Firewall">Firewall</option>
          </select>
        </div>

        <div className="md:col-span-2">
          <label htmlFor="rt-range" className="sr-only">Time range</label>
          <select
            id="rt-range"
            value={rangeHours}
            onChange={(e) => setRangeHours(Number(e.target.value))}
            className="w-full px-3 py-2 text-xs rounded-md bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
          >
            <option value={1}>Last 1 Hour</option>
            <option value={6}>Last 6 Hours</option>
            <option value={24}>Last 24 Hours</option>
            <option value={168}>Last 7 Days</option>
            <option value={0}>All Time</option>
          </select>
        </div>
      </div>

      {/* Live Stream Table */}
      {filtered.length === 0 ? (
        <EmptyState
          title="No matching telemetry events"
          description={
            dataMode === 'live'
              ? 'Live WebSocket channel is listening. Ingest an event via the Detection API or connect Wazuh/Suricata.'
              : 'Adjust your search filters or wait for the next demonstration WebSocket frame.'
          }
        />
      ) : (
        <div className="bg-[#101722] border border-[#202A38] rounded-lg overflow-hidden">
          <div className="px-4 py-2.5 bg-[#080C12] border-b border-[#202A38] flex items-center justify-between text-xs text-[#8995A7]">
            <span>Showing {filtered.length} events</span>
            <span className="font-mono">{streamPaused ? 'STREAM PAUSED' : 'LIVE AUTO-INGEST'}</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#202A38] text-[11px] font-medium text-[#8995A7] bg-[#090D14]">
                  <th className="py-2.5 px-2.5">Timestamp</th>
                  <th className="py-2.5 px-2.5">Severity</th>
                  <th className="py-2.5 px-2.5">Source</th>
                  <th className="py-2.5 px-2.5">Category</th>
                  <th className="py-2.5 px-2.5">Source &rarr; Dest IP</th>
                  <th className="py-2.5 px-2.5">Hostname</th>
                  <th className="py-2.5 px-2.5">Event Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#202A38] text-xs">
                {filtered.map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => setSelectedEvent(ev)}
                    className="hover:bg-[#151D29] cursor-pointer transition-colors"
                  >
                    <td className="py-2.5 px-2.5 font-mono tabular-nums text-[#8995A7] whitespace-nowrap">
                      {formatTimeAgo(ev.timestamp)}
                    </td>
                    <td className="py-2.5 px-2.5 whitespace-nowrap">
                      <SeverityIndicator severity={ev.severity} />
                    </td>
                    <td className="py-2.5 px-2.5 font-mono text-[#F4F7FB] whitespace-nowrap">{ev.source}</td>
                    <td className="py-2.5 px-2.5 text-[#8995A7] whitespace-nowrap">{ev.category}</td>
                    <td className="py-2.5 px-2.5 font-mono text-[#F4F7FB] whitespace-nowrap">
                      {ev.sourceIp} &rarr; {ev.destinationIp}
                    </td>
                    <td className="py-2.5 px-2.5 font-mono text-[#2589FF] whitespace-nowrap">
                      <div className="max-w-[165px] truncate" title={ev.hostname}>{ev.hostname}</div>
                    </td>
                    <td className="py-2.5 px-2.5 text-[#8995A7]">
                      <div className="max-w-[230px] xl:max-w-[300px] truncate" title={ev.message}>
                        {ev.message}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Event Detail Modal */}
      <ModalDialog
        open={Boolean(selectedEvent)}
        title={selectedEvent ? `Event ${selectedEvent.eventCode}` : 'Event Details'}
        onClose={() => setSelectedEvent(null)}
      >
        {selectedEvent && (
          <div className="space-y-4 text-xs">
            <div className="flex items-center justify-between">
              <SeverityIndicator severity={selectedEvent.severity} />
              <span className="font-mono text-[#8995A7]">{selectedEvent.timestamp}</span>
            </div>
            <p className="text-sm text-[#F4F7FB] leading-relaxed">{selectedEvent.message}</p>
            <dl className="grid grid-cols-2 gap-3 bg-[#080C12] border border-[#202A38] rounded p-3.5">
              <div>
                <dt className="text-[#8995A7]">Source</dt>
                <dd className="font-mono text-[#F4F7FB] mt-0.5">{selectedEvent.source}</dd>
              </div>
              <div>
                <dt className="text-[#8995A7]">Category</dt>
                <dd className="text-[#F4F7FB] mt-0.5">{selectedEvent.category}</dd>
              </div>
              <div>
                <dt className="text-[#8995A7]">Source IP</dt>
                <dd className="font-mono text-[#F4F7FB] mt-0.5">{selectedEvent.sourceIp}</dd>
              </div>
              <div>
                <dt className="text-[#8995A7]">Destination IP</dt>
                <dd className="font-mono text-[#F4F7FB] mt-0.5">{selectedEvent.destinationIp}</dd>
              </div>
              <div>
                <dt className="text-[#8995A7]">Hostname</dt>
                <dd className="font-mono text-[#2589FF] mt-0.5">{selectedEvent.hostname}</dd>
              </div>
              <div>
                <dt className="text-[#8995A7]">MITRE ATT&CK</dt>
                <dd className="font-mono text-[#20D69A] mt-0.5">{selectedEvent.mitreTechnique || 'Unmapped'}</dd>
              </div>
            </dl>
          </div>
        )}
      </ModalDialog>

      {/* Send Test Event Modal */}
      <ModalDialog
        open={ingestOpen}
        title="Evaluate & Broadcast Event via Detection Engine"
        onClose={() => setIngestOpen(false)}
      >
        <form onSubmit={(e) => void handleIngest(e)} className="space-y-3.5 text-xs">
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <label htmlFor="ing-source" className="text-[#8995A7] block">Source</label>
              <select
                id="ing-source"
                value={ingestForm.source}
                onChange={(e) => setIngestForm({ ...ingestForm, source: e.target.value as SecurityEvent['source'] })}
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
              >
                <option value="Wazuh">Wazuh</option>
                <option value="Suricata">Suricata</option>
                <option value="OpenSearch">OpenSearch</option>
                <option value="Active Directory">Active Directory</option>
                <option value="CloudTrail">CloudTrail</option>
                <option value="Firewall">Firewall</option>
              </select>
            </div>
            <div className="space-y-1">
              <label htmlFor="ing-sev" className="text-[#8995A7] block">Severity</label>
              <select
                id="ing-sev"
                value={ingestForm.severity}
                onChange={(e) => setIngestForm({ ...ingestForm, severity: e.target.value as Severity })}
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="informational">Informational</option>
              </select>
            </div>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <label htmlFor="ing-host" className="text-[#8995A7] block">Hostname</label>
              <input
                id="ing-host"
                type="text"
                required
                value={ingestForm.hostname}
                onChange={(e) => setIngestForm({ ...ingestForm, hostname: e.target.value })}
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] font-mono"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="ing-ip" className="text-[#8995A7] block">Source IP</label>
              <input
                id="ing-ip"
                type="text"
                required
                value={ingestForm.sourceIp}
                onChange={(e) => setIngestForm({ ...ingestForm, sourceIp: e.target.value })}
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] font-mono"
              />
            </div>
          </div>
          <div className="space-y-1">
            <label htmlFor="ing-msg" className="text-[#8995A7] block">Event Message</label>
            <textarea
              id="ing-msg"
              rows={3}
              required
              value={ingestForm.message}
              onChange={(e) => setIngestForm({ ...ingestForm, message: e.target.value })}
              className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setIngestOpen(false)}
              className="px-3.5 py-2 rounded bg-[#151D29] text-[#F4F7FB] border border-[#202A38]"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-2 rounded bg-[#2589FF] hover:bg-[#1B76E3] text-[#F4F7FB] font-medium"
            >
              Evaluate & Stream
            </button>
          </div>
        </form>
      </ModalDialog>
    </div>
  );
};
