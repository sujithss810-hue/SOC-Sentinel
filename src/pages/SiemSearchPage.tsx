import React, { useMemo, useState } from 'react';
import { BookmarkPlus, Clock, Download, Play, Search } from 'lucide-react';
import { EmptyState, formatTimeAgo, PageHeader, SeverityIndicator } from '../components/SocPrimitives';
import { useSocData } from '../contexts/SocDataContext';
import type { SecurityEvent, Severity } from '../types/soc';
import { filterSecurityEvents, formatExportCsv } from '../utils/socLogic';

export const SiemSearchPage: React.FC = () => {
  const {
    events,
    dataMode,
    savedQueries,
    saveSiemQuery,
    searchHistory,
    recordSearchHistory,
    pushToast,
  } = useSocData();

  const [queryText, setQueryText] = useState('');
  const [ipFilter, setIpFilter] = useState('');
  const [eventIdFilter, setEventIdFilter] = useState('');
  const [hostFilter, setHostFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all');
  const [sourceFilter, setSourceFilter] = useState('all');
  const [timeRangeHours, setTimeRangeHours] = useState(168);
  const [saveName, setSaveName] = useState('');
  const [apiNotice, setApiNotice] = useState<string | null>(null);
  const [results, setResults] = useState<SecurityEvent[]>(events);
  const [searching, setSearching] = useState(false);

  const runSearch = async (overrideQuery?: string) => {
    const q = overrideQuery !== undefined ? overrideQuery : queryText;
    if (q.trim()) recordSearchHistory(q.trim());
    setSearching(true);
    setApiNotice(null);
    try {
      const resp = await fetch('/api/siem/search', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          query: q,
          severity: severityFilter,
          source: sourceFilter,
          ip: ipFilter,
          hostname: hostFilter,
          eventId: eventIdFilter,
          timeRangeHours,
          mode: dataMode,
        }),
      });
      const data = (await resp.json()) as {
        source: string;
        events: SecurityEvent[];
        message?: string;
      };
      if (data.source === 'demo_dataset') {
        // Combine live session events + server response in demo mode
        const localFiltered = filterSecurityEvents(events, {
          query: q,
          severity: severityFilter,
          source: sourceFilter,
          ip: ipFilter,
          hostname: hostFilter,
          eventId: eventIdFilter,
          timeRangeHours,
        });
        setResults(localFiltered);
      } else {
        setResults(data.events || []);
        if (data.message) setApiNotice(data.message);
      }
    } catch {
      const fallback = filterSecurityEvents(events, {
        query: q,
        severity: severityFilter,
        source: sourceFilter,
        ip: ipFilter,
        hostname: hostFilter,
        eventId: eventIdFilter,
        timeRangeHours,
      });
      setResults(fallback);
    } finally {
      setSearching(false);
    }
  };

  // Correlate results by Source IP + MITRE Technique
  const correlations = useMemo(() => {
    const map = new Map<string, { ip: string; count: number; hosts: Set<string>; severities: Set<string> }>();
    for (const ev of results) {
      if (!ev.sourceIp) continue;
      const cur = map.get(ev.sourceIp) || {
        ip: ev.sourceIp,
        count: 0,
        hosts: new Set<string>(),
        severities: new Set<string>(),
      };
      cur.count += 1;
      cur.hosts.add(ev.hostname);
      cur.severities.add(ev.severity);
      map.set(ev.sourceIp, cur);
    }
    return Array.from(map.values())
      .sort((a, b) => b.count - a.count)
      .slice(0, 5);
  }, [results]);

  const handleSaveQuery = (e: React.FormEvent) => {
    e.preventDefault();
    if (!saveName.trim() || !queryText.trim()) {
      pushToast('Enter both a query string and a name to save.', 'warning');
      return;
    }
    saveSiemQuery(saveName, queryText);
    setSaveName('');
  };

  const handleExport = () => {
    const csv = formatExportCsv(
      results.map((r) => ({
        timestamp: r.timestamp,
        eventCode: r.eventCode,
        severity: r.severity,
        source: r.source,
        sourceIp: r.sourceIp,
        destinationIp: r.destinationIp,
        hostname: r.hostname,
        mitre: r.mitreTechnique || '',
        message: r.message,
      })),
      [
        { key: 'timestamp', label: 'Timestamp' },
        { key: 'eventCode', label: 'Event ID' },
        { key: 'severity', label: 'Severity' },
        { key: 'source', label: 'Source' },
        { key: 'sourceIp', label: 'Source IP' },
        { key: 'destinationIp', label: 'Destination IP' },
        { key: 'hostname', label: 'Hostname' },
        { key: 'mitre', label: 'MITRE' },
        { key: 'message', label: 'Message' },
      ],
    );
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `siem-search-results-${Date.now()}.csv`;
    a.click();
    URL.revokeObjectURL(url);
    pushToast(`Exported ${results.length} SIEM log rows.`, 'success');
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="SIEM Search & Threat Hunting"
        subtitle="Query structured logs across OpenSearch adapters, correlate lateral indicators, and save hunting rules."
        actions={
          <button
            type="button"
            onClick={handleExport}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md bg-[#151D29] text-[#F4F7FB] border border-[#202A38] hover:border-[#2589FF]/60"
          >
            <Download className="w-3.5 h-3.5" />
            Export Results
          </button>
        }
      />

      {/* Query Builder Panel */}
      <section className="bg-[#101722] border border-[#202A38] rounded-lg p-5 space-y-4">
        <div className="flex flex-col sm:flex-row gap-2.5">
          <div className="relative flex-1">
            <label htmlFor="siem-query-input" className="sr-only">SIEM query expression</label>
            <Search className="w-4 h-4 text-[#8995A7] absolute left-3 top-2.5" />
            <input
              id="siem-query-input"
              type="text"
              value={queryText}
              onChange={(e) => setQueryText(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') void runSearch();
              }}
              placeholder="Query syntax: severity:critical source:Suricata ip:185.220.101.42 host:dc-prod mitre:T1110"
              className="w-full pl-9 pr-3 py-2 text-xs font-mono rounded-md bg-[#080C12] border border-[#202A38] text-[#F4F7FB] focus:border-[#2589FF] focus:outline-none"
            />
          </div>
          <button
            type="button"
            disabled={searching}
            onClick={() => void runSearch()}
            className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium rounded-md bg-[#2589FF] hover:bg-[#1B76E3] text-[#F4F7FB] whitespace-nowrap"
          >
            <Play className="w-3.5 h-3.5" />
            {searching ? 'Querying...' : 'Run Query'}
          </button>
        </div>

        {/* Structured Field Filters */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2.5 text-xs">
          <input
            aria-label="IP filter"
            type="text"
            value={ipFilter}
            onChange={(e) => setIpFilter(e.target.value)}
            placeholder="IP filter (e.g. 10.24.0.14)"
            className="px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] font-mono"
          />
          <input
            aria-label="Event ID filter"
            type="text"
            value={eventIdFilter}
            onChange={(e) => setEventIdFilter(e.target.value)}
            placeholder="Event ID (e.g. EVT-94821)"
            className="px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] font-mono"
          />
          <input
            aria-label="Hostname filter"
            type="text"
            value={hostFilter}
            onChange={(e) => setHostFilter(e.target.value)}
            placeholder="Hostname"
            className="px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] font-mono"
          />
          <select
            aria-label="Severity filter"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as Severity | 'all')}
            className="px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="informational">Informational</option>
          </select>
          <select
            aria-label="Source filter"
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value)}
            className="px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
          >
            <option value="all">All Sources</option>
            <option value="Wazuh">Wazuh</option>
            <option value="Suricata">Suricata</option>
            <option value="OpenSearch">OpenSearch</option>
            <option value="Active Directory">Active Directory</option>
            <option value="CloudTrail">CloudTrail</option>
            <option value="Firewall">Firewall</option>
          </select>
          <select
            aria-label="Time window"
            value={timeRangeHours}
            onChange={(e) => setTimeRangeHours(Number(e.target.value))}
            className="px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
          >
            <option value={1}>Last 1 Hour</option>
            <option value={24}>Last 24 Hours</option>
            <option value={168}>Last 7 Days</option>
            <option value={720}>Last 30 Days</option>
            <option value={0}>All History</option>
          </select>
        </div>

        {/* Save Query Inline Form */}
        <form onSubmit={handleSaveQuery} className="flex flex-wrap items-center gap-2 pt-2 border-t border-[#202A38]">
          <input
            aria-label="Saved query name"
            type="text"
            value={saveName}
            onChange={(e) => setSaveName(e.target.value)}
            placeholder="Name this hunting query..."
            className="px-3 py-1.5 text-xs rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] w-56"
          />
          <button
            type="submit"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded bg-[#151D29] text-[#F4F7FB] border border-[#202A38] hover:border-[#2589FF]/60"
          >
            <BookmarkPlus className="w-3.5 h-3.5" />
            Save Query
          </button>
        </form>
      </section>

      {apiNotice && (
        <div className="p-4 rounded-lg bg-[#101722] border border-[#FFA940]/40 text-xs text-[#FFA940]">
          {apiNotice}
        </div>
      )}

      {/* Main Split: Results + Correlation / Saved Queries */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-8 space-y-4">
          {results.length === 0 ? (
            <EmptyState
              title="No matching log entries"
              description="Broaden your SIEM query tokens, adjust the time range, or verify OpenSearch integration settings."
            />
          ) : (
            <div className="bg-[#101722] border border-[#202A38] rounded-lg overflow-hidden">
              <div className="px-4 py-2.5 bg-[#080C12] border-b border-[#202A38] text-xs text-[#8995A7] flex justify-between">
                <span>Matched Events: <strong className="font-mono text-[#F4F7FB]">{results.length}</strong></span>
                <span className="font-mono">{dataMode === 'demo' ? 'DEMO INDEX' : 'OPENSEARCH LIVE'}</span>
              </div>
              <div className="divide-y divide-[#202A38]">
                {results.map((ev) => (
                  <div key={ev.id} className="p-4 hover:bg-[#151D29] transition-colors space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <div className="flex items-center gap-2 flex-wrap">
                        <SeverityIndicator severity={ev.severity} />
                        <span className="font-mono text-[#2589FF]">{ev.eventCode}</span>
                        <span className="text-[#202A38]">·</span>
                        <span className="font-mono text-[#F4F7FB]">{ev.source}</span>
                        <span className="text-[#202A38]">·</span>
                        <span className="font-mono text-[#8995A7]">{ev.hostname}</span>
                      </div>
                      <span className="font-mono text-[11px] tabular-nums text-[#8995A7]">
                        {formatTimeAgo(ev.timestamp)}
                      </span>
                    </div>
                    <p className="text-xs text-[#F4F7FB]">{ev.message}</p>
                    <div className="flex flex-wrap gap-4 text-[11px] font-mono text-[#8995A7]">
                      <span>src={ev.sourceIp}</span>
                      <span>dst={ev.destinationIp}</span>
                      <span>category={ev.category}</span>
                      {ev.mitreTechnique && <span className="text-[#20D69A]">mitre={ev.mitreTechnique}</span>}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="lg:col-span-4 space-y-4">
          {/* Event Correlation */}
          <section className="bg-[#101722] border border-[#202A38] rounded-lg p-4 space-y-3">
            <h2 className="text-sm font-semibold text-[#F4F7FB]">Source IP Correlation</h2>
            <div className="divide-y divide-[#202A38]">
              {correlations.map((c) => (
                <div key={c.ip} className="py-2 flex items-center justify-between gap-2 text-xs">
                  <div className="min-w-0">
                    <button
                      type="button"
                      onClick={() => {
                        setQueryText(`ip:${c.ip}`);
                        void runSearch(`ip:${c.ip}`);
                      }}
                      className="font-mono text-[#2589FF] hover:underline"
                    >
                      {c.ip}
                    </button>
                    <div className="text-[11px] text-[#8995A7] truncate">
                      {c.hosts.size} host(s) · {Array.from(c.severities).join(', ')}
                    </div>
                  </div>
                  <span className="font-mono tabular-nums text-[#F4F7FB]">{c.count} hits</span>
                </div>
              ))}
              {correlations.length === 0 && (
                <p className="text-xs text-[#8995A7] py-2">No correlated IP clusters in current result set.</p>
              )}
            </div>
          </section>

          {/* Saved Queries */}
          <section className="bg-[#101722] border border-[#202A38] rounded-lg p-4 space-y-2.5">
            <h2 className="text-sm font-semibold text-[#F4F7FB]">Saved Queries</h2>
            <div className="space-y-1.5">
              {savedQueries.map((sq) => (
                <button
                  key={sq.id}
                  type="button"
                  onClick={() => {
                    setQueryText(sq.query);
                    void runSearch(sq.query);
                  }}
                  className="w-full text-left p-2.5 rounded bg-[#080C12] border border-[#202A38] hover:border-[#2589FF]/60 transition-colors"
                >
                  <div className="text-xs font-medium text-[#F4F7FB]">{sq.name}</div>
                  <div className="text-[11px] font-mono text-[#8995A7] truncate mt-0.5">{sq.query}</div>
                </button>
              ))}
            </div>
          </section>

          {/* Search History */}
          <section className="bg-[#101722] border border-[#202A38] rounded-lg p-4 space-y-2.5">
            <h2 className="text-sm font-semibold text-[#F4F7FB] flex items-center gap-1.5">
              <Clock className="w-3.5 h-3.5 text-[#8995A7]" />
              Recent Search History
            </h2>
            <div className="space-y-1">
              {searchHistory.map((h, idx) => (
                <button
                  key={`${h}-${idx}`}
                  type="button"
                  onClick={() => {
                    setQueryText(h);
                    void runSearch(h);
                  }}
                  className="w-full text-left px-2.5 py-1.5 rounded text-xs font-mono text-[#8995A7] hover:text-[#F4F7FB] hover:bg-[#151D29] truncate"
                >
                  {h}
                </button>
              ))}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
};
