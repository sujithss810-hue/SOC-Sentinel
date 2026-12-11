import React, { useEffect, useState } from 'react';
import { Globe, Plus, Search } from 'lucide-react';
import {
  formatTimeAgo,
  ModalDialog,
  PageHeader,
  SeverityIndicator,
} from '../components/SocPrimitives';
import { useAuth } from '../contexts/AuthContext';
import { useSocData } from '../contexts/SocDataContext';
import type { ThreatIndicator, ThreatLookupResult } from '../types/soc';
import { hasPermission } from '../utils/socLogic';

interface MitreRow {
  id: string;
  tactic: string;
  name: string;
  coverage: string;
}

export const ThreatIntelPage: React.FC = () => {
  const { user } = useAuth();
  const { threatIndicators, addThreatIndicator, dataMode } = useSocData();
  const canEdit = user ? hasPermission(user.role, 'triage:alerts') : false;

  const [lookupType, setLookupType] = useState<'ip' | 'domain' | 'sha256'>('ip');
  const [lookupValue, setLookupValue] = useState('185.220.101.42');
  const [lookupLoading, setLookupLoading] = useState(false);
  const [lookupResult, setLookupResult] = useState<ThreatLookupResult | null>(null);
  const [mitreCatalog, setMitreCatalog] = useState<MitreRow[]>([]);
  const [addOpen, setAddOpen] = useState(false);

  const [newIoc, setNewIoc] = useState({
    indicatorType: 'ip' as ThreatIndicator['indicatorType'],
    value: '',
    classification: '',
    confidence: 85,
    severity: 'high' as ThreatIndicator['severity'],
    provider: 'Analyst Watchlist',
    threatActor: '',
    malwareFamily: '',
    mitreTechnique: 'T1071',
  });

  useEffect(() => {
    fetch('/api/mitre/techniques')
      .then((r) => r.json())
      .then((d: { techniques?: MitreRow[] }) => setMitreCatalog(d.techniques || []))
      .catch(() => {});
  }, []);

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (lookupValue.trim().length < 3) return;
    setLookupLoading(true);
    try {
      const resp = await fetch('/api/threat-intel/lookup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          indicatorType: lookupType,
          value: lookupValue.trim(),
          mode: dataMode,
        }),
      });
      const data = (await resp.json()) as { result: ThreatLookupResult };
      setLookupResult(data.result);
    } finally {
      setLookupLoading(false);
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Threat Intelligence"
        subtitle="IP, domain, and SHA-256 reputation lookups via server-side adapters, IoC watchlists, and MITRE ATT&CK mappings."
        actions={
          canEdit && (
            <button
              type="button"
              onClick={() => setAddOpen(true)}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-md bg-[#2589FF] hover:bg-[#1B76E3] text-[#F4F7FB]"
            >
              <Plus className="w-3.5 h-3.5" />
              Add Indicator
            </button>
          )
        }
      />

      {/* Reputation Lookup Workbench */}
      <section className="bg-[#101722] border border-[#202A38] rounded-lg p-5 space-y-4">
        <div>
          <h2 className="text-sm font-semibold text-[#F4F7FB]">Indicator Reputation Lookup</h2>
          <p className="text-xs text-[#8995A7] mt-0.5">
            Queries configured server-side Threat Intelligence APIs in Live mode or matches verified sample indicators in Demo mode. Results are never invented.
          </p>
        </div>

        <form onSubmit={(e) => void handleLookup(e)} className="flex flex-col sm:flex-row gap-2.5">
          <select
            aria-label="Indicator type"
            value={lookupType}
            onChange={(e) => setLookupType(e.target.value as 'ip' | 'domain' | 'sha256')}
            className="px-3 py-2 text-xs rounded-md bg-[#080C12] border border-[#202A38] text-[#F4F7FB] sm:w-36"
          >
            <option value="ip">IP Address</option>
            <option value="domain">Domain</option>
            <option value="sha256">File Hash (SHA-256)</option>
          </select>

          <div className="relative flex-1">
            <label htmlFor="ti-lookup-value" className="sr-only">Indicator value</label>
            <Search className="w-4 h-4 text-[#8995A7] absolute left-3 top-2.5" />
            <input
              id="ti-lookup-value"
              type="text"
              required
              value={lookupValue}
              onChange={(e) => setLookupValue(e.target.value)}
              placeholder="Enter IP (185.220.101.42), domain (telemetry-sync.example), or SHA-256 hash..."
              className="w-full pl-9 pr-3 py-2 text-xs font-mono rounded-md bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
            />
          </div>

          <button
            type="submit"
            disabled={lookupLoading}
            className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium rounded-md bg-[#2589FF] hover:bg-[#1B76E3] text-[#F4F7FB] whitespace-nowrap"
          >
            <Globe className="w-3.5 h-3.5" />
            {lookupLoading ? 'Querying...' : 'Lookup Reputation'}
          </button>
        </form>

        {lookupResult && (
          <div className="p-4 rounded-md bg-[#080C12] border border-[#202A38] space-y-2 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="font-mono text-[#F4F7FB]">{lookupResult.query}</span>
                <span className="text-[#202A38]">·</span>
                <span
                  className={
                    lookupResult.status === 'verified_live'
                      ? 'text-[#20D69A] font-medium'
                      : lookupResult.status === 'demo_data'
                        ? 'text-[#FFA940] font-medium'
                        : 'text-[#8995A7] font-medium'
                  }
                >
                  {lookupResult.status.replace(/_/g, ' ').toUpperCase()}
                </span>
              </div>
              <span className="font-mono text-[11px] text-[#8995A7]">
                Provider: {lookupResult.provider} · {lookupResult.checkedAt}
              </span>
            </div>
            <p className="text-[#F4F7FB] leading-relaxed">{lookupResult.summary}</p>
            {lookupResult.reputation && (
              <div className="flex flex-wrap gap-4 text-[11px] font-mono text-[#8995A7] pt-1">
                <span>reputation={lookupResult.reputation}</span>
                {lookupResult.confidence !== undefined && <span>confidence={lookupResult.confidence}%</span>}
                {lookupResult.threatActor && <span>actor={lookupResult.threatActor}</span>}
                {lookupResult.mitreTechnique && <span className="text-[#2589FF]">mitre={lookupResult.mitreTechnique}</span>}
              </div>
            )}
          </div>
        )}
      </section>

      {/* Indicators of Compromise Table */}
      <section className="bg-[#101722] border border-[#202A38] rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#202A38] flex items-center justify-between">
          <h2 className="text-sm font-semibold text-[#F4F7FB]">
            Indicators of Compromise ({threatIndicators.length})
          </h2>
          <span className="text-xs text-[#8995A7]">Tracked IPs, domains, malware hashes & threat actors</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#202A38] text-[11px] font-medium text-[#8995A7] bg-[#080C12]">
                <th className="py-2.5 px-4">Type</th>
                <th className="py-2.5 px-4">Indicator Value</th>
                <th className="py-2.5 px-4">Classification & Malware</th>
                <th className="py-2.5 px-4">Threat Actor</th>
                <th className="py-2.5 px-4">Severity / Conf</th>
                <th className="py-2.5 px-4">MITRE</th>
                <th className="py-2.5 px-4 text-right">Last Seen</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#202A38] text-xs">
              {threatIndicators.map((ioc) => (
                <tr key={ioc.id} className="hover:bg-[#151D29]">
                  <td className="py-3 px-4 font-mono uppercase text-[#8995A7]">{ioc.indicatorType}</td>
                  <td className="py-3 px-4 font-mono text-[#F4F7FB] max-w-[220px] truncate">{ioc.value}</td>
                  <td className="py-3 px-4">
                    <div className="text-[#F4F7FB]">{ioc.classification}</div>
                    <div className="text-[11px] text-[#8995A7]">{ioc.malwareFamily || ioc.provider}</div>
                  </td>
                  <td className="py-3 px-4 text-[#8995A7]">{ioc.threatActor || 'Unattributed'}</td>
                  <td className="py-3 px-4">
                    <div className="flex items-center gap-2">
                      <SeverityIndicator severity={ioc.severity} />
                      <span className="font-mono text-[#8995A7] tabular-nums">{ioc.confidence}%</span>
                    </div>
                  </td>
                  <td className="py-3 px-4 font-mono text-[#2589FF]">{ioc.mitreTechnique}</td>
                  <td className="py-3 px-4 text-right font-mono tabular-nums text-[#8995A7] whitespace-nowrap">
                    {formatTimeAgo(ioc.lastSeen)}
                  </td>
                </tr>
              ))}
              {threatIndicators.length === 0 && (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-xs text-[#8995A7]">
                    No indicators stored in Live Mode yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* MITRE ATT&CK Coverage Matrix */}
      <section className="bg-[#101722] border border-[#202A38] rounded-lg p-5 space-y-3">
        <h2 className="text-sm font-semibold text-[#F4F7FB]">MITRE ATT&CK Enterprise Coverage</h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {mitreCatalog.map((tech) => (
            <div key={tech.id} className="p-3 rounded bg-[#080C12] border border-[#202A38] space-y-1">
              <div className="flex items-center justify-between text-xs">
                <span className="font-mono text-[#2589FF]">{tech.id}</span>
                <span className="text-[11px] text-[#20D69A]">{tech.tactic}</span>
              </div>
              <div className="text-xs font-medium text-[#F4F7FB]">{tech.name}</div>
              <div className="text-[11px] text-[#8995A7]">Sensor: {tech.coverage}</div>
            </div>
          ))}
        </div>
      </section>

      <ModalDialog open={addOpen} title="Add Indicator of Compromise" onClose={() => setAddOpen(false)}>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (!newIoc.value.trim() || !newIoc.classification.trim()) return;
            addThreatIndicator(newIoc);
            setAddOpen(false);
            setNewIoc({
              indicatorType: 'ip',
              value: '',
              classification: '',
              confidence: 85,
              severity: 'high',
              provider: 'Analyst Watchlist',
              threatActor: '',
              malwareFamily: '',
              mitreTechnique: 'T1071',
            });
          }}
          className="space-y-3 text-xs"
        >
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <label htmlFor="ioc-type" className="text-[#8995A7] block">Type</label>
              <select
                id="ioc-type"
                value={newIoc.indicatorType}
                onChange={(e) => setNewIoc({ ...newIoc, indicatorType: e.target.value as ThreatIndicator['indicatorType'] })}
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
              >
                <option value="ip">IP Address</option>
                <option value="domain">Domain</option>
                <option value="sha256">SHA-256 Hash</option>
                <option value="url">URL</option>
              </select>
            </div>
            <div className="space-y-1">
              <label htmlFor="ioc-sev" className="text-[#8995A7] block">Severity</label>
              <select
                id="ioc-sev"
                value={newIoc.severity}
                onChange={(e) => setNewIoc({ ...newIoc, severity: e.target.value as ThreatIndicator['severity'] })}
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
          </div>
          <div className="space-y-1">
            <label htmlFor="ioc-val" className="text-[#8995A7] block">Indicator Value</label>
            <input
              id="ioc-val"
              type="text"
              required
              value={newIoc.value}
              onChange={(e) => setNewIoc({ ...newIoc, value: e.target.value })}
              className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] font-mono"
            />
          </div>
          <div className="space-y-1">
            <label htmlFor="ioc-cls" className="text-[#8995A7] block">Classification</label>
            <input
              id="ioc-cls"
              type="text"
              required
              value={newIoc.classification}
              onChange={(e) => setNewIoc({ ...newIoc, classification: e.target.value })}
              placeholder="e.g. C2 Callback Infrastructure"
              className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
            />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <label htmlFor="ioc-actor" className="text-[#8995A7] block">Threat Actor</label>
              <input
                id="ioc-actor"
                type="text"
                value={newIoc.threatActor}
                onChange={(e) => setNewIoc({ ...newIoc, threatActor: e.target.value })}
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="ioc-mitre" className="text-[#8995A7] block">MITRE Technique</label>
              <input
                id="ioc-mitre"
                type="text"
                value={newIoc.mitreTechnique}
                onChange={(e) => setNewIoc({ ...newIoc, mitreTechnique: e.target.value })}
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] font-mono"
              />
            </div>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setAddOpen(false)}
              className="px-3.5 py-2 rounded bg-[#151D29] text-[#F4F7FB] border border-[#202A38]"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-2 rounded bg-[#2589FF] hover:bg-[#1B76E3] text-[#F4F7FB] font-medium"
            >
              Save Indicator
            </button>
          </div>
        </form>
      </ModalDialog>
    </div>
  );
};
