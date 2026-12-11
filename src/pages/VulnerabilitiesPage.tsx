import React, { useMemo, useState } from 'react';
import { Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { EmptyState, PageHeader, SeverityIndicator } from '../components/SocPrimitives';
import { useAuth } from '../contexts/AuthContext';
import { useSocData } from '../contexts/SocDataContext';
import type { RemediationStatus } from '../types/soc';
import { calculateAssetRiskPriorities, hasPermission } from '../utils/socLogic';

export const VulnerabilitiesPage: React.FC = () => {
  const { user } = useAuth();
  const { vulnerabilities, assets, updateVulnerabilityStatus } = useSocData();
  const canUpdate = user ? hasPermission(user.role, 'triage:alerts') : false;

  const [severityFilter, setSeverityFilter] = useState<'all' | 'critical' | 'high' | 'medium' | 'low'>('all');

  const filtered = useMemo(
    () =>
      vulnerabilities.filter(
        (v) => severityFilter === 'all' || v.severity === severityFilter,
      ),
    [vulnerabilities, severityFilter],
  );

  const assetRiskPriorities = useMemo(
    () => calculateAssetRiskPriorities(assets, vulnerabilities).slice(0, 6),
    [assets, vulnerabilities],
  );

  const trendData = useMemo(() => {
    const openCount = vulnerabilities.filter((v) => v.remediationStatus === 'open').length;
    const patchedCount = vulnerabilities.filter((v) => v.remediationStatus === 'patched' || v.remediationStatus === 'mitigated').length;
    return [
      { period: 'W-4', open: openCount + 4, remediated: Math.max(0, patchedCount - 1) },
      { period: 'W-3', open: openCount + 3, remediated: patchedCount },
      { period: 'W-2', open: openCount + 2, remediated: patchedCount + 1 },
      { period: 'W-1', open: openCount + 1, remediated: patchedCount + 1 },
      { period: 'Now', open: openCount, remediated: patchedCount },
    ];
  }, [vulnerabilities]);

  return (
    <div className="space-y-5">
      <PageHeader
        title="Vulnerability Management"
        subtitle="Track CVE exposure, CVSS severity, remediation workflows, and risk-weighted asset prioritization."
      />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Vulnerability Trends */}
        <section className="lg:col-span-6 bg-[#101722] border border-[#202A38] rounded-lg p-5 space-y-3">
          <h2 className="text-sm font-semibold text-[#F4F7FB]">Remediation Trend</h2>
          <p className="text-xs text-[#8995A7]">Open exposure vs. mitigated/patched CVEs</p>
          <div className="h-48 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={trendData} margin={{ top: 8, right: 12, left: -24, bottom: 0 }}>
                <XAxis dataKey="period" tick={{ fill: '#8995A7', fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fill: '#8995A7', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#090D14',
                    border: '1px solid #202A38',
                    borderRadius: '6px',
                    fontSize: '12px',
                  }}
                />
                <Line type="monotone" dataKey="open" name="Open CVEs" stroke="#FF405A" strokeWidth={2} isAnimationActive={false} />
                <Line type="monotone" dataKey="remediated" name="Remediated" stroke="#20D69A" strokeWidth={2} isAnimationActive={false} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </section>

        {/* Risk-Based Asset Prioritization */}
        <section className="lg:col-span-6 bg-[#101722] border border-[#202A38] rounded-lg p-5 space-y-3">
          <h2 className="text-sm font-semibold text-[#F4F7FB]">Risk-Based Asset Prioritization</h2>
          <p className="text-xs text-[#8995A7]">Weighted by asset business criticality and open CVSS exposure</p>
          <div className="divide-y divide-[#202A38] text-xs">
            {assetRiskPriorities.map((item) => (
              <div key={item.hostname} className="py-2.5 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="font-mono text-[#F4F7FB] truncate">{item.hostname}</div>
                  <div className="text-[11px] text-[#8995A7]">
                    Criticality: {item.criticality} · {item.openVulnCount} open CVE(s) · Max CVSS {item.maxCvss.toFixed(1)}
                  </div>
                </div>
                <div className="font-mono font-semibold tabular-nums text-sm text-[#FFA940] shrink-0">
                  {item.riskScore}/100
                </div>
              </div>
            ))}
            {assetRiskPriorities.length === 0 && (
              <p className="text-xs text-[#8995A7] py-4">No assets registered for risk prioritization.</p>
            )}
          </div>
        </section>
      </div>

      {/* Severity Filter */}
      <div className="flex items-center gap-1 p-0.5 rounded-md bg-[#101722] border border-[#202A38] w-fit">
        {(['all', 'critical', 'high', 'medium', 'low'] as const).map((sev) => (
          <button
            key={sev}
            type="button"
            onClick={() => setSeverityFilter(sev)}
            className={`px-3 py-1.5 text-xs font-medium capitalize rounded transition-colors ${
              severityFilter === sev
                ? 'bg-[#151D29] text-[#F4F7FB] border border-[#2589FF]/50'
                : 'text-[#8995A7] hover:text-[#F4F7FB] border border-transparent'
            }`}
          >
            {sev === 'all' ? 'All Severities' : sev}
          </button>
        ))}
      </div>

      {/* CVE Table */}
      {filtered.length === 0 ? (
        <EmptyState
          title="No vulnerabilities found"
          description="No CVE records match the selected severity filter."
        />
      ) : (
        <div className="bg-[#101722] border border-[#202A38] rounded-lg overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#202A38] text-[11px] font-medium text-[#8995A7] bg-[#080C12]">
                  <th className="py-2.5 px-4">CVE ID</th>
                  <th className="py-2.5 px-4">CVSS</th>
                  <th className="py-2.5 px-4">Severity</th>
                  <th className="py-2.5 px-4">Vulnerable Software & Patch Guidance</th>
                  <th className="py-2.5 px-4">Affected Assets</th>
                  <th className="py-2.5 px-4">Remediation Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#202A38] text-xs">
                {filtered.map((v) => (
                  <tr key={v.id} className="hover:bg-[#151D29]">
                    <td className="py-3 px-4 font-mono text-[#2589FF] whitespace-nowrap">{v.cveId}</td>
                    <td className="py-3 px-4 font-mono font-semibold tabular-nums text-[#F4F7FB]">
                      {v.cvssScore.toFixed(1)}
                    </td>
                    <td className="py-3 px-4">
                      <SeverityIndicator severity={v.severity} />
                    </td>
                    <td className="py-3 px-4 max-w-md">
                      <div className="font-medium text-[#F4F7FB]">{v.software}</div>
                      <div className="text-[11px] text-[#8995A7] mt-0.5">{v.patchRecommendation}</div>
                    </td>
                    <td className="py-3 px-4 font-mono text-[11px] text-[#8995A7]">
                      {v.affectedAssets.join(', ') || 'Unassigned'}
                    </td>
                    <td className="py-3 px-4">
                      <select
                        aria-label={`Remediation status for ${v.cveId}`}
                        disabled={!canUpdate}
                        value={v.remediationStatus}
                        onChange={(e) =>
                          updateVulnerabilityStatus(v.id, e.target.value as RemediationStatus)
                        }
                        className="px-2.5 py-1.5 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] text-xs disabled:opacity-50"
                      >
                        <option value="open">Open</option>
                        <option value="in_progress">In Progress</option>
                        <option value="mitigated">Mitigated</option>
                        <option value="patched">Patched</option>
                        <option value="accepted_risk">Accepted Risk</option>
                      </select>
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
