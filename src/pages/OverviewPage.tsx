import React, { useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertOctagon,
  AlertTriangle,
  ArrowUpRight,
  Globe,
  HardDrive,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { GlobalAttackMap } from '../components/GlobalAttackMap';
import {
  formatTimeAgo,
  PageHeader,
  SEVERITY_META,
  SeverityIndicator,
  StatusLabel,
} from '../components/SocPrimitives';
import { useSocData } from '../contexts/SocDataContext';

const CHART_TOOLTIP_STYLE = {
  backgroundColor: '#090D14',
  border: '1px solid #202A38',
  borderRadius: '6px',
  fontSize: '12px',
  color: '#F4F7FB',
};

export const OverviewPage: React.FC = () => {
  const navigate = useNavigate();
  const {
    dataMode,
    alerts,
    incidents,
    events,
    assets,
    networkEvents,
    threatIndicators,
    attackFlows,
    systemHealth,
  } = useSocData();

  const isDemo = dataMode === 'demo';

  const kpiCards = useMemo(() => {
    const criticalCount = alerts.filter((a) => a.severity === 'critical').length;
    const openIncidents = incidents.filter(
      (i) => i.status !== 'closed' && i.status !== 'resolved',
    ).length;
    const blockedCount = networkEvents.filter((n) => n.action === 'blocked_by_firewall').length;
    const detectedCount = threatIndicators.length + alerts.filter((a) => a.severity === 'critical' || a.severity === 'high').length;

    return [
      {
        label: 'Total Security Alerts',
        value: alerts.length,
        delta: isDemo ? '+12.4%' : 'Live',
        deltaTone: isDemo ? 'text-[#FFA940]' : 'text-[#8995A7]',
        color: '#2589FF',
        icon: ShieldAlert,
        to: '/alerts',
        trend: [3, 5, 4, 6, 7, 6, alerts.length],
      },
      {
        label: 'Critical Alerts',
        value: criticalCount,
        delta: isDemo ? '+1 vs 24h' : 'Live',
        deltaTone: criticalCount > 0 ? 'text-[#FF405A]' : 'text-[#20D69A]',
        color: '#FF405A',
        icon: AlertOctagon,
        to: '/alerts?severity=critical',
        trend: [1, 1, 2, 1, 2, 2, criticalCount],
      },
      {
        label: 'Open Incidents',
        value: openIncidents,
        delta: isDemo ? '-14.2%' : 'Live',
        deltaTone: 'text-[#20D69A]',
        color: '#FFA940',
        icon: AlertTriangle,
        to: '/incidents',
        trend: [4, 4, 3, 3, 2, 2, openIncidents],
      },
      {
        label: 'Assets Monitored',
        value: assets.length,
        delta: isDemo ? '98.4% cov' : 'Live',
        deltaTone: 'text-[#20D69A]',
        color: '#20D69A',
        icon: HardDrive,
        to: '/assets',
        trend: [5, 5, 6, 6, 7, 7, assets.length],
      },
      {
        label: 'Threats Detected',
        value: detectedCount,
        delta: isDemo ? '+6.8%' : 'Live',
        deltaTone: 'text-[#FFA940]',
        color: '#2589FF',
        icon: Globe,
        to: '/threat-intelligence',
        trend: [4, 6, 5, 8, 7, 9, detectedCount],
      },
      {
        label: 'Threats Blocked',
        value: blockedCount,
        delta: isDemo ? '100% ACL' : 'Live',
        deltaTone: 'text-[#20D69A]',
        color: '#20D69A',
        icon: ShieldCheck,
        to: '/network-watch',
        trend: [1, 2, 1, 3, 2, 2, blockedCount],
      },
    ];
  }, [alerts, incidents, assets, networkEvents, threatIndicators, isDemo]);

  const alertDistData = useMemo(() => {
    const levels: ('critical' | 'high' | 'medium' | 'low' | 'informational')[] = [
      'critical',
      'high',
      'medium',
      'low',
      'informational',
    ];
    return levels.map((sev) => ({
      name: SEVERITY_META[sev].label,
      count: alerts.filter((a) => a.severity === sev).length,
      fill: SEVERITY_META[sev].hex,
    }));
  }, [alerts]);

  const attackTypeData = useMemo(() => {
    const categories = [
      'Brute Force',
      'Malware',
      'Phishing',
      'Exploitation',
      'Suspicious Network',
    ];
    return categories.map((cat) => {
      const fromEvents = events.filter((e) => e.category === cat).length;
      const fromFlows = attackFlows.filter((f) => f.attackType === cat).length;
      return {
        name: cat.replace('Suspicious Network', 'Susp. Network'),
        count: fromEvents + fromFlows,
      };
    });
  }, [events, attackFlows]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Operations Overview"
        subtitle={
          isDemo
            ? 'Enterprise threat telemetry and operational posture (isolated demonstration dataset).'
            : 'Live monitoring posture across configured Firestore records and connected integrations.'
        }
        actions={
          <>
            <button
              type="button"
              onClick={() => navigate('/real-time')}
              className="px-3.5 py-2 text-xs font-medium rounded-md bg-[#151D29] text-[#F4F7FB] border border-[#202A38] hover:border-[#2589FF]/60 transition-colors whitespace-nowrap"
            >
              Open Live Monitor
            </button>
            <button
              type="button"
              onClick={() => navigate('/incidents')}
              className="px-3.5 py-2 text-xs font-medium rounded-md bg-[#2589FF] hover:bg-[#1B76E3] text-[#F4F7FB] transition-colors whitespace-nowrap"
            >
              Manage Incidents
            </button>
          </>
        }
      />

      {/* Top 6 KPI Cards */}
      <section aria-label="Key security metrics" className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        {kpiCards.map((card) => {
          const Icon = card.icon;
          const sparkData = card.trend.map((v, idx) => ({ idx, v }));
          return (
            <button
              key={card.label}
              type="button"
              onClick={() => navigate(card.to)}
              className="group text-left bg-[#101722] border border-[#202A38] hover:border-[#2589FF]/60 rounded-lg p-4 transition-colors flex flex-col justify-between gap-3"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-[#8995A7] group-hover:text-[#F4F7FB] transition-colors truncate">
                  {card.label}
                </span>
                <Icon className="w-4 h-4 shrink-0 text-[#8995A7] group-hover:text-[#2589FF] transition-colors" />
              </div>

              <div className="flex items-baseline justify-between gap-2">
                <span className="text-2xl font-semibold font-mono tabular-nums text-[#F4F7FB]">
                  {card.value}
                </span>
                <span className={`text-[11px] font-mono tabular-nums ${card.deltaTone}`}>
                  {card.delta}
                </span>
              </div>

              <div className="h-9 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={sparkData} margin={{ top: 2, right: 0, bottom: 0, left: 0 }}>
                    <Area
                      type="monotone"
                      dataKey="v"
                      stroke={card.color}
                      strokeWidth={1.6}
                      fill={card.color}
                      fillOpacity={0.14}
                      isAnimationActive={false}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </button>
          );
        })}
      </section>

      {/* A. Global Attack Map */}
      <GlobalAttackMap flows={attackFlows} isDemo={isDemo} />

      {/* B. Alert Distribution, C. Attack Type Distribution, D. System Health */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Alert Distribution */}
        <section className="lg:col-span-4 bg-[#101722] border border-[#202A38] rounded-lg p-5 flex flex-col gap-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-[#F4F7FB]">Alert Distribution</h2>
              <p className="text-xs text-[#8995A7]">Breakdown across all 5 severity tiers</p>
            </div>
            <button
              type="button"
              onClick={() => navigate('/alerts')}
              className="text-xs text-[#2589FF] hover:underline inline-flex items-center gap-0.5"
            >
              Alerts <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="flex-1 min-h-[260px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={alertDistData} margin={{ top: 12, right: 8, left: -24, bottom: 0 }}>
                <XAxis dataKey="name" tick={{ fill: '#8995A7', fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fill: '#8995A7', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={CHART_TOOLTIP_STYLE} cursor={{ fill: '#151D29' }} />
                <Bar dataKey="count" radius={[4, 4, 0, 0]} isAnimationActive={false}>
                  {alertDistData.map((entry, idx) => (
                    <Cell key={idx} fill={entry.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>

        {/* Attack Type Distribution */}
        <section className="lg:col-span-4 bg-[#101722] border border-[#202A38] rounded-lg p-5 flex flex-col gap-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-[#F4F7FB]">Attack Type Distribution</h2>
              <p className="text-xs text-[#8995A7]">Observed tactics across events & vectors</p>
            </div>
            <button
              type="button"
              onClick={() => navigate('/siem-search')}
              className="text-xs text-[#2589FF] hover:underline inline-flex items-center gap-0.5"
            >
              Hunt <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="flex-1 min-h-[260px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={attackTypeData}
                layout="vertical"
                margin={{ top: 8, right: 12, left: 4, bottom: 0 }}
              >
                <XAxis type="number" allowDecimals={false} tick={{ fill: '#8995A7', fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={92}
                  tick={{ fill: '#8995A7', fontSize: 11 }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip contentStyle={CHART_TOOLTIP_STYLE} cursor={{ fill: '#151D29' }} />
                <Bar dataKey="count" fill="#2589FF" radius={[0, 4, 4, 0]} isAnimationActive={false} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>

        {/* System Health */}
        <section className="lg:col-span-4 bg-[#101722] border border-[#202A38] rounded-lg p-5 space-y-3">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-[#F4F7FB]">System Health</h2>
              <p className="text-xs text-[#8995A7]">Live backend diagnostics & connectors</p>
            </div>
            <button
              type="button"
              onClick={() => navigate('/integrations')}
              className="text-xs text-[#2589FF] hover:underline inline-flex items-center gap-0.5"
            >
              Configure <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="divide-y divide-[#202A38]">
            {(systemHealth.length > 0
              ? systemHealth
              : [
                  { id: 'backend-api', name: 'Backend API', status: 'healthy' as const, detail: 'Express API online' },
                  { id: 'database', name: 'Cloud Firestore', status: 'healthy' as const, detail: 'Connected' },
                  { id: 'wazuh', name: 'Wazuh', status: 'not_configured' as const, detail: 'Not configured' },
                  { id: 'suricata', name: 'Suricata', status: 'not_configured' as const, detail: 'Not configured' },
                  { id: 'opensearch', name: 'OpenSearch', status: 'not_configured' as const, detail: 'Not configured' },
                  { id: 'workers', name: 'Background Workers', status: 'healthy' as const, detail: 'WebSocket broker online' },
                ]
            ).map((svc) => (
              <div key={svc.id} className="py-2.5 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-xs font-medium text-[#F4F7FB]">{svc.name}</div>
                  <div className="text-[11px] text-[#8995A7] truncate">{svc.detail}</div>
                </div>
                <StatusLabel status={svc.status} />
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* E. Recent Alerts & F. Recent Incidents */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <section className="lg:col-span-7 bg-[#101722] border border-[#202A38] rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-[#202A38] flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[#F4F7FB]">Recent Alerts</h2>
            <button
              type="button"
              onClick={() => navigate('/alerts')}
              className="text-xs text-[#2589FF] hover:underline"
            >
              View All Alerts
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#202A38] text-[11px] font-medium text-[#8995A7] bg-[#080C12]">
                  <th className="py-2.5 px-3">Severity</th>
                  <th className="py-2.5 px-3">Alert</th>
                  <th className="py-2.5 px-3">Asset</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3 text-right">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#202A38] text-xs">
                {alerts.slice(0, 5).map((alert) => (
                  <tr
                    key={alert.id}
                    onClick={() => navigate(`/alerts?selected=${alert.id}`)}
                    className="hover:bg-[#151D29] cursor-pointer transition-colors"
                  >
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <SeverityIndicator severity={alert.severity} />
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="font-medium text-[#F4F7FB] truncate max-w-[165px] xl:max-w-[185px]">
                        {alert.title}
                      </div>
                      <div className="text-[11px] font-mono text-[#8995A7]">
                        {alert.alertCode} · {alert.mitreTechnique}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[#8995A7]">
                      <div className="truncate max-w-[115px]" title={alert.affectedAsset}>
                        {alert.affectedAsset}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <StatusLabel status={alert.status} />
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono tabular-nums text-[#8995A7] whitespace-nowrap">
                      {formatTimeAgo(alert.timestamp)}
                    </td>
                  </tr>
                ))}
                {alerts.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-xs text-[#8995A7]">
                      No live alerts recorded yet. Connect Wazuh/Suricata or switch to Demo Data.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>

        <section className="lg:col-span-5 bg-[#101722] border border-[#202A38] rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-[#202A38] flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[#F4F7FB]">Recent Incidents</h2>
            <button
              type="button"
              onClick={() => navigate('/incidents')}
              className="text-xs text-[#2589FF] hover:underline"
            >
              Incident Queue
            </button>
          </div>
          <div className="divide-y divide-[#202A38]">
            {incidents.slice(0, 4).map((inc) => (
              <button
                key={inc.id}
                type="button"
                onClick={() => navigate(`/incidents/${inc.id}`)}
                className="w-full text-left px-5 py-3.5 hover:bg-[#151D29] transition-colors space-y-1.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs">
                    <span className="font-mono text-[#2589FF]">{inc.incidentCode}</span>
                    <span className="text-[#8995A7]" aria-hidden="true">·</span>
                    <SeverityIndicator severity={inc.severity} />
                  </div>
                  <StatusLabel status={inc.status} />
                </div>
                <div className="text-sm font-medium text-[#F4F7FB] truncate">{inc.title}</div>
                <div className="text-xs text-[#8995A7] flex items-center justify-between">
                  <span>Analyst: {inc.assignedAnalyst}</span>
                  <span className="font-mono tabular-nums">{formatTimeAgo(inc.updatedAt)}</span>
                </div>
              </button>
            ))}
            {incidents.length === 0 && (
              <div className="p-8 text-center text-xs text-[#8995A7]">
                No open live incidents. Create one from the Incidents queue.
              </div>
            )}
          </div>
        </section>
      </div>

      {/* G. Recent Security Events & H. Threat Intelligence Feed */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <section className="lg:col-span-7 bg-[#101722] border border-[#202A38] rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-[#202A38] flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[#F4F7FB]">Recent Security Events</h2>
            <button
              type="button"
              onClick={() => navigate('/real-time')}
              className="text-xs text-[#2589FF] hover:underline"
            >
              Real-Time Stream
            </button>
          </div>
          <div className="divide-y divide-[#202A38]">
            {events.slice(0, 5).map((ev) => (
              <div key={ev.id} className="px-5 py-3 flex items-start justify-between gap-3">
                <div className="min-w-0 space-y-1">
                  <div className="flex items-center gap-2 text-xs flex-wrap">
                    <SeverityIndicator severity={ev.severity} />
                    <span className="text-[#202A38]">/</span>
                    <span className="font-mono text-[#F4F7FB]">{ev.source}</span>
                    <span className="text-[#202A38]">/</span>
                    <span className="font-mono text-[#8995A7]">{ev.sourceIp} &rarr; {ev.destinationIp}</span>
                  </div>
                  <p className="text-xs text-[#8995A7] truncate">{ev.message}</p>
                </div>
                <span className="text-[11px] font-mono tabular-nums text-[#8995A7] shrink-0">
                  {formatTimeAgo(ev.timestamp)}
                </span>
              </div>
            ))}
            {events.length === 0 && (
              <div className="p-8 text-center text-xs text-[#8995A7]">
                Awaiting live security events on WebSocket channel.
              </div>
            )}
          </div>
        </section>

        <section className="lg:col-span-5 bg-[#101722] border border-[#202A38] rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-[#202A38] flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[#F4F7FB]">Threat Intelligence Feed</h2>
            <button
              type="button"
              onClick={() => navigate('/threat-intelligence')}
              className="text-xs text-[#2589FF] hover:underline"
            >
              IoC Lookup
            </button>
          </div>
          <div className="divide-y divide-[#202A38]">
            {threatIndicators.slice(0, 5).map((ioc) => (
              <div key={ioc.id} className="px-5 py-3 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs text-[#F4F7FB] truncate">{ioc.value}</span>
                  <span className="font-mono text-[11px] tabular-nums text-[#FFA940] shrink-0">
                    {ioc.confidence}% conf
                  </span>
                </div>
                <div className="text-xs text-[#8995A7] flex items-center justify-between gap-2">
                  <span className="truncate">{ioc.classification}</span>
                  <span className="font-mono text-[11px] text-[#2589FF] shrink-0">{ioc.mitreTechnique}</span>
                </div>
              </div>
            ))}
            {threatIndicators.length === 0 && (
              <div className="p-8 text-center text-xs text-[#8995A7]">
                No live threat indicators ingested. Configure Threat Intelligence provider in Integrations.
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
};
