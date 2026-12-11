import React, { useState } from 'react';
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Briefcase,
  ChevronLeft,
  ChevronRight,
  Cpu,
  FileSearch,
  Globe,
  HardDrive,
  LayoutDashboard,
  LogOut,
  Menu,
  Network,
  Plug,
  ScrollText,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Workflow,
  X,
} from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import { useSocData } from '../contexts/SocDataContext';
import { getRoleLabel } from '../utils/socLogic';

export interface NavItem {
  label: string;
  path: string;
  icon: React.ComponentType<{ className?: string }>;
  group: 'Monitor' | 'Respond' | 'Protect' | 'Govern';
}

export const SOC_NAV_ITEMS: NavItem[] = [
  { label: 'Overview', path: '/', icon: LayoutDashboard, group: 'Monitor' },
  { label: 'Real-Time Monitor', path: '/real-time', icon: Activity, group: 'Monitor' },
  { label: 'SIEM Search', path: '/siem-search', icon: FileSearch, group: 'Monitor' },
  { label: 'Alerts', path: '/alerts', icon: ShieldAlert, group: 'Respond' },
  { label: 'Incidents', path: '/incidents', icon: AlertTriangle, group: 'Respond' },
  { label: 'Case Management', path: '/cases', icon: Briefcase, group: 'Respond' },
  { label: 'Playbooks', path: '/playbooks', icon: Workflow, group: 'Respond' },
  { label: 'Endpoint Security', path: '/endpoints', icon: Cpu, group: 'Protect' },
  { label: 'Network Watch', path: '/network-watch', icon: Network, group: 'Protect' },
  { label: 'Threat Intelligence', path: '/threat-intelligence', icon: Globe, group: 'Protect' },
  { label: 'Vulnerability Management', path: '/vulnerabilities', icon: ShieldCheck, group: 'Protect' },
  { label: 'Asset Management', path: '/assets', icon: HardDrive, group: 'Protect' },
  { label: 'Reports', path: '/reports', icon: BarChart3, group: 'Govern' },
  { label: 'Integrations', path: '/integrations', icon: Plug, group: 'Govern' },
  { label: 'Audit Logs', path: '/audit-logs', icon: ScrollText, group: 'Govern' },
  { label: 'Settings', path: '/settings', icon: Settings, group: 'Govern' },
];

const GROUPS: NavItem['group'][] = ['Monitor', 'Respond', 'Protect', 'Govern'];

export const SocLayout: React.FC = () => {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const { user, logout } = useAuth();
  const { dataMode, setDataMode, toasts, dismissToast, alerts } = useSocData();
  const location = useLocation();
  const navigate = useNavigate();

  const currentNav =
    SOC_NAV_ITEMS.find((item) =>
      item.path === '/'
        ? location.pathname === '/'
        : location.pathname.startsWith(item.path),
    ) || SOC_NAV_ITEMS[0];

  const openCriticalCount = alerts.filter(
    (a) => a.severity === 'critical' && a.status !== 'closed' && a.status !== 'false_positive',
  ).length;

  const renderNavLinks = (onSelect?: () => void) => (
    <div className="flex-1 overflow-y-auto py-2.5 px-2.5 space-y-3">
      {GROUPS.map((group) => (
        <div key={group} className="space-y-0.5">
          {!collapsed && (
            <div className="px-2.5 pb-0.5 text-[11px] font-medium text-[#8995A7] tracking-wide">
              {group}
            </div>
          )}
          {SOC_NAV_ITEMS.filter((i) => i.group === group).map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.path}
                to={item.path}
                end={item.path === '/'}
                onClick={onSelect}
                title={collapsed ? item.label : undefined}
                className={({ isActive }) =>
                  `flex items-center gap-2.5 px-2.5 py-1.5 rounded-md text-[13px] font-medium transition-colors whitespace-nowrap ${
                    isActive
                      ? 'bg-[#151D29] text-[#F4F7FB] border border-[#2589FF]/40'
                      : 'text-[#8995A7] hover:text-[#F4F7FB] hover:bg-[#101722] border border-transparent'
                  }`
                }
              >
                <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                {!collapsed && <span className="truncate">{item.label}</span>}
                {!collapsed && item.path === '/alerts' && openCriticalCount > 0 && (
                  <span className="ml-auto text-[11px] font-mono tabular-nums text-[#FF405A]">
                    {openCriticalCount}
                  </span>
                )}
              </NavLink>
            );
          })}
        </div>
      ))}
    </div>
  );

  return (
    <div className="min-h-screen bg-[#050505] text-[#F4F7FB] flex">
      {/* Desktop Collapsible Sidebar */}
      <aside
        aria-label="Primary SOC navigation"
        className={`hidden lg:flex flex-col shrink-0 bg-[#090D14] border-r border-[#202A38] sticky top-0 h-screen transition-[width] duration-200 ${
          collapsed ? 'w-[68px]' : 'w-[248px]'
        }`}
      >
        <div className="h-14 px-3.5 flex items-center justify-between border-b border-[#202A38] shrink-0">
          <button
            type="button"
            onClick={() => navigate('/')}
            className="flex items-center gap-2.5 text-left min-w-0"
          >
            <div className="w-8 h-8 rounded-md bg-[#101722] border border-[#2589FF]/50 flex items-center justify-center shrink-0">
              <Shield className="w-4 h-4 text-[#2589FF]" aria-hidden="true" />
            </div>
            {!collapsed && (
              <span className="font-semibold text-sm tracking-tight text-[#F4F7FB] truncate">
                SOC Sentinel
              </span>
            )}
          </button>
          <button
            type="button"
            onClick={() => setCollapsed((c) => !c)}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="p-1.5 rounded text-[#8995A7] hover:text-[#F4F7FB] hover:bg-[#151D29] transition-colors"
          >
            {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
          </button>
        </div>

        {renderNavLinks()}

        {user && (
          <div className="p-3 border-t border-[#202A38] bg-[#080C12] shrink-0">
            <div className="flex items-center gap-2.5">
              <div className="w-8 h-8 rounded-md bg-[#151D29] border border-[#202A38] flex items-center justify-center text-xs font-semibold text-[#2589FF] shrink-0">
                {user.displayName.slice(0, 2).toUpperCase()}
              </div>
              {!collapsed && (
                <div className="min-w-0 flex-1">
                  <div className="text-xs font-medium text-[#F4F7FB] truncate">
                    {user.displayName}
                  </div>
                  <div className="text-[11px] text-[#8995A7] truncate">
                    {getRoleLabel(user.role)}
                  </div>
                </div>
              )}
              {!collapsed && (
                <button
                  type="button"
                  onClick={() => void logout()}
                  aria-label="Sign out"
                  title="Sign out"
                  className="p-1.5 rounded text-[#8995A7] hover:text-[#FF405A] hover:bg-[#151D29] transition-colors"
                >
                  <LogOut className="w-4 h-4" />
                </button>
              )}
            </div>
          </div>
        )}
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/75"
            onClick={() => setMobileOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative w-[272px] max-w-[85vw] bg-[#090D14] border-r border-[#202A38] flex flex-col h-full z-10">
            <div className="h-14 px-4 flex items-center justify-between border-b border-[#202A38]">
              <div className="flex items-center gap-2.5">
                <Shield className="w-4 h-4 text-[#2589FF]" />
                <span className="font-semibold text-sm text-[#F4F7FB]">SOC Sentinel</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileOpen(false)}
                aria-label="Close navigation menu"
                className="p-1.5 rounded text-[#8995A7] hover:text-[#F4F7FB]"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            {renderNavLinks(() => setMobileOpen(false))}
            {user && (
              <div className="p-3 border-t border-[#202A38] flex items-center justify-between">
                <div className="min-w-0">
                  <div className="text-xs font-medium text-[#F4F7FB] truncate">{user.displayName}</div>
                  <div className="text-[11px] text-[#8995A7] truncate">{getRoleLabel(user.role)}</div>
                </div>
                <button
                  type="button"
                  onClick={() => void logout()}
                  className="px-2.5 py-1.5 text-xs rounded bg-[#151D29] text-[#FF405A] border border-[#202A38]"
                >
                  Sign Out
                </button>
              </div>
            )}
          </aside>
        </div>
      )}

      {/* Main Column */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Clean Enterprise Top Header */}
        <header className="h-14 px-4 lg:px-6 bg-[#080C12] border-b border-[#202A38] sticky top-0 z-30 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 -ml-1 rounded text-[#8995A7] hover:text-[#F4F7FB] hover:bg-[#151D29]"
            >
              <Menu className="w-5 h-5" />
            </button>
            <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-[#8995A7] hidden sm:inline whitespace-nowrap">SOC Sentinel</span>
              <span className="text-[#202A38] hidden sm:inline" aria-hidden="true">/</span>
              <span className="font-medium text-[#F4F7FB] truncate">{currentNav.label}</span>
            </nav>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {/* Strict Demo vs Live Mode Switcher */}
            <div
              role="group"
              aria-label="Data source mode"
              className="flex items-center p-0.5 rounded-md bg-[#101722] border border-[#202A38]"
            >
              <button
                type="button"
                onClick={() => setDataMode('demo')}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  dataMode === 'demo'
                    ? 'bg-[#FFA940]/15 text-[#FFA940] border border-[#FFA940]/40'
                    : 'text-[#8995A7] hover:text-[#F4F7FB] border border-transparent'
                }`}
              >
                Demo Data
              </button>
              <button
                type="button"
                onClick={() => setDataMode('live')}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  dataMode === 'live'
                    ? 'bg-[#20D69A]/15 text-[#20D69A] border border-[#20D69A]/40'
                    : 'text-[#8995A7] hover:text-[#F4F7FB] border border-transparent'
                }`}
              >
                Live Integrations
              </button>
            </div>

            <button
              type="button"
              onClick={() => navigate('/settings')}
              className="hidden sm:inline-flex items-center gap-2 px-3 py-1.5 text-xs font-medium rounded-md bg-[#101722] border border-[#202A38] text-[#F4F7FB] hover:border-[#2589FF]/60 transition-colors whitespace-nowrap shrink-0"
            >
              {user?.displayName || 'Account'}
            </button>
          </div>
        </header>

        {/* Visible DEMO DATA isolation banner whenever demonstration mode is active */}
        {dataMode === 'demo' && (
          <div className="px-4 lg:px-6 py-2 bg-[#101722] border-b border-[#FFA940]/30 flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2 text-[#F4F7FB]">
              <span className="font-mono font-semibold text-[#FFA940] tracking-wide">DEMO DATA</span>
              <span className="text-[#8995A7]">
                Viewing isolated demonstration telemetry for {user?.orgName || 'Demo Tenant'}. Simulated events are never mixed with live production feeds.
              </span>
            </div>
            <button
              type="button"
              onClick={() => navigate('/integrations')}
              className="text-[#2589FF] hover:underline font-medium whitespace-nowrap"
            >
              Configure Live Integrations
            </button>
          </div>
        )}

        <main className="flex-1 p-4 lg:p-6 max-w-[1600px] w-full mx-auto">
          <Outlet />
        </main>
      </div>

      {/* Toast Notification Stack */}
      {toasts.length > 0 && (
        <div
          aria-live="polite"
          className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-sm w-full pointer-events-none"
        >
          {toasts.map((toast) => (
            <div
              key={toast.id}
              className="pointer-events-auto bg-[#101722] border border-[#202A38] rounded-md px-4 py-3 shadow-xl flex items-start justify-between gap-3"
            >
              <span
                className={`text-xs leading-relaxed ${
                  toast.tone === 'error'
                    ? 'text-[#FF405A]'
                    : toast.tone === 'warning'
                      ? 'text-[#FFA940]'
                      : toast.tone === 'success'
                        ? 'text-[#20D69A]'
                        : 'text-[#F4F7FB]'
                }`}
              >
                {toast.title}
              </span>
              <button
                type="button"
                onClick={() => dismissToast(toast.id)}
                aria-label="Dismiss notification"
                className="text-[#8995A7] hover:text-[#F4F7FB] shrink-0"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
