/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { ErrorBoundary } from './components/ErrorBoundary';
import { AuthProvider, useAuth } from './contexts/AuthContext';
import { SocDataProvider } from './contexts/SocDataContext';
import { SocLayout } from './layouts/SocLayout';
import { AlertsPage } from './pages/AlertsPage';
import { AssetsPage } from './pages/AssetsPage';
import { AuditLogsPage } from './pages/AuditLogsPage';
import { AuthPage } from './pages/AuthPage';
import { CasesPage } from './pages/CasesPage';
import { EndpointsPage } from './pages/EndpointsPage';
import { IncidentsPage } from './pages/IncidentsPage';
import { IntegrationsPage } from './pages/IntegrationsPage';
import { NetworkWatchPage } from './pages/NetworkWatchPage';
import { OverviewPage } from './pages/OverviewPage';
import { PlaybooksPage } from './pages/PlaybooksPage';
import { RealTimeMonitorPage } from './pages/RealTimeMonitorPage';
import { ReportsPage } from './pages/ReportsPage';
import { SettingsPage } from './pages/SettingsPage';
import { SiemSearchPage } from './pages/SiemSearchPage';
import { ThreatIntelPage } from './pages/ThreatIntelPage';
import { VulnerabilitiesPage } from './pages/VulnerabilitiesPage';

const ProtectedWorkspace: React.FC = () => {
  const { user, authReady } = useAuth();

  if (!authReady) {
    return (
      <div className="min-h-screen bg-[#050505] text-[#F4F7FB] flex items-center justify-center">
        <div className="text-sm text-[#8995A7] font-mono">Initializing SOC Sentinel session...</div>
      </div>
    );
  }

  if (!user) {
    return <AuthPage />;
  }

  return (
    <SocDataProvider>
      <Routes>
        <Route element={<SocLayout />}>
          <Route path="/" element={<OverviewPage />} />
          <Route path="/real-time" element={<RealTimeMonitorPage />} />
          <Route path="/siem-search" element={<SiemSearchPage />} />
          <Route path="/alerts" element={<AlertsPage />} />
          <Route path="/incidents" element={<IncidentsPage />} />
          <Route path="/incidents/:incidentId" element={<IncidentsPage />} />
          <Route path="/endpoints" element={<EndpointsPage />} />
          <Route path="/network-watch" element={<NetworkWatchPage />} />
          <Route path="/threat-intelligence" element={<ThreatIntelPage />} />
          <Route path="/vulnerabilities" element={<VulnerabilitiesPage />} />
          <Route path="/assets" element={<AssetsPage />} />
          <Route path="/cases" element={<CasesPage />} />
          <Route path="/reports" element={<ReportsPage />} />
          <Route path="/playbooks" element={<PlaybooksPage />} />
          <Route path="/integrations" element={<IntegrationsPage />} />
          <Route path="/audit-logs" element={<AuditLogsPage />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </SocDataProvider>
  );
};

export default function App() {
  return (
    <ErrorBoundary>
      <AuthProvider>
        <BrowserRouter>
          <ProtectedWorkspace />
        </BrowserRouter>
      </AuthProvider>
    </ErrorBoundary>
  );
}
