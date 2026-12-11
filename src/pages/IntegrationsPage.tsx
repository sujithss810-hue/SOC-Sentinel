import React, { useState } from 'react';
import { KeyRound, RefreshCw, ShieldCheck } from 'lucide-react';
import { formatTimeAgo, PageHeader, StatusLabel } from '../components/SocPrimitives';
import { useAuth } from '../contexts/AuthContext';
import { useSocData } from '../contexts/SocDataContext';
import type { IntegrationProvider } from '../types/soc';
import { hasPermission } from '../utils/socLogic';

export const IntegrationsPage: React.FC = () => {
  const { user } = useAuth();
  const { integrations, testIntegration, saveIntegrationEndpoint, pushToast } = useSocData();
  const canConfigure = user ? hasPermission(user.role, 'manage:integrations') : false;

  const [endpoints, setEndpoints] = useState<Record<string, string>>({});
  const [testingProvider, setTestingProvider] = useState<IntegrationProvider | null>(null);

  const handleTest = async (provider: IntegrationProvider) => {
    setTestingProvider(provider);
    try {
      const result = await testIntegration(provider, endpoints[provider]);
      pushToast(
        result.status === 'connected'
          ? `${result.name} verified (${result.latencyMs ?? 0}ms).`
          : `${result.name}: ${result.lastError || 'Not Configured'}`,
        result.status === 'connected' ? 'success' : 'warning',
      );
    } finally {
      setTestingProvider(null);
    }
  };

  const handleSaveEndpoint = async (provider: IntegrationProvider) => {
    try {
      await saveIntegrationEndpoint(provider, endpoints[provider] || '');
    } catch (err) {
      pushToast(err instanceof Error ? err.message : 'Failed to save endpoint.', 'error');
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Security Integrations"
        subtitle="Connect Wazuh, Suricata, OpenSearch, MITRE ATT&CK, Threat Intelligence APIs, and SMTP alerting using server-side secrets."
      />

      <div className="bg-[#101722] border border-[#202A38] rounded-lg p-4 flex items-start gap-3 text-xs">
        <KeyRound className="w-4 h-4 text-[#2589FF] shrink-0 mt-0.5" />
        <p className="text-[#8995A7] leading-relaxed">
          <strong className="text-[#F4F7FB]">Zero Frontend Secrets:</strong> API keys, passwords, and SMTP credentials are read strictly from server environment variables (<span className="font-mono text-[#F4F7FB]">.env.example</span> / Secrets panel). Connectors honestly report <span className="text-[#FFA940] font-mono">Not Configured</span> until real credentials and a live connection test succeed.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {integrations.map((item) => {
          const endpointVal =
            endpoints[item.provider] !== undefined ? endpoints[item.provider] : item.endpoint;
          const isTesting = testingProvider === item.provider;

          return (
            <section
              key={item.provider}
              className="bg-[#101722] border border-[#202A38] rounded-lg p-5 space-y-4 flex flex-col justify-between"
            >
              <div className="space-y-3">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <div className="text-[11px] font-mono text-[#8995A7]">{item.category}</div>
                    <h2 className="text-sm font-semibold text-[#F4F7FB] mt-0.5">{item.name}</h2>
                  </div>
                  <StatusLabel status={item.status} />
                </div>

                <p className="text-xs text-[#8995A7] leading-relaxed">{item.description}</p>

                {item.provider !== 'mitre' && (
                  <div className="space-y-1.5 text-xs">
                    <label htmlFor={`ep-${item.provider}`} className="text-[#8995A7] block">
                      API Endpoint / Host
                    </label>
                    <div className="flex gap-2">
                      <input
                        id={`ep-${item.provider}`}
                        type="text"
                        disabled={!canConfigure}
                        value={endpointVal}
                        onChange={(e) =>
                          setEndpoints((prev) => ({ ...prev, [item.provider]: e.target.value }))
                        }
                        placeholder="https://connector.example.com"
                        className="flex-1 px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] font-mono text-xs disabled:opacity-50"
                      />
                      {canConfigure && (
                        <button
                          type="button"
                          onClick={() => void handleSaveEndpoint(item.provider)}
                          className="px-3 py-2 rounded bg-[#151D29] text-[#F4F7FB] border border-[#202A38] hover:border-[#2589FF]/60 whitespace-nowrap"
                        >
                          Save URL
                        </button>
                      )}
                    </div>
                  </div>
                )}

                {item.envVarsRequired.length > 0 && (
                  <div className="p-3 rounded bg-[#080C12] border border-[#202A38] space-y-1.5 text-xs">
                    <div className="text-[11px] text-[#8995A7]">Required Server Environment Secrets</div>
                    <div className="flex flex-wrap gap-x-3 gap-y-1 font-mono text-[11px]">
                      {item.envVarsRequired.map((envName) => {
                        const configured = item.configuredEnvVars.includes(envName);
                        return (
                          <span
                            key={envName}
                            className={configured ? 'text-[#20D69A]' : 'text-[#8995A7]'}
                          >
                            {configured ? '✓' : '○'} {envName}
                          </span>
                        );
                      })}
                    </div>
                  </div>
                )}

                {item.lastError && (
                  <div className="p-2.5 rounded bg-[#FF405A]/10 border border-[#FF405A]/30 text-xs text-[#FF405A]">
                    {item.lastError}
                  </div>
                )}

                {item.errorLogs.length > 0 && (
                  <details className="text-xs">
                    <summary className="cursor-pointer text-[#8995A7] hover:text-[#F4F7FB]">
                      Connection Error Logs ({item.errorLogs.length})
                    </summary>
                    <div className="mt-2 p-2.5 rounded bg-[#080C12] border border-[#202A38] space-y-1 font-mono text-[11px] text-[#8995A7] max-h-28 overflow-y-auto">
                      {item.errorLogs.map((log, idx) => (
                        <div key={idx}>
                          <span className="text-[#FF405A]">[{formatTimeAgo(log.timestamp)}]</span> {log.message}
                        </div>
                      ))}
                    </div>
                  </details>
                )}
              </div>

              <div className="pt-3 border-t border-[#202A38] flex items-center justify-between gap-2 text-xs">
                <span className="text-[#8995A7]">
                  {item.lastSyncAt
                    ? `Last sync ${formatTimeAgo(item.lastSyncAt)}`
                    : 'Never synchronized'}
                </span>
                <button
                  type="button"
                  disabled={isTesting}
                  onClick={() => void handleTest(item.provider)}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded bg-[#151D29] hover:bg-[#1C2738] text-[#F4F7FB] border border-[#2589FF]/50 disabled:opacity-50"
                >
                  {isTesting ? (
                    <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <ShieldCheck className="w-3.5 h-3.5 text-[#2589FF]" />
                  )}
                  {isTesting ? 'Testing...' : 'Test Connection'}
                </button>
              </div>
            </section>
          );
        })}
      </div>
    </div>
  );
};
