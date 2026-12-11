import React, { useState } from 'react';
import { Check, Play, Plus, ShieldAlert, X } from 'lucide-react';
import {
  formatTimeAgo,
  ModalDialog,
  PageHeader,
  StatusLabel,
} from '../components/SocPrimitives';
import { useAuth } from '../contexts/AuthContext';
import { useSocData } from '../contexts/SocDataContext';
import type { PlaybookActionStep, PlaybookItem } from '../types/soc';
import { hasPermission, requiresAnalystApproval } from '../utils/socLogic';

export const PlaybooksPage: React.FC = () => {
  const { user } = useAuth();
  const {
    playbooks,
    playbookRuns,
    togglePlaybookEnabled,
    createPlaybook,
    triggerPlaybookRun,
    decidePlaybookRun,
  } = useSocData();

  const canManage = user ? hasPermission(user.role, 'manage:playbooks') : false;
  const canApprove = user ? hasPermission(user.role, 'approve:playbooks') : false;
  const canTrigger = user ? hasPermission(user.role, 'triage:alerts') : false;

  const [createOpen, setCreateOpen] = useState(false);
  const [runTargetModal, setRunTargetModal] = useState<PlaybookItem | null>(null);
  const [runTargetText, setRunTargetText] = useState('');

  const [newPb, setNewPb] = useState({
    name: '',
    description: '',
    triggerType: 'suspicious_login' as PlaybookItem['triggerType'],
    triggerCondition: 'severity == high AND category == "Authentication"',
    includeHighImpact: false,
  });

  const handleCreatePlaybook = (e: React.FormEvent) => {
    e.preventDefault();
    if (newPb.name.trim().length < 3) return;
    const actions: PlaybookActionStep[] = [
      {
        id: `s-${Date.now()}-1`,
        type: 'send_email_notification',
        label: 'Send Security Email Notification',
        highImpact: false,
        configSummary: 'Notify on-call SOC analysts',
      },
      {
        id: `s-${Date.now()}-2`,
        type: 'create_incident',
        label: 'Create Incident Dossier',
        highImpact: false,
        configSummary: 'Open tracked incident record',
      },
    ];
    if (newPb.includeHighImpact) {
      actions.push({
        id: `s-${Date.now()}-3`,
        type: 'propose_account_disable',
        label: 'Propose Account Containment (Approval Required)',
        highImpact: true,
        configSummary: 'Pauses for explicit SOC Manager / Admin approval',
      });
    }
    createPlaybook({
      name: newPb.name.trim(),
      description: newPb.description.trim() || 'Custom SOC automation workflow.',
      triggerType: newPb.triggerType,
      triggerCondition: newPb.triggerCondition.trim(),
      enabled: true,
      requiresApproval: requiresAnalystApproval(actions),
      actions,
    });
    setCreateOpen(false);
    setNewPb({
      name: '',
      description: '',
      triggerType: 'suspicious_login',
      triggerCondition: 'severity == high AND category == "Authentication"',
      includeHighImpact: false,
    });
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Security Playbooks & SOAR"
        subtitle="Configure response automation workflows with mandatory analyst approval gates for all high-impact containment actions."
        actions={
          canManage && (
            <button
              type="button"
              onClick={() => setCreateOpen(true)}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-md bg-[#2589FF] hover:bg-[#1B76E3] text-[#F4F7FB]"
            >
              <Plus className="w-3.5 h-3.5" />
              Create Playbook
            </button>
          )
        }
      />

      {/* Safety Policy Banner */}
      <div className="bg-[#101722] border border-[#202A38] rounded-lg p-4 flex items-start gap-3 text-xs">
        <ShieldAlert className="w-4 h-4 text-[#FFA940] shrink-0 mt-0.5" />
        <p className="text-[#8995A7] leading-relaxed">
          <strong className="text-[#F4F7FB]">Human-in-the-Loop Safeguard:</strong> High-impact response steps (disabling accounts, blocking external IPs, or isolating production hosts) strictly pause in <span className="text-[#FFA940] font-mono">pending_approval</span> and require explicit authorization from a SOC Manager or Administrator plus a verified external integration.
        </p>
      </div>

      {/* Playbook Cards */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {playbooks.map((pb) => (
          <div key={pb.id} className="bg-[#101722] border border-[#202A38] rounded-lg p-5 flex flex-col justify-between gap-4">
            <div className="space-y-2.5">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <h2 className="text-sm font-semibold text-[#F4F7FB]">{pb.name}</h2>
                  <p className="text-xs text-[#8995A7] mt-1">{pb.description}</p>
                </div>
                <button
                  type="button"
                  disabled={!canManage}
                  onClick={() => togglePlaybookEnabled(pb.id)}
                  className={`px-2.5 py-1 text-[11px] font-medium rounded border whitespace-nowrap disabled:opacity-50 ${
                    pb.enabled
                      ? 'bg-[#20D69A]/15 text-[#20D69A] border-[#20D69A]/40'
                      : 'bg-[#151D29] text-[#8995A7] border-[#202A38]'
                  }`}
                >
                  {pb.enabled ? 'Enabled' : 'Disabled'}
                </button>
              </div>

              <div className="p-2.5 rounded bg-[#080C12] border border-[#202A38] text-[11px] font-mono text-[#8995A7]">
                Trigger: <span className="text-[#2589FF]">{pb.triggerCondition}</span>
              </div>

              <div className="space-y-1.5">
                {pb.actions.map((step, i) => (
                  <div
                    key={step.id}
                    className="flex items-center justify-between gap-2 text-xs py-1.5 border-b border-[#202A38] last:border-b-0"
                  >
                    <span className="text-[#F4F7FB]">
                      <span className="font-mono text-[#8995A7] mr-2">0{i + 1}.</span>
                      {step.label}
                    </span>
                    {step.highImpact && (
                      <span className="text-[11px] font-mono text-[#FFA940] shrink-0">
                        Approval Gate
                      </span>
                    )}
                  </div>
                ))}
              </div>
            </div>

            <div className="flex items-center justify-between pt-2 border-t border-[#202A38] text-xs">
              <span className="text-[#8995A7]">
                {pb.lastRunAt ? `Last run ${formatTimeAgo(pb.lastRunAt)}` : 'Never executed'}
              </span>
              {canTrigger && (
                <button
                  type="button"
                  disabled={!pb.enabled}
                  onClick={() => {
                    setRunTargetModal(pb);
                    setRunTargetText('');
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#151D29] hover:bg-[#1C2738] text-[#F4F7FB] border border-[#2589FF]/50 disabled:opacity-40"
                >
                  <Play className="w-3 h-3 text-[#2589FF]" />
                  Run Playbook
                </button>
              )}
            </div>
          </div>
        ))}
      </section>

      {/* Execution History & Approval Queue */}
      <section className="bg-[#101722] border border-[#202A38] rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#202A38]">
          <h2 className="text-sm font-semibold text-[#F4F7FB]">
            Execution History, Approvals & Failure Logs ({playbookRuns.length})
          </h2>
        </div>
        <div className="divide-y divide-[#202A38]">
          {playbookRuns.map((run) => (
            <div key={run.id} className="p-5 space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-semibold text-[#F4F7FB]">{run.playbookName}</span>
                  <span className="text-[#8995A7] ml-2">· Triggered by {run.triggeredBy}</span>
                </div>
                <div className="flex items-center gap-3">
                  <StatusLabel status={run.status} />
                  <span className="font-mono text-[#8995A7]">{formatTimeAgo(run.startedAt)}</span>
                </div>
              </div>

              <div className="text-[#8995A7]">Target: <span className="font-mono text-[#F4F7FB]">{run.targetSummary}</span></div>

              <div className="bg-[#080C12] border border-[#202A38] rounded p-3 font-mono text-[11px] space-y-1 text-[#8995A7]">
                {run.logs.map((line, i) => (
                  <div key={i} className={line.includes('[Error]') ? 'text-[#FF405A]' : line.includes('PAUSED') ? 'text-[#FFA940]' : ''}>
                    {line}
                  </div>
                ))}
              </div>

              {run.errorMessage && (
                <div className="text-[#FF405A] text-xs">Failure Log: {run.errorMessage}</div>
              )}

              {run.status === 'pending_approval' && (
                <div className="flex items-center justify-between gap-3 pt-2">
                  <span className="text-[#FFA940]">
                    Awaiting explicit SOC Manager / Admin authorization.
                  </span>
                  {canApprove ? (
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => decidePlaybookRun(run.id, 'rejected')}
                        className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-[#151D29] text-[#FF405A] border border-[#FF405A]/40 hover:bg-[#FF405A]/10"
                      >
                        <X className="w-3.5 h-3.5" />
                        Reject
                      </button>
                      <button
                        type="button"
                        onClick={() => decidePlaybookRun(run.id, 'approved')}
                        className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-[#20D69A] text-[#050505] font-semibold hover:bg-[#19BD87]"
                      >
                        <Check className="w-3.5 h-3.5" />
                        Approve Action
                      </button>
                    </div>
                  ) : (
                    <span className="text-[#8995A7]">Your role cannot approve high-impact SOAR actions.</span>
                  )}
                </div>
              )}
            </div>
          ))}
        </div>
      </section>

      {/* Run Playbook Modal */}
      <ModalDialog
        open={Boolean(runTargetModal)}
        title={runTargetModal ? `Execute Playbook: ${runTargetModal.name}` : 'Execute Playbook'}
        onClose={() => setRunTargetModal(null)}
        maxWidthClass="max-w-md"
      >
        {runTargetModal && (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              triggerPlaybookRun(runTargetModal.id, runTargetText);
              setRunTargetModal(null);
            }}
            className="space-y-4 text-xs"
          >
            <p className="text-[#8995A7]">
              Specify the target alert, IP, or host context for this playbook execution.
              {runTargetModal.requiresApproval
                ? ' Because this playbook includes a high-impact action, it will pause for explicit analyst approval.'
                : ''}
            </p>
            <div className="space-y-1">
              <label htmlFor="pb-run-target" className="text-[#8995A7] block">Target Context</label>
              <input
                id="pb-run-target"
                type="text"
                required
                value={runTargetText}
                onChange={(e) => setRunTargetText(e.target.value)}
                placeholder="e.g. ALT-2026-4109 / IP 185.220.101.42"
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] font-mono"
              />
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setRunTargetModal(null)}
                className="px-3.5 py-2 rounded bg-[#151D29] text-[#F4F7FB] border border-[#202A38]"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-4 py-2 rounded bg-[#2589FF] hover:bg-[#1B76E3] text-[#F4F7FB] font-medium"
              >
                Execute Playbook
              </button>
            </div>
          </form>
        )}
      </ModalDialog>

      {/* Create Playbook Modal */}
      <ModalDialog open={createOpen} title="Create SOAR Playbook" onClose={() => setCreateOpen(false)}>
        <form onSubmit={handleCreatePlaybook} className="space-y-3.5 text-xs">
          <div className="space-y-1">
            <label htmlFor="pb-name" className="text-[#8995A7] block">Playbook Name</label>
            <input
              id="pb-name"
              type="text"
              required
              minLength={3}
              value={newPb.name}
              onChange={(e) => setNewPb({ ...newPb, name: e.target.value })}
              placeholder="e.g. Impossible Travel Alert Triage"
              className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
            />
          </div>
          <div className="space-y-1">
            <label htmlFor="pb-trigger" className="text-[#8995A7] block">Trigger Event</label>
            <select
              id="pb-trigger"
              value={newPb.triggerType}
              onChange={(e) => setNewPb({ ...newPb, triggerType: e.target.value as PlaybookItem['triggerType'] })}
              className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
            >
              <option value="suspicious_login">Suspicious Login</option>
              <option value="brute_force_alert">Brute-Force Alert</option>
              <option value="malware_detection">Malware Detection</option>
              <option value="critical_vulnerability">Critical Vulnerability</option>
              <option value="manual">Manual Trigger</option>
            </select>
          </div>
          <div className="space-y-1">
            <label htmlFor="pb-cond" className="text-[#8995A7] block">Condition Expression</label>
            <input
              id="pb-cond"
              type="text"
              required
              value={newPb.triggerCondition}
              onChange={(e) => setNewPb({ ...newPb, triggerCondition: e.target.value })}
              className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB] font-mono"
            />
          </div>
          <div className="space-y-1">
            <label htmlFor="pb-desc" className="text-[#8995A7] block">Description</label>
            <textarea
              id="pb-desc"
              rows={2}
              value={newPb.description}
              onChange={(e) => setNewPb({ ...newPb, description: e.target.value })}
              className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
            />
          </div>
          <label className="flex items-center gap-2 text-[#F4F7FB] cursor-pointer">
            <input
              type="checkbox"
              checked={newPb.includeHighImpact}
              onChange={(e) => setNewPb({ ...newPb, includeHighImpact: e.target.checked })}
            />
            <span>Include high-impact containment step (enforces mandatory analyst approval gate)</span>
          </label>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setCreateOpen(false)}
              className="px-3.5 py-2 rounded bg-[#151D29] text-[#F4F7FB] border border-[#202A38]"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-2 rounded bg-[#2589FF] hover:bg-[#1B76E3] text-[#F4F7FB] font-medium"
            >
              Save Playbook
            </button>
          </div>
        </form>
      </ModalDialog>
    </div>
  );
};
