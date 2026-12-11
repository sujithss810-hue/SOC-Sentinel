import React, { useState } from 'react';
import { LogOut, ShieldCheck, User } from 'lucide-react';
import { PageHeader } from '../components/SocPrimitives';
import { useAuth } from '../contexts/AuthContext';
import { useSocData } from '../contexts/SocDataContext';
import type { UserRole } from '../types/soc';
import { getRoleLabel, hasPermission, type SocPermission } from '../utils/socLogic';

const ALL_ROLES: UserRole[] = [
  'super_admin',
  'org_admin',
  'soc_manager',
  'security_analyst',
  'read_only_auditor',
];

const MATRIX_PERMS: { id: SocPermission; label: string }[] = [
  { id: 'triage:alerts', label: 'Triage Alerts' },
  { id: 'manage:incidents', label: 'Manage Incidents' },
  { id: 'manage:assets', label: 'Edit Assets' },
  { id: 'delete:assets', label: 'Delete Assets' },
  { id: 'approve:playbooks', label: 'Approve High-Impact SOAR' },
  { id: 'manage:integrations', label: 'Configure Integrations' },
];

export const SettingsPage: React.FC = () => {
  const { user, firebaseAuthenticated, updateProfile, switchDemoRole, logout } = useAuth();
  const { pushToast } = useSocData();

  const [displayName, setDisplayName] = useState(user?.displayName || '');
  const [department, setDepartment] = useState(user?.department || 'Security Operations');

  const handleSaveProfile = (e: React.FormEvent) => {
    e.preventDefault();
    updateProfile({ displayName, department });
    pushToast('Analyst profile updated.', 'success');
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Settings & Access Control"
        subtitle="Manage your analyst profile, active session security, tenant context, and enterprise RBAC permissions."
        actions={
          <button
            type="button"
            onClick={() => void logout()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md bg-[#151D29] text-[#FF405A] border border-[#FF405A]/40 hover:bg-[#FF405A]/10"
          >
            <LogOut className="w-3.5 h-3.5" />
            Sign Out Session
          </button>
        }
      />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Profile Form */}
        <section className="lg:col-span-6 bg-[#101722] border border-[#202A38] rounded-lg p-5 space-y-4 text-xs">
          <div className="flex items-center gap-2">
            <User className="w-4 h-4 text-[#2589FF]" />
            <h2 className="text-sm font-semibold text-[#F4F7FB]">Analyst Profile</h2>
          </div>

          <form onSubmit={handleSaveProfile} className="space-y-3.5">
            <div className="space-y-1">
              <label htmlFor="set-email" className="text-[#8995A7] block">Email Address</label>
              <input
                id="set-email"
                type="email"
                disabled
                value={user?.email || ''}
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#8995A7] font-mono"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="set-name" className="text-[#8995A7] block">Display Name</label>
              <input
                id="set-name"
                type="text"
                required
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
              />
            </div>

            <div className="space-y-1">
              <label htmlFor="set-dept" className="text-[#8995A7] block">Department</label>
              <input
                id="set-dept"
                type="text"
                value={department}
                onChange={(e) => setDepartment(e.target.value)}
                className="w-full px-3 py-2 rounded bg-[#080C12] border border-[#202A38] text-[#F4F7FB]"
              />
            </div>

            <button
              type="submit"
              className="px-4 py-2 rounded bg-[#2589FF] hover:bg-[#1B76E3] text-[#F4F7FB] font-medium"
            >
              Save Profile
            </button>
          </form>
        </section>

        {/* Session & Tenant Isolation Summary */}
        <section className="lg:col-span-6 bg-[#101722] border border-[#202A38] rounded-lg p-5 space-y-4 text-xs">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-[#20D69A]" />
            <h2 className="text-sm font-semibold text-[#F4F7FB]">Session & Tenant Isolation</h2>
          </div>

          <dl className="grid grid-cols-2 gap-3 p-3.5 rounded bg-[#080C12] border border-[#202A38]">
            <div>
              <dt className="text-[#8995A7]">Organization Tenant</dt>
              <dd className="text-[#F4F7FB] font-medium mt-0.5">{user?.orgName}</dd>
            </div>
            <div>
              <dt className="text-[#8995A7]">Tenant ID</dt>
              <dd className="font-mono text-[#2589FF] mt-0.5">{user?.orgId}</dd>
            </div>
            <div>
              <dt className="text-[#8995A7]">Assigned Role</dt>
              <dd className="text-[#20D69A] font-medium mt-0.5">
                {user ? getRoleLabel(user.role) : '—'}
              </dd>
            </div>
            <div>
              <dt className="text-[#8995A7]">Auth Provider</dt>
              <dd className="font-mono text-[#F4F7FB] mt-0.5">
                {firebaseAuthenticated ? 'Firebase SSO (Verified)' : user?.authProvider}
              </dd>
            </div>
          </dl>

          {user?.authProvider === 'demo' && (
            <div className="space-y-2 pt-2 border-t border-[#202A38]">
              <div className="text-[#F4F7FB] font-medium">Test Role-Based Access Control (Demo Mode)</div>
              <p className="text-[#8995A7]">
                Switch your active demonstration role to verify UI and server permission enforcement across modules.
              </p>
              <div className="flex flex-wrap gap-2">
                {ALL_ROLES.map((r) => (
                  <button
                    key={r}
                    type="button"
                    onClick={() => {
                      void switchDemoRole(r);
                      pushToast(`Switched demo session to ${getRoleLabel(r)}.`, 'info');
                    }}
                    className={`px-3 py-1.5 rounded border text-xs transition-colors ${
                      user.role === r
                        ? 'bg-[#2589FF]/15 text-[#2589FF] border-[#2589FF]/50'
                        : 'bg-[#080C12] text-[#8995A7] border-[#202A38] hover:text-[#F4F7FB]'
                    }`}
                  >
                    {getRoleLabel(r)}
                  </button>
                ))}
              </div>
            </div>
          )}
        </section>
      </div>

      {/* RBAC Matrix */}
      <section className="bg-[#101722] border border-[#202A38] rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[#202A38]">
          <h2 className="text-sm font-semibold text-[#F4F7FB]">Enterprise RBAC Permission Matrix</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#202A38] text-[11px] font-medium text-[#8995A7] bg-[#080C12]">
                <th className="py-2.5 px-4">Role</th>
                {MATRIX_PERMS.map((p) => (
                  <th key={p.id} className="py-2.5 px-4 text-center whitespace-nowrap">{p.label}</th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-[#202A38]">
              {ALL_ROLES.map((role) => (
                <tr key={role} className={user?.role === role ? 'bg-[#151D29]' : ''}>
                  <td className="py-3 px-4 font-medium text-[#F4F7FB] whitespace-nowrap">
                    {getRoleLabel(role)}
                  </td>
                  {MATRIX_PERMS.map((p) => {
                    const allowed = hasPermission(role, p.id);
                    return (
                      <td
                        key={p.id}
                        className={`py-3 px-4 text-center font-mono ${
                          allowed ? 'text-[#20D69A]' : 'text-[#8995A7]/50'
                        }`}
                      >
                        {allowed ? 'ALLOW' : 'DENY'}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
