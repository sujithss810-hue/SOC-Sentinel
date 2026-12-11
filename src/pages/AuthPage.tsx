import React, { useState } from 'react';
import { ArrowRight, KeyRound, Lock, Mail, Shield, UserCheck } from 'lucide-react';
import { useAuth } from '../contexts/AuthContext';
import type { UserRole } from '../types/soc';
import { getRoleLabel } from '../utils/socLogic';

type AuthView = 'login' | 'register' | 'forgot' | 'reset';

export const AuthPage: React.FC = () => {
  const { signInWithGoogle, signInWithPassword, registerAccount, enterDemoWorkspace } = useAuth();
  const [view, setView] = useState<AuthView>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [department, setDepartment] = useState('Security Operations');
  const [resetCode, setResetCode] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [demoRole, setDemoRole] = useState<UserRole>('soc_manager');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      await signInWithPassword(email, password);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      await registerAccount({ email, password, displayName, department });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Registration failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleForgot = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const resp = await fetch('/api/auth/forgot-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }),
      });
      const data = (await resp.json()) as {
        message?: string;
        error?: string;
        previewResetCode?: string;
      };
      if (!resp.ok) throw new Error(data.error || 'Could not process request.');
      setNotice(
        data.previewResetCode
          ? `${data.message} Local reset verification code (SMTP not configured): ${data.previewResetCode}`
          : data.message || 'Reset instructions issued.',
      );
      if (data.previewResetCode) {
        setResetCode(data.previewResetCode);
      }
      setView('reset');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Request failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleReset = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const resp = await fetch('/api/auth/reset-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, resetCode, newPassword }),
      });
      const data = (await resp.json()) as { message?: string; error?: string };
      if (!resp.ok) throw new Error(data.error || 'Password reset failed.');
      setNotice(data.message || 'Password updated.');
      setView('login');
      setPassword('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Reset failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleGoogle = async () => {
    setError(null);
    setBusy(true);
    try {
      await signInWithGoogle();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Google Sign-In popup was dismissed or blocked.',
      );
    } finally {
      setBusy(false);
    }
  };

  const handleDemo = async () => {
    setError(null);
    setBusy(true);
    try {
      await enterDemoWorkspace(demoRole);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not enter demonstration mode.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#050505] text-[#F4F7FB] grid grid-cols-1 lg:grid-cols-12">
      {/* Left Enterprise Identity Column */}
      <div className="lg:col-span-6 bg-[#080C12] border-b lg:border-b-0 lg:border-r border-[#202A38] p-8 lg:p-14 flex flex-col justify-between gap-10">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-lg bg-[#101722] border border-[#2589FF]/50 flex items-center justify-center">
            <Shield className="w-5 h-5 text-[#2589FF]" />
          </div>
          <div>
            <div className="text-base font-semibold tracking-tight text-[#F4F7FB]">SOC Sentinel</div>
            <div className="text-xs text-[#8995A7]">Real-Time Security Operations Center</div>
          </div>
        </div>

        <div className="space-y-6 max-w-lg">
          <h1 className="text-3xl sm:text-4xl font-semibold text-[#F4F7FB] leading-tight [text-wrap:balance]">
            Enterprise threat detection, SIEM hunting, and incident response.
          </h1>
          <p className="text-sm text-[#8995A7] leading-relaxed">
            Unified telemetry across Wazuh endpoints, Suricata network intrusion sensors, OpenSearch log indices, and analyst-approved SOAR workflows — isolated by tenant and protected by role-based access control.
          </p>

          <div className="grid grid-cols-2 gap-4 pt-4 border-t border-[#202A38]">
            <div>
              <div className="text-xs text-[#8995A7]">Access Control</div>
              <div className="text-sm font-medium text-[#F4F7FB] mt-1">5-Tier Enterprise RBAC</div>
            </div>
            <div>
              <div className="text-xs text-[#8995A7]">Telemetry Stream</div>
              <div className="text-sm font-medium text-[#F4F7FB] mt-1">WebSocket Real-Time Broker</div>
            </div>
            <div>
              <div className="text-xs text-[#8995A7]">Persistence Layer</div>
              <div className="text-sm font-medium text-[#F4F7FB] mt-1">Cloud Firestore + Strict Rules</div>
            </div>
            <div>
              <div className="text-xs text-[#8995A7]">Automation Safeguard</div>
              <div className="text-sm font-medium text-[#F4F7FB] mt-1">Human-Approved SOAR</div>
            </div>
          </div>
        </div>

        <div className="text-xs text-[#8995A7]">
          SOC Sentinel Enterprise Platform · Tenant-isolated security operations
        </div>
      </div>

      {/* Right Authentication Column */}
      <div className="lg:col-span-6 p-6 sm:p-10 lg:p-14 flex items-center justify-center">
        <div className="w-full max-w-md space-y-6">
          {/* View Tabs */}
          <div className="flex items-center gap-1 p-1 rounded-md bg-[#101722] border border-[#202A38]">
            {(
              [
                { id: 'login', label: 'Sign In' },
                { id: 'register', label: 'Register' },
                { id: 'forgot', label: 'Forgot Password' },
                { id: 'reset', label: 'Reset' },
              ] as { id: AuthView; label: string }[]
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => {
                  setView(tab.id);
                  setError(null);
                }}
                className={`flex-1 px-2.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                  view === tab.id
                    ? 'bg-[#151D29] text-[#F4F7FB] border border-[#2589FF]/50'
                    : 'text-[#8995A7] hover:text-[#F4F7FB] border border-transparent'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="bg-[#101722] border border-[#202A38] rounded-lg p-6 space-y-5">
            <div>
              <h2 className="text-lg font-semibold text-[#F4F7FB]">
                {view === 'login'
                  ? 'Analyst Sign In'
                  : view === 'register'
                    ? 'Register Analyst Account'
                    : view === 'forgot'
                      ? 'Request Password Reset'
                      : 'Set New Password'}
              </h2>
              <p className="text-xs text-[#8995A7] mt-1">
                {view === 'login'
                  ? 'Authenticate with Google SSO (Firebase Auth) or your organization credentials.'
                  : view === 'register'
                    ? 'New accounts are provisioned with Security Analyst role under tenant isolation.'
                    : view === 'forgot'
                      ? 'Enter your account email to generate a password recovery code.'
                      : 'Enter the verification code and choose a strong password (8+ characters).'}
              </p>
            </div>

            {error && (
              <div
                role="alert"
                className="p-3 rounded-md bg-[#FF405A]/10 border border-[#FF405A]/40 text-xs text-[#FF405A]"
              >
                {error}
              </div>
            )}

            {notice && (
              <div
                role="status"
                className="p-3 rounded-md bg-[#20D69A]/10 border border-[#20D69A]/40 text-xs text-[#20D69A]"
              >
                {notice}
              </div>
            )}

            {view === 'login' && (
              <>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleGoogle()}
                  className="w-full py-2.5 px-4 rounded-md bg-[#151D29] hover:bg-[#1C2738] border border-[#202A38] text-sm font-medium text-[#F4F7FB] flex items-center justify-center gap-2 transition-colors disabled:opacity-50"
                >
                  <UserCheck className="w-4 h-4 text-[#2589FF]" />
                  Continue with Google (Firebase Auth)
                </button>

                <div className="flex items-center gap-3 text-xs text-[#8995A7]">
                  <span className="h-px flex-1 bg-[#202A38]" />
                  <span>or email credentials</span>
                  <span className="h-px flex-1 bg-[#202A38]" />
                </div>

                <form onSubmit={(e) => void handleLogin(e)} className="space-y-4">
                  <div className="space-y-1.5">
                    <label htmlFor="login-email" className="block text-xs font-medium text-[#8995A7]">
                      Work Email
                    </label>
                    <div className="relative">
                      <Mail className="w-4 h-4 text-[#8995A7] absolute left-3 top-2.5" />
                      <input
                        id="login-email"
                        type="email"
                        required
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder="analyst@company.com"
                        className="w-full pl-9 pr-3 py-2 text-sm rounded-md bg-[#080C12] border border-[#202A38] text-[#F4F7FB] focus:border-[#2589FF] focus:outline-none"
                      />
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <label htmlFor="login-password" className="block text-xs font-medium text-[#8995A7]">
                      Password
                    </label>
                    <div className="relative">
                      <Lock className="w-4 h-4 text-[#8995A7] absolute left-3 top-2.5" />
                      <input
                        id="login-password"
                        type="password"
                        required
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        placeholder="Enter password"
                        className="w-full pl-9 pr-3 py-2 text-sm rounded-md bg-[#080C12] border border-[#202A38] text-[#F4F7FB] focus:border-[#2589FF] focus:outline-none"
                      />
                    </div>
                  </div>

                  <button
                    type="submit"
                    disabled={busy}
                    className="w-full py-2.5 px-4 rounded-md bg-[#2589FF] hover:bg-[#1B76E3] text-sm font-medium text-[#F4F7FB] transition-colors disabled:opacity-50"
                  >
                    {busy ? 'Authenticating...' : 'Sign In'}
                  </button>
                </form>
              </>
            )}

            {view === 'register' && (
              <form onSubmit={(e) => void handleRegister(e)} className="space-y-3.5">
                <div className="space-y-1">
                  <label htmlFor="reg-name" className="block text-xs font-medium text-[#8995A7]">
                    Full Name
                  </label>
                  <input
                    id="reg-name"
                    type="text"
                    required
                    minLength={2}
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder="Elena Vance"
                    className="w-full px-3 py-2 text-sm rounded-md bg-[#080C12] border border-[#202A38] text-[#F4F7FB] focus:border-[#2589FF] focus:outline-none"
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="reg-email" className="block text-xs font-medium text-[#8995A7]">
                    Work Email
                  </label>
                  <input
                    id="reg-email"
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="elena.vance@company.com"
                    className="w-full px-3 py-2 text-sm rounded-md bg-[#080C12] border border-[#202A38] text-[#F4F7FB] focus:border-[#2589FF] focus:outline-none"
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="reg-dept" className="block text-xs font-medium text-[#8995A7]">
                    Department
                  </label>
                  <input
                    id="reg-dept"
                    type="text"
                    value={department}
                    onChange={(e) => setDepartment(e.target.value)}
                    className="w-full px-3 py-2 text-sm rounded-md bg-[#080C12] border border-[#202A38] text-[#F4F7FB] focus:border-[#2589FF] focus:outline-none"
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="reg-pass" className="block text-xs font-medium text-[#8995A7]">
                    Password (minimum 8 characters)
                  </label>
                  <input
                    id="reg-pass"
                    type="password"
                    required
                    minLength={8}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Create strong password"
                    className="w-full px-3 py-2 text-sm rounded-md bg-[#080C12] border border-[#202A38] text-[#F4F7FB] focus:border-[#2589FF] focus:outline-none"
                  />
                </div>
                <button
                  type="submit"
                  disabled={busy}
                  className="w-full py-2.5 px-4 rounded-md bg-[#2589FF] hover:bg-[#1B76E3] text-sm font-medium text-[#F4F7FB] transition-colors disabled:opacity-50"
                >
                  {busy ? 'Creating Account...' : 'Create Account'}
                </button>
              </form>
            )}

            {view === 'forgot' && (
              <form onSubmit={(e) => void handleForgot(e)} className="space-y-4">
                <div className="space-y-1.5">
                  <label htmlFor="forgot-email" className="block text-xs font-medium text-[#8995A7]">
                    Account Email
                  </label>
                  <input
                    id="forgot-email"
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="analyst@company.com"
                    className="w-full px-3 py-2 text-sm rounded-md bg-[#080C12] border border-[#202A38] text-[#F4F7FB] focus:border-[#2589FF] focus:outline-none"
                  />
                </div>
                <button
                  type="submit"
                  disabled={busy}
                  className="w-full py-2.5 px-4 rounded-md bg-[#2589FF] hover:bg-[#1B76E3] text-sm font-medium text-[#F4F7FB] transition-colors disabled:opacity-50"
                >
                  {busy ? 'Issuing Reset Code...' : 'Send Reset Code'}
                </button>
              </form>
            )}

            {view === 'reset' && (
              <form onSubmit={(e) => void handleReset(e)} className="space-y-3.5">
                <div className="space-y-1">
                  <label htmlFor="reset-email" className="block text-xs font-medium text-[#8995A7]">
                    Account Email
                  </label>
                  <input
                    id="reset-email"
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    className="w-full px-3 py-2 text-sm rounded-md bg-[#080C12] border border-[#202A38] text-[#F4F7FB] focus:border-[#2589FF] focus:outline-none"
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="reset-code" className="block text-xs font-medium text-[#8995A7]">
                    Reset Verification Code
                  </label>
                  <div className="relative">
                    <KeyRound className="w-4 h-4 text-[#8995A7] absolute left-3 top-2.5" />
                    <input
                      id="reset-code"
                      type="text"
                      required
                      value={resetCode}
                      onChange={(e) => setResetCode(e.target.value)}
                      placeholder="8-character code"
                      className="w-full pl-9 pr-3 py-2 text-sm font-mono rounded-md bg-[#080C12] border border-[#202A38] text-[#F4F7FB] focus:border-[#2589FF] focus:outline-none"
                    />
                  </div>
                </div>
                <div className="space-y-1">
                  <label htmlFor="reset-new-pass" className="block text-xs font-medium text-[#8995A7]">
                    New Password
                  </label>
                  <input
                    id="reset-new-pass"
                    type="password"
                    required
                    minLength={8}
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="Minimum 8 characters"
                    className="w-full px-3 py-2 text-sm rounded-md bg-[#080C12] border border-[#202A38] text-[#F4F7FB] focus:border-[#2589FF] focus:outline-none"
                  />
                </div>
                <button
                  type="submit"
                  disabled={busy}
                  className="w-full py-2.5 px-4 rounded-md bg-[#2589FF] hover:bg-[#1B76E3] text-sm font-medium text-[#F4F7FB] transition-colors disabled:opacity-50"
                >
                  {busy ? 'Updating Password...' : 'Reset Password'}
                </button>
              </form>
            )}
          </div>

          {/* Isolated Demonstration Workspace Entry */}
          <div className="bg-[#090D14] border border-[#202A38] rounded-lg p-5 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-[#F4F7FB]">Demonstration Workspace</span>
              <span className="text-[11px] font-mono text-[#FFA940]">DEMO DATA</span>
            </div>
            <p className="text-xs text-[#8995A7]">
              Explore all 16 SOC modules with clearly labeled demonstration data and test role-based permissions.
            </p>
            <div className="flex flex-col sm:flex-row gap-2.5">
              <label htmlFor="demo-role-select" className="sr-only">
                Select demonstration role
              </label>
              <select
                id="demo-role-select"
                value={demoRole}
                onChange={(e) => setDemoRole(e.target.value as UserRole)}
                className="flex-1 px-3 py-2 text-xs rounded-md bg-[#080C12] border border-[#202A38] text-[#F4F7FB] focus:border-[#2589FF] focus:outline-none"
              >
                {(
                  [
                    'super_admin',
                    'org_admin',
                    'soc_manager',
                    'security_analyst',
                    'read_only_auditor',
                  ] as UserRole[]
                ).map((r) => (
                  <option key={r} value={r}>
                    {getRoleLabel(r)}
                  </option>
                ))}
              </select>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleDemo()}
                className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium rounded-md bg-[#151D29] hover:bg-[#1C2738] text-[#F4F7FB] border border-[#2589FF]/50 transition-colors whitespace-nowrap"
              >
                Enter Demo SOC
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
