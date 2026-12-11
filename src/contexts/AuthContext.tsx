import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { onAuthStateChanged, signInWithPopup, signOut as firebaseSignOut } from 'firebase/auth';
import { auth, googleProvider, testFirestoreConnection } from '../services/firebase';
import { socRepository } from '../services/repository';
import { DEMO_ORG_ID, DEMO_ORG_NAME } from '../services/demoData';
import type { SocUser, UserRole } from '../types/soc';

interface AuthContextValue {
  user: SocUser | null;
  authReady: boolean;
  sessionToken: string | null;
  firebaseAuthenticated: boolean;
  signInWithGoogle: () => Promise<void>;
  signInWithPassword: (email: string, password: string) => Promise<void>;
  registerAccount: (payload: {
    email: string;
    password: string;
    displayName: string;
    department: string;
  }) => Promise<void>;
  enterDemoWorkspace: (role?: UserRole) => Promise<void>;
  switchDemoRole: (role: UserRole) => Promise<void>;
  updateProfile: (updates: { displayName: string; department: string }) => void;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

const VALID_DEMO_ROLES: UserRole[] = [
  'super_admin',
  'org_admin',
  'soc_manager',
  'security_analyst',
  'read_only_auditor',
];
const DEMO_ROLE_STORAGE_KEY = 'soc_demo_workspace_role';

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<SocUser | null>(null);
  const [authReady, setAuthReady] = useState(false);
  // Session token kept strictly in React memory (never localStorage/sessionStorage)
  const [sessionToken, setSessionToken] = useState<string | null>(null);
  const [firebaseAuthenticated, setFirebaseAuthenticated] = useState(false);

  const enterDemoWorkspace = useCallback(async (role: UserRole = 'soc_manager') => {
    const resp = await fetch('/api/auth/demo-session', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ role }),
    });
    if (!resp.ok) {
      throw new Error('Failed to start demonstration session.');
    }
    const data = (await resp.json()) as { token: string; user: SocUser };
    try {
      window.sessionStorage.setItem(DEMO_ROLE_STORAGE_KEY, role);
    } catch {
      // ignore storage restrictions
    }
    setSessionToken(data.token);
    setUser(data.user);
    setFirebaseAuthenticated(false);
  }, []);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const autoStart = params.get('autostart') === '1';

    const unsubscribe = onAuthStateChanged(auth, async (fbUser) => {
      if (fbUser) {
        void testFirestoreConnection();
        try {
          window.sessionStorage.removeItem(DEMO_ROLE_STORAGE_KEY);
        } catch {
          // ignore
        }
        const baseUser: SocUser = {
          uid: fbUser.uid,
          email: fbUser.email || 'analyst@sentinel.local',
          displayName: fbUser.displayName || fbUser.email?.split('@')[0] || 'SOC Analyst',
          orgId: DEMO_ORG_ID,
          orgName: DEMO_ORG_NAME,
          role: fbUser.email === 'sujithss810@gmail.com' ? 'super_admin' : 'security_analyst',
          department: 'Security Operations',
          authProvider: 'google',
          emailVerified: fbUser.emailVerified,
        };
        try {
          const synced = await socRepository.ensureUserProfile(baseUser);
          setUser(synced);
        } catch {
          setUser(baseUser);
        }
        setFirebaseAuthenticated(true);
        setAuthReady(true);
        return;
      }

      let restoredRole: UserRole | null = null;
      try {
        const stored = window.sessionStorage.getItem(DEMO_ROLE_STORAGE_KEY) as UserRole | null;
        if (stored && VALID_DEMO_ROLES.includes(stored)) {
          restoredRole = stored;
        }
      } catch {
        // ignore
      }

      if (autoStart || restoredRole) {
        try {
          await enterDemoWorkspace(autoStart ? 'super_admin' : restoredRole || 'soc_manager');
        } catch {
          // ignore
        }
      }
      setAuthReady(true);
    });

    return () => unsubscribe();
  }, [enterDemoWorkspace]);

  const signInWithGoogle = useCallback(async () => {
    const cred = await signInWithPopup(auth, googleProvider);
    const fbUser = cred.user;
    const baseUser: SocUser = {
      uid: fbUser.uid,
      email: fbUser.email || 'analyst@sentinel.local',
      displayName: fbUser.displayName || 'SOC Analyst',
      orgId: DEMO_ORG_ID,
      orgName: DEMO_ORG_NAME,
      role: fbUser.email === 'sujithss810@gmail.com' ? 'super_admin' : 'security_analyst',
      department: 'Security Operations',
      authProvider: 'google',
      emailVerified: fbUser.emailVerified,
    };
    try {
      const synced = await socRepository.ensureUserProfile(baseUser);
      setUser(synced);
    } catch {
      setUser(baseUser);
    }
    setFirebaseAuthenticated(true);
  }, []);

  const signInWithPassword = useCallback(async (email: string, password: string) => {
    const resp = await fetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    const data = (await resp.json()) as { token?: string; user?: SocUser; error?: string };
    if (!resp.ok || !data.user || !data.token) {
      throw new Error(data.error || 'Authentication failed.');
    }
    setSessionToken(data.token);
    setUser(data.user);
    setFirebaseAuthenticated(false);
  }, []);

  const registerAccount = useCallback(
    async (payload: { email: string; password: string; displayName: string; department: string }) => {
      const resp = await fetch('/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = (await resp.json()) as { token?: string; user?: SocUser; error?: string };
      if (!resp.ok || !data.user || !data.token) {
        throw new Error(data.error || 'Registration failed.');
      }
      setSessionToken(data.token);
      setUser(data.user);
      setFirebaseAuthenticated(false);
    },
    [],
  );

  const switchDemoRole = useCallback(
    async (role: UserRole) => {
      await enterDemoWorkspace(role);
    },
    [enterDemoWorkspace],
  );

  const updateProfile = useCallback((updates: { displayName: string; department: string }) => {
    setUser((prev) =>
      prev
        ? {
            ...prev,
            displayName: updates.displayName.trim() || prev.displayName,
            department: updates.department.trim() || prev.department,
          }
        : prev,
    );
  }, []);

  const logout = useCallback(async () => {
    try {
      window.sessionStorage.removeItem(DEMO_ROLE_STORAGE_KEY);
    } catch {
      // ignore
    }
    if (firebaseAuthenticated) {
      await firebaseSignOut(auth);
    }
    setUser(null);
    setSessionToken(null);
    setFirebaseAuthenticated(false);
  }, [firebaseAuthenticated]);

  return (
    <AuthContext.Provider
      value={{
        user,
        authReady,
        sessionToken,
        firebaseAuthenticated,
        signInWithGoogle,
        signInWithPassword,
        registerAccount,
        enterDemoWorkspace,
        switchDemoRole,
        updateProfile,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
