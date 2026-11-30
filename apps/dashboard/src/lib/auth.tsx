import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { ApiError, UNAUTHORIZED_EVENT, api, setCsrfToken } from '../api/client';

type AuthStatus = 'checking' | 'anonymous' | 'authenticated';

interface AuthValue {
  status: AuthStatus;
  expiresAt: string | null;
  /** Set when the session ended unexpectedly (expired / revoked). */
  notice: string | null;
  login: (token: string) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>('checking');
  const [expiresAt, setExpiresAt] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    api
      .session()
      .then((s) => {
        setExpiresAt(s.expires_at);
        setStatus('authenticated');
      })
      .catch(() => setStatus('anonymous'));
    return () => controller.abort();
  }, []);

  useEffect(() => {
    const onUnauthorized = () => {
      setStatus((prev) => {
        if (prev === 'authenticated') setNotice('Your session has ended. Sign in again to continue.');
        return 'anonymous';
      });
    };
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
  }, []);

  const login = useCallback(async (token: string) => {
    const s = await api.login(token);
    setCsrfToken(s.csrf_token);
    setExpiresAt(s.expires_at);
    setNotice(null);
    setStatus('authenticated');
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.logout();
    } catch (err) {
      if (!(err instanceof ApiError) || err.status !== 401) throw err;
    }
    setCsrfToken(null);
    setNotice(null);
    setStatus('anonymous');
  }, []);

  const value = useMemo(
    () => ({ status, expiresAt, notice, login, logout }),
    [status, expiresAt, notice, login, logout],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside <AuthProvider>');
  return ctx;
}
