import React, { createContext, useCallback, useContext, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  apiRequest,
  applyTheme,
  getStoredTheme,
  getStoredToken,
  setStoredToken,
  type ThemeMode,
} from '../lib/api';
import type { AuthMeResponse } from '../types/api';

interface AuthContextValue {
  token: string | null;
  me: AuthMeResponse | null;
  isLoadingSession: boolean;
  theme: ThemeMode;
  toggleTheme: () => void;
  setSessionToken: (token: string | null) => void;
  hasPermission: (permission: string) => boolean;
  switchTenant: (tenantId: string) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const queryClient = useQueryClient();
  const [token, setTokenState] = useState<string | null>(() => getStoredToken());
  const [theme, setTheme] = useState<ThemeMode>(() => {
    const initial = getStoredTheme();
    applyTheme(initial);
    return initial;
  });

  const setSessionToken = useCallback(
    (next: string | null) => {
      setStoredToken(next);
      setTokenState(next);
      if (!next) {
        queryClient.clear();
      } else {
        queryClient.invalidateQueries({ queryKey: ['auth', 'me'] });
      }
    },
    [queryClient],
  );

  const toggleTheme = useCallback(() => {
    setTheme((prev) => {
      const next: ThemeMode = prev === 'dark' ? 'light' : 'dark';
      applyTheme(next);
      return next;
    });
  }, []);

  const meQuery = useQuery({
    queryKey: ['auth', 'me', token],
    enabled: Boolean(token),
    retry: false,
    queryFn: async () => {
      try {
        return await apiRequest<AuthMeResponse>('/api/v1/auth/me', { token });
      } catch (err) {
        if ((err as { status?: number })?.status === 401) {
          setSessionToken(null);
        }
        throw err;
      }
    },
  });

  const hasPermission = useCallback(
    (permission: string) => {
      return Boolean(meQuery.data?.permissions.includes(permission));
    },
    [meQuery.data],
  );

  const switchTenant = useCallback(
    async (tenantId: string) => {
      const res = await apiRequest<{ token: string }>('/api/v1/auth/switch-tenant', {
        method: 'POST',
        body: { tenant_id: tenantId },
      });
      setStoredToken(res.token);
      setTokenState(res.token);
      await queryClient.resetQueries();
    },
    [queryClient],
  );

  const logout = useCallback(async () => {
    try {
      if (token) {
        await apiRequest('/api/v1/auth/logout', { method: 'POST', body: {} });
      }
    } catch {
      // Clear local session regardless of server network errors
    } finally {
      setSessionToken(null);
    }
  }, [token, setSessionToken]);

  return (
    <AuthContext.Provider
      value={{
        token,
        me: meQuery.data ?? null,
        isLoadingSession: Boolean(token) && meQuery.isLoading,
        theme,
        toggleTheme,
        setSessionToken,
        hasPermission,
        switchTenant,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used within AuthProvider');
  }
  return ctx;
}
