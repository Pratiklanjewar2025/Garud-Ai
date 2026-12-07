import React, { createContext, useContext, useState, useEffect, useCallback, ReactNode } from 'react';

export interface AuthTokens {
  access_token: string;
  refresh_token: string;
  user?: {
    email: string;
  };
}

export interface UserProfile {
  email: string;
  name: string;
  role: string;
  initials: string;
}

interface AuthContextType {
  tokens: AuthTokens | null;
  user: UserProfile;
  isAuthenticated: boolean;
  isLoading: boolean;
  error: string | null;
  login: (email: string, password: string) => Promise<boolean>;
  logout: () => Promise<void>;
  callApi: <T>(path: string, init?: RequestInit) => Promise<T>;
}

const STORAGE_KEY = 'garud_auth_tokens';

const defaultUser: UserProfile = {
  email: 'vishveshpaturkar2006@gmail.com',
  name: 'Vishvesh Paturkar',
  role: 'Security Analyst',
  initials: 'VP',
};

const AuthContext = createContext<AuthContextType>({
  tokens: null,
  user: defaultUser,
  isAuthenticated: false,
  isLoading: false,
  error: null,
  login: async () => false,
  logout: async () => {},
  callApi: async () => { throw new Error('AuthContext not initialized'); },
});

export function useAuth() {
  return useContext(AuthContext);
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [tokens, setTokens] = useState<AuthTokens | null>(() => {
    try {
      const stored = localStorage.getItem(STORAGE_KEY);
      if (stored) {
        return JSON.parse(stored);
      }
    } catch {
      // ignore JSON parse error
    }
    return null;
  });

  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const saveTokens = (next: AuthTokens | null) => {
    setTokens(next);
    if (next) {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    } else {
      localStorage.removeItem(STORAGE_KEY);
    }
  };

  const user: UserProfile = {
    email: tokens?.user?.email || 'vishveshpaturkar2006@gmail.com',
    name: 'Vishvesh Paturkar',
    role: 'Investigator',
    initials: 'VP',
  };

  const callApi = useCallback(async <T,>(path: string, init: RequestInit = {}): Promise<T> => {
    const make = (value: string) =>
      fetch(path, {
        ...init,
        headers: {
          ...init.headers,
          Authorization: value ? `Bearer ${value}` : '',
          'X-Request-ID': crypto.randomUUID(),
        },
      });

    let currentToken = tokens?.access_token || '';
    let response = await make(currentToken);

    if (response.status === 401 && tokens?.refresh_token) {
      try {
        const refreshed = await fetch('/api/v1/auth/refresh', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ refresh_token: tokens.refresh_token }),
        });
        if (refreshed.ok) {
          const body = await refreshed.json();
          const next = { ...tokens, ...body.data };
          saveTokens(next);
          response = await make(next.access_token);
        } else {
          saveTokens(null);
        }
      } catch {
        saveTokens(null);
      }
    }

    if (!response.ok) {
      let body: any = {};
      try {
        const text = await response.text();
        body = text ? JSON.parse(text) : {};
      } catch {
        body = {};
      }
      throw new Error(body.message || body.title || `Request failed (${response.status})`);
    }

    const cType = response.headers.get('content-type') || '';
    if (
      (init.headers && 'Accept' in init.headers && (
        (init.headers as Record<string, string>).Accept === 'application/octet-stream' ||
        (init.headers as Record<string, string>).Accept === 'application/pdf'
      )) ||
      cType.includes('application/pdf') ||
      cType.includes('application/octet-stream') ||
      cType.includes('application/zip')
    ) {
      return (await response.blob()) as unknown as T;
    }

    let json: any = {};
    try {
      const text = await response.text();
      json = text ? JSON.parse(text) : {};
    } catch {
      json = {};
    }
    return json.data !== undefined ? json.data : (json as T);
  }, [tokens]);

  const login = async (emailInput: string, passwordInput: string): Promise<boolean> => {
    setIsLoading(true);
    setError(null);
    try {
      const response = await fetch('/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: emailInput.trim(), password: passwordInput }),
      });
      let body: any = {};
      try {
        const text = await response.text();
        body = text ? JSON.parse(text) : {};
      } catch {
        body = {};
      }
      if (!response.ok) {
        throw new Error(body.message || body.title || `Login failed (${response.status}). Verify credentials.`);
      }
      if (!body.data) {
        throw new Error('Invalid response structure received from authentication server.');
      }
      saveTokens(body.data);
      return true;
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Login failed';
      setError(msg);
      return false;
    } finally {
      setIsLoading(false);
    }
  };

  const logout = async () => {
    if (tokens?.access_token) {
      try {
        await fetch('/api/v1/auth/logout', {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${tokens.access_token}`,
            'X-Request-ID': crypto.randomUUID(),
          },
        });
      } catch {
        // ignore logout error
      }
    }
    saveTokens(null);
  };

  return (
    <AuthContext.Provider
      value={{
        tokens,
        user,
        isAuthenticated: !!tokens?.access_token,
        isLoading,
        error,
        login,
        logout,
        callApi,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

