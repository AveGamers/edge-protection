import { createContext, useContext, useEffect, useState, ReactNode } from "react";
import { auth as authApi, setCSRF, setUnauthorizedHandler, Me } from "./api";

interface AuthState {
  me: Me | null;
  loading: boolean;
  login: (u: string, p: string, totp?: string) => Promise<{ needTOTP?: boolean }>;
  logout: () => Promise<void>;
  refresh: () => Promise<void>;
}

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [loading, setLoading] = useState(true);

  // On load, ask the server who we are. A valid session cookie yields the
  // identity; anything else means "not signed in".
  useEffect(() => {
    authApi
      .me()
      .then((m) => {
        setCSRF(m.csrfToken);
        setMe(m);
      })
      .catch(() => setMe(null))
      .finally(() => setLoading(false));
  }, []);

  // When any request finds the session gone (401), drop the identity. That makes
  // the protected routes redirect to the login screen instead of stalling.
  useEffect(() => {
    setUnauthorizedHandler(() => {
      setMe(null);
      setCSRF("");
    });
  }, []);

  async function login(u: string, p: string, totp?: string) {
    const res = await authApi.login(u, p, totp);
    if (res.needTOTP) return { needTOTP: true };
    if (res.csrfToken) setCSRF(res.csrfToken);
    setMe(res as Me);
    return {};
  }

  async function logout() {
    try {
      await authApi.logout();
    } finally {
      setMe(null);
      setCSRF("");
    }
  }

  async function refresh() {
    const m = await authApi.me();
    setCSRF(m.csrfToken);
    setMe(m);
  }

  return (
    <AuthContext.Provider value={{ me, loading, login, logout, refresh }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}

// can reports whether the current user meets a minimum role.
export function can(role: Me["role"] | undefined, min: "viewer" | "editor" | "admin"): boolean {
  const rank = { viewer: 1, editor: 2, admin: 3 };
  if (!role) return false;
  return rank[role] >= rank[min];
}
