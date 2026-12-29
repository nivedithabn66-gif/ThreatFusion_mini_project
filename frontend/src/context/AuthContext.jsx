import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import {
  authenticateWithApiKey,
  fetchAuthStatus,
  logoutSession,
  onAuthRequired,
} from '../services/api';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [authState, setAuthState] = useState({
    loading: true,
    authRequired: false,
    authenticated: false,
    method: 'none',
    error: null,
  });
  const [modalOpen, setModalOpen] = useState(false);

  const refreshAuthStatus = useCallback(async () => {
    try {
      const data = await fetchAuthStatus();
      setAuthState({
        loading: false,
        authRequired: Boolean(data.auth_required),
        authenticated: Boolean(data.authenticated),
        method: data.method || 'none',
        error: null,
      });
    } catch {
      setAuthState((prev) => ({
        ...prev,
        loading: false,
      }));
    }
  }, []);

  useEffect(() => {
    refreshAuthStatus();
    return onAuthRequired((msg) => {
      setAuthState((prev) => ({
        ...prev,
        loading: false,
        authRequired: true,
        authenticated: false,
        method: 'none',
        error: msg || 'Authentication required: invalid or missing API key.',
      }));
    });
  }, [refreshAuthStatus]);

  const login = async (apiKey) => {
    setAuthState((prev) => ({ ...prev, error: null }));
    const res = await authenticateWithApiKey(apiKey);
    setAuthState({
      loading: false,
      authRequired: Boolean(res.auth_required ?? true),
      authenticated: Boolean(res.authenticated),
      method: res.method || 'session',
      error: null,
    });
    setModalOpen(false);
    return res;
  };

  const logout = async () => {
    await logoutSession().catch(() => null);
    await refreshAuthStatus();
  };

  const openAuthModal = () => setModalOpen(true);
  const closeAuthModal = () => setModalOpen(false);

  return (
    <AuthContext.Provider
      value={{
        ...authState,
        modalOpen,
        login,
        logout,
        refreshAuthStatus,
        openAuthModal,
        closeAuthModal,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}
