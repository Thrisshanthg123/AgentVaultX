import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import {
  authApi,
  clearAuthSession,
  getAuthToken,
  isTokenExpired,
  onUnauthorized,
  redirectToLogin,
  setAuthToken,
  suppressAutoLoginForTab,
} from '../api/client';

const AuthContext = createContext(null);

export class AuthClientError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'AuthClientError';
    this.code = code;
  }
}

/**
 * AuthProvider manages the current administrator session.
 *
 * SECURITY GUARANTEES:
 * - Access tokens are stored strictly in memory + sessionStorage (never localStorage)
 *   so closing the browser tab terminates the session immediately.
 * - A user is considered authenticated ONLY when GET /api/auth/me succeeds with a
 *   real, non-expired backend-issued JWT.
 */
export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [token, setToken] = useState(() => getAuthToken());
  const [isLoading, setIsLoading] = useState(true);

  const handleClearSession = useCallback(() => {
    clearAuthSession();
    setToken(null);
    setUser(null);
  }, []);

  useEffect(() => {
    const unsubscribe = onUnauthorized(() => {
      setToken(null);
      setUser(null);
    });
    return unsubscribe;
  }, []);

  useEffect(() => {
    let isMounted = true;

    async function restoreSession() {
      const existingToken = getAuthToken();
      if (!existingToken) {
        if (isMounted) {
          setIsLoading(false);
        }
        return;
      }

      if (isTokenExpired(existingToken)) {
        handleClearSession();
        redirectToLogin();
        if (isMounted) {
          setIsLoading(false);
        }
        return;
      }

      try {
        const profile = await authApi.me();
        if (!profile || !profile.id || !profile.username) {
          throw new Error('Invalid profile response');
        }
        if (isMounted) {
          setToken(existingToken);
          setUser(profile);
        }
      } catch {
        if (isMounted) {
          handleClearSession();
          redirectToLogin();
        }
      } finally {
        if (isMounted) {
          setIsLoading(false);
        }
      }
    }

    restoreSession();
    return () => {
      isMounted = false;
    };
  }, [handleClearSession]);

  const verifyAndActivateToken = useCallback(
    async (accessToken, fallbackMessage) => {
      if (!accessToken || isTokenExpired(accessToken)) {
        handleClearSession();
        throw new AuthClientError('INVALID_TOKEN', fallbackMessage);
      }

      setAuthToken(accessToken);

      try {
        const profile = await authApi.me();
        if (!profile || !profile.id || !profile.username) {
          throw new Error('Missing authenticated user profile');
        }
        setToken(accessToken);
        setUser(profile);
        return profile;
      } catch (err) {
        handleClearSession();
        if (err?.status === 0 || err?.isNetworkError) {
          throw new AuthClientError(
            'BACKEND_UNREACHABLE',
            'Backend not reachable. Verify the AgentVaultX server is running and try again.'
          );
        }
        throw new AuthClientError('AUTH_VERIFICATION_FAILED', fallbackMessage);
      }
    },
    [handleClearSession]
  );

  const loginWithDev = useCallback(async () => {
    let tokenResponse;
    try {
      tokenResponse = await authApi.devLogin();
    } catch (err) {
      if (err?.status === 0 || err?.isNetworkError) {
        throw new AuthClientError(
          'BACKEND_UNREACHABLE',
          'Backend not reachable. Verify the AgentVaultX server is running and try again.'
        );
      }
      if (err?.status === 409) {
        throw new AuthClientError(
          'DEV_LOGIN_NO_ADMIN',
          'Development sign-in refused: no administrator account exists yet. Run python -m app.bootstrap_admin first.'
        );
      }
      throw new AuthClientError(
        'DEV_LOGIN_REFUSED',
        'Development sign-in was refused by the server.'
      );
    }

    return verifyAndActivateToken(
      tokenResponse?.access_token,
      'Development sign-in was refused because session verification failed.'
    );
  }, [verifyAndActivateToken]);

  const loginWithPassword = useCallback(
    async (username, password) => {
      let tokenResponse;
      try {
        tokenResponse = await authApi.login({ username, password });
      } catch (err) {
        if (err?.status === 0 || err?.isNetworkError) {
          throw new AuthClientError(
            'BACKEND_UNREACHABLE',
            'Backend not reachable. Verify the AgentVaultX server is running and try again.'
          );
        }
        if (err?.status === 429) {
          throw new AuthClientError(
            'LOCKED_OUT',
            'Too many failed sign-in attempts. Please wait before trying again.'
          );
        }
        if (err?.status === 403) {
          throw new AuthClientError(
            'PASSWORD_DISABLED',
            'Password sign-in is disabled on the server.'
          );
        }
        throw new AuthClientError('INVALID_CREDENTIALS', 'Invalid username or password.');
      }

      return verifyAndActivateToken(
        tokenResponse?.access_token,
        'Sign-in failed. Please verify your credentials and try again.'
      );
    },
    [verifyAndActivateToken]
  );

  const logout = useCallback(async () => {
    suppressAutoLoginForTab();
    try {
      if (getAuthToken()) {
        await authApi.logout();
      }
    } catch {
      // Always purge client session even if server logout call fails
    } finally {
      handleClearSession();
    }
  }, [handleClearSession]);

  const value = useMemo(
    () => ({
      user,
      token,
      isAuthenticated: Boolean(token && user),
      isLoading,
      loginWithDev,
      loginWithPassword,
      logout,
    }),
    [user, token, isLoading, loginWithDev, loginWithPassword, logout]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
}
