import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import {
  browserSupportsWebAuthn,
  startAuthentication,
} from '@simplewebauthn/browser';
import {
  apiClient,
  clearAuthSession,
  getAuthToken,
  isTokenExpired,
  onUnauthorized,
  redirectToLogin,
  setAuthToken,
} from '../api/client';

const AuthContext = createContext(null);

export class PasskeyClientError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'PasskeyClientError';
    this.code = code;
  }
}

/**
 * AuthProvider manages the current administrator session via WebAuthn Passkeys.
 *
 * SECURITY GUARANTEES:
 * - Access tokens are stored strictly in memory + sessionStorage (never localStorage)
 *   so closing the browser tab terminates the session immediately.
 * - A user is considered authenticated ONLY when GET /api/auth/me succeeds with a
 *   non-expired JWT. User state is NEVER populated without backend verification.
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
        const profile = await apiClient.get('/api/auth/me');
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

  const loginWithPasskey = useCallback(async () => {
    if (!browserSupportsWebAuthn()) {
      throw new PasskeyClientError(
        'UNSUPPORTED_BROWSER',
        'This browser does not support WebAuthn passkey authentication.'
      );
    }

    let optionsPayload;
    try {
      optionsPayload = await apiClient.post(
        '/api/auth/passkey/login/options',
        {},
        { suppress401Redirect: true }
      );
    } catch (err) {
      if (err?.status === 0) {
        throw new PasskeyClientError(
          'BACKEND_UNREACHABLE',
          'Unable to reach the AgentVaultX backend server.'
        );
      }
      if (err?.status === 404) {
        throw new PasskeyClientError(
          'NO_PASSKEY_REGISTERED',
          'No passkey is registered for this console yet.'
        );
      }
      throw new PasskeyClientError(
        'GENERIC_FAILURE',
        'Passkey sign-in failed. Please try again.'
      );
    }

    let assertion;
    try {
      assertion = await startAuthentication({
        optionsJSON: optionsPayload.options,
      });
    } catch (err) {
      if (
        err?.name === 'NotAllowedError' ||
        err?.name === 'AbortError' ||
        err?.code === 'ERROR_PASSTHROUGH_SEE_CAUSE_PROPERTY'
      ) {
        throw new PasskeyClientError(
          'USER_CANCELLED',
          'Passkey sign-in was cancelled.'
        );
      }
      throw new PasskeyClientError(
        'GENERIC_FAILURE',
        'Passkey sign-in failed. Please try again.'
      );
    }

    let tokenResponse;
    try {
      tokenResponse = await apiClient.post(
        '/api/auth/passkey/login/verify',
        {
          challenge_id: optionsPayload.challenge_id,
          credential: assertion,
        },
        { suppress401Redirect: true }
      );
    } catch (err) {
      if (err?.status === 0) {
        throw new PasskeyClientError(
          'BACKEND_UNREACHABLE',
          'Unable to reach the AgentVaultX backend server.'
        );
      }
      throw new PasskeyClientError(
        'GENERIC_FAILURE',
        'Passkey sign-in failed. Please try again.'
      );
    }

    const accessToken = tokenResponse?.access_token;
    if (!accessToken || isTokenExpired(accessToken)) {
      handleClearSession();
      throw new PasskeyClientError(
        'GENERIC_FAILURE',
        'Passkey sign-in failed. Please try again.'
      );
    }

    setAuthToken(accessToken);
    setToken(accessToken);

    try {
      const profile = await apiClient.get('/api/auth/me');
      setUser(profile);
      return profile;
    } catch {
      handleClearSession();
      throw new PasskeyClientError(
        'GENERIC_FAILURE',
        'Passkey sign-in failed. Please try again.'
      );
    }
  }, [handleClearSession]);

  const logout = useCallback(async () => {
    try {
      if (getAuthToken()) {
        await apiClient.post('/api/auth/logout', {}, { suppress401Redirect: true });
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
      loginWithPasskey,
      logout,
    }),
    [user, token, isLoading, loginWithPasskey, logout]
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
