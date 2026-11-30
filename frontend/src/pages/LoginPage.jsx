import React, { useEffect, useState } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { Lock, LogIn, ShieldAlert, ShieldCheck, User } from 'lucide-react';
import { authApi, isAutoLoginSuppressed } from '../api/client';
import { AuthClientError, useAuth } from '../context/AuthContext';
import { Button, Card, ErrorMessage, LoadingSpinner } from '../components/ui';
import { THEME } from '../theme';

function resolvePostLoginDestination(location) {
  const fromPath = location.state?.from?.pathname;
  if (fromPath && fromPath !== '/login' && fromPath !== '/') {
    return fromPath;
  }
  return '/dashboard';
}

/**
 * Administrator Sign-In Page.
 * - Queries GET /api/auth/methods on load.
 * - Automatically signs in via POST /api/auth/dev-login ONLY when dev_login is true
 *   and Logout has not suppressed auto-login in this browser tab.
 * - Shows a manual "Sign in" button when dev_login is true after Logout (or retry).
 * - Shows the standard Username/Password form when dev_login is false and password is true.
 * - Shows a clear disabled notice when both sign-in methods are false.
 */
export function LoginPage() {
  const {
    isAuthenticated,
    isLoading: isAuthLoading,
    loginWithDev,
    loginWithPassword,
  } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const destination = resolvePostLoginDestination(location);

  const [methods, setMethods] = useState(null);
  const [isCheckingMethods, setIsCheckingMethods] = useState(true);
  const [retryCount, setRetryCount] = useState(0);

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [isAuthenticating, setIsAuthenticating] = useState(false);

  useEffect(() => {
    if (isAuthLoading || isAuthenticated) {
      return undefined;
    }

    let cancelled = false;

    async function loadMethodsAndMaybeSignIn() {
      setIsCheckingMethods(true);
      setError('');

      try {
        const result = await authApi.methods();
        if (cancelled) return;

        const normalized = {
          dev_login: Boolean(result?.dev_login),
          password: Boolean(result?.password),
        };
        setMethods(normalized);
        setIsCheckingMethods(false);

        if (normalized.dev_login && !isAutoLoginSuppressed()) {
          setIsAuthenticating(true);
          try {
            await loginWithDev();
            if (!cancelled) {
              navigate(destination, { replace: true });
            }
          } catch (devErr) {
            if (!cancelled) {
              setError(
                devErr instanceof AuthClientError
                  ? devErr.message
                  : 'Development sign-in was refused by the server.'
              );
            }
          } finally {
            if (!cancelled) {
              setIsAuthenticating(false);
            }
          }
        }
      } catch {
        if (!cancelled) {
          setMethods(null);
          setIsCheckingMethods(false);
          setError(
            'Backend not reachable. Verify the AgentVaultX server is running and try again.'
          );
        }
      }
    }

    loadMethodsAndMaybeSignIn();
    return () => {
      cancelled = true;
    };
  }, [isAuthLoading, isAuthenticated, loginWithDev, navigate, destination, retryCount]);

  if (isAuthenticated) {
    return <Navigate to={destination} replace />;
  }

  const handleDevSignInClick = async () => {
    setError('');
    setIsAuthenticating(true);
    try {
      await loginWithDev();
      navigate(destination, { replace: true });
    } catch (err) {
      setError(
        err instanceof AuthClientError
          ? err.message
          : 'Development sign-in was refused by the server.'
      );
    } finally {
      setIsAuthenticating(false);
    }
  };

  const handlePasswordSubmit = async (event) => {
    event.preventDefault();
    setError('');

    const trimmedUsername = username.trim();
    if (!trimmedUsername || !password) {
      setError('Please enter both your username and password.');
      return;
    }

    setIsAuthenticating(true);
    try {
      await loginWithPassword(trimmedUsername, password);
      navigate(destination, { replace: true });
    } catch (err) {
      setError(
        err instanceof AuthClientError
          ? err.message
          : 'Invalid username or password.'
      );
    } finally {
      setIsAuthenticating(false);
    }
  };

  return (
    <div
      className={`min-h-screen ${THEME.surfaces.page} flex flex-col items-center justify-center px-4 py-12`}
    >
      <div className="w-full max-w-md animate-avx-fade-in">
        <div className="text-center mb-8">
          <div
            className={`w-14 h-14 rounded-2xl ${THEME.surfaces.iconBadge} flex items-center justify-center mx-auto mb-4 shadow-2xs`}
          >
            <ShieldCheck className={`w-8 h-8 ${THEME.text.iconAccent}`} />
          </div>
          <h1 className={`text-2xl font-bold ${THEME.text.heading} tracking-tight`}>
            AgentVaultX
          </h1>
          <p className={`text-sm ${THEME.text.body} mt-1`}>
            Database Access Control &amp; Audit Console
          </p>
        </div>

        <Card variant="subtle" className="p-7 sm:p-8 text-center">
          <div
            className={`w-12 h-12 rounded-2xl ${THEME.surfaces.iconBadge} flex items-center justify-center mx-auto mb-4`}
          >
            <Lock className={`w-6 h-6 ${THEME.text.iconAccent}`} />
          </div>

          <h2 className={`text-lg font-bold ${THEME.text.heading} mb-1`}>
            Administrator Sign In
          </h2>
          <p className={`text-xs ${THEME.text.body} mb-6`}>
            {methods?.dev_login
              ? 'Local development loopback sign-in is enabled on this console.'
              : methods?.password
                ? 'Enter your administrator credentials to access AgentVaultX.'
                : 'Verify available administrator sign-in configuration.'}
          </p>

          {error && (
            <div className="mb-5 text-left">
              <ErrorMessage
                message={error}
                onRetry={
                  methods === null ? () => setRetryCount((prev) => prev + 1) : undefined
                }
                onDismiss={() => setError('')}
              />
            </div>
          )}

          {isAuthLoading || isCheckingMethods ? (
            <LoadingSpinner label="Checking sign-in methods..." />
          ) : methods === null ? null : methods.dev_login ? (
            <Button
              type="button"
              variant="primary"
              size="lg"
              isLoading={isAuthenticating}
              onClick={handleDevSignInClick}
              className="w-full"
            >
              <LogIn className={`w-4 h-4 ${THEME.text.heading}`} />
              <span>{isAuthenticating ? 'Signing in...' : 'Sign in'}</span>
            </Button>
          ) : methods.password ? (
            <form onSubmit={handlePasswordSubmit} className="space-y-4 text-left" noValidate>
              <div>
                <label
                  htmlFor="login-username"
                  className={`block text-xs font-semibold uppercase tracking-wider ${THEME.text.heading} mb-1.5`}
                >
                  Username
                </label>
                <div className="relative">
                  <User
                    className={`w-4 h-4 ${THEME.text.iconAccent} absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none`}
                  />
                  <input
                    id="login-username"
                    name="username"
                    type="text"
                    autoComplete="username"
                    placeholder="Username"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    disabled={isAuthenticating}
                    className="w-full pl-10 pr-3.5 py-2.5 rounded-xl bg-[var(--avx-bg-main)] border border-[var(--avx-border)] text-sm text-[var(--avx-text-heading)] placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-amber-400/50 focus:border-amber-400 disabled:opacity-60"
                  />
                </div>
              </div>

              <div>
                <label
                  htmlFor="login-password"
                  className={`block text-xs font-semibold uppercase tracking-wider ${THEME.text.heading} mb-1.5`}
                >
                  Password
                </label>
                <div className="relative">
                  <Lock
                    className={`w-4 h-4 ${THEME.text.iconAccent} absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none`}
                  />
                  <input
                    id="login-password"
                    name="password"
                    type="password"
                    autoComplete="current-password"
                    placeholder="Password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    disabled={isAuthenticating}
                    className="w-full pl-10 pr-3.5 py-2.5 rounded-xl bg-[var(--avx-bg-main)] border border-[var(--avx-border)] text-sm text-[var(--avx-text-heading)] placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-amber-400/50 focus:border-amber-400 disabled:opacity-60"
                  />
                </div>
              </div>

              <Button
                type="submit"
                variant="primary"
                size="lg"
                isLoading={isAuthenticating}
                className="w-full mt-2"
              >
                <LogIn className={`w-4 h-4 ${THEME.text.heading}`} />
                <span>{isAuthenticating ? 'Signing in...' : 'Sign in'}</span>
              </Button>
            </form>
          ) : (
            <div
              data-testid="signin-disabled-notice"
              className="p-4 rounded-2xl bg-[var(--avx-bg-main)] border border-[var(--avx-border)] text-left flex items-start gap-3"
            >
              <ShieldAlert className={`w-5 h-5 shrink-0 mt-0.5 ${THEME.text.iconAccent}`} />
              <div>
                <p className={`text-sm font-semibold ${THEME.text.heading}`}>
                  Sign-in is disabled
                </p>
                <p className={`text-xs ${THEME.text.body} mt-1 leading-relaxed`}>
                  Administrator sign-in is currently disabled on the server. Enable local
                  development sign-in or password sign-in in the backend environment configuration.
                </p>
              </div>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
