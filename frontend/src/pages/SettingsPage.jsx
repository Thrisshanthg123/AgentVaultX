import React, { useCallback, useEffect, useState } from 'react';
import { HeartPulse, RefreshCw, User } from 'lucide-react';
import { healthApi } from '../api/client';
import { useAuth } from '../context/AuthContext';
import {
  Badge,
  Button,
  Card,
  ErrorMessage,
  LoadingSpinner,
  StatusBadge,
} from '../components/ui';
import { THEME } from '../theme';
import { formatLocalDateTime, getReadableErrorMessage } from '../utils/formatters';

/**
 * Settings Page:
 * - Administrator profile populated from GET /api/auth/me (via AuthContext).
 * - Live backend service health populated from GET /health.
 */
export function SettingsPage() {
  const { user } = useAuth();
  const [health, setHealth] = useState(null);
  const [isLoadingHealth, setIsLoadingHealth] = useState(true);
  const [healthError, setHealthError] = useState('');

  const fetchHealth = useCallback(async () => {
    setIsLoadingHealth(true);
    setHealthError('');
    try {
      const data = await healthApi.check();
      setHealth(data);
    } catch (err) {
      setHealthError(
        getReadableErrorMessage(err, 'Unable to reach backend health endpoint (/health).')
      );
    } finally {
      setIsLoadingHealth(false);
    }
  }, []);

  useEffect(() => {
    fetchHealth();
  }, [fetchHealth]);

  return (
    <div className={`flex-1 ${THEME.surfaces.page}`}>
      <div className={`${THEME.surfaces.headerBar} px-6 py-5`}>
        <div className="max-w-5xl mx-auto">
          <h1 className={`text-xl font-bold ${THEME.text.heading}`}>Settings</h1>
          <p className={`text-sm ${THEME.text.body} mt-0.5`}>
            Authenticated administrator profile from GET /api/auth/me and service status from GET /health.
          </p>
        </div>
      </div>

      <div className="max-w-4xl mx-auto px-6 py-8 space-y-6 animate-avx-fade-in">
        {/* Administrator Profile Card */}
        <Card variant="subtle" className="p-6">
          <div className="flex items-center gap-3.5 pb-4 mb-4 border-b border-[var(--avx-border)]">
            <div
              className={`w-11 h-11 rounded-2xl ${THEME.surfaces.iconBadge} flex items-center justify-center`}
            >
              <User className={`w-5 h-5 ${THEME.text.iconAccent}`} />
            </div>
            <div>
              <h2 className={`text-base font-bold ${THEME.text.heading}`}>
                Administrator Account
              </h2>
              <p className={`text-xs ${THEME.text.body}`}>
                Live profile returned by /api/auth/me
              </p>
            </div>
          </div>

          <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-sm">
            <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardWhite}`}>
              <dt className={`text-xs font-semibold uppercase ${THEME.text.body}`}>
                Administrator
              </dt>
              <dd
                data-testid="settings-username"
                className={`${THEME.text.heading} font-bold mt-1`}
              >
                {user?.username || '—'}
              </dd>
            </div>
            <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardWhite}`}>
              <dt className={`text-xs font-semibold uppercase ${THEME.text.body}`}>Role</dt>
              <dd className="mt-1">
                <Badge variant="REQUIRE_APPROVAL">{user?.role || '—'}</Badge>
              </dd>
            </div>
            <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardWhite}`}>
              <dt className={`text-xs font-semibold uppercase ${THEME.text.body}`}>
                Account Status
              </dt>
              <dd className="mt-1">
                <StatusBadge status={user?.is_active !== false ? 'ACTIVE' : 'INACTIVE'} />
              </dd>
            </div>
            <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardWhite}`}>
              <dt className={`text-xs font-semibold uppercase ${THEME.text.body}`}>Created</dt>
              <dd className={`text-xs font-medium ${THEME.text.heading} mt-1.5`}>
                {formatLocalDateTime(user?.created_at)}
              </dd>
            </div>
          </dl>
        </Card>

        {/* Backend Health Card (/health) */}
        <Card variant="subtle" className="p-6" data-testid="settings-health-card">
          <div className="flex items-center justify-between gap-3 pb-4 mb-4 border-b border-[var(--avx-border)] flex-wrap">
            <div className="flex items-center gap-3.5">
              <div
                className={`w-11 h-11 rounded-2xl ${THEME.surfaces.iconBadge} flex items-center justify-center`}
              >
                <HeartPulse className={`w-5 h-5 ${THEME.text.iconAccent}`} />
              </div>
              <div>
                <h2 className={`text-base font-bold ${THEME.text.heading}`}>
                  Backend Service Health
                </h2>
                <p className={`text-xs ${THEME.text.body}`}>
                  Live probe from GET /health
                </p>
              </div>
            </div>

            <Button
              variant="secondary"
              size="sm"
              isLoading={isLoadingHealth}
              onClick={fetchHealth}
              aria-label="Refresh backend health"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
              <span>Refresh</span>
            </Button>
          </div>

          {isLoadingHealth ? (
            <LoadingSpinner label="Checking backend health..." />
          ) : healthError ? (
            <ErrorMessage message={healthError} onRetry={fetchHealth} />
          ) : (
            <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-sm">
              <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardWhite}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.body}`}>Status</dt>
                <dd className="mt-1" data-testid="settings-health-status">
                  <StatusBadge status={health?.status || 'UNKNOWN'} />
                </dd>
              </div>
              <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardWhite}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.body}`}>
                  Environment
                </dt>
                <dd
                  data-testid="settings-health-env"
                  className={`${THEME.text.heading} font-semibold mt-1`}
                >
                  {health?.environment || '—'}
                </dd>
              </div>
              <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardWhite}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.body}`}>
                  Metadata DB
                </dt>
                <dd className="mt-1" data-testid="settings-health-db">
                  <StatusBadge status={health?.database || 'UNKNOWN'} />
                </dd>
              </div>
              <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardWhite}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.body}`}>
                  Checked At
                </dt>
                <dd className={`text-xs font-medium ${THEME.text.heading} mt-1.5`}>
                  {formatLocalDateTime(health?.timestamp)}
                </dd>
              </div>
            </dl>
          )}
        </Card>
      </div>
    </div>
  );
}
