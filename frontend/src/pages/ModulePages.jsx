import React from 'react';
import { Construction } from 'lucide-react';
import { Card } from '../components/ui';
import { THEME } from '../theme';

export { AgentsPage } from './AgentsPage';
export { ApprovalsPage } from './ApprovalsPage';
export { AuditLogsPage } from './AuditLogsPage';
export { DatabasesPage } from './DatabasesPage';
export { PoliciesPage } from './PoliciesPage';
export { QueryMonitorPage } from './QueryMonitorPage';
export { SettingsPage } from './SettingsPage';

/**
 * Minimal page template for every module whose backend routes do not exist yet:
 * Strictly renders a header + "Under development" badge + one line naming
 * the backend phase it depends on. Zero tables, zero stat cards, zero dead buttons.
 */
function PendingPhasePage({ title, phaseLine }) {
  return (
    <div className={`flex-1 ${THEME.surfaces.page}`}>
      <div className={`${THEME.surfaces.headerBar} px-6 py-5`}>
        <div className="max-w-5xl mx-auto flex items-center justify-between gap-4 flex-wrap">
          <h1 className={`text-xl font-bold ${THEME.text.heading}`}>{title}</h1>
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-[var(--avx-accent-soft)] text-[var(--avx-text-heading)] border border-[var(--avx-accent-border)]">
            <Construction className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
            Under development
          </span>
        </div>
      </div>

      <div className="max-w-3xl mx-auto px-6 py-10 animate-avx-fade-in">
        <Card variant="subtle" className="p-6">
          <p className={`text-sm ${THEME.text.body}`}>{phaseLine}</p>
        </Card>
      </div>
    </div>
  );
}

export function DashboardPage() {
  return (
    <PendingPhasePage
      title="Dashboard"
      phaseLine="Depends on Phase 8 backend telemetry routes (/api/dashboard/stats, /api/dashboard/activity, /api/dashboard/security-events)."
    />
  );
}

export function SandboxPage() {
  return (
    <PendingPhasePage
      title="Sandbox"
      phaseLine="Depends on Phase 8 isolated SQLite backup sandbox routes (/api/sandbox)."
    />
  );
}
