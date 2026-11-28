import React from 'react';
import { Construction, User } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { Badge, Card } from '../components/ui';

/**
 * Minimal page template for every module whose backend routes do not exist yet:
 * Strictly renders a header + "Under development" badge + a short line naming
 * the backend phase it depends on. Zero tables, zero stat cards, zero dead buttons.
 */
function PendingPhasePage({ title, phaseLine }) {
  return (
    <div className="flex-1 bg-white">
      <div className="border-b border-slate-200 bg-[#F8FAFC] px-6 py-5">
        <div className="max-w-5xl mx-auto flex items-center justify-between gap-4 flex-wrap">
          <h1 className="text-xl font-bold text-[#0F172A]">{title}</h1>
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-[#FEF3C7] text-[#0F172A] border border-amber-300">
            <Construction className="w-3.5 h-3.5 text-[#D97706]" />
            Under development
          </span>
        </div>
      </div>

      <div className="max-w-3xl mx-auto px-6 py-10 animate-avx-fade-in">
        <Card variant="subtle" className="p-6">
          <p className="text-sm text-[#475569]">{phaseLine}</p>
        </Card>
      </div>
    </div>
  );
}

export function DashboardPage() {
  return (
    <PendingPhasePage
      title="Dashboard"
      phaseLine="Depends on Phase 6–10 backend telemetry routes (/api/dashboard/stats, /api/dashboard/activity, /api/dashboard/security-events)."
    />
  );
}

export function AgentsPage() {
  return (
    <PendingPhasePage
      title="Agents"
      phaseLine="Depends on Phase 6 backend agent management and API key routes (/api/agents)."
    />
  );
}

export function DatabasesPage() {
  return (
    <PendingPhasePage
      title="Databases"
      phaseLine="Depends on Phase 3A (demo delivery database completion) and Phase 6 database connection routes (/api/databases)."
    />
  );
}

export function PoliciesPage() {
  return (
    <PendingPhasePage
      title="Policies"
      phaseLine="Depends on Phase 5 Policy & Risk Engine and backend policy routes (/api/policies)."
    />
  );
}

export function QueryMonitorPage() {
  return (
    <PendingPhasePage
      title="Query Monitor"
      phaseLine="Depends on Phase 4 SQL Validator and Phase 6 query evaluation routes (/api/queries)."
    />
  );
}

export function SandboxPage() {
  return (
    <PendingPhasePage
      title="Sandbox"
      phaseLine="Depends on Phase 8 isolated SQLite backup sandbox routes (/api/sandbox/simulate, /api/sandbox/sessions)."
    />
  );
}

export function AuditLogsPage() {
  return (
    <PendingPhasePage
      title="Audit Logs"
      phaseLine="Depends on Phase 6 audit log query routes (/api/audit-logs)."
    />
  );
}

export function ApprovalsPage() {
  return (
    <PendingPhasePage
      title="Approval Center"
      phaseLine="Depends on Phase 7 backend-enforced approval workflow routes (/api/approvals)."
    />
  );
}

/**
 * Settings Page: Functional!
 * Populated exclusively from the existing backend endpoint GET /api/auth/me.
 * No non-functional controls or buttons.
 */
export function SettingsPage() {
  const { user } = useAuth();

  return (
    <div className="flex-1 bg-white">
      <div className="border-b border-slate-200 bg-[#F8FAFC] px-6 py-5">
        <div className="max-w-5xl mx-auto">
          <h1 className="text-xl font-bold text-[#0F172A]">Settings</h1>
          <p className="text-sm text-[#475569] mt-0.5">
            Authenticated administrator profile from GET /api/auth/me.
          </p>
        </div>
      </div>

      <div className="max-w-3xl mx-auto px-6 py-8 animate-avx-fade-in">
        <Card variant="subtle" className="p-6">
          <div className="flex items-center gap-3.5 pb-4 mb-4 border-b border-slate-200">
            <div className="w-11 h-11 rounded-2xl bg-[#FEF3C7] border border-amber-300 flex items-center justify-center">
              <User className="w-5 h-5 text-[#D97706]" />
            </div>
            <div>
              <h2 className="text-base font-bold text-[#0F172A]">
                Administrator Account
              </h2>
              <p className="text-xs text-[#475569]">
                Live profile returned by /api/auth/me
              </p>
            </div>
          </div>

          <dl className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-sm">
            <div className="p-3.5 rounded-xl bg-white border border-slate-200">
              <dt className="text-xs font-semibold uppercase text-[#475569]">Administrator</dt>
              <dd data-testid="settings-username" className="text-[#0F172A] font-bold mt-1">
                {user?.username || '—'}
              </dd>
            </div>
            <div className="p-3.5 rounded-xl bg-white border border-slate-200">
              <dt className="text-xs font-semibold uppercase text-[#475569]">Role</dt>
              <dd className="mt-1">
                <Badge variant="REQUIRE_APPROVAL">{user?.role || '—'}</Badge>
              </dd>
            </div>
            <div className="p-3.5 rounded-xl bg-white border border-slate-200">
              <dt className="text-xs font-semibold uppercase text-[#475569]">Account Status</dt>
              <dd className="mt-1">
                <Badge variant={user?.is_active !== false ? 'ALLOW' : 'BLOCK'}>
                  {user?.is_active !== false ? 'ACTIVE' : 'INACTIVE'}
                </Badge>
              </dd>
            </div>
          </dl>
        </Card>
      </div>
    </div>
  );
}
