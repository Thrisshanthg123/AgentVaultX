import React, { useState } from 'react';
import { Navigate, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  Bot,
  CheckSquare,
  Database,
  FileSearch,
  FlaskConical,
  LayoutDashboard,
  LogOut,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  Settings,
  Shield,
  ShieldCheck,
  Terminal,
  User,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { THEME } from '../theme';
import { LoadingSpinner } from './ui';

export const NAV_ITEMS = [
  { label: 'Query Console', path: '/', icon: Terminal },
  { label: 'Dashboard', path: '/dashboard', icon: LayoutDashboard },
  { label: 'Agents', path: '/agents', icon: Bot },
  { label: 'Databases', path: '/databases', icon: Database },
  { label: 'Policies', path: '/policies', icon: Shield },
  { label: 'Query Monitor', path: '/query-monitor', icon: Activity },
  { label: 'Sandbox', path: '/sandbox', icon: FlaskConical },
  { label: 'Audit Logs', path: '/audit-logs', icon: FileSearch },
  { label: 'Approval Center', path: '/approvals', icon: CheckSquare },
  { label: 'Settings', path: '/settings', icon: Settings },
];

/**
 * Route guard redirecting unauthenticated users to /login.
 */
export function ProtectedRoute({ children }) {
  const { isAuthenticated, isLoading } = useAuth();
  const location = useLocation();

  if (isLoading) {
    return (
      <div className={`min-h-screen ${THEME.surfaces.page} flex items-center justify-center`}>
        <LoadingSpinner label="Verifying administrator session..." />
      </div>
    );
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" state={{ from: location }} replace />;
  }

  return children ? children : <Outlet />;
}

/**
 * Responsive application layout with collapsible sidebar and main content pane.
 */
export function AppLayout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);

  const handleLogout = async () => {
    await logout();
    navigate('/login', { replace: true });
  };

  return (
    <div className={`min-h-screen ${THEME.surfaces.page} flex`}>
      {/* Mobile backdrop */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-30 bg-slate-900/25 lg:hidden"
          onClick={() => setMobileOpen(false)}
        />
      )}

      {/* Collapsible Left Sidebar */}
      <aside
        aria-label="Sidebar Navigation"
        className={`fixed lg:static inset-y-0 left-0 z-40 flex flex-col bg-[var(--avx-bg-subtle)] border-r border-[var(--avx-border)] transition-all duration-200 ${
          collapsed ? 'w-20' : 'w-68'
        } ${mobileOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'}`}
      >
        {/* Top brand bar */}
        <div className="flex items-center justify-between gap-2 px-4 py-4 border-b border-[var(--avx-border)]">
          <div className="flex items-center gap-2.5 overflow-hidden">
            <div
              className={`w-9 h-9 rounded-xl ${THEME.surfaces.iconBadge} flex items-center justify-center shrink-0`}
            >
              <ShieldCheck className={`w-5 h-5 ${THEME.text.iconAccent}`} />
            </div>
            {!collapsed && (
              <div className="truncate">
                <span className={`text-base font-bold ${THEME.text.heading} block leading-tight`}>
                  AgentVaultX
                </span>
                <span className={`text-[11px] font-medium ${THEME.text.body} block`}>
                  DB Access &amp; Audit Gate
                </span>
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={() => setCollapsed((prev) => !prev)}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className={`hidden lg:inline-flex p-1.5 rounded-xl ${THEME.text.body} hover:bg-slate-200/60 transition-colors`}
          >
            {collapsed ? (
              <PanelLeftOpen className="w-4 h-4" />
            ) : (
              <PanelLeftClose className="w-4 h-4" />
            )}
          </button>

          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            aria-label="Close sidebar"
            className={`lg:hidden p-1.5 rounded-xl ${THEME.text.body}`}
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 overflow-y-auto px-3 py-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.path}
                to={item.path}
                end={item.path === '/'}
                onClick={() => setMobileOpen(false)}
                className={({ isActive }) =>
                  `flex items-center ${
                    collapsed ? 'justify-center px-2' : 'px-3'
                  } gap-3 py-2.5 rounded-xl text-sm font-medium transition-colors ${
                    isActive
                      ? 'bg-[var(--avx-accent-soft)] text-[var(--avx-text-heading)] font-semibold border border-[var(--avx-accent-border)]'
                      : `${THEME.text.body} hover:bg-slate-200/60 hover:text-[var(--avx-text-heading)]`
                  }`
                }
              >
                <span className="w-7 h-7 rounded-lg bg-[var(--avx-accent-soft)]/80 flex items-center justify-center shrink-0">
                  <Icon className={`w-4 h-4 ${THEME.text.iconAccent}`} />
                </span>
                {!collapsed && <span className="truncate">{item.label}</span>}
              </NavLink>
            );
          })}
        </nav>

        {/* Bottom Account Menu with Username and Logout */}
        <div className="p-3 border-t border-[var(--avx-border)] bg-[var(--avx-bg-main)]/60">
          <div
            className={`flex items-center ${
              collapsed ? 'flex-col gap-2' : 'justify-between gap-2'
            } px-2.5 py-2 rounded-2xl ${THEME.surfaces.cardWhite}`}
          >
            <div className="flex items-center gap-2.5 min-w-0">
              <div
                className={`w-8 h-8 rounded-xl ${THEME.surfaces.iconBadge} flex items-center justify-center shrink-0`}
              >
                <User className={`w-4 h-4 ${THEME.text.iconAccent}`} />
              </div>
              {!collapsed && (
                <div className="min-w-0">
                  <p
                    data-testid="sidebar-username"
                    className={`text-xs font-bold ${THEME.text.heading} truncate`}
                  >
                    {user?.username || ''}
                  </p>
                  <p className={`text-[11px] ${THEME.text.body} truncate capitalize`}>
                    {user?.role || ''}
                  </p>
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={handleLogout}
              aria-label="Logout"
              title="Logout"
              className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-xl text-xs font-semibold ${THEME.text.heading} hover:bg-red-50 hover:text-red-800 transition-colors`}
            >
              <LogOut className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
              {!collapsed && <span>Logout</span>}
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content Column */}
      <div className="flex-1 flex flex-col min-w-0 bg-[var(--avx-bg-main)]">
        {/* Mobile top header */}
        <header className="lg:hidden flex items-center justify-between px-4 py-3 border-b border-[var(--avx-border)] bg-[var(--avx-bg-subtle)]">
          <button
            type="button"
            onClick={() => setMobileOpen(true)}
            aria-label="Open sidebar"
            className={`p-2 rounded-xl ${THEME.text.heading} hover:bg-slate-200/60`}
          >
            <Menu className="w-5 h-5" />
          </button>
          <div className="flex items-center gap-2">
            <div className="w-7 h-7 rounded-lg bg-[var(--avx-accent-soft)] flex items-center justify-center">
              <ShieldCheck className={`w-4 h-4 ${THEME.text.iconAccent}`} />
            </div>
            <span className={`font-bold text-sm ${THEME.text.heading}`}>AgentVaultX</span>
          </div>
          <div className="w-8" />
        </header>

        <main className="flex-1 flex flex-col min-h-0 overflow-y-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
