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
      <div className="min-h-screen bg-white flex items-center justify-center">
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
 * Chat-app inspired layout with collapsible left sidebar (#F8FAFC) and pure white main area.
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
    <div className="min-h-screen bg-white text-[#475569] flex">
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
        className={`fixed lg:static inset-y-0 left-0 z-40 flex flex-col bg-[#F8FAFC] border-r border-slate-200 transition-all duration-200 ${
          collapsed ? 'w-20' : 'w-68'
        } ${mobileOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'}`}
      >
        {/* Top brand bar */}
        <div className="flex items-center justify-between gap-2 px-4 py-4 border-b border-slate-200">
          <div className="flex items-center gap-2.5 overflow-hidden">
            <div className="w-9 h-9 rounded-xl bg-[#FEF3C7] border border-amber-300 flex items-center justify-center shrink-0">
              <ShieldCheck className="w-5 h-5 text-[#D97706]" />
            </div>
            {!collapsed && (
              <div className="truncate">
                <span className="text-base font-bold text-[#0F172A] block leading-tight">
                  AgentVaultX
                </span>
                <span className="text-[11px] font-medium text-[#475569] block">
                  DB Access & Audit Gate
                </span>
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={() => setCollapsed((prev) => !prev)}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="hidden lg:inline-flex p-1.5 rounded-xl text-[#475569] hover:text-[#0F172A] hover:bg-slate-200/60 transition-colors"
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
            className="lg:hidden p-1.5 rounded-xl text-[#475569] hover:text-[#0F172A]"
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
                      ? 'bg-[#FEF3C7] text-[#0F172A] font-semibold border border-amber-300/80'
                      : 'text-[#475569] hover:bg-slate-200/60 hover:text-[#0F172A]'
                  }`
                }
              >
                <span className="w-7 h-7 rounded-lg bg-[#FEF3C7]/80 flex items-center justify-center shrink-0">
                  <Icon className="w-4 h-4 text-[#D97706]" />
                </span>
                {!collapsed && <span className="truncate">{item.label}</span>}
              </NavLink>
            );
          })}
        </nav>

        {/* Bottom Account Menu with Username and Logout */}
        <div className="p-3 border-t border-slate-200 bg-white/60">
          <div
            className={`flex items-center ${
              collapsed ? 'flex-col gap-2' : 'justify-between gap-2'
            } px-2.5 py-2 rounded-2xl bg-white border border-slate-200`}
          >
            <div className="flex items-center gap-2.5 min-w-0">
              <div className="w-8 h-8 rounded-xl bg-[#FEF3C7] border border-amber-200 flex items-center justify-center shrink-0">
                <User className="w-4 h-4 text-[#D97706]" />
              </div>
              {!collapsed && (
                <div className="min-w-0">
                  <p
                    data-testid="sidebar-username"
                    className="text-xs font-bold text-[#0F172A] truncate"
                  >
                    {user?.username || ''}
                  </p>
                  <p className="text-[11px] text-[#475569] truncate capitalize">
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
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-xl text-xs font-semibold text-[#0F172A] hover:bg-red-50 hover:text-red-800 transition-colors"
            >
              <LogOut className="w-3.5 h-3.5 text-[#D97706]" />
              {!collapsed && <span>Logout</span>}
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content Column */}
      <div className="flex-1 flex flex-col min-w-0 bg-white">
        {/* Mobile top header */}
        <header className="lg:hidden flex items-center justify-between px-4 py-3 border-b border-slate-200 bg-[#F8FAFC]">
          <button
            type="button"
            onClick={() => setMobileOpen(true)}
            aria-label="Open sidebar"
            className="p-2 rounded-xl text-[#0F172A] hover:bg-slate-200/60"
          >
            <Menu className="w-5 h-5" />
          </button>
          <div className="flex items-center gap-2">
            <div className="w-7 h-7 rounded-lg bg-[#FEF3C7] flex items-center justify-center">
              <ShieldCheck className="w-4 h-4 text-[#D97706]" />
            </div>
            <span className="font-bold text-sm text-[#0F172A]">AgentVaultX</span>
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
