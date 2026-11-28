import React from 'react';
import { Navigate, Route, Routes } from 'react-router-dom';
import { AppLayout, ProtectedRoute } from './components/Layout';
import { EnrollPasskeyPage } from './pages/EnrollPasskeyPage';
import { LoginPage } from './pages/LoginPage';
import { QueryConsolePage } from './pages/QueryConsolePage';
import {
  AgentsPage,
  ApprovalsPage,
  AuditLogsPage,
  DashboardPage,
  DatabasesPage,
  PoliciesPage,
  QueryMonitorPage,
  SandboxPage,
  SettingsPage,
} from './pages/ModulePages';

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/enroll" element={<EnrollPasskeyPage />} />

      <Route element={<ProtectedRoute />}>
        <Route element={<AppLayout />}>
          <Route path="/" element={<QueryConsolePage />} />
          <Route path="/query-console" element={<Navigate to="/" replace />} />
          <Route path="/dashboard" element={<DashboardPage />} />
          <Route path="/agents" element={<AgentsPage />} />
          <Route path="/databases" element={<DatabasesPage />} />
          <Route path="/policies" element={<PoliciesPage />} />
          <Route path="/query-monitor" element={<QueryMonitorPage />} />
          <Route path="/sandbox" element={<SandboxPage />} />
          <Route path="/audit-logs" element={<AuditLogsPage />} />
          <Route path="/approvals" element={<ApprovalsPage />} />
          <Route path="/settings" element={<SettingsPage />} />
        </Route>
      </Route>

      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

export default function App() {
  return <AppRoutes />;
}
