import fs from 'node:fs';
import path from 'node:path';
import React, { useState } from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import App from '../App';
import {
  AUTO_LOGIN_SUPPRESSED_KEY,
  apiClient,
  clearAuthSession,
  getAuthToken,
  setAuthToken,
} from '../api/client';
import { PolicyEngineReplyCard, QueryComposer, UserQueryMessage } from '../components/chat';
import {
  ConfirmDialog,
  DecisionBadge,
  OneTimeSecretModal,
  RiskBadge,
} from '../components/ui';
import { AuthProvider } from '../context/AuthContext';

function renderWithRouter(initialEntries = ['/']) {
  return render(
    <MemoryRouter initialEntries={initialEntries}>
      <AuthProvider>
        <App />
      </AuthProvider>
    </MemoryRouter>
  );
}

function buildJwtWithExp(expEpochSeconds) {
  const header = btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = btoa(
    JSON.stringify({
      jti: 'test-jti-1',
      sub: '1',
      role: 'admin',
      tv: 1,
      exp: expEpochSeconds,
    })
  );
  return `${header}.${payload}.signature`;
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const ADMIN_PROFILE = {
  id: 1,
  username: 'vault_admin',
  role: 'admin',
  is_active: true,
  created_at: '2026-11-28T08:00:00Z',
};

function seedAuthenticatedAdmin() {
  const validJwt = buildJwtWithExp(Math.floor(Date.now() / 1000) + 3600);
  setAuthToken(validJwt);
  return validJwt;
}

describe('AgentVaultX Frontend Suite: Auth Guard, Dev Login, Shared Components, Databases, Policies & Settings', () => {
  beforeEach(() => {
    clearAuthSession();
    window.sessionStorage.clear();
    vi.restoreAllMocks();
  });

  // -------------------------------------------------------------------------
  // 1. Auth Guard, Dev Auto-Login, Logout Suppression, Password Form & Security Scans
  // -------------------------------------------------------------------------

  it('redirects /dashboard (and other protected routes) without a token to /login and removes /enroll & passkey UI', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
      if (url === '/api/auth/methods') {
        return jsonResponse({ dev_login: false, password: false });
      }
      throw new Error(`Unexpected endpoint called: ${url}`);
    });

    for (const protectedPath of ['/dashboard', '/databases', '/policies', '/settings', '/enroll']) {
      const { unmount } = renderWithRouter([protectedPath]);
      expect(
        await screen.findByRole('heading', { name: /Administrator Sign In/i })
      ).toBeInTheDocument();
      expect(await screen.findByTestId('signin-disabled-notice')).toHaveTextContent(
        /Sign-in is disabled/i
      );
      expect(screen.queryByRole('button', { name: /passkey/i })).not.toBeInTheDocument();
      expect(screen.queryByRole('link', { name: /enroll/i })).not.toBeInTheDocument();
      expect(getAuthToken()).toBeNull();
      unmount();
    }
  });

  it('clears expired or /api/auth/me-rejected tokens and redirects to /login', async () => {
    // Expired exp claim
    setAuthToken(buildJwtWithExp(Math.floor(Date.now() / 1000) - 120));
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
      if (url === '/api/auth/methods') {
        return jsonResponse({ dev_login: false, password: false });
      }
      throw new Error(`Unexpected endpoint called: ${url}`);
    });
    const { unmount } = renderWithRouter(['/dashboard']);

    expect(
      await screen.findByRole('heading', { name: /Administrator Sign In/i })
    ).toBeInTheDocument();
    expect(getAuthToken()).toBeNull();
    expect(window.sessionStorage.getItem('agentvaultx_access_token')).toBeNull();
    expect(fetchSpy).not.toHaveBeenCalledWith('/api/auth/me', expect.anything());
    unmount();

    // Non-expired token rejected by GET /api/auth/me (401)
    seedAuthenticatedAdmin();
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
      if (url === '/api/auth/me') {
        return jsonResponse({ detail: 'Invalid or expired authentication token' }, 401);
      }
      if (url === '/api/auth/methods') {
        return jsonResponse({ dev_login: false, password: false });
      }
      throw new Error(`Unexpected endpoint called: ${url}`);
    });

    renderWithRouter(['/policies']);
    expect(
      await screen.findByRole('heading', { name: /Administrator Sign In/i })
    ).toBeInTheDocument();
    expect(getAuthToken()).toBeNull();
  });

  it('auto signs in ONLY when methods say dev_login is true, confirms via /api/auth/me, goes to dashboard, and stops auto sign-in after Logout', async () => {
    const user = userEvent.setup();
    const calledEndpoints = [];
    let devLoginCount = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, options = {}) => {
      const method = options.method || 'GET';
      calledEndpoints.push(`${method} ${url}`);

      if (url === '/api/auth/methods') {
        return jsonResponse({ dev_login: true, password: false });
      }
      if (method === 'POST' && url === '/api/auth/dev-login') {
        devLoginCount += 1;
        return jsonResponse({
          access_token: buildJwtWithExp(Math.floor(Date.now() / 1000) + 3600),
          token_type: 'bearer',
          expires_in: 3600,
        });
      }
      if (url === '/api/auth/me') {
        return jsonResponse(ADMIN_PROFILE);
      }
      if (method === 'POST' && url === '/api/auth/logout') {
        return jsonResponse({ message: 'Successfully logged out' });
      }
      throw new Error(`Unexpected endpoint called: ${method} ${url}`);
    });

    renderWithRouter(['/login']);

    // Automatically signs in via POST /api/auth/dev-login, verifies GET /api/auth/me, and lands on /dashboard
    expect(await screen.findByTestId('sidebar-username')).toHaveTextContent('vault_admin');
    expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeInTheDocument();
    expect(devLoginCount).toBe(1);
    expect(window.sessionStorage.getItem('agentvaultx_access_token')).toBeTruthy();
    expect(window.localStorage.getItem('agentvaultx_access_token')).toBeNull();

    // Clicking Logout sets sessionStorage suppression flag, clears JWT, and stops automatic sign-in
    await user.click(screen.getByRole('button', { name: /Logout/i }));

    await waitFor(() => {
      expect(getAuthToken()).toBeNull();
      expect(window.sessionStorage.getItem('agentvaultx_access_token')).toBeNull();
      expect(window.sessionStorage.getItem(AUTO_LOGIN_SUPPRESSED_KEY)).toBe('1');
    });

    expect(
      await screen.findByRole('heading', { name: /Administrator Sign In/i })
    ).toBeInTheDocument();
    const manualSignInBtn = await screen.findByRole('button', { name: /^Sign in$/i });
    expect(manualSignInBtn).toBeInTheDocument();
    // Auto sign-in did NOT fire again after Logout
    expect(devLoginCount).toBe(1);

    // Clicking the manual "Sign in" button invokes POST /api/auth/dev-login on demand
    await user.click(manualSignInBtn);
    expect(await screen.findByTestId('sidebar-username')).toHaveTextContent('vault_admin');
    expect(devLoginCount).toBe(2);
  });

  it('shows the password form ONLY when dev_login is false and password is true, with empty fields and proper autoComplete', async () => {
    const user = userEvent.setup();
    const calledUrls = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, options = {}) => {
      const method = options.method || 'GET';
      calledUrls.push(`${method} ${url}`);

      if (url === '/api/auth/methods') {
        return jsonResponse({ dev_login: false, password: true });
      }
      if (method === 'POST' && url === '/api/auth/login') {
        return jsonResponse({
          access_token: buildJwtWithExp(Math.floor(Date.now() / 1000) + 3600),
          token_type: 'bearer',
          expires_in: 3600,
        });
      }
      if (url === '/api/auth/me') {
        return jsonResponse(ADMIN_PROFILE);
      }
      throw new Error(`Unexpected endpoint called: ${method} ${url}`);
    });

    renderWithRouter(['/login']);

    const usernameInput = await screen.findByPlaceholderText('Username');
    const passwordInput = screen.getByPlaceholderText('Password');

    expect(usernameInput).toHaveValue('');
    expect(passwordInput).toHaveValue('');
    expect(usernameInput).toHaveAttribute('autocomplete', 'username');
    expect(passwordInput).toHaveAttribute('autocomplete', 'current-password');
    expect(calledUrls).not.toContain('POST /api/auth/dev-login');

    const dynamicUser = ['op', 'erator'].join('_');
    const dynamicPass = ['runtime', 'test', 'secret', '99'].join('-');
    await user.type(usernameInput, dynamicUser);
    await user.type(passwordInput, dynamicPass);
    await user.click(screen.getByRole('button', { name: /^Sign in$/i }));

    expect(await screen.findByTestId('sidebar-username')).toHaveTextContent('vault_admin');
    expect(calledUrls).toContain('POST /api/auth/login');
    expect(calledUrls).toContain('GET /api/auth/me');
  });

  it('shows clear readable errors when backend is not reachable or dev sign-in is refused (never raw errors)', async () => {
    // 1. Backend not reachable
    vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(new TypeError('Failed to fetch'));
    const { unmount } = renderWithRouter(['/login']);

    const netAlert = await screen.findByRole('alert');
    expect(netAlert).toHaveTextContent(/backend not reachable/i);
    unmount();

    // 2. Dev sign-in refused (e.g. 404 or 500 with raw traceback)
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, options = {}) => {
      const method = options.method || 'GET';
      if (url === '/api/auth/methods') {
        return jsonResponse({ dev_login: true, password: false });
      }
      if (method === 'POST' && url === '/api/auth/dev-login') {
        return jsonResponse(
          { detail: 'Traceback (most recent call last): File "auth.py"' },
          403
        );
      }
      throw new Error(`Unexpected endpoint called: ${method} ${url}`);
    });

    renderWithRouter(['/login']);
    const refusedAlert = await screen.findByRole('alert');
    expect(refusedAlert).toHaveTextContent(/Development sign-in was refused/i);
    expect(refusedAlert).not.toHaveTextContent(/Traceback/i);
    expect(getAuthToken()).toBeNull();
  });

  it('API client attaches Bearer JWT, sanitizes stack traces, and clears session on 401', async () => {
    const token = seedAuthenticatedAdmin();
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(jsonResponse({ ok: true }))
      .mockResolvedValueOnce(
        jsonResponse(
          { detail: 'Traceback (most recent call last):\n  File "app/routes.py", line 9' },
          500
        )
      )
      .mockResolvedValueOnce(jsonResponse({ detail: 'Token revoked' }, 401));

    const okRes = await apiClient.get('/api/auth/me');
    expect(okRes).toEqual({ ok: true });
    expect(fetchSpy.mock.calls[0][1].headers.get('Authorization')).toBe(`Bearer ${token}`);

    await expect(apiClient.get('/api/databases')).rejects.toThrow(
      /An unexpected server error occurred/i
    );

    await expect(apiClient.get('/api/auth/me')).rejects.toThrow(/Token revoked/i);
    expect(getAuthToken()).toBeNull();
  });

  it('verifies zero hardcoded credentials, localStorage writes, passkey UI, or /enroll routes in frontend/src', () => {
    const srcRoot = path.resolve(process.cwd(), 'src');
    const sourceFiles = [];

    function collectFiles(dir) {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          if (entry.name !== 'test') {
            collectFiles(fullPath);
          }
        } else if (entry.name.endsWith('.js') || entry.name.endsWith('.jsx')) {
          sourceFiles.push(fullPath);
        }
      }
    }

    collectFiles(srcRoot);
    expect(sourceFiles.length).toBeGreaterThan(0);

    const forbiddenPatterns = [
      new RegExp(['default', 'Value\\s*='].join(''), 'i'),
      new RegExp(['import\\.meta\\.env\\.', 'VITE_'].join(''), 'i'),
      new RegExp(['localStorage', '\\.setItem'].join(''), 'i'),
      new RegExp(['demo', 'credentials'].join('\\s+'), 'i'),
      new RegExp(['default', 'login'].join('\\s+'), 'i'),
      new RegExp(['skip', 'Auth'].join(''), 'i'),
      new RegExp(['mock', 'Auth'].join(''), 'i'),
      new RegExp(['@simplewebauthn', '/browser'].join(''), 'i'),
      new RegExp(['/enroll'].join(''), 'i'),
      new RegExp(['Sign in with ', 'passkey'].join(''), 'i'),
      new RegExp('@(?:gmail|yahoo|outlook|hotmail|agentvaultx)\\.', 'i'),
    ];

    for (const filePath of sourceFiles) {
      const content = fs.readFileSync(filePath, 'utf8');
      for (const pattern of forbiddenPatterns) {
        expect(content, `Forbidden pattern ${pattern} in ${filePath}`).not.toMatch(pattern);
      }
    }
  });

  // -------------------------------------------------------------------------
  // 2. Databases Page (/databases): Loading, Empty, Error+Retry, Data, Test, Pagination & Delete Confirm
  // -------------------------------------------------------------------------

  it('Databases page handles loading, error with retry, empty state, create, test connection, pagination, and confirmed delete', async () => {
    const user = userEvent.setup();
    seedAuthenticatedAdmin();

    const dbRow1 = {
      id: 1,
      name: 'delivery-demo',
      description: 'Protected online delivery SQLite database',
      database_type: 'sqlite',
      sensitive_tables: ['customers', 'payments', 'drivers'],
      is_active: true,
      created_at: '2026-11-28T10:15:00Z',
      updated_at: '2026-11-28T10:15:00Z',
    };

    let listAttempt = 0;
    let isDeleted = false;
    const requestedUrls = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, options = {}) => {
      const method = options.method || 'GET';
      requestedUrls.push(`${method} ${url}`);

      if (url === '/api/auth/me') {
        return jsonResponse(ADMIN_PROFILE);
      }

      if (method === 'GET' && url.startsWith('/api/databases')) {
        listAttempt += 1;
        // 1st attempt: simulate server error -> error state + retry
        if (listAttempt === 1) {
          return jsonResponse({ detail: 'Temporary database metadata read failure.' }, 503);
        }
        // 2nd attempt (after Retry) or after deletion: empty state
        if (listAttempt === 2 || isDeleted) {
          return jsonResponse({ items: [], total: 0, skip: 0, limit: 10 });
        }
        // Page 2 (skip=10)
        if (url.includes('skip=10')) {
          return jsonResponse({
            items: [
              {
                ...dbRow1,
                id: 11,
                name: 'warehouse-replica',
                sensitive_tables: [],
              },
            ],
            total: 11,
            skip: 10,
            limit: 10,
          });
        }
        return jsonResponse({ items: [dbRow1], total: 11, skip: 0, limit: 10 });
      }

      if (method === 'POST' && url === '/api/databases/test') {
        const body = JSON.parse(options.body);
        if (body.database_connection_id === 1 || body.connection_url) {
          return jsonResponse({
            reachable: true,
            database_type: 'sqlite',
            tables_detected: ['customers', 'orders', 'refunds'],
            message: 'Connected successfully (3 tables detected).',
          });
        }
      }

      if (method === 'POST' && url === '/api/databases') {
        return jsonResponse(dbRow1, 201);
      }

      if (method === 'DELETE' && url === '/api/databases/1') {
        isDeleted = true;
        return jsonResponse({ message: "Database connection 'delivery-demo' deleted." });
      }

      throw new Error(`Unexpected request: ${method} ${url}`);
    });

    renderWithRouter(['/databases']);

    // Loading state appears initially
    expect(await screen.findByRole('heading', { name: 'Databases' })).toBeInTheDocument();

    // 1. Error state + Retry
    const errorAlert = await screen.findByRole('alert');
    expect(errorAlert).toHaveTextContent(/Temporary database metadata read failure/i);
    await user.click(within(errorAlert).getByRole('button', { name: /Retry/i }));

    // 2. Empty state
    expect(
      await screen.findByText(/No target databases registered/i)
    ).toBeInTheDocument();

    // 3. Open Add Database modal, test validation + candidate test + save
    await user.click(screen.getAllByRole('button', { name: /Add Database/i })[0]);
    const modal = await screen.findByRole('dialog', { name: /Register Target Database/i });

    // Submit empty -> client validation errors
    await user.click(within(modal).getByRole('button', { name: /Save Connection/i }));
    expect(await within(modal).findByText(/Database name is required/i)).toBeInTheDocument();

    await user.type(within(modal).getByLabelText(/Connection Name/i), 'delivery-demo');
    await user.type(
      within(modal).getByLabelText(/Connection URL/i),
      'sqlite:///./data/delivery_demo.db'
    );
    await user.type(
      within(modal).getByLabelText(/Sensitive Tables/i),
      'customers, payments, drivers'
    );

    await user.click(within(modal).getByRole('button', { name: /Test connection/i }));
    expect(await screen.findByTestId('candidate-test-result')).toHaveTextContent(
      /Connection Verified/i
    );

    await user.click(within(modal).getByRole('button', { name: /Save Connection/i }));

    // 4. Data state: row rendered without exposing connection URL
    expect(await screen.findByText('delivery-demo')).toBeInTheDocument();
    expect(screen.queryByText(/delivery_demo\.db/i)).not.toBeInTheDocument();

    // 5. Row "Test connection" button calls POST /api/databases/test
    await user.click(
      screen.getByRole('button', { name: /Test connection for delivery-demo/i })
    );
    const probeBanner = await screen.findByTestId('database-test-banner');
    expect(probeBanner).toHaveTextContent(/CONNECTED/i);
    expect(probeBanner).toHaveTextContent(/Connected successfully \(3 tables detected\)/i);

    // 6. Pagination sends skip=10&limit=10 on Next
    await user.click(screen.getByRole('button', { name: /Next/i }));
    expect(await screen.findByText('warehouse-replica')).toBeInTheDocument();
    expect(requestedUrls).toContain('GET /api/databases?skip=10&limit=10');

    await user.click(screen.getByRole('button', { name: /Previous/i }));
    expect(await screen.findByText('delivery-demo')).toBeInTheDocument();

    // 7. Delete requires confirmation dialog before calling DELETE
    await user.click(screen.getByRole('button', { name: /Delete database delivery-demo/i }));
    const confirmModal = await screen.findByRole('dialog', {
      name: /Delete Database Connection/i,
    });
    expect(requestedUrls).not.toContain('DELETE /api/databases/1');

    // Cancel does not delete
    await user.click(within(confirmModal).getByRole('button', { name: /Cancel/i }));
    expect(requestedUrls).not.toContain('DELETE /api/databases/1');

    // Re-open and confirm delete
    await user.click(screen.getByRole('button', { name: /Delete database delivery-demo/i }));
    const confirmModal2 = await screen.findByRole('dialog', {
      name: /Delete Database Connection/i,
    });
    await user.click(
      within(confirmModal2).getByRole('button', { name: /Delete Connection/i })
    );

    await waitFor(() => {
      expect(requestedUrls).toContain('DELETE /api/databases/1');
    });
  });

  // -------------------------------------------------------------------------
  // 3. Policies Page (/policies): Loading, Empty, Error, Data, Plain-Language Summary, Filters, Pagination, Create/Edit & Delete
  // -------------------------------------------------------------------------

  it('Policies page renders plain-language summaries, sends filter/pagination params, creates/edits policies, and confirms delete', async () => {
    const user = userEvent.setup();
    seedAuthenticatedAdmin();

    let policyItem = {
      id: 7,
      name: 'refund-agent-approval-gate',
      description: 'Require approval for high refunds',
      agent_id: 2,
      database_connection_id: 1,
      effect: 'REQUIRE_APPROVAL',
      priority: 300,
      allowed_operations: ['UPDATE'],
      target_tables: ['refunds'],
      conditions: { column: 'amount', operator: 'gt', value: 100 },
      is_active: true,
      created_at: '2026-11-28T11:00:00Z',
      updated_at: '2026-11-28T11:00:00Z',
    };

    let fetchCount = 0;
    const policyRequests = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, options = {}) => {
      const method = options.method || 'GET';
      policyRequests.push(`${method} ${url}`);

      if (url === '/api/auth/me') {
        return jsonResponse(ADMIN_PROFILE);
      }

      if (method === 'GET' && url.startsWith('/api/policies')) {
        fetchCount += 1;
        if (fetchCount === 1) {
          return jsonResponse({ detail: 'Failed to query policy store.' }, 500);
        }
        if (fetchCount === 2) {
          return jsonResponse({ items: [], total: 0, skip: 0, limit: 10 });
        }
        return jsonResponse({
          items: [policyItem],
          total: 12,
          skip: url.includes('skip=10') ? 10 : 0,
          limit: 10,
        });
      }

      if (method === 'POST' && url === '/api/policies') {
        const payload = JSON.parse(options.body);
        policyItem = {
          ...policyItem,
          ...payload,
          id: 7,
          created_at: '2026-11-28T11:00:00Z',
          updated_at: '2026-11-28T11:00:00Z',
        };
        return jsonResponse(policyItem, 201);
      }

      if (method === 'PUT' && url === '/api/policies/7') {
        const payload = JSON.parse(options.body);
        policyItem = { ...policyItem, ...payload };
        return jsonResponse(policyItem, 200);
      }

      if (method === 'DELETE' && url === '/api/policies/7') {
        return jsonResponse({ message: 'Deleted' }, 200);
      }

      throw new Error(`Unexpected endpoint: ${method} ${url}`);
    });

    renderWithRouter(['/policies']);

    // 1. Error state + Retry
    const errBox = await screen.findByRole('alert');
    expect(errBox).toHaveTextContent(/Failed to query policy store/i);
    await user.click(within(errBox).getByRole('button', { name: /Retry/i }));

    // 2. Empty state -> Create Policy
    expect(await screen.findByText(/No policies matched/i)).toBeInTheDocument();
    await user.click(screen.getAllByRole('button', { name: /Create Policy/i })[0]);

    const createDialog = await screen.findByRole('dialog', { name: /Create Policy/i });
    await user.type(
      within(createDialog).getByLabelText(/Policy Name/i),
      'refund-agent-approval-gate'
    );
    await user.selectOptions(
      within(createDialog).getByLabelText(/^Effect/i),
      'REQUIRE_APPROVAL'
    );
    const prioInput = within(createDialog).getByLabelText(/Priority/i);
    await user.clear(prioInput);
    await user.type(prioInput, '300');
    await user.type(within(createDialog).getByLabelText(/Agent ID/i), '2');
    // Uncheck default SELECT, check UPDATE
    await user.click(within(createDialog).getByRole('checkbox', { name: 'SELECT' }));
    await user.click(within(createDialog).getByRole('checkbox', { name: 'UPDATE' }));
    await user.type(within(createDialog).getByLabelText(/Target Tables/i), 'refunds');
    await user.type(within(createDialog).getByLabelText(/Column Name/i), 'amount');
    await user.type(within(createDialog).getByLabelText(/Threshold Value/i), '100');

    await user.click(within(createDialog).getByRole('button', { name: /Create Policy/i }));

    // 3. Data state + Plain-language summary rendered
    expect(await screen.findByText('refund-agent-approval-gate')).toBeInTheDocument();
    const summaryEl = screen.getByTestId('policy-summary-7');
    expect(summaryEl).toHaveTextContent(
      /Requires admin approval for Agent #2 to run UPDATE on refunds \(when amount > 100\) \[priority 300\]\./i
    );
    expect(screen.getByTestId('badge-require_approval')).toHaveTextContent(
      'REQUIRE_APPROVAL'
    );

    // 4. Filters send exact query parameters
    await user.selectOptions(
      screen.getByLabelText(/Filter by Effect/i),
      'REQUIRE_APPROVAL'
    );
    await user.type(screen.getByLabelText(/Filter by Agent ID/i), '2');

    await waitFor(() => {
      expect(policyRequests).toContain(
        'GET /api/policies?skip=0&limit=10&agent_id=2&effect=REQUIRE_APPROVAL'
      );
    });

    // 5. Pagination preserves active filters
    await user.click(screen.getByRole('button', { name: /Next/i }));
    await waitFor(() => {
      expect(policyRequests).toContain(
        'GET /api/policies?skip=10&limit=10&agent_id=2&effect=REQUIRE_APPROVAL'
      );
    });

    // 6. Edit policy priority via PUT /api/policies/7
    await user.click(
      screen.getByRole('button', { name: /Edit policy refund-agent-approval-gate/i })
    );
    const editDialog = await screen.findByRole('dialog', {
      name: /Edit Policy: refund-agent-approval-gate/i,
    });
    const editPrio = within(editDialog).getByLabelText(/Priority/i);
    await user.clear(editPrio);
    await user.type(editPrio, '450');
    await user.click(within(editDialog).getByRole('button', { name: /Save Changes/i }));

    await waitFor(() => {
      expect(policyRequests).toContain('PUT /api/policies/7');
    });
    expect(await screen.findByTestId('policy-summary-7')).toHaveTextContent(/priority 450/i);

    // 7. Delete requires confirmation
    await user.click(
      screen.getByRole('button', { name: /Delete policy refund-agent-approval-gate/i })
    );
    const delConfirm = await screen.findByRole('dialog', {
      name: /Delete Access-Control Policy/i,
    });
    expect(policyRequests).not.toContain('DELETE /api/policies/7');

    await user.click(within(delConfirm).getByRole('button', { name: /Delete Policy/i }));
    await waitFor(() => {
      expect(policyRequests).toContain('DELETE /api/policies/7');
    });
  });

  // -------------------------------------------------------------------------
  // 4. Settings Page (/settings): /api/auth/me + /health Live Status & Error Retry
  // -------------------------------------------------------------------------

  it('Settings page renders /api/auth/me profile and handles /health error retry and healthy state', async () => {
    const user = userEvent.setup();
    seedAuthenticatedAdmin();
    let healthAttempt = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
      if (url === '/api/auth/me') {
        return jsonResponse(ADMIN_PROFILE);
      }
      if (url === '/health') {
        healthAttempt += 1;
        if (healthAttempt === 1) {
          return jsonResponse({ detail: 'Service unavailable' }, 503);
        }
        return jsonResponse({
          status: 'healthy',
          service: 'AgentVaultX',
          environment: 'development',
          database: 'connected',
          timestamp: '2026-11-28T12:30:00Z',
        });
      }
      throw new Error(`Unexpected endpoint: ${url}`);
    });

    renderWithRouter(['/settings']);

    expect(await screen.findByTestId('settings-username')).toHaveTextContent('vault_admin');

    // First /health attempt failed -> error alert with Retry
    const healthCard = screen.getByTestId('settings-health-card');
    const healthAlert = await within(healthCard).findByRole('alert');
    await user.click(within(healthAlert).getByRole('button', { name: /Retry/i }));

    expect(await screen.findByTestId('settings-health-status')).toHaveTextContent('HEALTHY');
    expect(screen.getByTestId('settings-health-env')).toHaveTextContent('development');
    expect(screen.getByTestId('settings-health-db')).toHaveTextContent('CONNECTED');
  });

  // -------------------------------------------------------------------------
  // 5. Unbuilt Pages Stay "Under development" Without Calling Non-Existent Endpoints
  // -------------------------------------------------------------------------

  it('keeps unbuilt modules as Under development and never calls non-existent endpoints', async () => {
    seedAuthenticatedAdmin();
    const calledUrls = [];

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
      calledUrls.push(url);
      if (url === '/api/auth/me') {
        return jsonResponse(ADMIN_PROFILE);
      }
      throw new Error(`Called unbuilt endpoint: ${url}`);
    });

    const pendingRoutes = [
      ['/', 'Query Console'],
      ['/dashboard', 'Dashboard'],
      ['/agents', 'Agents'],
      ['/query-monitor', 'Query Monitor'],
      ['/sandbox', 'Sandbox'],
      ['/audit-logs', 'Audit Logs'],
      ['/approvals', 'Approval Center'],
    ];

    for (const [routePath, headingText] of pendingRoutes) {
      const { unmount } = renderWithRouter([routePath]);
      expect(
        await screen.findByRole('heading', { name: headingText })
      ).toBeInTheDocument();
      expect(screen.getByText('Under development')).toBeInTheDocument();
      unmount();
    }

    expect(calledUrls.every((u) => u === '/api/auth/me')).toBe(true);
  });

  // -------------------------------------------------------------------------
  // 6. Shared Components: One-Time API Key Modal, ConfirmDialog (Revoke/Approve/Reject) & Badges
  // -------------------------------------------------------------------------

  it('OneTimeSecretModal displays an API key once and permanently purges it on close so it cannot reopen', async () => {
    const user = userEvent.setup();

    function EphemeralKeyHarness() {
      const [ephemeralKey, setEphemeralKey] = useState('avx_ephemeral_test_secret_9911');
      return (
        <div>
          <span data-testid="key-present-flag">{ephemeralKey ? 'present' : 'purged'}</span>
          <OneTimeSecretModal
            secretValue={ephemeralKey}
            onClose={() => setEphemeralKey(null)}
          />
        </div>
      );
    }

    render(<EphemeralKeyHarness />);

    expect(screen.getByTestId('one-time-secret-value')).toHaveTextContent(
      'avx_ephemeral_test_secret_9911'
    );
    expect(screen.getByText(/shown only once/i)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /I have copied this key/i }));

    expect(screen.queryByTestId('one-time-secret-value')).not.toBeInTheDocument();
    expect(screen.queryByText('avx_ephemeral_test_secret_9911')).not.toBeInTheDocument();
    expect(screen.getByTestId('key-present-flag')).toHaveTextContent('purged');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('ConfirmDialog requires confirmation for revoke, approve, and reject actions with exact SQL preview and review note', async () => {
    const user = userEvent.setup();
    const onRevoke = vi.fn();
    const onApprove = vi.fn();
    const onReject = vi.fn();

    const { rerender } = render(
      <ConfirmDialog
        isOpen={true}
        onClose={() => {}}
        onConfirm={onRevoke}
        title="Revoke Agent API Key"
        description="Revoke active key immediately?"
        confirmLabel="Revoke Key"
      />
    );
    expect(onRevoke).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: /Revoke Key/i }));
    expect(onRevoke).toHaveBeenCalledTimes(1);

    const exactSql = 'UPDATE refunds SET amount = ? WHERE id = ?';
    rerender(
      <ConfirmDialog
        isOpen={true}
        onClose={() => {}}
        onConfirm={onApprove}
        title="Approve Pending Query"
        description="Confirm execution of this approved query."
        sqlPreview={exactSql}
        showNoteInput={true}
        confirmVariant="primary"
        confirmLabel="Approve Query"
      />
    );
    expect(screen.getByText(exactSql)).toBeInTheDocument();
    await user.type(screen.getByLabelText(/Review Note/i), 'Verified order ticket #44');
    await user.click(screen.getByRole('button', { name: /Approve Query/i }));
    expect(onApprove).toHaveBeenCalledWith('Verified order ticket #44');

    rerender(
      <ConfirmDialog
        isOpen={true}
        onClose={() => {}}
        onConfirm={onReject}
        title="Reject Pending Query"
        description="Reject this query request."
        sqlPreview={exactSql}
        showNoteInput={true}
        confirmLabel="Reject Query"
      />
    );
    await user.type(screen.getByLabelText(/Review Note/i), 'Amount exceeds refund policy');
    await user.click(screen.getByRole('button', { name: /Reject Query/i }));
    expect(onReject).toHaveBeenCalledWith('Amount exceeds refund policy');
  });

  it('renders semantic DecisionBadge, RiskBadge, and chat components cleanly', () => {
    render(
      <>
        <DecisionBadge decision="ALLOW" />
        <DecisionBadge decision="BLOCK" />
        <DecisionBadge decision="REQUIRE_APPROVAL" />
        <RiskBadge category="CRITICAL" score={95} />
        <QueryComposer disabled={true} />
        <UserQueryMessage
          sql="SELECT id FROM orders WHERE id = ?;"
          agentName="support-agent"
          databaseName="delivery-demo"
        />
        <PolicyEngineReplyCard
          decision="ALLOW"
          riskCategory="LOW"
          riskScore={0}
          triggeredPolicy="support-orders-read"
          reason="Allowed by policy."
          timingMs={3}
        />
      </>
    );

    expect(screen.getAllByTestId('badge-allow').length).toBeGreaterThanOrEqual(1);
    expect(screen.getByTestId('badge-block')).toHaveTextContent('BLOCK');
    expect(screen.getByTestId('badge-require_approval')).toHaveTextContent(
      'REQUIRE_APPROVAL'
    );
    expect(screen.getByTestId('badge-critical')).toHaveTextContent('CRITICAL (95)');
    expect(
      screen.getByTestId('composer-under-development-notice')
    ).toHaveTextContent(/under development \(Phase 6\)/i);
  });
});
