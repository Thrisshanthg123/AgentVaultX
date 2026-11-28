import fs from 'node:fs';
import path from 'node:path';
import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';
import {
  apiClient,
  clearAuthSession,
  getAuthToken,
  setAuthToken,
} from '../api/client';
import { PolicyEngineReplyCard, QueryComposer, UserQueryMessage } from '../components/chat';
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
      exp: expEpochSeconds,
    })
  );
  return `${header}.${payload}.signature`;
}

describe('Frontend Authentication, Zero Hardcoded Credentials & Phase Alignment Suite', () => {
  beforeEach(() => {
    clearAuthSession();
    vi.restoreAllMocks();
  });

  it('login page fields start strictly empty on load with neutral placeholders and autoComplete="off"', async () => {
    renderWithRouter(['/login']);

    const usernameInput = await screen.findByLabelText(/Username/i);
    const passwordInput = screen.getByLabelText(/Password/i);

    expect(usernameInput).toHaveValue('');
    expect(passwordInput).toHaveValue('');
    expect(usernameInput.defaultValue).toBe('');
    expect(passwordInput.defaultValue).toBe('');
    expect(usernameInput).toHaveAttribute('placeholder', 'Username');
    expect(passwordInput).toHaveAttribute('placeholder', 'Password');
    expect(usernameInput).toHaveAttribute('autoComplete', 'off');
    expect(passwordInput).toHaveAttribute('autoComplete', 'off');
    expect(
      screen.queryByText(new RegExp(['demo', 'credentials'].join('\\s+'), 'i'))
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText(new RegExp(['default', 'login'].join('\\s+'), 'i'))
    ).not.toBeInTheDocument();
    expect(
      screen.queryByText(new RegExp(['remember', 'me'].join('\\s+'), 'i'))
    ).not.toBeInTheDocument();
  });

  it('opening /dashboard without a token redirects to /login', async () => {
    renderWithRouter(['/dashboard']);

    expect(
      await screen.findByRole('heading', { name: /Administrator Sign In/i })
    ).toBeInTheDocument();
    expect(getAuthToken()).toBeNull();
  });

  it('an invalid or expired token clears sessionStorage and redirects to /login', async () => {
    // Case A: Expired JWT exp claim never authenticates and is purged immediately
    const expiredJwt = buildJwtWithExp(Math.floor(Date.now() / 1000) - 120);
    setAuthToken(expiredJwt);

    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    const { unmount } = renderWithRouter(['/dashboard']);

    expect(
      await screen.findByRole('heading', { name: /Administrator Sign In/i })
    ).toBeInTheDocument();
    expect(getAuthToken()).toBeNull();
    expect(window.sessionStorage.getItem('agentvaultx_access_token')).toBeNull();
    expect(fetchSpy).not.toHaveBeenCalled();
    unmount();

    // Case B: Non-expired token rejected by GET /api/auth/me (401) clears token and redirects to /login
    const validLookingJwt = buildJwtWithExp(Math.floor(Date.now() / 1000) + 3600);
    setAuthToken(validLookingJwt);
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(JSON.stringify({ detail: 'Invalid or expired authentication token' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      })
    );

    renderWithRouter(['/dashboard']);

    expect(
      await screen.findByRole('heading', { name: /Administrator Sign In/i })
    ).toBeInTheDocument();
    expect(getAuthToken()).toBeNull();
    expect(window.sessionStorage.getItem('agentvaultx_access_token')).toBeNull();
  });

  it('logs in ONLY when both POST /api/auth/login and GET /api/auth/me succeed, and renders real /me data on Settings', async () => {
    const user = userEvent.setup();
    const calledUrls = [];
    const runtimeUser = `op_${Date.now()}`;
    const runtimeSecret = `pw_${Date.now()}_valid`;

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
      calledUrls.push(url);
      if (url === '/api/auth/login') {
        return new Response(
          JSON.stringify({
            access_token: buildJwtWithExp(Math.floor(Date.now() / 1000) + 3600),
            token_type: 'bearer',
            expires_in: 3600,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url === '/api/auth/me') {
        return new Response(
          JSON.stringify({
            id: 1,
            username: runtimeUser,
            email: `${runtimeUser}@example.test`,
            role: 'admin',
            is_active: true,
            created_at: '2026-11-28T08:00:00Z',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      throw new Error(`Unexpected call to unbuilt endpoint: ${url}`);
    });

    renderWithRouter(['/login']);

    await user.type(screen.getByLabelText(/Username/i), runtimeUser);
    await user.type(screen.getByLabelText(/Password/i), runtimeSecret);
    await user.click(screen.getByRole('button', { name: /Sign In/i }));

    expect(await screen.findByTestId('sidebar-username')).toHaveTextContent(
      runtimeUser
    );
    expect(window.sessionStorage.getItem('agentvaultx_access_token')).toBeTruthy();
    expect(window.localStorage.getItem('agentvaultx_access_token')).toBeNull();

    await user.click(screen.getByRole('link', { name: /Settings/i }));
    expect(await screen.findByTestId('settings-username')).toHaveTextContent(
      runtimeUser
    );
    expect(screen.getByTestId('settings-email')).toHaveTextContent(
      `${runtimeUser}@example.test`
    );
    expect(calledUrls).toEqual(['/api/auth/login', '/api/auth/me']);
  });

  it('rejects a wrong password with 401 and keeps session empty', async () => {
    const user = userEvent.setup();
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(JSON.stringify({ detail: 'Invalid username or password' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      })
    );

    renderWithRouter(['/login']);

    await user.type(screen.getByLabelText(/Username/i), 'unknown_operator');
    await user.type(screen.getByLabelText(/Password/i), `wrong_${Date.now()}`);
    await user.click(screen.getByRole('button', { name: /Sign In/i }));

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(
      /Invalid username or password\. Please verify your credentials and try again\./i
    );
    expect(getAuthToken()).toBeNull();
    expect(window.sessionStorage.getItem('agentvaultx_access_token')).toBeNull();
  });

  it('clears the session in memory and sessionStorage on logout via POST /api/auth/logout', async () => {
    const user = userEvent.setup();
    setAuthToken(buildJwtWithExp(Math.floor(Date.now() / 1000) + 3600));

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
      if (url === '/api/auth/me') {
        return new Response(
          JSON.stringify({
            id: 1,
            username: 'verified_operator',
            email: 'verified_operator@example.test',
            role: 'admin',
            is_active: true,
            created_at: '2026-11-28T08:00:00Z',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url === '/api/auth/logout') {
        return new Response(JSON.stringify({ message: 'Successfully logged out' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      throw new Error(`Unexpected endpoint: ${url}`);
    });

    renderWithRouter(['/settings']);
    expect(await screen.findByTestId('settings-username')).toHaveTextContent(
      'verified_operator'
    );

    await user.click(screen.getByRole('button', { name: /Logout/i }));

    await waitFor(() => {
      expect(getAuthToken()).toBeNull();
      expect(window.sessionStorage.getItem('agentvaultx_access_token')).toBeNull();
    });

    expect(
      await screen.findByRole('heading', { name: /Administrator Sign In/i })
    ).toBeInTheDocument();
  });

  it('API client attaches the Bearer JWT token and clears session on 401', async () => {
    const sampleToken = buildJwtWithExp(Math.floor(Date.now() / 1000) + 3600);
    setAuthToken(sampleToken);

    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ detail: 'Invalid or expired authentication token' }), {
          status: 401,
          headers: { 'Content-Type': 'application/json' },
        })
      );

    const data = await apiClient.get('/api/auth/me');
    expect(data).toEqual({ ok: true });

    const [, requestOptions] = fetchSpy.mock.calls[0];
    expect(requestOptions.headers.get('Authorization')).toBe(`Bearer ${sampleToken}`);

    await expect(apiClient.get('/api/auth/me')).rejects.toThrow(/Invalid or expired/i);
    expect(getAuthToken()).toBeNull();
    expect(window.sessionStorage.getItem('agentvaultx_access_token')).toBeNull();
  });

  it('confirms zero hardcoded credential strings, Vite env credential vars, or localStorage auth writes exist in frontend/src', () => {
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
      new RegExp('autoComplete=["\'](?:user' + 'name|current-pass' + 'word|on)["\']', 'i'),
      new RegExp('@(?:gmail|yahoo|outlook|hotmail|agentvaultx)\\.', 'i'),
    ];

    for (const filePath of sourceFiles) {
      const content = fs.readFileSync(filePath, 'utf8');
      for (const pattern of forbiddenPatterns) {
        expect(content, `Forbidden pattern ${pattern} found in ${filePath}`).not.toMatch(
          pattern
        );
      }
    }
  });

  it('renders Under development badge on every unbuilt page and validates reusable chat components via props', async () => {
    setAuthToken(buildJwtWithExp(Math.floor(Date.now() / 1000) + 3600));
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(
        JSON.stringify({
          id: 1,
          username: 'verified_operator',
          email: 'verified_operator@example.test',
          role: 'admin',
          is_active: true,
          created_at: '2026-11-28T08:00:00Z',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      )
    );

    const { unmount } = renderWithRouter(['/dashboard']);
    expect(await screen.findByRole('heading', { name: 'Dashboard' })).toBeInTheDocument();
    expect(screen.getByText('Under development')).toBeInTheDocument();
    unmount();

    const { rerender } = render(
      <>
        <QueryComposer disabled={true} />
        <UserQueryMessage
          sql="SELECT id, total FROM orders WHERE customer_id = 42;"
          agentName="support-agent"
          databaseName="delivery_demo"
        />
        <PolicyEngineReplyCard
          decision="ALLOW"
          riskCategory="LOW"
          riskScore={10}
          triggeredPolicy="support-readonly-orders"
          reason="Read-only query on permitted table orders."
          timingMs={4}
        />
      </>
    );

    expect(
      screen.getByTestId('composer-under-development-notice')
    ).toHaveTextContent(/Query evaluation: under development \(Phase 6\)/i);
    expect(screen.getByTestId('badge-allow')).toHaveTextContent('ALLOW');

    rerender(
      <PolicyEngineReplyCard
        decision="REQUIRE_APPROVAL"
        riskCategory="HIGH"
        riskScore={72}
        triggeredPolicy="refund-high-amount-gate"
        reason="Refund amount exceeds automated threshold."
      />
    );
    expect(screen.getByTestId('badge-require_approval')).toHaveTextContent(
      'REQUIRE_APPROVAL'
    );

    rerender(
      <PolicyEngineReplyCard
        decision="BLOCK"
        riskCategory="CRITICAL"
        riskScore={98}
        triggeredPolicy="block-destructive-delete"
        reason="DELETE statements on inventory are strictly prohibited."
      />
    );
    expect(screen.getByTestId('badge-block')).toHaveTextContent('BLOCK');
    expect(screen.getByTestId('badge-critical')).toHaveTextContent(
      'RISK: CRITICAL (98)'
    );
  });
});
