/**
 * Centralized HTTP API Client for AgentVaultX.
 *
 * SECURITY NOTE ON TOKEN STORAGE:
 * We keep the JWT access token in memory (`inMemoryToken`) mirrored to
 * `sessionStorage` — NEVER `localStorage`.
 * Why: `localStorage` persists indefinitely across browser restarts and is shared
 * across all tabs/windows of the origin, increasing the blast radius of any XSS
 * token exfiltration. `sessionStorage` is scoped to a single browser tab session
 * and is purged as soon as the tab closes, while mirroring in memory ensures
 * fast synchronous reads and immediate revocation on logout or 401 responses.
 */

const TOKEN_STORAGE_KEY = 'agentvaultx_access_token';
const USER_STORAGE_KEY = 'agentvaultx_session_user';
export const AUTO_LOGIN_SUPPRESSED_KEY = 'agentvaultx_logout_suppress_auto_login';

let inMemoryToken = null;
let unauthorizedListeners = new Set();

/**
 * Check whether automatic development sign-in was suppressed by Logout in this tab.
 */
export function isAutoLoginSuppressed() {
  try {
    return window.sessionStorage.getItem(AUTO_LOGIN_SUPPRESSED_KEY) === '1';
  } catch {
    return false;
  }
}

/**
 * Suppress automatic development sign-in in the current browser tab until the tab is closed.
 */
export function suppressAutoLoginForTab() {
  try {
    window.sessionStorage.setItem(AUTO_LOGIN_SUPPRESSED_KEY, '1');
  } catch {
    // Ignore storage access errors
  }
}

/**
 * Store JWT token in memory and sessionStorage.
 */
export function setAuthToken(token) {
  inMemoryToken = token || null;
  try {
    if (token) {
      window.sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
    } else {
      window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage quota or restricted environment errors
  }
}

/**
 * Retrieve JWT token from memory or fall back to sessionStorage on page refresh.
 */
export function getAuthToken() {
  if (inMemoryToken) {
    return inMemoryToken;
  }
  try {
    const stored = window.sessionStorage.getItem(TOKEN_STORAGE_KEY);
    if (stored) {
      inMemoryToken = stored;
      return stored;
    }
  } catch {
    // Ignore storage access errors
  }
  return null;
}

/**
 * Clear JWT token and cached user session from memory and sessionStorage.
 */
export function clearAuthSession() {
  inMemoryToken = null;
  try {
    window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    window.sessionStorage.removeItem(USER_STORAGE_KEY);
  } catch {
    // Ignore storage access errors
  }
}

/**
 * Inspect JWT exp claim (if token is a 3-part JWT with exp) to detect expired tokens.
 */
export function isTokenExpired(token) {
  if (!token || typeof token !== 'string') {
    return true;
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    return false;
  }
  try {
    const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const jsonPayload = atob(base64);
    const payload = JSON.parse(jsonPayload);
    if (typeof payload.exp === 'number') {
      const nowSeconds = Math.floor(Date.now() / 1000);
      return payload.exp <= nowSeconds;
    }
    return false;
  } catch {
    return true;
  }
}

/**
 * Navigate browser history to /login if not already on /login.
 */
export function redirectToLogin() {
  if (typeof window !== 'undefined' && window.location) {
    if (window.location.pathname !== '/login') {
      try {
        window.history.pushState({}, '', '/login');
        window.dispatchEvent(new PopStateEvent('popstate'));
      } catch {
        window.location.href = '/login';
      }
    }
  }
}

/**
 * Register a callback invoked when any API request receives a 401 Unauthorized.
 */
export function onUnauthorized(listener) {
  unauthorizedListeners.add(listener);
  return () => {
    unauthorizedListeners.delete(listener);
  };
}

/**
 * Normalize backend error payloads into clean, readable user-facing messages.
 * Never exposes stack traces or sensitive details.
 */
export function normalizeApiError(payload, status) {
  if (!payload) {
    if (status === 401) return 'Your session has expired. Please sign in again.';
    if (status === 403) return 'You do not have permission to perform this action.';
    if (status === 404) return 'The requested resource was not found.';
    if (status === 429) return 'Too many requests. Please wait a moment and try again.';
    return 'Unable to complete the request. Please try again.';
  }

  if (typeof payload === 'string') {
    if (/traceback \(most recent call last\)|file "|sqlalchemy\.|sqlite3\./i.test(payload)) {
      return 'An unexpected server error occurred. Please try again.';
    }
    return payload;
  }

  if (typeof payload.detail === 'string') {
    if (
      /traceback \(most recent call last\)|file "|sqlalchemy\.|sqlite3\./i.test(payload.detail)
    ) {
      return 'An unexpected server error occurred. Please try again.';
    }
    return payload.detail;
  }

  if (Array.isArray(payload.detail) && payload.detail.length > 0) {
    const first = payload.detail[0];
    if (first && typeof first.msg === 'string') {
      return first.msg;
    }
  }

  if (typeof payload.message === 'string') {
    return payload.message;
  }

  if (typeof payload.error === 'string') {
    return payload.error;
  }

  return 'An unexpected error occurred while communicating with the server.';
}

function handleUnauthorizedRedirect() {
  clearAuthSession();
  unauthorizedListeners.forEach((listener) => {
    try {
      listener();
    } catch {
      // Ignore listener error
    }
  });
  redirectToLogin();
}

/**
 * Perform an HTTP request against the AgentVaultX backend.
 */
export async function apiRequest(endpoint, options = {}) {
  const {
    method = 'GET',
    body,
    headers = {},
    suppress401Redirect = false,
    ...restOptions
  } = options;

  const requestHeaders = new Headers(headers);
  const token = getAuthToken();

  if (token) {
    requestHeaders.set('Authorization', `Bearer ${token}`);
  }

  let requestBody = body;
  if (
    body !== undefined &&
    body !== null &&
    typeof body === 'object' &&
    !(body instanceof FormData) &&
    !(body instanceof URLSearchParams)
  ) {
    if (!requestHeaders.has('Content-Type')) {
      requestHeaders.set('Content-Type', 'application/json');
    }
    requestBody = JSON.stringify(body);
  }

  let response;
  try {
    response = await fetch(endpoint, {
      method,
      headers: requestHeaders,
      body: requestBody,
      ...restOptions,
    });
  } catch {
    const networkError = new Error('Backend not reachable.');
    networkError.status = 0;
    networkError.isNetworkError = true;
    throw networkError;
  }

  let data = null;
  const contentType = response.headers?.get?.('content-type') || '';
  if (contentType.includes('application/json')) {
    try {
      data = await response.json();
    } catch {
      data = null;
    }
  } else {
    try {
      const text = await response.text();
      if (text) {
        try {
          data = JSON.parse(text);
        } catch {
          data = { detail: text };
        }
      }
    } catch {
      data = null;
    }
  }

  if (response.status === 401) {
    if (!suppress401Redirect) {
      handleUnauthorizedRedirect();
    } else {
      clearAuthSession();
    }
    const authError = new Error(
      normalizeApiError(data, 401) || 'Invalid credentials or expired session.'
    );
    authError.status = 401;
    authError.data = data;
    throw authError;
  }

  if (!response.ok) {
    const apiError = new Error(normalizeApiError(data, response.status));
    apiError.status = response.status;
    apiError.data = data;
    if (!contentType.includes('application/json') && (response.status === 502 || response.status === 504)) {
      apiError.isNetworkError = true;
    }
    throw apiError;
  }

  return data;
}

export const apiClient = {
  get: (endpoint, options = {}) => apiRequest(endpoint, { ...options, method: 'GET' }),
  post: (endpoint, body, options = {}) =>
    apiRequest(endpoint, { ...options, method: 'POST', body }),
  put: (endpoint, body, options = {}) =>
    apiRequest(endpoint, { ...options, method: 'PUT', body }),
  patch: (endpoint, body, options = {}) =>
    apiRequest(endpoint, { ...options, method: 'PATCH', body }),
  delete: (endpoint, options = {}) =>
    apiRequest(endpoint, { ...options, method: 'DELETE' }),
};

/**
 * Serialize clean query string omitting undefined, null, and empty-string parameters.
 */
export function buildQueryString(params = {}) {
  const search = new URLSearchParams();
  for (const [key, val] of Object.entries(params)) {
    if (val === undefined || val === null || val === '') {
      continue;
    }
    search.set(key, String(val));
  }
  const qs = search.toString();
  return qs ? `?${qs}` : '';
}

/**
 * Endpoint wrappers ONLY for routes verified to exist in `backend/app/routes/`.
 */
export const healthApi = {
  check: () => apiClient.get('/health'),
};

export const authApi = {
  methods: () => apiClient.get('/api/auth/methods', { suppress401Redirect: true }),
  devLogin: () => apiClient.post('/api/auth/dev-login', {}, { suppress401Redirect: true }),
  login: ({ username, password }) =>
    apiClient.post('/api/auth/login', { username, password }, { suppress401Redirect: true }),
  me: () => apiClient.get('/api/auth/me', { suppress401Redirect: true }),
  logout: () => apiClient.post('/api/auth/logout', {}, { suppress401Redirect: true }),
};

export const databasesApi = {
  list: ({ skip = 0, limit = 10 } = {}) =>
    apiClient.get(`/api/databases${buildQueryString({ skip, limit })}`),
  create: (payload) => apiClient.post('/api/databases', payload),
  testConnection: (payload) => apiClient.post('/api/databases/test', payload),
  remove: (databaseId) =>
    apiClient.delete(`/api/databases/${encodeURIComponent(databaseId)}`),
};

export const policiesApi = {
  list: ({ skip = 0, limit = 10, agent_id, database_connection_id, effect, is_active } = {}) =>
    apiClient.get(
      `/api/policies${buildQueryString({
        skip,
        limit,
        agent_id,
        database_connection_id,
        effect,
        is_active,
      })}`
    ),
  create: (payload) => apiClient.post('/api/policies', payload),
  update: (policyId, payload) =>
    apiClient.put(`/api/policies/${encodeURIComponent(policyId)}`, payload),
  remove: (policyId) => apiClient.delete(`/api/policies/${encodeURIComponent(policyId)}`),
};

export const agentsApi = {
  list: ({ skip = 0, limit = 10, is_active, database_connection_id } = {}) =>
    apiClient.get(
      `/api/agents${buildQueryString({
        skip,
        limit,
        is_active,
        database_connection_id,
      })}`
    ),
  get: (agentId) => apiClient.get(`/api/agents/${encodeURIComponent(agentId)}`),
  create: (payload) => apiClient.post('/api/agents', payload),
  update: (agentId, payload) =>
    apiClient.patch(`/api/agents/${encodeURIComponent(agentId)}`, payload),
  revokeKey: (agentId) =>
    apiClient.post(`/api/agents/${encodeURIComponent(agentId)}/revoke-key`, {}),
  rotateKey: (agentId) =>
    apiClient.post(`/api/agents/${encodeURIComponent(agentId)}/rotate-key`, {}),
  remove: (agentId) => apiClient.delete(`/api/agents/${encodeURIComponent(agentId)}`),
};

export const queriesApi = {
  list: ({
    skip = 0,
    limit = 10,
    agent_id,
    agent,
    decision,
    risk,
    execution_status,
    start_date,
    end_date,
  } = {}) =>
    apiClient.get(
      `/api/queries${buildQueryString({
        skip,
        limit,
        agent_id,
        agent,
        decision,
        risk,
        execution_status,
        start_date,
        end_date,
      })}`
    ),
  get: (queryId) => apiClient.get(`/api/queries/${encodeURIComponent(queryId)}`),
};

export const auditLogsApi = {
  list: ({
    skip = 0,
    limit = 10,
    agent_id,
    agent,
    decision,
    risk,
    event_type,
    actor_type,
    start_date,
    end_date,
  } = {}) =>
    apiClient.get(
      `/api/audit-logs${buildQueryString({
        skip,
        limit,
        agent_id,
        agent,
        decision,
        risk,
        event_type,
        actor_type,
        start_date,
        end_date,
      })}`
    ),
  get: (auditId) => apiClient.get(`/api/audit-logs/${encodeURIComponent(auditId)}`),
};

export const approvalsApi = {
  list: ({ skip = 0, limit = 10, status, agent_id, agent } = {}) =>
    apiClient.get(
      `/api/approvals${buildQueryString({
        skip,
        limit,
        status,
        agent_id,
        agent,
      })}`
    ),
  get: (approvalId) => apiClient.get(`/api/approvals/${encodeURIComponent(approvalId)}`),
  approve: (approvalId, payload = {}) =>
    apiClient.post(`/api/approvals/${encodeURIComponent(approvalId)}/approve`, payload),
  reject: (approvalId, payload = {}) =>
    apiClient.post(`/api/approvals/${encodeURIComponent(approvalId)}/reject`, payload),
};
