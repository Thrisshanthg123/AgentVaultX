import React, { useCallback, useEffect, useState } from 'react';
import {
  Bot,
  KeyRound,
  Pencil,
  Plus,
  Power,
  RotateCw,
  ShieldBan,
  Trash2,
} from 'lucide-react';
import { agentsApi } from '../api/client';
import {
  Badge,
  Button,
  ConfirmDialog,
  DataTable,
  ErrorMessage,
  FormField,
  Modal,
  OneTimeSecretModal,
  SelectInput,
  StatusBadge,
  TextInput,
  Toast,
} from '../components/ui';
import { THEME } from '../theme';
import { formatLocalDateTime, getReadableErrorMessage } from '../utils/formatters';

const PAGE_SIZE = 10;
const AGENT_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const TABLE_ID_RE = /^[a-z_][a-z0-9_]{0,63}$/;

function createEmptyAgentForm() {
  return {
    name: '',
    description: '',
    accessMode: 'read_only',
    databaseConnectionId: '',
    allowedTables: '',
    deniedTables: '',
    isActive: true,
  };
}

function agentToFormState(agent) {
  return {
    name: agent.name || '',
    description: agent.description || '',
    accessMode: agent.access_mode || 'read_only',
    databaseConnectionId: agent.database_connection_id
      ? String(agent.database_connection_id)
      : '',
    allowedTables: Array.isArray(agent.allowed_tables)
      ? agent.allowed_tables.join(', ')
      : '',
    deniedTables: Array.isArray(agent.denied_tables)
      ? agent.denied_tables.join(', ')
      : '',
    isActive: agent.is_active !== false,
  };
}

function parseTableList(raw) {
  if (!raw || !raw.trim()) return [];
  const seen = new Set();
  const out = [];
  for (const part of raw.split(',')) {
    const cleaned = part.trim().toLowerCase();
    if (cleaned && !seen.has(cleaned)) {
      seen.add(cleaned);
      out.push(cleaned);
    }
  }
  return out;
}

function validateAgentForm(form) {
  const errors = {};
  const trimmedName = form.name.trim();

  if (!trimmedName) {
    errors.name = 'Agent name is required.';
  } else if (!AGENT_NAME_RE.test(trimmedName)) {
    errors.name =
      'Agent name may contain only letters, digits, hyphens, underscores, and dots.';
  }

  if (form.databaseConnectionId.trim() !== '') {
    const dbId = Number(form.databaseConnectionId.trim());
    if (!Number.isInteger(dbId) || dbId < 1) {
      errors.databaseConnectionId = 'Database ID must be a positive integer.';
    }
  }

  const allowed = parseTableList(form.allowedTables);
  for (const tbl of allowed) {
    if (tbl === '*') continue;
    if (tbl.startsWith('sqlite_') || tbl.startsWith('pragma_') || !TABLE_ID_RE.test(tbl)) {
      errors.allowedTables = `Invalid table identifier "${tbl}".`;
      break;
    }
  }

  const denied = parseTableList(form.deniedTables);
  for (const tbl of denied) {
    if (tbl === '*') {
      errors.deniedTables = 'Wildcard "*" is not permitted in denied tables.';
      break;
    }
    if (tbl.startsWith('sqlite_') || tbl.startsWith('pragma_') || !TABLE_ID_RE.test(tbl)) {
      errors.deniedTables = `Invalid table identifier "${tbl}".`;
      break;
    }
  }

  return errors;
}

export function AgentsPage() {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [skip, setSkip] = useState(0);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState('');

  // Create / Edit form modal state
  const [isFormOpen, setIsFormOpen] = useState(false);
  const [editingAgent, setEditingAgent] = useState(null);
  const [form, setForm] = useState(createEmptyAgentForm);
  const [formErrors, setFormErrors] = useState({});
  const [formServerError, setFormServerError] = useState('');
  const [isSaving, setIsSaving] = useState(false);

  // Ephemeral one-time API key state — purged permanently when modal closes
  const [ephemeralApiKey, setEphemeralApiKey] = useState(null);

  // Row action loading + confirmation dialogs (revoke, rotate, delete)
  const [togglingId, setTogglingId] = useState(null);
  const [confirmAction, setConfirmAction] = useState(null); // { type: 'revoke' | 'rotate' | 'delete', agent }
  const [isConfirmSubmitting, setIsConfirmSubmitting] = useState(false);
  const [confirmError, setConfirmError] = useState('');
  const [toast, setToast] = useState(null);

  const fetchAgents = useCallback(async (nextSkip = 0) => {
    setIsLoading(true);
    setLoadError('');
    try {
      const response = await agentsApi.list({ skip: nextSkip, limit: PAGE_SIZE });
      setItems(Array.isArray(response?.items) ? response.items : []);
      setTotal(typeof response?.total === 'number' ? response.total : 0);
      setSkip(typeof response?.skip === 'number' ? response.skip : nextSkip);
    } catch (err) {
      setLoadError(getReadableErrorMessage(err, 'Unable to load registered agents.'));
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchAgents(0);
  }, [fetchAgents]);

  const handleOpenCreate = () => {
    setEditingAgent(null);
    setForm(createEmptyAgentForm());
    setFormErrors({});
    setFormServerError('');
    setIsFormOpen(true);
  };

  const handleOpenEdit = (agent) => {
    setEditingAgent(agent);
    setForm(agentToFormState(agent));
    setFormErrors({});
    setFormServerError('');
    setIsFormOpen(true);
  };

  const handleCloseForm = () => {
    setIsFormOpen(false);
    setEditingAgent(null);
    setForm(createEmptyAgentForm());
    setFormErrors({});
    setFormServerError('');
  };

  const handleSaveAgent = async (event) => {
    event.preventDefault();
    setFormServerError('');
    const validationErrors = validateAgentForm(form);
    setFormErrors(validationErrors);
    if (Object.keys(validationErrors).length > 0) {
      return;
    }

    const payload = {
      name: form.name.trim(),
      description: form.description.trim() || null,
      access_mode: form.accessMode,
      database_connection_id: form.databaseConnectionId.trim()
        ? Number(form.databaseConnectionId.trim())
        : null,
      allowed_tables: parseTableList(form.allowedTables),
      denied_tables: parseTableList(form.deniedTables),
      is_active: form.isActive,
    };

    setIsSaving(true);
    try {
      if (editingAgent) {
        const updated = await agentsApi.update(editingAgent.id, payload);
        handleCloseForm();
        setToast({ type: 'info', message: `Agent "${updated.name}" updated.` });
        await fetchAgents(skip);
      } else {
        const created = await agentsApi.create(payload);
        const oneTimeKey = typeof created?.api_key === 'string' ? created.api_key : null;
        handleCloseForm();
        if (oneTimeKey) {
          setEphemeralApiKey(oneTimeKey);
        }
        setToast({
          type: 'info',
          message: `Agent "${created.name}" registered. Copy its API key now.`,
        });
        await fetchAgents(0);
      }
    } catch (err) {
      setFormServerError(getReadableErrorMessage(err, 'Unable to save agent.'));
    } finally {
      setIsSaving(false);
    }
  };

  const handleToggleActive = async (agent) => {
    setTogglingId(agent.id);
    try {
      const nextActive = !agent.is_active;
      const updated = await agentsApi.update(agent.id, { is_active: nextActive });
      setToast({
        type: 'info',
        message: `Agent "${updated.name}" ${nextActive ? 'enabled' : 'disabled'}.`,
      });
      await fetchAgents(skip);
    } catch (err) {
      setToast({
        type: 'error',
        message: getReadableErrorMessage(err, 'Unable to update agent status.'),
      });
    } finally {
      setTogglingId(null);
    }
  };

  const handleOpenConfirm = (type, agent) => {
    setConfirmError('');
    setConfirmAction({ type, agent });
  };

  const handleCloseConfirm = () => {
    if (isConfirmSubmitting) return;
    setConfirmAction(null);
    setConfirmError('');
  };

  const handleExecuteConfirm = async () => {
    if (!confirmAction) return;
    const { type, agent } = confirmAction;
    setIsConfirmSubmitting(true);
    setConfirmError('');

    try {
      if (type === 'revoke') {
        await agentsApi.revokeKey(agent.id);
        setConfirmAction(null);
        setToast({
          type: 'info',
          message: `API key for "${agent.name}" revoked immediately.`,
        });
        await fetchAgents(skip);
      } else if (type === 'rotate') {
        const rotated = await agentsApi.rotateKey(agent.id);
        const newSecret = typeof rotated?.api_key === 'string' ? rotated.api_key : null;
        setConfirmAction(null);
        if (newSecret) {
          setEphemeralApiKey(newSecret);
        }
        setToast({
          type: 'info',
          message: `Issued new API key for "${agent.name}". Previous key invalidated.`,
        });
        await fetchAgents(skip);
      } else if (type === 'delete') {
        await agentsApi.remove(agent.id);
        setConfirmAction(null);
        setToast({
          type: 'info',
          message: `Agent "${agent.name}" deleted.`,
        });
        const nextSkip = items.length === 1 && skip >= PAGE_SIZE ? skip - PAGE_SIZE : skip;
        await fetchAgents(nextSkip);
      }
    } catch (err) {
      setConfirmError(getReadableErrorMessage(err, 'Unable to complete agent action.'));
    } finally {
      setIsConfirmSubmitting(false);
    }
  };

  const columns = [
    {
      key: 'name',
      header: 'Agent',
      render: (row) => (
        <div className="space-y-1">
          <div className="flex items-center gap-2 flex-wrap">
            <span className={`font-semibold ${THEME.text.heading}`}>{row.name}</span>
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-lg bg-[var(--avx-bg-subtle)] border border-[var(--avx-border)] font-mono text-[11px] text-[var(--avx-text-heading)]">
              <KeyRound className={`w-3 h-3 ${THEME.text.iconAccent}`} />
              {row.api_key_prefix}…
            </span>
          </div>
          {row.description && (
            <p className={`text-xs ${THEME.text.muted} line-clamp-1`}>{row.description}</p>
          )}
        </div>
      ),
    },
    {
      key: 'status',
      header: 'Status & Key',
      render: (row) => {
        const keyRevoked = Boolean(row.is_key_revoked || row.revoked_at);
        return (
          <div className="flex items-center gap-1.5 flex-wrap">
            <StatusBadge status={row.is_active !== false ? 'ACTIVE' : 'INACTIVE'} />
            <StatusBadge
              status={keyRevoked ? 'REVOKED' : 'KEY_ACTIVE'}
              label={keyRevoked ? 'KEY REVOKED' : 'KEY ACTIVE'}
            />
          </div>
        );
      },
    },
    {
      key: 'scope',
      header: 'Database & Table Scope',
      render: (row) => (
        <div className="space-y-1">
          <div className="flex items-center gap-1.5 flex-wrap">
            <Badge variant={row.access_mode === 'read_write' ? 'REQUIRE_APPROVAL' : 'DEFAULT'}>
              {String(row.access_mode || 'read_only').toUpperCase()}
            </Badge>
            <Badge variant="DEFAULT">
              {row.database_connection_id
                ? `Database #${row.database_connection_id}`
                : 'All Permitted DBs'}
            </Badge>
          </div>
          {Array.isArray(row.allowed_tables) && row.allowed_tables.length > 0 && (
            <div className={`text-xs font-mono ${THEME.text.muted}`}>
              Allow: {row.allowed_tables.join(', ')}
            </div>
          )}
          {Array.isArray(row.denied_tables) && row.denied_tables.length > 0 && (
            <div className="text-xs font-mono text-red-700">
              Deny: {row.denied_tables.join(', ')}
            </div>
          )}
        </div>
      ),
    },
    {
      key: 'timestamps',
      header: 'Updated / Created',
      render: (row) => (
        <div className="text-xs space-y-0.5 whitespace-nowrap">
          <div className={`font-medium ${THEME.text.heading}`}>
            {formatLocalDateTime(row.updated_at)}
          </div>
          <div className={THEME.text.muted}>
            Created {formatLocalDateTime(row.created_at)}
          </div>
        </div>
      ),
    },
    {
      key: 'actions',
      header: 'Actions',
      render: (row) => {
        const keyRevoked = Boolean(row.is_key_revoked || row.revoked_at);
        return (
          <div className="flex items-center gap-1.5 flex-wrap">
            <Button
              variant="secondary"
              size="sm"
              aria-label={`Edit agent ${row.name}`}
              onClick={() => handleOpenEdit(row)}
            >
              <Pencil className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
              <span>Edit</span>
            </Button>

            <Button
              variant="secondary"
              size="sm"
              isLoading={togglingId === row.id}
              disabled={togglingId !== null}
              aria-label={
                row.is_active !== false
                  ? `Disable agent ${row.name}`
                  : `Enable agent ${row.name}`
              }
              onClick={() => handleToggleActive(row)}
            >
              <Power className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
              <span>{row.is_active !== false ? 'Disable' : 'Enable'}</span>
            </Button>

            <Button
              variant="secondary"
              size="sm"
              disabled={keyRevoked}
              aria-label={`Revoke key for ${row.name}`}
              onClick={() => handleOpenConfirm('revoke', row)}
            >
              <ShieldBan className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
              <span>Revoke Key</span>
            </Button>

            <Button
              variant="secondary"
              size="sm"
              aria-label={`Rotate key for ${row.name}`}
              onClick={() => handleOpenConfirm('rotate', row)}
            >
              <RotateCw className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
              <span>Rotate Key</span>
            </Button>

            <Button
              variant="ghost"
              size="sm"
              aria-label={`Delete agent ${row.name}`}
              onClick={() => handleOpenConfirm('delete', row)}
              className="text-red-700 hover:bg-red-50 hover:text-red-800"
            >
              <Trash2 className="w-3.5 h-3.5 text-red-700" />
              <span>Delete</span>
            </Button>
          </div>
        );
      },
    },
  ];

  const confirmDialogConfig = (() => {
    if (!confirmAction) return null;
    const { type, agent } = confirmAction;
    if (type === 'revoke') {
      return {
        title: 'Revoke Agent API Key',
        description: `Immediately revoke the active API key (${agent.api_key_prefix}…) for "${agent.name}"? Any in-flight requests using this key will be rejected until a new key is rotated.`,
        confirmLabel: 'Revoke Key',
        confirmVariant: 'danger',
      };
    }
    if (type === 'rotate') {
      return {
        title: 'Rotate Agent API Key',
        description: `Generate a new random API key for "${agent.name}" and invalidate the existing key (${agent.api_key_prefix}…)? The new key will be shown once.`,
        confirmLabel: 'Rotate Key',
        confirmVariant: 'primary',
      };
    }
    return {
      title: 'Delete Agent',
      description: `Delete registered agent "${agent.name}"? Existing immutable audit records are preserved.`,
      confirmLabel: 'Delete Agent',
      confirmVariant: 'danger',
    };
  })();

  return (
    <div className={`flex-1 ${THEME.surfaces.page}`}>
      <div className={`${THEME.surfaces.headerBar} px-6 py-5`}>
        <div className="max-w-6xl mx-auto flex items-center justify-between gap-4 flex-wrap">
          <div>
            <h1 className={`text-xl font-bold ${THEME.text.heading}`}>Agents</h1>
            <p className={`text-sm ${THEME.text.body} mt-0.5`}>
              Register AI agents, scope database access modes, and manage Argon2id-hashed API keys.
            </p>
          </div>
          <Button variant="primary" onClick={handleOpenCreate}>
            <Plus className="w-4 h-4" />
            <span>Register Agent</span>
          </Button>
        </div>
      </div>

      <div className="max-w-6xl mx-auto px-6 py-6 space-y-5 animate-avx-fade-in">
        <DataTable
          columns={columns}
          data={items}
          isLoading={isLoading}
          error={loadError}
          onRetry={() => fetchAgents(skip)}
          emptyIcon={Bot}
          emptyTitle="No AI agents registered"
          emptyDescription="Register an agent to issue a scoped API key and evaluate SQL queries against AgentVaultX policies."
          emptyAction={
            <Button variant="primary" onClick={handleOpenCreate}>
              <Plus className="w-4 h-4" />
              <span>Register Agent</span>
            </Button>
          }
          total={total}
          skip={skip}
          limit={PAGE_SIZE}
          onPageChange={(nextSkip) => fetchAgents(nextSkip)}
          caption="Registered AI agents"
        />
      </div>

      {/* Create / Edit Agent Modal */}
      <Modal
        isOpen={isFormOpen}
        onClose={handleCloseForm}
        title={editingAgent ? `Edit Agent: ${editingAgent.name}` : 'Register AI Agent'}
        subtitle={
          editingAgent
            ? 'Update access scope, target database, or active state.'
            : 'A random API key is generated server-side and displayed only once after creation.'
        }
        maxWidthClass="max-w-xl"
        disableClose={isSaving}
        footer={
          <>
            <Button variant="secondary" onClick={handleCloseForm} disabled={isSaving}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="agent-editor-form"
              variant="primary"
              isLoading={isSaving}
            >
              {editingAgent ? 'Save Changes' : 'Create Agent'}
            </Button>
          </>
        }
      >
        <form
          id="agent-editor-form"
          onSubmit={handleSaveAgent}
          autoComplete="off"
          noValidate
          className="space-y-4"
        >
          {formServerError && (
            <ErrorMessage
              message={formServerError}
              onDismiss={() => setFormServerError('')}
            />
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <FormField id="agent-name-input" label="Agent Name" required error={formErrors.name}>
              <TextInput
                id="agent-name-input"
                value={form.name}
                onChange={(e) => {
                  setForm((prev) => ({ ...prev, name: e.target.value }));
                  setFormErrors((prev) => ({ ...prev, name: '' }));
                }}
                disabled={isSaving}
                hasError={Boolean(formErrors.name)}
                placeholder="support-agent"
              />
            </FormField>

            <FormField id="agent-access-mode-select" label="Access Mode" required>
              <SelectInput
                id="agent-access-mode-select"
                value={form.accessMode}
                onChange={(e) =>
                  setForm((prev) => ({ ...prev, accessMode: e.target.value }))
                }
                disabled={isSaving}
              >
                <option value="read_only">read_only (PRAGMA query_only=ON)</option>
                <option value="read_write">read_write (Policy-gated DML)</option>
              </SelectInput>
            </FormField>
          </div>

          <FormField
            id="agent-db-id-input"
            label="Database ID (Optional)"
            error={formErrors.databaseConnectionId}
            hint="Leave blank to allow policy-governed access across registered databases."
          >
            <TextInput
              id="agent-db-id-input"
              type="text"
              inputMode="numeric"
              value={form.databaseConnectionId}
              onChange={(e) => {
                setForm((prev) => ({ ...prev, databaseConnectionId: e.target.value }));
                setFormErrors((prev) => ({ ...prev, databaseConnectionId: '' }));
              }}
              disabled={isSaving}
              hasError={Boolean(formErrors.databaseConnectionId)}
              placeholder="1"
            />
          </FormField>

          <FormField
            id="agent-allowed-tables-input"
            label="Allowed Tables (Optional)"
            error={formErrors.allowedTables}
            hint="Comma-separated table names (e.g. orders, shipments) or *."
          >
            <TextInput
              id="agent-allowed-tables-input"
              value={form.allowedTables}
              onChange={(e) => {
                setForm((prev) => ({ ...prev, allowedTables: e.target.value }));
                setFormErrors((prev) => ({ ...prev, allowedTables: '' }));
              }}
              disabled={isSaving}
              hasError={Boolean(formErrors.allowedTables)}
              placeholder="orders, shipments"
            />
          </FormField>

          <FormField
            id="agent-denied-tables-input"
            label="Denied Tables (Optional)"
            error={formErrors.deniedTables}
            hint="Comma-separated tables explicitly denied for this agent (e.g. customers, payments)."
          >
            <TextInput
              id="agent-denied-tables-input"
              value={form.deniedTables}
              onChange={(e) => {
                setForm((prev) => ({ ...prev, deniedTables: e.target.value }));
                setFormErrors((prev) => ({ ...prev, deniedTables: '' }));
              }}
              disabled={isSaving}
              hasError={Boolean(formErrors.deniedTables)}
              placeholder="customers, payments"
            />
          </FormField>

          <FormField id="agent-description-input" label="Description (Optional)">
            <TextInput
              id="agent-description-input"
              value={form.description}
              onChange={(e) =>
                setForm((prev) => ({ ...prev, description: e.target.value }))
              }
              disabled={isSaving}
              placeholder="Customer order lookup assistant"
            />
          </FormField>

          <label className="inline-flex items-center gap-2.5 text-sm font-medium cursor-pointer">
            <input
              type="checkbox"
              checked={form.isActive}
              disabled={isSaving}
              onChange={(e) =>
                setForm((prev) => ({ ...prev, isActive: e.target.checked }))
              }
              className="rounded accent-[var(--avx-accent-primary)]"
            />
            <span className={THEME.text.heading}>Agent is active</span>
          </label>
        </form>
      </Modal>

      {/* One-Time API Key Modal — clears `ephemeralApiKey` permanently on close */}
      <OneTimeSecretModal
        secretValue={ephemeralApiKey}
        onClose={() => setEphemeralApiKey(null)}
        title="Save Agent API Key Now"
        warning="This API key is shown only once and is never stored in plaintext or returned again. Copy it to your secure vault before closing."
      />

      {/* Revoke / Rotate / Delete Confirmation Dialog */}
      <ConfirmDialog
        isOpen={Boolean(confirmAction && confirmDialogConfig)}
        onClose={handleCloseConfirm}
        onConfirm={handleExecuteConfirm}
        title={confirmDialogConfig?.title || 'Confirm Action'}
        description={confirmDialogConfig?.description || ''}
        confirmLabel={confirmDialogConfig?.confirmLabel || 'Confirm'}
        confirmVariant={confirmDialogConfig?.confirmVariant || 'danger'}
        isLoading={isConfirmSubmitting}
        error={confirmError}
      />

      <Toast
        message={toast?.message}
        type={toast?.type}
        onClose={() => setToast(null)}
      />
    </div>
  );
}
