import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Eye, FilterX, Pencil, Plus, Shield, Trash2 } from 'lucide-react';
import { policiesApi } from '../api/client';
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  DataTable,
  DecisionBadge,
  DetailDrawer,
  ErrorMessage,
  FormField,
  Modal,
  SelectInput,
  StatusBadge,
  TextInput,
  Toast,
} from '../components/ui';
import { THEME } from '../theme';
import {
  formatLocalDateTime,
  getReadableErrorMessage,
  summarizePolicyInPlainLanguage,
} from '../utils/formatters';

const PAGE_SIZE = 10;
const SQL_OPERATIONS = ['SELECT', 'INSERT', 'UPDATE', 'DELETE'];

function createEmptyPolicyForm() {
  return {
    name: '',
    description: '',
    agentId: '',
    databaseConnectionId: '',
    effect: 'ALLOW',
    priority: '100',
    operations: ['SELECT'],
    targetTables: '',
    thresholdColumn: '',
    thresholdOperator: 'gt',
    thresholdValue: '',
    requireWhere: false,
    isActive: true,
  };
}

function policyToFormState(policy) {
  const cond = policy.conditions || {};
  let thresholdColumn = cond.column || '';
  let thresholdOperator = cond.operator || 'gt';
  let thresholdValue = cond.value !== undefined ? String(cond.value) : '';

  if (!thresholdColumn && cond.max_amount !== undefined) {
    thresholdColumn = 'amount';
    thresholdOperator = policy.effect === 'ALLOW' ? 'lte' : 'gt';
    thresholdValue = String(cond.max_amount);
  }

  return {
    name: policy.name || '',
    description: policy.description || '',
    agentId: policy.agent_id ? String(policy.agent_id) : '',
    databaseConnectionId: policy.database_connection_id
      ? String(policy.database_connection_id)
      : '',
    effect: policy.effect || 'ALLOW',
    priority: String(policy.priority ?? 100),
    operations:
      Array.isArray(policy.allowed_operations) && policy.allowed_operations.length > 0
        ? [...policy.allowed_operations]
        : ['SELECT'],
    targetTables: Array.isArray(policy.target_tables)
      ? policy.target_tables.join(', ')
      : '',
    thresholdColumn,
    thresholdOperator,
    thresholdValue,
    requireWhere: Boolean(cond.require_where),
    isActive: policy.is_active !== false,
  };
}

function parseTablesInput(raw) {
  if (!raw || !raw.trim()) return [];
  const seen = new Set();
  const out = [];
  for (const token of raw.split(',')) {
    const norm = token.trim().toLowerCase();
    if (norm && !seen.has(norm)) {
      seen.add(norm);
      out.push(norm);
    }
  }
  return out;
}

function buildConditionsFromForm(form) {
  const conditions = {};
  if (form.requireWhere) {
    conditions.require_where = true;
  }
  const col = form.thresholdColumn.trim().toLowerCase();
  const valStr = form.thresholdValue.trim();
  if (col && valStr !== '') {
    conditions.column = col;
    conditions.operator = form.thresholdOperator;
    conditions.value = Number(valStr);
  }
  return conditions;
}

function validatePolicyForm(form) {
  const errors = {};

  if (!form.name.trim()) {
    errors.name = 'Policy name is required.';
  } else if (form.name.trim().length > 128) {
    errors.name = 'Policy name must be 128 characters or fewer.';
  }

  if (form.agentId.trim() !== '') {
    const parsedAgent = Number(form.agentId.trim());
    if (!Number.isInteger(parsedAgent) || parsedAgent < 1) {
      errors.agentId = 'Agent ID must be a positive integer.';
    }
  }

  if (form.databaseConnectionId.trim() !== '') {
    const parsedDb = Number(form.databaseConnectionId.trim());
    if (!Number.isInteger(parsedDb) || parsedDb < 1) {
      errors.databaseConnectionId = 'Database ID must be a positive integer.';
    }
  }

  const prio = Number(form.priority.trim());
  if (!form.priority.trim() || !Number.isInteger(prio) || prio < 1 || prio > 10000) {
    errors.priority = 'Priority must be a whole number between 1 and 10000.';
  }

  if (!Array.isArray(form.operations) || form.operations.length === 0) {
    errors.operations = 'Select at least one SQL operation.';
  }

  const tables = parseTablesInput(form.targetTables);
  if (tables.length === 0) {
    errors.targetTables = 'Specify at least one target table (e.g. orders, shipments or *).';
  } else {
    for (const tbl of tables) {
      if (tbl === '*') continue;
      if (tbl.startsWith('sqlite_') || tbl.startsWith('pragma_')) {
        errors.targetTables = 'Internal SQLite or PRAGMA tables cannot be targeted.';
        break;
      }
      if (!/^[a-z_][a-z0-9_]{0,63}$/.test(tbl)) {
        errors.targetTables = `Invalid table identifier "${tbl}".`;
        break;
      }
    }
  }

  const hasCol = form.thresholdColumn.trim() !== '';
  const hasVal = form.thresholdValue.trim() !== '';
  if (hasCol !== hasVal) {
    errors.threshold = 'Provide both a column name and numeric threshold value, or leave both blank.';
  } else if (hasCol && hasVal) {
    if (!/^[a-z_][a-z0-9_]{0,63}$/.test(form.thresholdColumn.trim().toLowerCase())) {
      errors.threshold = 'Threshold column must be a valid SQL identifier (e.g. amount).';
    } else if (!Number.isFinite(Number(form.thresholdValue.trim()))) {
      errors.threshold = 'Threshold value must be a valid finite number.';
    }
  }

  return errors;
}

export function PoliciesPage() {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [skip, setSkip] = useState(0);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState('');

  // Filters (`GET /api/policies` query params)
  const [agentFilter, setAgentFilter] = useState('');
  const [effectFilter, setEffectFilter] = useState('');

  // Create / Edit modal state
  const [isFormOpen, setIsFormOpen] = useState(false);
  const [editingPolicy, setEditingPolicy] = useState(null);
  const [form, setForm] = useState(createEmptyPolicyForm);
  const [formErrors, setFormErrors] = useState({});
  const [formServerError, setFormServerError] = useState('');
  const [isSaving, setIsSaving] = useState(false);

  // Detail drawer & delete dialog state
  const [selectedPolicy, setSelectedPolicy] = useState(null);
  const [deleteTarget, setDeleteTarget] = useState(null);
  const [isDeleting, setIsDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState('');
  const [toast, setToast] = useState(null);

  const fetchPolicies = useCallback(
    async ({ nextSkip = 0, nextAgent = agentFilter, nextEffect = effectFilter } = {}) => {
      const trimmedAgent = String(nextAgent || '').trim();
      if (trimmedAgent !== '' && (!/^\d+$/.test(trimmedAgent) || Number(trimmedAgent) < 1)) {
        setLoadError('Agent ID filter must be a positive integer.');
        setIsLoading(false);
        return;
      }

      setIsLoading(true);
      setLoadError('');
      try {
        const response = await policiesApi.list({
          skip: nextSkip,
          limit: PAGE_SIZE,
          agent_id: trimmedAgent ? Number(trimmedAgent) : undefined,
          effect: nextEffect || undefined,
        });
        setItems(Array.isArray(response?.items) ? response.items : []);
        setTotal(typeof response?.total === 'number' ? response.total : 0);
        setSkip(typeof response?.skip === 'number' ? response.skip : nextSkip);
      } catch (err) {
        setLoadError(
          getReadableErrorMessage(err, 'Unable to load access-control policies.')
        );
      } finally {
        setIsLoading(false);
      }
    },
    [agentFilter, effectFilter]
  );

  useEffect(() => {
    fetchPolicies({ nextSkip: 0, nextAgent: agentFilter, nextEffect: effectFilter });
  }, [agentFilter, effectFilter, fetchPolicies]);

  const liveSummaryPreview = useMemo(() => {
    const previewTables = parseTablesInput(form.targetTables);
    return summarizePolicyInPlainLanguage({
      effect: form.effect,
      priority: Number(form.priority) || 100,
      agent_id: form.agentId.trim() ? Number(form.agentId.trim()) : null,
      database_connection_id: form.databaseConnectionId.trim()
        ? Number(form.databaseConnectionId.trim())
        : null,
      allowed_operations: form.operations,
      target_tables: previewTables,
      conditions: buildConditionsFromForm(form),
      is_active: form.isActive,
    });
  }, [form]);

  const handleOpenCreate = () => {
    setEditingPolicy(null);
    setForm(createEmptyPolicyForm());
    setFormErrors({});
    setFormServerError('');
    setIsFormOpen(true);
  };

  const handleOpenEdit = (policy) => {
    setEditingPolicy(policy);
    setForm(policyToFormState(policy));
    setFormErrors({});
    setFormServerError('');
    setIsFormOpen(true);
  };

  const handleCloseForm = () => {
    setIsFormOpen(false);
    setEditingPolicy(null);
    setFormErrors({});
    setFormServerError('');
  };

  const handleToggleOperation = (op) => {
    setForm((prev) => {
      const exists = prev.operations.includes(op);
      const nextOps = exists
        ? prev.operations.filter((item) => item !== op)
        : [...prev.operations, op];
      return { ...prev, operations: nextOps };
    });
    setFormErrors((prev) => ({ ...prev, operations: '' }));
  };

  const handleSavePolicy = async (event) => {
    event.preventDefault();
    setFormServerError('');
    const errors = validatePolicyForm(form);
    setFormErrors(errors);
    if (Object.keys(errors).length > 0) {
      return;
    }

    const payload = {
      name: form.name.trim(),
      description: form.description.trim() || null,
      agent_id: form.agentId.trim() ? Number(form.agentId.trim()) : null,
      database_connection_id: form.databaseConnectionId.trim()
        ? Number(form.databaseConnectionId.trim())
        : null,
      effect: form.effect,
      priority: Number(form.priority.trim()),
      allowed_operations: form.operations,
      target_tables: parseTablesInput(form.targetTables),
      conditions: buildConditionsFromForm(form),
      is_active: form.isActive,
    };

    setIsSaving(true);
    try {
      if (editingPolicy) {
        const updated = await policiesApi.update(editingPolicy.id, payload);
        if (selectedPolicy?.id === updated.id) {
          setSelectedPolicy(updated);
        }
        setToast({ type: 'info', message: `Policy "${updated.name}" updated.` });
        handleCloseForm();
        await fetchPolicies({ nextSkip: skip });
      } else {
        const created = await policiesApi.create(payload);
        setToast({ type: 'info', message: `Policy "${created.name}" created.` });
        handleCloseForm();
        await fetchPolicies({ nextSkip: 0 });
      }
    } catch (err) {
      setFormServerError(
        getReadableErrorMessage(err, 'Unable to save policy.')
      );
    } finally {
      setIsSaving(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setIsDeleting(true);
    setDeleteError('');
    try {
      await policiesApi.remove(deleteTarget.id);
      const removedName = deleteTarget.name;
      if (selectedPolicy?.id === deleteTarget.id) {
        setSelectedPolicy(null);
      }
      setDeleteTarget(null);
      setToast({ type: 'info', message: `Policy "${removedName}" deleted.` });
      const nextSkip = items.length === 1 && skip >= PAGE_SIZE ? skip - PAGE_SIZE : skip;
      await fetchPolicies({ nextSkip });
    } catch (err) {
      setDeleteError(
        getReadableErrorMessage(err, 'Unable to delete policy.')
      );
    } finally {
      setIsDeleting(false);
    }
  };

  const hasActiveFilters = agentFilter.trim() !== '' || effectFilter !== '';

  const columns = [
    {
      key: 'name',
      header: 'Policy & Plain-Language Rule',
      render: (row) => (
        <div className="space-y-1 max-w-xl">
          <div className="flex items-center gap-2 flex-wrap">
            <span className={`font-semibold ${THEME.text.heading}`}>{row.name}</span>
            <Badge variant="DEFAULT">
              {row.agent_id ? `Agent #${row.agent_id}` : 'Global'}
            </Badge>
            {row.is_active === false && <StatusBadge status="INACTIVE" />}
          </div>
          <p
            data-testid={`policy-summary-${row.id}`}
            className={`text-xs ${THEME.text.body} leading-relaxed`}
          >
            {summarizePolicyInPlainLanguage(row)}
          </p>
        </div>
      ),
    },
    {
      key: 'effect',
      header: 'Effect',
      render: (row) => <DecisionBadge decision={row.effect} />,
    },
    {
      key: 'priority',
      header: 'Priority',
      render: (row) => (
        <span className={`font-mono text-xs font-semibold ${THEME.text.heading}`}>
          {row.priority}
        </span>
      ),
    },
    {
      key: 'scope',
      header: 'Operations & Tables',
      render: (row) => (
        <div className="space-y-1.5">
          <div className="flex items-center gap-1 flex-wrap">
            {(row.allowed_operations || []).map((op) => (
              <Badge key={op} variant="DEFAULT">
                {op}
              </Badge>
            ))}
          </div>
          <div className={`text-xs font-mono ${THEME.text.muted}`}>
            {(row.target_tables || []).join(', ')}
          </div>
        </div>
      ),
    },
    {
      key: 'created_at',
      header: 'Created',
      render: (row) => (
        <span className="whitespace-nowrap text-xs font-medium">
          {formatLocalDateTime(row.created_at)}
        </span>
      ),
    },
    {
      key: 'actions',
      header: 'Actions',
      render: (row) => (
        <div className="flex items-center gap-1.5 flex-wrap">
          <Button
            variant="ghost"
            size="sm"
            aria-label={`Inspect policy ${row.name}`}
            onClick={() => setSelectedPolicy(row)}
          >
            <Eye className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
            <span>View</span>
          </Button>
          <Button
            variant="secondary"
            size="sm"
            aria-label={`Edit policy ${row.name}`}
            onClick={() => handleOpenEdit(row)}
          >
            <Pencil className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
            <span>Edit</span>
          </Button>
          <Button
            variant="ghost"
            size="sm"
            aria-label={`Delete policy ${row.name}`}
            onClick={() => {
              setDeleteError('');
              setDeleteTarget(row);
            }}
            className="text-red-700 hover:bg-red-50 hover:text-red-800"
          >
            <Trash2 className="w-3.5 h-3.5 text-red-700" />
            <span>Delete</span>
          </Button>
        </div>
      ),
    },
  ];

  return (
    <div className={`flex-1 ${THEME.surfaces.page}`}>
      <div className={`${THEME.surfaces.headerBar} px-6 py-5`}>
        <div className="max-w-6xl mx-auto flex items-center justify-between gap-4 flex-wrap">
          <div>
            <h1 className={`text-xl font-bold ${THEME.text.heading}`}>Policies</h1>
            <p className={`text-sm ${THEME.text.body} mt-0.5`}>
              Default-deny access rules. BLOCK overrides REQUIRE_APPROVAL, which overrides ALLOW.
            </p>
          </div>
          <Button variant="primary" onClick={handleOpenCreate}>
            <Plus className="w-4 h-4" />
            <span>Create Policy</span>
          </Button>
        </div>
      </div>

      <div className="max-w-6xl mx-auto px-6 py-6 space-y-5 animate-avx-fade-in">
        {/* Filter Bar */}
        <Card variant="subtle" className="p-4">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 items-end">
            <FormField id="filter-effect-select" label="Filter by Effect">
              <SelectInput
                id="filter-effect-select"
                value={effectFilter}
                onChange={(e) => setEffectFilter(e.target.value)}
              >
                <option value="">All effects</option>
                <option value="ALLOW">ALLOW</option>
                <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
                <option value="BLOCK">BLOCK</option>
              </SelectInput>
            </FormField>

            <FormField id="filter-agent-id-input" label="Filter by Agent ID">
              <TextInput
                id="filter-agent-id-input"
                type="text"
                inputMode="numeric"
                value={agentFilter}
                onChange={(e) => setAgentFilter(e.target.value)}
                placeholder="All agents (enter Agent ID)"
              />
            </FormField>

            <div className="flex items-center justify-end sm:justify-start">
              {hasActiveFilters && (
                <Button
                  variant="secondary"
                  size="md"
                  onClick={() => {
                    setAgentFilter('');
                    setEffectFilter('');
                  }}
                >
                  <FilterX className={`w-4 h-4 ${THEME.text.iconAccent}`} />
                  <span>Clear Filters</span>
                </Button>
              )}
            </div>
          </div>
        </Card>

        <DataTable
          columns={columns}
          data={items}
          isLoading={isLoading}
          error={loadError}
          onRetry={() => fetchPolicies({ nextSkip: skip })}
          emptyIcon={Shield}
          emptyTitle="No policies matched"
          emptyDescription="With no matching policies, AgentVaultX enforces default-deny and blocks every query."
          emptyAction={
            <Button variant="primary" onClick={handleOpenCreate}>
              <Plus className="w-4 h-4" />
              <span>Create Policy</span>
            </Button>
          }
          total={total}
          skip={skip}
          limit={PAGE_SIZE}
          onPageChange={(nextSkip) => fetchPolicies({ nextSkip })}
          caption="Access-control policies"
        />
      </div>

      {/* Create / Edit Policy Modal */}
      <Modal
        isOpen={isFormOpen}
        onClose={handleCloseForm}
        title={editingPolicy ? `Edit Policy: ${editingPolicy.name}` : 'Create Policy'}
        subtitle="Define operations, target tables, priority, and optional threshold gates."
        maxWidthClass="max-w-2xl"
        disableClose={isSaving}
        footer={
          <>
            <Button variant="secondary" onClick={handleCloseForm} disabled={isSaving}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="policy-editor-form"
              variant="primary"
              isLoading={isSaving}
            >
              {editingPolicy ? 'Save Changes' : 'Create Policy'}
            </Button>
          </>
        }
      >
        <form
          id="policy-editor-form"
          onSubmit={handleSavePolicy}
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
            <FormField id="policy-name-input" label="Policy Name" required error={formErrors.name}>
              <TextInput
                id="policy-name-input"
                value={form.name}
                onChange={(e) => {
                  setForm((prev) => ({ ...prev, name: e.target.value }));
                  setFormErrors((prev) => ({ ...prev, name: '' }));
                }}
                disabled={isSaving}
                hasError={Boolean(formErrors.name)}
                placeholder="refund-agent-approval-threshold"
              />
            </FormField>

            <FormField id="policy-effect-select" label="Effect" required>
              <SelectInput
                id="policy-effect-select"
                value={form.effect}
                onChange={(e) => setForm((prev) => ({ ...prev, effect: e.target.value }))}
                disabled={isSaving}
              >
                <option value="ALLOW">ALLOW</option>
                <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
                <option value="BLOCK">BLOCK</option>
              </SelectInput>
            </FormField>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
            <FormField
              id="policy-priority-input"
              label="Priority (1–10000)"
              required
              error={formErrors.priority}
            >
              <TextInput
                id="policy-priority-input"
                type="number"
                min="1"
                max="10000"
                value={form.priority}
                onChange={(e) => {
                  setForm((prev) => ({ ...prev, priority: e.target.value }));
                  setFormErrors((prev) => ({ ...prev, priority: '' }));
                }}
                disabled={isSaving}
                hasError={Boolean(formErrors.priority)}
              />
            </FormField>

            <FormField
              id="policy-agent-id-input"
              label="Agent ID (Optional)"
              error={formErrors.agentId}
              hint="Blank = applies to all agents"
            >
              <TextInput
                id="policy-agent-id-input"
                type="text"
                inputMode="numeric"
                value={form.agentId}
                onChange={(e) => {
                  setForm((prev) => ({ ...prev, agentId: e.target.value }));
                  setFormErrors((prev) => ({ ...prev, agentId: '' }));
                }}
                disabled={isSaving}
                hasError={Boolean(formErrors.agentId)}
                placeholder="Global"
              />
            </FormField>

            <FormField
              id="policy-db-id-input"
              label="Database ID (Optional)"
              error={formErrors.databaseConnectionId}
              hint="Blank = all databases"
            >
              <TextInput
                id="policy-db-id-input"
                type="text"
                inputMode="numeric"
                value={form.databaseConnectionId}
                onChange={(e) => {
                  setForm((prev) => ({ ...prev, databaseConnectionId: e.target.value }));
                  setFormErrors((prev) => ({ ...prev, databaseConnectionId: '' }));
                }}
                disabled={isSaving}
                hasError={Boolean(formErrors.databaseConnectionId)}
                placeholder="All databases"
              />
            </FormField>
          </div>

          <FormField
            id="policy-operations-group"
            label="SQL Operations"
            required
            error={formErrors.operations}
          >
            <div
              id="policy-operations-group"
              role="group"
              aria-label="SQL Operations"
              className="flex items-center gap-3 flex-wrap pt-1"
            >
              {SQL_OPERATIONS.map((op) => {
                const checked = form.operations.includes(op);
                return (
                  <label
                    key={op}
                    className={`inline-flex items-center gap-2 px-3 py-2 rounded-xl border text-xs font-semibold cursor-pointer transition-colors ${
                      checked
                        ? 'bg-[var(--avx-accent-soft)] border-[var(--avx-accent-border)] text-[var(--avx-text-heading)]'
                        : 'bg-[var(--avx-bg-subtle)] border-[var(--avx-border)] text-[var(--avx-text-body)]'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={isSaving}
                      onChange={() => handleToggleOperation(op)}
                      className="rounded accent-[var(--avx-accent-primary)]"
                    />
                    <span>{op}</span>
                  </label>
                );
              })}
            </div>
          </FormField>

          <FormField
            id="policy-tables-input"
            label="Target Tables"
            required
            error={formErrors.targetTables}
            hint="Comma-separated table names (e.g. orders, shipments) or * for all non-sensitive tables."
          >
            <TextInput
              id="policy-tables-input"
              value={form.targetTables}
              onChange={(e) => {
                setForm((prev) => ({ ...prev, targetTables: e.target.value }));
                setFormErrors((prev) => ({ ...prev, targetTables: '' }));
              }}
              disabled={isSaving}
              hasError={Boolean(formErrors.targetTables)}
              placeholder="orders, shipments"
            />
          </FormField>

          {/* Optional Threshold Condition Builder */}
          <div className={`p-4 rounded-2xl ${THEME.surfaces.cardSubtle} space-y-3`}>
            <span className={`block text-xs font-semibold uppercase tracking-wider ${THEME.text.heading}`}>
              Threshold &amp; Predicate Conditions (Optional)
            </span>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <FormField id="threshold-column-input" label="Column Name">
                <TextInput
                  id="threshold-column-input"
                  value={form.thresholdColumn}
                  onChange={(e) => {
                    setForm((prev) => ({ ...prev, thresholdColumn: e.target.value }));
                    setFormErrors((prev) => ({ ...prev, threshold: '' }));
                  }}
                  disabled={isSaving}
                  placeholder="amount"
                />
              </FormField>

              <FormField id="threshold-operator-select" label="Operator">
                <SelectInput
                  id="threshold-operator-select"
                  value={form.thresholdOperator}
                  onChange={(e) =>
                    setForm((prev) => ({ ...prev, thresholdOperator: e.target.value }))
                  }
                  disabled={isSaving}
                >
                  <option value="gt">&gt; (greater than)</option>
                  <option value="gte">&gt;= (at least)</option>
                  <option value="lt">&lt; (less than)</option>
                  <option value="lte">&lt;= (at most)</option>
                  <option value="eq">= (equals)</option>
                </SelectInput>
              </FormField>

              <FormField id="threshold-value-input" label="Threshold Value">
                <TextInput
                  id="threshold-value-input"
                  type="number"
                  step="any"
                  value={form.thresholdValue}
                  onChange={(e) => {
                    setForm((prev) => ({ ...prev, thresholdValue: e.target.value }));
                    setFormErrors((prev) => ({ ...prev, threshold: '' }));
                  }}
                  disabled={isSaving}
                  placeholder="100"
                />
              </FormField>
            </div>

            {formErrors.threshold && (
              <p role="alert" className="text-xs font-medium text-red-700">
                {formErrors.threshold}
              </p>
            )}

            <div className="flex items-center gap-6 flex-wrap pt-1">
              <label className="inline-flex items-center gap-2 text-xs font-semibold text-[var(--avx-text-heading)] cursor-pointer">
                <input
                  type="checkbox"
                  checked={form.requireWhere}
                  disabled={isSaving}
                  onChange={(e) =>
                    setForm((prev) => ({ ...prev, requireWhere: e.target.checked }))
                  }
                  className="rounded accent-[var(--avx-accent-primary)]"
                />
                <span>Require WHERE clause</span>
              </label>

              <label className="inline-flex items-center gap-2 text-xs font-semibold text-[var(--avx-text-heading)] cursor-pointer">
                <input
                  type="checkbox"
                  checked={form.isActive}
                  disabled={isSaving}
                  onChange={(e) =>
                    setForm((prev) => ({ ...prev, isActive: e.target.checked }))
                  }
                  className="rounded accent-[var(--avx-accent-primary)]"
                />
                <span>Policy enabled</span>
              </label>
            </div>
          </div>

          <FormField id="policy-description-input" label="Description (Optional)">
            <TextInput
              id="policy-description-input"
              value={form.description}
              onChange={(e) => setForm((prev) => ({ ...prev, description: e.target.value }))}
              disabled={isSaving}
              placeholder="Optional administrative rationale"
            />
          </FormField>

          <div className="p-3.5 rounded-xl bg-[var(--avx-accent-soft)] border border-[var(--avx-accent-border)] text-xs text-[var(--avx-text-heading)]">
            <span className="font-bold block mb-0.5">Plain-Language Summary Preview</span>
            <span>{liveSummaryPreview}</span>
          </div>
        </form>
      </Modal>

      {/* Policy Detail Drawer */}
      <DetailDrawer
        isOpen={Boolean(selectedPolicy)}
        onClose={() => setSelectedPolicy(null)}
        title={selectedPolicy ? selectedPolicy.name : 'Policy Details'}
        subtitle="Access-control rule definition"
      >
        {selectedPolicy && (
          <div className="space-y-4 text-sm">
            <div className="p-4 rounded-2xl bg-[var(--avx-bg-subtle)] border border-[var(--avx-border)]">
              <span className={`block text-xs font-semibold uppercase ${THEME.text.muted} mb-1`}>
                Plain-Language Summary
              </span>
              <p className={`font-medium ${THEME.text.heading}`}>
                {summarizePolicyInPlainLanguage(selectedPolicy)}
              </p>
            </div>

            <dl className="grid grid-cols-2 gap-3">
              <div className={`p-3 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>Effect</dt>
                <dd className="mt-1">
                  <DecisionBadge decision={selectedPolicy.effect} />
                </dd>
              </div>
              <div className={`p-3 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>Priority</dt>
                <dd className={`font-mono font-bold ${THEME.text.heading} mt-1`}>
                  {selectedPolicy.priority}
                </dd>
              </div>
              <div className={`p-3 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>Scope</dt>
                <dd className={`font-medium ${THEME.text.heading} mt-1`}>
                  {selectedPolicy.agent_id ? `Agent #${selectedPolicy.agent_id}` : 'All Agents'}
                </dd>
              </div>
              <div className={`p-3 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>Status</dt>
                <dd className="mt-1">
                  <StatusBadge
                    status={selectedPolicy.is_active !== false ? 'ACTIVE' : 'INACTIVE'}
                  />
                </dd>
              </div>
              <div className={`p-3 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>Created</dt>
                <dd className={`text-xs font-medium ${THEME.text.heading} mt-1`}>
                  {formatLocalDateTime(selectedPolicy.created_at)}
                </dd>
              </div>
              <div className={`p-3 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>Updated</dt>
                <dd className={`text-xs font-medium ${THEME.text.heading} mt-1`}>
                  {formatLocalDateTime(selectedPolicy.updated_at)}
                </dd>
              </div>
            </dl>

            {selectedPolicy.description && (
              <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <span className={`block text-xs font-semibold uppercase ${THEME.text.muted} mb-1`}>
                  Description
                </span>
                <p className={THEME.text.heading}>{selectedPolicy.description}</p>
              </div>
            )}

            <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardSubtle}`}>
              <span className={`block text-xs font-semibold uppercase ${THEME.text.muted} mb-1.5`}>
                Conditions JSON
              </span>
              <pre className="p-3 rounded-xl bg-[var(--avx-bg-main)] border border-[var(--avx-border)] font-mono text-xs text-[var(--avx-text-heading)] overflow-x-auto">
                <code>{JSON.stringify(selectedPolicy.conditions || {}, null, 2)}</code>
              </pre>
            </div>
          </div>
        )}
      </DetailDrawer>

      {/* Delete Confirmation Dialog */}
      <ConfirmDialog
        isOpen={Boolean(deleteTarget)}
        onClose={() => {
          if (!isDeleting) {
            setDeleteTarget(null);
            setDeleteError('');
          }
        }}
        onConfirm={handleConfirmDelete}
        title="Delete Access-Control Policy"
        description={
          deleteTarget
            ? `Delete policy "${deleteTarget.name}"? Queries relying on this policy may fall back to default-deny BLOCK.`
            : ''
        }
        confirmLabel="Delete Policy"
        confirmVariant="danger"
        isLoading={isDeleting}
        error={deleteError}
      />

      <Toast
        message={toast?.message}
        type={toast?.type}
        onClose={() => setToast(null)}
      />
    </div>
  );
}
