import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Database,
  Eye,
  PlugZap,
  Plus,
  ShieldAlert,
  Trash2,
  XCircle,
} from 'lucide-react';
import { databasesApi } from '../api/client';
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  DataTable,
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
import { formatLocalDateTime, getReadableErrorMessage } from '../utils/formatters';

const PAGE_SIZE = 10;

const EMPTY_FORM = {
  name: '',
  databaseType: 'sqlite',
  connectionUrl: '',
  description: '',
  sensitiveTables: '',
};

function parseSensitiveTablesInput(raw) {
  if (!raw || !raw.trim()) return [];
  const seen = new Set();
  const result = [];
  for (const part of raw.split(',')) {
    const cleaned = part.trim().toLowerCase();
    if (cleaned && !seen.has(cleaned)) {
      seen.add(cleaned);
      result.push(cleaned);
    }
  }
  return result;
}

function validateDatabaseForm(form) {
  const errors = {};
  const trimmedName = form.name.trim();
  const trimmedUrl = form.connectionUrl.trim();

  if (!trimmedName) {
    errors.name = 'Database name is required.';
  } else if (trimmedName.length > 128) {
    errors.name = 'Database name must be 128 characters or fewer.';
  }

  if (!trimmedUrl) {
    errors.connectionUrl = 'Connection URL is required.';
  } else if (trimmedUrl.length < 8) {
    errors.connectionUrl = 'Connection URL must be at least 8 characters.';
  } else if (form.databaseType === 'sqlite' && !trimmedUrl.toLowerCase().startsWith('sqlite:')) {
    errors.connectionUrl = 'SQLite connections must start with sqlite:///.';
  } else if (
    form.databaseType === 'postgresql' &&
    !trimmedUrl.toLowerCase().startsWith('postgres://') &&
    !trimmedUrl.toLowerCase().startsWith('postgresql://')
  ) {
    errors.connectionUrl = 'PostgreSQL connections must start with postgresql://.';
  }

  const parsedTables = parseSensitiveTablesInput(form.sensitiveTables);
  for (const tbl of parsedTables) {
    if (!/^[a-z_][a-z0-9_]{0,63}$/.test(tbl)) {
      errors.sensitiveTables = `Invalid table identifier "${tbl}".`;
      break;
    }
  }

  return errors;
}

export function DatabasesPage() {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [skip, setSkip] = useState(0);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState('');

  // Row-level connection test state (`POST /api/databases/test`)
  const [testingId, setTestingId] = useState(null);
  const [testBanner, setTestBanner] = useState(null);

  // Add Database modal state (connectionUrl is cleared immediately on close/save)
  const [isAddOpen, setIsAddOpen] = useState(false);
  const [form, setForm] = useState(EMPTY_FORM);
  const [formErrors, setFormErrors] = useState({});
  const [formServerError, setFormServerError] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [isTestingCandidate, setIsTestingCandidate] = useState(false);
  const [candidateProbeResult, setCandidateProbeResult] = useState(null);

  // Detail drawer & delete confirmation states
  const [selectedDb, setSelectedDb] = useState(null);
  const [deleteTarget, setDeleteTarget] = useState(null);
  const [isDeleting, setIsDeleting] = useState(false);
  const [deleteError, setDeleteError] = useState('');
  const [toast, setToast] = useState(null);

  const fetchDatabases = useCallback(async (nextSkip = 0) => {
    setIsLoading(true);
    setLoadError('');
    try {
      const response = await databasesApi.list({ skip: nextSkip, limit: PAGE_SIZE });
      setItems(Array.isArray(response?.items) ? response.items : []);
      setTotal(typeof response?.total === 'number' ? response.total : 0);
      setSkip(typeof response?.skip === 'number' ? response.skip : nextSkip);
    } catch (err) {
      setLoadError(
        getReadableErrorMessage(err, 'Unable to load registered database connections.')
      );
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchDatabases(0);
  }, [fetchDatabases]);

  const handleCloseAddModal = () => {
    setIsAddOpen(false);
    setForm(EMPTY_FORM);
    setFormErrors({});
    setFormServerError('');
    setCandidateProbeResult(null);
  };

  const handleOpenAddModal = () => {
    setForm(EMPTY_FORM);
    setFormErrors({});
    setFormServerError('');
    setCandidateProbeResult(null);
    setIsAddOpen(true);
  };

  const handleTestSavedConnection = async (record) => {
    setTestingId(record.id);
    setTestBanner(null);
    try {
      const result = await databasesApi.testConnection({
        database_connection_id: record.id,
      });
      setTestBanner({
        databaseName: record.name,
        reachable: Boolean(result?.reachable),
        databaseType: result?.database_type || record.database_type,
        tablesDetected: Array.isArray(result?.tables_detected) ? result.tables_detected : [],
        message:
          result?.message ||
          (result?.reachable ? 'Connection succeeded.' : 'Connection test failed.'),
      });
    } catch (err) {
      setTestBanner({
        databaseName: record.name,
        reachable: false,
        databaseType: record.database_type,
        tablesDetected: [],
        message: getReadableErrorMessage(err, 'Unable to test database connectivity.'),
      });
    } finally {
      setTestingId(null);
    }
  };

  const handleTestCandidateUrl = async () => {
    setFormServerError('');
    setCandidateProbeResult(null);
    const trimmedUrl = form.connectionUrl.trim();
    if (!trimmedUrl || trimmedUrl.length < 8) {
      setFormErrors((prev) => ({
        ...prev,
        connectionUrl: 'Enter a valid connection URL before testing.',
      }));
      return;
    }

    setIsTestingCandidate(true);
    try {
      const result = await databasesApi.testConnection({
        database_type: form.databaseType,
        connection_url: trimmedUrl,
      });
      setCandidateProbeResult({
        reachable: Boolean(result?.reachable),
        tablesDetected: Array.isArray(result?.tables_detected) ? result.tables_detected : [],
        message:
          result?.message ||
          (result?.reachable ? 'Connection succeeded.' : 'Unable to reach target database.'),
      });
    } catch (err) {
      setCandidateProbeResult({
        reachable: false,
        tablesDetected: [],
        message: getReadableErrorMessage(err, 'Connection test failed.'),
      });
    } finally {
      setIsTestingCandidate(false);
    }
  };

  const handleCreateDatabase = async (event) => {
    event.preventDefault();
    setFormServerError('');
    const validationErrors = validateDatabaseForm(form);
    setFormErrors(validationErrors);
    if (Object.keys(validationErrors).length > 0) {
      return;
    }

    setIsSubmitting(true);
    try {
      const payload = {
        name: form.name.trim(),
        description: form.description.trim() || null,
        database_type: form.databaseType,
        connection_url: form.connectionUrl.trim(),
        sensitive_tables: parseSensitiveTablesInput(form.sensitiveTables),
      };
      const created = await databasesApi.create(payload);
      // Immediately purge plaintext connection_url from component memory
      handleCloseAddModal();
      setToast({
        type: 'info',
        message: `Database "${created.name}" registered with encrypted credentials.`,
      });
      await fetchDatabases(0);
    } catch (err) {
      setFormServerError(
        getReadableErrorMessage(err, 'Unable to register database connection.')
      );
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setIsDeleting(true);
    setDeleteError('');
    try {
      await databasesApi.remove(deleteTarget.id);
      const removedName = deleteTarget.name;
      if (selectedDb?.id === deleteTarget.id) {
        setSelectedDb(null);
      }
      if (testBanner?.databaseName === removedName) {
        setTestBanner(null);
      }
      setDeleteTarget(null);
      setToast({
        type: 'info',
        message: `Database "${removedName}" deleted.`,
      });
      const nextSkip = items.length === 1 && skip >= PAGE_SIZE ? skip - PAGE_SIZE : skip;
      await fetchDatabases(nextSkip);
    } catch (err) {
      setDeleteError(
        getReadableErrorMessage(err, 'Unable to delete database connection.')
      );
    } finally {
      setIsDeleting(false);
    }
  };

  const columns = [
    {
      key: 'name',
      header: 'Name',
      render: (row) => (
        <div>
          <div className={`font-semibold ${THEME.text.heading}`}>{row.name}</div>
          {row.description && (
            <p className={`text-xs ${THEME.text.muted} mt-0.5 line-clamp-1`}>
              {row.description}
            </p>
          )}
          {Array.isArray(row.sensitive_tables) && row.sensitive_tables.length > 0 && (
            <div className="flex items-center gap-1 flex-wrap mt-1.5">
              <span className={`text-[11px] font-medium ${THEME.text.muted}`}>
                Sensitive:
              </span>
              {row.sensitive_tables.map((tbl) => (
                <Badge key={tbl} variant="REQUIRE_APPROVAL">
                  {tbl}
                </Badge>
              ))}
            </div>
          )}
        </div>
      ),
    },
    {
      key: 'database_type',
      header: 'Type',
      render: (row) => (
        <Badge variant="DEFAULT">{String(row.database_type || 'sqlite').toUpperCase()}</Badge>
      ),
    },
    {
      key: 'is_active',
      header: 'Status',
      render: (row) => (
        <StatusBadge status={row.is_active !== false ? 'ACTIVE' : 'INACTIVE'} />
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
        <div className="flex items-center gap-2 flex-wrap">
          <Button
            variant="secondary"
            size="sm"
            isLoading={testingId === row.id}
            disabled={testingId !== null}
            aria-label={`Test connection for ${row.name}`}
            onClick={() => handleTestSavedConnection(row)}
          >
            <PlugZap className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
            <span>Test connection</span>
          </Button>
          <Button
            variant="ghost"
            size="sm"
            aria-label={`Inspect database ${row.name}`}
            onClick={() => setSelectedDb(row)}
          >
            <Eye className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
            <span>Details</span>
          </Button>
          <Button
            variant="ghost"
            size="sm"
            disabled={testingId === row.id}
            aria-label={`Delete database ${row.name}`}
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
            <h1 className={`text-xl font-bold ${THEME.text.heading}`}>Databases</h1>
            <p className={`text-sm ${THEME.text.body} mt-0.5`}>
              Register protected target databases. Connection URLs are encrypted server-side and never displayed.
            </p>
          </div>
          <Button variant="primary" onClick={handleOpenAddModal}>
            <Plus className="w-4 h-4" />
            <span>Add Database</span>
          </Button>
        </div>
      </div>

      <div className="max-w-6xl mx-auto px-6 py-6 space-y-5 animate-avx-fade-in">
        {testBanner && (
          <Card
            data-testid="database-test-banner"
            variant="subtle"
            className="p-4 flex items-start justify-between gap-4"
          >
            <div className="flex items-start gap-3">
              <div
                className={`w-9 h-9 rounded-xl flex items-center justify-center shrink-0 ${
                  testBanner.reachable
                    ? 'bg-[var(--avx-allow-bg)] border border-[var(--avx-allow-border)] text-[var(--avx-allow-text)]'
                    : 'bg-[var(--avx-block-bg)] border border-[var(--avx-block-border)] text-[var(--avx-block-text)]'
                }`}
              >
                {testBanner.reachable ? (
                  <CheckCircle2 className="w-5 h-5" />
                ) : (
                  <XCircle className="w-5 h-5" />
                )}
              </div>
              <div className="space-y-1">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className={`text-sm font-bold ${THEME.text.heading}`}>
                    Connectivity Probe: {testBanner.databaseName}
                  </span>
                  <StatusBadge
                    status={testBanner.reachable ? 'CONNECTED' : 'UNREACHABLE'}
                  />
                </div>
                <p className={`text-xs ${THEME.text.body}`}>{testBanner.message}</p>
                {testBanner.reachable && testBanner.tablesDetected.length > 0 && (
                  <div className="flex items-center gap-1.5 flex-wrap pt-1">
                    <span className={`text-xs font-semibold ${THEME.text.heading}`}>
                      Tables detected:
                    </span>
                    {testBanner.tablesDetected.map((tbl) => (
                      <Badge key={tbl} variant="DEFAULT">
                        {tbl}
                      </Badge>
                    ))}
                  </div>
                )}
              </div>
            </div>
            <Button variant="ghost" size="sm" onClick={() => setTestBanner(null)}>
              Dismiss
            </Button>
          </Card>
        )}

        <DataTable
          columns={columns}
          data={items}
          isLoading={isLoading}
          error={loadError}
          onRetry={() => fetchDatabases(skip)}
          emptyIcon={Database}
          emptyTitle="No target databases registered"
          emptyDescription="Add a SQLite or PostgreSQL target database connection to enforce policies on agent queries."
          emptyAction={
            <Button variant="primary" onClick={handleOpenAddModal}>
              <Plus className="w-4 h-4" />
              <span>Add Database</span>
            </Button>
          }
          total={total}
          skip={skip}
          limit={PAGE_SIZE}
          onPageChange={(nextSkip) => fetchDatabases(nextSkip)}
          caption="Registered target database connections"
        />
      </div>

      {/* Add Database Modal (never pre-fills or retains credentials) */}
      <Modal
        isOpen={isAddOpen}
        onClose={handleCloseAddModal}
        title="Register Target Database"
        subtitle="Credentials are encrypted before persistence and are never returned by any API endpoint."
        disableClose={isSubmitting || isTestingCandidate}
        footer={
          <>
            <Button
              variant="secondary"
              onClick={handleCloseAddModal}
              disabled={isSubmitting || isTestingCandidate}
            >
              Cancel
            </Button>
            <Button
              variant="secondary"
              isLoading={isTestingCandidate}
              disabled={isSubmitting}
              onClick={handleTestCandidateUrl}
            >
              <PlugZap className={`w-4 h-4 ${THEME.text.iconAccent}`} />
              <span>Test connection</span>
            </Button>
            <Button
              type="submit"
              form="add-database-form"
              variant="primary"
              isLoading={isSubmitting}
              disabled={isTestingCandidate}
            >
              Save Connection
            </Button>
          </>
        }
      >
        <form
          id="add-database-form"
          onSubmit={handleCreateDatabase}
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

          <FormField id="db-name-input" label="Connection Name" required error={formErrors.name}>
            <TextInput
              id="db-name-input"
              value={form.name}
              onChange={(e) => {
                setForm((prev) => ({ ...prev, name: e.target.value }));
                setFormErrors((prev) => ({ ...prev, name: '' }));
              }}
              disabled={isSubmitting || isTestingCandidate}
              hasError={Boolean(formErrors.name)}
              placeholder="delivery-demo"
            />
          </FormField>

          <FormField id="db-type-select" label="Database Type" required>
            <SelectInput
              id="db-type-select"
              value={form.databaseType}
              onChange={(e) => {
                setForm((prev) => ({ ...prev, databaseType: e.target.value }));
                setCandidateProbeResult(null);
              }}
              disabled={isSubmitting || isTestingCandidate}
            >
              <option value="sqlite">SQLite</option>
              <option value="postgresql">PostgreSQL</option>
            </SelectInput>
          </FormField>

          <FormField
            id="db-connection-url-input"
            label="Connection URL (Write-Only)"
            required
            error={formErrors.connectionUrl}
            hint="Encrypted at rest with Fernet; never displayed after saving."
          >
            <TextInput
              id="db-connection-url-input"
              type="password"
              value={form.connectionUrl}
              onChange={(e) => {
                setForm((prev) => ({ ...prev, connectionUrl: e.target.value }));
                setFormErrors((prev) => ({ ...prev, connectionUrl: '' }));
                setCandidateProbeResult(null);
              }}
              disabled={isSubmitting || isTestingCandidate}
              hasError={Boolean(formErrors.connectionUrl)}
              placeholder={
                form.databaseType === 'sqlite'
                  ? 'sqlite:///./data/delivery_demo.db'
                  : 'postgresql://host:5432/dbname'
              }
              className="font-mono"
            />
          </FormField>

          <FormField
            id="db-sensitive-tables-input"
            label="Sensitive Tables (Optional)"
            error={formErrors.sensitiveTables}
            hint="Comma-separated table names containing PII or payment records (e.g. customers, payments, drivers)."
          >
            <TextInput
              id="db-sensitive-tables-input"
              value={form.sensitiveTables}
              onChange={(e) => {
                setForm((prev) => ({ ...prev, sensitiveTables: e.target.value }));
                setFormErrors((prev) => ({ ...prev, sensitiveTables: '' }));
              }}
              disabled={isSubmitting || isTestingCandidate}
              hasError={Boolean(formErrors.sensitiveTables)}
              placeholder="customers, payments, drivers"
            />
          </FormField>

          <FormField id="db-description-input" label="Description (Optional)">
            <TextInput
              id="db-description-input"
              value={form.description}
              onChange={(e) => setForm((prev) => ({ ...prev, description: e.target.value }))}
              disabled={isSubmitting || isTestingCandidate}
              placeholder="Short description of this database"
            />
          </FormField>

          {candidateProbeResult && (
            <div
              data-testid="candidate-test-result"
              className={`p-3.5 rounded-xl border text-xs ${
                candidateProbeResult.reachable
                  ? 'bg-[var(--avx-allow-bg)] border-[var(--avx-allow-border)] text-[var(--avx-allow-text)]'
                  : 'bg-[var(--avx-block-bg)] border-[var(--avx-block-border)] text-[var(--avx-block-text)]'
              }`}
            >
              <div className="font-semibold mb-0.5">
                {candidateProbeResult.reachable ? 'Connection Verified' : 'Connection Failed'}
              </div>
              <div>{candidateProbeResult.message}</div>
              {candidateProbeResult.reachable &&
                candidateProbeResult.tablesDetected.length > 0 && (
                  <div className="mt-1.5 font-mono">
                    Tables: {candidateProbeResult.tablesDetected.join(', ')}
                  </div>
                )}
            </div>
          )}
        </form>
      </Modal>

      {/* Database Metadata Detail Drawer */}
      <DetailDrawer
        isOpen={Boolean(selectedDb)}
        onClose={() => setSelectedDb(null)}
        title={selectedDb ? `Database: ${selectedDb.name}` : 'Database Details'}
        subtitle="Non-sensitive registration metadata"
      >
        {selectedDb && (
          <div className="space-y-4 text-sm">
            <div className="p-3.5 rounded-xl bg-[var(--avx-approval-bg)] border border-[var(--avx-approval-border)] flex items-start gap-2.5 text-xs text-[var(--avx-approval-text)]">
              <ShieldAlert className={`w-4 h-4 shrink-0 mt-0.5 ${THEME.text.iconAccent}`} />
              <span>
                Stored connection credentials are encrypted server-side and are never transmitted to the browser.
              </span>
            </div>

            <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className={`p-3 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>ID</dt>
                <dd className={`font-mono font-semibold ${THEME.text.heading} mt-1`}>
                  #{selectedDb.id}
                </dd>
              </div>
              <div className={`p-3 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>Type</dt>
                <dd className="mt-1">
                  <Badge variant="DEFAULT">
                    {String(selectedDb.database_type).toUpperCase()}
                  </Badge>
                </dd>
              </div>
              <div className={`p-3 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>Status</dt>
                <dd className="mt-1">
                  <StatusBadge
                    status={selectedDb.is_active !== false ? 'ACTIVE' : 'INACTIVE'}
                  />
                </dd>
              </div>
              <div className={`p-3 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>Created</dt>
                <dd className={`font-medium ${THEME.text.heading} mt-1`}>
                  {formatLocalDateTime(selectedDb.created_at)}
                </dd>
              </div>
            </dl>

            {selectedDb.description && (
              <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <span className={`block text-xs font-semibold uppercase ${THEME.text.muted} mb-1`}>
                  Description
                </span>
                <p className={THEME.text.heading}>{selectedDb.description}</p>
              </div>
            )}

            <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardSubtle}`}>
              <span className={`block text-xs font-semibold uppercase ${THEME.text.muted} mb-2`}>
                Sensitive Tables
              </span>
              {Array.isArray(selectedDb.sensitive_tables) &&
              selectedDb.sensitive_tables.length > 0 ? (
                <div className="flex items-center gap-1.5 flex-wrap">
                  {selectedDb.sensitive_tables.map((tbl) => (
                    <Badge key={tbl} variant="REQUIRE_APPROVAL">
                      {tbl}
                    </Badge>
                  ))}
                </div>
              ) : (
                <span className={`text-xs ${THEME.text.muted}`}>
                  None configured beyond global defaults
                </span>
              )}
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
        title="Delete Database Connection"
        description={
          deleteTarget
            ? `Remove registered connection "${deleteTarget.name}" from AgentVaultX metadata? Underlying database files and tables will not be modified.`
            : ''
        }
        confirmLabel="Delete Connection"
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
