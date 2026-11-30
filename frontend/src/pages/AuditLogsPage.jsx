import React, { useCallback, useEffect, useState } from 'react';
import { Eye, FileSearch, FilterX } from 'lucide-react';
import { auditLogsApi } from '../api/client';
import {
  Badge,
  Button,
  Card,
  CopyButton,
  DataTable,
  DecisionBadge,
  DetailDrawer,
  FormField,
  RiskBadge,
  SelectInput,
  TextInput,
} from '../components/ui';
import { THEME } from '../theme';
import { formatLocalDateTime, getReadableErrorMessage } from '../utils/formatters';

const PAGE_SIZE = 10;

function toStartOfDayIso(dateStr) {
  if (!dateStr) return undefined;
  return `${dateStr}T00:00:00Z`;
}

function toEndOfDayIso(dateStr) {
  if (!dateStr) return undefined;
  return `${dateStr}T23:59:59Z`;
}

export function AuditLogsPage() {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [skip, setSkip] = useState(0);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState('');

  // Filters (`GET /api/audit-logs` — no export button because no export endpoint exists)
  const [agentFilter, setAgentFilter] = useState('');
  const [decisionFilter, setDecisionFilter] = useState('');
  const [actorFilter, setActorFilter] = useState('');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');

  // Detail drawer state
  const [selectedAudit, setSelectedAudit] = useState(null);

  const fetchAuditLogs = useCallback(
    async ({
      nextSkip = 0,
      nextAgent = agentFilter,
      nextDecision = decisionFilter,
      nextActor = actorFilter,
      nextStart = startDate,
      nextEnd = endDate,
    } = {}) => {
      if (nextStart && nextEnd && nextStart > nextEnd) {
        setLoadError('Start date must be earlier than or equal to end date.');
        setIsLoading(false);
        return;
      }

      setIsLoading(true);
      setLoadError('');
      try {
        const response = await auditLogsApi.list({
          skip: nextSkip,
          limit: PAGE_SIZE,
          agent: nextAgent.trim() || undefined,
          decision: nextDecision || undefined,
          actor_type: nextActor || undefined,
          start_date: toStartOfDayIso(nextStart),
          end_date: toEndOfDayIso(nextEnd),
        });
        setItems(Array.isArray(response?.items) ? response.items : []);
        setTotal(typeof response?.total === 'number' ? response.total : 0);
        setSkip(typeof response?.skip === 'number' ? response.skip : nextSkip);
      } catch (err) {
        setLoadError(getReadableErrorMessage(err, 'Unable to load immutable audit logs.'));
      } finally {
        setIsLoading(false);
      }
    },
    [agentFilter, decisionFilter, actorFilter, startDate, endDate]
  );

  useEffect(() => {
    fetchAuditLogs({
      nextSkip: 0,
      nextAgent: agentFilter,
      nextDecision: decisionFilter,
      nextActor: actorFilter,
      nextStart: startDate,
      nextEnd: endDate,
    });
  }, [agentFilter, decisionFilter, actorFilter, startDate, endDate, fetchAuditLogs]);

  const hasActiveFilters = Boolean(
    agentFilter.trim() || decisionFilter || actorFilter || startDate || endDate
  );

  const handleClearFilters = () => {
    setAgentFilter('');
    setDecisionFilter('');
    setActorFilter('');
    setStartDate('');
    setEndDate('');
  };

  const columns = [
    {
      key: 'created_at',
      header: 'Timestamp',
      render: (row) => (
        <span className="whitespace-nowrap text-xs font-medium">
          {formatLocalDateTime(row.created_at)}
        </span>
      ),
    },
    {
      key: 'event_type',
      header: 'Event',
      render: (row) => <Badge variant="DEFAULT">{row.event_type}</Badge>,
    },
    {
      key: 'actor',
      header: 'Actor',
      render: (row) => (
        <div>
          <span className={`font-semibold ${THEME.text.heading}`}>
            {row.agent_name ||
              (row.agent_id ? `Agent #${row.agent_id}` : row.actor_type || 'system')}
          </span>
          <span className={`block text-xs ${THEME.text.muted} capitalize`}>
            {row.actor_type}
          </span>
        </div>
      ),
    },
    {
      key: 'decision',
      header: 'Decision / Risk',
      render: (row) => (
        <div className="flex items-center gap-1.5 flex-wrap">
          {row.decision ? (
            <DecisionBadge decision={row.decision} />
          ) : (
            <span className={`text-xs ${THEME.text.muted}`}>—</span>
          )}
          {row.risk_category && (
            <RiskBadge category={row.risk_category} score={row.risk_score} />
          )}
        </div>
      ),
    },
    {
      key: 'reason',
      header: 'Summary / Reason',
      render: (row) => (
        <span className={`text-xs ${THEME.text.body} line-clamp-2 max-w-md`}>
          {row.reason || '—'}
        </span>
      ),
    },
    {
      key: 'actions',
      header: 'Actions',
      render: (row) => (
        <Button
          variant="ghost"
          size="sm"
          aria-label={`Inspect audit log #${row.id}`}
          onClick={() => setSelectedAudit(row)}
        >
          <Eye className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
          <span>Details</span>
        </Button>
      ),
    },
  ];

  return (
    <div className={`flex-1 ${THEME.surfaces.page}`}>
      <div className={`${THEME.surfaces.headerBar} px-6 py-5`}>
        <div className="max-w-6xl mx-auto">
          <h1 className={`text-xl font-bold ${THEME.text.heading}`}>Audit Logs</h1>
          <p className={`text-sm ${THEME.text.body} mt-0.5`}>
            Immutable record of every authentication, policy, key lifecycle, approval, and query decision event.
          </p>
        </div>
      </div>

      <div className="max-w-6xl mx-auto px-6 py-6 space-y-5 animate-avx-fade-in">
        {/* Filter Bar */}
        <Card variant="subtle" className="p-4 space-y-3">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 items-end">
            <FormField id="audit-filter-agent" label="Agent">
              <TextInput
                id="audit-filter-agent"
                value={agentFilter}
                onChange={(e) => setAgentFilter(e.target.value)}
                placeholder="Agent name or ID"
              />
            </FormField>

            <FormField id="audit-filter-decision" label="Decision">
              <SelectInput
                id="audit-filter-decision"
                value={decisionFilter}
                onChange={(e) => setDecisionFilter(e.target.value)}
              >
                <option value="">All decisions</option>
                <option value="ALLOW">ALLOW</option>
                <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
                <option value="BLOCK">BLOCK</option>
              </SelectInput>
            </FormField>

            <FormField id="audit-filter-actor" label="Actor Type">
              <SelectInput
                id="audit-filter-actor"
                value={actorFilter}
                onChange={(e) => setActorFilter(e.target.value)}
              >
                <option value="">All actors</option>
                <option value="agent">Agent</option>
                <option value="admin">Admin</option>
                <option value="system">System</option>
              </SelectInput>
            </FormField>

            <FormField id="audit-filter-start-date" label="Start Date">
              <TextInput
                id="audit-filter-start-date"
                type="date"
                value={startDate}
                onChange={(e) => setStartDate(e.target.value)}
              />
            </FormField>

            <FormField id="audit-filter-end-date" label="End Date">
              <TextInput
                id="audit-filter-end-date"
                type="date"
                value={endDate}
                onChange={(e) => setEndDate(e.target.value)}
              />
            </FormField>
          </div>

          {hasActiveFilters && (
            <div className="flex justify-end">
              <Button variant="secondary" size="sm" onClick={handleClearFilters}>
                <FilterX className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
                <span>Clear Filters</span>
              </Button>
            </div>
          )}
        </Card>

        <DataTable
          columns={columns}
          data={items}
          isLoading={isLoading}
          error={loadError}
          onRetry={() => fetchAuditLogs({ nextSkip: skip })}
          emptyIcon={FileSearch}
          emptyTitle="No audit log entries found"
          emptyDescription="No audit events matched the selected filters."
          total={total}
          skip={skip}
          limit={PAGE_SIZE}
          onPageChange={(nextSkip) => fetchAuditLogs({ nextSkip })}
          caption="Immutable security audit logs"
        />
      </div>

      {/* Audit Log Detail Drawer */}
      <DetailDrawer
        isOpen={Boolean(selectedAudit)}
        onClose={() => setSelectedAudit(null)}
        title={selectedAudit ? `Audit Event #${selectedAudit.id}` : 'Audit Event Details'}
        subtitle={selectedAudit ? selectedAudit.event_type : ''}
      >
        {selectedAudit && (
          <div className="space-y-4 text-sm">
            <div className="flex items-center gap-2 flex-wrap">
              <Badge variant="DEFAULT">{selectedAudit.event_type}</Badge>
              {selectedAudit.decision && (
                <DecisionBadge decision={selectedAudit.decision} />
              )}
              {selectedAudit.risk_category && (
                <RiskBadge
                  category={selectedAudit.risk_category}
                  score={selectedAudit.risk_score}
                />
              )}
            </div>

            <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className={`p-3 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>
                  Timestamp
                </dt>
                <dd className={`font-medium ${THEME.text.heading} mt-1`}>
                  {formatLocalDateTime(selectedAudit.created_at)}
                </dd>
              </div>
              <div className={`p-3 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>Actor</dt>
                <dd className={`font-semibold ${THEME.text.heading} mt-1`}>
                  {selectedAudit.agent_name ||
                    (selectedAudit.agent_id
                      ? `Agent #${selectedAudit.agent_id}`
                      : selectedAudit.actor_type)}
                </dd>
              </div>
              <div className={`p-3 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>
                  Client IP
                </dt>
                <dd className={`font-mono text-xs ${THEME.text.heading} mt-1`}>
                  {selectedAudit.ip_address || '—'}
                </dd>
              </div>
              <div className={`p-3 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>
                  References
                </dt>
                <dd className={`font-mono text-xs ${THEME.text.heading} mt-1`}>
                  {[
                    selectedAudit.query_request_id
                      ? `Query #${selectedAudit.query_request_id}`
                      : null,
                    selectedAudit.policy_id ? `Policy #${selectedAudit.policy_id}` : null,
                    selectedAudit.database_connection_id
                      ? `DB #${selectedAudit.database_connection_id}`
                      : null,
                  ]
                    .filter(Boolean)
                    .join(' • ') || '—'}
                </dd>
              </div>
            </dl>

            <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardSubtle}`}>
              <span className={`block text-xs font-semibold uppercase ${THEME.text.muted} mb-1`}>
                Reason
              </span>
              <p data-testid="audit-drawer-reason" className={THEME.text.heading}>
                {selectedAudit.reason || '—'}
              </p>
            </div>

            {selectedAudit.sql_statement && (
              <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardSubtle} space-y-2`}>
                <div className="flex items-center justify-between gap-2">
                  <span className={`text-xs font-semibold uppercase ${THEME.text.heading}`}>
                    SQL Statement
                  </span>
                  <CopyButton
                    value={selectedAudit.sql_statement}
                    label="Copy SQL"
                    ariaLabel="Copy audit SQL"
                  />
                </div>
                <pre className="p-3 rounded-xl bg-[var(--avx-bg-main)] border border-[var(--avx-border)] font-mono text-xs text-[var(--avx-text-heading)] overflow-x-auto whitespace-pre-wrap">
                  <code>{selectedAudit.sql_statement}</code>
                </pre>
              </div>
            )}

            {selectedAudit.details && Object.keys(selectedAudit.details).length > 0 && (
              <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardSubtle} space-y-2`}>
                <span className={`block text-xs font-semibold uppercase ${THEME.text.muted}`}>
                  Structured Metadata
                </span>
                <pre
                  data-testid="audit-drawer-details"
                  className="p-3 rounded-xl bg-[var(--avx-bg-main)] border border-[var(--avx-border)] font-mono text-xs text-[var(--avx-text-heading)] overflow-x-auto whitespace-pre-wrap"
                >
                  <code>{JSON.stringify(selectedAudit.details, null, 2)}</code>
                </pre>
              </div>
            )}
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
