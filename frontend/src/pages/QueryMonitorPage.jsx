import React, { useCallback, useEffect, useState } from 'react';
import { Activity, Eye, FilterX, ShieldAlert } from 'lucide-react';
import { queriesApi } from '../api/client';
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
  StatusBadge,
  TextInput,
} from '../components/ui';
import { THEME } from '../theme';
import { formatLocalDateTime, getReadableErrorMessage } from '../utils/formatters';

const PAGE_SIZE = 10;

function truncateSql(sql, maxLen = 72) {
  if (!sql) return '—';
  const singleLine = String(sql).replace(/\s+/g, ' ').trim();
  if (singleLine.length <= maxLen) return singleLine;
  return `${singleLine.slice(0, maxLen)}…`;
}

function toStartOfDayIso(dateStr) {
  if (!dateStr) return undefined;
  return `${dateStr}T00:00:00Z`;
}

function toEndOfDayIso(dateStr) {
  if (!dateStr) return undefined;
  return `${dateStr}T23:59:59Z`;
}

export function QueryMonitorPage() {
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [skip, setSkip] = useState(0);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState('');

  // Filters (`GET /api/queries`)
  const [agentFilter, setAgentFilter] = useState('');
  const [decisionFilter, setDecisionFilter] = useState('');
  const [riskFilter, setRiskFilter] = useState('');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');

  // Detail drawer state
  const [selectedQuery, setSelectedQuery] = useState(null);

  const fetchQueries = useCallback(
    async ({
      nextSkip = 0,
      nextAgent = agentFilter,
      nextDecision = decisionFilter,
      nextRisk = riskFilter,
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
        const response = await queriesApi.list({
          skip: nextSkip,
          limit: PAGE_SIZE,
          agent: nextAgent.trim() || undefined,
          decision: nextDecision || undefined,
          risk: nextRisk || undefined,
          start_date: toStartOfDayIso(nextStart),
          end_date: toEndOfDayIso(nextEnd),
        });
        setItems(Array.isArray(response?.items) ? response.items : []);
        setTotal(typeof response?.total === 'number' ? response.total : 0);
        setSkip(typeof response?.skip === 'number' ? response.skip : nextSkip);
      } catch (err) {
        setLoadError(
          getReadableErrorMessage(err, 'Unable to load evaluated query history.')
        );
      } finally {
        setIsLoading(false);
      }
    },
    [agentFilter, decisionFilter, riskFilter, startDate, endDate]
  );

  useEffect(() => {
    fetchQueries({
      nextSkip: 0,
      nextAgent: agentFilter,
      nextDecision: decisionFilter,
      nextRisk: riskFilter,
      nextStart: startDate,
      nextEnd: endDate,
    });
  }, [agentFilter, decisionFilter, riskFilter, startDate, endDate, fetchQueries]);

  const hasActiveFilters = Boolean(
    agentFilter.trim() || decisionFilter || riskFilter || startDate || endDate
  );

  const handleClearFilters = () => {
    setAgentFilter('');
    setDecisionFilter('');
    setRiskFilter('');
    setStartDate('');
    setEndDate('');
  };

  const columns = [
    {
      key: 'created_at',
      header: 'Time',
      render: (row) => (
        <span className="whitespace-nowrap text-xs font-medium">
          {formatLocalDateTime(row.created_at)}
        </span>
      ),
    },
    {
      key: 'agent',
      header: 'Agent',
      render: (row) => (
        <div>
          <span className={`font-semibold ${THEME.text.heading}`}>
            {row.agent_name || `Agent #${row.agent_id}`}
          </span>
          {row.database_name && (
            <span className={`block text-xs ${THEME.text.muted}`}>{row.database_name}</span>
          )}
        </div>
      ),
    },
    {
      key: 'raw_sql',
      header: 'SQL Query',
      render: (row) => (
        <div className="space-y-1 max-w-md">
          <code className={`font-mono text-xs ${THEME.text.heading} block break-all`}>
            {truncateSql(row.raw_sql)}
          </code>
          <div className="flex items-center gap-1.5 flex-wrap">
            {row.operation_type && <Badge variant="DEFAULT">{row.operation_type}</Badge>}
            {row.touches_sensitive_table && (
              <Badge variant="REQUIRE_APPROVAL">Sensitive Table</Badge>
            )}
          </div>
        </div>
      ),
    },
    {
      key: 'decision',
      header: 'Decision',
      render: (row) => <DecisionBadge decision={row.decision} />,
    },
    {
      key: 'risk',
      header: 'Risk',
      render: (row) => (
        <RiskBadge category={row.risk_category} score={row.risk_score} />
      ),
    },
    {
      key: 'execution_status',
      header: 'Status',
      render: (row) => <StatusBadge status={row.execution_status} />,
    },
    {
      key: 'actions',
      header: 'Actions',
      render: (row) => (
        <Button
          variant="ghost"
          size="sm"
          aria-label={`Inspect query #${row.id}`}
          onClick={() => setSelectedQuery(row)}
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
          <h1 className={`text-xl font-bold ${THEME.text.heading}`}>Query Monitor</h1>
          <p className={`text-sm ${THEME.text.body} mt-0.5`}>
            Inspect evaluated agent SQL queries, policy decisions, rule-based risk scores, and execution outcomes.
          </p>
        </div>
      </div>

      <div className="max-w-6xl mx-auto px-6 py-6 space-y-5 animate-avx-fade-in">
        {/* Filter Bar */}
        <Card variant="subtle" className="p-4 space-y-3">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 items-end">
            <FormField id="qm-filter-agent" label="Agent">
              <TextInput
                id="qm-filter-agent"
                value={agentFilter}
                onChange={(e) => setAgentFilter(e.target.value)}
                placeholder="Agent name or ID"
              />
            </FormField>

            <FormField id="qm-filter-decision" label="Decision">
              <SelectInput
                id="qm-filter-decision"
                value={decisionFilter}
                onChange={(e) => setDecisionFilter(e.target.value)}
              >
                <option value="">All decisions</option>
                <option value="ALLOW">ALLOW</option>
                <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
                <option value="BLOCK">BLOCK</option>
              </SelectInput>
            </FormField>

            <FormField id="qm-filter-risk" label="Risk Level">
              <SelectInput
                id="qm-filter-risk"
                value={riskFilter}
                onChange={(e) => setRiskFilter(e.target.value)}
              >
                <option value="">All risk levels</option>
                <option value="LOW">LOW</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="HIGH">HIGH</option>
                <option value="CRITICAL">CRITICAL</option>
              </SelectInput>
            </FormField>

            <FormField id="qm-filter-start-date" label="Start Date">
              <TextInput
                id="qm-filter-start-date"
                type="date"
                value={startDate}
                onChange={(e) => setStartDate(e.target.value)}
              />
            </FormField>

            <FormField id="qm-filter-end-date" label="End Date">
              <TextInput
                id="qm-filter-end-date"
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
          onRetry={() => fetchQueries({ nextSkip: skip })}
          emptyIcon={Activity}
          emptyTitle="No evaluated queries found"
          emptyDescription="No query requests matched the active filters."
          total={total}
          skip={skip}
          limit={PAGE_SIZE}
          onPageChange={(nextSkip) => fetchQueries({ nextSkip })}
          caption="Evaluated agent SQL queries"
        />
      </div>

      {/* Query Detail Drawer */}
      <DetailDrawer
        isOpen={Boolean(selectedQuery)}
        onClose={() => setSelectedQuery(null)}
        title={selectedQuery ? `Query Request #${selectedQuery.id}` : 'Query Details'}
        subtitle={
          selectedQuery
            ? `${selectedQuery.agent_name || `Agent #${selectedQuery.agent_id}`} • ${
                selectedQuery.database_name || `Database #${selectedQuery.database_connection_id}`
              }`
            : ''
        }
      >
        {selectedQuery && (
          <div className="space-y-4 text-sm">
            <div className="flex items-center gap-2 flex-wrap">
              <DecisionBadge decision={selectedQuery.decision} />
              <RiskBadge
                category={selectedQuery.risk_category}
                score={selectedQuery.risk_score}
              />
              <StatusBadge status={selectedQuery.execution_status} />
            </div>

            {/* Full Read-Only SQL */}
            <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardSubtle} space-y-2`}>
              <div className="flex items-center justify-between gap-2">
                <span className={`text-xs font-semibold uppercase ${THEME.text.heading}`}>
                  Full SQL Statement (Read-Only)
                </span>
                <CopyButton
                  value={selectedQuery.raw_sql}
                  label="Copy SQL"
                  ariaLabel="Copy full SQL"
                />
              </div>
              <pre
                data-testid="query-drawer-sql"
                className="p-3 rounded-xl bg-[var(--avx-bg-main)] border border-[var(--avx-border)] font-mono text-xs text-[var(--avx-text-heading)] overflow-x-auto whitespace-pre-wrap"
              >
                <code>{selectedQuery.raw_sql}</code>
              </pre>
            </div>

            {/* Tables Touched */}
            <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardSubtle} space-y-2`}>
              <span className={`block text-xs font-semibold uppercase ${THEME.text.muted}`}>
                Tables Touched
              </span>
              {Array.isArray(selectedQuery.tables_accessed) &&
              selectedQuery.tables_accessed.length > 0 ? (
                <div className="flex items-center gap-1.5 flex-wrap">
                  {selectedQuery.tables_accessed.map((tbl) => (
                    <Badge key={tbl} variant="DEFAULT">
                      {tbl}
                    </Badge>
                  ))}
                  {selectedQuery.touches_sensitive_table && (
                    <Badge variant="REQUIRE_APPROVAL">Touches Sensitive Table</Badge>
                  )}
                </div>
              ) : (
                <span className={`text-xs ${THEME.text.muted}`}>None detected</span>
              )}
            </div>

            {/* Triggering Policy & Decision Reason */}
            <dl className="grid grid-cols-1 gap-3">
              <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>
                  Triggering Policy
                </dt>
                <dd
                  data-testid="query-drawer-policy"
                  className={`font-semibold ${THEME.text.heading} mt-1`}
                >
                  {selectedQuery.triggered_policy_name ||
                    (selectedQuery.triggered_policy_id
                      ? `Policy #${selectedQuery.triggered_policy_id}`
                      : 'Default Deny (No matching policy)')}
                </dd>
              </div>

              <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>
                  Decision Reason
                </dt>
                <dd
                  data-testid="query-drawer-reason"
                  className={`${THEME.text.heading} mt-1 leading-relaxed`}
                >
                  {selectedQuery.decision_reason || '—'}
                </dd>
              </div>
            </dl>

            {/* Risk Score & Triggered Rules */}
            <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardSubtle} space-y-2`}>
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <span className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>
                  Risk Assessment &amp; Triggered Rules
                </span>
                <RiskBadge
                  category={selectedQuery.risk_category}
                  score={selectedQuery.risk_score}
                />
              </div>
              {selectedQuery.risk_explanation && (
                <p className={`text-xs ${THEME.text.body}`}>
                  {selectedQuery.risk_explanation}
                </p>
              )}
              {Array.isArray(selectedQuery.risk_rules_triggered) &&
              selectedQuery.risk_rules_triggered.length > 0 ? (
                <ul
                  data-testid="query-drawer-risk-rules"
                  className="space-y-1 pt-1"
                >
                  {selectedQuery.risk_rules_triggered.map((rule, idx) => {
                    const label =
                      typeof rule === 'string'
                        ? rule
                        : `${rule.name} (+${rule.points}): ${rule.description}`;
                    return (
                      <li
                        key={`${label}-${idx}`}
                        className="flex items-center gap-2 text-xs font-mono text-[var(--avx-text-heading)]"
                      >
                        <ShieldAlert className={`w-3.5 h-3.5 shrink-0 ${THEME.text.iconAccent}`} />
                        <span>{label}</span>
                      </li>
                    );
                  })}
                </ul>
              ) : (
                <p className={`text-xs ${THEME.text.muted}`}>No risk rules triggered.</p>
              )}
            </div>

            {/* Timestamps */}
            <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className={`p-3 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>
                  Submitted At
                </dt>
                <dd className={`font-medium ${THEME.text.heading} mt-1`}>
                  {formatLocalDateTime(selectedQuery.created_at)}
                </dd>
              </div>
              <div className={`p-3 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>
                  Executed At
                </dt>
                <dd className={`font-medium ${THEME.text.heading} mt-1`}>
                  {formatLocalDateTime(selectedQuery.executed_at)}
                </dd>
              </div>
            </dl>
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
