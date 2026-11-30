import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  CheckSquare,
  Eye,
  RefreshCw,
  XCircle,
} from 'lucide-react';
import { approvalsApi } from '../api/client';
import {
  Badge,
  Button,
  ConfirmDialog,
  CopyButton,
  DataTable,
  DetailDrawer,
  RiskBadge,
  StatusBadge,
  Toast,
} from '../components/ui';
import { THEME } from '../theme';
import { formatLocalDateTime, getReadableErrorMessage } from '../utils/formatters';

const PAGE_SIZE = 10;

const APPROVAL_TABS = [
  { status: 'PENDING', label: 'Pending' },
  { status: 'APPROVED', label: 'Approved' },
  { status: 'REJECTED', label: 'Rejected' },
  { status: 'EXPIRED', label: 'Expired' },
];

export function ApprovalsPage() {
  const [activeTab, setActiveTab] = useState('PENDING');
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [skip, setSkip] = useState(0);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState('');

  // Approve / Reject confirmation step state (with exact SQL preview + optional note)
  const [decisionDialog, setDecisionDialog] = useState(null); // { mode: 'approve' | 'reject', approval }
  const [isSubmittingDecision, setIsSubmittingDecision] = useState(false);
  const [decisionError, setDecisionError] = useState('');

  // Detail drawer & toast
  const [selectedApproval, setSelectedApproval] = useState(null);
  const [toast, setToast] = useState(null);

  const fetchApprovals = useCallback(
    async ({ nextSkip = 0, nextStatus = activeTab } = {}) => {
      setIsLoading(true);
      setLoadError('');
      try {
        const response = await approvalsApi.list({
          skip: nextSkip,
          limit: PAGE_SIZE,
          status: nextStatus,
        });
        setItems(Array.isArray(response?.items) ? response.items : []);
        setTotal(typeof response?.total === 'number' ? response.total : 0);
        setSkip(typeof response?.skip === 'number' ? response.skip : nextSkip);
      } catch (err) {
        setLoadError(
          getReadableErrorMessage(err, 'Unable to load approval requests.')
        );
      } finally {
        setIsLoading(false);
      }
    },
    [activeTab]
  );

  useEffect(() => {
    fetchApprovals({ nextSkip: 0, nextStatus: activeTab });
  }, [activeTab, fetchApprovals]);

  const handleSelectTab = (status) => {
    setActiveTab(status);
    setSkip(0);
  };

  const handleOpenDecisionDialog = (mode, approval) => {
    setDecisionError('');
    setDecisionDialog({ mode, approval });
  };

  const handleCloseDecisionDialog = () => {
    if (isSubmittingDecision) return;
    setDecisionDialog(null);
    setDecisionError('');
  };

  const handleConfirmDecision = async (noteText) => {
    if (!decisionDialog) return;
    const { mode, approval } = decisionDialog;
    setIsSubmittingDecision(true);
    setDecisionError('');

    const payload = {
      note: noteText ? noteText : null,
      expected_sql: approval.raw_sql || undefined,
    };

    try {
      if (mode === 'approve') {
        const updated = await approvalsApi.approve(approval.id, payload);
        setDecisionDialog(null);
        if (selectedApproval?.id === updated.id) {
          setSelectedApproval(updated);
        }
        setToast({
          type: 'info',
          message: `Approval #${approval.id} approved (${updated.execution_status || 'EXECUTED'}).`,
        });
      } else {
        const updated = await approvalsApi.reject(approval.id, payload);
        setDecisionDialog(null);
        if (selectedApproval?.id === updated.id) {
          setSelectedApproval(updated);
        }
        setToast({
          type: 'info',
          message: `Approval #${approval.id} rejected.`,
        });
      }
      await fetchApprovals({ nextSkip: 0, nextStatus: activeTab });
    } catch (err) {
      setDecisionError(
        getReadableErrorMessage(
          err,
          mode === 'approve'
            ? 'Unable to approve query request.'
            : 'Unable to reject query request.'
        )
      );
    } finally {
      setIsSubmittingDecision(false);
    }
  };

  const columns = [
    {
      key: 'agent',
      header: 'Agent & Target',
      render: (row) => (
        <div className="space-y-1">
          <div className={`font-semibold ${THEME.text.heading}`}>
            {row.agent_name || `Agent #${row.agent_id}`}
          </div>
          <div className={`text-xs ${THEME.text.muted}`}>
            {row.database_name || `Database #${row.database_connection_id}`} • Query #
            {row.query_request_id}
          </div>
          <StatusBadge status={row.status} />
        </div>
      ),
    },
    {
      key: 'raw_sql',
      header: 'Exact SQL Statement',
      render: (row) => (
        <div className="space-y-1.5 max-w-lg">
          <div className="flex items-start justify-between gap-2 p-2.5 rounded-xl bg-[var(--avx-bg-subtle)] border border-[var(--avx-border)]">
            <pre
              data-testid={`approval-row-sql-${row.id}`}
              className="font-mono text-xs text-[var(--avx-text-heading)] overflow-x-auto whitespace-pre-wrap break-all"
            >
              <code>{row.raw_sql || '—'}</code>
            </pre>
            {row.raw_sql && (
              <CopyButton value={row.raw_sql} label="Copy" ariaLabel="Copy approval SQL" />
            )}
          </div>
          {Array.isArray(row.tables_accessed) && row.tables_accessed.length > 0 && (
            <div className="flex items-center gap-1 flex-wrap">
              {row.tables_accessed.map((tbl) => (
                <Badge key={tbl} variant="DEFAULT">
                  {tbl}
                </Badge>
              ))}
            </div>
          )}
        </div>
      ),
    },
    {
      key: 'risk',
      header: 'Risk & Reason',
      render: (row) => (
        <div className="space-y-1.5 max-w-xs">
          <RiskBadge category={row.risk_category} score={row.risk_score} />
          <p className={`text-xs ${THEME.text.body} leading-relaxed`}>{row.reason}</p>
          {row.review_comment && (
            <p className={`text-xs font-medium ${THEME.text.heading}`}>
              Note: {row.review_comment}
            </p>
          )}
        </div>
      ),
    },
    {
      key: 'timestamps',
      header: 'Created & Expiry',
      render: (row) => (
        <div className="text-xs space-y-1 whitespace-nowrap">
          <div>
            <span className={THEME.text.muted}>Created: </span>
            <span className={`font-medium ${THEME.text.heading}`}>
              {formatLocalDateTime(row.created_at)}
            </span>
          </div>
          <div>
            <span className={THEME.text.muted}>Expires: </span>
            <span className={`font-medium ${THEME.text.heading}`}>
              {formatLocalDateTime(row.expires_at)}
            </span>
          </div>
          {row.reviewed_at && (
            <div>
              <span className={THEME.text.muted}>Reviewed: </span>
              <span className={`font-medium ${THEME.text.heading}`}>
                {formatLocalDateTime(row.reviewed_at)}
              </span>
            </div>
          )}
        </div>
      ),
    },
    {
      key: 'actions',
      header: 'Actions',
      render: (row) => (
        <div className="flex items-center gap-1.5 flex-wrap">
          {row.status === 'PENDING' && (
            <>
              <Button
                variant="primary"
                size="sm"
                aria-label={`Approve request #${row.id}`}
                onClick={() => handleOpenDecisionDialog('approve', row)}
              >
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>Approve</span>
              </Button>
              <Button
                variant="danger"
                size="sm"
                aria-label={`Reject request #${row.id}`}
                onClick={() => handleOpenDecisionDialog('reject', row)}
              >
                <XCircle className="w-3.5 h-3.5" />
                <span>Reject</span>
              </Button>
            </>
          )}
          <Button
            variant="ghost"
            size="sm"
            aria-label={`Inspect approval #${row.id}`}
            onClick={() => setSelectedApproval(row)}
          >
            <Eye className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
            <span>Details</span>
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
            <h1 className={`text-xl font-bold ${THEME.text.heading}`}>Approval Center</h1>
            <p className={`text-sm ${THEME.text.body} mt-0.5`}>
              Single-use, hash-bound human-in-the-loop review for REQUIRE_APPROVAL queries.
            </p>
          </div>
          <Button
            variant="secondary"
            size="sm"
            isLoading={isLoading}
            onClick={() => fetchApprovals({ nextSkip: skip, nextStatus: activeTab })}
            aria-label="Refresh approvals"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
            <span>Refresh</span>
          </Button>
        </div>
      </div>

      <div className="max-w-6xl mx-auto px-6 py-6 space-y-5 animate-avx-fade-in">
        {/* Status Tabs: Pending / Approved / Rejected / Expired */}
        <div
          role="tablist"
          aria-label="Approval status tabs"
          className="inline-flex items-center gap-1.5 p-1.5 rounded-2xl bg-[var(--avx-bg-subtle)] border border-[var(--avx-border)] flex-wrap"
        >
          {APPROVAL_TABS.map((tab) => {
            const isSelected = activeTab === tab.status;
            return (
              <button
                key={tab.status}
                type="button"
                role="tab"
                aria-selected={isSelected}
                onClick={() => handleSelectTab(tab.status)}
                className={`px-4 py-2 rounded-xl text-xs font-semibold transition-colors focus:outline-none focus:ring-2 focus:ring-amber-400/50 ${
                  isSelected
                    ? 'bg-[var(--avx-accent-primary)] text-[var(--avx-text-heading)] border border-[var(--avx-accent-border)] shadow-xs'
                    : `${THEME.text.body} hover:bg-slate-200/60 hover:text-[var(--avx-text-heading)]`
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>

        <DataTable
          columns={columns}
          data={items}
          isLoading={isLoading}
          error={loadError}
          onRetry={() => fetchApprovals({ nextSkip: skip, nextStatus: activeTab })}
          emptyIcon={CheckSquare}
          emptyTitle={`No ${activeTab.toLowerCase()} approval requests`}
          emptyDescription={`There are currently no ${activeTab.toLowerCase()} human-review queries.`}
          total={total}
          skip={skip}
          limit={PAGE_SIZE}
          onPageChange={(nextSkip) =>
            fetchApprovals({ nextSkip, nextStatus: activeTab })
          }
          caption={`${activeTab} approval requests`}
        />
      </div>

      {/* Confirmation Step Modal — shows exact SQL + optional note before Approve or Reject */}
      <ConfirmDialog
        isOpen={Boolean(decisionDialog)}
        onClose={handleCloseDecisionDialog}
        onConfirm={handleConfirmDecision}
        title={
          decisionDialog?.mode === 'approve'
            ? `Approve Request #${decisionDialog?.approval?.id}`
            : `Reject Request #${decisionDialog?.approval?.id}`
        }
        description={
          decisionDialog?.mode === 'approve'
            ? `Verify the exact SQL statement below before approving single-use execution for "${
                decisionDialog.approval.agent_name ||
                `Agent #${decisionDialog.approval.agent_id}`
              }".`
            : `Reject this pending query from "${
                decisionDialog?.approval?.agent_name ||
                `Agent #${decisionDialog?.approval?.agent_id}`
              }" without executing it?`
        }
        sqlPreview={decisionDialog?.approval?.raw_sql || ''}
        showNoteInput={true}
        noteLabel="Review Note (Optional)"
        confirmLabel={
          decisionDialog?.mode === 'approve' ? 'Confirm Approve' : 'Confirm Reject'
        }
        confirmVariant={decisionDialog?.mode === 'approve' ? 'primary' : 'danger'}
        isLoading={isSubmittingDecision}
        error={decisionError}
      />

      {/* Full Approval Detail Drawer */}
      <DetailDrawer
        isOpen={Boolean(selectedApproval)}
        onClose={() => setSelectedApproval(null)}
        title={
          selectedApproval ? `Approval Request #${selectedApproval.id}` : 'Approval Details'
        }
        subtitle={
          selectedApproval
            ? `Query #${selectedApproval.query_request_id} • ${
                selectedApproval.agent_name || `Agent #${selectedApproval.agent_id}`
              }`
            : ''
        }
      >
        {selectedApproval && (
          <div className="space-y-4 text-sm">
            <div className="flex items-center gap-2 flex-wrap">
              <StatusBadge status={selectedApproval.status} />
              <RiskBadge
                category={selectedApproval.risk_category}
                score={selectedApproval.risk_score}
              />
              {selectedApproval.execution_status && (
                <StatusBadge status={selectedApproval.execution_status} />
              )}
            </div>

            <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardSubtle} space-y-2`}>
              <div className="flex items-center justify-between gap-2">
                <span className={`text-xs font-semibold uppercase ${THEME.text.heading}`}>
                  Exact Bound SQL Statement
                </span>
                {selectedApproval.raw_sql && (
                  <CopyButton
                    value={selectedApproval.raw_sql}
                    label="Copy SQL"
                    ariaLabel="Copy bound SQL"
                  />
                )}
              </div>
              <pre className="p-3 rounded-xl bg-[var(--avx-bg-main)] border border-[var(--avx-border)] font-mono text-xs text-[var(--avx-text-heading)] overflow-x-auto whitespace-pre-wrap">
                <code>{selectedApproval.raw_sql || '—'}</code>
              </pre>
              {selectedApproval.sql_params_hash && (
                <p className={`text-[11px] font-mono ${THEME.text.muted} break-all`}>
                  SHA-256 Binding: {selectedApproval.sql_params_hash}
                </p>
              )}
            </div>

            <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardSubtle}`}>
              <span className={`block text-xs font-semibold uppercase ${THEME.text.muted} mb-1`}>
                Triggering Policy &amp; Reason
              </span>
              <p className={`font-semibold ${THEME.text.heading}`}>
                {selectedApproval.triggered_policy_name ||
                  (selectedApproval.triggered_policy_id
                    ? `Policy #${selectedApproval.triggered_policy_id}`
                    : 'Policy Gate')}
              </p>
              <p className={`text-xs ${THEME.text.body} mt-1`}>{selectedApproval.reason}</p>
            </div>

            {selectedApproval.review_comment && (
              <div className={`p-3.5 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <span className={`block text-xs font-semibold uppercase ${THEME.text.muted} mb-1`}>
                  Reviewer Note ({selectedApproval.reviewed_by_username || 'Admin'})
                </span>
                <p className={THEME.text.heading}>{selectedApproval.review_comment}</p>
              </div>
            )}

            <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className={`p-3 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>
                  Created At
                </dt>
                <dd className={`font-medium ${THEME.text.heading} mt-1`}>
                  {formatLocalDateTime(selectedApproval.created_at)}
                </dd>
              </div>
              <div className={`p-3 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>
                  Expires At
                </dt>
                <dd className={`font-medium ${THEME.text.heading} mt-1`}>
                  {formatLocalDateTime(selectedApproval.expires_at)}
                </dd>
              </div>
              <div className={`p-3 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>
                  Reviewed At
                </dt>
                <dd className={`font-medium ${THEME.text.heading} mt-1`}>
                  {formatLocalDateTime(selectedApproval.reviewed_at)}
                </dd>
              </div>
              <div className={`p-3 rounded-xl ${THEME.surfaces.cardSubtle}`}>
                <dt className={`text-xs font-semibold uppercase ${THEME.text.muted}`}>
                  Executed At
                </dt>
                <dd className={`font-medium ${THEME.text.heading} mt-1`}>
                  {formatLocalDateTime(selectedApproval.executed_at)}
                </dd>
              </div>
            </dl>
          </div>
        )}
      </DetailDrawer>

      <Toast
        message={toast?.message}
        type={toast?.type}
        onClose={() => setToast(null)}
      />
    </div>
  );
}
