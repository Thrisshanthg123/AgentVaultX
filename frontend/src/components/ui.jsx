import React, { useEffect, useId, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Construction,
  Copy,
  Database,
  KeyRound,
  Loader2,
  RefreshCw,
  X,
} from 'lucide-react';
import { THEME } from '../theme';

/**
 * Reusable surface Card using centralized theme tokens.
 */
export function Card({ children, className = '', variant = 'white', ...props }) {
  const surfaceClass =
    variant === 'subtle' ? THEME.surfaces.cardSubtle : THEME.surfaces.cardWhite;
  return (
    <div className={`${surfaceClass} rounded-2xl shadow-xs ${className}`} {...props}>
      {children}
    </div>
  );
}

/**
 * Reusable Button component. Disabled automatically while `isLoading` is true.
 */
export function Button({
  children,
  variant = 'primary',
  size = 'md',
  isLoading = false,
  disabled = false,
  className = '',
  type = 'button',
  ...props
}) {
  const sizeClasses = {
    sm: 'px-3 py-1.5 text-xs rounded-xl',
    md: 'px-4 py-2.5 text-sm rounded-xl',
    lg: 'px-5 py-3 text-base rounded-2xl',
  };

  const spinnerColor = variant === 'danger' ? 'text-white' : THEME.text.heading;

  return (
    <button
      type={type}
      disabled={disabled || isLoading}
      className={`inline-flex items-center justify-center gap-2 transition-colors focus:outline-none focus:ring-2 focus:ring-amber-400/50 disabled:opacity-55 disabled:cursor-not-allowed ${
        THEME.buttons[variant] || THEME.buttons.primary
      } ${sizeClasses[size] || sizeClasses.md} ${className}`}
      {...props}
    >
      {isLoading && <Loader2 className={`w-4 h-4 animate-spin ${spinnerColor}`} />}
      {children}
    </button>
  );
}

/**
 * Generic semantic Badge supporting decision, risk, and status variants from THEME.
 */
export function Badge({ variant = 'DEFAULT', children, className = '' }) {
  const normalized = String(variant || 'DEFAULT').toUpperCase();
  const badgeStyle =
    THEME.decisions[normalized] ||
    THEME.risks[normalized] ||
    THEME.statuses[normalized] ||
    THEME.statuses.DEFAULT;

  return (
    <span
      data-testid={`badge-${normalized.toLowerCase()}`}
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border ${badgeStyle} ${className}`}
    >
      {children || normalized}
    </span>
  );
}

/**
 * Policy decision badge: ALLOW (green), BLOCK (red), REQUIRE_APPROVAL (amber).
 */
export function DecisionBadge({ decision, className = '' }) {
  const normalized = String(decision || 'BLOCK').toUpperCase();
  const badgeStyle = THEME.decisions[normalized] || THEME.decisions.BLOCK;
  return (
    <span
      data-testid={`badge-${normalized.toLowerCase()}`}
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border ${badgeStyle} ${className}`}
    >
      {normalized}
    </span>
  );
}

/**
 * Risk assessment badge: LOW (green), MEDIUM (amber), HIGH (red), CRITICAL (dark red).
 */
export function RiskBadge({ category = 'LOW', score, className = '' }) {
  const normalized = String(category || 'LOW').toUpperCase();
  const badgeStyle = THEME.risks[normalized] || THEME.risks.LOW;
  return (
    <span
      data-testid={`badge-${normalized.toLowerCase()}`}
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border ${badgeStyle} ${className}`}
    >
      {normalized}
      {typeof score === 'number' ? ` (${score})` : ''}
    </span>
  );
}

/**
 * Operational status badge (ACTIVE, INACTIVE, HEALTHY, CONNECTED, UNREACHABLE, PENDING, etc.).
 */
export function StatusBadge({ status, label, className = '' }) {
  const normalized = String(status || 'DEFAULT').toUpperCase();
  const badgeStyle = THEME.statuses[normalized] || THEME.statuses.DEFAULT;
  return (
    <span
      data-testid={`status-badge-${normalized.toLowerCase()}`}
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border ${badgeStyle} ${className}`}
    >
      {label || normalized}
    </span>
  );
}

/**
 * Accessible CopyButton with visual confirmation; never logs copied values.
 */
export function CopyButton({
  value = '',
  label = 'Copy',
  ariaLabel = 'Copy to clipboard',
  className = '',
}) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    if (!value) return;
    try {
      if (navigator?.clipboard?.writeText) {
        await navigator.clipboard.writeText(String(value));
      }
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      aria-label={ariaLabel}
      className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-xl text-xs font-semibold ${THEME.surfaces.cardSubtle} ${THEME.text.heading} hover:bg-slate-100 focus:outline-none focus:ring-2 focus:ring-amber-400/50 transition-colors ${className}`}
    >
      {copied ? (
        <>
          <Check className="w-3.5 h-3.5 text-emerald-700" />
          <span>Copied</span>
        </>
      ) : (
        <>
          <Copy className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
          <span>{label}</span>
        </>
      )}
    </button>
  );
}

/**
 * EmptyState panel with an amber-tinted icon container and optional CTA button.
 */
export function EmptyState({
  icon,
  title = 'No records found',
  description = 'No matching items were returned by the server.',
  action = null,
}) {
  const IconComponent = icon || Database;
  return (
    <Card variant="subtle" className="p-10 text-center max-w-xl mx-auto my-4">
      <div
        className={`w-12 h-12 rounded-2xl ${THEME.surfaces.iconBadge} flex items-center justify-center mx-auto mb-4`}
      >
        <IconComponent className={`w-6 h-6 ${THEME.text.iconAccent}`} />
      </div>
      <h3 className={`text-base font-semibold ${THEME.text.heading} mb-1`}>{title}</h3>
      <p className={`text-sm ${THEME.text.body} mb-5`}>{description}</p>
      {action && <div>{action}</div>}
    </Card>
  );
}

/**
 * LoadingSpinner with accessible status role.
 */
export function LoadingSpinner({ label = 'Loading...' }) {
  return (
    <div
      role="status"
      className={`flex flex-col items-center justify-center gap-3 py-12 ${THEME.text.body}`}
    >
      <Loader2 className="w-7 h-7 animate-spin text-[var(--avx-accent-primary)]" />
      {label && <span className={`text-sm font-medium ${THEME.text.body}`}>{label}</span>}
    </div>
  );
}

/**
 * ErrorMessage alert banner with optional Retry and Dismiss actions.
 */
export function ErrorMessage({ message, onRetry, onDismiss, retryLabel = 'Retry' }) {
  if (!message) return null;
  return (
    <div
      role="alert"
      className="flex items-start justify-between gap-3 p-4 rounded-2xl bg-[var(--avx-block-bg)] border border-[var(--avx-block-border)] text-[var(--avx-block-text)] text-sm"
    >
      <div className="flex items-start gap-2.5">
        <AlertCircle className="w-5 h-5 shrink-0 mt-0.5" />
        <span>{message}</span>
      </div>
      <div className="flex items-center gap-2 shrink-0">
        {onRetry && (
          <Button variant="secondary" size="sm" onClick={onRetry}>
            <RefreshCw className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
            <span>{retryLabel}</span>
          </Button>
        )}
        {onDismiss && (
          <button
            type="button"
            onClick={onDismiss}
            aria-label="Dismiss error"
            className="p-1 rounded-lg hover:bg-red-100/80 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        )}
      </div>
    </div>
  );
}

/**
 * Pagination bar supporting page-based or skip/limit pagination.
 */
export function Pagination({
  currentPage = 1,
  totalPages = 1,
  totalItems,
  pageSize,
  isLoading = false,
  onPageChange,
}) {
  const safeTotalPages = Math.max(totalPages, 1);
  const canPrev = currentPage > 1 && !isLoading;
  const canNext = currentPage < safeTotalPages && !isLoading;

  const rangeStart =
    typeof totalItems === 'number' && typeof pageSize === 'number' && totalItems > 0
      ? (currentPage - 1) * pageSize + 1
      : null;
  const rangeEnd =
    rangeStart !== null ? Math.min(currentPage * pageSize, totalItems) : null;

  return (
    <div
      className={`flex items-center justify-between gap-3 flex-wrap px-4 py-3 ${THEME.surfaces.cardSubtle} rounded-2xl text-sm`}
    >
      <span className={THEME.text.body}>
        {rangeStart !== null && rangeEnd !== null ? (
          <>
            Showing <strong className={THEME.text.heading}>{rangeStart}</strong>–
            <strong className={THEME.text.heading}>{rangeEnd}</strong> of{' '}
            <strong className={THEME.text.heading}>{totalItems}</strong> (Page{' '}
            <strong className={THEME.text.heading}>{currentPage}</strong> of{' '}
            <strong className={THEME.text.heading}>{safeTotalPages}</strong>)
          </>
        ) : (
          <>
            Page <strong className={THEME.text.heading}>{currentPage}</strong> of{' '}
            <strong className={THEME.text.heading}>{safeTotalPages}</strong>
          </>
        )}
      </span>
      <div className="flex items-center gap-2">
        <Button
          variant="secondary"
          size="sm"
          disabled={!canPrev}
          onClick={() => canPrev && onPageChange && onPageChange(currentPage - 1)}
        >
          <ChevronLeft className="w-4 h-4" />
          <span>Previous</span>
        </Button>
        <Button
          variant="secondary"
          size="sm"
          disabled={!canNext}
          onClick={() => canNext && onPageChange && onPageChange(currentPage + 1)}
        >
          <span>Next</span>
          <ChevronRight className="w-4 h-4" />
        </Button>
      </div>
    </div>
  );
}

/**
 * Simple static Table kept for compatibility.
 */
export function Table({ columns = [], data = [], emptyMessage = 'No records available.' }) {
  return (
    <div className={`overflow-x-auto ${THEME.surfaces.cardWhite} rounded-2xl`}>
      <table className="min-w-full divide-y divide-slate-200 text-sm">
        <thead className="bg-[var(--avx-bg-subtle)]">
          <tr>
            {columns.map((col) => (
              <th
                key={col.key || col.header}
                scope="col"
                className={`px-4 py-3 text-left text-xs font-semibold uppercase tracking-wider ${THEME.text.heading}`}
              >
                {col.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100 bg-[var(--avx-bg-main)]">
          {data.length === 0 ? (
            <tr>
              <td
                colSpan={Math.max(columns.length, 1)}
                className={`px-4 py-8 text-center ${THEME.text.body}`}
              >
                {emptyMessage}
              </td>
            </tr>
          ) : (
            data.map((row, idx) => (
              <tr
                key={row.id ?? idx}
                className="hover:bg-[var(--avx-bg-subtle)] transition-colors"
              >
                {columns.map((col) => (
                  <td key={col.key || col.header} className={`px-4 py-3 ${THEME.text.body}`}>
                    {col.render ? col.render(row) : row[col.key]}
                  </td>
                ))}
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  );
}

/**
 * Full-featured DataTable with loading skeleton, error state + retry, empty state, and pagination.
 */
export function DataTable({
  columns = [],
  data = [],
  isLoading = false,
  error = '',
  onRetry,
  emptyIcon,
  emptyTitle = 'No records found',
  emptyDescription = 'There are no items to display yet.',
  emptyAction = null,
  total = 0,
  skip = 0,
  limit = 10,
  onPageChange,
  rowKey = 'id',
  caption,
}) {
  if (isLoading) {
    return (
      <div
        role="status"
        aria-label="Loading table data"
        data-testid="datatable-skeleton"
        className={`${THEME.surfaces.cardWhite} rounded-2xl overflow-hidden`}
      >
        <div className="px-4 py-3 bg-[var(--avx-bg-subtle)] border-b border-[var(--avx-border)] grid grid-cols-4 gap-4">
          {Array.from({ length: Math.min(Math.max(columns.length, 3), 5) }).map((_, idx) => (
            <div key={idx} className="h-3.5 bg-slate-200 rounded animate-pulse" />
          ))}
        </div>
        <div className="divide-y divide-slate-100 p-4 space-y-3">
          {[0, 1, 2].map((rowIdx) => (
            <div key={rowIdx} className="grid grid-cols-4 gap-4 pt-3 first:pt-0">
              <div className="h-4 bg-slate-100 rounded animate-pulse col-span-1" />
              <div className="h-4 bg-slate-100 rounded animate-pulse col-span-2" />
              <div className="h-4 bg-slate-100 rounded animate-pulse col-span-1" />
            </div>
          ))}
        </div>
      </div>
    );
  }

  if (error) {
    return <ErrorMessage message={error} onRetry={onRetry} />;
  }

  if (!data || data.length === 0) {
    return (
      <EmptyState
        icon={emptyIcon}
        title={emptyTitle}
        description={emptyDescription}
        action={emptyAction}
      />
    );
  }

  const safeLimit = Math.max(limit, 1);
  const currentPage = Math.floor(skip / safeLimit) + 1;
  const totalPages = Math.max(Math.ceil(total / safeLimit), 1);

  return (
    <div className="space-y-3">
      <div className={`overflow-x-auto ${THEME.surfaces.cardWhite} rounded-2xl`}>
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          {caption && <caption className="sr-only">{caption}</caption>}
          <thead className="bg-[var(--avx-bg-subtle)]">
            <tr>
              {columns.map((col) => (
                <th
                  key={col.key || col.header}
                  scope="col"
                  className={`px-4 py-3 text-left text-xs font-semibold uppercase tracking-wider ${THEME.text.heading} ${col.headerClassName || ''}`}
                >
                  {col.header}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 bg-[var(--avx-bg-main)]">
            {data.map((row, idx) => {
              const keyVal =
                typeof rowKey === 'function' ? rowKey(row, idx) : row[rowKey] ?? idx;
              return (
                <tr
                  key={keyVal}
                  className="hover:bg-[var(--avx-bg-subtle)] transition-colors align-top"
                >
                  {columns.map((col) => (
                    <td
                      key={col.key || col.header}
                      className={`px-4 py-3.5 ${THEME.text.body} ${col.cellClassName || ''}`}
                    >
                      {col.render ? col.render(row) : row[col.key]}
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {onPageChange && (total > safeLimit || skip > 0) && (
        <Pagination
          currentPage={currentPage}
          totalPages={totalPages}
          totalItems={total}
          pageSize={safeLimit}
          isLoading={isLoading}
          onPageChange={(nextPage) => onPageChange((nextPage - 1) * safeLimit)}
        />
      )}
    </div>
  );
}

/**
 * Accessible Modal dialog with Escape key handling and responsive scroll container.
 */
export function Modal({
  isOpen,
  onClose,
  title,
  subtitle,
  children,
  footer,
  maxWidthClass = 'max-w-lg',
  disableClose = false,
}) {
  const titleId = useId();

  useEffect(() => {
    if (!isOpen) return undefined;
    const handleKeyDown = (event) => {
      if (event.key === 'Escape' && !disableClose && onClose) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, disableClose, onClose]);

  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-900/40 animate-avx-fade-in"
      onClick={() => {
        if (!disableClose && onClose) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        onClick={(e) => e.stopPropagation()}
        className={`w-full ${maxWidthClass} max-h-[90vh] flex flex-col ${THEME.surfaces.cardWhite} rounded-2xl shadow-lg overflow-hidden`}
      >
        <div className="flex items-start justify-between gap-3 px-6 py-4 border-b border-[var(--avx-border)] bg-[var(--avx-bg-subtle)]">
          <div>
            <h2 id={titleId} className={`text-base font-bold ${THEME.text.heading}`}>
              {title}
            </h2>
            {subtitle && <p className={`text-xs ${THEME.text.body} mt-0.5`}>{subtitle}</p>}
          </div>
          <button
            type="button"
            disabled={disableClose}
            onClick={onClose}
            aria-label="Close modal"
            className={`p-1.5 rounded-xl ${THEME.text.body} hover:bg-slate-200/70 disabled:opacity-50`}
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6 overflow-y-auto space-y-4">{children}</div>

        {footer && (
          <div className="px-6 py-4 border-t border-[var(--avx-border)] bg-[var(--avx-bg-subtle)] flex items-center justify-end gap-2.5 flex-wrap">
            {footer}
          </div>
        )}
      </div>
    </div>
  );
}

/**
 * Confirmation dialog required before delete, revoke, approve, or reject operations.
 */
export function ConfirmDialog({
  isOpen,
  onClose,
  onConfirm,
  title = 'Confirm Action',
  description,
  sqlPreview = '',
  showNoteInput = false,
  noteLabel = 'Review Note (Optional)',
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  confirmVariant = 'danger',
  isLoading = false,
  error = '',
}) {
  const [note, setNote] = useState('');
  const noteInputId = useId();

  useEffect(() => {
    setNote('');
  }, [isOpen, title, confirmLabel]);

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title={title}
      disableClose={isLoading}
      footer={
        <>
          <Button variant="secondary" onClick={onClose} disabled={isLoading}>
            {cancelLabel}
          </Button>
          <Button
            variant={confirmVariant}
            isLoading={isLoading}
            onClick={() => onConfirm && onConfirm(note.trim())}
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      {error && <ErrorMessage message={error} />}
      <p className={`text-sm ${THEME.text.body} leading-relaxed`}>{description}</p>

      {sqlPreview && (
        <div>
          <span className={`block text-xs font-semibold uppercase ${THEME.text.heading} mb-1.5`}>
            Exact SQL Statement
          </span>
          <pre className="p-3 rounded-xl bg-[var(--avx-bg-subtle)] border border-[var(--avx-border)] font-mono text-xs text-[var(--avx-text-heading)] overflow-x-auto whitespace-pre-wrap">
            <code>{sqlPreview}</code>
          </pre>
        </div>
      )}

      {showNoteInput && (
        <div>
          <label
            htmlFor={noteInputId}
            className={`block text-xs font-semibold uppercase tracking-wider ${THEME.text.heading} mb-1.5`}
          >
            {noteLabel}
          </label>
          <textarea
            id={noteInputId}
            rows={2}
            value={note}
            onChange={(e) => setNote(e.target.value)}
            disabled={isLoading}
            placeholder="Optional audit note"
            className="w-full px-3.5 py-2 rounded-xl bg-[var(--avx-bg-main)] border border-[var(--avx-border)] text-sm text-[var(--avx-text-heading)] focus:outline-none focus:ring-2 focus:ring-amber-400/50"
          />
        </div>
      )}
    </Modal>
  );
}

/**
 * Reusable OneTimeSecretModal: displays a newly issued API key ONCE with a copy button
 * and warning banner. Closing the modal permanently purges the secret via `onClose`.
 */
export function OneTimeSecretModal({
  secretValue,
  onClose,
  title = 'Save Agent API Key Now',
  warning = 'This API key is shown only once and is never stored in plaintext. Copy it to your secure vault before closing this dialog.',
}) {
  const isOpen = Boolean(secretValue);
  if (!isOpen) return null;

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title={title}
      footer={
        <Button variant="primary" onClick={onClose}>
          I have copied this key
        </Button>
      }
    >
      <div className="p-3.5 rounded-xl bg-[var(--avx-approval-bg)] border border-[var(--avx-approval-border)] flex items-start gap-2.5 text-xs text-[var(--avx-approval-text)] font-medium">
        <KeyRound className={`w-4 h-4 shrink-0 mt-0.5 ${THEME.text.iconAccent}`} />
        <span>{warning}</span>
      </div>

      <div className="flex items-center justify-between gap-2 p-3 rounded-xl bg-[var(--avx-bg-subtle)] border border-[var(--avx-border)]">
        <code
          data-testid="one-time-secret-value"
          className={`font-mono text-xs sm:text-sm ${THEME.text.heading} break-all`}
        >
          {secretValue}
        </code>
        <CopyButton value={secretValue} label="Copy Key" ariaLabel="Copy API key" />
      </div>
    </Modal>
  );
}

/**
 * Accessible slide-over DetailDrawer for inspecting complete record details.
 */
export function DetailDrawer({ isOpen, onClose, title, subtitle, children }) {
  const titleId = useId();

  useEffect(() => {
    if (!isOpen) return undefined;
    const handleKeyDown = (event) => {
      if (event.key === 'Escape' && onClose) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/35 animate-avx-fade-in"
      onClick={onClose}
    >
      <aside
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        onClick={(e) => e.stopPropagation()}
        className={`w-full max-w-xl h-full ${THEME.surfaces.cardWhite} shadow-xl flex flex-col border-l border-[var(--avx-border)]`}
      >
        <div className="flex items-start justify-between gap-3 px-6 py-4 border-b border-[var(--avx-border)] bg-[var(--avx-bg-subtle)]">
          <div>
            <h2 id={titleId} className={`text-base font-bold ${THEME.text.heading}`}>
              {title}
            </h2>
            {subtitle && <p className={`text-xs ${THEME.text.body} mt-0.5`}>{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close details drawer"
            className={`p-1.5 rounded-xl ${THEME.text.body} hover:bg-slate-200/70`}
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto p-6 space-y-5">{children}</div>
      </aside>
    </div>
  );
}

/**
 * Reusable FormField wrapper with label, hint, and validation error text.
 */
export function FormField({ id, label, error = '', hint = '', required = false, children }) {
  const errorId = `${id}-error`;
  return (
    <div>
      <label
        htmlFor={id}
        className={`block text-xs font-semibold uppercase tracking-wider ${THEME.text.heading} mb-1.5`}
      >
        {label}
        {required && <span className="text-red-700 ml-0.5">*</span>}
      </label>
      {children}
      {hint && !error && <p className={`text-xs ${THEME.text.muted} mt-1`}>{hint}</p>}
      {error && (
        <p id={errorId} role="alert" className="text-xs font-medium text-red-700 mt-1">
          {error}
        </p>
      )}
    </div>
  );
}

/**
 * Controlled TextInput (always controlled, autoComplete="off" by default).
 */
export function TextInput({
  id,
  name,
  type = 'text',
  value = '',
  onChange,
  placeholder = '',
  disabled = false,
  hasError = false,
  className = '',
  ...props
}) {
  return (
    <input
      id={id}
      name={name || id}
      type={type}
      autoComplete="off"
      value={value}
      onChange={onChange}
      disabled={disabled}
      placeholder={placeholder}
      aria-invalid={hasError ? 'true' : 'false'}
      className={`w-full px-3.5 py-2.5 rounded-xl bg-[var(--avx-bg-main)] border ${
        hasError ? 'border-red-400' : 'border-[var(--avx-border)]'
      } text-sm text-[var(--avx-text-heading)] placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-amber-400/50 disabled:bg-slate-100 disabled:cursor-not-allowed ${className}`}
      {...props}
    />
  );
}

/**
 * Controlled SelectInput.
 */
export function SelectInput({
  id,
  name,
  value = '',
  onChange,
  disabled = false,
  hasError = false,
  children,
  className = '',
  ...props
}) {
  return (
    <select
      id={id}
      name={name || id}
      value={value}
      onChange={onChange}
      disabled={disabled}
      aria-invalid={hasError ? 'true' : 'false'}
      className={`w-full px-3.5 py-2.5 rounded-xl bg-[var(--avx-bg-main)] border ${
        hasError ? 'border-red-400' : 'border-[var(--avx-border)]'
      } text-sm text-[var(--avx-text-heading)] focus:outline-none focus:ring-2 focus:ring-amber-400/50 disabled:bg-slate-100 disabled:cursor-not-allowed ${className}`}
      {...props}
    >
      {children}
    </select>
  );
}

/**
 * UnderDevelopment panel clearly stating which backend phase completes the feature.
 */
export function UnderDevelopment({
  featureName,
  phase,
  description = 'This module will connect to real backend endpoints when its phase is implemented.',
}) {
  return (
    <Card variant="subtle" className="p-8 max-w-2xl mx-auto my-6">
      <div className="flex items-start gap-4">
        <div
          className={`w-12 h-12 rounded-2xl ${THEME.surfaces.iconBadge} flex items-center justify-center shrink-0`}
        >
          <Construction className={`w-6 h-6 ${THEME.text.iconAccent}`} />
        </div>
        <div>
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-semibold bg-[var(--avx-accent-soft)] text-[var(--avx-text-heading)] border border-[var(--avx-accent-border)] mb-2">
            <span>Under development</span>
            {phase && <span>• {phase}</span>}
          </div>
          <h2 className={`text-lg font-bold ${THEME.text.heading} mb-1`}>
            {featureName || 'Feature under development'}
          </h2>
          <p className={`text-sm ${THEME.text.body} leading-relaxed`}>{description}</p>
        </div>
      </div>
    </Card>
  );
}

/**
 * Toast notification banner.
 */
export function Toast({ message, type = 'info', onClose }) {
  if (!message) return null;
  const isError = type === 'error';
  return (
    <div
      role="status"
      className={`fixed bottom-5 right-5 z-50 flex items-center gap-3 px-4 py-3 rounded-2xl shadow-md border text-sm animate-avx-fade-in ${
        isError
          ? 'bg-[var(--avx-block-bg)] border-[var(--avx-block-border)] text-[var(--avx-block-text)]'
          : 'bg-[var(--avx-bg-main)] border-[var(--avx-border)] text-[var(--avx-text-heading)]'
      }`}
    >
      <div className="w-8 h-8 rounded-xl bg-[var(--avx-accent-soft)] flex items-center justify-center shrink-0">
        {isError ? (
          <AlertTriangle className="w-4 h-4 text-red-700" />
        ) : (
          <CheckCircle2 className={`w-4 h-4 ${THEME.text.iconAccent}`} />
        )}
      </div>
      <span className="font-medium">{message}</span>
      {onClose && (
        <button
          type="button"
          onClick={onClose}
          aria-label="Close notification"
          className="text-slate-400 hover:text-[var(--avx-text-heading)]"
        >
          <X className="w-4 h-4" />
        </button>
      )}
    </div>
  );
}
