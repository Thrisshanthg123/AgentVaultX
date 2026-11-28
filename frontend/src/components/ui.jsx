import React from 'react';
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Construction,
  Database,
  Loader2,
  X,
} from 'lucide-react';

/**
 * Reusable surface Card with pure white or light-gray (#F8FAFC) background,
 * thin border, and rounded-2xl corners.
 */
export function Card({ children, className = '', variant = 'white', ...props }) {
  const bgClass = variant === 'subtle' ? 'bg-[#F8FAFC]' : 'bg-white';
  return (
    <div
      className={`${bgClass} border border-slate-200 rounded-2xl shadow-xs ${className}`}
      {...props}
    >
      {children}
    </div>
  );
}

/**
 * Reusable Button component. Primary buttons are yellow (#F59E0B) with dark slate text (#0F172A).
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
  const variantClasses = {
    primary:
      'bg-[#F59E0B] hover:bg-[#D97706] text-[#0F172A] font-semibold shadow-xs border border-amber-500/20',
    secondary:
      'bg-[#F8FAFC] hover:bg-slate-100 text-[#0F172A] font-medium border border-slate-200',
    ghost: 'bg-transparent hover:bg-slate-100 text-[#475569] hover:text-[#0F172A] font-medium',
    danger: 'bg-red-600 hover:bg-red-700 text-white font-semibold',
  };

  const sizeClasses = {
    sm: 'px-3 py-1.5 text-xs rounded-xl',
    md: 'px-4 py-2.5 text-sm rounded-xl',
    lg: 'px-5 py-3 text-base rounded-2xl',
  };

  return (
    <button
      type={type}
      disabled={disabled || isLoading}
      className={`inline-flex items-center justify-center gap-2 transition-colors focus:outline-none focus:ring-2 focus:ring-amber-400/50 disabled:opacity-55 disabled:cursor-not-allowed ${
        variantClasses[variant] || variantClasses.primary
      } ${sizeClasses[size] || sizeClasses.md} ${className}`}
      {...props}
    >
      {isLoading && <Loader2 className="w-4 h-4 animate-spin text-[#0F172A]" />}
      {children}
    </button>
  );
}

/**
 * Semantic Badge supporting decision variants (ALLOW, BLOCK, REQUIRE_APPROVAL)
 * and risk variants (LOW, MEDIUM, HIGH, CRITICAL).
 */
export function Badge({ variant = 'default', children, className = '' }) {
  const normalized = String(variant || 'default').toUpperCase();

  const styles = {
    ALLOW: 'bg-emerald-50 text-emerald-800 border-emerald-200',
    BLOCK: 'bg-red-50 text-red-800 border-red-200',
    REQUIRE_APPROVAL: 'bg-[#FEF3C7] text-amber-900 border-amber-300',
    LOW: 'bg-emerald-50 text-emerald-800 border-emerald-200',
    MEDIUM: 'bg-[#FEF3C7] text-amber-900 border-amber-300',
    HIGH: 'bg-red-50 text-red-800 border-red-200',
    CRITICAL: 'bg-[#450A0A] text-red-50 border-red-900',
    DEFAULT: 'bg-slate-100 text-[#0F172A] border-slate-200',
  };

  const badgeStyle = styles[normalized] || styles.DEFAULT;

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
 * Reusable Table component with clean light-theme borders and empty state support.
 */
export function Table({ columns = [], data = [], emptyMessage = 'No records available.' }) {
  return (
    <div className="overflow-x-auto border border-slate-200 rounded-2xl bg-white">
      <table className="min-w-full divide-y divide-slate-200 text-sm">
        <thead className="bg-[#F8FAFC]">
          <tr>
            {columns.map((col) => (
              <th
                key={col.key || col.header}
                scope="col"
                className="px-4 py-3 text-left text-xs font-semibold uppercase tracking-wider text-[#0F172A]"
              >
                {col.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100 bg-white">
          {data.length === 0 ? (
            <tr>
              <td
                colSpan={Math.max(columns.length, 1)}
                className="px-4 py-8 text-center text-[#475569]"
              >
                {emptyMessage}
              </td>
            </tr>
          ) : (
            data.map((row, idx) => (
              <tr key={row.id || idx} className="hover:bg-[#F8FAFC] transition-colors">
                {columns.map((col) => (
                  <td key={col.key || col.header} className="px-4 py-3 text-[#475569]">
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
 * EmptyState panel with a yellow Lucide icon inside a soft yellow rounded square.
 */
export function EmptyState({
  icon,
  title = 'No data yet',
  description = 'Records will appear here once connected endpoints return live data.',
  action = null,
}) {
  const IconComponent = icon || Database;
  return (
    <Card variant="subtle" className="p-10 text-center max-w-xl mx-auto my-6">
      <div className="w-12 h-12 rounded-2xl bg-[#FEF3C7] border border-amber-200 flex items-center justify-center mx-auto mb-4">
        <IconComponent className="w-6 h-6 text-[#D97706]" />
      </div>
      <h3 className="text-base font-semibold text-[#0F172A] mb-1">{title}</h3>
      <p className="text-sm text-[#475569] mb-5">{description}</p>
      {action && <div>{action}</div>}
    </Card>
  );
}

/**
 * LoadingSpinner with subtle amber ring.
 */
export function LoadingSpinner({ label = 'Loading...' }) {
  return (
    <div
      role="status"
      className="flex flex-col items-center justify-center gap-3 py-12 text-[#475569]"
    >
      <Loader2 className="w-7 h-7 animate-spin text-[#F59E0B]" />
      {label && <span className="text-sm font-medium text-[#475569]">{label}</span>}
    </div>
  );
}

/**
 * ErrorMessage alert box.
 */
export function ErrorMessage({ message, onDismiss }) {
  if (!message) return null;
  return (
    <div
      role="alert"
      className="flex items-start justify-between gap-3 p-4 rounded-2xl bg-red-50 border border-red-200 text-red-900 text-sm"
    >
      <div className="flex items-start gap-2.5">
        <AlertCircle className="w-5 h-5 text-red-600 shrink-0 mt-0.5" />
        <span>{message}</span>
      </div>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          aria-label="Dismiss error"
          className="text-red-700 hover:text-red-900"
        >
          <X className="w-4 h-4" />
        </button>
      )}
    </div>
  );
}

/**
 * UnderDevelopment panel clearly stating which phase completes the feature.
 */
export function UnderDevelopment({
  featureName,
  phase,
  description = 'This module will connect to real backend endpoints when its phase is implemented.',
}) {
  return (
    <Card variant="subtle" className="p-8 max-w-2xl mx-auto my-6">
      <div className="flex items-start gap-4">
        <div className="w-12 h-12 rounded-2xl bg-[#FEF3C7] border border-amber-200 flex items-center justify-center shrink-0">
          <Construction className="w-6 h-6 text-[#D97706]" />
        </div>
        <div>
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-semibold bg-[#FEF3C7] text-[#0F172A] border border-amber-300 mb-2">
            <span>Under development</span>
            {phase && <span>• {phase}</span>}
          </div>
          <h2 className="text-lg font-bold text-[#0F172A] mb-1">
            {featureName || 'Feature under development'}
          </h2>
          <p className="text-sm text-[#475569] leading-relaxed">{description}</p>
        </div>
      </div>
    </Card>
  );
}

/**
 * Pagination UI component.
 */
export function Pagination({ currentPage = 1, totalPages = 1, onPageChange }) {
  const canPrev = currentPage > 1;
  const canNext = currentPage < totalPages;

  return (
    <div className="flex items-center justify-between px-4 py-3 bg-[#F8FAFC] border border-slate-200 rounded-2xl text-sm">
      <span className="text-[#475569]">
        Page <strong className="text-[#0F172A]">{currentPage}</strong> of{' '}
        <strong className="text-[#0F172A]">{Math.max(totalPages, 1)}</strong>
      </span>
      <div className="flex items-center gap-2">
        <Button
          variant="secondary"
          size="sm"
          disabled={!canPrev}
          onClick={() => canPrev && onPageChange && onPageChange(currentPage - 1)}
        >
          <ChevronLeft className="w-4 h-4" />
          Previous
        </Button>
        <Button
          variant="secondary"
          size="sm"
          disabled={!canNext}
          onClick={() => canNext && onPageChange && onPageChange(currentPage + 1)}
        >
          Next
          <ChevronRight className="w-4 h-4" />
        </Button>
      </div>
    </div>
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
          ? 'bg-red-50 border-red-200 text-red-900'
          : 'bg-white border-slate-200 text-[#0F172A]'
      }`}
    >
      <div className="w-8 h-8 rounded-xl bg-[#FEF3C7] flex items-center justify-center shrink-0">
        {isError ? (
          <AlertTriangle className="w-4 h-4 text-red-600" />
        ) : (
          <CheckCircle2 className="w-4 h-4 text-[#D97706]" />
        )}
      </div>
      <span className="font-medium">{message}</span>
      {onClose && (
        <button
          type="button"
          onClick={onClose}
          aria-label="Close notification"
          className="text-slate-400 hover:text-[#0F172A]"
        >
          <X className="w-4 h-4" />
        </button>
      )}
    </div>
  );
}
