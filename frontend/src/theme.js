/**
 * Single centralized theme configuration for AgentVaultX.
 *
 * Rules:
 * - Decision colors: ALLOW green, BLOCK red, REQUIRE_APPROVAL amber, CRITICAL dark red.
 * - Amber / yellow is used ONLY on icons, primary buttons (with dark slate text),
 *   active navigation items, badges, and chart accents — NEVER as yellow text on white.
 * - All CSS variables are defined in `src/index.css` and mapped here for shared components.
 */

export const THEME = {
  surfaces: {
    page: 'bg-[var(--avx-bg-main)] text-[var(--avx-text-body)]',
    cardWhite: 'bg-[var(--avx-bg-main)] border border-[var(--avx-border)]',
    cardSubtle: 'bg-[var(--avx-bg-subtle)] border border-[var(--avx-border)]',
    headerBar: 'border-b border-[var(--avx-border)] bg-[var(--avx-bg-subtle)]',
    iconBadge:
      'bg-[var(--avx-accent-soft)] border border-[var(--avx-accent-border)] text-[var(--avx-accent-hover)]',
  },
  text: {
    heading: 'text-[var(--avx-text-heading)]',
    body: 'text-[var(--avx-text-body)]',
    muted: 'text-[var(--avx-text-muted)]',
    iconAccent: 'text-[var(--avx-accent-hover)]',
  },
  buttons: {
    primary:
      'bg-[var(--avx-accent-primary)] hover:bg-[var(--avx-accent-hover)] text-[var(--avx-text-heading)] font-semibold shadow-xs border border-[var(--avx-accent-border)]',
    secondary:
      'bg-[var(--avx-bg-subtle)] hover:bg-slate-100 text-[var(--avx-text-heading)] font-medium border border-[var(--avx-border)]',
    ghost:
      'bg-transparent hover:bg-slate-100 text-[var(--avx-text-body)] hover:text-[var(--avx-text-heading)] font-medium',
    danger: 'bg-red-700 hover:bg-red-800 text-white font-semibold border border-red-800',
  },
  decisions: {
    ALLOW:
      'bg-[var(--avx-allow-bg)] text-[var(--avx-allow-text)] border-[var(--avx-allow-border)]',
    BLOCK:
      'bg-[var(--avx-block-bg)] text-[var(--avx-block-text)] border-[var(--avx-block-border)]',
    REQUIRE_APPROVAL:
      'bg-[var(--avx-approval-bg)] text-[var(--avx-approval-text)] border-[var(--avx-approval-border)]',
  },
  risks: {
    LOW: 'bg-[var(--avx-allow-bg)] text-[var(--avx-allow-text)] border-[var(--avx-allow-border)]',
    MEDIUM:
      'bg-[var(--avx-approval-bg)] text-[var(--avx-approval-text)] border-[var(--avx-approval-border)]',
    HIGH: 'bg-[var(--avx-block-bg)] text-[var(--avx-block-text)] border-[var(--avx-block-border)]',
    CRITICAL:
      'bg-[var(--avx-critical-bg)] text-[var(--avx-critical-text)] border-[var(--avx-critical-border)]',
  },
  statuses: {
    ACTIVE:
      'bg-[var(--avx-allow-bg)] text-[var(--avx-allow-text)] border-[var(--avx-allow-border)]',
    HEALTHY:
      'bg-[var(--avx-allow-bg)] text-[var(--avx-allow-text)] border-[var(--avx-allow-border)]',
    CONNECTED:
      'bg-[var(--avx-allow-bg)] text-[var(--avx-allow-text)] border-[var(--avx-allow-border)]',
    APPROVED:
      'bg-[var(--avx-allow-bg)] text-[var(--avx-allow-text)] border-[var(--avx-allow-border)]',
    EXECUTED:
      'bg-[var(--avx-allow-bg)] text-[var(--avx-allow-text)] border-[var(--avx-allow-border)]',
    KEY_ACTIVE:
      'bg-[var(--avx-allow-bg)] text-[var(--avx-allow-text)] border-[var(--avx-allow-border)]',
    PENDING:
      'bg-[var(--avx-approval-bg)] text-[var(--avx-approval-text)] border-[var(--avx-approval-border)]',
    PENDING_APPROVAL:
      'bg-[var(--avx-approval-bg)] text-[var(--avx-approval-text)] border-[var(--avx-approval-border)]',
    SIMULATED:
      'bg-[var(--avx-approval-bg)] text-[var(--avx-approval-text)] border-[var(--avx-approval-border)]',
    INACTIVE:
      'bg-[var(--avx-block-bg)] text-[var(--avx-block-text)] border-[var(--avx-block-border)]',
    REVOKED:
      'bg-[var(--avx-block-bg)] text-[var(--avx-block-text)] border-[var(--avx-block-border)]',
    REJECTED:
      'bg-[var(--avx-block-bg)] text-[var(--avx-block-text)] border-[var(--avx-block-border)]',
    BLOCKED:
      'bg-[var(--avx-block-bg)] text-[var(--avx-block-text)] border-[var(--avx-block-border)]',
    EXECUTION_FAILED:
      'bg-[var(--avx-block-bg)] text-[var(--avx-block-text)] border-[var(--avx-block-border)]',
    UNREACHABLE:
      'bg-[var(--avx-block-bg)] text-[var(--avx-block-text)] border-[var(--avx-block-border)]',
    ERROR:
      'bg-[var(--avx-block-bg)] text-[var(--avx-block-text)] border-[var(--avx-block-border)]',
    EXPIRED: 'bg-slate-100 text-[var(--avx-text-heading)] border-[var(--avx-border)]',
    DEFAULT: 'bg-slate-100 text-[var(--avx-text-heading)] border-[var(--avx-border)]',
  },
};
