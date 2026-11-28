import React, { useState } from 'react';
import {
  Clock,
  Database,
  Send,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Terminal,
  UserCheck,
} from 'lucide-react';
import { THEME } from '../theme';
import { Badge, Card, CopyButton } from './ui';

/**
 * User / Agent SQL query message bubble in monospace code block with CopyButton.
 */
export function UserQueryMessage({ sql, agentName, databaseName, timestamp }) {
  return (
    <div className="flex justify-end my-4 animate-avx-fade-in">
      <div className={`max-w-2xl w-full ${THEME.surfaces.cardSubtle} rounded-2xl p-4 shadow-2xs`}>
        <div className={`flex items-center justify-between gap-2 mb-2 text-xs ${THEME.text.body}`}>
          <div className="flex items-center gap-2 flex-wrap">
            {agentName && (
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-lg bg-[var(--avx-accent-soft)] text-[var(--avx-text-heading)] font-medium">
                <UserCheck className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
                {agentName}
              </span>
            )}
            {databaseName && (
              <span
                className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-lg ${THEME.surfaces.cardWhite} ${THEME.text.heading} font-medium`}
              >
                <Database className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
                {databaseName}
              </span>
            )}
            {timestamp && <span>{timestamp}</span>}
          </div>
          <CopyButton value={sql} label="Copy" ariaLabel="Copy SQL" />
        </div>
        <pre className="p-3 rounded-xl bg-[var(--avx-bg-main)] border border-[var(--avx-border)] font-mono text-xs sm:text-sm text-[var(--avx-text-heading)] overflow-x-auto whitespace-pre-wrap">
          <code>{sql}</code>
        </pre>
      </div>
    </div>
  );
}

/**
 * Reply card from the deterministic "AgentVaultX Policy Engine".
 */
export function PolicyEngineReplyCard({
  decision = 'BLOCK',
  riskCategory = 'LOW',
  riskScore,
  triggeredPolicy = 'Default Deny Policy',
  reason = 'No matching ALLOW policy found.',
  timingMs,
}) {
  const normalizedDecision = String(decision || 'BLOCK').toUpperCase();
  const normalizedRisk = String(riskCategory || 'LOW').toUpperCase();

  const DecisionIcon =
    normalizedDecision === 'ALLOW'
      ? ShieldCheck
      : normalizedDecision === 'REQUIRE_APPROVAL'
      ? ShieldAlert
      : ShieldX;

  return (
    <div className="flex justify-start my-4 animate-avx-fade-in">
      <Card className="max-w-2xl w-full p-5">
        <div className="flex items-center justify-between gap-3 pb-3 mb-3 border-b border-slate-100 flex-wrap">
          <div className="flex items-center gap-2.5">
            <div
              className={`w-9 h-9 rounded-xl ${THEME.surfaces.iconBadge} flex items-center justify-center`}
            >
              <DecisionIcon className={`w-5 h-5 ${THEME.text.iconAccent}`} />
            </div>
            <div>
              <span className={`text-sm font-bold ${THEME.text.heading} block`}>
                AgentVaultX Policy Engine
              </span>
              <span className={`text-xs ${THEME.text.body}`}>
                Deterministic Rule &amp; Risk Evaluation
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            <Badge variant={normalizedDecision}>{normalizedDecision}</Badge>
            <Badge variant={normalizedRisk}>
              RISK: {normalizedRisk}
              {typeof riskScore === 'number' ? ` (${riskScore})` : ''}
            </Badge>
          </div>
        </div>

        <div className="space-y-2.5 text-sm">
          <div className="flex items-start justify-between gap-4">
            <span className={`${THEME.text.body} font-medium`}>Triggered Policy:</span>
            <span className={`${THEME.text.heading} font-semibold text-right`}>
              {triggeredPolicy || 'Default Deny'}
            </span>
          </div>

          <div>
            <span className={`${THEME.text.body} font-medium block mb-1`}>Decision Reason:</span>
            <p className={`${THEME.text.heading} ${THEME.surfaces.cardSubtle} rounded-xl p-3 text-xs sm:text-sm`}>
              {reason}
            </p>
          </div>

          {timingMs !== undefined && timingMs !== null && (
            <div className={`flex items-center justify-end gap-1.5 pt-1 text-xs ${THEME.text.body}`}>
              <Clock className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
              <span>Evaluated in {timingMs} ms</span>
            </div>
          )}
        </div>
      </Card>
    </div>
  );
}

/**
 * Chat-style SQL Query Composer (disabled until Phase 6).
 */
export function QueryComposer({
  disabled = true,
  selectedAgent = '',
  selectedDatabase = '',
  onAgentChange,
  onDatabaseChange,
  onSubmit,
}) {
  const [sql, setSql] = useState('');

  const handleKeyDown = (event) => {
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      if (!disabled && sql.trim() && onSubmit) {
        onSubmit(sql.trim());
        setSql('');
      }
    }
  };

  const handleSendClick = () => {
    if (!disabled && sql.trim() && onSubmit) {
      onSubmit(sql.trim());
      setSql('');
    }
  };

  return (
    <div className="w-full max-w-3xl mx-auto pt-2 pb-4">
      {disabled && (
        <div
          data-testid="composer-under-development-notice"
          className="mb-2.5 px-3.5 py-2 rounded-xl bg-[var(--avx-accent-soft)] border border-[var(--avx-accent-border)] text-xs font-semibold text-[var(--avx-text-heading)] flex items-center justify-between"
        >
          <span>Query evaluation: under development (Phase 6)</span>
          <span className={`${THEME.text.body} font-normal`}>
            Endpoint POST /api/queries pending Phase 6
          </span>
        </div>
      )}

      <div className={`${THEME.surfaces.cardSubtle} rounded-2xl p-3 shadow-xs`}>
        <div className="flex items-center gap-2 mb-2.5 flex-wrap">
          <div
            className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-xl ${THEME.surfaces.cardWhite} text-xs font-medium ${THEME.text.heading}`}
          >
            <Terminal className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
            <label htmlFor="composer-agent-select" className="sr-only">
              Select Agent
            </label>
            <select
              id="composer-agent-select"
              disabled={disabled}
              value={selectedAgent}
              onChange={(e) => onAgentChange && onAgentChange(e.target.value)}
              className="bg-transparent text-[var(--avx-text-heading)] focus:outline-none disabled:cursor-not-allowed"
            >
              <option value="">Agent: None loaded (Phase 6)</option>
            </select>
          </div>

          <div
            className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-xl ${THEME.surfaces.cardWhite} text-xs font-medium ${THEME.text.heading}`}
          >
            <Database className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
            <label htmlFor="composer-db-select" className="sr-only">
              Select Database
            </label>
            <select
              id="composer-db-select"
              disabled={disabled}
              value={selectedDatabase}
              onChange={(e) => onDatabaseChange && onDatabaseChange(e.target.value)}
              className="bg-transparent text-[var(--avx-text-heading)] focus:outline-none disabled:cursor-not-allowed"
            >
              <option value="">Database: None loaded (Phase 6)</option>
            </select>
          </div>
        </div>

        <div className="flex items-end gap-2">
          <textarea
            rows={3}
            disabled={disabled}
            value={sql}
            onChange={(e) => setSql(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="Enter a SQL statement to evaluate against AgentVaultX policies (Enter to send, Shift+Enter for newline)..."
            aria-label="SQL query input"
            className="w-full resize-none rounded-xl bg-[var(--avx-bg-main)] border border-[var(--avx-border)] p-3 font-mono text-sm text-[var(--avx-text-heading)] placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-amber-400/50 disabled:bg-slate-100 disabled:text-slate-500 disabled:cursor-not-allowed"
          />
          <button
            type="button"
            disabled={disabled || !sql.trim()}
            onClick={handleSendClick}
            aria-label="Evaluate SQL query"
            className={`w-11 h-11 rounded-full ${THEME.buttons.primary} flex items-center justify-center shrink-0 transition-colors disabled:opacity-50 disabled:cursor-not-allowed`}
          >
            <Send className={`w-5 h-5 ${THEME.text.heading}`} />
          </button>
        </div>
      </div>
    </div>
  );
}
