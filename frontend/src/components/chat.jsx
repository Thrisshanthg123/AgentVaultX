import React, { useState } from 'react';
import {
  Check,
  Clock,
  Copy,
  Database,
  Send,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Terminal,
  UserCheck,
} from 'lucide-react';
import { Badge, Card } from './ui';

/**
 * User / Agent SQL query message bubble in monospace code block with copy button.
 */
export function UserQueryMessage({ sql, agentName, databaseName, timestamp }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      if (navigator?.clipboard?.writeText) {
        await navigator.clipboard.writeText(sql);
      }
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="flex justify-end my-4 animate-avx-fade-in">
      <div className="max-w-2xl w-full bg-[#F8FAFC] border border-slate-200 rounded-2xl p-4 shadow-2xs">
        <div className="flex items-center justify-between gap-2 mb-2 text-xs text-[#475569]">
          <div className="flex items-center gap-2 flex-wrap">
            {agentName && (
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-lg bg-[#FEF3C7] text-[#0F172A] font-medium">
                <UserCheck className="w-3.5 h-3.5 text-[#D97706]" />
                {agentName}
              </span>
            )}
            {databaseName && (
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-lg bg-white border border-slate-200 text-[#0F172A] font-medium">
                <Database className="w-3.5 h-3.5 text-[#D97706]" />
                {databaseName}
              </span>
            )}
            {timestamp && <span>{timestamp}</span>}
          </div>
          <button
            type="button"
            onClick={handleCopy}
            aria-label="Copy SQL"
            className="inline-flex items-center gap-1 px-2 py-1 rounded-lg text-xs font-medium text-[#0F172A] hover:bg-slate-200/70 transition-colors"
          >
            {copied ? (
              <>
                <Check className="w-3.5 h-3.5 text-emerald-700" />
                <span>Copied</span>
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5 text-[#D97706]" />
                <span>Copy</span>
              </>
            )}
          </button>
        </div>
        <pre className="p-3 rounded-xl bg-white border border-slate-200 font-mono text-xs sm:text-sm text-[#0F172A] overflow-x-auto whitespace-pre-wrap">
          <code>{sql}</code>
        </pre>
      </div>
    </div>
  );
}

/**
 * Reply card from the deterministic "AgentVaultX Policy Engine".
 * Never labelled as AI or an LLM. Displays decision badge, risk level,
 * triggered policy, reason, and timing.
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
            <div className="w-9 h-9 rounded-xl bg-[#FEF3C7] border border-amber-200 flex items-center justify-center">
              <DecisionIcon className="w-5 h-5 text-[#D97706]" />
            </div>
            <div>
              <span className="text-sm font-bold text-[#0F172A] block">
                AgentVaultX Policy Engine
              </span>
              <span className="text-xs text-[#475569]">
                Deterministic Rule & Risk Evaluation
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
            <span className="text-[#475569] font-medium">Triggered Policy:</span>
            <span className="text-[#0F172A] font-semibold text-right">
              {triggeredPolicy || 'Default Deny'}
            </span>
          </div>

          <div>
            <span className="text-[#475569] font-medium block mb-1">Decision Reason:</span>
            <p className="text-[#0F172A] bg-[#F8FAFC] border border-slate-200 rounded-xl p-3 text-xs sm:text-sm">
              {reason}
            </p>
          </div>

          {timingMs !== undefined && timingMs !== null && (
            <div className="flex items-center justify-end gap-1.5 pt-1 text-xs text-[#475569]">
              <Clock className="w-3.5 h-3.5 text-[#D97706]" />
              <span>Evaluated in {timingMs} ms</span>
            </div>
          )}
        </div>
      </Card>
    </div>
  );
}

/**
 * Chat-style SQL Query Composer at the bottom of the Query Console.
 * Disabled until Phase 6 with a clear "Query evaluation: under development (Phase 6)" notice.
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
          className="mb-2.5 px-3.5 py-2 rounded-xl bg-[#FEF3C7] border border-amber-300 text-xs font-semibold text-[#0F172A] flex items-center justify-between"
        >
          <span>Query evaluation: under development (Phase 6)</span>
          <span className="text-[#475569] font-normal">
            Endpoint POST /api/queries/evaluate pending Phase 6
          </span>
        </div>
      )}

      <div className="bg-[#F8FAFC] border border-slate-200 rounded-2xl p-3 shadow-xs">
        {/* Agent selector and Database selector chips above the textarea */}
        <div className="flex items-center gap-2 mb-2.5 flex-wrap">
          <div className="inline-flex items-center gap-1.5 px-3 py-1 rounded-xl bg-white border border-slate-200 text-xs font-medium text-[#0F172A]">
            <Terminal className="w-3.5 h-3.5 text-[#D97706]" />
            <label htmlFor="composer-agent-select" className="sr-only">
              Select Agent
            </label>
            <select
              id="composer-agent-select"
              disabled={disabled}
              value={selectedAgent}
              onChange={(e) => onAgentChange && onAgentChange(e.target.value)}
              className="bg-transparent text-[#0F172A] focus:outline-none disabled:cursor-not-allowed"
            >
              <option value="">Agent: None loaded (Phase 6)</option>
            </select>
          </div>

          <div className="inline-flex items-center gap-1.5 px-3 py-1 rounded-xl bg-white border border-slate-200 text-xs font-medium text-[#0F172A]">
            <Database className="w-3.5 h-3.5 text-[#D97706]" />
            <label htmlFor="composer-db-select" className="sr-only">
              Select Database
            </label>
            <select
              id="composer-db-select"
              disabled={disabled}
              value={selectedDatabase}
              onChange={(e) => onDatabaseChange && onDatabaseChange(e.target.value)}
              className="bg-transparent text-[#0F172A] focus:outline-none disabled:cursor-not-allowed"
            >
              <option value="">Database: None loaded (Phase 6)</option>
            </select>
          </div>
        </div>

        {/* SQL Textarea and circular yellow send button */}
        <div className="flex items-end gap-2">
          <textarea
            rows={3}
            disabled={disabled}
            value={sql}
            onChange={(e) => setSql(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="Enter a SQL statement to evaluate against AgentVaultX policies (Enter to send, Shift+Enter for newline)..."
            aria-label="SQL query input"
            className="w-full resize-none rounded-xl bg-white border border-slate-200 p-3 font-mono text-sm text-[#0F172A] placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-amber-400/50 disabled:bg-slate-100 disabled:text-slate-500 disabled:cursor-not-allowed"
          />
          <button
            type="button"
            disabled={disabled || !sql.trim()}
            onClick={handleSendClick}
            aria-label="Evaluate SQL query"
            className="w-11 h-11 rounded-full bg-[#F59E0B] hover:bg-[#D97706] text-[#0F172A] flex items-center justify-center shrink-0 shadow-xs transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <Send className="w-5 h-5 text-[#0F172A]" />
          </button>
        </div>
      </div>
    </div>
  );
}
