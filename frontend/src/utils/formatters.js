/**
 * Date, policy summary, and safe server-error formatting utilities.
 *
 * Guarantees:
 * - All timestamps are formatted in local time with one consistent `YYYY-MM-DD HH:mm` format.
 * - Server errors are sanitized so raw stack traces or Python/JSON internals are never shown.
 */

const STACK_TRACE_MARKERS = [
  'traceback (most recent call last)',
  'file "',
  'sqlalchemy.',
  'pydantic_core',
  'syntaxerror:',
  'sqlite3.',
];

function pad2(num) {
  return String(num).padStart(2, '0');
}

/**
 * Format an ISO-8601 timestamp or Date into local time (`YYYY-MM-DD HH:mm`).
 */
export function formatLocalDateTime(value) {
  if (!value) {
    return '—';
  }
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    return '—';
  }
  const year = date.getFullYear();
  const month = pad2(date.getMonth() + 1);
  const day = pad2(date.getDate());
  const hours = pad2(date.getHours());
  const minutes = pad2(date.getMinutes());
  return `${year}-${month}-${day} ${hours}:${minutes}`;
}

/**
 * Sanitize an API error or exception into a readable, safe user-facing sentence.
 */
export function getReadableErrorMessage(
  error,
  fallback = 'Unable to complete the request. Please try again.'
) {
  if (!error) {
    return fallback;
  }
  const raw = typeof error === 'string' ? error : error.message || '';
  const trimmed = String(raw).trim();
  if (!trimmed) {
    return fallback;
  }
  const lowered = trimmed.toLowerCase();
  if (
    STACK_TRACE_MARKERS.some((marker) => lowered.includes(marker)) ||
    trimmed.includes('\n  at ') ||
    trimmed.length > 260
  ) {
    return fallback;
  }
  return trimmed;
}

const OPERATOR_LABELS = {
  gt: '>',
  gte: '>=',
  lt: '<',
  lte: '<=',
  eq: '=',
};

/**
 * Build a deterministic plain-language summary of a Policy object.
 */
export function summarizePolicyInPlainLanguage(policy) {
  if (!policy) {
    return '';
  }

  const effect = String(policy.effect || 'BLOCK').toUpperCase();
  const effectVerb =
    effect === 'ALLOW'
      ? 'Allows'
      : effect === 'REQUIRE_APPROVAL'
      ? 'Requires admin approval for'
      : 'Blocks';

  const ops =
    Array.isArray(policy.allowed_operations) && policy.allowed_operations.length > 0
      ? policy.allowed_operations.join(', ')
      : 'no operations';

  const tables =
    Array.isArray(policy.target_tables) && policy.target_tables.length > 0
      ? policy.target_tables.includes('*')
        ? 'all non-sensitive tables (*)'
        : policy.target_tables.join(', ')
      : 'no tables';

  const actorLabel = policy.agent_id ? `Agent #${policy.agent_id}` : 'all agents';
  const dbLabel = policy.database_connection_id
    ? ` on Database #${policy.database_connection_id}`
    : '';

  const cond = policy.conditions || {};
  const condParts = [];

  if (cond.column && cond.operator && cond.value !== undefined) {
    const sym = OPERATOR_LABELS[String(cond.operator).toLowerCase()] || cond.operator;
    condParts.push(`when ${cond.column} ${sym} ${cond.value}`);
  }
  if (cond.max_amount !== undefined) {
    condParts.push(
      effect === 'ALLOW'
        ? `when amount <= ${cond.max_amount}`
        : `when amount > ${cond.max_amount}`
    );
  }
  if (cond.column_thresholds && typeof cond.column_thresholds === 'object') {
    for (const [col, opMap] of Object.entries(cond.column_thresholds)) {
      if (opMap && typeof opMap === 'object') {
        for (const [op, val] of Object.entries(opMap)) {
          const sym = OPERATOR_LABELS[String(op).toLowerCase()] || op;
          condParts.push(`when ${col} ${sym} ${val}`);
        }
      }
    }
  }
  if (cond.require_where === true) {
    condParts.push('requiring a WHERE clause');
  } else if (cond.require_where === false || cond.missing_where === true) {
    condParts.push('when WHERE clause is missing');
  }
  if (cond.touches_sensitive_tables === true) {
    condParts.push('when sensitive tables are touched');
  }
  if (cond.min_tables !== undefined) {
    condParts.push(`spanning >= ${cond.min_tables} tables`);
  }
  if (cond.max_tables !== undefined) {
    condParts.push(`spanning <= ${cond.max_tables} tables`);
  }

  const condSuffix = condParts.length > 0 ? ` (${condParts.join('; ')})` : '';
  const inactivePrefix = policy.is_active === false ? '[Disabled] ' : '';

  return `${inactivePrefix}${effectVerb} ${actorLabel} to run ${ops} on ${tables}${dbLabel}${condSuffix} [priority ${policy.priority ?? 100}].`;
}
