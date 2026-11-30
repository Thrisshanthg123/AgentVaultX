import React from 'react';
import { Construction } from 'lucide-react';
import { Card } from '../components/ui';
import { THEME } from '../theme';

/**
 * Query Console page.
 * Admin interactive query simulation (/api/sandbox) does not exist yet in backend/app/routes,
 * so this page renders only its header, an "Under development" badge, and one line naming Phase 8.
 */
export function QueryConsolePage() {
  return (
    <div className={`flex-1 ${THEME.surfaces.page}`}>
      <div className={`${THEME.surfaces.headerBar} px-6 py-5`}>
        <div className="max-w-5xl mx-auto flex items-center justify-between gap-4 flex-wrap">
          <h1 className={`text-xl font-bold ${THEME.text.heading}`}>Query Console</h1>
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-[var(--avx-accent-soft)] text-[var(--avx-text-heading)] border border-[var(--avx-accent-border)]">
            <Construction className={`w-3.5 h-3.5 ${THEME.text.iconAccent}`} />
            Under development
          </span>
        </div>
      </div>

      <div className="max-w-3xl mx-auto px-6 py-10 animate-avx-fade-in">
        <Card variant="subtle" className="p-6">
          <p className={`text-sm ${THEME.text.body}`}>
            Depends on Phase 8 isolated sandbox query simulation routes (/api/sandbox).
          </p>
        </Card>
      </div>
    </div>
  );
}
