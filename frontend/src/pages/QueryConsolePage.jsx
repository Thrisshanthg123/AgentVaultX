import React from 'react';
import { Construction } from 'lucide-react';
import { Card } from '../components/ui';

/**
 * Query Console page.
 * Backend SQL validator (Phase 4), Policy & Risk Engine (Phase 5), and
 * POST /api/queries/evaluate (Phase 6) are not built yet, so this page shows
 * only its header, an "Under development" badge, and the backend phase dependency.
 */
export function QueryConsolePage() {
  return (
    <div className="flex-1 bg-white">
      <div className="border-b border-slate-200 bg-[#F8FAFC] px-6 py-5">
        <div className="max-w-5xl mx-auto flex items-center justify-between gap-4 flex-wrap">
          <h1 className="text-xl font-bold text-[#0F172A]">Query Console</h1>
          <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-[#FEF3C7] text-[#0F172A] border border-amber-300">
            <Construction className="w-3.5 h-3.5 text-[#D97706]" />
            Under development
          </span>
        </div>
      </div>

      <div className="max-w-3xl mx-auto px-6 py-10 animate-avx-fade-in">
        <Card variant="subtle" className="p-6">
          <p className="text-sm text-[#475569]">
            Depends on <strong className="text-[#0F172A]">Phase 4</strong> (SQL Validator),{' '}
            <strong className="text-[#0F172A]">Phase 5</strong> (Policy &amp; Risk Engine), and{' '}
            <strong className="text-[#0F172A]">Phase 6</strong> (Agent Query Evaluation API{' '}
            <code className="px-1.5 py-0.5 rounded bg-white border border-slate-200 text-xs text-[#0F172A]">
              POST /api/queries/evaluate
            </code>
            ).
          </p>
        </Card>
      </div>
    </div>
  );
}
