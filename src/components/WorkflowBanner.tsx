import { ArrowRight, CheckCircle2, RotateCcw } from 'lucide-react';

export type WorkspaceTab =
  | 'overview'
  | 'architecture'
  | 'analyzer'
  | 'threat-intel'
  | 'findings'
  | 'framework';

interface WorkflowBannerProps {
  activeTab: WorkspaceTab;
  onNavigate: (tab: WorkspaceTab) => void;
  liveScanCount: number;
  liveIntelCount: number;
  liveTriagedOrFixedCount: number;
  liveEvidenceGenerated: boolean;
  examplesLoaded: boolean;
  onToggleExamples: () => void;
  onResetLiveLoop: () => void;
}

export function WorkflowBanner({
  activeTab,
  onNavigate,
  liveScanCount,
  liveIntelCount,
  liveTriagedOrFixedCount,
  liveEvidenceGenerated,
  examplesLoaded,
  onToggleExamples,
  onResetLiveLoop,
}: WorkflowBannerProps) {
  const steps: Array<{
    step: string;
    label: string;
    tab: WorkspaceTab;
    done: boolean;
  }> = [
    { step: '01', label: 'Scan & Gate', tab: 'analyzer', done: liveScanCount > 0 },
    { step: '02', label: 'Threat Intel', tab: 'threat-intel', done: liveIntelCount > 0 },
    { step: '03', label: 'Triage & Fix', tab: 'findings', done: liveTriagedOrFixedCount > 0 },
    { step: '04', label: 'Evidence Pack', tab: 'framework', done: liveEvidenceGenerated },
  ];

  const nextStep =
    liveScanCount === 0
      ? { tab: 'analyzer' as const, cta: 'Step 1: Scan Repo' }
      : liveIntelCount === 0
        ? { tab: 'threat-intel' as const, cta: 'Next: Threat Intel' }
        : liveTriagedOrFixedCount === 0
          ? { tab: 'findings' as const, cta: 'Next: Triage & Fix' }
          : !liveEvidenceGenerated
            ? { tab: 'framework' as const, cta: 'Next: Evidence Pack' }
            : { tab: 'analyzer' as const, cta: 'Repeat: New Scan' };

  return (
    <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
      {/* Compact 4-Step Inline Breadcrumb Rail */}
      <div className="flex flex-wrap items-center gap-1.5 text-xs">
        {steps.map((s, idx) => {
          const isCurrent = activeTab === s.tab;
          return (
            <div key={s.step} className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => onNavigate(s.tab)}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md transition-colors whitespace-nowrap ${
                  isCurrent
                    ? 'bg-blue-50 dark:bg-blue-950/60 text-blue-700 dark:text-blue-400 font-semibold border border-blue-200 dark:border-blue-800'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-slate-100 font-medium'
                }`}
              >
                <span className="font-mono text-[11px] opacity-75">{s.step}</span>
                <span>{s.label}</span>
                {s.done && (
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                )}
              </button>
              {idx < steps.length - 1 && (
                <span className="text-slate-300 dark:text-slate-700 hidden sm:inline" aria-hidden="true">
                  /
                </span>
              )}
            </div>
          );
        })}
      </div>

      {/* Right: Clean Data Mode Toggle + Next Step */}
      <div className="flex flex-wrap items-center gap-2.5 shrink-0">
        <div className="inline-flex items-center gap-1 p-0.5 bg-slate-100 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md">
          <button
            type="button"
            onClick={() => {
              if (examplesLoaded) onToggleExamples();
            }}
            className={`px-2 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap ${
              !examplesLoaded
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-500 dark:text-slate-400'
            }`}
          >
            Live ({liveScanCount})
          </button>
          <button
            type="button"
            onClick={() => {
              if (!examplesLoaded) onToggleExamples();
            }}
            className={`px-2 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap ${
              examplesLoaded
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-500 dark:text-slate-400'
            }`}
          >
            + GitHub Demos
          </button>
        </div>

        {liveScanCount > 0 && (
          <button
            type="button"
            onClick={onResetLiveLoop}
            title="Clear live scan data"
            className="inline-flex items-center gap-1 px-2 py-1 text-xs text-slate-500 hover:text-slate-900 dark:hover:text-slate-200 whitespace-nowrap"
          >
            <RotateCcw className="w-3 h-3" />
            <span className="hidden sm:inline">Clear</span>
          </button>
        )}

        <button
          type="button"
          onClick={() => onNavigate(nextStep.tab)}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 rounded-md hover:opacity-90 transition-opacity whitespace-nowrap shrink-0"
        >
          <span>{nextStep.cta}</span>
          <ArrowRight className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  );
}
