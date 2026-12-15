import { useState } from 'react';
import { ArrowRight, BookOpen, ChevronRight, Code2, Sparkles, X } from 'lucide-react';
import { THREE_PILLAR_BRIDGE } from '../data/frameworkData';
import type { AssetNode, Finding, GateRun, LifecycleStage, RootCauseAlert } from '../types/security';
import { GateDecisionLabel, ProvenanceText, SeverityLabel } from './SeverityText';
import type { WorkspaceTab } from './WorkflowBanner';

interface OverviewViewProps {
  findings: Finding[];
  alerts: RootCauseAlert[];
  gateRuns: GateRun[];
  assets: AssetNode[];
  examplesLoaded: boolean;
  onLoadExamples: () => void;
  onToggleExamples: () => void;
  onNavigate: (tab: WorkspaceTab) => void;
  onSelectFinding: (findingId: string) => void;
  onUpdateAlertState: (rootCauseId: string, state: RootCauseAlert['state']) => void;
}

const SPINE_STAGES: LifecycleStage[] = [
  'Developer Workstation',
  'Source Control',
  'CI/CD & Provenance',
  'Cloud & Runtime',
  'AI Control Plane',
  'Security Operations',
];

export function OverviewView({
  findings,
  alerts,
  gateRuns,
  assets,
  examplesLoaded,
  onLoadExamples,
  onToggleExamples,
  onNavigate,
  onSelectFinding,
  onUpdateAlertState,
}: OverviewViewProps) {
  const [selectedStage, setSelectedStage] = useState<LifecycleStage | 'all'>('all');
  const [inspectedAlert, setInspectedAlert] = useState<RootCauseAlert | null>(null);

  const liveFindings = findings.filter((f) => f.provenance === 'live');
  const liveGateRuns = gateRuns.filter((g) => g.provenance === 'live');
  const liveAlerts = alerts.filter((a) => a.provenance === 'live');

  const openCritical = findings.filter((f) => f.severity === 'critical' && f.status !== 'fixed').length;
  const activeAlerts = alerts.filter((a) => a.state !== 'closed');
  const blockedGates = gateRuns.filter((g) => g.decision === 'BLOCK').length;

  const stageFilteredFindings =
    selectedStage === 'all' ? findings : findings.filter((f) => f.appliedAt === selectedStage);

  const stageAlertIds = new Set(stageFilteredFindings.map((f) => f.rootCauseId));
  const visibleAlerts =
    selectedStage === 'all' ? alerts : alerts.filter((a) => stageAlertIds.has(a.rootCauseId));

  const formatDate = (iso: string) => {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString('en-US', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  };

  return (
    <div className="space-y-6">
      {/* Compact Hero + 3 Core Repositories */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-6 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-5 pb-5 border-b border-slate-200 dark:border-slate-800">
          <div className="max-w-3xl space-y-1.5">
            <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100 text-balance">
              One platform to govern AI-generated code, scan repositories, correlate threats, and prove compliance
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
              This platform unites my three repositories—<span className="font-medium text-slate-800 dark:text-slate-200">SecureAICodeLibrary</span>,{' '}
              <span className="font-medium text-slate-800 dark:text-slate-200">Manthan ASOC</span>, and{' '}
              <span className="font-medium text-slate-800 dark:text-slate-200">OCCCA</span>—into one closed loop as a demonstration to prevent unsafe AI patterns at generation time, normalize multi-scanner findings at commit, correlate with live threat intelligence, and route owner-verified fixes into audit evidence.{' '}
              <span className="text-slate-500 dark:text-slate-400">This is still a prototype / early version MVP.</span>
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() => onNavigate('analyzer')}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-700 text-white rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <Code2 className="w-3.5 h-3.5" />
              Scan GitHub Repo
            </button>
            <button
              type="button"
              onClick={() => onNavigate('architecture')}
              className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:border-blue-600 dark:hover:border-blue-400 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <BookOpen className="w-3.5 h-3.5" />
              Whitepaper &amp; Visuals
            </button>
            <button
              type="button"
              onClick={examplesLoaded ? onToggleExamples : onLoadExamples}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:border-slate-400 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <Sparkles className="w-3.5 h-3.5" />
              {examplesLoaded ? 'Hide Demos' : 'Load Demos'}
            </button>
          </div>
        </div>

        {/* 3 Core Projects Architecture Bridge */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {THREE_PILLAR_BRIDGE.map((pillar) => (
            <div
              key={pillar.project}
              className="border border-slate-200 dark:border-slate-800 rounded-md p-4 flex flex-col justify-between bg-slate-50/50 dark:bg-slate-950/30"
            >
              <div className="space-y-1">
                <div className="text-xs font-mono font-semibold text-slate-900 dark:text-slate-100">
                  {pillar.project}
                </div>
                <div className="text-xs font-medium text-blue-700 dark:text-blue-400">
                  {pillar.roleInAiEra}
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed pt-1">
                  {pillar.description}
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate(pillar.stepLink)}
                className="mt-3 inline-flex items-center gap-1 text-xs font-medium text-slate-800 dark:text-slate-200 hover:text-blue-600 dark:hover:text-blue-400 self-start"
              >
                <span>{pillar.stepLabel}</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          ))}
        </div>
      </section>

      {/* KPI Strip */}
      <section
        aria-label="Control posture summary"
        className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800"
      >
        <div className="p-4 sm:p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Your Live Scans</p>
          <p className="mt-1.5 text-2xl font-semibold tracking-tight text-blue-700 dark:text-blue-400 tabular-nums">
            {liveGateRuns.length}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {liveFindings.length} findings · {liveAlerts.length} alerts
          </p>
        </div>
        <div className="p-4 sm:p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Root-Cause Alerts</p>
          <p className="mt-1.5 text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100 tabular-nums">
            {activeAlerts.length}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {openCritical} critical across {findings.length} findings
          </p>
        </div>
        <div className="p-4 sm:p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Blocked Commit Gates</p>
          <p className="mt-1.5 text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100 tabular-nums">
            {blockedGates} / {gateRuns.length}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Manthan /v1/events/commit
          </p>
        </div>
        <div className="p-4 sm:p-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Governed Asset Nodes</p>
          <p className="mt-1.5 text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100 tabular-nums">
            {assets.length}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Mapped to human + NHI owners
          </p>
        </div>
      </section>

      {/* Main Split: Root-Cause Alerts & Commit Quality Gates */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <section className="lg:col-span-7 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 space-y-3">
            <div className="flex items-center justify-between gap-4">
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  Root-Cause Alerts
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Owner-routed failure clusters (live scans appear first)
                </p>
              </div>
              {findings.length > 0 && (
                <button
                  type="button"
                  onClick={() => onNavigate('findings')}
                  className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0"
                >
                  Step 3: Triage Findings
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              )}
            </div>

            {/* Compact Lifecycle Stage Filter */}
            <div className="flex items-center gap-2 overflow-x-auto pb-0.5">
              <button
                type="button"
                onClick={() => setSelectedStage('all')}
                className={`px-2.5 py-1 text-xs rounded border transition-colors whitespace-nowrap shrink-0 ${
                  selectedStage === 'all'
                    ? 'border-blue-600 bg-blue-50 dark:bg-blue-950/40 text-blue-700 dark:text-blue-400 font-medium'
                    : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                All Stages
              </button>
              {SPINE_STAGES.map((stage) => (
                <button
                  key={stage}
                  type="button"
                  onClick={() => setSelectedStage(selectedStage === stage ? 'all' : stage)}
                  className={`px-2.5 py-1 text-xs rounded border transition-colors whitespace-nowrap shrink-0 ${
                    selectedStage === stage
                      ? 'border-blue-600 bg-blue-50 dark:bg-blue-950/40 text-blue-700 dark:text-blue-400 font-medium'
                      : 'border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {stage}
                </button>
              ))}
            </div>
          </div>

          {visibleAlerts.length === 0 ? (
            <div className="p-10 text-center space-y-3">
              <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Your Live Workspace is clean
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto leading-relaxed">
                Scan any public GitHub repository in Step 1, or load Pre-Scanned Demos to inspect sample root-cause alerts.
              </p>
              <div className="pt-2 flex flex-wrap justify-center gap-3">
                <button
                  type="button"
                  onClick={() => onNavigate('analyzer')}
                  className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-700 text-white rounded-md"
                >
                  Start Step 1: Scan GitHub Repo
                </button>
                {!examplesLoaded && (
                  <button
                    type="button"
                    onClick={onLoadExamples}
                    className="px-4 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 rounded-md"
                  >
                    Load Pre-Scanned Demos
                  </button>
                )}
              </div>
            </div>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {visibleAlerts.map((alert) => (
                <div
                  key={alert.rootCauseId}
                  onClick={() => setInspectedAlert(alert)}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setInspectedAlert(alert);
                    }
                  }}
                  className="px-6 py-4 hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors cursor-pointer"
                >
                  <div className="flex items-start justify-between gap-4">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                        <ProvenanceText provenance={alert.provenance} />
                        <span aria-hidden="true">·</span>
                        <span className="font-mono font-medium text-slate-700 dark:text-slate-300">
                          {alert.rootCauseId}
                        </span>
                        <span aria-hidden="true">·</span>
                        <SeverityLabel severity={alert.severity} />
                        <span aria-hidden="true">·</span>
                        <span className="font-mono">{alert.ownerId}</span>
                      </div>
                      <h4 className="mt-1.5 text-sm font-semibold text-slate-900 dark:text-slate-100">
                        {alert.title}
                      </h4>
                      <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 line-clamp-2">
                        {alert.rootCause}
                      </p>
                      <div className="mt-2 flex flex-wrap items-center gap-3 text-xs font-mono text-slate-500 dark:text-slate-400">
                        <span>Controls: {alert.controlIds.join(', ')}</span>
                        <span aria-hidden="true">/</span>
                        <span className="tabular-nums">Fix by {formatDate(alert.fixBy)}</span>
                      </div>
                    </div>
                    <ChevronRight className="w-4 h-4 text-slate-400 shrink-0 mt-1" />
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Manthan Commit Quality-Gate Feed */}
        <section className="lg:col-span-5 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
          <div className="flex items-center justify-between gap-4 px-6 py-4 border-b border-slate-200 dark:border-slate-800">
            <div>
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Commit Quality Gates
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Manthan pre-commit &amp; PR evaluations
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('analyzer')}
              className="px-3 py-1.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              Run Gate Scan
            </button>
          </div>

          {gateRuns.length === 0 ? (
            <div className="p-8 text-center space-y-2">
              <p className="text-xs font-medium text-slate-700 dark:text-slate-300">
                No commit gates recorded yet.
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Every scan you run in Step 1 appends a live gate verdict here.
              </p>
            </div>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {gateRuns.map((run) => (
                <div key={run.id} className="px-6 py-4">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 min-w-0">
                      <ProvenanceText provenance={run.provenance} />
                      <span aria-hidden="true">·</span>
                      <span className="font-mono text-slate-800 dark:text-slate-200 font-medium truncate">
                        {run.repo}
                      </span>
                    </div>
                    <GateDecisionLabel decision={run.decision} />
                  </div>
                  <p className="mt-1.5 text-xs text-slate-700 dark:text-slate-300">{run.summary}</p>
                  <div className="mt-2 flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
                    <span className="font-mono truncate">{run.scanners.join(' · ')}</span>
                    <span className="tabular-nums shrink-0 ml-2">{formatDate(run.observedAt)}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      {/* Root-Cause Alert Slide-Over Drawer */}
      {inspectedAlert && (
        <div
          className="fixed inset-0 z-50 bg-slate-950/50 flex justify-end"
          onClick={() => setInspectedAlert(null)}
        >
          <aside
            className="w-full max-w-xl bg-white dark:bg-slate-900 h-full overflow-y-auto border-l border-slate-200 dark:border-slate-800 p-6 flex flex-col justify-between"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="space-y-6">
              <div className="flex items-start justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
                <div>
                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                    <ProvenanceText provenance={inspectedAlert.provenance} />
                    <span aria-hidden="true">·</span>
                    <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                      {inspectedAlert.rootCauseId}
                    </span>
                    <span aria-hidden="true">·</span>
                    <SeverityLabel severity={inspectedAlert.severity} />
                    <span aria-hidden="true">·</span>
                    <span className="font-mono">{inspectedAlert.assetId}</span>
                  </div>
                  <h3 className="mt-2 text-lg font-semibold text-slate-900 dark:text-slate-100">
                    {inspectedAlert.title}
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={() => setInspectedAlert(null)}
                  className="p-2 text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 rounded-md"
                  aria-label="Close alert inspector"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div>
                <h4 className="text-xs font-semibold text-slate-500 dark:text-slate-400">
                  Root Cause Analysis
                </h4>
                <p className="mt-1.5 text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
                  {inspectedAlert.rootCause}
                </p>
              </div>

              <div>
                <h4 className="text-xs font-semibold text-slate-500 dark:text-slate-400">
                  OCCCA Evidence Chain
                </h4>
                <ol className="mt-2 space-y-2 border border-slate-200 dark:border-slate-800 rounded-md p-4 bg-slate-50 dark:bg-slate-950/60">
                  {inspectedAlert.evidenceChain.map((step, i) => (
                    <li key={i} className="flex items-start gap-3 text-xs text-slate-700 dark:text-slate-300">
                      <span className="font-mono text-slate-400 tabular-nums">0{i + 1}</span>
                      <span>{step}</span>
                    </li>
                  ))}
                </ol>
              </div>

              <div className="grid grid-cols-2 gap-4 border-t border-b border-slate-200 dark:border-slate-800 py-4 text-xs">
                <div>
                  <span className="text-slate-500 dark:text-slate-400">Accountable Owner</span>
                  <p className="mt-1 font-mono font-medium text-slate-900 dark:text-slate-100">
                    {inspectedAlert.ownerId}
                  </p>
                </div>
                <div>
                  <span className="text-slate-500 dark:text-slate-400">Contain-By / Fix-By SLA</span>
                  <p className="mt-1 font-mono text-slate-900 dark:text-slate-100 tabular-nums">
                    {formatDate(inspectedAlert.containBy)} / {formatDate(inspectedAlert.fixBy)}
                  </p>
                </div>
              </div>

              <div>
                <h4 className="text-xs font-semibold text-slate-500 dark:text-slate-400">
                  Recommended Action
                </h4>
                <p className="mt-1.5 text-sm text-slate-800 dark:text-slate-200">
                  {inspectedAlert.recommendedAction}
                </p>
              </div>

              {inspectedAlert.rawSignalRefs.length > 0 && (
                <div>
                  <h4 className="text-xs font-semibold text-slate-500 dark:text-slate-400">
                    Linked Normalized Findings
                  </h4>
                  <div className="mt-2 flex flex-wrap gap-2">
                    {inspectedAlert.rawSignalRefs.map((refId) => (
                      <button
                        key={refId}
                        type="button"
                        onClick={() => {
                          setInspectedAlert(null);
                          onSelectFinding(refId);
                        }}
                        className="px-3 py-1.5 text-xs font-mono border border-slate-300 dark:border-slate-700 rounded-md hover:border-blue-500 text-slate-800 dark:text-slate-200"
                      >
                        Inspect {refId}
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="pt-5 mt-6 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <label htmlFor="alert-state-select" className="text-xs text-slate-500 dark:text-slate-400">
                  Alert State:
                </label>
                <select
                  id="alert-state-select"
                  value={inspectedAlert.state}
                  onChange={(e) => {
                    const nextState = e.target.value as RootCauseAlert['state'];
                    onUpdateAlertState(inspectedAlert.rootCauseId, nextState);
                    setInspectedAlert({ ...inspectedAlert, state: nextState });
                  }}
                  className="text-xs border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 rounded-md px-2.5 py-1.5"
                >
                  <option value="ready-for-owner">Ready for Owner</option>
                  <option value="needs-decision">Needs Decision</option>
                  <option value="in-progress">In Progress</option>
                  <option value="monitor">Monitor</option>
                  <option value="closed">Closed</option>
                </select>
              </div>
              <button
                type="button"
                onClick={() => setInspectedAlert(null)}
                className="px-4 py-2 text-xs font-medium bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 rounded-md"
              >
                Done
              </button>
            </div>
          </aside>
        </div>
      )}
    </div>
  );
}
