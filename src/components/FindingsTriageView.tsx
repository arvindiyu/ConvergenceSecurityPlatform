import { useMemo, useState } from 'react';
import { ArrowRight, Search, Sparkles, X } from 'lucide-react';
import type { DataProvenance, Finding, FindingStatus, FixInstruction, SeverityLevel, TriageVerdict } from '../types/security';
import { ProvenanceText, ReachabilityText, SeverityLabel, StatusText } from './SeverityText';
import type { WorkspaceTab } from './WorkflowBanner';

interface FindingsTriageViewProps {
  findings: Finding[];
  selectedFindingId: string | null;
  examplesLoaded: boolean;
  onLoadExamples: () => void;
  onNavigate: (tab: WorkspaceTab) => void;
  onSelectFinding: (id: string | null) => void;
  onRecordTriage: (
    findingId: string,
    decision: TriageVerdict,
    justification: string,
    expiresAt?: string
  ) => void;
  onAttachFixInstruction: (findingId: string, fix: FixInstruction) => void;
}

export function FindingsTriageView({
  findings,
  selectedFindingId,
  examplesLoaded,
  onLoadExamples,
  onNavigate,
  onSelectFinding,
  onRecordTriage,
  onAttachFixInstruction,
}: FindingsTriageViewProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [provenanceFilter, setProvenanceFilter] = useState<DataProvenance | 'all'>('all');
  const [severityFilter, setSeverityFilter] = useState<SeverityLevel | 'all'>('all');
  const [statusFilter, setStatusFilter] = useState<FindingStatus | 'all'>('all');

  const [triageVerdict, setTriageVerdict] = useState<TriageVerdict>('verified');
  const [justification, setJustification] = useState('');
  const [expiresAt, setExpiresAt] = useState('');
  const [triageError, setTriageError] = useState('');

  const [remediating, setRemediating] = useState(false);
  const [remediationError, setRemediationError] = useState('');

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return findings.filter((f) => {
      if (provenanceFilter !== 'all' && f.provenance !== provenanceFilter) return false;
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (statusFilter !== 'all' && f.status !== statusFilter) return false;
      if (!q) return true;
      return (
        f.id.toLowerCase().includes(q) ||
        f.title.toLowerCase().includes(q) ||
        f.cwe.toLowerCase().includes(q) ||
        f.ruleId.toLowerCase().includes(q) ||
        f.scanner.toLowerCase().includes(q) ||
        f.controlId.toLowerCase().includes(q) ||
        f.assetId.toLowerCase().includes(q)
      );
    });
  }, [findings, searchQuery, provenanceFilter, severityFilter, statusFilter]);

  const activeFinding = useMemo(
    () => findings.find((f) => f.id === selectedFindingId) || null,
    [findings, selectedFindingId]
  );

  const handleSubmitTriage = (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeFinding) return;
    setTriageError('');

    if (triageVerdict !== 'verified' && justification.trim().length < 12) {
      setTriageError('OCCCA data contract requires a justification of at least 12 characters for non-verified triage decisions.');
      return;
    }
    if ((triageVerdict === 'accepted' || triageVerdict === 'deferred') && !expiresAt) {
      setTriageError('An explicit expiration date is required for accepted or deferred risk decisions (OCCCA C-030).');
      return;
    }

    onRecordTriage(activeFinding.id, triageVerdict, justification.trim() || 'Confirmed exploitable during ASOC triage.', expiresAt || undefined);
    setJustification('');
    setExpiresAt('');
  };

  const handleGenerateFix = async (finding: Finding) => {
    setRemediating(true);
    setRemediationError('');
    try {
      const res = await fetch('/api/remediate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ finding }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to generate Fix Instruction.');
      }
      const fix: FixInstruction = {
        id: `FIX-${Date.now().toString().slice(-4)}`,
        rootCauseId: finding.rootCauseId,
        findingId: finding.id,
        title: data.title,
        impactClass: data.impactClass === 'high' ? 'high' : 'low',
        requiresHumanApproval: Boolean(data.requiresHumanApproval),
        targetPath: finding.location.path,
        diffPreview: data.diffPreview,
        rationale: data.rationale,
        verificationPlan: data.verificationPlan,
        rollbackPlan: data.rollbackPlan,
        generatedBy: 'Convergence GRN / Gemini AI',
      };
      onAttachFixInstruction(finding.id, fix);
    } catch (err) {
      setRemediationError(err instanceof Error ? err.message : 'Unable to generate remediation.');
    } finally {
      setRemediating(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header + Step 4 Handoff */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg px-5 py-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Step 3: Triage Normalized Findings &amp; Generate AI Fix Instructions
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Click any finding row to inspect OCCCA join keys, draft an impact-bounded AI patch, or record an append-only Triage Decision.
          </p>
        </div>
        <button
          type="button"
          onClick={() => onNavigate('framework')}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 rounded-md whitespace-nowrap shrink-0"
        >
          <span>Step 4: Compile Evidence Pack</span>
          <ArrowRight className="w-3.5 h-3.5" />
        </button>
      </div>

      {/* Filter & Search Bar */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-4">
        <div className="relative flex-1 max-w-md">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter by ID, CWE, rule, scanner, control, or asset..."
            className="w-full pl-9 pr-3 py-2 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600"
          />
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md border border-slate-200 dark:border-slate-800">
            {(
              [
                { id: 'all', label: 'All Data' },
                { id: 'live', label: 'Live Scans' },
                { id: 'example', label: 'Pre-Scanned Demos' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setProvenanceFilter(opt.id)}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  provenanceFilter === opt.id
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md border border-slate-200 dark:border-slate-800">
            {(['all', 'critical', 'high', 'medium', 'low'] as const).map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverityFilter(sev)}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors capitalize whitespace-nowrap shrink-0 ${
                  severityFilter === sev
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                {sev}
              </button>
            ))}
          </div>

          <select
            aria-label="Filter by status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as FindingStatus | 'all')}
            className="px-3 py-1.5 text-xs border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950 text-slate-800 dark:text-slate-200 rounded-md"
          >
            <option value="all">All Statuses</option>
            <option value="open">Open</option>
            <option value="in-triage">In Triage</option>
            <option value="verified">Verified</option>
            <option value="accepted">Accepted</option>
            <option value="not-exploitable">Not Exploitable</option>
            <option value="fixed">Fixed</option>
          </select>
        </div>
      </div>

      {/* High-Density ASOC Normalized Findings Table */}
      <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        {findings.length === 0 ? (
          <div className="p-12 text-center space-y-3">
            <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Your Live ASOC Findings Ledger is empty
            </p>
            <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto leading-relaxed">
              Scan a public GitHub repository or code snippet in Step 1 to generate live findings, or load the Pre-Scanned GitHub Demos to practice triage and AI remediation.
            </p>
            <div className="pt-2 flex flex-wrap justify-center gap-3">
              <button
                type="button"
                onClick={() => onNavigate('analyzer')}
                className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-700 text-white rounded-md"
              >
                Go to Step 1: Scan Repo / Code
              </button>
              {!examplesLoaded && (
                <button
                  type="button"
                  onClick={onLoadExamples}
                  className="px-4 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 rounded-md"
                >
                  Load Pre-Scanned GitHub Demos
                </button>
              )}
            </div>
          </div>
        ) : filtered.length === 0 ? (
          <div className="p-10 text-center">
            <p className="text-sm font-medium text-slate-700 dark:text-slate-300">
              No normalized findings match the current filters.
            </p>
            <button
              type="button"
              onClick={() => {
                setSearchQuery('');
                setProvenanceFilter('all');
                setSeverityFilter('all');
                setStatusFilter('all');
              }}
              className="mt-3 px-4 py-2 text-xs font-medium bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 rounded-md"
            >
              Reset Filters
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-4 whitespace-nowrap">Source</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Finding</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Severity</th>
                  <th className="py-2.5 px-3 whitespace-nowrap text-right">Score</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Scanner / Class</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Control · Rule</th>
                  <th className="py-2.5 px-3 whitespace-nowrap">Reachability</th>
                  <th className="py-2.5 px-4 whitespace-nowrap">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                {filtered.map((f) => {
                  const isSelected = f.id === activeFinding?.id;
                  return (
                    <tr
                      key={f.id}
                      onClick={() => onSelectFinding(f.id)}
                      className={`h-11 cursor-pointer transition-colors ${
                        isSelected
                          ? 'bg-blue-50/70 dark:bg-blue-950/30'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                      }`}
                    >
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        <ProvenanceText provenance={f.provenance} />
                      </td>
                      <td className="py-2.5 px-3 max-w-md">
                        <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
                          {f.title}
                        </div>
                        <div className="text-slate-500 dark:text-slate-400 font-mono truncate mt-0.5">
                          {f.id} · {f.location.path}:{f.location.lineStart}
                        </div>
                      </td>
                      <td className="py-2.5 px-3">
                        <SeverityLabel severity={f.severity} />
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {f.score.toFixed(1)}
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span className="text-slate-800 dark:text-slate-200">{f.scanner}</span>
                        <span className="text-slate-400 mx-1">/</span>
                        <span className="font-mono text-slate-500 dark:text-slate-400">{f.type}</span>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap font-mono text-slate-700 dark:text-slate-300">
                        {f.controlId} · {f.ruleId}
                      </td>
                      <td className="py-2.5 px-3">
                        <ReachabilityText reachability={f.reachability} />
                      </td>
                      <td className="py-2.5 px-4">
                        <StatusText status={f.status} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Finding Detail + Triage + AI Remediation Drawer */}
      {activeFinding && (
        <div
          className="fixed inset-0 z-50 bg-slate-950/50 flex justify-end"
          onClick={() => onSelectFinding(null)}
        >
          <aside
            className="w-full max-w-2xl bg-white dark:bg-slate-900 h-full overflow-y-auto border-l border-slate-200 dark:border-slate-800 p-6 space-y-6"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
              <div>
                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                  <ProvenanceText provenance={activeFinding.provenance} />
                  <span aria-hidden="true">·</span>
                  <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                    {activeFinding.id}
                  </span>
                  <span aria-hidden="true">·</span>
                  <SeverityLabel severity={activeFinding.severity} />
                  <span aria-hidden="true">·</span>
                  <span className="font-mono">{activeFinding.cwe}</span>
                  {activeFinding.cve && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono">{activeFinding.cve}</span>
                    </>
                  )}
                  <span aria-hidden="true">·</span>
                  <StatusText status={activeFinding.status} />
                </div>
                <h3 className="mt-2 text-lg font-semibold text-slate-900 dark:text-slate-100">
                  {activeFinding.title}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => onSelectFinding(null)}
                className="p-2 text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 rounded-md"
                aria-label="Close finding inspector"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
              {activeFinding.description}
            </p>

            {/* OCCCA Mandatory Join Keys */}
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-4 py-4 border-t border-b border-slate-200 dark:border-slate-800 text-xs">
              <div>
                <span className="text-slate-500 dark:text-slate-400">asset_id</span>
                <p className="mt-1 font-mono text-slate-900 dark:text-slate-100">{activeFinding.assetId}</p>
              </div>
              <div>
                <span className="text-slate-500 dark:text-slate-400">owner_id</span>
                <p className="mt-1 font-mono text-slate-900 dark:text-slate-100">{activeFinding.ownerId}</p>
              </div>
              <div>
                <span className="text-slate-500 dark:text-slate-400">control_id</span>
                <p className="mt-1 font-mono text-slate-900 dark:text-slate-100">{activeFinding.controlId}</p>
              </div>
              <div>
                <span className="text-slate-500 dark:text-slate-400">root_cause_id</span>
                <p className="mt-1 font-mono text-slate-900 dark:text-slate-100">{activeFinding.rootCauseId}</p>
              </div>
              <div>
                <span className="text-slate-500 dark:text-slate-400">applied_at</span>
                <p className="mt-1 text-slate-900 dark:text-slate-100">{activeFinding.appliedAt}</p>
              </div>
              <div>
                <span className="text-slate-500 dark:text-slate-400">evidence_ref</span>
                <p className="mt-1 font-mono text-slate-700 dark:text-slate-300 truncate">{activeFinding.evidenceRef}</p>
              </div>
            </div>

            {/* Code Snippet */}
            <div>
              <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400 mb-1.5">
                <span className="font-mono">{activeFinding.location.repo} / {activeFinding.location.path}</span>
                <span className="font-mono tabular-nums">
                  L{activeFinding.location.lineStart}–L{activeFinding.location.lineEnd}
                </span>
              </div>
              <pre className="p-4 rounded-md bg-slate-950 text-slate-100 text-xs font-mono overflow-x-auto border border-slate-800">
                <code>{activeFinding.snippet}</code>
              </pre>
            </div>

            {/* AI Fix Instruction (OCCCA GRN / DEV-03) */}
            <div className="border border-slate-200 dark:border-slate-800 rounded-lg p-4 space-y-3 bg-slate-50/70 dark:bg-slate-950/40">
              <div className="flex items-center justify-between gap-3">
                <div>
                  <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Automated Remediation (Fix Instruction)
                  </h4>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Generates a scoped patch diff with impact classification per agentic-human-approval.
                  </p>
                </div>
                <button
                  type="button"
                  disabled={remediating}
                  onClick={() => handleGenerateFix(activeFinding)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white rounded-md transition-colors whitespace-nowrap shrink-0"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  {remediating ? 'Generating Fix...' : activeFinding.fixInstruction ? 'Regenerate Fix' : 'Generate AI Fix'}
                </button>
              </div>

              {remediationError && (
                <p className="text-xs text-red-700 dark:text-red-400">{remediationError}</p>
              )}

              {activeFinding.fixInstruction && (
                <div className="space-y-3 pt-2 border-t border-slate-200 dark:border-slate-800">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <span className="font-semibold text-slate-900 dark:text-slate-100">
                      {activeFinding.fixInstruction.title}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono text-slate-600 dark:text-slate-400">
                      Impact: {activeFinding.fixInstruction.impactClass.toUpperCase()}
                    </span>
                    {activeFinding.fixInstruction.requiresHumanApproval && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="text-amber-700 dark:text-amber-400 font-medium">
                          Human merge approval required
                        </span>
                      </>
                    )}
                  </div>
                  <p className="text-xs text-slate-700 dark:text-slate-300">
                    {activeFinding.fixInstruction.rationale}
                  </p>
                  <pre className="p-3 rounded-md bg-slate-950 text-emerald-300 text-xs font-mono overflow-x-auto border border-slate-800">
                    <code>{activeFinding.fixInstruction.diffPreview}</code>
                  </pre>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                    <div>
                      <span className="font-medium text-slate-600 dark:text-slate-400">Verification Plan</span>
                      <p className="mt-1 text-slate-800 dark:text-slate-200">
                        {activeFinding.fixInstruction.verificationPlan}
                      </p>
                    </div>
                    <div>
                      <span className="font-medium text-slate-600 dark:text-slate-400">Rollback Plan</span>
                      <p className="mt-1 text-slate-800 dark:text-slate-200">
                        {activeFinding.fixInstruction.rollbackPlan}
                      </p>
                    </div>
                  </div>
                </div>
              )}
            </div>

            {/* Append-only OCCCA Triage Decision Form */}
            <form onSubmit={handleSubmitTriage} className="space-y-4 pt-2 border-t border-slate-200 dark:border-slate-800">
              <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Record Append-Only Triage Decision
              </h4>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label htmlFor="triage-verdict" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                    Decision
                  </label>
                  <select
                    id="triage-verdict"
                    value={triageVerdict}
                    onChange={(e) => setTriageVerdict(e.target.value as TriageVerdict)}
                    className="w-full px-3 py-2 text-xs border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 rounded-md"
                  >
                    <option value="verified">Verified Exploitable</option>
                    <option value="not-exploitable">Not Exploitable</option>
                    <option value="accepted">Risk Accepted (Timed)</option>
                    <option value="deferred">Deferred (Timed)</option>
                  </select>
                </div>

                {(triageVerdict === 'accepted' || triageVerdict === 'deferred') && (
                  <div>
                    <label htmlFor="triage-expiry" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                      Expiration Date (Required)
                    </label>
                    <input
                      id="triage-expiry"
                      type="date"
                      value={expiresAt}
                      onChange={(e) => setExpiresAt(e.target.value)}
                      className="w-full px-3 py-2 text-xs border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 rounded-md"
                    />
                  </div>
                )}
              </div>

              <div>
                <label htmlFor="triage-justification" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Justification
                </label>
                <textarea
                  id="triage-justification"
                  rows={2}
                  value={justification}
                  onChange={(e) => setJustification(e.target.value)}
                  placeholder="Provide compensating controls, reachability evidence, or remediation verification notes..."
                  className="w-full px-3 py-2 text-xs border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 rounded-md"
                />
              </div>

              {triageError && <p className="text-xs text-red-700 dark:text-red-400">{triageError}</p>}

              <div className="flex justify-end">
                <button
                  type="submit"
                  className="px-4 py-2 text-xs font-medium bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 rounded-md hover:opacity-90 transition-opacity"
                >
                  Append Triage Record
                </button>
              </div>
            </form>

            {activeFinding.triageHistory.length > 0 && (
              <div className="space-y-2 pt-2 border-t border-slate-200 dark:border-slate-800">
                <h4 className="text-xs font-semibold text-slate-500 dark:text-slate-400">
                  Audit Trail ({activeFinding.triageHistory.length})
                </h4>
                <div className="space-y-2">
                  {activeFinding.triageHistory.map((td) => (
                    <div key={td.id} className="p-3 rounded-md border border-slate-200 dark:border-slate-800 text-xs space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="font-mono font-medium text-slate-800 dark:text-slate-200">
                          {td.decision} · {td.decidedBy}
                        </span>
                        <span className="font-mono text-slate-500 tabular-nums">
                          {new Date(td.decidedAt).toLocaleDateString()}
                        </span>
                      </div>
                      <p className="text-slate-600 dark:text-slate-400">{td.justification}</p>
                      {td.expiresAt && (
                        <p className="font-mono text-amber-700 dark:text-amber-400">
                          Expires: {new Date(td.expiresAt).toLocaleDateString()}
                        </p>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}
          </aside>
        </div>
      )}
    </div>
  );
}
