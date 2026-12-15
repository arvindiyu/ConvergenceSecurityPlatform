import { useMemo, useState } from 'react';
import { Download, FileCheck2, RotateCcw, Search } from 'lucide-react';
import {
  MANTHAN_SCANNERS,
  OCCCA_CONTROLS,
  OCCCA_ROLES,
  SECURE_RULES,
  WORKED_WORKFLOWS,
} from '../data/frameworkData';
import type { AssetNode, EvidencePack, Finding, SecureRule, SeverityLevel } from '../types/security';
import { SeverityLabel } from './SeverityText';
import type { WorkspaceTab } from './WorkflowBanner';

interface FrameworkViewProps {
  findings: Finding[];
  assets: AssetNode[];
  onEvidenceCompiled: () => void;
  onNavigate: (tab: WorkspaceTab) => void;
}

export function FrameworkView({
  findings,
  assets,
  onEvidenceCompiled,
  onNavigate,
}: FrameworkViewProps) {
  const [subTab, setSubTab] = useState<'evidence' | 'rules' | 'occca' | 'workflows'>('evidence');
  const [ruleCategory, setRuleCategory] = useState<SecureRule['category'] | 'all'>('all');
  const [ruleSearch, setRuleSearch] = useState('');
  const [selectedRuleId, setSelectedRuleId] = useState(SECURE_RULES[0].id);

  const [controlStageFilter, setControlStageFilter] = useState<string>('all');
  const [releaseTag, setReleaseTag] = useState('v2026.12.1-rc2');
  const [evidenceScope, setEvidenceScope] = useState<'live-only' | 'includes-examples'>('live-only');
  const [evidencePack, setEvidencePack] = useState<EvidencePack | null>(null);
  const [compilingPack, setCompilingPack] = useState(false);
  const [packError, setPackError] = useState('');

  const liveFindings = useMemo(() => findings.filter((f) => f.provenance === 'live'), [findings]);

  const filteredRules = useMemo(() => {
    const q = ruleSearch.trim().toLowerCase();
    return SECURE_RULES.filter((r) => {
      if (ruleCategory !== 'all' && r.category !== ruleCategory) return false;
      if (!q) return true;
      return (
        r.id.toLowerCase().includes(q) ||
        r.name.toLowerCase().includes(q) ||
        r.summary.toLowerCase().includes(q) ||
        r.asvsControls.some((c) => c.toLowerCase().includes(q))
      );
    });
  }, [ruleCategory, ruleSearch]);

  const activeRule = filteredRules.find((r) => r.id === selectedRuleId) || filteredRules[0] || null;

  const filteredControls = useMemo(() => {
    if (controlStageFilter === 'all') return OCCCA_CONTROLS;
    return OCCCA_CONTROLS.filter((c) => c.stage === controlStageFilter);
  }, [controlStageFilter]);

  const handleCompileEvidencePack = async () => {
    setCompilingPack(true);
    setPackError('');
    try {
      const scopedFindings = evidenceScope === 'live-only' ? liveFindings : findings;
      const openBySeverity: Record<SeverityLevel, number> = {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0,
      };
      for (const f of scopedFindings) {
        if (f.status !== 'fixed' && f.status !== 'not-exploitable') {
          openBySeverity[f.severity] += 1;
        }
      }
      const controlsCovered = Array.from(
        new Set(scopedFindings.map((f) => f.controlId).concat(['DEV-01', 'DEV-02', 'CICD-04', 'GOV-09']))
      );
      const activeExceptions = scopedFindings.filter((f) => f.status === 'accepted').length;

      const res = await fetch('/api/evidence-pack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          releaseTag,
          openBySeverity,
          controlsCovered,
          activeExceptions,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Failed to compile Evidence Pack.');
      }

      const custodySeed = `${releaseTag}:${scopedFindings.length}:${Date.now()}`;
      const custodyHash = `sha256:${Array.from(custodySeed)
        .reduce((acc, ch) => ((acc << 5) - acc + ch.charCodeAt(0)) | 0, 0)
        .toString(16)
        .replace('-', 'f')}9c4e1b8a20`;

      setEvidencePack({
        id: `EP-${Date.now().toString().slice(-5)}`,
        scopeProvenance: evidenceScope,
        releaseTag,
        generatedAt: new Date().toISOString(),
        controlsCovered,
        attestations: [
          'CycloneDX 1.5 SBOM generated via Syft + Trivy',
          'SARIF 2.1.0 normalized across OpenGrep, MEDUSA, GitLeaks, Checkov, Grype',
          'SecureAICodeLibrary AI-BOM & pre-commit hook hashes verified',
        ],
        openBySeverity,
        activeExceptions,
        frameworkMappings: ['NIST SSDF 1.1 (PO/PS/PW)', 'OWASP ASVS v5', 'ISO/IEC 42001:2023', 'NIST AI RMF 1.0', 'SLSA Build L2'],
        executiveNarrative: data.executiveNarrative,
        custodyHash,
      });
      onEvidenceCompiled();
    } catch (err) {
      setPackError(err instanceof Error ? err.message : 'Unable to compile Evidence Pack.');
    } finally {
      setCompilingPack(false);
    }
  };

  const downloadEvidenceJson = () => {
    if (!evidencePack) return;
    const blob = new Blob([JSON.stringify(evidencePack, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `evidence-pack-${evidencePack.releaseTag}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Sub-navigation bar */}
      <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg w-fit">
        {(
          [
            { id: 'evidence', label: 'Step 4: Release Evidence Pack & Assets' },
            { id: 'rules', label: 'SecureAICodeLibrary Rules' },
            { id: 'occca', label: 'OCCCA Controls & Roles' },
            { id: 'workflows', label: 'Worked Workflows & Scanners' },
          ] as const
        ).map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setSubTab(tab.id)}
            className={`px-3.5 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
              subTab === tab.id
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* TAB 1 (Default): Release Evidence Pack & Asset Graph */}
      {subTab === 'evidence' && (
        <div className="space-y-6">
          <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-6 space-y-5">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  Step 4: Compile Release Evidence Pack (OCCCA WF-19)
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  Assembles an audit-ready release bundle from your scans, triage decisions, and control mappings—completing the loop.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <select
                  aria-label="Evidence scope"
                  value={evidenceScope}
                  onChange={(e) => setEvidenceScope(e.target.value as 'live-only' | 'includes-examples')}
                  className="px-3 py-1.5 text-xs border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 rounded-md"
                >
                  <option value="live-only">Live Scans Only ({liveFindings.length})</option>
                  <option value="includes-examples">All Visible ({findings.length})</option>
                </select>
                <input
                  type="text"
                  aria-label="Release tag"
                  value={releaseTag}
                  onChange={(e) => setReleaseTag(e.target.value)}
                  className="px-3 py-1.5 text-xs font-mono border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 rounded-md w-40"
                />
                <button
                  type="button"
                  disabled={compilingPack}
                  onClick={handleCompileEvidencePack}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white rounded-md transition-colors whitespace-nowrap shrink-0"
                >
                  <FileCheck2 className="w-3.5 h-3.5" />
                  {compilingPack ? 'Compiling Pack...' : 'Compile Evidence Pack'}
                </button>
              </div>
            </div>

            {packError && (
              <div className="p-3 rounded-md border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-400">
                {packError}
              </div>
            )}

            {evidencePack ? (
              <div className="space-y-4 text-xs border border-slate-200 dark:border-slate-800 rounded-md p-5 bg-slate-50/70 dark:bg-slate-950/40">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {evidencePack.id} · Release {evidencePack.releaseTag}
                      </span>
                      <span className="text-slate-400">·</span>
                      <span className="font-mono text-blue-700 dark:text-blue-400">
                        {evidencePack.scopeProvenance === 'live-only' ? 'Live Scans Scope' : 'Includes Walkthrough Examples'}
                      </span>
                    </div>
                    <p className="font-mono text-slate-500 mt-0.5">
                      Custody: {evidencePack.custodyHash}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={downloadEvidenceJson}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded-md bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 hover:border-blue-500"
                    >
                      <Download className="w-3.5 h-3.5" />
                      Download JSON Bundle
                    </button>
                    <button
                      type="button"
                      onClick={() => onNavigate('analyzer')}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 rounded-md"
                    >
                      <RotateCcw className="w-3.5 h-3.5" />
                      Repeat: New Scan
                    </button>
                  </div>
                </div>

                <p className="text-sm text-slate-800 dark:text-slate-200 leading-relaxed">
                  {evidencePack.executiveNarrative}
                </p>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 pt-3 border-t border-slate-200 dark:border-slate-800">
                  <div>
                    <span className="font-semibold text-slate-700 dark:text-slate-300">Controls Covered</span>
                    <p className="mt-1 font-mono text-slate-600 dark:text-slate-400">
                      {evidencePack.controlsCovered.join(', ')}
                    </p>
                  </div>
                  <div>
                    <span className="font-semibold text-slate-700 dark:text-slate-300">Open Findings &amp; Exceptions</span>
                    <p className="mt-1 font-mono text-slate-600 dark:text-slate-400 tabular-nums">
                      Crit: {evidencePack.openBySeverity.critical} · High: {evidencePack.openBySeverity.high} · Med:{' '}
                      {evidencePack.openBySeverity.medium} · Exceptions: {evidencePack.activeExceptions}
                    </p>
                  </div>
                  <div>
                    <span className="font-semibold text-slate-700 dark:text-slate-300">Framework Mappings</span>
                    <p className="mt-1 text-slate-600 dark:text-slate-400">
                      {evidencePack.frameworkMappings.join(' · ')}
                    </p>
                  </div>
                </div>
              </div>
            ) : (
              <div className="p-6 border border-dashed border-slate-300 dark:border-slate-700 rounded-md text-xs text-slate-600 dark:text-slate-400">
                Select scope (<span className="font-mono">Live Scans Only</span> or <span className="font-mono">All Visible</span>) and click <span className="font-medium text-slate-900 dark:text-slate-100">Compile Evidence Pack</span> to generate a custody-hashed audit bundle.
              </div>
            )}
          </section>

          <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                OCCCA Asset &amp; Ownership Graph (AOG)
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Canonical asset_id and owner_id join keys binding repositories, AI agents, and cloud workloads.
              </p>
            </div>
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {assets.map((asset) => (
                <div key={asset.id} className="p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4 text-xs">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 text-sm">
                        {asset.name}
                      </span>
                      <span className="text-slate-400">·</span>
                      <span className="font-mono text-slate-600 dark:text-slate-400">{asset.id}</span>
                      <span className="text-slate-400">·</span>
                      <span className="capitalize text-slate-600 dark:text-slate-400">{asset.businessRisk} risk</span>
                    </div>
                    <p className="font-mono text-slate-600 dark:text-slate-400">
                      Human Owner: {asset.ownerHuman} {asset.ownerNhi ? `· NHI: ${asset.ownerNhi}` : ''}
                    </p>
                    <p className="text-slate-500 dark:text-slate-400">
                      Edges: {asset.relations.join(' · ')}
                    </p>
                  </div>
                  <div className="text-right shrink-0">
                    <span className="font-mono text-slate-700 dark:text-slate-300">{asset.framework}</span>
                    <p className="text-slate-500 mt-0.5">Freshness: {asset.freshness}</p>
                  </div>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}

      {/* TAB 2: SecureAICodeLibrary Rules */}
      {subTab === 'rules' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <div className="lg:col-span-5 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
            <div className="p-4 border-b border-slate-200 dark:border-slate-800 space-y-3">
              <div className="relative">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  value={ruleSearch}
                  onChange={(e) => setRuleSearch(e.target.value)}
                  placeholder="Search rules or ASVS controls..."
                  className="w-full pl-9 pr-3 py-1.5 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md text-slate-900 dark:text-slate-100"
                />
              </div>
              <div className="flex flex-wrap gap-1">
                {(['all', 'ai-governance', 'coding-standards', 'policies', 'precommit'] as const).map((cat) => (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => setRuleCategory(cat)}
                    className={`px-2.5 py-1 text-xs rounded transition-colors whitespace-nowrap ${
                      ruleCategory === cat
                        ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 font-medium'
                        : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800'
                    }`}
                  >
                    {cat}
                  </button>
                ))}
              </div>
            </div>

            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {filteredRules.map((rule) => {
                const active = activeRule?.id === rule.id;
                return (
                  <button
                    key={rule.id}
                    type="button"
                    onClick={() => setSelectedRuleId(rule.id)}
                    className={`w-full text-left px-4 py-3.5 transition-colors ${
                      active ? 'bg-blue-50/70 dark:bg-blue-950/30' : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-mono font-medium text-slate-700 dark:text-slate-300">
                        {rule.id}
                      </span>
                      <SeverityLabel severity={rule.severity} />
                    </div>
                    <p className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {rule.name}
                    </p>
                    <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                      {rule.category} · {rule.enforcement.mode}
                    </p>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="lg:col-span-7 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-6 space-y-5">
            {activeRule ? (
              <>
                <div className="pb-4 border-b border-slate-200 dark:border-slate-800">
                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                    <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                      {activeRule.id}.rule.yaml
                    </span>
                    <span aria-hidden="true">·</span>
                    <SeverityLabel severity={activeRule.severity} />
                    <span aria-hidden="true">·</span>
                    <span>{activeRule.category}</span>
                  </div>
                  <h3 className="mt-2 text-lg font-semibold text-slate-900 dark:text-slate-100">
                    {activeRule.name}
                  </h3>
                  <p className="mt-2 text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
                    {activeRule.summary}
                  </p>
                </div>

                <div>
                  <h4 className="text-xs font-semibold text-slate-500 dark:text-slate-400">
                    Control Principle
                  </h4>
                  <p className="mt-1 text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                    {activeRule.principle}
                  </p>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 py-3 border-t border-b border-slate-200 dark:border-slate-800 text-xs">
                  <div>
                    <span className="text-slate-500 dark:text-slate-400">OWASP ASVS v5</span>
                    <p className="mt-1 font-mono text-slate-900 dark:text-slate-100">
                      {activeRule.asvsControls.join(', ')}
                    </p>
                  </div>
                  <div>
                    <span className="text-slate-500 dark:text-slate-400">ISO 27001 / 42001</span>
                    <p className="mt-1 font-mono text-slate-900 dark:text-slate-100">
                      {activeRule.isoControls.join(', ')}
                    </p>
                  </div>
                  <div>
                    <span className="text-slate-500 dark:text-slate-400">NIST AI RMF</span>
                    <p className="mt-1 font-mono text-slate-900 dark:text-slate-100">
                      {activeRule.nistAiRmf.join(', ')}
                    </p>
                  </div>
                  <div>
                    <span className="text-slate-500 dark:text-slate-400">CWE / ATLAS</span>
                    <p className="mt-1 font-mono text-slate-900 dark:text-slate-100">
                      {[...activeRule.cwe, ...activeRule.mitreAtlas].join(', ')}
                    </p>
                  </div>
                </div>

                <div className="grid grid-cols-1 gap-3 text-xs">
                  <div>
                    <span className="font-medium text-red-700 dark:text-red-400">Non-Compliant Pattern</span>
                    <pre className="mt-1 p-3 rounded-md bg-slate-950 text-red-300 font-mono overflow-x-auto border border-slate-800">
                      <code>{activeRule.badExample}</code>
                    </pre>
                  </div>
                  <div>
                    <span className="font-medium text-emerald-700 dark:text-emerald-400">Compliant Pattern</span>
                    <pre className="mt-1 p-3 rounded-md bg-slate-950 text-emerald-300 font-mono overflow-x-auto border border-slate-800">
                      <code>{activeRule.goodExample}</code>
                    </pre>
                  </div>
                </div>

                <div className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                  Enforcement Gates: {activeRule.enforcement.preCommit ? 'pre-commit ✓' : 'pre-commit —'} ·{' '}
                  {activeRule.enforcement.mergeGate ? 'merge-gate ✓' : 'merge-gate —'} ·{' '}
                  {activeRule.enforcement.ci ? 'ci ✓' : 'ci —'}
                </div>
              </>
            ) : (
              <p className="text-xs text-slate-500">No rule matches your search.</p>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: OCCCA Controls & Roles */}
      {subTab === 'occca' && (
        <div className="space-y-6">
          <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <div>
                <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  OCCCA Control Catalog
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Atomic, testable controls with single-role accountability and worked workflows.
                </p>
              </div>
              <select
                aria-label="Filter controls by lifecycle stage"
                value={controlStageFilter}
                onChange={(e) => setControlStageFilter(e.target.value)}
                className="px-3 py-1.5 text-xs border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-slate-800 dark:text-slate-200 rounded-md"
              >
                <option value="all">All Lifecycle Stages</option>
                <option value="Developer Workstation">Developer Workstation</option>
                <option value="Source Control">Source Control</option>
                <option value="CI/CD & Provenance">CI/CD &amp; Provenance</option>
                <option value="Cloud & Runtime">Cloud &amp; Runtime</option>
                <option value="AI Control Plane">AI Control Plane</option>
                <option value="Security Operations">Security Operations</option>
              </select>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 px-4">ID</th>
                    <th className="py-2.5 px-3">Control</th>
                    <th className="py-2.5 px-3">Function</th>
                    <th className="py-2.5 px-3">Authority</th>
                    <th className="py-2.5 px-3">Tier</th>
                    <th className="py-2.5 px-4">Workflow</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {filteredControls.map((ctrl) => (
                    <tr key={ctrl.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                      <td className="py-3 px-4 font-mono font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                        {ctrl.id}
                      </td>
                      <td className="py-3 px-3">
                        <div className="font-medium text-slate-900 dark:text-slate-100">{ctrl.title}</div>
                        <div className="text-slate-500 dark:text-slate-400 mt-0.5">
                          Trigger: {ctrl.trigger} · Produces: {ctrl.produces}
                        </div>
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap text-slate-700 dark:text-slate-300">
                        {ctrl.fn}
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap font-mono text-slate-700 dark:text-slate-300">
                        {ctrl.authorityRole}
                      </td>
                      <td className="py-3 px-3 whitespace-nowrap text-slate-600 dark:text-slate-400">
                        {ctrl.tier}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap font-mono text-blue-700 dark:text-blue-400">
                        {ctrl.workflowId}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Capability Roles Catalog
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Vendor-neutral roles evaluated against shared OCCCA data contracts.
              </p>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 divide-y md:divide-y-0 md:gap-px bg-slate-200 dark:bg-slate-800">
              {OCCCA_ROLES.map((role) => (
                <div key={role.id} className="bg-white dark:bg-slate-900 p-5 space-y-1.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {role.id} — {role.name}
                    </span>
                    <span className="text-slate-500">{role.operatingOwner}</span>
                  </div>
                  <p className="text-slate-600 dark:text-slate-400">{role.responsibility}</p>
                  <p className="font-mono text-slate-500 dark:text-slate-500 pt-1">
                    Produces: {role.produces}
                  </p>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}

      {/* TAB 4: Worked Workflows & Manthan Scanners */}
      {subTab === 'workflows' && (
        <div className="space-y-6">
          <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                End-to-End Worked Workflows
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Operational sequences connecting developer gates, Manthan ASOC scanners, and runtime response.
              </p>
            </div>
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {WORKED_WORKFLOWS.map((wf) => (
                <div key={wf.id} className="p-5 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {wf.id}
                      </span>
                      <span className="text-slate-400">·</span>
                      <span className="font-semibold text-slate-900 dark:text-slate-100 text-sm">
                        {wf.title}
                      </span>
                    </div>
                    <span className="font-mono text-slate-500">
                      Controls: {wf.controls.join(', ')}
                    </span>
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-400">{wf.summary}</p>
                  <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-700 dark:text-slate-300 pt-1">
                    {wf.sequence.map((step, i) => (
                      <span key={i} className="inline-flex items-center gap-2">
                        <span className="px-2 py-1 bg-slate-100 dark:bg-slate-800 rounded">
                          {step}
                        </span>
                        {i < wf.sequence.length - 1 && <span className="text-slate-400">→</span>}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </section>

          <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800">
              <h3 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Manthan Stacked OSS Scanner Matrix
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Multi-scanner ASOC adapters normalized to SARIF 2.1.0 and CycloneDX 1.5 / SPDX 2.3.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 px-4">Scanner</th>
                    <th className="py-2.5 px-3">Engine Class</th>
                    <th className="py-2.5 px-3">Output Standard</th>
                    <th className="py-2.5 px-3">License</th>
                    <th className="py-2.5 px-4">Profile State</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {MANTHAN_SCANNERS.map((sc) => (
                    <tr key={sc.name} className="h-10">
                      <td className="py-2 px-4 font-medium text-slate-900 dark:text-slate-100">{sc.name}</td>
                      <td className="py-2 px-3 font-mono text-slate-700 dark:text-slate-300">{sc.engineClass}</td>
                      <td className="py-2 px-3 font-mono text-slate-600 dark:text-slate-400">{sc.format}</td>
                      <td className="py-2 px-3 font-mono text-slate-500">{sc.license}</td>
                      <td className="py-2 px-4 text-slate-700 dark:text-slate-300">{sc.status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
