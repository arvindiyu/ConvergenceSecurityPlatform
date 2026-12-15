import { useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  Code2,
  Cpu,
  Database,
  FileCheck2,
  GitBranch,
  Globe,
  Layers,
  ListChecks,
  ShieldCheck,
} from 'lucide-react';
import type { WorkspaceTab } from './WorkflowBanner';

interface WhitepaperVisualsProps {
  onNavigate: (tab: WorkspaceTab) => void;
  onQuickScanRepo: (repoUrl: string) => void;
  liveScanCount: number;
  liveIntelCount: number;
  liveTriagedCount: number;
  liveEvidenceCompiled: boolean;
}

interface ArchitectureLayer {
  id: string;
  index: string;
  title: string;
  backingRepo: string;
  plainSummary: string;
  inputs: string;
  authorityRole: string;
  outputs: string;
  targetTab: WorkspaceTab;
  actionLabel: string;
}

const WHITEPAPER_LAYERS: ArchitectureLayer[] = [
  {
    id: 'control-points',
    index: '01',
    title: 'Developer & Source Control Guardrails',
    backingRepo: 'SecureAICodeLibrary',
    plainSummary:
      'Stops known-bad coding patterns and leaked credentials before code ever reaches production. Gives AI coding assistants and pre-commit hooks one canonical rulebook of 62 YAML standards.',
    inputs: 'IDE rules, git commits, PR diffs, OWASP ASVS v5 & ISO 42001 mappings',
    authorityRole: 'DWC (Developer Workstation Control) + SCM (Source Control Guardrails)',
    outputs: 'Pre-commit pass/block verdicts and deterministic rule IDs',
    targetTab: 'analyzer',
    actionLabel: 'Inspect Rules in Step 1',
  },
  {
    id: 'ai-plane',
    index: '02',
    title: 'AI Security Control Plane Rail',
    backingRepo: 'SecureAICodeLibrary + OCCCA AI-06',
    plainSummary:
      'In the AI era, agents write code and call tools. This layer prevents prompt injection, unpinned MCP servers, and excessive autonomous privileges by enforcing human capability boundaries.',
    inputs: 'Agent manifests, MCP tool registries, prompt templates, OBO tokens',
    authorityRole: 'AGB (AI Governance Broker) + AISPM (AI Posture Mgmt)',
    outputs: 'Capability-split gates, AI-BOM attestations, Tier-0 AI audit events',
    targetTab: 'analyzer',
    actionLabel: 'Scan AI Agent Code',
  },
  {
    id: 'normalization',
    index: '03',
    title: 'Multi-Scanner Normalization Gateway',
    backingRepo: 'Manthan ASOC',
    plainSummary:
      'Runs OpenGrep (SAST), MEDUSA (AI-SAST), GitLeaks (Secrets), Checkov (IaC), Grype/Trivy (SCA), and Syft (SBOM) in one place, deduplicating noisy overlapping alerts into one schema.',
    inputs: 'SARIF 2.1.0, CycloneDX 1.5 / SPDX 2.3 SBOMs, container manifests',
    authorityRole: 'CSS (Code Scan-as-a-Service)',
    outputs: 'Normalized Findings & deterministic ALLOW / WARN / BLOCK gates',
    targetTab: 'findings',
    actionLabel: 'View Normalized Ledger',
  },
  {
    id: 'data-lake',
    index: '04',
    title: 'Security Data Lake & Asset Graph',
    backingRepo: 'OCCCA Data Contracts',
    plainSummary:
      'Connects every finding across code, cloud, and runtime using 7 shared join keys (asset_id, owner_id, control_id, root_cause_id) so one shared flaw never spawns 40 disconnected tickets.',
    inputs: 'Normalized findings, threat intel (CVE/ATLAS), runtime reachability',
    authorityRole: 'AOG (Asset & Ownership Graph) + SDL (Security Data Lake)',
    outputs: 'Owner-mapped Root-Cause Alerts ranked by real exploitability',
    targetTab: 'threat-intel',
    actionLabel: 'Map Threat Intel to Assets',
  },
  {
    id: 'evidence',
    index: '05',
    title: 'Owner Remediation & Audit Evidence',
    backingRepo: 'OCCCA Governance (WF-19 / WF-20)',
    plainSummary:
      'Delivers actionable AI-drafted fixes into engineer workflows with explicit human approval for high-impact changes, then seals custody-hashed Release Evidence Packs automatically.',
    inputs: 'Triage decisions, signed Fix Instructions, timed risk exceptions',
    authorityRole: 'ASPM + GRN (Automated Remediation)',
    outputs: 'Verified PR patches & audit-ready Release Evidence Packs',
    targetTab: 'framework',
    actionLabel: 'Compile Evidence Pack',
  },
];

export function WhitepaperVisuals({
  onNavigate,
  onQuickScanRepo,
  liveScanCount,
  liveIntelCount,
  liveTriagedCount,
  liveEvidenceCompiled,
}: WhitepaperVisualsProps) {
  const [sectionView, setSectionView] = useState<'framework' | 'workflow'>('framework');
  const [selectedLayerId, setSelectedLayerId] = useState<string>(WHITEPAPER_LAYERS[0].id);
  const activeLayer = WHITEPAPER_LAYERS.find((l) => l.id === selectedLayerId) || WHITEPAPER_LAYERS[0];

  const workflowSteps = [
    {
      step: '01',
      title: 'Scan & Gate',
      icon: Code2,
      done: liveScanCount > 0,
      input: 'Public GitHub repo URL or code snippet',
      engine: 'SecureAICodeLibrary rules + Manthan multi-scanner gate',
      output: 'ALLOW / WARN / BLOCK verdict + normalized findings',
      tab: 'analyzer' as WorkspaceTab,
      cta: 'Open Step 1',
    },
    {
      step: '02',
      title: 'Threat Intel',
      icon: Globe,
      done: liveIntelCount > 0,
      input: 'Any CVE, MITRE ATT&CK, or MITRE ATLAS topic',
      engine: 'Live Search grounding mapped to OCCCA Asset Graph',
      output: 'Affected assets, control gaps & Root-Cause Alert',
      tab: 'threat-intel' as WorkspaceTab,
      cta: 'Open Step 2',
    },
    {
      step: '03',
      title: 'Triage & AI Fix',
      icon: ListChecks,
      done: liveTriagedCount > 0,
      input: 'Deduplicated findings with OCCCA join keys',
      engine: 'Owner triage ledger + impact-bounded AI patch generator',
      output: 'Verified decision trail + human-reviewed code diff',
      tab: 'findings' as WorkspaceTab,
      cta: 'Open Step 3',
    },
    {
      step: '04',
      title: 'Prove & Repeat',
      icon: FileCheck2,
      done: liveEvidenceCompiled,
      input: 'Verified fixes, SBOM attestations & exceptions',
      engine: 'OCCCA Evidence Compiler (ASVS v5 / SSDF / ISO 42001)',
      output: 'Downloadable Release Evidence Pack + continuous loop',
      tab: 'framework' as WorkspaceTab,
      cta: 'Open Step 4',
    },
  ];

  return (
    <div className="space-y-6">
      {/* Sub-page Section Switcher (Breadcrumb-style section selector) */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg px-5 py-3">
        <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md border border-slate-200 dark:border-slate-800 w-fit">
          <button
            type="button"
            onClick={() => setSectionView('framework')}
            className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
              sectionView === 'framework'
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            1. What Is the Whitepaper Framework?
          </button>
          <button
            type="button"
            onClick={() => setSectionView('workflow')}
            className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
              sectionView === 'workflow'
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            2. How the Platform Works
          </button>
        </div>

        <button
          type="button"
          onClick={() => onNavigate('analyzer')}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-700 text-white rounded-md transition-colors whitespace-nowrap shrink-0"
        >
          <span>Start Step 1: Scan GitHub Repo</span>
          <ArrowRight className="w-3.5 h-3.5" />
        </button>
      </div>

      {/* SECTION 1: WHAT IS THE WHITEPAPER FRAMEWORK? */}
      {sectionView === 'framework' && (
        <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
          <div className="p-6 border-b border-slate-200 dark:border-slate-800 flex flex-col lg:flex-row lg:items-end justify-between gap-4">
            <div className="max-w-3xl space-y-1.5">
              <p className="text-xs font-mono font-semibold text-blue-700 dark:text-blue-400">
                What Is Control Convergence (OCCCA Whitepaper)
              </p>
              <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100 text-balance">
                From many disconnected reports to few owner-routed fixes
              </h2>
              <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
                Modern engineering teams do not lack security alerts—they suffer from signal fragmentation. The{' '}
                <span className="font-medium text-slate-900 dark:text-slate-200">
                  Open Cybersecurity Control Convergence Architecture (OCCCA)
                </span>{' '}
                whitepaper replaces tool-by-tool silos with 28 vendor-neutral capability roles, 132 controls, and 7 shared join keys so one root cause produces one verified fix.
              </p>
            </div>
            <div className="flex items-center gap-4 shrink-0">
              <button
                type="button"
                onClick={() => setSectionView('workflow')}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:text-blue-600 dark:hover:text-blue-400 whitespace-nowrap"
              >
                <span>Next: How Platform Works</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => onNavigate('framework')}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap"
              >
                <span>Browse 132 Controls</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          {/* Visual 1A: Before vs After Convergence Diagram */}
          <div className="p-6 border-b border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40">
            <div className="grid grid-cols-1 lg:grid-cols-11 gap-4 items-stretch">
              {/* Left: Fragmented Silos */}
              <div className="lg:col-span-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4 flex flex-col justify-between">
                <div>
                  <div className="text-xs font-semibold text-red-700 dark:text-red-400">
                    Without Convergence: Fragmented Silos
                  </div>
                  <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                    A single flaw triggers duplicate tickets across scanners with mismatched asset names and unclear owners.
                  </p>
                </div>
                <div className="mt-4 grid grid-cols-2 gap-2 text-xs font-mono">
                  <div className="px-2.5 py-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-slate-700 dark:text-slate-300">
                    SAST · 48 alerts
                  </div>
                  <div className="px-2.5 py-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-slate-700 dark:text-slate-300">
                    SCA / SBOM · 92 CVEs
                  </div>
                  <div className="px-2.5 py-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-slate-700 dark:text-slate-300">
                    AI Agents · Unchecked
                  </div>
                  <div className="px-2.5 py-2 rounded border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 text-slate-700 dark:text-slate-300">
                    Cloud / IaC · Drift
                  </div>
                </div>
              </div>

              {/* Center: Join Key Engine */}
              <div className="lg:col-span-3 flex flex-col items-center justify-center p-4 border border-blue-200 dark:border-blue-900/70 bg-blue-50/50 dark:bg-blue-950/30 rounded-md text-center">
                <div className="inline-flex items-center gap-1.5 text-xs font-mono font-semibold text-blue-700 dark:text-blue-400">
                  <Layers className="w-3.5 h-3.5" />
                  <span>7 Shared Join Keys</span>
                </div>
                <div className="mt-2.5 flex flex-wrap justify-center gap-1.5 text-[11px] font-mono text-slate-700 dark:text-slate-300">
                  <span>asset_id</span>
                  <span aria-hidden="true">·</span>
                  <span>owner_id</span>
                  <span aria-hidden="true">·</span>
                  <span>control_id</span>
                  <span aria-hidden="true">·</span>
                  <span>applied_at</span>
                  <span aria-hidden="true">·</span>
                  <span>observed_at</span>
                  <span aria-hidden="true">·</span>
                  <span>evidence_ref</span>
                  <span aria-hidden="true">·</span>
                  <span>root_cause_id</span>
                </div>
                <div className="mt-3 hidden lg:flex items-center justify-center text-blue-600 dark:text-blue-400">
                  <svg width="120" height="20" viewBox="0 0 120 20" fill="none" aria-hidden="true">
                    <line x1="4" y1="10" x2="108" y2="10" stroke="currentColor" strokeWidth="1.5" strokeDasharray="3 3" />
                    <path d="M104 5L114 10L104 15" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                </div>
              </div>

              {/* Right: Converged Outcome */}
              <div className="lg:col-span-4 border border-emerald-200 dark:border-emerald-900/60 bg-white dark:bg-slate-900 rounded-md p-4 flex flex-col justify-between">
                <div>
                  <div className="text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                    With OCCCA Convergence: One Root-Cause Loop
                  </div>
                  <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                    Signals collapse by root cause, route to the accountable team, and emit audit evidence automatically.
                  </p>
                </div>
                <div className="mt-4 space-y-2 text-xs">
                  <div className="flex items-center justify-between px-3 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <span className="font-medium text-slate-800 dark:text-slate-200">1 Root-Cause Alert</span>
                    <span className="font-mono text-slate-500">team-payments-core</span>
                  </div>
                  <div className="flex items-center justify-between px-3 py-1.5 rounded bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <span className="font-medium text-slate-800 dark:text-slate-200">1 Human-Reviewed Fix Diff</span>
                    <span className="font-mono text-emerald-700 dark:text-emerald-400">Verified</span>
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Visual 1B: Interactive 5-Layer Whitepaper Stack */}
          <div className="p-6 space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Interactive 5-Layer Architecture Blueprint
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Select any layer below to see what it reads, which capability role decides, and which GitHub project implements it.
                </p>
              </div>
              <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                WHITEPAPER.md · Section 4
              </span>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
              <div className="lg:col-span-5 space-y-2">
                {WHITEPAPER_LAYERS.map((layer) => {
                  const isSelected = layer.id === activeLayer.id;
                  return (
                    <button
                      key={layer.id}
                      type="button"
                      onClick={() => setSelectedLayerId(layer.id)}
                      className={`w-full text-left px-4 py-3 rounded-md border transition-colors flex items-center justify-between gap-3 ${
                        isSelected
                          ? 'border-blue-600 bg-blue-50/70 dark:bg-blue-950/40 dark:border-blue-500'
                          : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700 bg-slate-50/40 dark:bg-slate-950/30'
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-2 text-xs">
                          <span className="font-mono font-semibold text-blue-700 dark:text-blue-400">
                            Layer {layer.index}
                          </span>
                          <span aria-hidden="true" className="text-slate-400">·</span>
                          <span className="font-mono text-slate-500 dark:text-slate-400 truncate">
                            {layer.backingRepo}
                          </span>
                        </div>
                        <div className="mt-0.5 text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                          {layer.title}
                        </div>
                      </div>
                      <ArrowRight
                        className={`w-4 h-4 shrink-0 ${
                          isSelected ? 'text-blue-600 dark:text-blue-400' : 'text-slate-400'
                        }`}
                      />
                    </button>
                  );
                })}
              </div>

              <div className="lg:col-span-7 border border-slate-200 dark:border-slate-800 rounded-md p-5 bg-slate-50/50 dark:bg-slate-950/40 flex flex-col justify-between space-y-5">
                <div className="space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-200 dark:border-slate-800">
                    <div>
                      <div className="text-xs font-mono text-blue-700 dark:text-blue-400">
                        Layer {activeLayer.index} · Implemented by {activeLayer.backingRepo}
                      </div>
                      <h4 className="mt-0.5 text-base font-semibold text-slate-900 dark:text-slate-100">
                        {activeLayer.title}
                      </h4>
                    </div>
                  </div>

                  <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
                    {activeLayer.plainSummary}
                  </p>

                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-1">
                    <div className="p-3 rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
                      <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-500 dark:text-slate-400">
                        <Database className="w-3.5 h-3.5" />
                        <span>Consumes</span>
                      </div>
                      <p className="mt-1.5 text-xs text-slate-800 dark:text-slate-200 leading-relaxed">
                        {activeLayer.inputs}
                      </p>
                    </div>

                    <div className="p-3 rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
                      <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-500 dark:text-slate-400">
                        <ShieldCheck className="w-3.5 h-3.5" />
                        <span>Deciding Authority</span>
                      </div>
                      <p className="mt-1.5 text-xs font-mono text-blue-700 dark:text-blue-400 leading-relaxed">
                        {activeLayer.authorityRole}
                      </p>
                    </div>

                    <div className="p-3 rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
                      <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-500 dark:text-slate-400">
                        <Cpu className="w-3.5 h-3.5" />
                        <span>Produces</span>
                      </div>
                      <p className="mt-1.5 text-xs text-slate-800 dark:text-slate-200 leading-relaxed">
                        {activeLayer.outputs}
                      </p>
                    </div>
                  </div>
                </div>

                <div className="flex items-center justify-between pt-3 border-t border-slate-200 dark:border-slate-800">
                  <span className="text-xs text-slate-500 dark:text-slate-400">
                    Every stage has one clear authority—no duplicate blocking gates.
                  </span>
                  <button
                    type="button"
                    onClick={() => onNavigate(activeLayer.targetTab)}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 rounded-md hover:opacity-90 transition-opacity whitespace-nowrap shrink-0"
                  >
                    <span>{activeLayer.actionLabel}</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </div>
          </div>
        </section>
      )}

      {/* SECTION 2: HOW THIS PLATFORM WORKS */}
      {sectionView === 'workflow' && (
        <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-6 space-y-6">
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
            <div className="max-w-3xl space-y-1.5">
              <p className="text-xs font-mono font-semibold text-blue-700 dark:text-blue-400">
                How the Platform Works
              </p>
              <h2 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100 text-balance">
                Four simple steps from any GitHub repository to audit-ready proof
              </h2>
              <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
                Whether you are checking an AI coding assistant PR, auditing a public GitHub repository, or investigating a zero-day advisory, follow the four-step loop below.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <span className="text-xs text-slate-500 dark:text-slate-400">Quick scan:</span>
              {[
                { label: 'juice-shop/juice-shop', url: 'https://github.com/juice-shop/juice-shop' },
                { label: 'arvindiyu/manthan', url: 'https://github.com/arvindiyu/manthan' },
              ].map((repo) => (
                <button
                  key={repo.url}
                  type="button"
                  onClick={() => onQuickScanRepo(repo.url)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono border border-slate-300 dark:border-slate-700 rounded-md text-slate-800 dark:text-slate-200 hover:border-blue-600 dark:hover:border-blue-400 transition-colors whitespace-nowrap"
                >
                  <GitBranch className="w-3 h-3 text-blue-600 dark:text-blue-400" />
                  <span>{repo.label}</span>
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
            {workflowSteps.map((item, idx) => {
              const Icon = item.icon;
              return (
                <div
                  key={item.step}
                  className="border border-slate-200 dark:border-slate-800 rounded-md p-4 bg-slate-50/50 dark:bg-slate-950/30 flex flex-col justify-between"
                >
                  <div className="space-y-3">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="w-7 h-7 rounded-md bg-blue-50 dark:bg-blue-950/60 border border-blue-200 dark:border-blue-900 flex items-center justify-center text-blue-700 dark:text-blue-400">
                          <Icon className="w-3.5 h-3.5" />
                        </span>
                        <span className="font-mono text-xs font-semibold text-slate-500 dark:text-slate-400">
                          Step {item.step}
                        </span>
                      </div>
                      {item.done ? (
                        <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-700 dark:text-emerald-400">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          Done
                        </span>
                      ) : (
                        idx < 3 && (
                          <ArrowRight className="hidden xl:block w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
                        )
                      )}
                    </div>

                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {item.title}
                    </h3>

                    <dl className="space-y-2 text-xs">
                      <div>
                        <dt className="text-slate-500 dark:text-slate-400 font-medium">Input</dt>
                        <dd className="text-slate-800 dark:text-slate-200">{item.input}</dd>
                      </div>
                      <div>
                        <dt className="text-slate-500 dark:text-slate-400 font-medium">Convergence Engine</dt>
                        <dd className="text-slate-700 dark:text-slate-300">{item.engine}</dd>
                      </div>
                      <div>
                        <dt className="text-slate-500 dark:text-slate-400 font-medium">Result</dt>
                        <dd className="font-medium text-blue-700 dark:text-blue-400">{item.output}</dd>
                      </div>
                    </dl>
                  </div>

                  <button
                    type="button"
                    onClick={() => onNavigate(item.tab)}
                    className="mt-4 pt-3 border-t border-slate-200 dark:border-slate-800 w-full flex items-center justify-between text-xs font-medium text-slate-900 dark:text-slate-100 hover:text-blue-600 dark:hover:text-blue-400 transition-colors"
                  >
                    <span>{item.cta}</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
}
