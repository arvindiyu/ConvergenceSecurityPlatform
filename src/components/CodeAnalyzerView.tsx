import { useEffect, useState } from 'react';
import { ArrowRight, CheckCircle2, Code2, GitBranch, Play } from 'lucide-react';
import { ASSET_NODES, CODE_ANALYZER_PRESETS } from '../data/frameworkData';
import type { Finding, FixInstruction, GateRun, LifecycleStage, SeverityLevel } from '../types/security';
import { GateDecisionLabel, ReachabilityText, SeverityLabel } from './SeverityText';
import type { WorkspaceTab } from './WorkflowBanner';

interface AnalyzeApiResponse {
  qualityGate: {
    decision: 'ALLOW' | 'WARN' | 'BLOCK';
    summary: string;
    scannersSimulated: string[];
  };
  findings: Array<{
    filePath?: string;
    type: Finding['type'];
    severity: SeverityLevel;
    score: number;
    title: string;
    description: string;
    cwe: string;
    ruleId: string;
    scanner: string;
    controlId: string;
    reachability: Finding['reachability'];
    lineStart: number;
    lineEnd: number;
    snippet: string;
    confidence: 'high' | 'medium' | 'low';
  }>;
  fixInstruction: {
    title: string;
    impactClass: 'low' | 'high';
    requiresHumanApproval: boolean;
    diffPreview: string;
    rationale: string;
    verificationPlan: string;
    rollbackPlan: string;
  };
  repoMeta?: {
    fullName: string;
    branch: string;
    language: string;
    totalFiles: number;
    inspectedFiles: string[];
  };
}

interface CodeAnalyzerViewProps {
  initialRepoUrl?: string;
  onIngestResults: (newFindings: Finding[], gateRun: GateRun) => void;
  onNavigate: (tab: WorkspaceTab) => void;
}

const PUBLIC_REPO_EXAMPLES = [
  { label: 'juice-shop/juice-shop', url: 'https://github.com/juice-shop/juice-shop' },
  { label: 'arvindiyu/manthan', url: 'https://github.com/arvindiyu/manthan' },
  { label: 'arvindiyu/SecureAICodeLibrary', url: 'https://github.com/arvindiyu/SecureAICodeLibrary' },
  { label: 'arvindiyu/OCCCA', url: 'https://github.com/arvindiyu/open-cybersecurity-control-convergence-architecture' },
];

export function CodeAnalyzerView({ initialRepoUrl, onIngestResults, onNavigate }: CodeAnalyzerViewProps) {
  const [scanMode, setScanMode] = useState<'github' | 'snippet'>('github');
  const [repoUrl, setRepoUrl] = useState(initialRepoUrl || 'https://github.com/juice-shop/juice-shop');

  useEffect(() => {
    if (initialRepoUrl) {
      setScanMode('github');
      setRepoUrl(initialRepoUrl);
    }
  }, [initialRepoUrl]);

  const [selectedPresetId, setSelectedPresetId] = useState<string>(CODE_ANALYZER_PRESETS[0].id);
  const [filename, setFilename] = useState(CODE_ANALYZER_PRESETS[0].filename);
  const [framework, setFramework] = useState(CODE_ANALYZER_PRESETS[0].framework);
  const [assetId, setAssetId] = useState(CODE_ANALYZER_PRESETS[0].assetId);
  const [isAiAssisted, setIsAiAssisted] = useState(CODE_ANALYZER_PRESETS[0].isAiAssisted);
  const [code, setCode] = useState(CODE_ANALYZER_PRESETS[0].code);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<AnalyzeApiResponse | null>(null);
  const [activeResultTab, setActiveResultTab] = useState<'findings' | 'fix' | 'contract'>('findings');
  const [savedCount, setSavedCount] = useState<number>(0);

  const applyPreset = (id: string) => {
    const found = CODE_ANALYZER_PRESETS.find((p) => p.id === id);
    if (!found) return;
    setSelectedPresetId(found.id);
    setFilename(found.filename);
    setFramework(found.framework);
    setAssetId(found.assetId);
    setIsAiAssisted(found.isAiAssisted);
    setCode(found.code);
    setError('');
  };

  const clearToCustom = () => {
    setSelectedPresetId('custom');
    setFilename('src/custom_handler.ts');
    setFramework('TypeScript / Node.js');
    setCode('');
    setResult(null);
    setError('');
  };

  const ingestLiveScan = (parsed: AnalyzeApiResponse, targetRepoName: string, targetBranch: string, defaultPath: string, commitSha: string) => {
    const asset = ASSET_NODES.find((a) => a.id === assetId) || ASSET_NODES[0];
    const now = new Date().toISOString();
    const rcId = `LIVE-RCA-${Date.now().toString().slice(-4)}`;

    const fixObj: FixInstruction = {
      id: `FIX-${Date.now().toString().slice(-4)}`,
      rootCauseId: rcId,
      title: parsed.fixInstruction.title,
      impactClass: parsed.fixInstruction.impactClass,
      requiresHumanApproval: parsed.fixInstruction.requiresHumanApproval,
      targetPath: parsed.findings[0]?.filePath || defaultPath,
      diffPreview: parsed.fixInstruction.diffPreview,
      rationale: parsed.fixInstruction.rationale,
      verificationPlan: parsed.fixInstruction.verificationPlan,
      rollbackPlan: parsed.fixInstruction.rollbackPlan,
      generatedBy: 'Convergence Code Gate / Gemini AI',
    };

    const newFindings: Finding[] = parsed.findings.map((f, idx) => {
      const stage: LifecycleStage =
        f.type === 'ai' || f.type === 'ai-sast'
          ? 'AI Control Plane'
          : f.type === 'iac' || f.type === 'cloud'
            ? 'CI/CD & Provenance'
            : 'Developer Workstation';

      const pathVal = f.filePath || defaultPath;
      return {
        id: `LIVE-FND-${Date.now().toString().slice(-4)}-${idx + 1}`,
        provenance: 'live',
        type: f.type,
        severity: f.severity,
        score: f.score,
        scoringSystem: 'CVSS-v3.1',
        title: f.title,
        description: f.description,
        cwe: f.cwe,
        ruleId: f.ruleId,
        scanner: f.scanner,
        assetId: asset.id,
        ownerId: asset.ownerHuman,
        controlId: f.controlId,
        appliedAt: stage,
        observedAt: now,
        evidenceRef: `sdl://evidence/live/${targetRepoName}/${pathVal}#${idx}`,
        rootCauseId: rcId,
        reachability: f.reachability,
        location: {
          repo: targetRepoName,
          path: pathVal,
          lineStart: f.lineStart || 1,
          lineEnd: f.lineEnd || 1,
        },
        snippet: f.snippet || '(inspect file in repository)',
        status: 'open',
        confidence: f.confidence,
        triageHistory: [],
        fixInstruction: idx === 0 ? fixObj : undefined,
      };
    });

    const blockingCount = newFindings.filter((f) => f.severity === 'critical' || f.severity === 'high').length;
    const warningCount = newFindings.filter((f) => f.severity === 'medium' || f.severity === 'low').length;

    const gateRun: GateRun = {
      id: `LIVE-GATE-${Date.now().toString().slice(-4)}`,
      provenance: 'live',
      commitSha,
      branch: targetBranch,
      repo: targetRepoName,
      author: 'security-engineer@org.internal',
      isAiAssisted,
      decision: parsed.qualityGate.decision,
      blockingCount,
      warningCount,
      scanners: parsed.qualityGate.scannersSimulated,
      observedAt: now,
      summary: parsed.qualityGate.summary,
    };

    onIngestResults(newFindings, gateRun);
    setSavedCount(newFindings.length);
  };

  const handleScanRepo = async () => {
    setLoading(true);
    setError('');
    try {
      const res = await fetch('/api/scan-repo', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ repoUrl, assetId }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Public GitHub repository scan failed.');
      }
      const parsed = data as AnalyzeApiResponse;
      setResult(parsed);
      setActiveResultTab('findings');

      const repoFullName = parsed.repoMeta?.fullName || repoUrl.replace(/^https?:\/\/github\.com\//, '');
      const branch = parsed.repoMeta?.branch || 'main';
      const commitSha = Math.random().toString(16).slice(2, 9);
      ingestLiveScan(parsed, repoFullName, branch, parsed.repoMeta?.inspectedFiles[0] || 'README.md', commitSha);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to scan repository.');
    } finally {
      setLoading(false);
    }
  };

  const handleAnalyzeSnippet = async () => {
    setLoading(true);
    setError('');
    try {
      const commitSha = Math.random().toString(16).slice(2, 9);
      const res = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          code,
          filename,
          framework,
          assetId,
          branch: 'feat/live-scan',
          commitSha,
          isAiAssisted,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Analysis failed.');
      }
      const parsed = data as AnalyzeApiResponse;
      setResult(parsed);
      setActiveResultTab('findings');

      const asset = ASSET_NODES.find((a) => a.id === assetId) || ASSET_NODES[0];
      ingestLiveScan(parsed, `arvindiyu/${asset.name}`, 'feat/live-scan', filename, commitSha);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to complete analysis.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
      {/* Left: Scan Target Input (Public GitHub Repo OR Code Snippet) */}
      <section className="lg:col-span-6 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Step 1: Secure Code &amp; Policy Gate Scan
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Scan any public GitHub repository or paste code/agent manifests. Results record directly into your Live Ledger.
            </p>
          </div>
        </div>

        {/* Mode Switcher */}
        <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-950 rounded-md border border-slate-200 dark:border-slate-800 w-fit">
          <button
            type="button"
            onClick={() => {
              setScanMode('github');
              setError('');
            }}
            className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
              scanMode === 'github'
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            Public GitHub Repository
          </button>
          <button
            type="button"
            onClick={() => {
              setScanMode('snippet');
              setError('');
            }}
            className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
              scanMode === 'snippet'
                ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            Code Snippet / Manifest
          </button>
        </div>

        {scanMode === 'github' ? (
          <div className="space-y-5">
            <div>
              <label htmlFor="github-repo-url" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1.5">
                Public GitHub Repository URL
              </label>
              <input
                id="github-repo-url"
                type="text"
                value={repoUrl}
                onChange={(e) => setRepoUrl(e.target.value)}
                placeholder="https://github.com/owner/repo"
                className="w-full px-3.5 py-2.5 text-xs font-mono border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </div>

            <div>
              <span className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-2">
                Public Repositories for Live Scan
              </span>
              <div className="flex flex-wrap gap-2">
                {PUBLIC_REPO_EXAMPLES.map((item) => (
                  <button
                    key={item.url}
                    type="button"
                    onClick={() => {
                      setRepoUrl(item.url);
                      setError('');
                    }}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono rounded-md border transition-colors whitespace-nowrap ${
                      repoUrl === item.url
                        ? 'border-blue-600 bg-blue-50 dark:bg-blue-950/40 text-blue-700 dark:text-blue-400'
                        : 'border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:border-slate-300 dark:hover:border-slate-700'
                    }`}
                  >
                    <GitBranch className="w-3 h-3 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                ))}
              </div>
            </div>

            <div>
              <label htmlFor="repo-asset" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                Map Findings to OCCCA Asset Node
              </label>
              <select
                id="repo-asset"
                value={assetId}
                onChange={(e) => setAssetId(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 rounded-md"
              >
                {ASSET_NODES.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name} ({a.ownerHuman})
                  </option>
                ))}
              </select>
            </div>

            <div className="p-4 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 text-xs text-slate-600 dark:text-slate-400 space-y-1.5">
              <p className="font-medium text-slate-800 dark:text-slate-200">
                How Public Repository Scanning Works
              </p>
              <p>
                Convergence fetches the repository&apos;s live tree and high-signal files (manifests, workflows, IaC, MCP/agent handlers, API routes) from GitHub, evaluates them against SecureAICodeLibrary rules and Manthan scanner classes, and outputs OCCCA-normalized findings.
              </p>
            </div>

            {error && (
              <div className="p-3 rounded-md border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-400">
                {error}
              </div>
            )}

            <div className="flex items-center justify-between gap-4 pt-1">
              <span className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                POST /api/scan-repo → Manthan ASOC
              </span>
              <button
                type="button"
                disabled={loading || !repoUrl.trim()}
                onClick={handleScanRepo}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                <Play className="w-3.5 h-3.5" />
                {loading ? 'Fetching & Scanning Repo...' : 'Scan GitHub Repository'}
              </button>
            </div>
          </div>
        ) : (
          <div className="space-y-5">
            {/* Presets */}
            <div>
              <div className="flex items-center justify-between mb-2">
                <label className="text-xs font-medium text-slate-600 dark:text-slate-400">
                  Try a Test Artifact or Paste Your Own Code
                </label>
                <button
                  type="button"
                  onClick={clearToCustom}
                  className="text-xs text-blue-700 dark:text-blue-400 hover:underline"
                >
                  Blank Custom Input
                </button>
              </div>
              <div className="flex flex-wrap gap-2">
                {CODE_ANALYZER_PRESETS.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => applyPreset(preset.id)}
                    className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap ${
                      selectedPresetId === preset.id
                        ? 'border-blue-600 bg-blue-50 dark:bg-blue-950/40 text-blue-700 dark:text-blue-400'
                        : 'border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:border-slate-300 dark:hover:border-slate-700'
                    }`}
                  >
                    {preset.label}
                  </button>
                ))}
              </div>
            </div>

            {/* Artifact Metadata */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div>
                <label htmlFor="scan-filename" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  File Path
                </label>
                <input
                  id="scan-filename"
                  type="text"
                  value={filename}
                  onChange={(e) => setFilename(e.target.value)}
                  className="w-full px-3 py-1.5 text-xs font-mono border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 rounded-md"
                />
              </div>
              <div>
                <label htmlFor="scan-framework" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Framework Spec
                </label>
                <input
                  id="scan-framework"
                  type="text"
                  value={framework}
                  onChange={(e) => setFramework(e.target.value)}
                  className="w-full px-3 py-1.5 text-xs border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 rounded-md"
                />
              </div>
              <div>
                <label htmlFor="scan-asset" className="block text-xs font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Target OCCCA Asset
                </label>
                <select
                  id="scan-asset"
                  value={assetId}
                  onChange={(e) => setAssetId(e.target.value)}
                  className="w-full px-3 py-1.5 text-xs font-mono border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 rounded-md"
                >
                  {ASSET_NODES.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {/* Code Editor */}
            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label htmlFor="code-editor" className="text-xs font-medium text-slate-600 dark:text-slate-400">
                  Source Code / Manifest Input
                </label>
                <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={isAiAssisted}
                    onChange={(e) => setIsAiAssisted(e.target.checked)}
                    className="rounded border-slate-300 dark:border-slate-700"
                  />
                  AI-assisted commit provenance
                </label>
              </div>
              <textarea
                id="code-editor"
                rows={12}
                value={code}
                onChange={(e) => setCode(e.target.value)}
                placeholder="Paste code, MCP agent definitions, Dockerfile, or Kubernetes YAML to scan..."
                spellCheck={false}
                className="w-full p-3.5 text-xs font-mono leading-relaxed bg-slate-950 text-slate-100 border border-slate-800 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </div>

            {error && (
              <div className="p-3 rounded-md border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-400">
                {error}
              </div>
            )}

            <div className="flex items-center justify-between gap-4 pt-1">
              <span className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                POST /v1/events/commit contract
              </span>
              <button
                type="button"
                disabled={loading || code.trim().length < 10}
                onClick={handleAnalyzeSnippet}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                <Play className="w-3.5 h-3.5" />
                {loading ? 'Running Convergence Scan...' : 'Run Security Scan'}
              </button>
            </div>
          </div>
        )}
      </section>

      {/* Right: Gate Verdict, Findings, Fix Instruction, What Next */}
      <section className="lg:col-span-6 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        {!result && !loading && (
          <div className="p-6 space-y-5">
            <div className="flex items-start gap-3 pb-4 border-b border-slate-200 dark:border-slate-800">
              <Code2 className="w-5 h-5 text-blue-600 dark:text-blue-400 shrink-0 mt-0.5" />
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  What This Scan Produces
                </h3>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                  Select a public GitHub repository or paste code on the left and click Scan to generate live results in four structured views:
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div className="p-3.5 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/30 space-y-1">
                <div className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                  01. Commit Quality Gate
                </div>
                <p className="text-slate-600 dark:text-slate-400">
                  Deterministic ALLOW, WARN, or BLOCK verdict following Manthan ASOC severity thresholds.
                </p>
              </div>
              <div className="p-3.5 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/30 space-y-1">
                <div className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                  02. Normalized Findings
                </div>
                <p className="text-slate-600 dark:text-slate-400">
                  Line-referenced findings mapped to CWE, SecureAICodeLibrary rules, and OCCCA controls.
                </p>
              </div>
              <div className="p-3.5 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/30 space-y-1">
                <div className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                  03. AI Fix Instruction
                </div>
                <p className="text-slate-600 dark:text-slate-400">
                  Patch diff with verification &amp; rollback plans—enforcing human approval on high-impact changes.
                </p>
              </div>
              <div className="p-3.5 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/30 space-y-1">
                <div className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                  04. Live Ledger Sync
                </div>
                <p className="text-slate-600 dark:text-slate-400">
                  Automatically populates Step 3 Triage and Step 4 Evidence Pack with Live Scan provenance.
                </p>
              </div>
            </div>
          </div>
        )}

        {loading && (
          <div className="p-8 space-y-4">
            <div className="h-6 w-48 bg-slate-200 dark:bg-slate-800 rounded animate-pulse" />
            <div className="h-4 w-full bg-slate-100 dark:bg-slate-800/70 rounded animate-pulse" />
            <div className="h-24 w-full bg-slate-100 dark:bg-slate-800/70 rounded animate-pulse" />
            <div className="h-24 w-full bg-slate-100 dark:bg-slate-800/70 rounded animate-pulse" />
          </div>
        )}

        {result && !loading && (
          <div>
            {/* Quality Gate Header */}
            <div className="p-6 border-b border-slate-200 dark:border-slate-800 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-3">
                  <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
                    Quality Gate Verdict:
                  </span>
                  <GateDecisionLabel decision={result.qualityGate.decision} />
                  <span className="text-xs text-slate-400">·</span>
                  <span className="text-xs font-mono text-slate-600 dark:text-slate-400 tabular-nums">
                    {result.findings.length} live findings
                  </span>
                </div>

                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  Recorded to Live Ledger ({savedCount})
                </span>
              </div>

              {result.repoMeta && (
                <div className="p-3 rounded-md bg-slate-50 dark:bg-slate-950/50 border border-slate-200 dark:border-slate-800 text-xs space-y-1">
                  <div className="font-mono font-medium text-slate-900 dark:text-slate-100">
                    {result.repoMeta.fullName}@{result.repoMeta.branch} · {result.repoMeta.language} · {result.repoMeta.totalFiles} files
                  </div>
                  <div className="font-mono text-slate-500 dark:text-slate-400 truncate">
                    Inspected: {result.repoMeta.inspectedFiles.join(', ')}
                  </div>
                </div>
              )}

              <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                {result.qualityGate.summary}
              </p>
              <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                Engines: {result.qualityGate.scannersSimulated.join(' · ')}
              </div>

              {/* Guided "What Next?" Handoff */}
              <div className="pt-3 mt-2 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  What next? Enrich with live Threat Intel or triage &amp; apply the AI Fix.
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => onNavigate('threat-intel')}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 rounded-md whitespace-nowrap"
                  >
                    Step 2: Threat Intel
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={() => onNavigate('findings')}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 rounded-md whitespace-nowrap"
                  >
                    Step 3: Triage &amp; Fix
                  </button>
                </div>
              </div>
            </div>

            {/* Sub-tabs */}
            <div className="flex items-center gap-1 px-6 pt-3 border-b border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/30">
              {(
                [
                  { id: 'findings', label: `Normalized Findings (${result.findings.length})` },
                  { id: 'fix', label: 'Fix Instruction' },
                  { id: 'contract', label: 'Manthan / OCCCA JSON' },
                ] as const
              ).map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setActiveResultTab(t.id)}
                  className={`px-3 py-2 text-xs font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                    activeResultTab === t.id
                      ? 'border-blue-600 text-blue-700 dark:text-blue-400'
                      : 'border-transparent text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>

            <div className="p-6">
              {activeResultTab === 'findings' && (
                <div className="space-y-4">
                  {result.findings.length === 0 ? (
                    <p className="text-xs text-slate-600 dark:text-slate-400">
                      No policy or scanner violations detected in the inspected artifacts.
                    </p>
                  ) : (
                    result.findings.map((f, idx) => (
                      <div
                        key={idx}
                        className="border border-slate-200 dark:border-slate-800 rounded-md p-4 space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <div className="flex flex-wrap items-center gap-2">
                            <SeverityLabel severity={f.severity} />
                            <span className="text-slate-400">·</span>
                            <span className="font-mono text-slate-700 dark:text-slate-300">
                              {f.scanner}
                            </span>
                            <span className="text-slate-400">·</span>
                            <span className="font-mono text-slate-600 dark:text-slate-400">
                              {f.cwe}
                            </span>
                          </div>
                          <span className="font-mono text-slate-500 tabular-nums">
                            {f.filePath ? `${f.filePath}:` : ''}L{f.lineStart}–L{f.lineEnd}
                          </span>
                        </div>
                        <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                          {f.title}
                        </h4>
                        <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                          {f.description}
                        </p>
                        <div className="flex flex-wrap items-center gap-3 pt-1 text-xs font-mono text-slate-500 dark:text-slate-400">
                          <span>Rule: {f.ruleId}</span>
                          <span>/</span>
                          <span>Control: {f.controlId}</span>
                          <span>/</span>
                          <ReachabilityText reachability={f.reachability} />
                        </div>
                      </div>
                    ))
                  )}
                </div>
              )}

              {activeResultTab === 'fix' && (
                <div className="space-y-4 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {result.fixInstruction.title}
                    </span>
                    <span className="text-slate-400">·</span>
                    <span className="font-mono text-slate-600 dark:text-slate-400">
                      Impact: {result.fixInstruction.impactClass.toUpperCase()}
                    </span>
                    {result.fixInstruction.requiresHumanApproval && (
                      <>
                        <span className="text-slate-400">·</span>
                        <span className="text-amber-700 dark:text-amber-400 font-medium">
                          Human approval enforced (agentic-human-approval)
                        </span>
                      </>
                    )}
                  </div>
                  <p className="text-slate-700 dark:text-slate-300 leading-relaxed">
                    {result.fixInstruction.rationale}
                  </p>
                  <pre className="p-4 rounded-md bg-slate-950 text-emerald-300 font-mono overflow-x-auto border border-slate-800">
                    <code>{result.fixInstruction.diffPreview}</code>
                  </pre>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2">
                    <div>
                      <span className="font-semibold text-slate-700 dark:text-slate-300">
                        Verification Plan
                      </span>
                      <p className="mt-1 text-slate-600 dark:text-slate-400">
                        {result.fixInstruction.verificationPlan}
                      </p>
                    </div>
                    <div>
                      <span className="font-semibold text-slate-700 dark:text-slate-300">
                        Rollback Plan
                      </span>
                      <p className="mt-1 text-slate-600 dark:text-slate-400">
                        {result.fixInstruction.rollbackPlan}
                      </p>
                    </div>
                  </div>
                </div>
              )}

              {activeResultTab === 'contract' && (
                <pre className="p-4 rounded-md bg-slate-950 text-slate-200 text-xs font-mono overflow-x-auto max-h-96 border border-slate-800">
                  <code>{JSON.stringify(result, null, 2)}</code>
                </pre>
              )}
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
