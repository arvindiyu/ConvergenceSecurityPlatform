import { useState } from 'react';
import { ArrowRight, ExternalLink, Globe, Plus, Search } from 'lucide-react';
import type { AssetNode, RootCauseAlert, ThreatIntelBrief } from '../types/security';
import { ProvenanceText, ReachabilityText, SeverityLabel } from './SeverityText';
import type { WorkspaceTab } from './WorkflowBanner';

interface ThreatIntelViewProps {
  briefs: ThreatIntelBrief[];
  assets: AssetNode[];
  onAddBrief: (brief: ThreatIntelBrief) => void;
  onPromoteToAlert: (alert: RootCauseAlert) => void;
  onNavigate: (tab: WorkspaceTab) => void;
}

const SAMPLE_QUERIES = [
  'CVE-2024-28176 jose JWE decompression DoS',
  'MITRE ATLAS AML.T0051 Prompt Injection in AI coding agents',
  'CVE-2024-3094 XZ Utils supply chain backdoor',
  'MCP server tool poisoning and rug-pull attack patterns',
];

export function ThreatIntelView({
  briefs,
  assets,
  onAddBrief,
  onPromoteToAlert,
  onNavigate,
}: ThreatIntelViewProps) {
  const [query, setQuery] = useState('');
  const [selectedBriefId, setSelectedBriefId] = useState<string>(briefs[0]?.id || '');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [promotedIds, setPromotedIds] = useState<Record<string, boolean>>({});

  const activeBrief = briefs.find((b) => b.id === selectedBriefId) || briefs[0] || null;

  const runCorrelation = async (targetQuery?: string) => {
    const q = (targetQuery ?? query).trim();
    if (!q) return;
    if (targetQuery) setQuery(targetQuery);

    setLoading(true);
    setError('');
    try {
      const res = await fetch('/api/threat-intel', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: q, assets }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Threat intelligence correlation failed.');
      }

      const newBrief: ThreatIntelBrief = {
        id: `LIVE-TI-${Date.now().toString().slice(-4)}`,
        provenance: 'live',
        query: q,
        title: data.title,
        threatCategory: data.threatCategory,
        severity: data.severity,
        cveIds: data.cveIds || [],
        mitreAttackIds: data.mitreAttackIds || [],
        mitreAtlasIds: data.mitreAtlasIds || [],
        summary: data.summary,
        impactedAssets: data.impactedAssets || [],
        mappedControls: data.mappedControls || [],
        mappedRules: data.mappedRules || [],
        recommendedScanners: data.recommendedScanners || [],
        containmentSteps: data.containmentSteps || [],
        sources: data.sources || [],
        observedAt: new Date().toISOString(),
      };
      onAddBrief(newBrief);
      setSelectedBriefId(newBrief.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to correlate threat intelligence.');
    } finally {
      setLoading(false);
    }
  };

  const handlePromote = (brief: ThreatIntelBrief) => {
    const primaryAsset = brief.impactedAssets[0]?.assetId || assets[0]?.id || 'asset-checkout-api';
    const matchedAsset = assets.find((a) => a.id === primaryAsset) || assets[0];
    const now = new Date();
    const fixBy = new Date(now.getTime() + 48 * 3600 * 1000).toISOString();
    const containBy = new Date(now.getTime() + 12 * 3600 * 1000).toISOString();

    const alert: RootCauseAlert = {
      rootCauseId: `LIVE-RCA-TI-${brief.id.slice(-3)}`,
      provenance: 'live',
      title: brief.title,
      rootCause: brief.summary,
      severity: brief.severity,
      ownerId: matchedAsset?.ownerHuman || 'team-appsec',
      assetId: matchedAsset?.id || primaryAsset,
      rawSignalRefs: [],
      evidenceChain: [
        `Live Threat Intel Brief ${brief.id}`,
        ...(brief.cveIds.length ? [`CVEs: ${brief.cveIds.join(', ')}`] : []),
        ...(brief.mitreAtlasIds.length ? [`MITRE ATLAS: ${brief.mitreAtlasIds.join(', ')}`] : []),
        ...(brief.mitreAttackIds.length ? [`MITRE ATT&CK: ${brief.mitreAttackIds.join(', ')}`] : []),
        `OCCCA Controls: ${brief.mappedControls.map((c) => c.controlId).join(', ')}`,
      ],
      controlIds: brief.mappedControls.map((c) => c.controlId),
      containBy,
      fixBy,
      state: 'ready-for-owner',
      recommendedAction: brief.containmentSteps[0] || 'Run recommended Manthan scanners and verify control coverage.',
    };
    onPromoteToAlert(alert);
    setPromotedIds((prev) => ({ ...prev, [brief.id]: true }));
  };

  return (
    <div className="space-y-6">
      {/* Grounded Threat Intel Query Bar */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-6 space-y-4">
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Step 2: Correlate Live Threat Intelligence
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Grounds any CVE, MITRE ATT&amp;CK, or MITRE ATLAS advisory via live Search Grounding and maps it to your OCCCA Asset Nodes, SecureAICodeLibrary rules, and Manthan scanners.
          </p>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            runCorrelation();
          }}
          className="flex flex-col sm:flex-row gap-3"
        >
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Enter CVE ID, MITRE ATT&CK / ATLAS technique, or AI threat scenario..."
              className="w-full pl-9 pr-3 py-2 text-xs bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 rounded-md text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>
          <button
            type="submit"
            disabled={loading || query.trim().length < 3}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            <Globe className="w-3.5 h-3.5" />
            {loading ? 'Correlating Threat Intel...' : 'Correlate Advisory'}
          </button>
        </form>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="text-slate-500 dark:text-slate-400">Run live lookup on:</span>
          {SAMPLE_QUERIES.map((sample) => (
            <button
              key={sample}
              type="button"
              disabled={loading}
              onClick={() => runCorrelation(sample)}
              className="px-2.5 py-1 text-xs border border-slate-200 dark:border-slate-800 rounded-md text-slate-700 dark:text-slate-300 hover:border-blue-500 transition-colors"
            >
              {sample}
            </button>
          ))}
        </div>

        {error && (
          <div className="p-3 rounded-md border border-red-200 dark:border-red-900 bg-red-50 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-400">
            {error}
          </div>
        )}
      </section>

      {/* Brief List + Detailed Correlation */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <aside className="lg:col-span-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg divide-y divide-slate-200 dark:divide-slate-800 overflow-hidden">
          <div className="px-5 py-3.5 bg-slate-50/70 dark:bg-slate-950/50">
            <h3 className="text-xs font-semibold text-slate-700 dark:text-slate-300">
              Correlated Intelligence Briefs ({briefs.length})
            </h3>
          </div>
          {briefs.length === 0 ? (
            <div className="p-6 text-xs text-slate-500 dark:text-slate-400">
              No Threat Intel briefs yet. Search any CVE or MITRE ATLAS topic above to generate your first live brief.
            </div>
          ) : (
            briefs.map((b) => {
              const active = activeBrief?.id === b.id;
              return (
                <button
                  key={b.id}
                  type="button"
                  onClick={() => setSelectedBriefId(b.id)}
                  className={`w-full text-left px-5 py-4 transition-colors ${
                    active ? 'bg-blue-50/70 dark:bg-blue-950/30' : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <ProvenanceText provenance={b.provenance} />
                    <SeverityLabel severity={b.severity} />
                  </div>
                  <p className="mt-1.5 text-sm font-semibold text-slate-900 dark:text-slate-100 leading-snug">
                    {b.title}
                  </p>
                  <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 truncate">
                    {b.id} · {b.threatCategory}
                  </p>
                </button>
              );
            })
          )}
        </aside>

        <section className="lg:col-span-8 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-6 space-y-6">
          {loading ? (
            <div className="space-y-4">
              <div className="h-6 w-2/3 bg-slate-200 dark:bg-slate-800 rounded animate-pulse" />
              <div className="h-16 w-full bg-slate-100 dark:bg-slate-800/70 rounded animate-pulse" />
              <div className="h-32 w-full bg-slate-100 dark:bg-slate-800/70 rounded animate-pulse" />
            </div>
          ) : !activeBrief ? (
            <div className="py-10 text-center space-y-2">
              <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                No Threat Intelligence Brief Selected
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
                Click one of the quick lookup queries above (or enter your own CVE / AI threat query) to correlate live intelligence with your Asset Graph and OCCCA controls.
              </p>
            </div>
          ) : (
            <>
              <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
                <div>
                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                    <ProvenanceText provenance={activeBrief.provenance} />
                    <span aria-hidden="true">·</span>
                    <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                      {activeBrief.id}
                    </span>
                    <span aria-hidden="true">·</span>
                    <SeverityLabel severity={activeBrief.severity} />
                    <span aria-hidden="true">·</span>
                    <span>{activeBrief.threatCategory}</span>
                  </div>
                  <h3 className="mt-2 text-lg font-semibold text-slate-900 dark:text-slate-100">
                    {activeBrief.title}
                  </h3>
                </div>
                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    disabled={promotedIds[activeBrief.id]}
                    onClick={() => handlePromote(activeBrief)}
                    className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 rounded-md disabled:opacity-50 whitespace-nowrap"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    {promotedIds[activeBrief.id] ? 'Promoted to Live Alert' : 'Promote to Root-Cause Alert'}
                  </button>
                  <button
                    type="button"
                    onClick={() => onNavigate('findings')}
                    className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 rounded-md whitespace-nowrap"
                  >
                    Step 3: Triage &amp; Fix
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>

              <p className="text-sm text-slate-700 dark:text-slate-300 leading-relaxed">
                {activeBrief.summary}
              </p>

              {/* Identifiers */}
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 py-3 border-t border-b border-slate-200 dark:border-slate-800 text-xs">
                <div>
                  <span className="text-slate-500 dark:text-slate-400">CVE References</span>
                  <p className="mt-1 font-mono text-slate-900 dark:text-slate-100">
                    {activeBrief.cveIds.length ? activeBrief.cveIds.join(', ') : 'None assigned'}
                  </p>
                </div>
                <div>
                  <span className="text-slate-500 dark:text-slate-400">MITRE ATT&amp;CK</span>
                  <p className="mt-1 font-mono text-slate-900 dark:text-slate-100">
                    {activeBrief.mitreAttackIds.length ? activeBrief.mitreAttackIds.join(', ') : 'N/A'}
                  </p>
                </div>
                <div>
                  <span className="text-slate-500 dark:text-slate-400">MITRE ATLAS</span>
                  <p className="mt-1 font-mono text-slate-900 dark:text-slate-100">
                    {activeBrief.mitreAtlasIds.length ? activeBrief.mitreAtlasIds.join(', ') : 'N/A'}
                  </p>
                </div>
              </div>

              {/* Impacted Asset Graph Nodes */}
              <div>
                <h4 className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">
                  Impacted OCCCA Asset Nodes
                </h4>
                <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-md">
                  {activeBrief.impactedAssets.map((ia, idx) => (
                    <div key={idx} className="p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                      <div>
                        <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                          {ia.assetId}
                        </span>
                        <p className="mt-0.5 text-slate-600 dark:text-slate-400">{ia.reason}</p>
                      </div>
                      <ReachabilityText reachability={ia.reachability} />
                    </div>
                  ))}
                </div>
              </div>

              {/* Mapped OCCCA Controls & SecureAICodeLibrary Rules */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                <div>
                  <h4 className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">
                    Mitigating OCCCA Controls
                  </h4>
                  <div className="space-y-2">
                    {activeBrief.mappedControls.map((mc, idx) => (
                      <div key={idx} className="p-3 border border-slate-200 dark:border-slate-800 rounded-md text-xs">
                        <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                          {mc.controlId} · Authority: {mc.roleId}
                        </div>
                        <p className="mt-1 text-slate-600 dark:text-slate-400">{mc.mitigation}</p>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="space-y-4">
                  <div>
                    <h4 className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">
                      SecureAICodeLibrary Rules
                    </h4>
                    <div className="space-y-1.5">
                      {activeBrief.mappedRules.map((mr, idx) => (
                        <div key={idx} className="px-3 py-2 border border-slate-200 dark:border-slate-800 rounded-md text-xs font-mono flex items-center justify-between">
                          <span className="text-slate-900 dark:text-slate-100">{mr.ruleId}</span>
                          <span className="text-slate-500">{mr.category}</span>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div>
                    <h4 className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">
                      Recommended Manthan Scanners
                    </h4>
                    <div className="space-y-1.5">
                      {activeBrief.recommendedScanners.map((rs, idx) => (
                        <div key={idx} className="px-3 py-2 border border-slate-200 dark:border-slate-800 rounded-md text-xs flex items-center justify-between">
                          <span className="font-medium text-slate-900 dark:text-slate-100">{rs.scanner} ({rs.engineClass})</span>
                          <span className="font-mono text-slate-500 truncate ml-2">{rs.target}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              </div>

              {/* Containment Steps */}
              <div>
                <h4 className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2">
                  Containment &amp; Verification Sequence
                </h4>
                <ol className="space-y-1.5 text-xs text-slate-700 dark:text-slate-300 list-decimal list-inside">
                  {activeBrief.containmentSteps.map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ol>
              </div>

              {/* Grounded Primary Sources */}
              {activeBrief.sources.length > 0 && (
                <div className="pt-4 border-t border-slate-200 dark:border-slate-800">
                  <h4 className="text-xs font-semibold text-slate-500 dark:text-slate-400 mb-2">
                    Verified External Citations
                  </h4>
                  <ul className="space-y-1.5">
                    {activeBrief.sources.map((src, i) => (
                      <li key={i}>
                        <a
                          href={src.url}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1.5 text-xs text-blue-700 dark:text-blue-400 hover:underline"
                        >
                          <ExternalLink className="w-3 h-3 shrink-0" />
                          <span>{src.title || src.url}</span>
                        </a>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </>
          )}
        </section>
      </div>
    </div>
  );
}
