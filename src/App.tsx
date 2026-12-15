import { useEffect, useMemo, useRef, useState } from 'react';
import {
  BookOpen,
  ChevronDown,
  Code2,
  Compass,
  ExternalLink,
  Globe,
  Layers,
  ListChecks,
  Menu,
  Moon,
  Shield,
  Sun,
  X,
} from 'lucide-react';
import { CodeAnalyzerView } from './components/CodeAnalyzerView';
import { FindingsTriageView } from './components/FindingsTriageView';
import { FrameworkView } from './components/FrameworkView';
import { OverviewView } from './components/OverviewView';
import { ThreatIntelView } from './components/ThreatIntelView';
import { WhitepaperVisuals } from './components/WhitepaperVisuals';
import { WorkflowBanner, type WorkspaceTab } from './components/WorkflowBanner';
import {
  ASSET_NODES,
  EXAMPLE_FINDINGS,
  EXAMPLE_GATE_RUNS,
  EXAMPLE_ROOT_CAUSE_ALERTS,
  EXAMPLE_THREAT_BRIEFS,
} from './data/frameworkData';
import type {
  Finding,
  FixInstruction,
  GateRun,
  RootCauseAlert,
  ThreatIntelBrief,
  TriageDecision,
  TriageVerdict,
} from './types/security';

const STORAGE_KEY = 'convergence_live_workspace_v2';
const THEME_KEY = 'convergence_theme';

interface LiveWorkspaceState {
  findings: Finding[];
  alerts: RootCauseAlert[];
  gateRuns: GateRun[];
  briefs: ThreatIntelBrief[];
  examplesLoaded: boolean;
  evidenceCompiled: boolean;
}

function loadLiveWorkspace(): LiveWorkspaceState {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as Partial<LiveWorkspaceState>;
      return {
        findings: Array.isArray(parsed.findings) ? parsed.findings : [],
        alerts: Array.isArray(parsed.alerts) ? parsed.alerts : [],
        gateRuns: Array.isArray(parsed.gateRuns) ? parsed.gateRuns : [],
        briefs: Array.isArray(parsed.briefs) ? parsed.briefs : [],
        examplesLoaded: Boolean(parsed.examplesLoaded),
        evidenceCompiled: Boolean(parsed.evidenceCompiled),
      };
    }
  } catch {
    // Fall back to clean live workspace
  }
  return {
    findings: [],
    alerts: [],
    gateRuns: [],
    briefs: [],
    examplesLoaded: false,
    evidenceCompiled: false,
  };
}

interface NavItem {
  id: WorkspaceTab;
  label: string;
  group: 'Platform' | 'Security Loop';
  description: string;
  icon: typeof Layers;
}

const NAV_ITEMS: NavItem[] = [
  {
    id: 'overview',
    label: 'Start Here',
    group: 'Platform',
    description: 'Executive summary, 3-repo overview & live posture',
    icon: Layers,
  },
  {
    id: 'architecture',
    label: 'Framework & Visuals',
    group: 'Platform',
    description: 'What is OCCCA whitepaper & how this platform works',
    icon: Compass,
  },
  {
    id: 'analyzer',
    label: '1. Code & Gate',
    group: 'Security Loop',
    description: 'Scan public GitHub repos or code snippets',
    icon: Code2,
  },
  {
    id: 'threat-intel',
    label: '2. Threat Intel',
    group: 'Security Loop',
    description: 'Correlate CVEs & MITRE ATT&CK / ATLAS threats',
    icon: Globe,
  },
  {
    id: 'findings',
    label: '3. Triage & Fix',
    group: 'Security Loop',
    description: 'Deduplicated findings & human-reviewed AI patches',
    icon: ListChecks,
  },
  {
    id: 'framework',
    label: '4. Prove & Rules',
    group: 'Security Loop',
    description: 'Compile Release Evidence Packs & rule catalog',
    icon: BookOpen,
  },
];

const TAB_TITLES: Record<WorkspaceTab, { title: string; subtitle: string }> = {
  overview: {
    title: 'Convergence Security Platform',
    subtitle: 'Clean overview of your three unified security projects and live workspace posture.',
  },
  architecture: {
    title: 'Framework Guide & Visual Architecture',
    subtitle: 'Understand the OCCCA whitepaper ("From Many Reports to Few Fixes") and how the 4-step loop works.',
  },
  analyzer: {
    title: 'Step 1 · Scan Code or GitHub Repository',
    subtitle: 'Check any public GitHub repo or code snippet against SecureAICodeLibrary policies and Manthan scanners.',
  },
  'threat-intel': {
    title: 'Step 2 · Correlate Live Threat Intelligence',
    subtitle: 'Look up any CVE or MITRE ATT&CK / ATLAS threat and map it directly to your assets and controls.',
  },
  findings: {
    title: 'Step 3 · Triage Findings & Generate AI Fixes',
    subtitle: 'Review deduplicated findings, record owner decisions, and generate human-reviewed remediation patches.',
  },
  framework: {
    title: 'Step 4 · Compile Audit Evidence & Explore Framework',
    subtitle: 'Build custody-hashed release evidence packs and browse the 62 rules, 28 capability roles, and 132 OCCCA controls.',
  },
};

export default function App() {
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [breadcrumbMenuOpen, setBreadcrumbMenuOpen] = useState(false);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [quickScanRepoUrl, setQuickScanRepoUrl] = useState<string | undefined>(undefined);
  const breadcrumbMenuRef = useRef<HTMLDivElement>(null);

  const [darkMode, setDarkMode] = useState<boolean>(() => {
    try {
      return localStorage.getItem(THEME_KEY) === 'dark';
    } catch {
      return false;
    }
  });

  const [liveState, setLiveState] = useState<LiveWorkspaceState>(() => loadLiveWorkspace());
  const [exampleOverrides, setExampleOverrides] = useState<{
    findings: Finding[];
    alerts: RootCauseAlert[];
  }>({
    findings: EXAMPLE_FINDINGS,
    alerts: EXAMPLE_ROOT_CAUSE_ALERTS,
  });

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    try {
      localStorage.setItem(THEME_KEY, darkMode ? 'dark' : 'light');
    } catch {
      // Ignore storage quota errors
    }
  }, [darkMode]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(liveState));
    } catch {
      // Ignore storage quota errors
    }
  }, [liveState]);

  useEffect(() => {
    const handleClickOutside = (event: MouseEvent) => {
      if (breadcrumbMenuRef.current && !breadcrumbMenuRef.current.contains(event.target as Node)) {
        setBreadcrumbMenuOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setBreadcrumbMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, []);

  const combinedFindings = useMemo(
    () => (liveState.examplesLoaded ? [...liveState.findings, ...exampleOverrides.findings] : liveState.findings),
    [liveState.examplesLoaded, liveState.findings, exampleOverrides.findings]
  );

  const combinedAlerts = useMemo(
    () => (liveState.examplesLoaded ? [...liveState.alerts, ...exampleOverrides.alerts] : liveState.alerts),
    [liveState.examplesLoaded, liveState.alerts, exampleOverrides.alerts]
  );

  const combinedGateRuns = useMemo(
    () => (liveState.examplesLoaded ? [...liveState.gateRuns, ...EXAMPLE_GATE_RUNS] : liveState.gateRuns),
    [liveState.examplesLoaded, liveState.gateRuns]
  );

  const combinedBriefs = useMemo(
    () => (liveState.examplesLoaded ? [...liveState.briefs, ...EXAMPLE_THREAT_BRIEFS] : liveState.briefs),
    [liveState.examplesLoaded, liveState.briefs]
  );

  const handleIngestResults = (newFindings: Finding[], gateRun: GateRun) => {
    setLiveState((prev) => {
      const blockingFindings = newFindings.filter((f) => f.severity === 'critical' || f.severity === 'high');
      let nextAlerts = prev.alerts;
      if (blockingFindings.length > 0) {
        const primary = blockingFindings[0];
        const newAlert: RootCauseAlert = {
          rootCauseId: primary.rootCauseId,
          provenance: 'live',
          title: primary.title,
          rootCause: primary.description,
          severity: primary.severity,
          ownerId: primary.ownerId,
          assetId: primary.assetId,
          rawSignalRefs: newFindings.map((f) => f.id),
          evidenceChain: [
            `Live Commit ${gateRun.commitSha} (${gateRun.branch})`,
            `Manthan Gate: ${gateRun.decision} via ${gateRun.scanners.join(', ')}`,
            `Rule: ${primary.ruleId} · OCCCA Control: ${primary.controlId}`,
          ],
          controlIds: Array.from(new Set(newFindings.map((f) => f.controlId))),
          containBy: new Date(Date.now() + 12 * 3600 * 1000).toISOString(),
          fixBy: new Date(Date.now() + 48 * 3600 * 1000).toISOString(),
          state: 'ready-for-owner',
          recommendedAction: primary.fixInstruction?.title || 'Apply Fix Instruction and re-run Manthan gate.',
        };
        nextAlerts = [newAlert, ...prev.alerts];
      }
      return {
        ...prev,
        findings: [...newFindings, ...prev.findings],
        gateRuns: [gateRun, ...prev.gateRuns],
        alerts: nextAlerts,
      };
    });
  };

  const handleRecordTriage = (
    findingId: string,
    decision: TriageVerdict,
    justification: string,
    expiresAt?: string
  ) => {
    const newRecord: TriageDecision = {
      id: `TD-${Date.now().toString().slice(-4)}`,
      findingId,
      decision,
      justification,
      decidedBy: 'AppSec Lead',
      decidedRole: 'operator',
      decidedAt: new Date().toISOString(),
      expiresAt,
    };

    const statusMap: Record<TriageVerdict, Finding['status']> = {
      verified: 'verified',
      'not-exploitable': 'not-exploitable',
      accepted: 'accepted',
      deferred: 'in-triage',
    };

    if (findingId.startsWith('EX-')) {
      setExampleOverrides((prev) => ({
        ...prev,
        findings: prev.findings.map((f) =>
          f.id === findingId
            ? { ...f, status: statusMap[decision], triageHistory: [newRecord, ...f.triageHistory] }
            : f
        ),
      }));
      return;
    }

    setLiveState((prev) => ({
      ...prev,
      findings: prev.findings.map((f) =>
        f.id === findingId
          ? { ...f, status: statusMap[decision], triageHistory: [newRecord, ...f.triageHistory] }
          : f
      ),
    }));
  };

  const handleAttachFixInstruction = (findingId: string, fix: FixInstruction) => {
    if (findingId.startsWith('EX-')) {
      setExampleOverrides((prev) => ({
        ...prev,
        findings: prev.findings.map((f) => (f.id === findingId ? { ...f, fixInstruction: fix } : f)),
      }));
      return;
    }

    setLiveState((prev) => ({
      ...prev,
      findings: prev.findings.map((f) => (f.id === findingId ? { ...f, fixInstruction: fix } : f)),
    }));
  };

  const handleUpdateAlertState = (rootCauseId: string, nextState: RootCauseAlert['state']) => {
    if (rootCauseId.startsWith('EX-')) {
      setExampleOverrides((prev) => ({
        ...prev,
        alerts: prev.alerts.map((a) => (a.rootCauseId === rootCauseId ? { ...a, state: nextState } : a)),
      }));
      return;
    }

    setLiveState((prev) => ({
      ...prev,
      alerts: prev.alerts.map((a) => (a.rootCauseId === rootCauseId ? { ...a, state: nextState } : a)),
    }));
  };

  const handleAddBrief = (brief: ThreatIntelBrief) => {
    setLiveState((prev) => ({
      ...prev,
      briefs: [brief, ...prev.briefs],
    }));
  };

  const handlePromoteToAlert = (alert: RootCauseAlert) => {
    setLiveState((prev) => ({
      ...prev,
      alerts: [alert, ...prev.alerts],
    }));
  };

  const handleToggleExamples = () => {
    setSelectedFindingId(null);
    setLiveState((prev) => ({ ...prev, examplesLoaded: !prev.examplesLoaded }));
  };

  const handleLoadExamples = () => {
    setLiveState((prev) => ({ ...prev, examplesLoaded: true }));
  };

  const handleResetLiveLoop = () => {
    setSelectedFindingId(null);
    setLiveState((prev) => ({
      ...prev,
      findings: [],
      alerts: [],
      gateRuns: [],
      briefs: [],
      evidenceCompiled: false,
    }));
  };

  const navigateToTab = (tab: WorkspaceTab) => {
    setActiveTab(tab);
    setBreadcrumbMenuOpen(false);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const openFindingFromOverview = (findingId: string) => {
    setSelectedFindingId(findingId);
    navigateToTab('findings');
  };

  const handleQuickScanRepo = (repoUrl: string) => {
    setQuickScanRepoUrl(repoUrl);
    navigateToTab('analyzer');
  };

  const liveTriagedOrFixedCount = liveState.findings.filter(
    (f) => f.triageHistory.length > 0 || Boolean(f.fixInstruction) || f.status !== 'open'
  ).length;

  const currentHeader = TAB_TITLES[activeTab];
  const currentNavItem = NAV_ITEMS.find((i) => i.id === activeTab) || NAV_ITEMS[0];
  const platformNav = NAV_ITEMS.filter((i) => i.group === 'Platform');
  const loopNav = NAV_ITEMS.filter((i) => i.group === 'Security Loop');

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Desktop Sidebar (256px) */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:fixed lg:inset-y-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="h-16 px-6 flex items-center gap-2.5 border-b border-slate-200 dark:border-slate-800">
          <Shield className="w-5 h-5 text-blue-600 dark:text-blue-400 shrink-0" />
          <span className="font-display text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap shrink-0">
            Convergence
          </span>
        </div>

        <nav className="flex-1 px-3 py-5 space-y-6 overflow-y-auto" aria-label="Primary workspace navigation">
          <div className="space-y-1">
            <div className="px-3 pb-1 text-xs font-medium text-slate-400 dark:text-slate-500">
              Platform
            </div>
            {platformNav.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => navigateToTab(item.id)}
                  className={`w-full flex items-center gap-3 px-3 py-2 text-sm font-medium rounded-md transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-400'
                      : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </div>

          <div className="space-y-1">
            <div className="px-3 pb-1 text-xs font-medium text-slate-400 dark:text-slate-500">
              4-Step Security Loop
            </div>
            {loopNav.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => navigateToTab(item.id)}
                  className={`w-full flex items-center gap-3 px-3 py-2 text-sm font-medium rounded-md transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-400'
                      : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </div>
        </nav>

        <div className="p-4 border-t border-slate-200 dark:border-slate-800">
          <button
            type="button"
            onClick={() => setDarkMode((prev) => !prev)}
            className="w-full flex items-center justify-between px-3 py-2 text-xs font-medium text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 rounded-md transition-colors"
          >
            <span>{darkMode ? 'Light Theme' : 'Dark Theme'}</span>
            {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
          </button>
        </div>
      </aside>

      {/* Mobile Sidebar Drawer */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-50 bg-slate-950/50 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        >
          <aside
            className="w-64 h-full bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800 flex flex-col justify-between"
            onClick={(e) => e.stopPropagation()}
          >
            <div>
              <div className="h-16 px-5 flex items-center justify-between border-b border-slate-200 dark:border-slate-800">
                <div className="flex items-center gap-2">
                  <Shield className="w-5 h-5 text-blue-600 dark:text-blue-400" />
                  <span className="font-display text-lg font-bold tracking-tight">Convergence</span>
                </div>
                <button
                  type="button"
                  onClick={() => setMobileMenuOpen(false)}
                  aria-label="Close navigation menu"
                  className="p-2 text-slate-500"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <nav className="p-3 space-y-1">
                {NAV_ITEMS.map((item) => {
                  const Icon = item.icon;
                  const active = activeTab === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => {
                        navigateToTab(item.id);
                        setMobileMenuOpen(false);
                      }}
                      className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm font-medium rounded-md ${
                        active
                          ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-400'
                          : 'text-slate-600 dark:text-slate-400'
                      }`}
                    >
                      <Icon className="w-4 h-4 shrink-0" />
                      <span>{item.label}</span>
                    </button>
                  );
                })}
              </nav>
            </div>
            <div className="p-4 border-t border-slate-200 dark:border-slate-800">
              <button
                type="button"
                onClick={() => setDarkMode((prev) => !prev)}
                className="w-full flex items-center justify-between px-3 py-2 text-xs font-medium text-slate-600 dark:text-slate-400"
              >
                <span>{darkMode ? 'Light Theme' : 'Dark Theme'}</span>
                {darkMode ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content Shell */}
      <div className="flex-1 lg:pl-64 flex flex-col min-w-0 min-h-screen">
        {/* Top Bar Contract: Interactive Menu Breadcrumbs on left, 1-2 clean single-line actions on right */}
        <header className="sticky top-0 z-30 h-16 px-4 sm:px-8 border-b border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-slate-900/95 backdrop-blur flex items-center justify-between gap-6">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 -ml-2 text-slate-600 dark:text-slate-400 rounded-md"
            >
              <Menu className="w-5 h-5" />
            </button>

            {/* Interactive Breadcrumb Navigation + Page Switcher */}
            <nav aria-label="Breadcrumb" className="flex items-center gap-1.5 text-xs min-w-0">
              <button
                type="button"
                onClick={() => navigateToTab('overview')}
                className="font-medium text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap shrink-0"
              >
                Convergence
              </button>
              <span className="text-slate-300 dark:text-slate-700" aria-hidden="true">
                /
              </span>
              <span className="hidden sm:inline text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0">
                {currentNavItem.group}
              </span>
              <span className="hidden sm:inline text-slate-300 dark:text-slate-700" aria-hidden="true">
                /
              </span>

              <div className="relative" ref={breadcrumbMenuRef}>
                <button
                  type="button"
                  onClick={() => setBreadcrumbMenuOpen((prev) => !prev)}
                  aria-expanded={breadcrumbMenuOpen}
                  aria-haspopup="menu"
                  className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800/70 text-slate-900 dark:text-slate-100 font-semibold hover:border-blue-500 transition-colors whitespace-nowrap shrink-0"
                >
                  <span>{currentNavItem.label}</span>
                  <ChevronDown className="w-3.5 h-3.5 text-slate-500" />
                </button>

                {breadcrumbMenuOpen && (
                  <div
                    role="menu"
                    className="absolute left-0 mt-2 w-80 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-lg py-2 z-50"
                  >
                    <div className="px-3 py-1 text-[11px] font-medium text-slate-400 dark:text-slate-500">
                      Platform
                    </div>
                    {platformNav.map((item) => {
                      const Icon = item.icon;
                      const active = item.id === activeTab;
                      return (
                        <button
                          key={item.id}
                          type="button"
                          role="menuitem"
                          onClick={() => navigateToTab(item.id)}
                          className={`w-full text-left px-3 py-2 flex items-start gap-2.5 transition-colors ${
                            active
                              ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-400'
                              : 'hover:bg-slate-50 dark:hover:bg-slate-800/60 text-slate-800 dark:text-slate-200'
                          }`}
                        >
                          <Icon className="w-4 h-4 shrink-0 mt-0.5" />
                          <div className="min-w-0">
                            <div className="text-xs font-semibold">{item.label}</div>
                            <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                              {item.description}
                            </div>
                          </div>
                        </button>
                      );
                    })}

                    <div className="my-1.5 border-t border-slate-200 dark:border-slate-800" />

                    <div className="px-3 py-1 text-[11px] font-medium text-slate-400 dark:text-slate-500">
                      4-Step Security Workflow
                    </div>
                    {loopNav.map((item) => {
                      const Icon = item.icon;
                      const active = item.id === activeTab;
                      return (
                        <button
                          key={item.id}
                          type="button"
                          role="menuitem"
                          onClick={() => navigateToTab(item.id)}
                          className={`w-full text-left px-3 py-2 flex items-start gap-2.5 transition-colors ${
                            active
                              ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-400'
                              : 'hover:bg-slate-50 dark:hover:bg-slate-800/60 text-slate-800 dark:text-slate-200'
                          }`}
                        >
                          <Icon className="w-4 h-4 shrink-0 mt-0.5" />
                          <div className="min-w-0">
                            <div className="text-xs font-semibold">{item.label}</div>
                            <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                              {item.description}
                            </div>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            </nav>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => navigateToTab('architecture')}
              className="hidden sm:inline-flex px-3.5 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 rounded-md hover:border-slate-400 dark:hover:border-slate-600 transition-colors whitespace-nowrap shrink-0"
            >
              Whitepaper Visuals
            </button>
            <button
              type="button"
              onClick={() => navigateToTab('analyzer')}
              className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-700 text-white rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              Run Code Scan
            </button>
          </div>
        </header>

        <main className="flex-1 px-4 sm:px-8 py-6 max-w-[1360px] w-full mx-auto space-y-5">
          <div className="space-y-1">
            <h1 className="text-2xl font-semibold tracking-tight text-slate-900 dark:text-slate-100 text-balance">
              {currentHeader.title}
            </h1>
            <p className="text-sm text-slate-600 dark:text-slate-400">
              {currentHeader.subtitle}
            </p>
          </div>

          <WorkflowBanner
            activeTab={activeTab}
            onNavigate={navigateToTab}
            liveScanCount={liveState.gateRuns.length}
            liveIntelCount={liveState.briefs.length}
            liveTriagedOrFixedCount={liveTriagedOrFixedCount}
            liveEvidenceGenerated={liveState.evidenceCompiled}
            examplesLoaded={liveState.examplesLoaded}
            onToggleExamples={handleToggleExamples}
            onResetLiveLoop={handleResetLiveLoop}
          />

          {activeTab === 'overview' && (
            <OverviewView
              findings={combinedFindings}
              alerts={combinedAlerts}
              gateRuns={combinedGateRuns}
              assets={ASSET_NODES}
              examplesLoaded={liveState.examplesLoaded}
              onLoadExamples={handleLoadExamples}
              onToggleExamples={handleToggleExamples}
              onNavigate={navigateToTab}
              onSelectFinding={openFindingFromOverview}
              onUpdateAlertState={handleUpdateAlertState}
            />
          )}

          {activeTab === 'architecture' && (
            <WhitepaperVisuals
              onNavigate={navigateToTab}
              onQuickScanRepo={handleQuickScanRepo}
              liveScanCount={liveState.gateRuns.length}
              liveIntelCount={liveState.briefs.length}
              liveTriagedCount={liveTriagedOrFixedCount}
              liveEvidenceCompiled={liveState.evidenceCompiled}
            />
          )}

          {activeTab === 'analyzer' && (
            <CodeAnalyzerView
              initialRepoUrl={quickScanRepoUrl}
              onIngestResults={handleIngestResults}
              onNavigate={navigateToTab}
            />
          )}

          {activeTab === 'threat-intel' && (
            <ThreatIntelView
              briefs={combinedBriefs}
              assets={ASSET_NODES}
              onAddBrief={handleAddBrief}
              onPromoteToAlert={handlePromoteToAlert}
              onNavigate={navigateToTab}
            />
          )}

          {activeTab === 'findings' && (
            <FindingsTriageView
              findings={combinedFindings}
              selectedFindingId={selectedFindingId}
              examplesLoaded={liveState.examplesLoaded}
              onLoadExamples={handleLoadExamples}
              onNavigate={navigateToTab}
              onSelectFinding={setSelectedFindingId}
              onRecordTriage={handleRecordTriage}
              onAttachFixInstruction={handleAttachFixInstruction}
            />
          )}

          {activeTab === 'framework' && (
            <FrameworkView
              findings={combinedFindings}
              assets={ASSET_NODES}
              onEvidenceCompiled={() => setLiveState((prev) => ({ ...prev, evidenceCompiled: true }))}
              onNavigate={navigateToTab}
            />
          )}
        </main>

        <footer className="mt-auto border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-4 sm:px-8 py-6">
          <div className="max-w-[1360px] w-full mx-auto flex flex-col md:flex-row md:items-center justify-between gap-4 text-xs text-slate-600 dark:text-slate-400">
            <div className="space-y-1">
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                Convergence Control Plane
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <span>Open repositories:</span>
                <a
                  href="https://github.com/arvindiyu/SecureAICodeLibrary"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="hover:text-blue-600 dark:hover:text-blue-400 underline underline-offset-2"
                >
                  SecureAICodeLibrary
                </a>
                <span aria-hidden="true">·</span>
                <a
                  href="https://github.com/arvindiyu/manthan"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="hover:text-blue-600 dark:hover:text-blue-400 underline underline-offset-2"
                >
                  Manthan ASOC
                </a>
                <span aria-hidden="true">·</span>
                <a
                  href="https://github.com/arvindiyu/open-cybersecurity-control-convergence-architecture"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="hover:text-blue-600 dark:hover:text-blue-400 underline underline-offset-2"
                >
                  OCCCA Whitepaper
                </a>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <span>
                Owner &amp; Maintainer:{' '}
                <span className="font-semibold text-slate-900 dark:text-slate-100">
                  Arvind Janardhanan
                </span>
              </span>
              <a
                href="https://github.com/arvindiyu"
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono text-xs font-medium text-slate-900 dark:text-slate-100 hover:border-blue-600 dark:hover:border-blue-400 hover:text-blue-700 dark:hover:text-blue-400 transition-colors whitespace-nowrap shrink-0"
              >
                <svg
                  className="w-3.5 h-3.5 shrink-0"
                  viewBox="0 0 24 24"
                  fill="currentColor"
                  aria-hidden="true"
                >
                  <path
                    fillRule="evenodd"
                    clipRule="evenodd"
                    d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z"
                  />
                </svg>
                <span>@arvindiyu</span>
                <ExternalLink className="w-3 h-3 opacity-70" />
              </a>
            </div>
          </div>
        </footer>
      </div>
    </div>
  );
}
