import type { DataProvenance, FindingStatus, ReachabilityState, SeverityLevel } from '../types/security';

export function ProvenanceText({ provenance }: { provenance: DataProvenance }) {
  if (provenance === 'live') {
    return (
      <span className="font-mono text-xs font-medium text-blue-700 dark:text-blue-400 whitespace-nowrap shrink-0">
        Live Scan
      </span>
    );
  }
  return (
    <span className="font-mono text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0">
      Pre-Scanned Demo
    </span>
  );
}

export function SeverityLabel({ severity }: { severity: SeverityLevel }) {
  const styles: Record<SeverityLevel, string> = {
    critical: 'text-red-700 dark:text-red-400 font-semibold',
    high: 'text-amber-700 dark:text-amber-400 font-semibold',
    medium: 'text-sky-700 dark:text-sky-400 font-medium',
    low: 'text-slate-600 dark:text-slate-400 font-medium',
    info: 'text-slate-500 dark:text-slate-400',
  };

  const markers: Record<SeverityLevel, string> = {
    critical: 'bg-red-600 dark:bg-red-400',
    high: 'bg-amber-600 dark:bg-amber-400',
    medium: 'bg-sky-600 dark:bg-sky-400',
    low: 'bg-slate-400 dark:bg-slate-500',
    info: 'bg-slate-300 dark:bg-slate-600',
  };

  const labels: Record<SeverityLevel, string> = {
    critical: 'Critical',
    high: 'High',
    medium: 'Medium',
    low: 'Low',
    info: 'Info',
  };

  return (
    <span className={`inline-flex items-center gap-1.5 text-xs whitespace-nowrap shrink-0 ${styles[severity]}`}>
      <span className={`w-1.5 h-1.5 rounded-xs ${markers[severity]}`} aria-hidden="true" />
      {labels[severity]}
    </span>
  );
}

export function GateDecisionLabel({ decision }: { decision: 'ALLOW' | 'WARN' | 'BLOCK' }) {
  const styles = {
    BLOCK: 'text-red-700 dark:text-red-400 font-semibold',
    WARN: 'text-amber-700 dark:text-amber-400 font-semibold',
    ALLOW: 'text-emerald-700 dark:text-emerald-400 font-semibold',
  };

  return (
    <span className={`font-mono text-xs tracking-wide whitespace-nowrap shrink-0 ${styles[decision]}`}>
      {decision}
    </span>
  );
}

export function StatusText({ status }: { status: FindingStatus }) {
  const labels: Record<FindingStatus, string> = {
    open: 'Open',
    'in-triage': 'In Triage',
    verified: 'Verified',
    'not-exploitable': 'Not Exploitable',
    accepted: 'Accepted',
    fixed: 'Fixed',
    expired: 'Expired',
  };

  const styles: Record<FindingStatus, string> = {
    open: 'text-red-700 dark:text-red-400',
    'in-triage': 'text-amber-700 dark:text-amber-400',
    verified: 'text-slate-900 dark:text-slate-100 font-medium',
    'not-exploitable': 'text-slate-500 dark:text-slate-400',
    accepted: 'text-sky-700 dark:text-sky-400',
    fixed: 'text-emerald-700 dark:text-emerald-400 font-medium',
    expired: 'text-red-600 dark:text-red-400',
  };

  return <span className={`text-xs whitespace-nowrap shrink-0 ${styles[status]}`}>{labels[status]}</span>;
}

export function ReachabilityText({ reachability }: { reachability: ReachabilityState }) {
  const labels: Record<ReachabilityState, string> = {
    'validated-exploitable': 'Validated Exploitable',
    reachable: 'Reachable',
    'not-observed-reachable': 'Not Observed Reachable',
    unknown: 'Unknown',
  };

  const styles: Record<ReachabilityState, string> = {
    'validated-exploitable': 'text-red-700 dark:text-red-400 font-medium',
    reachable: 'text-amber-700 dark:text-amber-400',
    'not-observed-reachable': 'text-slate-500 dark:text-slate-400',
    unknown: 'text-slate-500 dark:text-slate-400',
  };

  return <span className={`text-xs whitespace-nowrap ${styles[reachability]}`}>{labels[reachability]}</span>;
}
