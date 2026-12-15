export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type FindingType =
  | 'sast'
  | 'ai-sast'
  | 'sca'
  | 'iac'
  | 'secret'
  | 'container'
  | 'cloud'
  | 'api'
  | 'ai'
  | 'identity';

export type ReachabilityState =
  | 'validated-exploitable'
  | 'reachable'
  | 'not-observed-reachable'
  | 'unknown';

export type FindingStatus =
  | 'open'
  | 'in-triage'
  | 'verified'
  | 'not-exploitable'
  | 'accepted'
  | 'fixed'
  | 'expired';

export type TriageVerdict = 'verified' | 'not-exploitable' | 'accepted' | 'deferred';

export type DataProvenance = 'live' | 'example';

export type LifecycleStage =
  | 'Developer Workstation'
  | 'Source Control'
  | 'CI/CD & Provenance'
  | 'Cloud & Runtime'
  | 'AI Control Plane'
  | 'Security Operations';

export interface TriageDecision {
  id: string;
  findingId: string;
  decision: TriageVerdict;
  justification: string;
  decidedBy: string;
  decidedRole: string;
  decidedAt: string;
  expiresAt?: string;
}

export interface FixInstruction {
  id: string;
  rootCauseId: string;
  findingId?: string;
  title: string;
  impactClass: 'low' | 'high';
  requiresHumanApproval: boolean;
  targetPath: string;
  diffPreview: string;
  rationale: string;
  verificationPlan: string;
  rollbackPlan: string;
  generatedBy: string;
}

export interface Finding {
  id: string;
  provenance: DataProvenance;
  type: FindingType;
  severity: SeverityLevel;
  score: number;
  scoringSystem: 'CVSS-v3.1' | 'ASOC-Composite';
  title: string;
  description: string;
  cwe: string;
  cve?: string;
  ruleId: string;
  scanner: string;
  assetId: string;
  ownerId: string;
  controlId: string;
  appliedAt: LifecycleStage;
  observedAt: string;
  evidenceRef: string;
  rootCauseId: string;
  reachability: ReachabilityState;
  location: {
    repo: string;
    path: string;
    lineStart: number;
    lineEnd: number;
  };
  snippet: string;
  status: FindingStatus;
  confidence: 'high' | 'medium' | 'low';
  triageHistory: TriageDecision[];
  fixInstruction?: FixInstruction;
}

export interface RootCauseAlert {
  rootCauseId: string;
  provenance: DataProvenance;
  title: string;
  rootCause: string;
  severity: SeverityLevel;
  ownerId: string;
  assetId: string;
  rawSignalRefs: string[];
  evidenceChain: string[];
  controlIds: string[];
  containBy: string;
  fixBy: string;
  state: 'ready-for-owner' | 'needs-decision' | 'in-progress' | 'monitor' | 'closed';
  recommendedAction: string;
}

export interface GateRun {
  id: string;
  provenance: DataProvenance;
  commitSha: string;
  branch: string;
  repo: string;
  author: string;
  isAiAssisted: boolean;
  decision: 'ALLOW' | 'WARN' | 'BLOCK';
  blockingCount: number;
  warningCount: number;
  scanners: string[];
  observedAt: string;
  summary: string;
}

export interface AssetNode {
  id: string;
  name: string;
  type: 'repo' | 'service' | 'workload' | 'agent' | 'tool-server' | 'api' | 'cloud-resource';
  ownerHuman: string;
  ownerNhi?: string;
  businessRisk: 'critical' | 'regulated' | 'standard' | 'low';
  framework: string;
  relations: string[];
  freshness: string;
}

export interface SecureRule {
  id: string;
  name: string;
  category: 'ai-governance' | 'coding-standards' | 'policies' | 'precommit';
  severity: SeverityLevel;
  summary: string;
  principle: string;
  asvsControls: string[];
  isoControls: string[];
  nistAiRmf: string[];
  cwe: string[];
  mitreAtlas: string[];
  enforcement: {
    mode: 'blocking' | 'advisory';
    preCommit: boolean;
    mergeGate: boolean;
    ci: boolean;
  };
  badExample: string;
  goodExample: string;
}

export interface OcccaControl {
  id: string;
  family: string;
  title: string;
  fn: 'Preventive' | 'Detective' | 'Responsive';
  trigger: string;
  consumes: string;
  produces: string;
  authorityRole: string;
  tier: 'Required' | 'Emerging' | 'Experimental';
  workflowId: string;
  stage: LifecycleStage;
}

export interface CapabilityRole {
  id: string;
  name: string;
  stage: LifecycleStage;
  responsibility: string;
  operatingOwner: string;
  consumes: string;
  produces: string;
}

export interface WorkedWorkflow {
  id: string;
  title: string;
  domain: string;
  controls: string[];
  summary: string;
  sequence: string[];
}

export interface ThreatIntelBrief {
  id: string;
  provenance: DataProvenance;
  query: string;
  title: string;
  threatCategory: string;
  severity: SeverityLevel;
  cveIds: string[];
  mitreAttackIds: string[];
  mitreAtlasIds: string[];
  summary: string;
  impactedAssets: Array<{
    assetId: string;
    reason: string;
    reachability: ReachabilityState;
  }>;
  mappedControls: Array<{
    controlId: string;
    roleId: string;
    mitigation: string;
  }>;
  mappedRules: Array<{
    ruleId: string;
    category: string;
  }>;
  recommendedScanners: Array<{
    scanner: string;
    engineClass: string;
    target: string;
  }>;
  containmentSteps: string[];
  sources: Array<{
    title: string;
    url: string;
  }>;
  observedAt: string;
}

export interface EvidencePack {
  id: string;
  scopeProvenance: 'live-only' | 'includes-examples';
  releaseTag: string;
  generatedAt: string;
  controlsCovered: string[];
  attestations: string[];
  openBySeverity: Record<SeverityLevel, number>;
  activeExceptions: number;
  frameworkMappings: string[];
  executiveNarrative: string;
  custodyHash: string;
}
