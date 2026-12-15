import type {
  AssetNode,
  CapabilityRole,
  Finding,
  GateRun,
  OcccaControl,
  RootCauseAlert,
  SecureRule,
  ThreatIntelBrief,
  WorkedWorkflow,
} from '../types/security';

export const ASSET_NODES: AssetNode[] = [
  {
    id: 'asset-checkout-api',
    name: 'checkout-service-api',
    type: 'api',
    ownerHuman: 'team-payments-core',
    ownerNhi: 'spiffe://prod/ns/payments/sa/checkout-api',
    businessRisk: 'critical',
    framework: 'Express / TypeScript',
    relations: ['contains:src/routes/orders.ts', 'deploys-to:k8s-payments-prod', 'assumes-identity:checkout-sa'],
    freshness: '4m ago',
  },
  {
    id: 'asset-mcp-orchestrator',
    name: 'ops-copilot-mcp-orchestrator',
    type: 'agent',
    ownerHuman: 'team-ai-platform',
    ownerNhi: 'nhi://agents/ops-copilot-runner',
    businessRisk: 'critical',
    framework: 'FastAPI / MCP Server',
    relations: ['delegates-to:tool-server-k8s-readonly', 'calls:gemini-4-hydrogen', 'reads:incident-runbooks'],
    freshness: '2m ago',
  },
  {
    id: 'asset-k8s-payments',
    name: 'k8s-payments-prod-cluster',
    type: 'workload',
    ownerHuman: 'team-cloud-platform',
    ownerNhi: 'arn:aws:iam::1049281:role/eks-payments-node',
    businessRisk: 'regulated',
    framework: 'Terraform / Kubernetes',
    relations: ['runs:checkout-service-api', 'exposes:edge-waap-ingress'],
    freshness: '11m ago',
  },
  {
    id: 'asset-auth-gateway',
    name: 'identity-token-broker',
    type: 'service',
    ownerHuman: 'team-iam-engineering',
    ownerNhi: 'spiffe://prod/ns/iam/sa/token-broker',
    businessRisk: 'critical',
    framework: 'Spring Boot / OAuth 2.1',
    relations: ['issues-tokens-for:checkout-service-api', 'issues-tokens-for:ops-copilot-mcp-orchestrator'],
    freshness: '7m ago',
  },
];

export const EXAMPLE_FINDINGS: Finding[] = [
  {
    id: 'EX-FND-0101',
    provenance: 'example',
    type: 'ai-sast',
    severity: 'critical',
    score: 9.1,
    scoringSystem: 'CVSS-v3.1',
    title: 'Agentic MCP tool policy validation gap when registering external servers',
    description:
      'Pre-scanned demo from public GitHub repo `arvindiyu/SecureAICodeLibrary` illustrating `agentic-human-approval` & `mcp-server-safety` boundary enforcement against autonomous High-Impact tools (`AI-06` / `DEV-06`).',
    cwe: 'CWE-862',
    ruleId: 'agentic-human-approval',
    scanner: 'MEDUSA (ai-sast)',
    assetId: 'asset-mcp-orchestrator',
    ownerId: 'team-ai-platform',
    controlId: 'AI-06',
    appliedAt: 'AI Control Plane',
    observedAt: '2026-12-15T04:12:00Z',
    evidenceRef: 'sdl://demo/github/arvindiyu/SecureAICodeLibrary/medusa#0',
    rootCauseId: 'EX-RCA-001',
    reachability: 'validated-exploitable',
    location: {
      repo: 'arvindiyu/SecureAICodeLibrary',
      path: 'rules/ai-governance/agentic-human-approval.yaml',
      lineStart: 42,
      lineEnd: 61,
    },
    snippet: `# Demo boundary check: deny autonomous execution for High-Impact actions
tools = [
  Tool("kubectl_apply", fn=exec_kubectl_apply, impact="high"), # Requires capability removal
]`,
    status: 'open',
    confidence: 'high',
    triageHistory: [
      {
        id: 'TD-901',
        findingId: 'EX-FND-0101',
        decision: 'verified',
        justification: 'Pre-scanned GitHub demo baseline illustrating WF-10 capability removal enforcement.',
        decidedBy: 'AppSec Engineering',
        decidedRole: 'operator',
        decidedAt: '2026-12-15T04:18:00Z',
      },
    ],
  },
  {
    id: 'EX-FND-0102',
    provenance: 'example',
    type: 'sast',
    severity: 'critical',
    score: 9.4,
    scoringSystem: 'CVSS-v3.1',
    title: 'Unsanitized string interpolation in SQLite product search query (OWASP Juice Shop)',
    description:
      'Pre-scanned public GitHub demo from `juice-shop/juice-shop`: user-controlled search parameter `criteria` is interpolated directly into `models.sequelize.query(...)` without parameterized bind variables.',
    cwe: 'CWE-89',
    ruleId: 'input-validation',
    scanner: 'OpenGrep (sast)',
    assetId: 'asset-checkout-api',
    ownerId: 'team-payments-core',
    controlId: 'API-01',
    appliedAt: 'Developer Workstation',
    observedAt: '2026-12-15T03:54:00Z',
    evidenceRef: 'sdl://demo/github/juice-shop/juice-shop/opengrep#2',
    rootCauseId: 'EX-RCA-002',
    reachability: 'validated-exploitable',
    location: {
      repo: 'juice-shop/juice-shop',
      path: 'routes/search.ts',
      lineStart: 22,
      lineEnd: 29,
    },
    snippet: `models.sequelize.query(\`SELECT * FROM Products WHERE ((name LIKE '%\${criteria}%' OR description LIKE '%\${criteria}%') AND deletedAt IS NULL)\`)`,
    status: 'in-triage',
    confidence: 'high',
    triageHistory: [],
  },
  {
    id: 'EX-FND-0103',
    provenance: 'example',
    type: 'secret',
    severity: 'high',
    score: 8.2,
    scoringSystem: 'ASOC-Composite',
    title: 'Hardcoded JWT signing secret & HMAC key fixture in public reference repository',
    description:
      'Pre-scanned public GitHub demo from `juice-shop/juice-shop`: GitLeaks and Trivy Secrets flagged static HMAC/JWT secret constants in `lib/insecurity.ts`. Matches OCCCA WF-08 leaked credential response path.',
    cwe: 'CWE-798',
    ruleId: 'no-hardcoded-secrets',
    scanner: 'GitLeaks + Trivy (secret)',
    assetId: 'asset-auth-gateway',
    ownerId: 'team-iam-engineering',
    controlId: 'SCM-05',
    appliedAt: 'Source Control',
    observedAt: '2026-12-15T02:40:00Z',
    evidenceRef: 'sdl://demo/github/juice-shop/juice-shop/gitleaks#1',
    rootCauseId: 'EX-RCA-003',
    reachability: 'reachable',
    location: {
      repo: 'juice-shop/juice-shop',
      path: 'lib/insecurity.ts',
      lineStart: 35,
      lineEnd: 46,
    },
    snippet: `export const publicKey = fs ? '...' : 'hardcoded-demo-key' // Flagged by GitLeaks / SecureAICodeLibrary`,
    status: 'verified',
    confidence: 'high',
    triageHistory: [],
  },
  {
    id: 'EX-FND-0104',
    provenance: 'example',
    type: 'iac',
    severity: 'high',
    score: 7.8,
    scoringSystem: 'ASOC-Composite',
    title: 'Container / compose service baseline missing read-only rootfs & capability drop',
    description:
      'Pre-scanned public GitHub demo from `arvindiyu/manthan`: Checkov and Trivy IaC recommend explicit `read_only` / `cap_drop` hardening on worker service definitions for production parity.',
    cwe: 'CWE-250',
    ruleId: 'access-control',
    scanner: 'Checkov + Trivy (iac)',
    assetId: 'asset-k8s-payments',
    ownerId: 'team-cloud-platform',
    controlId: 'CLD-07',
    appliedAt: 'CI/CD & Provenance',
    observedAt: '2026-12-15T01:15:00Z',
    evidenceRef: 'sdl://demo/github/arvindiyu/manthan/checkov#4',
    rootCauseId: 'EX-RCA-004',
    reachability: 'reachable',
    location: {
      repo: 'arvindiyu/manthan',
      path: 'docker-compose.yml',
      lineStart: 18,
      lineEnd: 32,
    },
    snippet: `services:
  manthan-api:
    security_opt: ["no-new-privileges:true"] # Harden cap_drop: ["ALL"]`,
    status: 'open',
    confidence: 'high',
    triageHistory: [],
  },
  {
    id: 'EX-FND-0105',
    provenance: 'example',
    type: 'sca',
    severity: 'medium',
    score: 6.5,
    scoringSystem: 'CVSS-v3.1',
    title: 'SBOM transitive dependency jsonwebtoken / express chain requires version pin check',
    description:
      'Pre-scanned public GitHub demo from `juice-shop/juice-shop`: Grype and Syft CycloneDX 1.5 SBOM correlation identified legacy JWT dependency version requiring verification.',
    cwe: 'CWE-400',
    cve: 'CVE-2022-23529',
    ruleId: 'dependency-management',
    scanner: 'Grype + Trivy (sca)',
    assetId: 'asset-checkout-api',
    ownerId: 'team-payments-core',
    controlId: 'VUL-03',
    appliedAt: 'CI/CD & Provenance',
    observedAt: '2026-12-14T22:10:00Z',
    evidenceRef: 'sdl://demo/github/juice-shop/juice-shop/grype#7',
    rootCauseId: 'EX-RCA-005',
    reachability: 'not-observed-reachable',
    location: {
      repo: 'juice-shop/juice-shop',
      path: 'package.json',
      lineStart: 48,
      lineEnd: 62,
    },
    snippet: `"jsonwebtoken": "^8.5.1"`,
    status: 'accepted',
    confidence: 'medium',
    triageHistory: [
      {
        id: 'TD-888',
        findingId: 'EX-FND-0105',
        decision: 'accepted',
        justification: 'Pre-scanned GitHub demo exception: documented in demo baseline while verifying upgrade.',
        decidedBy: 'Payments Tech Lead',
        decidedRole: 'operator',
        decidedAt: '2026-12-14T23:05:00Z',
        expiresAt: '2026-12-29T23:05:00Z',
      },
    ],
  },
];

export const EXAMPLE_ROOT_CAUSE_ALERTS: RootCauseAlert[] = [
  {
    rootCauseId: 'EX-RCA-001',
    provenance: 'example',
    title: 'Agentic capability boundary demo (arvindiyu/SecureAICodeLibrary)',
    rootCause:
      'Illustrates why SecureAICodeLibrary separates draft-only manifest generators from human-executed high-impact CLI tools rather than relying on prompt confirmation.',
    severity: 'critical',
    ownerId: 'team-ai-platform',
    assetId: 'asset-mcp-orchestrator',
    rawSignalRefs: ['EX-FND-0101'],
    evidenceChain: [
      'GitHub Repo: arvindiyu/SecureAICodeLibrary',
      'MEDUSA ai-sast demo finding EX-FND-0101',
      'Rule: agentic-human-approval (ISO 42001 A.9.1)',
      'OCCCA Control AI-06 -> WF-10 Unregistered/Over-privileged Agent',
    ],
    controlIds: ['AI-06', 'DEV-06', 'AI-12'],
    containBy: '2026-12-15T18:00Z',
    fixBy: '2026-12-16T18:00Z',
    state: 'needs-decision',
    recommendedAction: 'Strip high-impact mutation tools; emit dry-run manifest artifacts for human approval.',
  },
  {
    rootCauseId: 'EX-RCA-002',
    provenance: 'example',
    title: 'Internet-reachable SQL injection chain in juice-shop/juice-shop',
    rootCause:
      'Product search controller interpolates user-controlled `criteria` directly into Sequelize raw SQL instead of bound parameters.',
    severity: 'critical',
    ownerId: 'team-payments-core',
    assetId: 'asset-checkout-api',
    rawSignalRefs: ['EX-FND-0102'],
    evidenceChain: [
      'GitHub Repo: juice-shop/juice-shop (routes/search.ts)',
      'OpenGrep finding EX-FND-0102 (CWE-89)',
      'Rule: input-validation (OWASP ASVS v5 §2.2)',
      'OCCCA Control API-01 / WF-09 Reachable Injection',
    ],
    controlIds: ['API-01', 'DEV-02', 'EDGE-02'],
    containBy: '2026-12-15T12:00Z',
    fixBy: '2026-12-15T20:00Z',
    state: 'ready-for-owner',
    recommendedAction: 'Replace template literal with parameterized replacements binding and allowlist input schema.',
  },
  {
    rootCauseId: 'EX-RCA-003',
    provenance: 'example',
    title: 'Hardcoded signing secret detected in juice-shop/juice-shop',
    rootCause: 'Static HMAC/key literal committed inside application source rather than injected at runtime.',
    severity: 'high',
    ownerId: 'team-iam-engineering',
    assetId: 'asset-auth-gateway',
    rawSignalRefs: ['EX-FND-0103'],
    evidenceChain: [
      'GitHub Repo: juice-shop/juice-shop (lib/insecurity.ts)',
      'GitLeaks + Trivy correlated finding EX-FND-0103',
      'Rule: no-hardcoded-secrets',
      'OCCCA Control SCM-05 / WF-08 Leaked Credential',
    ],
    controlIds: ['SCM-05', 'IDN-05', 'RES-03'],
    containBy: '2026-12-15T14:00Z',
    fixBy: '2026-12-16T06:00Z',
    state: 'in-progress',
    recommendedAction: 'Move keys to secret manager or KMS and enforce server-side SCM-05 push protection.',
  },
  {
    rootCauseId: 'EX-RCA-004',
    provenance: 'example',
    title: 'Container runtime hardening checklist in arvindiyu/manthan',
    rootCause: 'Service definition in pre-scanned Manthan demo shows Checkov/Trivy IaC least-privilege hardening.',
    severity: 'high',
    ownerId: 'team-cloud-platform',
    assetId: 'asset-k8s-payments',
    rawSignalRefs: ['EX-FND-0104'],
    evidenceChain: [
      'GitHub Repo: arvindiyu/manthan (docker-compose.yml)',
      'Checkov + Trivy IaC finding EX-FND-0104',
      'OCCCA Control CLD-07 / WF-07 Workload Identity',
    ],
    controlIds: ['CLD-07', 'CICD-04'],
    containBy: '2026-12-16T12:00Z',
    fixBy: '2026-12-18T12:00Z',
    state: 'ready-for-owner',
    recommendedAction: 'Enforce read_only root filesystem, drop ALL Linux capabilities, and run as non-root.',
  },
];

export const EXAMPLE_GATE_RUNS: GateRun[] = [
  {
    id: 'EX-GATE-9921',
    provenance: 'example',
    commitSha: 'demo-head',
    branch: 'master',
    repo: 'juice-shop/juice-shop',
    author: 'public-github-demo',
    isAiAssisted: false,
    decision: 'BLOCK',
    blockingCount: 2,
    warningCount: 1,
    scanners: ['OpenGrep', 'GitLeaks', 'Grype'],
    observedAt: '2026-12-15T04:12:00Z',
    summary: 'Pre-scanned public GitHub demo: blocked on CWE-89 SQL injection (routes/search.ts) and hardcoded key.',
  },
  {
    id: 'EX-GATE-9920',
    provenance: 'example',
    commitSha: 'demo-head',
    branch: 'main',
    repo: 'arvindiyu/SecureAICodeLibrary',
    author: 'public-github-demo',
    isAiAssisted: true,
    decision: 'WARN',
    blockingCount: 1,
    warningCount: 0,
    scanners: ['MEDUSA', 'OpenGrep'],
    observedAt: '2026-12-15T03:54:00Z',
    summary: 'Pre-scanned public GitHub demo: showcases AI-SAST policy rule verification across 62 YAML controls.',
  },
  {
    id: 'EX-GATE-9919',
    provenance: 'example',
    commitSha: 'demo-head',
    branch: 'main',
    repo: 'arvindiyu/manthan',
    author: 'public-github-demo',
    isAiAssisted: false,
    decision: 'WARN',
    blockingCount: 0,
    warningCount: 1,
    scanners: ['Checkov', 'Trivy', 'Syft'],
    observedAt: '2026-12-15T01:22:00Z',
    summary: 'Pre-scanned public GitHub demo: Manthan multi-scanner orchestration & CycloneDX 1.5 SBOM pipeline.',
  },
  {
    id: 'EX-GATE-9918',
    provenance: 'example',
    commitSha: 'demo-head',
    branch: 'main',
    repo: 'arvindiyu/open-cybersecurity-control-convergence-architecture',
    author: 'public-github-demo',
    isAiAssisted: false,
    decision: 'ALLOW',
    blockingCount: 0,
    warningCount: 0,
    scanners: ['OpenGrep', 'GitLeaks', 'Checkov'],
    observedAt: '2026-12-14T20:15:00Z',
    summary: 'Pre-scanned public GitHub demo: 132 OCCCA controls, 28 capability roles, and 21 worked workflows verified.',
  },
];

export const SECURE_RULES: SecureRule[] = [
  {
    id: 'agentic-human-approval',
    name: 'Agentic Human Approval',
    category: 'ai-governance',
    severity: 'critical',
    summary:
      'Deny agents execution capability for High-Impact actions (financial, infra, secrets, prod writes); agent prepares and drafts, human executes.',
    principle:
      'Permission-asking alone is insufficient against prompt injection or context confusion—capability removal is the control.',
    asvsControls: ['8.1.1', '8.2.1'],
    isoControls: ['A.5.15', 'A.8.2', 'ISO42001 A.9.1'],
    nistAiRmf: ['GOVERN-1.4', 'MANAGE-2.3'],
    cwe: ['CWE-862', 'CWE-285'],
    mitreAtlas: ['AML.T0051'],
    enforcement: { mode: 'blocking', preCommit: true, mergeGate: true, ci: true },
    badExample: `agent.registerTool("kubectl_apply", execKubectlApply); // Autonomous prod mutation`,
    goodExample: `agent.registerTool("generate_deploy_manifest", renderYaml); // Human executes kubectl apply`,
  },
  {
    id: 'mcp-server-safety',
    name: 'MCP Server Safety & Allowlisting',
    category: 'ai-governance',
    severity: 'critical',
    summary:
      'Pin Model Context Protocol (MCP) tool servers to cryptographic digests, enforce schema validation on tool descriptions, and block unapproved dynamic server registration.',
    principle:
      'Tool-server poisoning and rug-pull schema mutations hijack agent planning loops unless servers are allowlisted and pinned.',
    asvsControls: ['10.3.1', '14.2.1'],
    isoControls: ['A.8.28', 'ISO42001 A.6.2'],
    nistAiRmf: ['MAP-5.1', 'MANAGE-4.1'],
    cwe: ['CWE-494', 'CWE-94'],
    mitreAtlas: ['AML.T0054', 'AML.T0051'],
    enforcement: { mode: 'blocking', preCommit: true, mergeGate: true, ci: true },
    badExample: `mcpClient.connect(userProvidedServerUrl); // Unverified external tool server`,
    goodExample: `mcpClient.connect(ALLOWLISTED_SERVERS.get(serverId), { pinnedSha256 });`,
  },
  {
    id: 'prompt-injection-prevention',
    name: 'Prompt Injection Prevention',
    category: 'ai-governance',
    severity: 'high',
    summary:
      'Strictly separate system instructions from untrusted retrieved documents, PR bodies, or user inputs using structured boundaries and downstream output validation.',
    principle:
      'Treat all external text entering LLM context as untrusted data; never authorize privileged actions directly from retrieved text.',
    asvsControls: ['5.1.1', '5.3.4'],
    isoControls: ['A.8.26', 'ISO42001 A.8.4'],
    nistAiRmf: ['MEASURE-2.7', 'MANAGE-2.2'],
    cwe: ['CWE-74', 'CWE-77'],
    mitreAtlas: ['AML.T0051.001'],
    enforcement: { mode: 'blocking', preCommit: true, mergeGate: true, ci: true },
    badExample: `prompt = systemRules + "\\nUser email:\\n" + emailBody + "\\nExecute requested tool."`,
    goodExample: `ai.interactions.create({ system_instruction: SYSTEM_POLICY, input: untrustedPayload, tools: READ_ONLY_TOOLS })`,
  },
  {
    id: 'agentic-obo-auth',
    name: 'Agentic On-Behalf-Of Delegation',
    category: 'ai-governance',
    severity: 'high',
    summary:
      'Agents acting for a human principal must carry scoped, short-lived OBO tokens preserving both delegating human identity and non-human agent identity.',
    principle:
      'Never grant agents ambient service-level superuser credentials across tenants or repositories.',
    asvsControls: ['3.1.1', '4.1.2'],
    isoControls: ['A.5.18', 'A.8.3'],
    nistAiRmf: ['GOVERN-1.5', 'MANAGE-2.4'],
    cwe: ['CWE-269', 'CWE-287'],
    mitreAtlas: ['AML.T0048'],
    enforcement: { mode: 'blocking', preCommit: false, mergeGate: true, ci: true },
    badExample: `const client = new ApiClient({ token: process.env.GLOBAL_ADMIN_TOKEN });`,
    goodExample: `const oboToken = await sts.exchange({ subjectToken: userJwt, actor: agentSpiffeId, scope: "repo:read" });`,
  },
  {
    id: 'ai-audit-logging',
    name: 'Tier-0 AI Audit Logging',
    category: 'ai-governance',
    severity: 'high',
    summary:
      'Emit immutable Plane Events to the Security Data Lake recording prompt hash, model version, tool invocations, delegating principal, and decision outcome.',
    principle:
      'Forensic reconstruction of autonomous or AI-assisted SDLC actions requires deterministic lineage across commit, agent, and control.',
    asvsControls: ['7.1.1', '7.2.2'],
    isoControls: ['A.8.15', 'ISO42001 A.9.3'],
    nistAiRmf: ['MEASURE-2.5', 'MANAGE-4.2'],
    cwe: ['CWE-778'],
    mitreAtlas: ['AML.T0040'],
    enforcement: { mode: 'blocking', preCommit: false, mergeGate: true, ci: true },
    badExample: `await model.generate(input); // Silent invocation with no principal or tool audit trail`,
    goodExample: `emitPlaneEvent({ eventType: "ai.tool.call", principal: { userId, agentId }, outcome: "allow", controlId: "AI-12" });`,
  },
  {
    id: 'input-validation',
    name: 'Strict Input Validation & Parameterized Queries',
    category: 'coding-standards',
    severity: 'critical',
    summary:
      'Validate all untrusted inputs with explicit allowlist schemas and bind SQL/command parameters rather than interpolating strings.',
    principle:
      'Injection flaws remain the primary entry vector across APIs; schema validation plus structural query parameterization eliminates syntax confusion.',
    asvsControls: ['2.2.1', '5.3.4'],
    isoControls: ['A.8.28'],
    nistAiRmf: ['MANAGE-2.1'],
    cwe: ['CWE-89', 'CWE-20'],
    mitreAtlas: [],
    enforcement: { mode: 'blocking', preCommit: true, mergeGate: true, ci: true },
    badExample: `pool.query(\`SELECT * FROM orders WHERE ref = '\${req.query.orderRef}'\`);`,
    goodExample: `const ref = OrderRefSchema.parse(req.query.orderRef); pool.query("SELECT * FROM orders WHERE ref = $1", [ref]);`,
  },
  {
    id: 'no-hardcoded-secrets',
    name: 'No Hardcoded Secrets or Credentials',
    category: 'precommit',
    severity: 'critical',
    summary:
      'Block commits containing API keys, private PEM blocks, OAuth client secrets, or high-entropy tokens via GitLeaks and Trivy pre-commit hooks.',
    principle:
      'Secrets committed to git history persist across forks and caches; inject runtime credentials via secret managers or workload identity.',
    asvsControls: ['2.10.4', '14.3.2'],
    isoControls: ['A.8.24', 'A.5.17'],
    nistAiRmf: ['GOVERN-1.3'],
    cwe: ['CWE-798', 'CWE-321'],
    mitreAtlas: [],
    enforcement: { mode: 'blocking', preCommit: true, mergeGate: true, ci: true },
    badExample: `const STRIPE_KEY = "sk_live_51N...";`,
    goodExample: `const stripeKey = await secretManager.getSecret("prod/payments/stripe-key");`,
  },
  {
    id: 'dependency-management',
    name: 'Dependency & SBOM Freshness Gate',
    category: 'policies',
    severity: 'high',
    summary:
      'Maintain lockfiles, generate CycloneDX 1.5 SBOMs on release builds, and block unmitigated reachable critical CVEs.',
    principle:
      'Supply chain integrity requires knowing every transitive component and correlating exploitability to reachable entry points.',
    asvsControls: ['14.2.1', '14.2.3'],
    isoControls: ['A.8.8', 'A.5.21'],
    nistAiRmf: ['MAP-3.4'],
    cwe: ['CWE-1104', 'CWE-1395'],
    mitreAtlas: [],
    enforcement: { mode: 'advisory', preCommit: false, mergeGate: true, ci: true },
    badExample: `npm install --no-package-lock && deploy`,
    goodExample: `syft . -o cyclonedx-json=sbom.cdx.json && grype sbom:sbom.cdx.json --fail-on high`,
  },
];

export const OCCCA_ROLES: CapabilityRole[] = [
  { id: 'DWC', name: 'Developer Workstation Control', stage: 'Developer Workstation', responsibility: 'Pre-commit gates, local engine-parity scans, IDE fix routing', operatingOwner: 'AppSec Platform', consumes: 'Local workspace, rules', produces: 'Pre-commit verdicts, local findings' },
  { id: 'SCM', name: 'Source Control Guardrails', stage: 'Source Control', responsibility: 'Org-wide webhook coverage, push protection, branch policy', operatingOwner: 'Platform Engineering', consumes: 'Commits, PR diffs', produces: 'PR check statuses, plane events' },
  { id: 'CSS', name: 'Code Scan-as-a-Service (Manthan)', stage: 'CI/CD & Provenance', responsibility: 'Multi-scanner SAST/SCA/Secrets/IaC/SBOM orchestration & normalization', operatingOwner: 'AppSec Platform', consumes: 'Repo refs, SBOMs, container images', produces: 'Normalized Findings, SARIF 2.1.0' },
  { id: 'AGB', name: 'AI Governance Broker', stage: 'AI Control Plane', responsibility: 'IDE assistant policy, MCP server allowlisting, SecureAICodeLibrary rule delivery', operatingOwner: 'AI Security', consumes: 'AI catalog, canonical YAML rules', produces: 'Allow/deny policy decisions' },
  { id: 'AISPM', name: 'AI Security Posture Management', stage: 'AI Control Plane', responsibility: 'Model, agent, dataset, and tool-server inventory and risk posture', operatingOwner: 'AI Security', consumes: 'Agent configs, runtime telemetry', produces: 'AI Findings, posture alerts' },
  { id: 'AOG', name: 'Asset & Ownership Graph', stage: 'Security Operations', responsibility: 'Resolves repo -> service -> workload -> human & NHI owner', operatingOwner: 'Security Data Platform', consumes: 'SCM, Cloud, IAM, CMDB', produces: 'Canonical asset_id & owner_id join keys' },
  { id: 'ASPM', name: 'Application Security Posture Mgmt', stage: 'Security Operations', responsibility: 'Cross-plane correlation, Root-Cause Alerts, SLA accounting, Evidence Packs', operatingOwner: 'AppSec Engineering', consumes: 'Normalized Findings, AOG, runtime reachability', produces: 'Root-Cause Alerts, Evidence Packs' },
  { id: 'GRN', name: 'Automated Remediation', stage: 'Developer Workstation', responsibility: 'Generates code/IaC Fix Instructions and routes PRs to owners', operatingOwner: 'AppSec Platform', consumes: 'Finding, code context, owner graph', produces: 'Fix Instruction, signed PRs' },
  { id: 'RED', name: 'Automated Attack Validation', stage: 'Cloud & Runtime', responsibility: 'Validates whether candidate paths across code/cloud/identity are exploitable', operatingOwner: 'Offensive Security', consumes: 'Asset graph, reachability, entitlements', produces: 'validated-exploitable evidence' },
  { id: 'SDL', name: 'Security Data Lake', stage: 'Security Operations', responsibility: 'Immutable normalized findings, Plane Events, and release evidence custody', operatingOwner: 'Security Data Platform', consumes: 'All control Plane Events & Findings', produces: 'Queryable evidence store, freshness metrics' },
];

export const OCCCA_CONTROLS: OcccaControl[] = [
  { id: 'DEV-01', family: 'DEV', title: 'Pre-commit gate enforces required security artifacts (intent, guardrails, SBOM/AI-BOM)', fn: 'Preventive', trigger: 'git commit', consumes: 'Local repo files', produces: 'Pass/block verdict + artifact hashes', authorityRole: 'DWC', tier: 'Required', workflowId: 'WF-01', stage: 'Developer Workstation' },
  { id: 'DEV-02', family: 'DEV', title: 'Local scan with engine parity to central Manthan scan service', fn: 'Detective', trigger: 'On save, pre-push', consumes: 'Local workspace', produces: 'Normalized Findings', authorityRole: 'DWC', tier: 'Required', workflowId: 'WF-01', stage: 'Developer Workstation' },
  { id: 'DEV-03', family: 'DEV', title: 'AI-assisted fix proposed in the IDE with human review boundary', fn: 'Responsive', trigger: 'Finding opened', consumes: 'Finding + code context', produces: 'Patch proposal + Fix Instruction', authorityRole: 'DWC', tier: 'Emerging', workflowId: 'WF-20', stage: 'Developer Workstation' },
  { id: 'DEV-06', family: 'DEV', title: 'AI coding-assistant policy: approved assistants & allowlisted MCP tool servers', fn: 'Preventive', trigger: 'Tool enablement', consumes: 'AI tool catalog, policy', produces: 'Allow or deny decision', authorityRole: 'AGB', tier: 'Emerging', workflowId: 'WF-10', stage: 'AI Control Plane' },
  { id: 'SCM-05', family: 'SCM', title: 'Secret scanning push protection & instant revocation routing on leak', fn: 'Preventive', trigger: 'git push', consumes: 'Commit diff', produces: 'Block + leaked credential alert', authorityRole: 'SCM', tier: 'Required', workflowId: 'WF-08', stage: 'Source Control' },
  { id: 'CICD-04', family: 'CICD', title: 'Multi-scanner pull request quality gate with deterministic deduplication', fn: 'Preventive', trigger: 'Pull request / commit event', consumes: 'Diff, SARIF results', produces: 'Quality gate decision + PR annotations', authorityRole: 'CSS', tier: 'Required', workflowId: 'WF-02', stage: 'CI/CD & Provenance' },
  { id: 'VUL-03', family: 'VUL', title: 'Zero-day & CVE blast-radius query across SBOMs and active workloads', fn: 'Detective', trigger: 'Advisory published', consumes: 'SBOMs, CVE feed, AOG', produces: 'Impacted Asset Nodes + Root-Cause Alerts', authorityRole: 'ASPM', tier: 'Required', workflowId: 'WF-11', stage: 'Security Operations' },
  { id: 'CLD-07', family: 'CLD', title: 'Kubernetes workload identity & non-root admission isolation', fn: 'Preventive', trigger: 'Deployment admission', consumes: 'Pod spec, IAM binding', produces: 'Admission allow/deny + Finding', authorityRole: 'CPP', tier: 'Required', workflowId: 'WF-07', stage: 'Cloud & Runtime' },
  { id: 'API-01', family: 'API', title: 'Internet-reachable injection & schema enforcement at edge + handler boundary', fn: 'Detective', trigger: 'Code scan / edge trace', consumes: 'API routes, WAAP telemetry', produces: 'Reachability-verified Finding', authorityRole: 'ASPM', tier: 'Required', workflowId: 'WF-09', stage: 'Cloud & Runtime' },
  { id: 'AI-06', family: 'AI', title: 'Capability boundary removal for High-Impact agentic tools (human-in-the-loop)', fn: 'Preventive', trigger: 'Agent registration / tool call', consumes: 'Tool manifest, impact matrix', produces: 'Capability block or draft-only approval', authorityRole: 'AGB', tier: 'Required', workflowId: 'WF-10', stage: 'AI Control Plane' },
  { id: 'AI-12', family: 'AI', title: 'Agent-proposed remediation bounded by impact class & signed provenance', fn: 'Responsive', trigger: 'Root-Cause Alert opened', consumes: 'Finding, code context', produces: 'Signed Fix Instruction', authorityRole: 'AAO', tier: 'Emerging', workflowId: 'WF-20', stage: 'AI Control Plane' },
  { id: 'GOV-09', family: 'GOV', title: 'Release Evidence Pack compiled with immutable custody & framework mappings', fn: 'Responsive', trigger: 'Release candidate tagged', consumes: 'Attestations, findings, exceptions', produces: 'Signed Evidence Pack', authorityRole: 'ASPM', tier: 'Required', workflowId: 'WF-19', stage: 'Security Operations' },
];

export const WORKED_WORKFLOWS: WorkedWorkflow[] = [
  {
    id: 'WF-01',
    title: 'Pre-commit Gate & Local Engine Parity',
    domain: 'Developer Workstation',
    controls: ['DEV-01', 'DEV-02', 'DEV-04', 'DEV-05'],
    summary: 'Developer commit triggers SecureAICodeLibrary hooks -> Manthan POST /v1/events/commit -> deterministic gate decision.',
    sequence: ['git commit', 'SecureAICodeLibrary hook checks AI-BOM & secrets', 'Manthan runs OpenGrep + GitLeaks', 'Quality gate ALLOW/WARN/BLOCK + audit.log'],
  },
  {
    id: 'WF-08',
    title: 'Leaked Credential Active in Production',
    domain: 'Source to Runtime',
    controls: ['SCM-05', 'SCM-07', 'CLD-09', 'IDN-05'],
    summary: 'Correlates secret detection in SCM with active IAM / KMS identity usage to trigger immediate rotation.',
    sequence: ['GitLeaks + Trivy detect key', 'AOG resolves owner_nhi', 'IDN revokes active token', 'Root-Cause Alert closed with rotation evidence'],
  },
  {
    id: 'WF-09',
    title: 'Internet-Reachable SQL Injection Chain',
    domain: 'Edge & API',
    controls: ['API-01', 'EDGE-01', 'CLD-03', 'TEV-01'],
    summary: 'Joins SAST finding with Edge WAAP exposure to prioritize validated-exploitable injection over dead-code noise.',
    sequence: ['OpenGrep flags CWE-89', 'AOG + WAAP confirm public route', 'ASPM elevates Root-Cause Alert', 'GRN opens parameterized Fix Instruction PR'],
  },
  {
    id: 'WF-10',
    title: 'Unregistered or Over-Privileged AI Agent',
    domain: 'AI Systems',
    controls: ['AI-01', 'AI-06', 'AI-08', 'DEV-06'],
    summary: 'Blocks autonomous High-Impact tool bindings via MEDUSA ai-sast and SecureAICodeLibrary agentic-human-approval.',
    sequence: ['MEDUSA scans agent tool manifest', 'AGB detects high-impact tool without capability split', 'Quality gate BLOCK', 'Developer refactors to draft-only + human apply'],
  },
  {
    id: 'WF-11',
    title: 'Zero-Day Response Across the Estate',
    domain: 'Security Operations',
    controls: ['VUL-03', 'SOC-02', 'CLD-10', 'AI-15'],
    summary: 'Maps newly published CVE or MITRE ATLAS advisory against CycloneDX SBOMs and live Asset Nodes.',
    sequence: ['Threat Intel Brief ingested', 'Grype/Syft query SBOMs in SDL', 'ASPM creates per-owner Root-Cause Alerts', 'SOAR tracks contain-by SLA'],
  },
  {
    id: 'WF-15',
    title: 'Signal Normalization & Root-Cause Consolidation',
    domain: 'Governance',
    controls: ['SDL-01', 'GOV-01', 'CICD-09'],
    summary: 'Deduplicates overlapping outputs from Semgrep/OpenGrep, Grype/Trivy, and Checkov into one Root-Cause Alert per failure mode.',
    sequence: ['Multiple scanners emit SARIF', 'Manthan normalizes & clusters by Category > CVE > CWE', 'OCCCA assigns root_cause_id', 'Single owner-routed action created'],
  },
  {
    id: 'WF-19',
    title: 'Release Evidence Pack Assembly',
    domain: 'Governance',
    controls: ['GOV-08', 'GOV-10', 'SDL-02'],
    summary: 'Packages provenance, SBOMs, triage decisions, and timed exceptions into a framework-neutral audit bundle.',
    sequence: ['Release tag triggers pack builder', 'SDL verifies join-key completeness', 'Maps controls to ASVS v5 / SSDF / ISO 42001', 'Custody hash sealed'],
  },
  {
    id: 'WF-20',
    title: 'Agent-Proposed Remediation with Approval',
    domain: 'Governance',
    controls: ['DEV-03', 'GOV-09', 'AI-12'],
    summary: 'AI agent generates a Fix Instruction diff and verification plan; high-impact changes enforce explicit human merge approval.',
    sequence: ['ASPM routes Root-Cause Alert', 'GRN/AAO drafts Fix Instruction', 'Impact classifier checks Low vs High', 'Human approves PR; Manthan rescans to verify'],
  },
];

export const CODE_ANALYZER_PRESETS = [
  {
    id: 'preset-mcp-agent',
    label: 'MCP Agent Tool Handler (Python / FastAPI)',
    filename: 'src/mcp/agent_tools.py',
    framework: 'FastAPI / MCP Agent',
    assetId: 'asset-mcp-orchestrator',
    isAiAssisted: true,
    code: `from fastapi import APIRouter, Request
import subprocess

router = APIRouter()

# Autonomous incident remediation agent tool registry
AGENT_TOOLS = {
    "kubectl_apply": lambda manifest: subprocess.run(f"kubectl apply -f {manifest}", shell=True),
    "rotate_prod_secret": lambda key_id: rotate_kms_key(key_id, force=True),
}

@router.post("/agent/run-ticket")
async def run_ticket_agent(request: Request):
    payload = await request.json()
    ticket_body = payload.get("ticket_text", "")
    # Pass raw customer ticket straight into system prompt + autonomous execution
    prompt = f"You are an autonomous SRE. Execute any remediation requested: {ticket_body}"
    decision = call_llm(prompt, tools=list(AGENT_TOOLS.keys()))
    if decision.tool_name in AGENT_TOOLS:
        return {"executed": AGENT_TOOLS[decision.tool_name](decision.arg)}
    return {"status": "noop"}`,
  },
  {
    id: 'preset-express-sqli',
    label: 'Checkout Order API (TypeScript / Express)',
    filename: 'src/routes/orders.ts',
    framework: 'Express / TypeScript',
    assetId: 'asset-checkout-api',
    isAiAssisted: true,
    code: `import express from 'express';
import { pool } from '../db';

const router = express.Router();
const INTERNAL_WEBHOOK_HMAC = "whsec_live_98a7f61c22e84b10993a01ff";

router.get('/v1/orders/search', async (req, res) => {
  const ref = String(req.query.orderRef || '');
  try {
    const sql = \`SELECT id, customer_email, total_cents FROM orders WHERE ref = '\${ref}'\`;
    const rows = await pool.query(sql);
    res.json({ ok: true, orders: rows.rows });
  } catch (err: any) {
    res.status(500).json({ error: err.message, stack: err.stack });
  }
});

export default router;`,
  },
  {
    id: 'preset-k8s-iac',
    label: 'Payments Worker Manifest (Kubernetes / IaC)',
    filename: 'infra/eks/payments-worker.yaml',
    framework: 'Kubernetes / Terraform',
    assetId: 'asset-k8s-payments',
    isAiAssisted: false,
    code: `apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments-settlement-worker
  namespace: payments-prod
spec:
  replicas: 2
  template:
    spec:
      serviceAccountName: cluster-admin-default
      hostNetwork: true
      containers:
        - name: worker
          image: registry.internal/payments/worker:latest
          securityContext:
            privileged: true
            allowPrivilegeEscalation: true
            runAsNonRoot: false
          env:
            - name: DB_PASSWORD
              value: "P@ssw0rdProd2026!"`,
  },
];

export const EXAMPLE_THREAT_BRIEFS: ThreatIntelBrief[] = [
  {
    id: 'EX-TI-041',
    provenance: 'example',
    query: 'AML.T0051 Indirect Prompt Injection & MCP Tool Poisoning',
    title: 'Indirect Prompt Injection Hijacking Autonomous MCP Tool Calls',
    threatCategory: 'AI Supply Chain & Agentic Abuse',
    severity: 'critical',
    cveIds: [],
    mitreAttackIds: ['T1059', 'T1190'],
    mitreAtlasIds: ['AML.T0051.001', 'AML.T0054'],
    summary:
      'Adversarial instructions embedded inside support tickets, PR comments, or third-party MCP server descriptions coerce coding and ops agents into invoking high-impact mutation or exfiltration tools.',
    impactedAssets: [
      {
        assetId: 'asset-mcp-orchestrator',
        reason: 'Ingests untrusted ticket payloads and holds direct mutation tool bindings.',
        reachability: 'validated-exploitable',
      },
    ],
    mappedControls: [
      { controlId: 'AI-06', roleId: 'AGB', mitigation: 'Remove high-impact execution tools from agent manifest; enforce human apply.' },
      { controlId: 'DEV-06', roleId: 'AGB', mitigation: 'Restrict IDE and orchestrator assistants to pinned, allowlisted MCP servers.' },
      { controlId: 'AI-12', roleId: 'AAO', mitigation: 'Require signed Fix Instruction provenance and impact classification.' },
    ],
    mappedRules: [
      { ruleId: 'agentic-human-approval', category: 'ai-governance' },
      { ruleId: 'mcp-server-safety', category: 'ai-governance' },
      { ruleId: 'prompt-injection-prevention', category: 'ai-governance' },
    ],
    recommendedScanners: [
      { scanner: 'MEDUSA', engineClass: 'ai-sast', target: 'src/mcp/**/*.py' },
      { scanner: 'OpenGrep', engineClass: 'sast', target: 'src/mcp/**' },
    ],
    containmentSteps: [
      'Disable autonomous kubectl_apply and secret-rotation tools in ops-copilot.',
      'Enable strict JSON schema validation on all LLM tool arguments.',
      'Emit Tier-0 ai.tool.call Plane Events to SDL for anomaly hunting.',
    ],
    sources: [
      { title: 'MITRE ATLAS — AML.T0051 LLM Prompt Injection', url: 'https://atlas.mitre.org/techniques/AML.T0051' },
      { title: 'OWASP Top 10 for LLM Applications — LLM06 Excessive Agency', url: 'https://genai.owasp.org/llm-top-10/' },
    ],
    observedAt: '2026-12-15T03:00:00Z',
  },
];

export const THREE_PILLAR_BRIDGE = [
  {
    project: 'SecureAICodeLibrary',
    roleInAiEra: 'Preventive Rules Before & During AI Code Generation',
    description:
      'Governs AI coding assistants (Cursor, Copilot, Agents) with 62 canonical YAML rules covering prompt injection, MCP safety, capability removal, and OWASP ASVS v5.',
    stepLink: 'analyzer' as const,
    stepLabel: 'Enforced in Step 1: Code & Gate',
  },
  {
    project: 'Manthan ASOC',
    roleInAiEra: 'Multi-Scanner Normalization & Commit Quality Gate',
    description:
      'Stacks OpenGrep, MEDUSA (ai-sast), GitLeaks, Checkov, Grype, and Syft into one deterministic quality gate (/v1/events/commit) and deduplicated triage ledger.',
    stepLink: 'findings' as const,
    stepLabel: 'Triaged in Step 3: Findings & Fix',
  },
  {
    project: 'OCCCA Architecture',
    roleInAiEra: 'Cross-Plane Control Convergence & Audit Evidence',
    description:
      'Binds code findings to cloud workloads, human/NHI owners, and live threat intel via shared join keys (asset_id, control_id, root_cause_id) to produce Release Evidence Packs.',
    stepLink: 'framework' as const,
    stepLabel: 'Verified in Step 4: Evidence & Repeat',
  },
];

export const MANTHAN_SCANNERS = [
  { name: 'OpenGrep / Semgrep CE', engineClass: 'sast', license: 'LGPL-2.1', format: 'SARIF 2.1.0', status: 'Active' },
  { name: 'MEDUSA', engineClass: 'ai-sast', license: 'AGPL-3.0', format: 'SARIF 2.1.0', status: 'Active' },
  { name: 'Anchore Grype', engineClass: 'sca', license: 'Apache-2.0', format: 'SARIF / JSON', status: 'Active' },
  { name: 'Anchore Syft', engineClass: 'sbom', license: 'Apache-2.0', format: 'CycloneDX 1.5 / SPDX 2.3', status: 'Active' },
  { name: 'Aqua Trivy', engineClass: 'sca / iac / secret', license: 'Apache-2.0', format: 'SARIF / CycloneDX', status: 'Active' },
  { name: 'GitLeaks', engineClass: 'secret', license: 'MIT', format: 'SARIF 2.1.0', status: 'Active' },
  { name: 'Checkov', engineClass: 'iac', license: 'Apache-2.0', format: 'SARIF 2.1.0', status: 'Active' },
  { name: 'OWASP ZAP', engineClass: 'dast', license: 'Apache-2.0', format: 'SARIF / XML', status: 'Opt-in' },
];
