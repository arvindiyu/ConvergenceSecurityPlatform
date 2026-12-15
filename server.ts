import "dotenv/config";
import express from "express";
import http from "http";
import path from "path";
import { fileURLToPath } from "url";
import { createServer as createViteServer } from "vite";
import { GoogleGenAI } from "@google/genai";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    throw new Error("GEMINI_API_KEY is not configured in the server environment.");
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { "User-Agent": "aistudio-build" } },
  });
}

function handleGeminiError(err: unknown, res: express.Response) {
  const message = err instanceof Error ? err.message : "Unknown Gemini API error";
  console.error("Gemini API error:", message);
  const lower = message.toLowerCase();
  if (lower.includes("api_key") || lower.includes("permission_denied") || lower.includes("403") || lower.includes("400")) {
    return res.status(400).json({
      error: "Gemini API key error. Please check your GEMINI_API_KEY in Settings > Secrets.",
      detail: message,
    });
  }
  if (lower.includes("resource_exhausted") || lower.includes("429")) {
    return res.status(429).json({
      error: "Gemini API quota exceeded. Please try again shortly or check your API tier in Settings > Secrets.",
      detail: message,
    });
  }
  return res.status(502).json({
    error: "Upstream AI analysis request failed.",
    detail: message,
  });
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: "2mb" }));

  // Health endpoint matching Manthan / SecureAICodeLibrary gate contract
  app.get("/api/healthz", (_req, res) => {
    res.json({
      status: "ok",
      service: "convergence-control-plane",
      timestamp: new Date().toISOString(),
    });
  });

  // Unified Secure Code & Policy Gate Analysis (SecureAICodeLibrary + Manthan + OCCCA)
  app.post("/api/analyze", async (req, res) => {
    try {
      const { code, filename, framework, assetId, branch, commitSha, isAiAssisted } = req.body ?? {};
      if (!code || typeof code !== "string" || code.trim().length < 10) {
        return res.status(400).json({ error: "Please provide source code or configuration to analyze." });
      }

      const ai = getGeminiClient();
      const targetFile = typeof filename === "string" && filename.trim() ? filename.trim() : "src/handler.ts";
      const targetFramework = typeof framework === "string" && framework.trim() ? framework.trim() : "Express / Node.js";
      const targetAsset = typeof assetId === "string" && assetId.trim() ? assetId.trim() : "asset-checkout-api";

      const systemInstruction = `You are the Convergence AI Security Engine integrating three open-source security systems:
1. SecureAICodeLibrary: Canonical YAML rules (ai-governance such as agentic-human-approval, agentic-tool-scoping, mcp-server-safety, prompt-injection-prevention, llm-output-sanitization, ai-audit-logging; coding-standards such as input-validation, sql-injection, auth-patterns, access-control, cryptography-standards, cors-security, error-handling; precommit such as no-hardcoded-secrets, sbom-freshness).
2. Manthan ASOC: Multi-scanner normalization across OpenGrep/Semgrep (sast), MEDUSA (ai-sast), GitLeaks (secret), Checkov (iac), and Grype/Trivy (sca).
3. Open Cybersecurity Control Convergence Architecture (OCCCA): Controls (DEV-01..06, SCM-05, CICD-04, AI-01..16, CLD-07, API-01..04) and Data Contracts (Finding, Fix Instruction, Plane Event).

Analyze the user's code rigorously. Only report genuine vulnerabilities, insecure defaults, missing agentic capability boundaries, leaked secrets, or IaC misconfigurations present in the input. Never record "unreachable" as proof of safety; use reachability values: "validated-exploitable", "reachable", "not-observed-reachable", or "unknown".
Return structured JSON matching the schema.`;

      const prompt = `Analyze the following artifact for security vulnerabilities, SecureAICodeLibrary rule violations, Manthan multi-scanner classification, and OCCCA control gates.

Metadata:
- Filename: ${targetFile}
- Framework / Context: ${targetFramework}
- Target Asset ID: ${targetAsset}
- Branch: ${branch || "feat/security-review"}
- Commit SHA: ${commitSha || "9f4c21a"}
- AI-Assisted Commit: ${Boolean(isAiAssisted)}

Code:
\`\`\`
${code.slice(0, 14000)}
\`\`\``;

      const interaction = await ai.interactions.create({
        model: "gemini-4-hydrogen",
        system_instruction: systemInstruction,
        input: prompt,
        store: false,
        response_format: {
          type: "text",
          mime_type: "application/json",
          schema: {
            type: "object",
            properties: {
              qualityGate: {
                type: "object",
                properties: {
                  decision: { type: "string", enum: ["ALLOW", "WARN", "BLOCK"] },
                  summary: { type: "string" },
                  scannersSimulated: { type: "array", items: { type: "string" } },
                },
                required: ["decision", "summary", "scannersSimulated"],
              },
              findings: {
                type: "array",
                items: {
                  type: "object",
                  properties: {
                    type: { type: "string", enum: ["sast", "ai-sast", "sca", "iac", "secret", "api", "ai", "cloud", "identity"] },
                    severity: { type: "string", enum: ["critical", "high", "medium", "low", "info"] },
                    score: { type: "number" },
                    title: { type: "string" },
                    description: { type: "string" },
                    cwe: { type: "string" },
                    ruleId: { type: "string" },
                    scanner: { type: "string" },
                    controlId: { type: "string" },
                    reachability: { type: "string", enum: ["validated-exploitable", "reachable", "not-observed-reachable", "unknown"] },
                    lineStart: { type: "integer" },
                    lineEnd: { type: "integer" },
                    snippet: { type: "string" },
                    confidence: { type: "string", enum: ["high", "medium", "low"] },
                  },
                  required: ["type", "severity", "score", "title", "description", "cwe", "ruleId", "scanner", "controlId", "reachability", "lineStart", "lineEnd", "snippet", "confidence"],
                },
              },
              fixInstruction: {
                type: "object",
                properties: {
                  title: { type: "string" },
                  impactClass: { type: "string", enum: ["low", "high"] },
                  requiresHumanApproval: { type: "boolean" },
                  diffPreview: { type: "string" },
                  rationale: { type: "string" },
                  verificationPlan: { type: "string" },
                  rollbackPlan: { type: "string" },
                },
                required: ["title", "impactClass", "requiresHumanApproval", "diffPreview", "rationale", "verificationPlan", "rollbackPlan"],
              },
            },
            required: ["qualityGate", "findings", "fixInstruction"],
          },
        },
      });

      const raw = interaction.output_text?.trim();
      if (!raw) {
        return res.status(502).json({ error: "Empty response returned from Gemini analysis." });
      }
      const parsed = JSON.parse(raw);
      return res.json(parsed);
    } catch (err) {
      return handleGeminiError(err, res);
    }
  });

  // Scan a Public GitHub Repository (fetching real repo tree & high-signal files)
  app.post("/api/scan-repo", async (req, res) => {
    try {
      const { repoUrl, assetId } = req.body ?? {};
      if (!repoUrl || typeof repoUrl !== "string") {
        return res.status(400).json({ error: "Provide a public GitHub repository URL (e.g., https://github.com/owner/repo)." });
      }

      const cleaned = repoUrl.trim().replace(/\.git$/, "").replace(/\/+$/, "");
      const match = cleaned.match(/^(?:https?:\/\/github\.com\/)?([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/);
      if (!match) {
        return res.status(400).json({ error: "Invalid GitHub repository format. Use https://github.com/owner/repo or owner/repo." });
      }
      const [, owner, repo] = match;

      const ghHeaders: Record<string, string> = {
        Accept: "application/vnd.github+json",
        "User-Agent": "convergence-security-scanner",
      };

      const repoResp = await fetch(`https://api.github.com/repos/${owner}/${repo}`, { headers: ghHeaders });
      if (repoResp.status === 404) {
        return res.status(404).json({ error: `Public repository ${owner}/${repo} was not found on GitHub.` });
      }
      if (!repoResp.ok) {
        return res.status(502).json({ error: `GitHub API returned status ${repoResp.status} while inspecting ${owner}/${repo}.` });
      }
      const repoInfo = (await repoResp.json()) as {
        full_name: string;
        description?: string;
        default_branch?: string;
        language?: string;
      };
      const branch = repoInfo.default_branch || "main";

      const treeResp = await fetch(
        `https://api.github.com/repos/${owner}/${repo}/git/trees/${branch}?recursive=1`,
        { headers: ghHeaders }
      );
      if (!treeResp.ok) {
        return res.status(502).json({ error: `Unable to read repository file tree for ${owner}/${repo}@${branch}.` });
      }
      const treeData = (await treeResp.json()) as {
        tree: Array<{ path: string; type: string; size?: number }>;
      };

      const blobs = (treeData.tree || []).filter(
        (f) =>
          f.type === "blob" &&
          (f.size ?? 0) > 0 &&
          (f.size ?? 0) < 60000 &&
          !f.path.includes("node_modules/") &&
          !f.path.includes("dist/") &&
          !f.path.endsWith("package-lock.json") &&
          !f.path.endsWith("yarn.lock")
      );

      // Prioritize security-relevant manifests, workflows, IaC, agent/MCP files, and route handlers
      const scoreFile = (p: string): number => {
        const lower = p.toLowerCase();
        if (lower === "package.json" || lower === "requirements.txt" || lower === "pyproject.toml" || lower === "go.mod") return 100;
        if (lower.includes("dockerfile") || lower.endsWith(".tf") || lower.includes("k8s") || lower.includes("docker-compose")) return 95;
        if (lower.includes("mcp") || lower.includes("agent") || lower.includes("llm") || lower.includes("prompt")) return 92;
        if (lower.includes("auth") || lower.includes("login") || lower.includes("order") || lower.includes("sql") || lower.includes("route") || lower.includes("api")) return 88;
        if (lower.includes(".github/workflows/") || lower.includes("pre-commit") || lower.includes("hooks/")) return 85;
        if (lower.endsWith(".ts") || lower.endsWith(".js") || lower.endsWith(".py") || lower.endsWith(".go") || lower.endsWith(".sh") || lower.endsWith(".yaml") || lower.endsWith(".yml")) return 60;
        if (lower === "readme.md") return 50;
        return 10;
      };

      const selectedPaths = [...blobs]
        .sort((a, b) => scoreFile(b.path) - scoreFile(a.path))
        .slice(0, 7)
        .map((f) => f.path);

      const fileContents = await Promise.all(
        selectedPaths.map(async (filePath) => {
          try {
            const rawUrl = `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${filePath}`;
            const r = await fetch(rawUrl, { headers: { "User-Agent": "convergence-security-scanner" } });
            if (!r.ok) return null;
            const text = await r.text();
            return { path: filePath, content: text.slice(0, 2400) };
          } catch {
            return null;
          }
        })
      );

      const validFiles = fileContents.filter((x): x is { path: string; content: string } => x !== null);
      if (validFiles.length === 0) {
        return res.status(400).json({ error: `No readable source or manifest files found in ${owner}/${repo}.` });
      }

      const ai = getGeminiClient();
      const targetAsset = typeof assetId === "string" && assetId.trim() ? assetId.trim() : "asset-checkout-api";

      const systemInstruction = `You are the Convergence AI Security Engine integrating:
1. SecureAICodeLibrary (canonical rules: agentic-human-approval, mcp-server-safety, prompt-injection-prevention, input-validation, no-hardcoded-secrets, dependency-management, access-control, auth-patterns, cryptography-standards, ai-audit-logging).
2. Manthan ASOC (OpenGrep/Semgrep sast, MEDUSA ai-sast, GitLeaks secret, Checkov iac, Grype/Trivy sca).
3. OCCCA controls (DEV-01..06, SCM-05, CICD-04, VUL-03, CLD-07, API-01, AI-06, AI-12).

Perform a factual security review of the sampled files from the public GitHub repository. Only report concrete findings or architectural hardening gaps supported by the inspected files—reference the exact file path in each finding's filePath field. Never record "unreachable" as proof of safety.`;

      const bundleText = validFiles
        .map((f) => `--- FILE: ${f.path} ---\n${f.content}`)
        .join("\n\n");

      const prompt = `Scan public GitHub repository ${repoInfo.full_name} (branch: ${branch}, primary language: ${repoInfo.language || "mixed"}).
Description: ${repoInfo.description || "N/A"}
Target OCCCA Asset ID: ${targetAsset}
Tree sample (${blobs.length} total files, showing ${validFiles.length} high-signal files):
${blobs.slice(0, 35).map((b) => b.path).join(", ")}

Inspected file contents:
${bundleText}`;

      const interaction = await ai.interactions.create({
        model: "gemini-4-hydrogen",
        system_instruction: systemInstruction,
        input: prompt,
        store: false,
        response_format: {
          type: "text",
          mime_type: "application/json",
          schema: {
            type: "object",
            properties: {
              qualityGate: {
                type: "object",
                properties: {
                  decision: { type: "string", enum: ["ALLOW", "WARN", "BLOCK"] },
                  summary: { type: "string" },
                  scannersSimulated: { type: "array", items: { type: "string" } },
                },
                required: ["decision", "summary", "scannersSimulated"],
              },
              findings: {
                type: "array",
                items: {
                  type: "object",
                  properties: {
                    filePath: { type: "string" },
                    type: { type: "string", enum: ["sast", "ai-sast", "sca", "iac", "secret", "api", "ai", "cloud", "identity"] },
                    severity: { type: "string", enum: ["critical", "high", "medium", "low", "info"] },
                    score: { type: "number" },
                    title: { type: "string" },
                    description: { type: "string" },
                    cwe: { type: "string" },
                    ruleId: { type: "string" },
                    scanner: { type: "string" },
                    controlId: { type: "string" },
                    reachability: { type: "string", enum: ["validated-exploitable", "reachable", "not-observed-reachable", "unknown"] },
                    lineStart: { type: "integer" },
                    lineEnd: { type: "integer" },
                    snippet: { type: "string" },
                    confidence: { type: "string", enum: ["high", "medium", "low"] },
                  },
                  required: ["filePath", "type", "severity", "score", "title", "description", "cwe", "ruleId", "scanner", "controlId", "reachability", "lineStart", "lineEnd", "snippet", "confidence"],
                },
              },
              fixInstruction: {
                type: "object",
                properties: {
                  title: { type: "string" },
                  impactClass: { type: "string", enum: ["low", "high"] },
                  requiresHumanApproval: { type: "boolean" },
                  diffPreview: { type: "string" },
                  rationale: { type: "string" },
                  verificationPlan: { type: "string" },
                  rollbackPlan: { type: "string" },
                },
                required: ["title", "impactClass", "requiresHumanApproval", "diffPreview", "rationale", "verificationPlan", "rollbackPlan"],
              },
            },
            required: ["qualityGate", "findings", "fixInstruction"],
          },
        },
      });

      const raw = interaction.output_text?.trim();
      if (!raw) {
        return res.status(502).json({ error: "Empty response returned from Gemini repository scan." });
      }
      const parsed = JSON.parse(raw);
      return res.json({
        ...parsed,
        repoMeta: {
          fullName: repoInfo.full_name,
          branch,
          language: repoInfo.language || "Mixed",
          totalFiles: blobs.length,
          inspectedFiles: validFiles.map((f) => f.path),
        },
      });
    } catch (err) {
      return handleGeminiError(err, res);
    }
  });

  // Threat Intelligence & OCCCA Control Correlation (with Google Search grounding + structured correlation)
  app.post("/api/threat-intel", async (req, res) => {
    try {
      const { query, assets } = req.body ?? {};
      if (!query || typeof query !== "string" || query.trim().length < 3) {
        return res.status(400).json({ error: "Provide a CVE, MITRE ATT&CK/ATLAS ID, or threat topic to correlate." });
      }

      const ai = getGeminiClient();

      // Step 1: Ground with Google Search for real advisory facts & verifiable citations
      let groundedSummary = "";
      const verifiedSources: Array<{ title: string; url: string }> = [];
      try {
        const searchInteraction = await ai.interactions.create({
          model: "gemini-4-hydrogen",
          input: `Summarize verified cybersecurity threat intelligence, affected software/patterns, CWEs, MITRE ATT&CK or MITRE ATLAS techniques, and authoritative remediation guidance for: ${query.trim()}. Prioritize primary sources (CISA, MITRE, NIST, NVD, OWASP, Mandiant, vendor advisories).`,
          tools: [{ type: "google_search" }],
          store: false,
        });
        groundedSummary = searchInteraction.output_text ?? "";
        const seen = new Set<string>();
        for (const step of searchInteraction.steps ?? []) {
          if (step.type === "model_output") {
            for (const block of step.content ?? []) {
              if (block.type === "text") {
                for (const ann of block.annotations ?? []) {
                  if (ann.type === "url_citation" && ann.url && !seen.has(ann.url)) {
                    seen.add(ann.url);
                    verifiedSources.push({
                      title: ann.title || ann.url,
                      url: ann.url,
                    });
                  }
                }
              }
            }
          }
        }
      } catch (searchErr) {
        console.warn("Google Search grounding fallback:", searchErr instanceof Error ? searchErr.message : searchErr);
      }

      // Step 2: Correlate grounded intel against OCCCA controls, SecureAICodeLibrary rules, Manthan scanners, and Asset Nodes
      const assetContext = Array.isArray(assets)
        ? assets.map((a: { id: string; name: string; type: string; framework: string; businessRisk: string }) => `${a.id} (${a.name}, ${a.type}, ${a.framework}, risk=${a.businessRisk})`).join("; ")
        : "asset-checkout-api, asset-mcp-agent-orchestrator, asset-k8s-payments-cluster, asset-auth-gateway";

      const correlationInteraction = await ai.interactions.create({
        model: "gemini-4-hydrogen",
        system_instruction: `You are a Threat Intelligence & Control Convergence analyst mapping external threat advisories onto:
- OCCCA Controls (e.g., DEV-01..06, SCM-05, CICD-04, VUL-03, CLD-07, API-01, EDGE-02, AI-01..16, SOC-02, RES-03) and Roles (DWC, CSS, AGB, AISPM, AOG, ASPM, RED, GRN, WAAP, CPP, CDR, SIEM, SOAR)
- SecureAICodeLibrary Rules (e.g., agentic-human-approval, agentic-tool-scoping, mcp-server-safety, prompt-injection-prevention, input-validation, dependency-management, no-hardcoded-secrets, auth-patterns, access-control)
- Manthan Scanners (OpenGrep, MEDUSA, Grype, Trivy, Syft, GitLeaks, Checkov, OWASP ZAP)
- The organization's Asset Nodes: ${assetContext}`,
        input: `Correlate this threat query into an actionable OCCCA Threat Intelligence Brief.
Query: ${query.trim()}
Grounded Intelligence Context:
${groundedSummary || "Use established cybersecurity knowledge (MITRE ATT&CK, MITRE ATLAS, OWASP ASVS/LLM Top 10, NVD)."}`,
        store: false,
        response_format: {
          type: "text",
          mime_type: "application/json",
          schema: {
            type: "object",
            properties: {
              title: { type: "string" },
              threatCategory: { type: "string" },
              severity: { type: "string", enum: ["critical", "high", "medium", "low"] },
              cveIds: { type: "array", items: { type: "string" } },
              mitreAttackIds: { type: "array", items: { type: "string" } },
              mitreAtlasIds: { type: "array", items: { type: "string" } },
              summary: { type: "string" },
              impactedAssets: {
                type: "array",
                items: {
                  type: "object",
                  properties: {
                    assetId: { type: "string" },
                    reason: { type: "string" },
                    reachability: { type: "string", enum: ["validated-exploitable", "reachable", "not-observed-reachable", "unknown"] },
                  },
                  required: ["assetId", "reason", "reachability"],
                },
              },
              mappedControls: {
                type: "array",
                items: {
                  type: "object",
                  properties: {
                    controlId: { type: "string" },
                    roleId: { type: "string" },
                    mitigation: { type: "string" },
                  },
                  required: ["controlId", "roleId", "mitigation"],
                },
              },
              mappedRules: {
                type: "array",
                items: {
                  type: "object",
                  properties: {
                    ruleId: { type: "string" },
                    category: { type: "string" },
                  },
                  required: ["ruleId", "category"],
                },
              },
              recommendedScanners: {
                type: "array",
                items: {
                  type: "object",
                  properties: {
                    scanner: { type: "string" },
                    engineClass: { type: "string" },
                    target: { type: "string" },
                  },
                  required: ["scanner", "engineClass", "target"],
                },
              },
              containmentSteps: { type: "array", items: { type: "string" } },
            },
            required: [
              "title",
              "threatCategory",
              "severity",
              "cveIds",
              "mitreAttackIds",
              "mitreAtlasIds",
              "summary",
              "impactedAssets",
              "mappedControls",
              "mappedRules",
              "recommendedScanners",
              "containmentSteps",
            ],
          },
        },
      });

      const raw = correlationInteraction.output_text?.trim();
      if (!raw) {
        return res.status(502).json({ error: "Empty correlation response from Gemini." });
      }
      const parsed = JSON.parse(raw);
      return res.json({
        ...parsed,
        sources: verifiedSources.slice(0, 6),
      });
    } catch (err) {
      return handleGeminiError(err, res);
    }
  });

  // Generate an OCCCA Fix Instruction for an existing Finding (GRN / DEV-03)
  app.post("/api/remediate", async (req, res) => {
    try {
      const { finding } = req.body ?? {};
      if (!finding || !finding.title) {
        return res.status(400).json({ error: "Finding details are required to generate a Fix Instruction." });
      }
      const ai = getGeminiClient();

      const interaction = await ai.interactions.create({
        model: "gemini-4-hydrogen",
        system_instruction: `You are the OCCCA Automated Remediation (GRN) and SecureAICodeLibrary engine. Produce an exact Fix Instruction record:
- Enforce agentic-human-approval: classify high-impact changes (auth, secrets, production infra, DB writes) as impactClass: "high" with requiresHumanApproval: true.
- Provide a crisp unified diff patch preview, rationale referencing the rule/CWE, verification plan (which Manthan scanner or test verifies the fix), and rollback plan.`,
        input: `Generate a Fix Instruction for this normalized finding:
Title: ${finding.title}
CWE: ${finding.cwe}
Rule ID: ${finding.ruleId}
Control ID: ${finding.controlId}
Path: ${finding.location?.path || "unknown"}
Snippet:
${finding.snippet || "(no snippet)"}
Description: ${finding.description || ""}`,
        store: false,
        response_format: {
          type: "text",
          mime_type: "application/json",
          schema: {
            type: "object",
            properties: {
              title: { type: "string" },
              impactClass: { type: "string", enum: ["low", "high"] },
              requiresHumanApproval: { type: "boolean" },
              diffPreview: { type: "string" },
              rationale: { type: "string" },
              verificationPlan: { type: "string" },
              rollbackPlan: { type: "string" },
            },
            required: ["title", "impactClass", "requiresHumanApproval", "diffPreview", "rationale", "verificationPlan", "rollbackPlan"],
          },
        },
      });

      const raw = interaction.output_text?.trim();
      if (!raw) {
        return res.status(502).json({ error: "Empty response from remediation generator." });
      }
      return res.json(JSON.parse(raw));
    } catch (err) {
      return handleGeminiError(err, res);
    }
  });

  // Compile an OCCCA Release Evidence Pack narrative (WF-19)
  app.post("/api/evidence-pack", async (req, res) => {
    try {
      const { releaseTag, openBySeverity, controlsCovered, activeExceptions } = req.body ?? {};
      const ai = getGeminiClient();

      const interaction = await ai.interactions.create({
        model: "gemini-4-hydrogen",
        system_instruction: `You are an OCCCA Governance & Release Evidence Pack compiler (WF-19). Write a concise, factual, audit-ready release attestation summary (3-4 sentences). Explicitly state that framework references (SSDF, SLSA, NIST CSF 2.0, OWASP ASVS v5, ISO 42001) are control mappings, not formal certifications (per OCCCA Claim C-013).`,
        input: `Compile release attestation narrative for release "${releaseTag || "v2026.12.1"}":
Open findings by severity: ${JSON.stringify(openBySeverity || {})}
Controls covered: ${JSON.stringify(controlsCovered || [])}
Active timed exceptions: ${activeExceptions ?? 0}`,
        store: false,
      });

      return res.json({
        executiveNarrative: interaction.output_text?.trim() || "Evidence pack compiled against active OCCCA control mappings.",
      });
    } catch (err) {
      return handleGeminiError(err, res);
    }
  });

  const httpServer = http.createServer(app);

  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: process.env.DISABLE_HMR !== "true",
        ws: { server: httpServer },
      },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, "dist");
    app.use(express.static(distPath));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  httpServer.listen(PORT, "0.0.0.0", () => {
    console.log(`Convergence Control Plane listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error("Failed to start server:", err);
  process.exit(1);
});
