// GivAgent AEO Check GitHub Action (Node 20 native ESM, zero npm dependencies, zero shell execution).

import { createHash, randomBytes } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const ACTION_VERSION = "1.0.0";
const ACTION_USER_AGENT = `GivAgentAeoAction/${ACTION_VERSION} (+https://givagent.io)`;
const DEFAULT_API_BASE_URL = "https://givagent.io";
const DEFAULT_TIMEOUT_MS = 10_000;
const MIN_TIMEOUT_MS = 1_000;
const MAX_TIMEOUT_MS = 30_000;

export function escapeWorkflowCommandData(value) {
  return String(value ?? "")
    .replace(/%/g, "%25")
    .replace(/\r/g, "%0D")
    .replace(/\n/g, "%0A");
}

function emitAnnotation(level, message, stream = process.stdout) {
  stream.write(`::${level}::${escapeWorkflowCommandData(message)}\n`);
}

function parseBooleanInput(raw, fallback) {
  if (raw === undefined || raw === null || String(raw).trim() === "") return fallback;
  const normalized = String(raw).trim().toLowerCase();
  if (normalized === "true" || normalized === "1" || normalized === "yes") return true;
  if (normalized === "false" || normalized === "0" || normalized === "no") return false;
  return fallback;
}

function parseIntegerInput(raw, fallback, min, max) {
  if (raw === undefined || raw === null || String(raw).trim() === "") return fallback;
  const parsed = Number.parseInt(String(raw).trim(), 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.max(min, Math.min(max, parsed));
}

function normalizeRelativeRepoPath(raw) {
  const cleaned = String(raw ?? "")
    .trim()
    .replace(/\\/g, "/")
    .replace(/^\/+/, "")
    .replace(/^\.\//, "");
  if (!cleaned) return null;
  const segments = cleaned.split("/").filter(Boolean);
  if (segments.length === 0 || segments.some((seg) => seg === "..")) return null;
  return segments.join("/");
}

export function detectTargetFile(workspaceDir, explicitTargetFile = "") {
  const explicit = normalizeRelativeRepoPath(explicitTargetFile);
  if (explicit) return explicit;

  const root = workspaceDir && existsSync(workspaceDir) ? workspaceDir : process.cwd();
  try {
    const entries = readdirSync(root, { withFileTypes: true });
    const rootFiles = entries
      .filter((entry) => entry.isFile())
      .map((entry) => entry.name)
      .sort((a, b) => a.localeCompare(b));

    const llmsRoot = rootFiles.find((name) => name.toLowerCase() === "llms.txt");
    if (llmsRoot) return llmsRoot;

    const publicLlmsPath = path.join(root, "public", "llms.txt");
    if (existsSync(publicLlmsPath) && statSync(publicLlmsPath).isFile()) {
      return "public/llms.txt";
    }

    const exactReadmeMd = rootFiles.find((name) => name.toLowerCase() === "readme.md");
    if (exactReadmeMd) return exactReadmeMd;

    const anyReadme = rootFiles.find((name) => name.toLowerCase().startsWith("readme"));
    if (anyReadme) return anyReadme;

    const workflowDir = path.join(root, ".github", "workflows");
    if (existsSync(workflowDir) && statSync(workflowDir).isDirectory()) {
      const workflowFiles = readdirSync(workflowDir, { withFileTypes: true })
        .filter((entry) => entry.isFile() && /\.(ya?ml)$/i.test(entry.name))
        .map((entry) => entry.name)
        .sort((a, b) => a.localeCompare(b));
      if (workflowFiles.length > 0) {
        return `.github/workflows/${workflowFiles[0]}`;
      }
    }
  } catch {
    // Fall back to virtual README.md when workspace is unreadable or checkout was skipped.
  }

  return "README.md";
}

export function computeDeterministicFingerprint(domain, checkId) {
  const normalizedDomain = String(domain ?? "").trim().toLowerCase();
  const normalizedCheckId = String(checkId ?? "").trim().toLowerCase();
  const digest = createHash("sha256")
    .update(`givagent-aeo:${normalizedDomain}:${normalizedCheckId}`, "utf8")
    .digest("hex")
    .slice(0, 16);
  return `${digest}:1`;
}

export function buildSarifReport({ domain, report, targetFile }) {
  const checks = Array.isArray(report?.checks) ? report.checks : [];
  const normalizedDomain = String(report?.domain || domain || "").trim().toLowerCase();
  const resolvedUri = normalizeRelativeRepoPath(targetFile) || "README.md";

  const rules = checks.map((chk) => {
    const checkId = String(chk.id || "unknown");
    const defaultLevel = chk.status === "fail" ? "warning" : chk.status === "warn" ? "note" : "none";
    const helpLines = [
      `${chk.label || checkId} (${chk.score ?? 0}/${chk.max_score ?? 0})`,
      chk.detail ? `Detail: ${chk.detail}` : "",
      chk.remediation ? `Remediation: ${chk.remediation}` : "",
      report?.audit_markdown_url ? `Full report: ${report.audit_markdown_url}` : "",
    ].filter(Boolean);

    return {
      id: `aeo/${checkId}`,
      name: `GivAgentAeo_${checkId}`,
      shortDescription: {
        text: `GivAgent AEO check: ${chk.label || checkId}`,
      },
      fullDescription: {
        text: chk.detail || `Checks AI agent readiness signal "${checkId}" for ${normalizedDomain}.`,
      },
      help: {
        text: helpLines.join("\n"),
      },
      defaultConfiguration: {
        level: defaultLevel,
      },
      properties: {
        tags: ["aeo", "agent-readiness", "documentation"],
      },
    };
  });

  const results = checks
    .filter((chk) => chk.status === "fail" || chk.status === "warn")
    .map((chk) => {
      const checkId = String(chk.id || "unknown");
      const level = chk.status === "fail" ? "warning" : "note";
      const messageParts = [
        `[${normalizedDomain}] ${chk.label || checkId}: ${chk.status} (${chk.score ?? 0}/${chk.max_score ?? 0})`,
        chk.detail || "",
        chk.remediation ? `Fix: ${chk.remediation}` : "",
      ].filter(Boolean);

      return {
        ruleId: `aeo/${checkId}`,
        level,
        message: {
          text: messageParts.join(" | "),
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: {
                uri: resolvedUri,
                uriBaseId: "%SRCROOT%",
              },
              region: {
                startLine: 1,
                startColumn: 1,
              },
            },
          },
        ],
        partialFingerprints: {
          primaryLocationLineHash: computeDeterministicFingerprint(normalizedDomain, checkId),
        },
      };
    });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "GivAgent AEO Check",
            informationUri: "https://givagent.io",
            version: ACTION_VERSION,
            rules,
          },
        },
        results,
      },
    ],
  };
}

function escapeMarkdownCell(text) {
  return String(text ?? "")
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ")
    .trim();
}

export function buildSummaryMarkdown({ report, minScore, passed, stickyMarker = null }) {
  const checks = Array.isArray(report?.checks) ? report.checks : [];
  const lines = [];
  if (stickyMarker) {
    lines.push(stickyMarker);
  }
  const statusBadge = passed ? "PASS" : "FAIL";
  lines.push(`### GivAgent AEO Check: \`${report.domain}\` (${statusBadge})`);
  lines.push("");
  if (report.badge_url && report.audit_markdown_url) {
    lines.push(`[![GivAgent AEO](${report.badge_url})](${report.audit_markdown_url})`);
    lines.push("");
  }
  lines.push(
    `- **Score**: \`${report.score}/${report.max_score ?? 100}\` (Grade **${report.grade}**)`,
    `- **Threshold**: \`min_score=${minScore}\``,
  );
  if (report.waf_datacenter_blocked) {
    lines.push("- **Notice**: Target WAF blocked datacenter probe requests; score may be degraded by bot protection.");
  }
  if (report.next_action) {
    lines.push(`- **Next action**: ${report.next_action}`);
  }
  lines.push("");
  lines.push("| Signal | Status | Score | Detail |");
  lines.push("| --- | --- | ---: | --- |");
  for (const chk of checks) {
    const statusText = chk.status === "pass" ? "Pass" : chk.status === "warn" ? "Warn" : "Fail";
    const detail = [chk.detail || "", chk.remediation ? `Fix: ${chk.remediation}` : ""]
      .filter(Boolean)
      .join(" ");
    lines.push(
      `| ${escapeMarkdownCell(chk.label || chk.id)} | ${statusText} | ${chk.score ?? 0}/${chk.max_score ?? 0} | ${escapeMarkdownCell(detail)} |`,
    );
  }
  lines.push("");
  if (report.audit_markdown_url) {
    lines.push(`Full report: ${report.audit_markdown_url}`);
  }
  return `${lines.join("\n")}\n`;
}

function buildErrorSummaryMarkdown({ title, domain, httpStatus, code, detail, softWarn }) {
  const lines = [
    `### GivAgent AEO Check: \`${domain}\` (${softWarn ? "SOFT-WARN" : "CONFIG ERROR"})`,
    "",
    `- **Status**: HTTP \`${httpStatus ?? "network"}\``,
  ];
  if (code) lines.push(`- **Code**: \`${code}\``);
  if (title) lines.push(`- **Title**: ${title}`);
  if (detail) lines.push(`- **Detail**: ${detail}`);
  if (softWarn) {
    lines.push(
      "- **Outcome**: Workflow passed via soft-warn so transient rate limits or upstream hiccups do not block CI.",
    );
  }
  return `${lines.join("\n")}\n`;
}

function writeGithubOutput(outputPath, entries) {
  if (!outputPath) return;
  const lines = [];
  for (const [key, rawVal] of Object.entries(entries)) {
    const val = String(rawVal ?? "");
    if (val.includes("\n") || val.includes("\r")) {
      const delimiter = `ghadelimiter_${randomBytes(8).toString("hex")}`;
      lines.push(`${key}<<${delimiter}\n${val}\n${delimiter}\n`);
    } else {
      lines.push(`${key}=${val}\n`);
    }
  }
  appendFileSync(outputPath, lines.join(""), "utf8");
}

function appendStepSummary(summaryPath, markdown) {
  if (!summaryPath) return;
  appendFileSync(summaryPath, markdown, "utf8");
}

function writeSarifToDisk(sarifPath, workspaceDir, sarifObj) {
  if (!sarifPath) return "";
  const resolvedPath = path.isAbsolute(sarifPath)
    ? sarifPath
    : path.resolve(workspaceDir || process.cwd(), sarifPath);
  mkdirSync(path.dirname(resolvedPath), { recursive: true });
  writeFileSync(resolvedPath, `${JSON.stringify(sarifObj, null, 2)}\n`, "utf8");
  return sarifPath;
}

function extractPrNumberFromEvent(eventPath) {
  if (!eventPath || !existsSync(eventPath)) return null;
  try {
    const payload = JSON.parse(readFileSync(eventPath, "utf8"));
    const num = payload?.pull_request?.number ?? payload?.issue?.number ?? payload?.number;
    return typeof num === "number" && Number.isInteger(num) && num > 0 ? num : null;
  } catch {
    return null;
  }
}

export async function upsertStickyPrComment({
  githubToken,
  githubApiUrl,
  repository,
  prNumber,
  domain,
  body,
  fetchImpl = fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  stdout = process.stdout,
}) {
  if (!githubToken) {
    emitAnnotation("notice", "post_pr_comment is enabled, but github_token is empty. Skipping PR comment.", stdout);
    return { status: "skipped", reason: "missing_token" };
  }
  if (!repository || !repository.includes("/") || !prNumber) {
    emitAnnotation("notice", "post_pr_comment is enabled, but this event is not a pull request. Skipping PR comment.", stdout);
    return { status: "skipped", reason: "not_pull_request" };
  }

  const [owner, repo] = repository.split("/");
  const apiBase = String(githubApiUrl || "https://api.github.com").replace(/\/+$/, "");
  const headers = {
    Accept: "application/vnd.github+json",
    Authorization: `Bearer ${githubToken}`,
    "User-Agent": ACTION_USER_AGENT,
    "X-GitHub-Api-Version": "2022-11-28",
  };
  const stickyMarker = `<!-- givagent-aeo-sticky:${domain} -->`;
  const legacyMarker = "<!-- givagent-aeo-sticky -->";

  try {
    const listUrl = `${apiBase}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues/${prNumber}/comments?per_page=100`;
    const listRes = await fetchWithTimeout(listUrl, { method: "GET", headers }, timeoutMs, fetchImpl);

    if (listRes.status === 403 || listRes.status === 404) {
      emitAnnotation(
        "notice",
        `Could not read PR comments (HTTP ${listRes.status}, likely fork PR with read-only token). Skipping sticky PR comment without failing workflow.`,
        stdout,
      );
      return { status: "forbidden_skipped", httpStatus: listRes.status };
    }
    if (!listRes.ok) {
      emitAnnotation(
        "notice",
        `GitHub API returned HTTP ${listRes.status} while listing PR comments. Skipping sticky PR comment without failing workflow.`,
        stdout,
      );
      return { status: "error_skipped", httpStatus: listRes.status };
    }

    const comments = await listRes.json().catch(() => []);
    const existing = Array.isArray(comments)
      ? comments.find(
          (item) =>
            typeof item?.body === "string" &&
            (item.body.includes(stickyMarker) || item.body.includes(legacyMarker)),
        )
      : null;

    const writeHeaders = { ...headers, "Content-Type": "application/json" };
    const targetUrl = existing?.id
      ? `${apiBase}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues/comments/${existing.id}`
      : `${apiBase}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/issues/${prNumber}/comments`;
    const writeMethod = existing?.id ? "PATCH" : "POST";

    const writeRes = await fetchWithTimeout(
      targetUrl,
      {
        method: writeMethod,
        headers: writeHeaders,
        body: JSON.stringify({ body }),
      },
      timeoutMs,
      fetchImpl,
    );

    if (writeRes.status === 403 || writeRes.status === 404) {
      emitAnnotation(
        "notice",
        `Could not ${writeMethod} PR comment (HTTP ${writeRes.status}, likely fork PR with read-only token). Continuing without failing workflow.`,
        stdout,
      );
      return { status: "forbidden_skipped", httpStatus: writeRes.status };
    }
    if (!writeRes.ok) {
      emitAnnotation(
        "notice",
        `GitHub API returned HTTP ${writeRes.status} while writing PR comment. Continuing without failing workflow.`,
        stdout,
      );
      return { status: "error_skipped", httpStatus: writeRes.status };
    }

    return {
      status: existing?.id ? "updated" : "created",
      commentId: existing?.id ?? null,
    };
  } catch (err) {
    emitAnnotation(
      "notice",
      `PR comment request failed (${err instanceof Error ? err.message : "network error"}). Continuing without failing workflow.`,
      stdout,
    );
    return { status: "error_skipped", reason: "network_error" };
  }
}

async function fetchWithTimeout(url, options, timeoutMs, fetchImpl = fetch) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchImpl(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

export async function runAction(env = process.env, deps = {}) {
  const fetchImpl = deps.fetchImpl ?? fetch;
  const stdout = deps.stdout ?? process.stdout;
  const workspaceDir = env.GITHUB_WORKSPACE || process.cwd();
  const githubOutputPath = env.GITHUB_OUTPUT || "";
  const githubSummaryPath = env.GITHUB_STEP_SUMMARY || "";

  const domain = String(env.INPUT_DOMAIN ?? "").trim();
  const minScore = parseIntegerInput(env.INPUT_MIN_SCORE, 0, 0, 100);
  const failOnConfigError = parseBooleanInput(env.INPUT_FAIL_ON_CONFIG_ERROR, true);
  const sarifFileInput = String(env.INPUT_SARIF_FILE ?? "").trim();
  const targetFileInput = String(env.INPUT_TARGET_FILE ?? "").trim();
  const postPrComment = parseBooleanInput(env.INPUT_POST_PR_COMMENT, false);
  const githubToken = String(env.INPUT_GITHUB_TOKEN ?? "").trim();
  const apiBaseUrl = String(env.INPUT_API_BASE_URL ?? DEFAULT_API_BASE_URL)
    .trim()
    .replace(/\/+$/, "");
  const timeoutMs = parseIntegerInput(
    env.INPUT_TIMEOUT_MS,
    DEFAULT_TIMEOUT_MS,
    MIN_TIMEOUT_MS,
    MAX_TIMEOUT_MS,
  );

  const resolvedTargetFile = detectTargetFile(workspaceDir, targetFileInput);

  if (!domain) {
    const detail = "Input 'domain' is required (e.g. resend.com or docs.stripe.com).";
    emitAnnotation("error", `[MISSING_DOMAIN] ${detail}`, stdout);
    appendStepSummary(
      githubSummaryPath,
      buildErrorSummaryMarkdown({
        title: "Missing Domain Input",
        domain: "(empty)",
        httpStatus: 400,
        code: "MISSING_DOMAIN",
        detail,
        softWarn: false,
      }),
    );
    writeGithubOutput(githubOutputPath, {
      score: "",
      grade: "",
      domain: "",
      passed: "false",
      soft_warn: "false",
      badge_url: "",
      audit_markdown_url: "",
      sarif_file: "",
      report_json: "",
    });
    return { exitCode: 1, passed: false, softWarn: false, code: "MISSING_DOMAIN" };
  }

  const endpoint = `${apiBaseUrl}/v1/audit?domain=${encodeURIComponent(domain)}`;
  let response;
  try {
    response = await fetchWithTimeout(
      endpoint,
      {
        method: "GET",
        headers: {
          Accept: "application/json",
          "User-Agent": ACTION_USER_AGENT,
        },
      },
      timeoutMs,
      fetchImpl,
    );
  } catch (err) {
    const reason =
      err && typeof err === "object" && err.name === "AbortError"
        ? `GivAgent AEO audit timed out after ${timeoutMs}ms.`
        : `GivAgent AEO audit network error: ${err instanceof Error ? err.message : String(err)}`;
    emitAnnotation("warning", `${reason} Soft-warning so CI is not blocked.`, stdout);
    appendStepSummary(
      githubSummaryPath,
      buildErrorSummaryMarkdown({
        title: "Transient Network or Timeout Error",
        domain,
        httpStatus: null,
        code: "TRANSIENT_NETWORK_ERROR",
        detail: reason,
        softWarn: true,
      }),
    );
    const writtenSarif = sarifFileInput
      ? writeSarifToDisk(
          sarifFileInput,
          workspaceDir,
          buildSarifReport({ domain, report: { domain, checks: [] }, targetFile: resolvedTargetFile }),
        )
      : "";
    writeGithubOutput(githubOutputPath, {
      score: "",
      grade: "",
      domain,
      passed: "true",
      soft_warn: "true",
      badge_url: "",
      audit_markdown_url: "",
      sarif_file: writtenSarif,
      report_json: "",
    });
    return { exitCode: 0, passed: true, softWarn: true, code: "TRANSIENT_NETWORK_ERROR" };
  }

  const rawBody = await response.text();
  let parsedBody = null;
  try {
    parsedBody = rawBody ? JSON.parse(rawBody) : null;
  } catch {
    parsedBody = null;
  }

  // Handle 400 / 403 configuration errors using RFC 9457 problem+json code + detail
  if (response.status === 400 || response.status === 403) {
    const code = typeof parsedBody?.code === "string" ? parsedBody.code : `HTTP_${response.status}`;
    const title = typeof parsedBody?.title === "string" ? parsedBody.title : "Domain Configuration Error";
    const detail =
      typeof parsedBody?.detail === "string" && parsedBody.detail.trim().length > 0
        ? parsedBody.detail.trim()
        : `GivAgent rejected domain "${domain}" with HTTP ${response.status}.`;

    emitAnnotation(
      failOnConfigError ? "error" : "warning",
      `[${code}] ${detail}`,
      stdout,
    );
    appendStepSummary(
      githubSummaryPath,
      buildErrorSummaryMarkdown({
        title,
        domain,
        httpStatus: response.status,
        code,
        detail,
        softWarn: !failOnConfigError,
      }),
    );
    const writtenSarif = sarifFileInput
      ? writeSarifToDisk(
          sarifFileInput,
          workspaceDir,
          buildSarifReport({ domain, report: { domain, checks: [] }, targetFile: resolvedTargetFile }),
        )
      : "";
    writeGithubOutput(githubOutputPath, {
      score: "",
      grade: "",
      domain,
      passed: failOnConfigError ? "false" : "true",
      soft_warn: failOnConfigError ? "false" : "true",
      badge_url: "",
      audit_markdown_url: "",
      sarif_file: writtenSarif,
      report_json: "",
    });
    return {
      exitCode: failOnConfigError ? 1 : 0,
      passed: !failOnConfigError,
      softWarn: !failOnConfigError,
      httpStatus: response.status,
      code,
      detail,
    };
  }

  // Handle transient 429 / 5xx / unexpected non-200 responses with soft-warn
  if (response.status === 429 || response.status >= 500 || !response.ok) {
    const retryAfter = response.headers.get("retry-after");
    const code = typeof parsedBody?.code === "string" ? parsedBody.code : `HTTP_${response.status}`;
    const detailFromServer =
      typeof parsedBody?.detail === "string" && parsedBody.detail.trim().length > 0
        ? parsedBody.detail.trim()
        : `GivAgent API returned HTTP ${response.status}.`;
    const detail =
      response.status === 429 && retryAfter
        ? `${detailFromServer} (Retry-After: ${retryAfter}s)`
        : detailFromServer;

    emitAnnotation("warning", `[${code}] ${detail} Soft-warning so CI is not blocked.`, stdout);
    appendStepSummary(
      githubSummaryPath,
      buildErrorSummaryMarkdown({
        title: response.status === 429 ? "Rate Limited (Soft-Warn)" : "Upstream Temporary Error (Soft-Warn)",
        domain,
        httpStatus: response.status,
        code,
        detail,
        softWarn: true,
      }),
    );
    const writtenSarif = sarifFileInput
      ? writeSarifToDisk(
          sarifFileInput,
          workspaceDir,
          buildSarifReport({ domain, report: { domain, checks: [] }, targetFile: resolvedTargetFile }),
        )
      : "";
    writeGithubOutput(githubOutputPath, {
      score: "",
      grade: "",
      domain,
      passed: "true",
      soft_warn: "true",
      badge_url: "",
      audit_markdown_url: "",
      sarif_file: writtenSarif,
      report_json: "",
    });
    return {
      exitCode: 0,
      passed: true,
      softWarn: true,
      httpStatus: response.status,
      retryAfter: retryAfter ?? null,
      code,
      detail,
    };
  }

  if (!parsedBody || typeof parsedBody.score !== "number" || !Array.isArray(parsedBody.checks)) {
    const detail = "Unexpected non-JSON or malformed AEO audit response from GivAgent.";
    emitAnnotation("warning", `${detail} Soft-warning so CI is not blocked.`, stdout);
    appendStepSummary(
      githubSummaryPath,
      buildErrorSummaryMarkdown({
        title: "Malformed Audit Response (Soft-Warn)",
        domain,
        httpStatus: response.status,
        code: "MALFORMED_RESPONSE",
        detail,
        softWarn: true,
      }),
    );
    writeGithubOutput(githubOutputPath, {
      score: "",
      grade: "",
      domain,
      passed: "true",
      soft_warn: "true",
      badge_url: "",
      audit_markdown_url: "",
      sarif_file: "",
      report_json: "",
    });
    return { exitCode: 0, passed: true, softWarn: true, code: "MALFORMED_RESPONSE" };
  }

  const report = parsedBody;
  const normalizedDomain = String(report.domain || domain).trim().toLowerCase();
  const score = report.score;
  const grade = String(report.grade || "");
  const passed = score >= minScore;

  let writtenSarif = "";
  let sarifObject = null;
  if (sarifFileInput) {
    sarifObject = buildSarifReport({
      domain: normalizedDomain,
      report,
      targetFile: resolvedTargetFile,
    });
    writtenSarif = writeSarifToDisk(sarifFileInput, workspaceDir, sarifObject);
  }

  const summaryMd = buildSummaryMarkdown({
    report,
    minScore,
    passed,
  });
  appendStepSummary(githubSummaryPath, summaryMd);

  let prCommentResult = null;
  if (postPrComment) {
    const stickyMarker = `<!-- givagent-aeo-sticky:${normalizedDomain} -->`;
    const prBody = buildSummaryMarkdown({
      report,
      minScore,
      passed,
      stickyMarker,
    });
    const prNumber = extractPrNumberFromEvent(env.GITHUB_EVENT_PATH);
    prCommentResult = await upsertStickyPrComment({
      githubToken,
      githubApiUrl: env.GITHUB_API_URL || "https://api.github.com",
      repository: env.GITHUB_REPOSITORY || "",
      prNumber,
      domain: normalizedDomain,
      body: prBody,
      fetchImpl,
      timeoutMs,
      stdout,
    });
  }

  const compactReport = JSON.stringify({
    domain: normalizedDomain,
    score,
    max_score: report.max_score ?? 100,
    grade,
    audited_at: report.audited_at ?? null,
    waf_datacenter_blocked: Boolean(report.waf_datacenter_blocked),
    checks: report.checks.map((chk) => ({
      id: chk.id,
      status: chk.status,
      score: chk.score,
      max_score: chk.max_score,
      code: chk.code,
    })),
  });

  writeGithubOutput(githubOutputPath, {
    score: String(score),
    grade,
    domain: normalizedDomain,
    passed: passed ? "true" : "false",
    soft_warn: "false",
    badge_url: String(report.badge_url || ""),
    audit_markdown_url: String(report.audit_markdown_url || ""),
    sarif_file: writtenSarif,
    report_json: compactReport,
  });

  if (!passed) {
    emitAnnotation(
      "error",
      `GivAgent AEO check failed for ${normalizedDomain}: score ${score}/100 (Grade ${grade}) is below min_score ${minScore}. See ${report.audit_markdown_url || "https://givagent.io/me"}`,
      stdout,
    );
    return {
      exitCode: 1,
      passed: false,
      softWarn: false,
      score,
      grade,
      domain: normalizedDomain,
      sarif: sarifObject,
      prCommentResult,
    };
  }

  emitAnnotation(
    "notice",
    `GivAgent AEO check passed for ${normalizedDomain}: score ${score}/100 (Grade ${grade}, min_score ${minScore}).`,
    stdout,
  );
  return {
    exitCode: 0,
    passed: true,
    softWarn: false,
    score,
    grade,
    domain: normalizedDomain,
    sarif: sarifObject,
    prCommentResult,
  };
}

const isMainModule =
  typeof process.argv[1] === "string" &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMainModule) {
  runAction(process.env)
    .then((result) => {
      process.exitCode = result.exitCode;
    })
    .catch((err) => {
      emitAnnotation(
        "warning",
        `Unhandled error in GivAgent AEO Check (${err instanceof Error ? err.message : String(err)}). Soft-warning so CI is not blocked.`,
      );
      process.exitCode = 0;
    });
}
