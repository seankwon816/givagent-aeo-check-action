# GivAgent AEO Check

Audit your documentation or product domain for AI agent readiness in CI using [GivAgent](https://givagent.io).

- **Zero npm dependencies, zero shell execution**: runs natively on `node20` using built-in `fetch`, `node:fs`, and `node:crypto`.
- **Six open AEO signals**: checks `/llms.txt`, Markdown content negotiation (`Accept: text/markdown` + `Vary: Accept`), clean content accessibility, MCP discovery (`/.well-known/mcp/server-card.json`), `robots.txt` agent policy, and structured agent specs (`/.well-known/agent-card.json` / OpenAPI / GivAgent spec).
- **CI-safe by default**: transient HTTP `429`, `5xx`, and network/timeout errors soft-warn instead of failing your build, while HTTP `400`/`403` domain configuration errors surface clear RFC 9457 remediation messages.
- **Optional SARIF 2.1.0 & sticky PR comment**: integrates cleanly with GitHub Code Scanning (without fake CVE security severities) and safely handles fork PRs.

## Quick Start

Add `.github/workflows/aeo-check.yml`:

```yaml
name: AI Agent Readiness (AEO)

on:
  pull_request:
  schedule:
    - cron: "0 9 * * 1"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  aeo-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: seankwon816/givagent-aeo-check-action@v1
        with:
          domain: your-domain.com
          min_score: "70"
```

## Optional: GitHub Code Scanning (SARIF 2.1.0)

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4
  - uses: seankwon816/givagent-aeo-check-action@v1
    with:
      domain: docs.your-domain.com
      min_score: "70"
      sarif_file: givagent-aeo.sarif
  - uses: github/codeql-action/upload-sarif@v3
    if: always()
    with:
      sarif_file: givagent-aeo.sarif
```

Findings are emitted as `warning` (failed signal) and `note` (partial signal) with deterministic `partialFingerprints` so repeated runs never create duplicate alerts, and `security-severity` is intentionally omitted so documentation checks are never mixed with CVE vulnerabilities.

## Optional: Sticky PR Comment

```yaml
permissions:
  contents: read
  pull-requests: write

steps:
  - uses: actions/checkout@v4
  - uses: seankwon816/givagent-aeo-check-action@v1
    with:
      domain: your-domain.com
      min_score: "70"
      post_pr_comment: "true"
      github_token: ${{ github.token }}
```

The action maintains one sticky comment per domain (`<!-- givagent-aeo-sticky:<domain> -->`) and degrades gracefully to a workflow notice on fork PRs with read-only tokens.

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `domain` | Yes | | Bare domain or official docs subdomain (`docs.`, `developers.`, `developer.`, `api.`) |
| `min_score` | No | `"0"` | Minimum score (`0-100`) required to pass (`0` = report-only) |
| `fail_on_config_error` | No | `"true"` | Fail on HTTP `400`/`403` domain configuration errors |
| `sarif_file` | No | `""` | Output path for a SARIF 2.1.0 report |
| `target_file` | No | `""` | Relative file path for SARIF `artifactLocation.uri` (auto-detected if omitted) |
| `post_pr_comment` | No | `"false"` | Upsert a sticky PR comment with the audit table |
| `github_token` | No | `""` | GitHub token used only when `post_pr_comment: "true"` |
| `api_base_url` | No | `"https://givagent.io"` | GivAgent API base URL |
| `timeout_ms` | No | `"10000"` | Request timeout in milliseconds (`1000-30000`) |

## Outputs

| Output | Description |
| --- | --- |
| `score` | Numeric AEO score (`0-100`) |
| `grade` | Letter grade (`A+`, `A`, `B`, `C`, `D`, `F`) |
| `domain` | Normalized domain audited by GivAgent |
| `passed` | `"true"` or `"false"` |
| `soft_warn` | `"true"` when soft-warned on transient `429`/`5xx`/timeout |
| `badge_url` | Live SVG badge URL (`https://givagent.io/badge/aeo/<domain>.svg`) |
| `audit_markdown_url` | Full Markdown report URL (`https://givagent.io/audit/<domain>.md`) |
| `sarif_file` | Path of written SARIF file, if enabled |
| `report_json` | Compact JSON audit summary |

## Domain Policy

GivAgent audits bare domains (e.g. `resend.com`) and four official documentation subdomains (`docs.`, `developers.`, `developer.`, `api.`). Arbitrary app/staging subdomains return `400 SUBDOMAIN_NOT_ALLOWED`, and shared public hosting domains (e.g. `*.vercel.app`) return `403 PUBLIC_HOSTING_DOMAIN_FORBIDDEN`.

## License

MIT License. See [LICENSE](./LICENSE).
