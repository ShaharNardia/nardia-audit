# `nardia-audit` — Regulatory & Agentic Storefront Diagnostic CLI

Zero-dependency Node 20+ CLI by **[Nardia Tech](https://nardia-tech.web.app)** that audits any public domain in under 3 seconds across four 2026 compliance and revenue surfaces:

1. **PCI-DSS 4.0.1 Req 6.4.3**: Counts external `<script src="...">` tags missing Subresource Integrity (`integrity="sha..."`) and inspects `Content-Security-Policy` + `Strict-Transport-Security` headers.
2. **FTC / EU EAA Overlay Liability**: Detects discredited JavaScript accessibility overlay widgets (`accessiBe`, `UserWay`, `AudioEye`, `EqualWeb`).
3. **Agentic Commerce Readiness (OpenAI ACP & Google UCP)**: Verifies `/llms.txt`, `/.well-known/ucp`, and AI shopping crawler blocks in `/robots.txt` (`OAI-SearchBot`, `ChatGPT-User`, `GPTBot`, `ClaudeBot`, `PerplexityBot`).
4. **EU Cyber Resilience Act (CRA)**: Checks RFC 9116 vulnerability disclosure at `/.well-known/security.txt`.

## Quick Start

Run an instant terminal scorecard with zero installation (directly via GitHub `npx` or npm):

```bash
npx --yes github:ShaharNardia/nardia-audit example.com
```

Emit structured JSON for CI/CD pipelines, monitoring, or security gates:

```bash
npx --yes github:ShaharNardia/nardia-audit example.com --json
```

## GitHub Actions CI/CD Snippet

```yaml
name: Storefront Compliance & Agentic Readiness Audit
on:
  schedule:
    - cron: '0 6 * * 1'
  workflow_dispatch:

jobs:
  nardia-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-node@v4
        with:
          node-version: '20'
      - name: Run Nardia Audit JSON Diagnostic
        run: |
          npx --yes nardia-audit yourstore.com --json > audit-report.json
          cat audit-report.json
```

## 48-Hour Done-For-You PR Remediation

Need verified Subresource Integrity + CSP hardening, DOM accessibility remediation, or an edge-deployed **OpenAI ACP + Google Gemini UCP** shopping gateway without synchronous meetings?

- **Live Web Diagnostic & Hardening Sprint**: [https://nardia-tech.web.app/audit](https://nardia-tech.web.app/audit)
- **OpenAI ACP & Google UCP Storefront Gateway**: [https://nardia-tech.web.app/shopping-agent](https://nardia-tech.web.app/shopping-agent)
- **Async Engineering Desk**: [https://nardia-tech.web.app](https://nardia-tech.web.app) (`shahar.nardia@gmail.com`)
