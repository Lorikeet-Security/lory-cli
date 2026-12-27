<p align="center">
  <a href="https://lorikeetsecurity.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://lorikeetsecurity.com/images/lorikeet-logo-banner.png">
      <source media="(prefers-color-scheme: light)" srcset="https://lorikeetsecurity.com/images/lorikeet-logo-banner-dark.png">
      <img src="https://lorikeetsecurity.com/images/lorikeet-logo-banner.png" alt="Lorikeet Security Banner" width="420" />
    </picture>
  </a>
</p>

<h1 align="center">Lorikeet Security CLI (<code>lory</code>) Wiki</h1>

<p align="center">
  <strong>Autonomous AI Security Analyst, AST Code Reviewer, PTaaS Web Scanner &amp; MCP Server</strong>
</p>

<p align="center">
  <a href="https://github.com/Lorikeet-Security/lory-cli/releases/tag/v1.3.1"><img src="https://img.shields.io/badge/release-v1.3.1-db6574?style=for-the-badge&logo=github&logoColor=white" alt="Release v1.3.1"></a>
  <a href="https://golang.org"><img src="https://img.shields.io/badge/Go-1.22+-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go 1.22+"></a>
  <a href="https://modelcontextprotocol.io"><img src="https://img.shields.io/badge/MCP-2024--11--05-ba5663?style=for-the-badge&logo=anthropic&logoColor=white" alt="MCP"></a>
  <a href="https://github.com/oasis-tcs/sarif-spec"><img src="https://img.shields.io/badge/SARIF-2.1.0-4caf50?style=for-the-badge" alt="SARIF 2.1.0"></a>
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/Lorikeet-Security/lory-cli/main/docs/demo/demo-v130.gif" alt="lory CLI v1.3.1 help, commands, and flags" width="800" />
</p>

---

## Workflow Overview

```mermaid
flowchart LR
    Dev["Developer / CI / AI Agent"] --> Auth["lory login (Talon SSO / API Key)"]
    Dev --> Code["lory review / diff / fix"]
    Dev --> Web["lory scan https://app.example.com"]
    Code --> Triage["lory findings & lory retest"]
    Web --> Triage
    Triage --> Export["lory export (SARIF / JSON / PDF / SOC 2 / Badge)"]
    Dev --> MCP["lory mcp serve (Claude Code / Cursor)"]
```

---

## Documentation Index

| Page | Covers |
| :--- | :--- |
| [**CLI Reference**](CLI-Reference) | Complete reference for `findings`, `export` (PDF, SARIF, SOC 2, JSON), `retest`, `diff`, `token`, `auth`, `chat`, `request-review`, flags & env vars |
| [**Architecture**](Architecture) | Dual-mode local + cloud engine, Go package layout, and sequence diagrams |
| [**Authentication**](Authentication) | Talon OAuth 2.0 PKCE loopback login, `LORIKEET_TOKEN`, keychain/file storage & refresh |
| [**AI Code Review**](AI-Code-Review) | Real-time SSE code reviews across 25+ languages, AST parsing, CWE mapping & `--fix` |
| [**PTaaS Web Scanning**](PTaaS-Web-Scanning) | Active & passive web scanning, security score calculation, and audit checks |
| [**Trust Badges**](Trust-Badges) | Dual-tone shield & SaaS pill badges (`VERIFIED`, `PASSED`, `AUDITED`) in SVG/HTML/Markdown |
| [**MCP Integration**](MCP-Integration) | `lory mcp serve` stdio server setup for Claude Code, Cursor & agent sidecars |
| [**CI/CD Pipelines**](CI-CD) | GitHub Actions, GitLab CI, `--fail-on`, and SARIF 2.1.0 security tab uploads |

---

## Quickstart

### 1. Install

```bash
# Quick install script (Linux & macOS)
curl -fsSL https://raw.githubusercontent.com/Lorikeet-Security/lory-cli/main/install.sh | bash
```

```bash
# Or via Go
go install github.com/Lorikeet-Security/lory-cli/cmd/lory@latest
```

```bash
lory version
# Output: lory version 1.3.1 (Lorikeet Security AI Reviewer)
```

> [!TIP]
> Pre-compiled static binaries for Linux (`amd64`/`arm64`), macOS (`arm64`/`amd64`), and Windows (`amd64`) are available on the [Releases page](https://github.com/Lorikeet-Security/lory-cli/releases/tag/v1.3.1) with SHA-256 verification in `checksums.txt`.

### 2. Five-Minute Workflow

```bash
# 1. Authenticate via Talon SSO (or set LORIKEET_TOKEN)
lory login

# 2. Verify active session & organization
lory whoami

# 3. Review code (or only staged/changed files in git)
lory review .
lory diff --staged

# 4. Auto-apply verified patches and retest a finding
lory fix .
lory retest <finding-id>

# 5. Scan a live web endpoint & generate exports / badges
lory scan https://staging.example.com
lory export --format pdf
lory badge staging.example.com --style=shield --theme=dark
```

---

## Feature Matrix

| Capability | Local / Air-Gapped | Platform Connected |
| :--- | :---: | :---: |
| **AST & Pattern Matching (25+ languages)** | ✅ Included | ✅ Included |
| **CWE Classification & Triage** | ✅ Included | ✅ Real-time SSE |
| **In-Place Auto-Fix (`lory fix`)** | ✅ Built-in templates | ✅ Lory AI Patches |
| **Git Diff Review (`lory diff`)** | ✅ Included | ✅ Included |
| **PTaaS Web Audit (`lory scan <url>`)** | — | ✅ Full web audit |
| **Findings Stream & Retest (`findings`, `retest`)** | — | ✅ Live triage & replay |
| **Exports (`sarif`, `json`, `pdf`, `soc2`, `badge`)** | ✅ Local SARIF/JSON/PDF/SVG | ✅ Attested packs |
| **MCP Stdio Server (`lory mcp serve`)** | ✅ Included | ✅ Included |
