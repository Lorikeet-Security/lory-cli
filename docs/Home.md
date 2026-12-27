# Lorikeet Security CLI (`lory`) Documentation

Welcome to the comprehensive technical documentation for **`lory`**, the official command-line interface and security engineering workstation for [Lorikeet Security](https://lorikeetsecurity.com).

`lory` combines developer-first **White-Box AI Code Review** with active **PTaaS (Penetration Testing as a Service) Web Security Scanning**, live **Trust Badge generation**, and **Model Context Protocol (MCP)** server integration.

---

## Documentation Index

Explore each technical domain in detail:

| Document | Description |
| :--- | :--- |
| [**Architecture**](Architecture.md) | Architectural layout, engine pipelines, dual-mode analysis, and Mermaid sequence flows. |
| [**Authentication**](Authentication.md) | Talon OAuth 2.0 PKCE loopback login, session lifecycle, token refresh, and credentials security. |
| [**AI Code Review**](AI-Code-Review.md) | Real-time streaming SSE code reviews, AST parsing, CWE mapping, and in-place `--fix` auto-remediation. |
| [**PTaaS Web Scanning**](PTaaS-Web-Scanning.md) | Active & passive web scanning via `/ptaas/tools/scan-api.php`, security score computation, and audit checks. |
| [**Trust Badges**](Trust-Badges.md) | Cryptographic trust seals, dual-tone shield, SaaS dark/light pills, and SVG/HTML/Markdown exports. |
| [**MCP Integration**](MCP-Integration.md) | Model Context Protocol (`lory mcp serve`) stdio server for Claude Code, Cursor, and agent sidecars. |
| [**CI/CD Integration**](CI-CD.md) | Headless automation, GitHub Actions, GitLab CI, and SARIF 2.1.0 security reporting. |

---

## Quickstart

### 1. Installation

#### Standalone Binary (Linux & macOS)
```bash
curl -fsSL https://lorikeetsecurity.com/install.sh | bash
```

#### Via Go Compiler
```bash
go install github.com/Lorikeet-Security/lory-cli@latest
# Or install the `lory` binary name directly:
go install github.com/Lorikeet-Security/lory-cli/cmd/lory@latest
```

#### Verification
```bash
lory version
# Output: lory version 1.3.1 (Lorikeet Security AI Reviewer)
```

---

### 2. Five-Minute Workflow

```bash
# 1. Authenticate with Talon SSO
lory login

# 2. Verify identity & organization context
lory whoami

# 3. Review local repository with streaming findings
lory review .

# 4. Automatically apply suggested vulnerability fixes
lory fix .

# 5. Run live PTaaS Web Audit on your staging or production endpoint
lory scan https://staging.example.com

# 6. Generate a verified footer trust badge
lory badge staging.example.com --style=shield --theme=dark
```

---

## Feature Matrix

| Feature | Local Engine (Air-Gapped) | Lorikeet Platform Connected |
| :--- | :---: | :---: |
| **AST & Pattern Matching** | [PASS] Yes | [PASS] Yes |
| **CWE Classification** | [PASS] Yes | [PASS] Yes |
| **Real-Time SSE Streaming** | Offline buffer | [PASS] Real-time SSE |
| **In-Place Code Auto-Fixes** | [PASS] Built-in templates | [PASS] Lory AI Synthesized Patches |
| **PTaaS Web Audit** | [FAIL] Requires network | [PASS] Full audit via `/ptaas/tools/scan-api.php` |
| **Trust Badge Attestation** | Local SVG generation | [PASS] Cryptographically verified attestation |
| **MCP Server Mode** | [PASS] Yes | [PASS] Yes |
| **SARIF 2.1.0 Export** | [PASS] Yes | [PASS] Yes |

---

## Command Reference Summary

```text
USAGE:
  lory <command> [arguments] [flags]

COMMANDS:
  login                    Authenticate interactively via Talon SSO or with API key
  logout                   Clear active session credentials
  whoami, status           Inspect current Talon session and active token source
  auth [login|logout|...]  Manage Lorikeet authentication state
  review [path...]         Run Lory AI code review on files or directories
  scan <path|url>          Review code or run PTaaS web security scan against URL
  fix [path...]            Review code and automatically apply suggested fixes
  diff [git-args...]       Review only changed files in current git diff
  chat                     Start interactive security REPL session
  retest <finding-id>      1-click replay test to verify if a patch resolved a finding
  findings                 Stream active, verified vulnerabilities and triage state
  export                   Generate SARIF 2.1.0, JSON, PDF, badge, or SOC 2 packs
  badge [target]           Generate 'Secured by Lorikeet Security' badge for footers
  token [set|clear|show]   Manage Lorikeet/Lory access token for higher rate limits
  mcp serve                Launch Model Context Protocol stdio server for Claude Code & Cursor
  request-review <id>      Instructions for escalating finding to Lorikeet human team
  version                  Show CLI version information
  help                     Show this help screen

FLAGS:
  --api-key <key>        Lorikeet API Key for headless/automated authentication
  --port <port>          Local callback port for Talon SSO flow (default: 54321)
  --fix                  Automatically apply suggested fixes to source files
  --stream               Stream findings in real-time as they arrive (default: true)
  --min-severity <level> Minimum severity to report (info, low, medium, high, critical; default: low)
  --fail-on <level>      Exit non-zero on findings >= level (none, info, low, medium, high, critical)
  --max-lines <lines>    Maximum source file lines to analyze per file (default: 1500)
  --insecure             Skip TLS certificate verification on web scan / retest
  --cached, --staged     Review staged git index changes when running lory diff
  --base-url <url>       Lorikeet Security platform base URL (default: https://lorikeetsecurity.com)
  --token <token>        Lory access token (or set LORIKEET_TOKEN env var)
  --format <format>      Output format: table, text, json, mcp (review/diff/scan/findings);
                         sarif, json, soc2, pdf, badge (export); all, html, markdown, svg (badge)
  --output-mcp           Alias for --format mcp
  --help, -h             Show help for the command
```
