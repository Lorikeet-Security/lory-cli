<p align="center">
  <a href="https://lorikeetsecurity.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://lorikeetsecurity.com/images/lorikeet-logo-banner.png">
      <source media="(prefers-color-scheme: light)" srcset="https://lorikeetsecurity.com/images/lorikeet-logo-banner-dark.png">
      <img src="https://lorikeetsecurity.com/images/lorikeet-logo-banner.png" alt="Lorikeet Security Banner" width="460" />
    </picture>
  </a>
</p>

<p align="center">
  <strong>Autonomous AI Security Analyst & Continuous PTaaS Verification Platform</strong>
</p>

<p align="center">
  <em>Real-time AST code auditing, vulnerability auto-remediation, active PTaaS verification, and native Model Context Protocol (MCP) server.</em>
</p>

<p align="center">
  <a href="https://github.com/Lorikeet-Security/lory-cli/releases"><img src="https://img.shields.io/badge/release-v1.2.5-db6574?style=for-the-badge&logo=github&logoColor=white" alt="Release v1.2.5"></a>
  <a href="https://golang.org"><img src="https://img.shields.io/badge/Go-1.22+-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go 1.22+"></a>
  <a href="https://modelcontextprotocol.io"><img src="https://img.shields.io/badge/MCP-Compatible-ba5663?style=for-the-badge&logo=anthropic&logoColor=white" alt="MCP Compatible"></a>
  <a href="https://github.com/oasis-tcs/sarif-spec"><img src="https://img.shields.io/badge/SARIF-2.1.0-4caf50?style=for-the-badge" alt="SARIF 2.1.0"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache_2.0-2b4c7e?style=for-the-badge" alt="Apache 2.0"></a>
</p>

<p align="center">
  <img src="docs/demo/demo.gif" alt="lory review finding hardcoded secrets and command injection in a sample app" width="820" />
</p>

<p align="center">
  <strong><a href="https://lorikeetsecurity.com/talon/signup?tier=free&utm_source=github&utm_medium=readme&utm_campaign=lory-cli">Get a free Talon workspace</a></strong> (no credit card) &middot;
  <a href="#model-context-protocol-mcp-setup">Connect Talon MCP to Claude Code or Cursor</a>
</p>

---

## Overview

Lory is the command-line security analyst for the **Lorikeet Security** platform. Built in Go using the standard library `flag` package and a custom terminal UI (`pkg/tui`) with zero external dependencies, `lory` pairs static AST code analysis with active penetration testing (PTaaS) verification.

Whether run in your terminal, embedded into **Claude Code** and **Cursor** via the Model Context Protocol (MCP), or gating pull requests in CI/CD, `lory` delivers deterministic, actionable security intelligence without false-positive noise.

---

## Key Capabilities

<table align="center" width="100%">
  <tr>
    <td width="33%" align="center">
      <img src="assets/brand/lory-coding.png" width="100" alt="Lory Sitting"/><br/><br/>
      <strong>Talon OAuth SSO</strong><br/>
      RFC 7636 PKCE loopback authentication linking local CLI sessions to your Lorikeet enterprise organization.
    </td>
    <td width="33%" align="center">
      <img src="assets/brand/lory-coding.png" width="100" alt="Lory Sitting"/><br/><br/>
      <strong>AI Review & Auto-Fix</strong><br/>
      Streaming AST semantic review across 25+ languages with verified in-place vulnerability remediation.
    </td>
    <td width="33%" align="center">
      <img src="assets/brand/lory-coding.png" width="100" alt="Lory Sitting"/><br/><br/>
      <strong>PTaaS & Trust Seals</strong><br/>
      Live web target audits, 1-click exploit retesting, and cryptographic SVG trust badges for public verification.
    </td>
  </tr>
</table>

---

## Terminal Review Session

The recording at the top of this page is a real `lory review .` run against a deliberately vulnerable sample app, on the anonymous tier with no login. Re-record it with [`vhs`](https://github.com/charmbracelet/vhs) from [`docs/demo/demo.tape`](docs/demo/demo.tape).

---

## Installation & Quickstart

### Method 1: Instant Install Script (Linux & macOS)

```bash
curl -fsSL https://lorikeetsecurity.com/install.sh | bash
```

### Method 2: Go Toolchain

```bash
# Recommended: install directly as 'lory' into $GOPATH/bin
go install github.com/Lorikeet-Security/lory-cli/cmd/lory@latest

# Or install module root package (creates 'lory-cli')
go install github.com/Lorikeet-Security/lory-cli@latest
```

### Method 3: Pre-compiled Standalone Binaries (v1.2.5)

Zero external dependencies. Download and run:

| Platform | Architecture | Binary Link | Checksum (SHA-256) |
|---|---|---|---|
| **Linux** | AMD64 (x86_64) | [`lory-linux-amd64`](https://github.com/Lorikeet-Security/lory-cli/releases/download/v1.2.5/lory-linux-amd64) | [checksums.txt](checksums.txt) |
| **Linux** | ARM64 (aarch64) | [`lory-linux-arm64`](https://github.com/Lorikeet-Security/lory-cli/releases/download/v1.2.5/lory-linux-arm64) | [checksums.txt](checksums.txt) |
| **macOS** | Apple Silicon (M-series) | [`lory-darwin-arm64`](https://github.com/Lorikeet-Security/lory-cli/releases/download/v1.2.5/lory-darwin-arm64) | [checksums.txt](checksums.txt) |
| **macOS** | Intel (x86_64) | [`lory-darwin-amd64`](https://github.com/Lorikeet-Security/lory-cli/releases/download/v1.2.5/lory-darwin-amd64) | [checksums.txt](checksums.txt) |
| **Windows** | x86_64 | [`lory-windows-amd64.exe`](https://github.com/Lorikeet-Security/lory-cli/releases/download/v1.2.5/lory-windows-amd64.exe) | [checksums.txt](checksums.txt) |

### Verification

```bash
lory version
# Output: lory version 1.2.5 (Lorikeet Security AI Reviewer)
```

---

## Quickstart Guide

### 1. Authenticate with Talon OAuth SSO
No account yet? [Create a free Talon workspace](https://lorikeetsecurity.com/talon/signup?tier=free&utm_source=github&utm_medium=readme&utm_campaign=lory-cli) first (no credit card). `lory review` also works without one on the anonymous tier.

Launch secure browser authentication with cryptographic PKCE (S256) loopback:

```bash
# Interactive Talon OAuth login
lory login

# Check active session identity and permissions
lory whoami
```

### 2. Autonomous Code Review & Instant Auto-Fix
Audit your source code for critical security weaknesses and apply verified fixes in place:

```bash
# Review entire workspace with live streaming findings
lory review .

# Filter by minimum severity
lory review --min-severity=high src/

# Automatically apply verified patches directly to your files
lory fix src/db/queries.ts
```

### 3. PTaaS Endpoint Scanning & Security Verification
Audit web applications against modern security standards, TLS posture, headers, and cookie policies:

```bash
# Run comprehensive PTaaS audit on a live target
lory scan https://api.yourcompany.com

# Export audit findings to JSON
lory scan --format=json https://api.yourcompany.com
```

### 4. Git Pre-Commit Security Guard
Audit only modified or staged files before pushing to remote:

```bash
# Audit unstaged changes in working tree
lory diff

# Audit staged changes before committing
lory diff --cached
```

### 5. Compliance Evidence Packs (SARIF 2.1.0, SOC 2, PDF)
Generate compliance deliverables for auditors or CI security tabs:

```bash
# Export standard SARIF for GitHub Code Scanning
lory export --format sarif --out results.sarif

# Export audit-ready SOC 2 Type II / ISO 27001 evidence report
lory export --format soc2 --out compliance-evidence.md

# Export executive PDF report
lory export --format pdf --out executive-security-report.pdf
```

### 6. Website Trust Seals & Badges
Generate cryptographic SVG trust seals to showcase your security attestation:

```bash
# Generate footer HTML & SVG embed snippet
lory badge https://yourcompany.com

# Export dark-mode pill badge SVG
lory badge --style pill --theme dark --format svg --out lorikeet-badge.svg
```

---

## Model Context Protocol (MCP) Setup

Arm your AI pair programmers with direct access to Lorikeet Security intelligence.

1. [Create a free Talon workspace](https://lorikeetsecurity.com/talon/signup?tier=free&utm_source=github&utm_medium=readme&utm_campaign=lory-cli) and run `lory login` once.
2. Add `lory mcp serve` to your editor with one of the configs below.
3. To use Talon's hosted MCP server instead, [create an MCP token in Talon](https://lorikeetsecurity.com/talon/dashboard/mcp?utm_source=github&utm_medium=readme&utm_campaign=lory-cli).

### Claude Code Configuration (`~/.claude.json`)

```json
{
  "mcpServers": {
    "lory": {
      "command": "lory",
      "args": ["mcp", "serve"]
    }
  }
}
```

### Cursor IDE Configuration (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "lorikeet-security": {
      "command": "lory",
      "args": ["mcp", "serve"]
    }
  }
}
```

#### Available MCP Tools:
- `lory_review_file`: Real-time source file security evaluation with line-accurate CWE citations.
- `lory_scan_target`: Automated passive web application PTaaS security scan.
- `lory_explain_finding`: Detailed remediation playbooks and exploit mitigation guidance.

---

## Complete CLI Command Reference

| Command | Subcommands / Flags | Description |
|---|---|---|
| `login` | `--port`, `--api-key`, `--base-url`, `--help` | Authenticate via Talon OAuth 2.0 PKCE loopback or API key |
| `logout` | `--help` | Securely clear credentials and terminate active session |
| `whoami`, `status` | `--format=table\|json`, `--help` | Inspect current Talon identity, organization, and active token source |
| `auth` | `login`, `logout`, `whoami`, `status`, `--help` | Manage Lorikeet authentication state (defaults to `login`) |
| `review` | `[path...]`, `--format=table\|text\|json\|mcp`, `--output-mcp`, `--min-severity`, `--max-lines`, `--fail-on`, `--stream`, `--fix`, `--insecure`, `--base-url`, `--token`, `--help` | Run streaming AST AI code analysis on files or directories |
| `fix` | `[path...]`, `--format=table\|text\|json\|mcp`, `--output-mcp`, `--min-severity`, `--max-lines`, `--fail-on`, `--stream`, `--insecure`, `--base-url`, `--token`, `--help` | Review code and automatically apply suggested vulnerability fixes (`review --fix`) |
| `scan` | `<path\|url>`, `--format=table\|text\|json\|mcp`, `--output-mcp`, `--min-severity`, `--max-lines`, `--fail-on`, `--stream`, `--fix`, `--insecure`, `--base-url`, `--token`, `--help` | Dual-mode command: PTaaS web audit on URLs or code review on paths |
| `diff` | `[git-args...]`, `--cached`, `--staged`, `--fix`, `--format=table\|text\|json\|mcp`, `--output-mcp`, `--min-severity`, `--max-lines`, `--fail-on`, `--stream`, `--base-url`, `--token`, `--help` | Review modified or staged files in git diff |
| `chat` | `--repo`, `--target`, `--help` | Start interactive security terminal REPL session |
| `findings` | `--repo`, `--status`, `--severity`, `--min-severity`, `--fail-on`, `--format=table\|text\|json\|mcp`, `--output-mcp`, `--stream`, `--help` | Stream and filter discovered vulnerability findings |
| `retest` | `<finding-id>`, `--target`, `--repo`, `--insecure`, `--help` | 1-click exploit replay to verify vulnerability remediation |
| `export` | `--format=sarif\|json\|soc2\|pdf\|badge`, `--soc2`, `--out`, `--repo`, `--help` | Export compliance evidence packs and audit reports |
| `badge` | `[target]`, `--target`, `--style=pill\|shield\|seal\|minimal`, `--theme=dark\|light`, `--format=all\|html\|markdown\|svg`, `--score`, `--status`, `--out`, `--verify-url`, `--help` | Generate embeddable Lorikeet Security trust badges |
| `mcp` | `serve`, `--help` | Launch stdio Model Context Protocol server (`lory mcp serve`) |
| `token` | `set <token>`, `show`, `clear`, `--help` | Manage Lorikeet Security platform API access tokens |
| `request-review` | `<finding-id>`, `--notes`, `--help` | Show Talon escalation instructions for human security review |
| `version` | `--help` | Display CLI build version information (`-v`, `--version`) |
| `help` | - | Display top-level CLI usage and flag reference (`-h`, `--help`) |

---

## Inline Suppression Directives

Silencing intentional design choices or false positives is simple with inline comments:

```typescript
// lory-ignore  Sanitized upstream by API gateway middleware
const query = `SELECT * FROM accounts WHERE id = '${userId}'`;
```

- `lory-ignore` / `lory:ignore` (or `lory-suppress` / `lory:suppress`): Silences alerts on the current line or the immediately following line.
- `lory-ignore-next-line` / `lory:ignore-next-line` (or `lory-suppress-next-line` / `lory:suppress-next-line`): Silences alerts on the next line.
- `lory-ignore-file` / `lory:ignore-file`: Place in the first 20 lines (with `//`, `#`, `/*`, or `<!--` comment syntax) to exclude the entire file from analysis.

---

## CI/CD Pipeline Automation

### GitHub Actions Workflow (`.github/workflows/security.yml`)

```yaml
name: Lorikeet Security Gate

on:
  pull_request:
    branches: [main]
  push:
    branches: [main]

jobs:
  security-audit:
    name: Lory Code & Dependency Review
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install Lory CLI
        run: curl -fsSL https://lorikeetsecurity.com/install.sh | bash

      - name: Review Git Changes
        env:
          LORIKEET_TOKEN: ${{ secrets.LORIKEET_TOKEN }}
        run: lory diff --cached

      - name: Generate SARIF Security Report
        run: lory export --format sarif --out lory-results.sarif

      - name: Upload to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: lory-results.sarif
```

---

## Privacy & Architecture Guarantees

Lorikeet Security is designed from the ground up for strict enterprise privacy:

1. **Ephemeral Processing**: Code snippets evaluated via the cloud AI engine are processed ephemerally in-memory and are **never** logged, retained, or utilized for LLM training.
2. **Path Anonymization**: Full local paths and workspace metadata are stripped before transmission; only base filenames (e.g. `auth.ts`) are sent for language syntax context.
3. **Local SAST Offline Fallback**: When working in air-gapped environments or encountering network/transport failures (not authentication or rate-limit errors), `lory` falls back to its local deterministic rule engine (`pkg/analyzer`).
4. **Zero Telemetry**: We collect zero background telemetry, user activity metrics, or environmental identifiers.

---

## Technical Documentation

Explore deep architectural breakdowns and platform specifications in the [`docs/`](./docs/) directory:

- [**Architecture & Engine Pipeline**](./docs/Architecture.md)
- [**Talon OAuth PKCE Deep Dive**](./docs/Authentication.md)
- [**AI Code Review & AST Grammar Engine**](./docs/AI-Code-Review.md)
- [**PTaaS Security Auditing Protocol**](./docs/PTaaS-Web-Scanning.md)
- [**Trust Seal Verification & Cryptography**](./docs/Trust-Badges.md)
- [**MCP Server Specification & Tool Schemas**](./docs/MCP-Integration.md)
- [**CI/CD Headless Deployments**](./docs/CI-CD.md)

---

## Building from Source

```bash
# Clone the repository
git clone https://github.com/Lorikeet-Security/lory-cli.git
cd lory-cli

# Build standalone binary
make build

# Run test suite
go test -v ./...

# Install to system PATH
sudo make install
```

---

<p align="center">
  <strong>Engineered with precision by <a href="https://lorikeetsecurity.com">Lorikeet Security</a></strong><br/>
  <em>Securing modern codebases with hybrid AI intelligence.</em>
</p>
