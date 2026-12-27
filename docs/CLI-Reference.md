# Complete CLI Reference (`v1.3.1`)

Every command, subcommand, flag, and environment variable supported by `lory`.

---

## Command Directory

| Command | Description | Doc / Details |
| :--- | :--- | :--- |
| `lory login` | Interactive Talon OAuth 2.0 PKCE login (or `--api-key`) | [Authentication](Authentication) |
| `lory logout` | Clear active session credentials | [Authentication](Authentication) |
| `lory whoami` / `status` | Show active user, organization, and token source | [Authentication](Authentication) |
| `lory auth <subcmd>` | Manage authentication state (`login`, `logout`, `status`) | [Authentication](Authentication) |
| `lory token <subcmd>` | Manage API/access token (`set`, `clear`, `show`) | [Token Management](#token-management) |
| `lory review [path...]` | Run AI + AST code review on files or directories | [AI Code Review](AI-Code-Review) |
| `lory diff [git-args...]` | Review only changed files in `git diff` (`--staged`/`--cached`) | [Git Diff Review](#git-diff-review) |
| `lory fix [path...]` | Review code and automatically apply suggested patches | [AI Code Review](AI-Code-Review) |
| `lory scan <path\|url>` | Run code review on a path or PTaaS web scan on a URL | [PTaaS Web Scanning](PTaaS-Web-Scanning) |
| `lory findings` | Stream active, verified vulnerabilities and triage state | [Findings & Triage](#findings--triage) |
| `lory retest <finding-id>` | Replay/retest a finding to verify a patch resolved it | [Retest Verification](#retest-verification) |
| `lory export` | Export SARIF 2.1.0, JSON, PDF, SOC 2 pack, or Trust Badge | [Export Formats](#export-formats) |
| `lory badge [target]` | Generate `Secured by Lorikeet Security` SVG/HTML/MD badge | [Trust Badges](Trust-Badges) |
| `lory mcp serve` | Launch Model Context Protocol stdio server | [MCP Integration](MCP-Integration) |
| `lory chat` | Interactive security REPL session (local context) | [Interactive Chat](#interactive-chat) |
| `lory request-review <id>` | Escalate a finding to the Lorikeet human team | [Human Review Escalation](#human-review-escalation) |
| `lory version` | Print CLI version (`v1.3.1`) | — |
| `lory help` | Show CLI help screen | — |

---

## Git Diff Review

Review only files touched in your working tree or staged index—ideal for pre-commit hooks and PRs:

```bash
# Unstaged changes
lory diff

# Staged changes only (pre-commit)
lory diff --staged

# Compare against main branch and fail CI on high/critical
lory diff main...HEAD --fail-on high --format sarif
```

---

## Findings & Triage

Stream active, verified vulnerabilities and triage status from your Talon workspace:

```bash
# Table of open/verified findings
lory findings

# Machine-readable JSON or MCP output
lory findings --format json
lory findings --min-severity high --format mcp
```

---

## Retest Verification

Verify whether a patch actually fixed a reported finding with 1-click replay testing:

```bash
lory retest <finding-id>
lory retest <finding-id> --insecure   # skip TLS verification for local/staging targets
```

---

## Export Formats

`lory export` supports five deliverable formats with zero external runtime dependencies (including pure-Go binary PDF generation):

```bash
lory export --format sarif   # SARIF 2.1.0 for GitHub Code Scanning / GitLab
lory export --format json    # Normalized JSON report
lory export --format pdf     # Pure-Go executive PDF report
lory export --format soc2    # SOC 2 evidence pack
lory export --format badge   # Trust badge (uses AUDITED/PASSED/VERIFIED status)
```

---

## Token Management

Manage headless tokens independently of interactive OAuth SSO:

```bash
lory token set <token>   # Persist token locally
lory token show          # Inspect active token source
lory token clear         # Remove stored token
```

Environment variable override (highest priority for CI/CD):

```bash
export LORIKEET_TOKEN="lk_live_..."
```

---

## Global Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--format <fmt>` | `table` | Output format (`table`, `text`, `json`, `mcp`, `sarif`, `pdf`, `soc2`, `badge`, `html`, `markdown`, `svg`, `all`) |
| `--min-severity <lvl>` | `low` | Minimum severity (`info`, `low`, `medium`, `high`, `critical`) |
| `--fail-on <lvl>` | `none` | Exit non-zero if findings meet/exceed severity |
| `--fix` | `false` | Apply suggested patches in-place |
| `--stream` | `true` | Stream findings in real time via SSE |
| `--max-lines <n>` | `1500` | Maximum lines per source file before skipping |
| `--cached`, `--staged` | `false` | Review staged git changes (`lory diff`) |
| `--insecure` | `false` | Skip TLS verification on `scan` / `retest` |
| `--base-url <url>` | `https://lorikeetsecurity.com` | Lorikeet platform base URL |
| `--token <token>` | `$LORIKEET_TOKEN` | Explicit access token |
| `--api-key <key>` | — | Headless API key for `lory login` |
| `--port <port>` | `54321` | Local loopback callback port for PKCE SSO |
| `--output-mcp` | `false` | Alias for `--format mcp` |
| `-h`, `--help` | — | Show command help |
