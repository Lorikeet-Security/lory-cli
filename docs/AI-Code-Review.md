# AI Code Review & Auto-Remediation

`lory review` and `lory fix` provide deep static and dynamic security analysis of application source code using Lorikeet Security's real-time AI security analyst.

---

## 1. Running an AI Code Review (`lory review`)

Analyze single files, folders, or entire repositories:

```bash
# Review current directory
lory review .

# Review specific directory or file
lory review src/auth/login.ts

# Review multiple targets
lory review cmd/ api/ pkg/
```

### Flags & Options
| Flag | Description | Default |
| :--- | :--- | :--- |
| `--fix` | Automatically apply suggested code fixes to files | `false` |
| `--stream` | Stream findings in real-time as they arrive | `true` |
| `--min-severity` | Minimum severity threshold: `info`, `low`, `medium`, `high`, `critical` | `low` |
| `--fail-on` | Exit non-zero if any finding meets or exceeds severity: `none`, `info`, `low`, `medium`, `high`, `critical` | `""` (fails on any finding when `CI` env var is set) |
| `--max-lines` | Maximum line count for a file before skipping | `1500` |
| `--format` | Output format: `table`, `text`, `json`, or `mcp` | `table` |
| `--output-mcp` | Alias for `--format=mcp` (outputs findings in MCP resource format) | `false` |
| `--insecure` | Skip TLS certificate verification | `false` |
| `--base-url` | Lorikeet platform endpoint | `https://lorikeetsecurity.com` |
| `--token` | Lorikeet token override | Stored session |

---

## 2. Real-Time Streaming Server-Sent Events (SSE)

When connected to the Lorikeet Security platform, `lory review` connects to:
```text
POST /ptaas/ajax/lory-code-review.php
Accept: text/event-stream
```

### Protocol Mechanics
1. Code chunks are submitted with language and line context metadata.
2. The server processes code through the Lory ReAct multi-agent security orchestrator.
3. As vulnerabilities are synthesized, findings are pushed down the SSE connection as `data: {...}` events.
4. The CLI TUI immediately renders each finding in real time with an animated spinner, preventing long wait times on large files.

### Finding Schema (`--format json`)
```json
{
  "total_findings": 1,
  "findings": [
    {
      "id": "LOR-0001",
      "file_path": "src/db/users.py",
      "line": 42,
      "end_line": 42,
      "severity": "critical",
      "title": "SQL Injection in User Query Handler",
      "detail": "Vulnerability sink detected: SQL Injection with unparameterized input.",
      "confidence": "high",
      "cwe": "CWE-89",
      "fix": "query = \"SELECT * FROM users WHERE email = %s\"\ncursor.execute(query, (user_input,))",
      "fix_note": "Use parameterized queries with prepared statements."
    }
  ],
  "results": [
    {
      "FilePath": "src/db/users.py",
      "Language": "python",
      "Lines": 55,
      "Findings": [...]
    }
  ]
}
```

---

## 3. In-Place Code Auto-Fixes (`lory fix`)

The `lory fix` command executes an AI code review and automatically applies verified remediation patches directly to the source files on disk:

```bash
# Automatically fix vulnerabilities across the project
lory fix .

# Fix a specific file
lory fix src/handlers/auth.go
```

`lory fix` is equivalent to running `lory review --fix`.

### How Auto-Fixes Work
1. `lory` extracts the line range containing the vulnerability.
2. It verifies that the existing snippet matches the expected AST node.
3. Performs atomic replacement of the vulnerable snippet with the synthesized patch.
4. Preserves surrounding indentation, line breaks, and unrelated comments.
5. Prints a unified diff summary of all applied modifications.

---

## 4. Git Diff Reviews (`lory diff`)

Evaluate only files and lines modified in your local working tree or between git commits:

```bash
# Review uncommitted working tree changes
lory diff

# Review staged changes
lory diff --cached

# Review changes against main branch
lory diff origin/main...HEAD
```

This is ideal for pre-commit hooks, pull request validation, and rapid local iteration.

---

## 5. Supported Languages & Frameworks

`lory` natively understands 25+ programming languages and frameworks:

- **Web & Backend**: Go, TypeScript, JavaScript, Python, Rust, Java, C#, PHP, Ruby, Kotlin, Swift
- **Systems**: C, C++, Zig
- **Frontend Frameworks**: React, Vue, Next.js, Svelte, Angular
- **Infrastructure & Config**: Terraform, Dockerfile, Kubernetes YAML, GitHub Actions YAML, CloudFormation, Helm

---

## 6. Inline Vulnerability Suppressions

If a specific finding is an accepted risk or known false positive, you can suppress it directly in source code using comments with `//`, `#`, `/*`, or `<!--` prefixes (case-insensitive):

### Single-Line & Next-Line Suppression
`lory-ignore`, `lory:ignore`, `lory-suppress`, `lory:suppress`, `lory-ignore-next-line`, `lory:ignore-next-line`, `lory-suppress-next-line`, and `lory:suppress-next-line` suppress findings on the **same line** or the **immediately following line** (any text after the directive serves as the justification note):
```python
# lory:ignore CWE-89 User input is sanitized by custom WAF middleware
query = f"SELECT * FROM logs WHERE tag = '{tag}'"
```

```javascript
const markup = getTrustedAdminMarkup(); // lory-ignore XSS reviewed by security team
```

### File-Level Suppression
Place `lory-ignore-file` or `lory:ignore-file` anywhere in the **first 20 lines** of a file to exclude the entire file from analysis:
```javascript
// lory-ignore-file Synthetic fixtures used by unit tests
```

### Global Ignore File (`.loryignore`)
Create a `.loryignore` file in the root of your repository:
```text
# Ignore generated code and vendor libraries
vendor/
node_modules/
dist/
*.min.js

# Ignore specific test suites
test/fixtures/vulnerable_samples/
```
