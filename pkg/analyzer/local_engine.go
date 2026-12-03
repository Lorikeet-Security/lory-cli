package analyzer

import (
	"regexp"
	"strings"

	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

type RulePattern struct {
	Regex              *regexp.Regexp
	CWE                string
	Severity           types.Severity
	Confidence         types.Confidence
	Title              string
	Detail             string
	FixTemplate        func(match string, fullLine string) (string, string)
	FixTemplateForLang func(match string, fullLine string, lang string) (string, string)
}

func leadingIndent(line string) string {
	for i, r := range line {
		if r != ' ' && r != '\t' {
			return line[:i]
		}
	}
	return ""
}

func usesCStyleComments(lang string) bool {
	switch lang {
	case "python", "ruby", "shellscript", "powershell", "yaml", "dockerfile", "terraform", "sql", "html":
		return false
	default:
		return true
	}
}

func formatFixComment(lang, text string) string {
	switch lang {
	case "python", "ruby", "shellscript", "powershell", "yaml", "dockerfile", "terraform":
		return "# " + text
	case "sql":
		return "-- " + text
	case "html":
		return "<!-- " + text + " -->"
	default:
		return "// " + text
	}
}

func envLookupExpr(lang string) string {
	switch lang {
	case "python":
		return `os.environ.get("API_KEY")`
	case "ruby":
		return `ENV["API_KEY"]`
	case "shellscript":
		return `"${API_KEY}"`
	case "powershell":
		return `$env:API_KEY`
	case "go":
		return `os.Getenv("API_KEY")`
	case "php":
		return `getenv("API_KEY")`
	case "java", "kotlin", "scala":
		return `System.getenv("API_KEY")`
	case "csharp":
		return `Environment.GetEnvironmentVariable("API_KEY")`
	case "rust":
		return `std::env::var("API_KEY").unwrap_or_default()`
	default:
		return "process.env.API_KEY"
	}
}

func fixCredentialForLang(match, fullLine, lang string) string {
	expr := envLookupExpr(lang)
	if quoteIdx := strings.IndexAny(match, `"'`); quoteIdx != -1 {
		replacement := match[:quoteIdx] + expr
		return strings.Replace(fullLine, match, replacement, 1)
	}
	return strings.Replace(fullLine, match, expr, 1)
}

func fixJSXDangerousHTML(fullLine string) string {
	const marker = "__html:"
	idx := strings.Index(fullLine, marker)
	if idx == -1 {
		return fullLine
	}
	exprStart := idx + len(marker)
	if closeIdx := strings.Index(fullLine[exprStart:], "}}"); closeIdx != -1 {
		expr := strings.TrimSpace(fullLine[exprStart : exprStart+closeIdx])
		return fullLine[:exprStart] + " DOMPurify.sanitize(" + expr + ")" + fullLine[exprStart+closeIdx:]
	}
	return strings.Replace(fullLine, marker, "__html: DOMPurify.sanitize(", 1)
}

var localRules = []RulePattern{
	{
		Regex:      regexp.MustCompile(`(?i)(?:SELECT|INSERT|UPDATE|DELETE).*\+.*(?:req\.query|req\.body|params|request\.)`),
		CWE:        "CWE-89",
		Severity:   types.SeverityCritical,
		Confidence: types.ConfidenceHigh,
		Title:      "SQL Injection (Concatenated query)",
		Detail:     "Direct user input is concatenated into a SQL statement without parameterized query binding, allowing attackers to manipulate query logic.",
		FixTemplateForLang: func(match string, fullLine string, lang string) (string, string) {
			comment := leadingIndent(fullLine) + formatFixComment(lang, "Fix: use parameterized query")
			body := fullLine
			if usesCStyleComments(lang) {
				body = strings.Replace(fullLine, "+", "/* $1 */", 1)
			}
			return comment + "\n" + body, "Bind dynamic user input via SQL query parameters."
		},
	},
	{
		Regex:      regexp.MustCompile(`(?i)(?:exec|execSync|spawn|child_process\.exec|os\.system|subprocess\.Popen)\s*\(\s*[^)]*(?:req\.|params|args|input)`),
		CWE:        "CWE-78",
		Severity:   types.SeverityCritical,
		Confidence: types.ConfidenceHigh,
		Title:      "Remote OS Command Injection",
		Detail:     "Arbitrary shell execution spawned with unvalidated incoming request arguments, allowing remote code execution.",
		FixTemplateForLang: func(match string, fullLine string, lang string) (string, string) {
			comment := leadingIndent(fullLine) + formatFixComment(lang, "Fix: avoid shell interpolation and use fixed binary path")
			return comment + "\n" + fullLine, "Validate arguments against a strict whitelist without invoking system shell."
		},
	},
	{
		Regex:      regexp.MustCompile(`(?i)(?:api[_-]?key|secret|password|jwt_secret)\s*[:=]\s*['"][a-zA-Z0-9_\-\.]{16,}['"]`),
		CWE:        "CWE-798",
		Severity:   types.SeverityHigh,
		Confidence: types.ConfidenceHigh,
		Title:      "Hardcoded Sensitive Credential",
		Detail:     "High-entropy secret or API key committed in cleartext source file, risking credential leak.",
		FixTemplateForLang: func(match string, fullLine string, lang string) (string, string) {
			return fixCredentialForLang(match, fullLine, lang), "Store credentials in environment variables or a managed secret store."
		},
	},
	{
		Regex:      regexp.MustCompile(`(?i)(?:axios\.get|fetch|http\.get|requests\.get)\s*\(\s*(?:req\.query|req\.body|url_param|target)`),
		CWE:        "CWE-918",
		Severity:   types.SeverityHigh,
		Confidence: types.ConfidenceMedium,
		Title:      "Server-Side Request Forgery (SSRF)",
		Detail:     "Outbound network request performed to client-controlled URL parameter without IP egress restrictions or scheme validation.",
		FixTemplateForLang: func(match string, fullLine string, lang string) (string, string) {
			comment := leadingIndent(fullLine) + formatFixComment(lang, "Fix: validate URL against strict domain allowlist")
			return comment + "\n" + fullLine, "Restrict destination URLs to an approved allowlist and block internal IP ranges."
		},
	},
	{
		Regex:      regexp.MustCompile(`(?i)Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"]`),
		CWE:        "CWE-942",
		Severity:   types.SeverityMedium,
		Confidence: types.ConfidenceHigh,
		Title:      "Permissive Cross-Origin Resource Sharing (CORS)",
		Detail:     "Wildcard Access-Control-Allow-Origin allows arbitrary cross-domain web pages to read authenticated API responses.",
		FixTemplateForLang: func(match string, fullLine string, lang string) (string, string) {
			return strings.Replace(fullLine, "*", "https://app.yourdomain.com", 1), "Specify explicit trusted origins instead of wildcard *."
		},
	},
	{
		Regex:      regexp.MustCompile(`(?i)dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html:\s*(?:req\.|props\.|input|content)`),
		CWE:        "CWE-79",
		Severity:   types.SeverityHigh,
		Confidence: types.ConfidenceHigh,
		Title:      "Cross-Site Scripting (XSS) via Unsanitized DOM Sink",
		Detail:     "Raw HTML injected directly into DOM via dangerouslySetInnerHTML without DOMPurify sanitization.",
		FixTemplateForLang: func(match string, fullLine string, lang string) (string, string) {
			return fixJSXDangerousHTML(fullLine), "Sanitize HTML using DOMPurify before rendering."
		},
	},
}

// AnalyzeCodeLocally runs local SAST rules on code content
func AnalyzeCodeLocally(content, filePath string) []types.LoryFinding {
	lines := strings.Split(content, "\n")
	findings := make([]types.LoryFinding, 0)
	lang := DetectLanguage(filePath)

	if IsFileIgnored(content) || IsTestFile(filePath) {
		return findings
	}

	for lineIdx, line := range lines {
		lineNum := lineIdx + 1
		if IsLineIgnored(lines, lineNum) || isRegexDefinition(line) {
			continue
		}

		for _, rule := range localRules {
			if match := rule.Regex.FindString(line); match != "" {
				fix, fixNote := "", ""
				if rule.FixTemplateForLang != nil {
					fix, fixNote = rule.FixTemplateForLang(match, line, lang)
				} else if rule.FixTemplate != nil {
					fix, fixNote = rule.FixTemplate(match, line)
				}

				findings = append(findings, types.LoryFinding{
					Line:       lineNum,
					Severity:   rule.Severity,
					Confidence: rule.Confidence,
					Title:      rule.Title,
					Detail:     rule.Detail,
					CWE:        rule.CWE,
					Fix:        fix,
					FixNote:    fixNote,
					FilePath:   filePath,
				})
			}
		}
	}

	return findings
}
