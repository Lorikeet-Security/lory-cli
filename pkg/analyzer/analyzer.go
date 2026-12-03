package analyzer

import (
	"fmt"
	"os"
	pathpkg "path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

var (
	// Route regexes for common web frameworks
	expressRouteRegex = regexp.MustCompile(`(?:app|router)\.(get|post|put|delete|patch)\(\s*['"]([^'"]+)['"]`)
	fastapiRouteRegex = regexp.MustCompile(`@(?:app|router)\.(get|post|put|delete|patch)\(\s*['"]([^'"]+)['"]`)
	flaskRouteRegex   = regexp.MustCompile(`@(?:app|bp|blueprint)\.route\(\s*['"]([^'"]+)['"]`)
	ginRouteRegex     = regexp.MustCompile(`(?:r|router|api|v1)\.(GET|POST|PUT|DELETE|PATCH)\(\s*['"]([^'"]+)['"]`)
	nextRouteRegex    = regexp.MustCompile(`export\s+(?:async\s+)?function\s+(GET|POST|PUT|DELETE|PATCH)`)

	// Security Sink regexes
	sqliRegex       = regexp.MustCompile(`(?i)(?:SELECT|INSERT|UPDATE|DELETE).*\+.*(?:req\.query|req\.body|params|request\.)`)
	cmdExecRegex    = regexp.MustCompile(`(?i)(?:exec|execSync|spawn|child_process\.exec|os\.system|subprocess\.Popen)\s*\(\s*[^)]*(?:req\.|params|args|input)`)
	hardcodedSecret = regexp.MustCompile(`(?i)(?:api[_-]?key|secret|password|jwt_secret)\s*[:=]\s*['"][a-zA-Z0-9_\-\.]{16,}['"]`)
	ssrfRegex       = regexp.MustCompile(`(?i)(?:axios\.get|fetch|http\.get|requests\.get)\s*\(\s*(?:req\.query|req\.body|url_param|target)`)
	corsWildcard    = regexp.MustCompile(`(?i)Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"]`)
)

type AnalysisResult struct {
	RepoPath   string
	Routes     []types.EndpointRoute
	WhiteBoxPoCs []WhiteBoxFinding
	TotalFiles int
	Frameworks []string
}

type WhiteBoxFinding struct {
	Category    string
	Description string
	FilePath    string
	LineNumber  int
	Snippet     string
	Severity    types.Severity
	CWE         string
}

// IsTestFile checks if a file path belongs to tests, test fixtures, or specs
func IsTestFile(path string) bool {
	normalized := strings.ReplaceAll(path, "\\", "/")
	lower := strings.ToLower(normalized)
	base := pathpkg.Base(lower)
	return strings.HasSuffix(base, "_test.go") ||
		strings.HasSuffix(base, ".test.js") ||
		strings.HasSuffix(base, ".test.ts") ||
		strings.HasSuffix(base, ".test.jsx") ||
		strings.HasSuffix(base, ".test.tsx") ||
		strings.HasSuffix(base, ".test.mjs") ||
		strings.HasSuffix(base, ".test.cjs") ||
		strings.HasSuffix(base, ".spec.js") ||
		strings.HasSuffix(base, ".spec.ts") ||
		strings.HasSuffix(base, ".spec.jsx") ||
		strings.HasSuffix(base, ".spec.tsx") ||
		strings.HasSuffix(base, ".spec.mjs") ||
		strings.HasSuffix(base, ".spec.cjs") ||
		strings.HasPrefix(lower, "test/") ||
		strings.Contains(lower, "/test/") ||
		strings.HasPrefix(lower, "tests/") ||
		strings.Contains(lower, "/tests/") ||
		strings.HasPrefix(lower, "fixtures/") ||
		strings.Contains(lower, "/fixtures/") ||
		strings.HasPrefix(lower, "__tests__/") ||
		strings.Contains(lower, "/__tests__/")
}

func isRegexDefinition(line string) bool {
	trimmed := strings.TrimSpace(line)
	return strings.Contains(line, "regexp.MustCompile") ||
		strings.Contains(line, "regexp.Compile") ||
		strings.Contains(line, "RegExp(") ||
		strings.HasPrefix(trimmed, "//") ||
		strings.HasPrefix(trimmed, "/*") ||
		strings.HasPrefix(trimmed, "*") ||
		strings.HasPrefix(trimmed, "#")
}

type FindingCallback func(wb WhiteBoxFinding, route *types.EndpointRoute)

// AnalyzeRepository parses source code files to build AST and route maps
func AnalyzeRepository(repoPath string) (*AnalysisResult, error) {
	return AnalyzeRepositoryStream(repoPath, nil)
}

// AnalyzeRepositoryStream parses source code files to build AST and route maps, optionally emitting findings as files are processed
func AnalyzeRepositoryStream(repoPath string, onFinding FindingCallback) (*AnalysisResult, error) {
	absPath, err := filepath.Abs(repoPath)
	if err != nil {
		return nil, err
	}

	result := &AnalysisResult{
		RepoPath:     absPath,
		Routes:       make([]types.EndpointRoute, 0),
		WhiteBoxPoCs: make([]WhiteBoxFinding, 0),
	}

	frameworkSet := make(map[string]bool)

	ignoredDirs := map[string]bool{
		".git":          true,
		"node_modules":  true,
		"vendor":        true,
		"dist":          true,
		"build":         true,
		".next":         true,
		".cache":        true,
		"venv":          true,
		".venv":         true,
		".config":       true,
		".local":        true,
		".cargo":        true,
		".rustup":       true,
		".gemini":       true,
		".npm":          true,
		".nvm":          true,
		".gradle":       true,
		".m2":           true,
		".docker":       true,
		".dotnet":       true,
		".kube":         true,
		".ssh":          true,
		"target":        true,
		"__pycache__":    true,
		".tox":          true,
		".pytest_cache": true,
		".mypy_cache":   true,
		".idea":         true,
		".vscode":       true,
	}

	homeDir, _ := os.UserHomeDir()
	if homeDir != "" && absPath == homeDir {
		ignoredDirs["Desktop"] = true
		ignoredDirs["Documents"] = true
		ignoredDirs["Downloads"] = true
		ignoredDirs["Music"] = true
		ignoredDirs["Pictures"] = true
		ignoredDirs["Videos"] = true
		ignoredDirs["Development"] = true
		ignoredDirs["go"] = true
	}

	customIgnore := LoadIgnorePatterns(absPath)

	err = filepath.Walk(absPath, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return nil
		}

		relPath, _ := filepath.Rel(absPath, path)
		relSlash := filepath.ToSlash(relPath)
		if IsPathIgnored(relSlash, info.IsDir(), customIgnore) {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		if info.IsDir() {
			if ignoredDirs[info.Name()] {
				return filepath.SkipDir
			}
			return nil
		}

		lang := DetectLanguage(path)
		if lang == "" {
			return nil
		}

		result.TotalFiles++

		fileBytes, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		content := string(fileBytes)
		testCheckPath := relPath
		if relPath == "." {
			testCheckPath = path
		}
		if IsFileIgnored(content) || IsTestFile(testCheckPath) {
			return nil
		}

		isJSTS := lang == "javascript" || lang == "javascriptreact" || lang == "typescript" || lang == "typescriptreact"
		lines := strings.Split(content, "\n")
		// 1. First pass: route extraction for this file
		for lineIdx, line := range lines {
			lineNum := lineIdx + 1
			if isRegexDefinition(line) {
				continue
			}

			// Route extraction: Express / Node (JS/TS only)
			if isJSTS {
				if matches := expressRouteRegex.FindStringSubmatch(line); len(matches) > 2 {
					frameworkSet["Express.js"] = true
					result.Routes = append(result.Routes, types.EndpointRoute{
						Method:       strings.ToUpper(matches[1]),
						Path:         matches[2],
						FilePath:     relPath,
						LineNumber:   lineNum,
						Framework:    "Express.js",
						AuthRequired: strings.Contains(line, "auth") || strings.Contains(line, "protect"),
					})
				}

				// Route extraction: Next.js App Router (route.ts / route.js / route.mts / route.mjs)
				if strings.Contains(filepath.ToSlash(path), "app") && (strings.HasSuffix(path, "route.ts") || strings.HasSuffix(path, "route.js") || strings.HasSuffix(path, "route.mts") || strings.HasSuffix(path, "route.mjs")) {
					if matches := nextRouteRegex.FindStringSubmatch(line); len(matches) > 1 {
						frameworkSet["Next.js"] = true
						// Infer route path from directory
						dir := filepath.ToSlash(filepath.Dir(relPath))
						webRoute := "/" + strings.ReplaceAll(strings.TrimPrefix(dir, "app/"), "api/", "api/")
						result.Routes = append(result.Routes, types.EndpointRoute{
							Method:       matches[1],
							Path:         webRoute,
							FilePath:     relPath,
							LineNumber:   lineNum,
							Framework:    "Next.js App Router",
							AuthRequired: false,
						})
					}
				}
			}

			// Route extraction: FastAPI / Flask (Python only)
			if lang == "python" {
				if matches := fastapiRouteRegex.FindStringSubmatch(line); len(matches) > 2 {
					frameworkSet["FastAPI"] = true
					result.Routes = append(result.Routes, types.EndpointRoute{
						Method:       strings.ToUpper(matches[1]),
						Path:         matches[2],
						FilePath:     relPath,
						LineNumber:   lineNum,
						Framework:    "FastAPI",
						AuthRequired: strings.Contains(line, "Depends(get_current_user)"),
					})
				}
				if matches := flaskRouteRegex.FindStringSubmatch(line); len(matches) > 1 {
					frameworkSet["Flask"] = true
					method := "GET"
					upperLine := strings.ToUpper(line)
					for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
						if strings.Contains(upperLine, m) {
							method = m
							break
						}
					}
					result.Routes = append(result.Routes, types.EndpointRoute{
						Method:       method,
						Path:         matches[1],
						FilePath:     relPath,
						LineNumber:   lineNum,
						Framework:    "Flask",
						AuthRequired: strings.Contains(line, "login_required"),
					})
				}
			}

			// Route extraction: Go Gin (Go only)
			if lang == "go" {
				if matches := ginRouteRegex.FindStringSubmatch(line); len(matches) > 2 {
					frameworkSet["Gin (Go)"] = true
					result.Routes = append(result.Routes, types.EndpointRoute{
						Method:       strings.ToUpper(matches[1]),
						Path:         matches[2],
						FilePath:     relPath,
						LineNumber:   lineNum,
						Framework:    "Gin",
						AuthRequired: strings.Contains(line, "AuthMiddleware"),
					})
				}
			}
		}

		// 2. Second pass: vulnerability sink detection for this file
		for lineIdx, line := range lines {
			lineNum := lineIdx + 1

			// Vulnerability Sink detection (skip regex definitions, test files, and ignored lines)
			if isRegexDefinition(line) || IsTestFile(testCheckPath) || IsLineIgnored(lines, lineNum) {
				continue
			}

			emitFinding := func(wb WhiteBoxFinding) {
				result.WhiteBoxPoCs = append(result.WhiteBoxPoCs, wb)
				if onFinding != nil {
					var matchedRoute *types.EndpointRoute
					closestLine := -1
					for i := range result.Routes {
						r := &result.Routes[i]
						if r.FilePath == relPath && r.LineNumber <= lineNum {
							if r.LineNumber > closestLine {
								closestLine = r.LineNumber
								matchedRoute = r
							}
						}
					}
					onFinding(wb, matchedRoute)
				}
			}

			// Vulnerability Sink: SQL Injection
			if sqliRegex.MatchString(line) {
				emitFinding(WhiteBoxFinding{
					Category:    "SQL Injection (Concatenated query)",
					Description: "Direct user input interpolated into dynamic SQL statement without parameterized query binding",
					FilePath:    relPath,
					LineNumber:  lineNum,
					Snippet:     strings.TrimSpace(line),
					Severity:    types.SeverityCritical,
					CWE:         "CWE-89",
				})
			}

			// Vulnerability Sink: Command Injection
			if cmdExecRegex.MatchString(line) {
				emitFinding(WhiteBoxFinding{
					Category:    "Remote OS Command Injection",
					Description: "Arbitrary shell execution spawned with unvalidated incoming request arguments",
					FilePath:    relPath,
					LineNumber:  lineNum,
					Snippet:     strings.TrimSpace(line),
					Severity:    types.SeverityCritical,
					CWE:         "CWE-78",
				})
			}

			// Vulnerability Sink: Hardcoded Credential
			if hardcodedSecret.MatchString(line) && !IsTestFile(testCheckPath) {
				emitFinding(WhiteBoxFinding{
					Category:    "Hardcoded Sensitive Credential",
					Description: "High-entropy secret or API key committed in cleartext source file",
					FilePath:    relPath,
					LineNumber:  lineNum,
					Snippet:     strings.TrimSpace(line),
					Severity:    types.SeverityHigh,
					CWE:         "CWE-798",
				})
			}

			// Vulnerability Sink: SSRF
			if ssrfRegex.MatchString(line) {
				emitFinding(WhiteBoxFinding{
					Category:    "Server-Side Request Forgery (SSRF)",
					Description: "Server performs outbound network requests to client-controlled URL parameter without IP egress restrictions",
					FilePath:    relPath,
					LineNumber:  lineNum,
					Snippet:     strings.TrimSpace(line),
					Severity:    types.SeverityHigh,
					CWE:         "CWE-918",
				})
			}

			// Vulnerability Sink: Permissive CORS
			if corsWildcard.MatchString(line) {
				emitFinding(WhiteBoxFinding{
					Category:    "Permissive Cross-Origin Resource Sharing (CORS)",
					Description: "Wildcard Access-Control-Allow-Origin configured allowing cross-domain data exfiltration",
					FilePath:    relPath,
					LineNumber:  lineNum,
					Snippet:     strings.TrimSpace(line),
					Severity:    types.SeverityMedium,
					CWE:         "CWE-942",
				})
			}
		}

		return nil
	})

	if err != nil {
		return nil, fmt.Errorf("scan walk error: %w", err)
	}

	for f := range frameworkSet {
		result.Frameworks = append(result.Frameworks, f)
	}

	return result, nil
}
