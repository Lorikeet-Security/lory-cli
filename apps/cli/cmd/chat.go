package cmd

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Lorikeet-Security/lory-cli/pkg/analyzer"
	"github.com/Lorikeet-Security/lory-cli/pkg/auth"
	"github.com/Lorikeet-Security/lory-cli/pkg/client"
	"github.com/Lorikeet-Security/lory-cli/pkg/mcp"
	"github.com/Lorikeet-Security/lory-cli/pkg/retest"
	"github.com/Lorikeet-Security/lory-cli/pkg/scanner"
	"github.com/Lorikeet-Security/lory-cli/pkg/tui"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

var (
	cwePattern = regexp.MustCompile(`(?i)CWE-\d+`)
	urlPattern = regexp.MustCompile(`https?://[^\s]+`)
)

var explainTopicKeywords = []string{
	"sql",
	"command",
	"hard-coded",
	"hardcoded",
	"secret",
	"credential",
	"xss",
	"cross-site scripting",
	"ssrf",
	"cors",
	"encrypt",
	"cleartext",
	"csrf",
	"path traversal",
	"directory traversal",
	"idor",
	"authorization",
	"header",
	"clickjacking",
	"cookie",
	"session",
}

func formatChatQueryResponse(query string) string {
	cwe := strings.ToUpper(cwePattern.FindString(query))
	lower := strings.ToLower(query)

	matchedTopic := cwe != ""
	if !matchedTopic {
		for _, kw := range explainTopicKeywords {
			if strings.Contains(lower, kw) {
				matchedTopic = true
				break
			}
		}
	}

	if matchedTopic {
		return mcp.FormatExplanation(cwe, query)
	}

	return "Free-form AI chat is not connected to a remote LLM in the CLI.\n" +
		"Authenticate with 'lory login' or 'lory token set <token>' to query live Talon workspace findings,\n" +
		"use /routes, /scan, /findings, /retest <id>, ask about a specific CWE (e.g. CWE-89),\n" +
		"or run 'lory mcp serve' to connect Claude Code or Cursor."
}

func answerChatQuery(ctx context.Context, query, repoPath, targetURL string, loryCli *client.LoryClient) string {
	cwe := strings.ToUpper(cwePattern.FindString(query))
	lower := strings.ToLower(query)

	matchedTopic := cwe != ""
	if !matchedTopic {
		for _, kw := range explainTopicKeywords {
			if strings.Contains(lower, kw) {
				matchedTopic = true
				break
			}
		}
	}
	if matchedTopic {
		return mcp.FormatExplanation(cwe, query)
	}

	if loryCli == nil || loryCli.Token == "" {
		return formatChatQueryResponse(query)
	}

	// Live web scan request: e.g. "scan https://example.com"
	if strings.Contains(lower, "scan") {
		scanTarget := urlPattern.FindString(query)
		if scanTarget == "" && (strings.HasPrefix(targetURL, "http://") || strings.HasPrefix(targetURL, "https://")) {
			scanTarget = targetURL
		}
		if scanTarget != "" {
			res, err := loryCli.ScanWebTarget(ctx, scanTarget)
			if err != nil {
				return fmt.Sprintf("Live web scan failed for %s: %v", scanTarget, err)
			}
			var sb strings.Builder
			target := res.Target
			if target == "" {
				target = scanTarget
			}
			fmt.Fprintf(&sb, "Live Talon Web Scan (%s): Score %d/100\n", target, res.Score)
			issues := 0
			for _, cat := range res.Categories {
				for _, chk := range cat.Checks {
					if strings.EqualFold(chk.Status, "fail") || strings.EqualFold(chk.Status, "warn") {
						if issues < 10 {
							fmt.Fprintf(&sb, "- [%s] %s (%s): %s\n", strings.ToUpper(chk.Status), chk.Name, cat.Name, chk.Detail)
						}
						issues++
					}
				}
			}
			if issues == 0 {
				sb.WriteString("No web scan warnings or failures reported.")
			} else if issues > 10 {
				fmt.Fprintf(&sb, "...and %d more check(s).\n", issues-10)
			}
			return strings.TrimRight(sb.String(), "\n")
		}
	}

	// Live code review request: e.g. "review app.js"
	if strings.HasPrefix(lower, "review ") {
		fields := strings.Fields(query)
		if len(fields) >= 2 {
			relPath := fields[1]
			fullPath := relPath
			if !filepath.IsAbs(fullPath) {
				fullPath = filepath.Join(repoPath, relPath)
			}
			data, err := os.ReadFile(fullPath)
			if err != nil {
				return fmt.Sprintf("Could not read %s for review: %v", relPath, err)
			}
			resp, err := loryCli.ReviewCode(ctx, types.LoryReviewRequest{
				Code:      string(data),
				Filename:  filepath.Base(fullPath),
				StartLine: 1,
			}, nil)
			if err != nil {
				return fmt.Sprintf("Live Lory code review failed for %s: %v", relPath, err)
			}
			var sb strings.Builder
			fmt.Fprintf(&sb, "Live Lory Code Review (%s): %d finding(s)\n", relPath, len(resp.Findings))
			for i, f := range resp.Findings {
				if i >= 10 {
					fmt.Fprintf(&sb, "...and %d more finding(s).\n", len(resp.Findings)-10)
					break
				}
				fmt.Fprintf(&sb, "- [%s] L%d: %s\n", strings.ToUpper(string(f.Severity)), f.Line, f.Title)
			}
			if resp.Summary != "" {
				fmt.Fprintf(&sb, "Summary: %s\n", resp.Summary)
			}
			return strings.TrimRight(sb.String(), "\n")
		}
	}

	// Live workspace findings / status query via Talon MCP findings.search
	filter := client.TalonFindingsFilter{Limit: 10}
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		if strings.Contains(lower, sev) {
			filter.Severity = sev
			break
		}
	}
	for _, st := range []string{"open", "in_progress", "resolved", "risk_accepted"} {
		if strings.Contains(lower, st) {
			filter.Status = st
			break
		}
	}

	findings, err := loryCli.GetFindings(ctx, filter)
	if err != nil {
		return fmt.Sprintf("Could not query Talon workspace findings: %v", err)
	}

	if len(findings) == 0 {
		return "Talon workspace status: 0 matching findings found."
	}

	counts := map[string]int{}
	for _, f := range findings {
		counts[strings.ToUpper(f.Severity)]++
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "Talon workspace findings (%d returned):", len(findings))
	for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} {
		if counts[sev] > 0 {
			fmt.Fprintf(&sb, " %s=%d", sev, counts[sev])
		}
	}
	sb.WriteString("\n")
	for _, f := range findings {
		asset := f.AffectedAsset
		if asset == "" {
			asset = "workspace"
		}
		fmt.Fprintf(&sb, "- [%s] %s (%s) %s — %s\n", strings.ToUpper(f.Severity), f.Ref, f.Status, f.Title, asset)
	}
	return strings.TrimRight(sb.String(), "\n")
}

func RunChat(args []string) error {
	fs := flag.NewFlagSet("chat", flag.ContinueOnError)
	repoFlag := fs.String("repo", ".", "Repository path to inspect")
	targetFlag := fs.String("target", "http://localhost:3000", "Active target endpoint URL")
	baseURLFlag := fs.String("base-url", client.DefaultBaseURL, "Talon/Lory API base URL")
	tokenFlag := fs.String("token", "", "Lorikeet/Talon API token (overrides saved token)")
	if err := parseFlagsReordered(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	token := strings.TrimSpace(*tokenFlag)
	if token == "" {
		token = auth.GetToken()
	}
	loryCli := client.NewLoryClient(*baseURLFlag, token)

	tui.PrintBanner()
	fmt.Printf("%sInteractive Security Terminal REPL%s\n", tui.ColorBold, tui.ColorReset)
	fmt.Println("Lory is initialized and ready to inspect source routes, scan code, replay PoCs, and explain CWEs.")
	if token != "" {
		fmt.Printf("Talon Sync: %sConnected%s (live workspace findings, scan, and review enabled)\n", tui.ColorGreen, tui.ColorReset)
	}
	fmt.Printf("Type %s/help%s to see commands, or enter a CWE (e.g. CWE-89) for remediation guidance.\n", tui.ColorCyan, tui.ColorReset)
	fmt.Printf("Type %s/exit%s to return.\n\n", tui.ColorYellow, tui.ColorReset)

	targetURL := *targetFlag
	repoPath := *repoFlag
	var cachedFindings []types.VulnerabilityFinding

	scannerInput := bufio.NewScanner(os.Stdin)

	for {
		fmt.Printf("%slory>%s ", tui.ColorGreen, tui.ColorReset)
		if !scannerInput.Scan() {
			break
		}

		line := strings.TrimSpace(scannerInput.Text())
		if line == "" {
			continue
		}

		if line == "/exit" || line == "/quit" || line == "exit" || line == "quit" {
			fmt.Printf("\n%sEnding Lory session. Happy hacking!%s\n", tui.ColorCyan, tui.ColorReset)
			break
		}

		if line == "/help" {
			fmt.Printf("\n%sInteractive REPL Commands:%s\n", tui.ColorBold, tui.ColorReset)
			fmt.Println("  /scan            - Run white-box AST & runtime scan")
			fmt.Println("  /findings        - Show active findings summary")
			fmt.Println("  /retest <id>     - Execute 1-click retest for a specific finding")
			fmt.Println("  /routes          - List discovered API routes and auth guards")
			fmt.Println("  /target <url>    - Change the active target endpoint URL")
			fmt.Println("  /exit, /quit     - Close the interactive session")
			fmt.Println("  CWE-<num>        - Look up offline remediation guidance for a CWE")
			fmt.Println()
			continue
		}

		if strings.HasPrefix(line, "/target") {
			parts := strings.Fields(line)
			if len(parts) > 1 {
				targetURL = parts[1]
				fmt.Printf("%s✔ Target updated to:%s %s\n\n", tui.ColorGreen, tui.ColorReset, targetURL)
			} else {
				fmt.Printf("Current target URL: %s\n\n", targetURL)
			}
			continue
		}

		if line == "/routes" {
			tui.Spin("Analyzing codebase routes...", 200)
			res, err := analyzer.AnalyzeRepository(repoPath)
			if err != nil {
				fmt.Printf("%sError:%s %s\n\n", tui.ColorRed, tui.ColorReset, err)
				continue
			}
			fmt.Printf("\n%sDiscovered Endpoint Routes (%d):%s\n", tui.ColorBold, len(res.Routes), tui.ColorReset)
			for _, r := range res.Routes {
				authStr := "no auth"
				if r.AuthRequired {
					authStr = "protected"
				}
				fmt.Printf("  %-6s %-32s [%s] (%s:%d)\n", r.Method, r.Path, authStr, r.FilePath, r.LineNumber)
			}
			fmt.Println()
			continue
		}

		if line == "/scan" {
			tui.Spin("Executing dual-validation pentest...", 400)
			findings, analysis, err := scanner.RunScan(types.ScanConfig{
				RepoPath:  repoPath,
				TargetURL: targetURL,
			}, nil)
			if err != nil {
				fmt.Printf("%sScan error:%s %s\n\n", tui.ColorRed, tui.ColorReset, err)
				continue
			}
			cachedFindings = findings
			retest.RegisterFindings(findings)
			_ = retest.SaveFindings(repoPath, findings)
			fmt.Printf("\n%sScan finished:%s %d confirmed findings across %d routes\n", tui.ColorGreen, tui.ColorReset, len(findings), len(analysis.Routes))
			for _, f := range findings {
				fmt.Printf("  %s %s: %s (%s)\n", tui.SeverityBadge(f.Severity), f.ID, f.Title, f.Route)
			}
			fmt.Printf("\nUse %s/retest <id>%s to verify any patch.\n\n", tui.ColorCyan, tui.ColorReset)
			continue
		}

		if line == "/findings" {
			if len(cachedFindings) == 0 {
				fmt.Printf("No findings currently cached in this session. Running quick scan...\n")
				f, _, _ := scanner.RunScan(types.ScanConfig{RepoPath: repoPath, TargetURL: targetURL}, nil)
				cachedFindings = f
			}
			for _, f := range cachedFindings {
				tui.RenderFindingCard(f)
			}
			continue
		}

		if strings.HasPrefix(line, "/retest") {
			parts := strings.Fields(line)
			if len(parts) < 2 {
				fmt.Println("Usage: /retest <finding-id>")
				continue
			}
			findingID := parts[1]
			tui.Spin(fmt.Sprintf("Replaying PoC against %s...", findingID), 300)
			res, err := retest.ExecuteRetestWithOptions(findingID, targetURL, retest.RetestOptions{RepoPath: repoPath})
			if err != nil {
				fmt.Printf("%sRetest error:%s %s\n\n", tui.ColorRed, tui.ColorReset, err)
				continue
			}
			if res.Resolved {
				fmt.Printf("%s✔ %s is RESOLVED!%s (%s)\n\n", tui.ColorGreen, res.FindingID, tui.ColorReset, res.Observation)
			} else {
				fmt.Printf("%s✗ %s is STILL VULNERABLE!%s (%s)\n\n", tui.ColorRed, res.FindingID, tui.ColorReset, res.Observation)
			}
			continue
		}

		fmt.Printf("\n%s\n\n", answerChatQuery(context.Background(), line, repoPath, targetURL, loryCli))
	}

	return nil
}
