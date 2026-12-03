package cmd

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/Lorikeet-Security/lory-cli/pkg/analyzer"
	"github.com/Lorikeet-Security/lory-cli/pkg/mcp"
	"github.com/Lorikeet-Security/lory-cli/pkg/retest"
	"github.com/Lorikeet-Security/lory-cli/pkg/scanner"
	"github.com/Lorikeet-Security/lory-cli/pkg/tui"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

var cwePattern = regexp.MustCompile(`(?i)CWE-\d+`)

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
		"Use /routes, /scan, /findings, /retest <id>, ask about a specific CWE (e.g. CWE-89),\n" +
		"or run 'lory mcp serve' to connect Claude Code or Cursor."
}

func RunChat(args []string) error {
	fs := flag.NewFlagSet("chat", flag.ContinueOnError)
	repoFlag := fs.String("repo", ".", "Repository path to inspect")
	targetFlag := fs.String("target", "http://localhost:3000", "Active target endpoint URL")
	if err := parseFlagsReordered(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	tui.PrintBanner()
	fmt.Printf("%sInteractive Security Terminal REPL%s\n", tui.ColorBold, tui.ColorReset)
	fmt.Println("Lory is initialized and ready to inspect source routes, scan code, replay PoCs, and explain CWEs.")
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

		fmt.Printf("\n%s\n\n", formatChatQueryResponse(line))
	}

	return nil
}
