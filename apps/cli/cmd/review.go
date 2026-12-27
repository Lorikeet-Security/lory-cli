package cmd

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/Lorikeet-Security/lory-cli/pkg/auth"
	"github.com/Lorikeet-Security/lory-cli/pkg/client"
	"github.com/Lorikeet-Security/lory-cli/pkg/reviewer"
	"github.com/Lorikeet-Security/lory-cli/pkg/tui"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

func RunReview(args []string) error {
	fs := flag.NewFlagSet("review", flag.ContinueOnError)
	common := registerCommonScanFlags(fs, "table")
	fixFlag := fs.Bool("fix", false, "Automatically apply suggested Lory quick fixes to source files")
	insecureFlag := fs.Bool("insecure", false, "Skip TLS certificate verification")
	if err := parseFlagsReordered(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := common.validate(); err != nil {
		return err
	}

	targets := fs.Args()
	if len(targets) == 0 {
		targets = []string{"."}
	}

	if common.Format == "table" {
		tui.PrintBanner()
	}

	token := common.Token
	if token == "" {
		token = auth.GetToken()
	}

	cfg := types.ReviewConfig{
		BaseURL:      common.BaseURL,
		Token:        token,
		MinSeverity:  types.Severity(common.MinSeverity),
		Stream:       common.Stream,
		ApplyFixes:   *fixFlag,
		MaxFileLines: common.MaxLines,
		Format:       common.Format,
	}

	loryCli := client.NewLoryClient(cfg.BaseURL, cfg.Token)
	if *insecureFlag {
		loryCli.HTTPClient.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		}
	}

	ctx := context.Background()
	totalFindings := 0
	findingIdx := 1
	allFindings := make([]types.LoryFinding, 0)
	allResults := make([]reviewer.FileReviewResult, 0)
	var targetErrs []error

	if common.Format == "table" {
		fmt.Printf("%sLory AI Code Review%s\n", tui.ColorBold, tui.ColorReset)
		fmt.Printf("Endpoint:  %s%s%s\n", tui.ColorCyan, loryCli.BaseURL+client.ReviewEndpoint, tui.ColorReset)
		if token != "" {
			fmt.Printf("Auth:      %sActive Access Token (Higher Rate Limit)%s\n", tui.ColorGreen, tui.ColorReset)
		} else {
			fmt.Printf("Auth:      %sAnonymous Tier (Run 'lory token set' to add token)%s\n", tui.ColorDim, tui.ColorReset)
		}
		fmt.Println()
	}

	for _, target := range targets {
		if common.Format == "table" {
			tui.Spin(fmt.Sprintf("Reviewing %s with Lory...", target), 200)
		}

		results, err := reviewer.ReviewPath(ctx, target, cfg, loryCli, func(f types.LoryFinding) {
			if common.Format == "table" && cfg.Stream {
				tui.RenderLoryFinding(f, findingIdx)
				findingIdx++
			}
		})

		if err != nil {
			fmt.Fprintf(os.Stderr, "%sError reviewing %s:%s %v\n", tui.ColorRed, target, tui.ColorReset, err)
			targetErrs = append(targetErrs, fmt.Errorf("%s: %w", target, err))
			continue
		}

		for _, res := range results {
			totalFindings += len(res.Findings)
			allFindings = append(allFindings, res.Findings...)
			allResults = append(allResults, res)
			if common.Format == "table" && !cfg.Stream {
				for _, f := range res.Findings {
					tui.RenderLoryFinding(f, findingIdx)
					findingIdx++
				}
			}
		}
	}

	switch common.Format {
	case "mcp":
		if err := printReviewMCP(targets[0], totalFindings, allFindings); err != nil {
			return err
		}
	case "json":
		if err := printReviewJSON(totalFindings, allFindings, allResults); err != nil {
			return err
		}
	case "text":
		if totalFindings == 0 {
			fmt.Println("0 findings detected.")
		} else {
			for i, f := range allFindings {
				cwePart := ""
				if f.CWE != "" {
					cwePart = " (" + f.CWE + ")"
				}
				fmt.Printf("%d. [%s] %s%s - %s:%d\n", i+1, strings.ToUpper(string(f.Severity)), f.Title, cwePart, f.FilePath, f.Line)
				if f.Detail != "" {
					fmt.Printf("   %s\n", f.Detail)
				}
			}
			fmt.Printf("%d finding(s) detected.\n", totalFindings)
		}
	case "table":
		fmt.Printf("\n%sReview Complete:%s %d finding(s) detected.\n", tui.ColorBold, tui.ColorReset, totalFindings)
		if *fixFlag {
			fmt.Printf("%s✔ Applied all available quick fixes!%s\n", tui.ColorGreen, tui.ColorReset)
		} else if totalFindings > 0 {
			fmt.Printf("%sTip:%s Run with %s--fix%s to apply Lory's quick fixes directly to your code.\n\n", tui.ColorCyan, tui.ColorReset, tui.ColorYellow, tui.ColorReset)
		}
	}

	if len(targetErrs) > 0 {
		return errors.Join(targetErrs...)
	}

	severities := make([]types.Severity, 0, len(allFindings))
	for _, f := range allFindings {
		severities = append(severities, f.Severity)
	}
	return checkFailOnGate(common.FailOn, severities, true, "lory review")
}

func RunFix(args []string) error {
	newArgs := append([]string{"--fix"}, args...)
	return RunReview(newArgs)
}

func RunToken(args []string) error {
	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: lory token [set <token>|clear|show]\n\nManage Lorikeet/Lory access token for higher rate limits.\n")
		fs.PrintDefaults()
	}
	if err := parseFlagsReordered(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	pos := fs.Args()
	if len(pos) == 0 {
		token := auth.GetToken()
		if token == "" {
			fmt.Println("No access token set. Running on anonymous tier (30 requests/min).")
			fmt.Println("Run 'lory token set <token>' to configure your Lorikeet token.")
		} else {
			masked := token
			if len(token) > 8 {
				masked = token[:4] + strings.Repeat("*", len(token)-8) + token[len(token)-4:]
			}
			fmt.Printf("Active Lory Token: %s\n", masked)
		}
		return nil
	}

	sub := pos[0]
	switch sub {
	case "set":
		if len(pos) < 2 {
			return fmt.Errorf("missing token. Usage: lory token set <lkmcp_...>")
		}
		tok := pos[1]
		if err := auth.SetToken(tok); err != nil {
			return fmt.Errorf("failed to save token: %w", err)
		}
		fmt.Printf("%s✔ Token saved successfully!%s Higher rate limits are now enabled.\n", tui.ColorGreen, tui.ColorReset)
	case "clear":
		if err := auth.ClearToken(); err != nil {
			return fmt.Errorf("failed to clear token: %w", err)
		}
		fmt.Printf("%s✔ Token removed.%s Reverted to anonymous tier.\n", tui.ColorGreen, tui.ColorReset)
	case "show":
		tok := auth.GetToken()
		if tok == "" {
			fmt.Println("No token set.")
		} else {
			fmt.Printf("Token: %s\n", tok)
		}
	default:
		return fmt.Errorf("unknown token command: %s (choose set, clear, show)", sub)
	}
	return nil
}

func parseTalonFindingRef(raw string, explicitType string) (findingID int, findingType string, displayID string, ok bool) {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)

	if !strings.HasPrefix(trimmed, "0") {
		if n, err := strconv.Atoi(trimmed); err == nil && n > 0 {
			ft := strings.ToLower(strings.TrimSpace(explicitType))
			if ft == "" {
				ft = "pentest"
			}
			return n, ft, trimmed, true
		}
	}

	for _, p := range []struct {
		prefix string
		ftype  string
	}{
		{"pentest-", "pentest"},
		{"lory-", "lory"},
		{"engagement-", "lory"},
		{"asm-", "lory"},
	} {
		if strings.HasPrefix(lower, p.prefix) {
			rest := strings.TrimPrefix(lower, p.prefix)
			if n, err := strconv.Atoi(rest); err == nil && n > 0 {
				ft := strings.ToLower(strings.TrimSpace(explicitType))
				if ft == "" {
					ft = p.ftype
				}
				return n, ft, trimmed, true
			}
		}
	}

	norm := strings.ToUpper(trimmed)
	if !strings.HasPrefix(norm, "LOR-") {
		norm = "LOR-" + norm
	}
	return 0, "", norm, false
}

func talonFindingDashboardURL(baseURL, findingRef string) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = client.DefaultBaseURL
	}
	return base + "/talon/dashboard/findings?finding=" + url.QueryEscape(findingRef)
}

func RunRequestReview(args []string) error {
	fs := flag.NewFlagSet("request-review", flag.ContinueOnError)
	notesFlag := fs.String("notes", "", "Additional context or developer notes for the Lorikeet assessment team")
	baseURLFlag := fs.String("base-url", client.DefaultBaseURL, "Talon API base URL")
	tokenFlag := fs.String("token", "", "Lorikeet/Talon API token (overrides saved token)")
	typeFlag := fs.String("type", "", "Talon finding store type: pentest or lory")
	if err := parseFlagsReordered(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	remaining := fs.Args()
	if len(remaining) == 0 {
		return fmt.Errorf("missing finding ID. Usage: lory request-review <finding-id> [--notes '...']")
	}

	numericID, findingType, findingID, isTalonRef := parseTalonFindingRef(remaining[0], *typeFlag)
	dashboardURL := talonFindingDashboardURL(*baseURLFlag, findingID)

	token := strings.TrimSpace(*tokenFlag)
	if token == "" {
		token = auth.GetToken()
	}

	tui.PrintBanner()
	fmt.Printf("%sHuman Security Review Escalation%s\n", tui.ColorBold, tui.ColorReset)
	fmt.Printf("• Finding ID:  %s%s%s\n", tui.ColorCyan, findingID, tui.ColorReset)
	if *notesFlag != "" {
		fmt.Printf("• Notes:       %s\n", *notesFlag)
	}
	fmt.Printf("• Talon URL:   %s%s%s\n", tui.ColorCyan, dashboardURL, tui.ColorReset)
	fmt.Println()

	if token != "" && isTalonRef {
		loryCli := client.NewLoryClient(*baseURLFlag, token)
		res, err := loryCli.RequestRetest(context.Background(), numericID, findingType, *notesFlag)
		if err != nil {
			fmt.Printf("%s✗ Talon escalation request failed:%s %v\n", tui.ColorRed, tui.ColorReset, err)
			fmt.Printf("You can also review or escalate %s directly in Talon:\n  %s%s%s\n\n", findingID, tui.ColorCyan, dashboardURL, tui.ColorReset)
			return err
		}

		if res.AlreadyOpen {
			fmt.Printf("%s• Open review/retest request already exists%s (Request #%d, Status: %s)\n", tui.ColorYellow, tui.ColorReset, res.RequestID, res.Status)
		} else {
			fmt.Printf("%s✔ Submitted review/retest request #%d%s (Status: %s)\n", tui.ColorGreen, res.RequestID, tui.ColorReset, res.Status)
		}
		if res.FindingTitle != "" {
			fmt.Printf("  Finding: %s\n", res.FindingTitle)
		}
		if res.Message != "" {
			fmt.Printf("  %s\n", res.Message)
		}
		fmt.Println()
		return nil
	}

	if token == "" {
		fmt.Println("No Talon access token configured. Run 'lory login' or 'lory token set <token>' to submit requests from the CLI.")
	} else {
		fmt.Printf("Finding %s is a local CLI finding ID; Talon MCP retest/review requests require a Talon finding ID (e.g. pentest-42 or 42).\n", findingID)
	}
	fmt.Printf("Please submit or escalate %s via the Talon web dashboard:\n  %s%s%s\n\n", findingID, tui.ColorCyan, dashboardURL, tui.ColorReset)

	return fmt.Errorf("human review escalation for %s requires an authenticated Talon finding ID or the Talon web dashboard (%s)", findingID, dashboardURL)
}
