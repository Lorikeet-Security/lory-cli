package cmd

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Lorikeet-Security/lory-cli/pkg/retest"
	"github.com/Lorikeet-Security/lory-cli/pkg/reviewer"
	"github.com/Lorikeet-Security/lory-cli/pkg/scanner"
	"github.com/Lorikeet-Security/lory-cli/pkg/tui"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

func padVisible(s string, width int) string {
	visLen := utf8.RuneCountInString(tui.StripANSI(s))
	if visLen >= width {
		return s
	}
	return s + strings.Repeat(" ", width-visLen)
}

func printFindingRow(f types.VulnerabilityFinding) {
	fmt.Printf("%-10s %s %-8.1f %-12s %s %-20s\n",
		f.ID,
		padVisible(tui.SeverityBadge(f.Severity), 12),
		f.CVSS,
		f.CWE,
		padVisible(tui.StatusBadge(f.Status), 13),
		f.Method+" "+f.Route,
	)
}

func RunFindings(args []string) error {
	fs := flag.NewFlagSet("findings", flag.ContinueOnError)
	statusFlag := fs.String("status", "open", "Filter by status: open, verified, resolved, all")
	sevFlag := fs.String("severity", "", "Filter by exact severity: info, low, medium, high, critical")
	repoFlag := fs.String("repo", ".", "Repository path to inspect")
	common := registerCommonScanFlags(fs, "table")

	if err := parseFlagsReordered(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := common.validate(); err != nil {
		return err
	}

	exactSev := ""
	if *sevFlag != "" {
		normSev, err := normalizeSeverityLevel(*sevFlag)
		if err != nil {
			return fmt.Errorf("invalid --severity %q (choose info, low, medium, high, or critical)", *sevFlag)
		}
		exactSev = normSev
	}

	statusFilter := strings.ToLower(strings.TrimSpace(*statusFlag))
	switch statusFilter {
	case "open", "verified", "resolved", "retesting", "ignored", "all":
	default:
		return fmt.Errorf("invalid --status %q (choose open, verified, resolved, retesting, ignored, or all)", *statusFlag)
	}

	if common.Format == "table" {
		tui.PrintBanner()
		fmt.Printf("%sVerified Vulnerability Triage%s\n", tui.ColorBold, tui.ColorReset)
		fmt.Printf("Filter: status=%s%s%s", tui.ColorCyan, statusFilter, tui.ColorReset)
		if exactSev != "" {
			fmt.Printf(" severity=%s%s%s", tui.ColorYellow, exactSev, tui.ColorReset)
		}
		fmt.Printf("\n")

		cwd, _ := os.Getwd()
		homeDir, _ := os.UserHomeDir()
		if *repoFlag == "." && homeDir != "" && cwd == homeDir {
			fmt.Printf("%s[Notice]%s Scanning current directory (home folder ~). To target a specific project, pass --repo <path> or cd into the repository.\n", tui.ColorYellow, tui.ColorReset)
		}
		fmt.Printf("\n")

		// Print table header immediately so findings stream in live underneath
		fmt.Printf("%-10s %-12s %-8s %-12s %-13s %-20s\n", "ID", "SEVERITY", "CVSS", "CWE", "STATUS", "ENDPOINT")
		fmt.Println(strings.Repeat("─", 88))
	}

	minWeight := reviewer.SeverityWeight(types.Severity(common.MinSeverity))
	matched := make([]types.VulnerabilityFinding, 0)

	onProgress := func(stage string, detail string, f *types.VulnerabilityFinding) {
		if f == nil {
			return
		}
		if exactSev != "" && !strings.EqualFold(string(f.Severity), exactSev) {
			return
		}
		if reviewer.SeverityWeight(f.Severity) < minWeight {
			return
		}
		if statusFilter != "all" {
			if statusFilter == "open" {
				if f.Status != types.StatusOpen && f.Status != types.StatusVerified {
					return
				}
			} else if !strings.EqualFold(string(f.Status), statusFilter) {
				return
			}
		}

		matched = append(matched, *f)
		retest.RegisterFinding(*f)
		if common.Format == "table" && common.Stream {
			printFindingRow(*f)
		}
	}

	findings, _, err := scanner.RunScan(types.ScanConfig{RepoPath: *repoFlag}, onProgress)
	if err != nil {
		return err
	}

	retest.RegisterFindings(findings)
	if saveErr := retest.SaveFindings(*repoFlag, findings); saveErr != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not persist findings to %s: %v\n", *repoFlag, saveErr)
	}

	switch common.Format {
	case "mcp":
		mcpPayload := map[string]interface{}{
			"uri":      "lorikeet://findings",
			"name":     "Lory Vulnerability Findings",
			"mimeType": "application/json",
			"text": map[string]interface{}{
				"repo":           *repoFlag,
				"timestamp":      time.Now().UTC().Format(time.RFC3339),
				"total_findings": len(matched),
				"findings":       matched,
			},
		}
		data, marshalErr := json.MarshalIndent(mcpPayload, "", "  ")
		if marshalErr != nil {
			return marshalErr
		}
		fmt.Println(string(data))
	case "json":
		out := map[string]interface{}{
			"total_findings": len(matched),
			"findings":       matched,
		}
		data, marshalErr := json.MarshalIndent(out, "", "  ")
		if marshalErr != nil {
			return marshalErr
		}
		fmt.Println(string(data))
	case "text":
		if len(matched) == 0 {
			fmt.Println("0 findings detected.")
		} else {
			for _, f := range matched {
				fmt.Printf("%s [%s] %s (%s) %s %s (%s:%d)\n",
					f.ID,
					strings.ToUpper(string(f.Severity)),
					f.Title,
					f.CWE,
					f.Method,
					f.Route,
					f.SourceFile,
					f.SourceLine,
				)
			}
			fmt.Printf("%d finding(s) detected.\n", len(matched))
		}
	case "table":
		if !common.Stream {
			for _, f := range matched {
				printFindingRow(f)
			}
		}
		if len(matched) == 0 {
			fmt.Printf("%s✔ No vulnerabilities matching filter.%s\n\n", tui.ColorGreen, tui.ColorReset)
		} else {
			fmt.Printf("\nDiscovered %d verified vulnerabilities.\nUse %slory retest <id>%s to replay verification on any finding.\n\n", len(matched), tui.ColorCyan, tui.ColorReset)
		}
	}

	severities := make([]types.Severity, 0, len(matched))
	for _, f := range matched {
		severities = append(severities, f.Severity)
	}
	return checkFailOnGate(common.FailOn, severities, false, "lory findings")
}
