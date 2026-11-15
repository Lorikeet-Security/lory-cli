package cmd

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Lorikeet-Security/lory-cli/pkg/retest"
	"github.com/Lorikeet-Security/lory-cli/pkg/scanner"
	"github.com/Lorikeet-Security/lory-cli/pkg/tui"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

func RunFindings(args []string) error {
	fs := flag.NewFlagSet("findings", flag.ContinueOnError)
	statusFlag := fs.String("status", "open", "Filter by status: open, verified, resolved, all")
	sevFlag := fs.String("severity", "", "Filter by severity: critical, high, medium, low")
	repoFlag := fs.String("repo", ".", "Repository path to inspect")
	if err := fs.Parse(args); err != nil {
		return err
	}

	tui.PrintBanner()
	fmt.Printf("%sVerified Vulnerability Triage%s\n", tui.ColorBold, tui.ColorReset)
	fmt.Printf("Filter: status=%s%s%s", tui.ColorCyan, *statusFlag, tui.ColorReset)
	if *sevFlag != "" {
		fmt.Printf(" severity=%s%s%s", tui.ColorYellow, *sevFlag, tui.ColorReset)
	}
	fmt.Printf("\n")

	cwd, _ := os.Getwd()
	homeDir, _ := os.UserHomeDir()
	if *repoFlag == "." && homeDir != "" && cwd == homeDir {
		fmt.Printf("%s[Notice]%s Scanning current directory (home folder ~). To target a specific project, pass --repo <path> or cd into the repository.\n", tui.ColorYellow, tui.ColorReset)
	}
	fmt.Printf("\n")

	// Print table header immediately so findings stream in live underneath
	fmt.Printf("%-10s %-12s %-8s %-12s %-22s %-20s\n", "ID", "SEVERITY", "CVSS", "CWE", "STATUS", "ENDPOINT")
	fmt.Println(strings.Repeat("─", 88))

	streamedCount := 0
	onProgress := func(stage string, detail string, f *types.VulnerabilityFinding) {
		if f == nil {
			return
		}
		if *sevFlag != "" && !strings.EqualFold(string(f.Severity), *sevFlag) {
			return
		}
		if *statusFlag != "all" {
			if strings.EqualFold(*statusFlag, "open") {
				if f.Status != types.StatusOpen && f.Status != types.StatusVerified {
					return
				}
			} else if !strings.EqualFold(string(f.Status), *statusFlag) {
				return
			}
		}

		streamedCount++
		retest.RegisterFinding(*f)
		fmt.Printf("%-10s %-21s %-8.1f %-12s %-31s %-20s\n",
			f.ID,
			tui.SeverityBadge(f.Severity),
			f.CVSS,
			f.CWE,
			tui.StatusBadge(f.Status),
			f.Method+" "+f.Route,
		)
	}

	findings, _, err := scanner.RunScan(types.ScanConfig{RepoPath: *repoFlag}, onProgress)
	if err != nil {
		return err
	}

	retest.RegisterFindings(findings)

	if streamedCount == 0 {
		fmt.Printf("%s✔ No vulnerabilities matching filter.%s\n\n", tui.ColorGreen, tui.ColorReset)
		return nil
	}

	fmt.Printf("\nDiscovered %d verified vulnerabilities.\nUse %slory retest <id>%s to replay verification on any finding.\n\n", streamedCount, tui.ColorCyan, tui.ColorReset)
	return nil
}
