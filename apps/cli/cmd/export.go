package cmd

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/Lorikeet-Security/lory-cli/pkg/auth"
	"github.com/Lorikeet-Security/lory-cli/pkg/badge"
	"github.com/Lorikeet-Security/lory-cli/pkg/export"
	"github.com/Lorikeet-Security/lory-cli/pkg/scanner"
	"github.com/Lorikeet-Security/lory-cli/pkg/tui"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

func RunExport(args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	formatFlag := fs.String("format", "sarif", "Export format: sarif, json, soc2, pdf, badge")
	soc2Flag := fs.Bool("soc2", false, "Include SOC 2 Type II / ISO 27001 compliance evidence attestation")
	outFlag := fs.String("out", "", "File path to save output (defaults to stdout)")
	repoFlag := fs.String("repo", ".", "Repository path")
	if err := parseFlagsReordered(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	format := strings.ToLower(strings.TrimSpace(*formatFlag))
	switch format {
	case "sarif", "json", "soc2", "pdf", "badge":
	default:
		return fmt.Errorf("unsupported export format %q (choose sarif, json, soc2, pdf, or badge)", *formatFlag)
	}

	if *soc2Flag {
		format = "soc2"
	}

	if format == "pdf" && strings.TrimSpace(*outFlag) == "" {
		return fmt.Errorf("pdf export writes binary output and requires --out <path>")
	}

	creds, _ := auth.LoadCredentials()
	orgName := "Lorikeet Organization"
	if creds != nil && creds.OrgName != "" {
		orgName = creds.OrgName
	}

	findings, _, err := scanner.RunScan(types.ScanConfig{RepoPath: *repoFlag}, nil)
	if err != nil {
		return err
	}
	if findings == nil {
		findings = []types.VulnerabilityFinding{}
	}

	var outputBytes []byte

	switch format {
	case "pdf":
		outputBytes = export.GeneratePDFEvidence(findings, orgName)
	case "soc2":
		outputBytes = []byte(export.GenerateSOC2Evidence(findings, orgName))
	case "badge":
		badgeOpts := badge.DefaultOptions()
		badgeOpts.OrgName = orgName
		badgeOpts.Target = *repoFlag
		if len(findings) == 0 {
			badgeOpts.Status = "VERIFIED"
			badgeOpts.Score = 100
		} else {
			badgeOpts.Status = "ATTENDED"
			badgeOpts.Score = 90
		}
		outputBytes = []byte(badge.GenerateSVG(badgeOpts))
	case "json":
		outputBytes, err = json.MarshalIndent(findings, "", "  ")
		if err != nil {
			return err
		}
	case "sarif":
		outputBytes, err = export.GenerateSARIF(findings)
		if err != nil {
			return err
		}
	}

	if *outFlag != "" {
		if err := export.ExportToFile(*outFlag, outputBytes); err != nil {
			return fmt.Errorf("failed to write export file: %w", err)
		}
		fmt.Printf("%s✔ Successfully exported compliance evidence to %s%s\n", tui.ColorGreen, *outFlag, tui.ColorReset)
		return nil
	}

	// Print to stdout
	fmt.Println(string(outputBytes))
	return nil
}
