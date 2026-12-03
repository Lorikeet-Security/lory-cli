package cmd

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Lorikeet-Security/lory-cli/pkg/client"
	"github.com/Lorikeet-Security/lory-cli/pkg/reviewer"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

type boolFlagger interface {
	IsBoolFlag() bool
}

// parseFlagsReordered reorders flags that appear after positional arguments so
// commands like `lory review file.js --format json` behave identically to
// `lory review --format json file.js`. Reordering stops at `--`.
func parseFlagsReordered(fs *flag.FlagSet, args []string) error {
	var flagArgs []string
	var posArgs []string
	var afterDash []string
	sawDash := false

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			sawDash = true
			afterDash = append(afterDash, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			flagArgs = append(flagArgs, arg)
			if !strings.Contains(arg, "=") {
				name := strings.TrimPrefix(arg, "-")
				name = strings.TrimPrefix(name, "-")
				if name != "h" && name != "help" {
					if f := fs.Lookup(name); f != nil {
						bf, isBool := f.Value.(boolFlagger)
						if !isBool || !bf.IsBoolFlag() {
							if i+1 >= len(args) {
								return fs.Parse([]string{arg})
							}
							i++
							flagArgs = append(flagArgs, args[i])
						}
					}
				}
			}
		} else {
			posArgs = append(posArgs, arg)
		}
	}

	reordered := make([]string, 0, len(args))
	reordered = append(reordered, flagArgs...)
	if sawDash {
		reordered = append(reordered, "--")
	}
	reordered = append(reordered, posArgs...)
	reordered = append(reordered, afterDash...)

	return fs.Parse(reordered)
}

type commonScanFlags struct {
	Format      string
	OutputMCP   bool
	MinSeverity string
	MaxLines    int
	Token       string
	BaseURL     string
	Stream      bool
	FailOn      string
}

func registerCommonScanFlags(fs *flag.FlagSet, defaultFormat string) *commonScanFlags {
	c := &commonScanFlags{}
	fs.StringVar(&c.Format, "format", defaultFormat, "Output format: table, text, json, mcp")
	fs.BoolVar(&c.OutputMCP, "output-mcp", false, "Output findings in spec-compliant MCP resource format")
	fs.StringVar(&c.MinSeverity, "min-severity", "low", "Minimum severity to report: info, low, medium, high, critical")
	fs.IntVar(&c.MaxLines, "max-lines", 1500, "Maximum file line count before skipping")
	fs.StringVar(&c.Token, "token", "", "Lory access token (or set LORIKEET_TOKEN)")
	fs.StringVar(&c.BaseURL, "base-url", client.DefaultBaseURL, "Base URL of Lorikeet Security platform")
	fs.BoolVar(&c.Stream, "stream", true, "Stream findings in real-time as they arrive")
	fs.StringVar(&c.FailOn, "fail-on", "", "Exit non-zero if any finding meets or exceeds severity: none, info, low, medium, high, critical")
	return c
}

func normalizeSeverityLevel(raw string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	switch norm {
	case "info", "low", "medium", "high", "critical":
		return norm, nil
	default:
		return "", fmt.Errorf("invalid severity %q (choose info, low, medium, high, or critical)", raw)
	}
}

func (c *commonScanFlags) validate() error {
	format := strings.ToLower(strings.TrimSpace(c.Format))
	if c.OutputMCP {
		format = "mcp"
	}
	switch format {
	case "table", "text", "json", "mcp":
		c.Format = format
	default:
		return fmt.Errorf("unsupported format %q (choose table, text, json, or mcp)", c.Format)
	}

	minSev, err := normalizeSeverityLevel(c.MinSeverity)
	if err != nil {
		return fmt.Errorf("invalid --min-severity %q (choose info, low, medium, high, or critical)", c.MinSeverity)
	}
	c.MinSeverity = minSev

	failOn := strings.ToLower(strings.TrimSpace(c.FailOn))
	switch failOn {
	case "", "none", "info", "low", "medium", "high", "critical":
		c.FailOn = failOn
	default:
		return fmt.Errorf("invalid --fail-on %q (choose none, info, low, medium, high, or critical)", c.FailOn)
	}

	if c.MaxLines < 0 {
		return fmt.Errorf("invalid --max-lines %d: must be >= 0", c.MaxLines)
	}

	return nil
}

func (c *commonScanFlags) toReviewArgs() []string {
	args := []string{
		fmt.Sprintf("--format=%s", c.Format),
		fmt.Sprintf("--base-url=%s", c.BaseURL),
		fmt.Sprintf("--min-severity=%s", c.MinSeverity),
		fmt.Sprintf("--max-lines=%d", c.MaxLines),
		fmt.Sprintf("--stream=%t", c.Stream),
	}
	if c.OutputMCP || c.Format == "mcp" {
		args = append(args, "--output-mcp")
	}
	if c.Token != "" {
		args = append(args, fmt.Sprintf("--token=%s", c.Token))
	}
	if c.FailOn != "" {
		args = append(args, fmt.Sprintf("--fail-on=%s", c.FailOn))
	}
	return args
}

func checkFailOnGate(failOn string, severities []types.Severity, ciGateOnAny bool, subject string) error {
	if failOn == "none" {
		return nil
	}
	if failOn != "" {
		threshold := reviewer.SeverityWeight(types.Severity(failOn))
		matched := 0
		for _, sev := range severities {
			if reviewer.SeverityWeight(sev) >= threshold {
				matched++
			}
		}
		if matched > 0 {
			return fmt.Errorf("%s failed severity gate (--fail-on %s): %d finding(s) at or above %s", subject, failOn, matched, failOn)
		}
		return nil
	}
	if ciGateOnAny && os.Getenv("CI") != "" && len(severities) > 0 {
		return fmt.Errorf("%s found %d security issues", subject, len(severities))
	}
	return nil
}

func printReviewMCP(target string, totalFindings int, findings []types.LoryFinding) error {
	if findings == nil {
		findings = []types.LoryFinding{}
	}
	mcpPayload := map[string]interface{}{
		"uri":      "lorikeet://code-review/findings",
		"name":     "Lory Code Review Findings",
		"mimeType": "application/json",
		"text": map[string]interface{}{
			"target":         target,
			"timestamp":      time.Now().UTC().Format(time.RFC3339),
			"total_findings": totalFindings,
			"findings":       findings,
		},
	}
	data, err := json.MarshalIndent(mcpPayload, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(data))
	return nil
}

func printReviewJSON(totalFindings int, findings []types.LoryFinding, results []reviewer.FileReviewResult) error {
	if findings == nil {
		findings = []types.LoryFinding{}
	}
	if results == nil {
		results = []reviewer.FileReviewResult{}
	}
	out := map[string]interface{}{
		"total_findings": totalFindings,
		"findings":       findings,
		"results":        results,
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(data))
	return nil
}
