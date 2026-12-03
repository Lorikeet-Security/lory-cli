package cmd

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/Lorikeet-Security/lory-cli/pkg/auth"
	"github.com/Lorikeet-Security/lory-cli/pkg/client"
	"github.com/Lorikeet-Security/lory-cli/pkg/tui"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
	"github.com/Lorikeet-Security/lory-cli/pkg/webscan"
)

var nonWebFileExtensions = map[string]bool{
	".go":     true,
	".js":     true,
	".jsx":    true,
	".ts":     true,
	".tsx":    true,
	".mjs":    true,
	".cjs":    true,
	".mts":    true,
	".cts":    true,
	".py":     true,
	".rb":     true,
	".java":   true,
	".rs":     true,
	".c":      true,
	".h":      true,
	".cpp":    true,
	".hpp":    true,
	".cs":     true,
	".php":    true,
	".swift":  true,
	".kt":     true,
	".scala":  true,
	".sh":     true,
	".bash":   true,
	".zsh":    true,
	".yaml":   true,
	".yml":    true,
	".json":   true,
	".toml":   true,
	".xml":    true,
	".html":   true,
	".css":    true,
	".scss":   true,
	".sql":    true,
	".md":     true,
	".txt":    true,
	".env":    true,
	".tf":     true,
	".hcl":    true,
	".vue":    true,
	".svelte": true,
	".mod":    true,
	".sum":    true,
	".lock":   true,
}

func IsWebTarget(target string) bool {
	if target == "" || strings.HasPrefix(target, "-") {
		return false
	}

	// 1. Explicit web schemes are always web targets
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		return true
	}

	// 2. Existing local file or directory paths are always code review targets
	if _, err := os.Stat(target); err == nil {
		return false
	}

	// 3. Slashes without scheme indicate a local relative or absolute filesystem path
	if strings.Contains(target, "/") || strings.Contains(target, "\\") {
		return false
	}

	// 4. Localhost or loopback endpoints (exact or with :port)
	lower := strings.ToLower(target)
	for _, host := range []string{"localhost", "127.0.0.1", "0.0.0.0"} {
		if lower == host || strings.HasPrefix(lower, host+":") {
			return true
		}
	}

	// 5. Common source, config, or doc filenames must not be misclassified as domains
	ext := strings.ToLower(filepath.Ext(target))
	if nonWebFileExtensions[ext] {
		return false
	}

	// 6. Hostname or host:port combinations
	u, err := url.Parse("http://" + target)
	if err == nil && u.Host != "" && (strings.Contains(u.Host, ".") || strings.Contains(u.Host, ":")) {
		return true
	}

	return false
}

func RunScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	common := registerCommonScanFlags(fs, "table")
	fixFlag := fs.Bool("fix", false, "Apply quick fixes if scanning code files")
	insecureFlag := fs.Bool("insecure", false, "Skip TLS certificate verification on web scan")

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
	target := "."
	if len(targets) > 0 {
		target = targets[0]
	} else {
		targets = []string{"."}
	}

	// 1. If target is a Web URL, execute PTaaS Web Security Scan via platform scan-api.php
	if IsWebTarget(target) {
		if common.Format == "table" {
			tui.PrintBanner()
			tui.Spin(fmt.Sprintf("Running Lorikeet PTaaS Web Security Scan against %s...", target), 500)
		}

		token := common.Token
		if token == "" {
			token = auth.GetToken()
		}
		cli := client.NewLoryClient(common.BaseURL, token)
		if *insecureFlag {
			cli.HTTPClient.Transport = &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			}
		}

		res, err := webscan.ScanTargetURLWithClient(context.Background(), cli, target)
		if err != nil {
			return fmt.Errorf("web scan failed: %w", err)
		}

		switch common.Format {
		case "mcp":
			mcpPayload := map[string]interface{}{
				"uri":      fmt.Sprintf("lorikeet://web-scan/%s", target),
				"name":     "Lory Web Security Scan Results",
				"mimeType": "application/json",
				"text":     res,
			}
			data, marshalErr := json.MarshalIndent(mcpPayload, "", "  ")
			if marshalErr != nil {
				return marshalErr
			}
			fmt.Println(string(data))
		case "json":
			data, marshalErr := json.MarshalIndent(res, "", "  ")
			if marshalErr != nil {
				return marshalErr
			}
			fmt.Println(string(data))
		case "text":
			fmt.Printf("Target: %s\nScore: %d/100\n", res.Target, res.Score)
			for _, cat := range res.Categories {
				for _, chk := range cat.Checks {
					fmt.Printf("[%s] %s - %s: %s\n", strings.ToUpper(chk.Status), cat.Name, chk.Name, chk.Detail)
				}
			}
		case "table":
			tui.RenderWebScanResult(res)
			if res.Score >= 70 {
				fmt.Printf("%s[Lorikeet Trust Badge]%s Assessment complete (%d/100). Run %s`lory badge %s`%s to generate your verified footer badge.\n", tui.ColorCyan, tui.ColorReset, res.Score, tui.ColorBold, res.Target, tui.ColorReset)
			}

			findingCount := 0
			for _, cat := range res.Categories {
				for _, chk := range cat.Checks {
					if chk.Status == "fail" || chk.Status == "warn" {
						findingCount++
					}
				}
			}
			tui.RenderPLGUpsell(findingCount, token != "", target)
		}

		severities := make([]types.Severity, 0)
		for _, cat := range res.Categories {
			for _, chk := range cat.Checks {
				switch strings.ToLower(chk.Status) {
				case "fail":
					severities = append(severities, types.SeverityHigh)
				case "warn":
					severities = append(severities, types.SeverityMedium)
				}
			}
		}
		return checkFailOnGate(common.FailOn, severities, false, "lory scan")
	}

	// 2. Otherwise target is a local file or repository - verify it exists first
	if _, statErr := os.Stat(target); statErr != nil {
		return fmt.Errorf("file not found: %s (pass https://%s explicitly to scan a web host)", target, target)
	}

	reviewArgs := common.toReviewArgs()
	if *fixFlag {
		reviewArgs = append(reviewArgs, "--fix")
	}
	if *insecureFlag {
		reviewArgs = append(reviewArgs, "--insecure")
	}
	reviewArgs = append(reviewArgs, targets...)
	return RunReview(reviewArgs)
}
