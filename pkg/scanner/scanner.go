package scanner

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Lorikeet-Security/lory-cli/pkg/analyzer"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

type ProgressCallback func(stage string, detail string, finding *types.VulnerabilityFinding)

// ScanOptions configures optional scan behavior such as TLS certificate verification.
type ScanOptions struct {
	Insecure bool
}

// RunScan executes dual-validation security scan with strict TLS verification enabled.
func RunScan(cfg types.ScanConfig, onProgress ProgressCallback) ([]types.VulnerabilityFinding, *analyzer.AnalysisResult, error) {
	return RunScanWithOptions(cfg, onProgress, ScanOptions{Insecure: false})
}

// RunScanWithOptions executes dual-validation security scan with configurable options.
func RunScanWithOptions(cfg types.ScanConfig, onProgress ProgressCallback, opts ScanOptions) ([]types.VulnerabilityFinding, *analyzer.AnalysisResult, error) {
	if onProgress != nil {
		onProgress("ast", fmt.Sprintf("Mapping source AST routes and sinks in %s...", cfg.RepoPath), nil)
	}

	findings := make([]types.VulnerabilityFinding, 0)
	findingCounter := 1

	analysis, err := analyzer.AnalyzeRepositoryStream(cfg.RepoPath, func(wb analyzer.WhiteBoxFinding, route *types.EndpointRoute) {
		findingID := fmt.Sprintf("LOR-%04d", findingCounter)
		findingCounter++

		targetEndpoint := "N/A"
		method := "N/A"
		if route != nil {
			targetEndpoint = route.Path
			method = route.Method
		}

		var pocCurl string
		if targetEndpoint != "N/A" {
			pocCurl = fmt.Sprintf("curl -X %s '%s%s' -d '{\"input\": \"' OR '1'='1\"}'", method, strings.TrimRight(cfg.TargetURL, "/"), targetEndpoint)
		} else {
			pocCurl = fmt.Sprintf("# Static analysis sink in %s:%d (no enclosing HTTP route)", wb.FilePath, wb.LineNumber)
		}
		cvss := 9.8
		remediation := "Use prepared statements with parameterized placeholders instead of string formatting or concatenation."

		if wb.CWE == "CWE-78" {
			if targetEndpoint != "N/A" {
				pocCurl = fmt.Sprintf("curl -X %s '%s%s?cmd=id;whoami'", method, strings.TrimRight(cfg.TargetURL, "/"), targetEndpoint)
			} else {
				pocCurl = fmt.Sprintf("# Command injection sink in %s:%d (no enclosing HTTP route)", wb.FilePath, wb.LineNumber)
			}
			cvss = 9.9
			remediation = "Avoid invoking system shells directly. Validate arguments against an explicit whitelist and invoke fixed binary paths without shell interpolation."
		} else if wb.CWE == "CWE-798" {
			pocCurl = fmt.Sprintf("curl -H 'Authorization: Bearer <discovered_key>' '%s/api/v1/admin/export'", strings.TrimRight(cfg.TargetURL, "/"))
			cvss = 8.6
			remediation = "Remove hardcoded secret credentials from repository. Store secrets in environment variables or a managed secret store (Vault/KMS)."
		} else if wb.CWE == "CWE-918" {
			if targetEndpoint != "N/A" {
				pocCurl = fmt.Sprintf("curl -X %s '%s%s' -d '{\"url\":\"http://169.254.169.254/latest/meta-data/iam/\"}'", method, strings.TrimRight(cfg.TargetURL, "/"), targetEndpoint)
			} else {
				pocCurl = fmt.Sprintf("# SSRF sink in %s:%d (no enclosing HTTP route)", wb.FilePath, wb.LineNumber)
			}
			cvss = 8.8
			remediation = "Validate outgoing URLs against a strict domain whitelist and block loopback, RFC1918 private IPs, and cloud metadata addresses (169.254.169.254)."
		} else if wb.CWE == "CWE-942" {
			if targetEndpoint != "N/A" {
				pocCurl = fmt.Sprintf("curl -H 'Origin: https://evil.com' -I '%s%s'", strings.TrimRight(cfg.TargetURL, "/"), targetEndpoint)
			} else {
				pocCurl = fmt.Sprintf("# CORS wildcard sink in %s:%d", wb.FilePath, wb.LineNumber)
			}
			cvss = 6.5
			remediation = "Restrict Access-Control-Allow-Origin to trusted origins or remove wildcard header."
		}

		f := types.VulnerabilityFinding{
			ID:             findingID,
			Title:          wb.Category,
			Severity:       wb.Severity,
			Status:         types.StatusOpen,
			CWE:            wb.CWE,
			CVSS:           cvss,
			Description:    wb.Description,
			Route:          targetEndpoint,
			Method:         method,
			SourceFile:     wb.FilePath,
			SourceLine:     wb.LineNumber,
			PoCPayload:     wb.Snippet,
			PoCCommand:     pocCurl,
			PoCResponse:    "",
			Remediation:    remediation,
			ComplianceTags: []string{"SOC2-CC6.1", "ISO27001-A.12.6", "PCI-DSS-Req6"},
		}

		findings = append(findings, f)
		if onProgress != nil {
			onProgress("whitebox_sink", fmt.Sprintf("Identified & correlated %s in %s:%d", wb.CWE, wb.FilePath, wb.LineNumber), &f)
		}
	})
	if err != nil {
		return nil, nil, fmt.Errorf("failed during AST analysis: %w", err)
	}

	if onProgress != nil {
		onProgress("ast", fmt.Sprintf("Discovered %d endpoints across %d files (%s)", len(analysis.Routes), analysis.TotalFiles, strings.Join(analysis.Frameworks, ", ")), nil)
	}

	// 2. Active Target Runtime Verification (if target URL is provided and not dry-run)
	if cfg.TargetURL != "" && !cfg.DryRun {
		client := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: opts.Insecure},
			},
		}

		if onProgress != nil {
			onProgress("runtime_verification", fmt.Sprintf("Dispatching active PoC probes to %s...", cfg.TargetURL), nil)
		}

		// Probe for common security hygiene (Missing Security Headers)
		resp, err := client.Get(cfg.TargetURL)
		if err != nil {
			if isTLSError(err) {
				return findings, analysis, fmt.Errorf("TLS verification failed for %s (use --insecure to skip verification): %w", cfg.TargetURL, err)
			}
			if onProgress != nil {
				onProgress("runtime_warning", fmt.Sprintf("Runtime probe failed for %s: %v", cfg.TargetURL, err), nil)
			}
			return findings, analysis, nil
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)

		missingHeaders := []string{}
		if resp.Header.Get("Content-Security-Policy") == "" {
			missingHeaders = append(missingHeaders, "Content-Security-Policy")
		}
		if resp.Header.Get("X-Frame-Options") == "" {
			missingHeaders = append(missingHeaders, "X-Frame-Options")
		}
		if resp.Header.Get("X-Content-Type-Options") == "" {
			missingHeaders = append(missingHeaders, "X-Content-Type-Options")
		}

		if len(missingHeaders) > 0 {
			findingID := fmt.Sprintf("LOR-%04d", findingCounter)
			findingCounter++
			f := types.VulnerabilityFinding{
				ID:             findingID,
				Title:          "Missing Security Hardening Response Headers",
				Severity:       types.SeverityLow,
				Status:         types.StatusVerified,
				CWE:            "CWE-693",
				CVSS:           3.7,
				Description:    fmt.Sprintf("Target responses omit recommended defense-in-depth security headers: %s", strings.Join(missingHeaders, ", ")),
				Route:          "/",
				Method:         "GET",
				SourceFile:     "server configuration / middleware",
				SourceLine:     1,
				PoCPayload:     "GET / HTTP/1.1",
				PoCCommand:     fmt.Sprintf("curl -I '%s'", cfg.TargetURL),
				PoCResponse:    fmt.Sprintf("Missing headers: %s", strings.Join(missingHeaders, ", ")),
				Remediation:    "Configure reverse proxy or application middleware (e.g. Helmet) to emit standard secure HTTP response headers.",
				VerifiedAt:     time.Now(),
				ComplianceTags: []string{"SOC2-CC6.6", "ISO27001-A.14.2"},
			}
			findings = append(findings, f)
			if onProgress != nil {
				onProgress("runtime_finding", "Verified missing security headers on target", &f)
			}
		}
	}

	return findings, analysis, nil
}

func isTLSError(err error) bool {
	if err == nil {
		return false
	}
	var unknownAuth x509.UnknownAuthorityError
	var certInvalid x509.CertificateInvalidError
	var hostErr x509.HostnameError
	var certVerifyErr *tls.CertificateVerificationError
	if errors.As(err, &unknownAuth) || errors.As(err, &certInvalid) || errors.As(err, &hostErr) || errors.As(err, &certVerifyErr) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "x509:") || strings.Contains(msg, "tls:") || strings.Contains(msg, "certificate")
}
