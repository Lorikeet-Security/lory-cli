package tui_test

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Lorikeet-Security/lory-cli/pkg/tui"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.String()
	}()
	fn()
	_ = w.Close()
	os.Stdout = old
	out := <-done
	_ = r.Close()
	return out
}

func TestTUI_BadgesAndBanner(t *testing.T) {
	out := captureStdout(t, func() {
		tui.PrintBanner()
		tui.Spin("Working...", 10*time.Millisecond)
	})
	if !strings.Contains(out, "LORIKEET SECURITY") || !strings.Contains(out, "Working...") {
		t.Errorf("expected banner and spinner output, got %q", out)
	}

	sevs := []types.Severity{
		types.SeverityCritical, types.SeverityHigh, types.SeverityMedium, types.SeverityLow, types.SeverityInfo,
	}
	for _, s := range sevs {
		b := tui.SeverityBadge(s)
		if b == "" {
			t.Errorf("empty badge for %s", s)
		}
	}

	statuses := []types.FindingStatus{
		types.StatusVerified, types.StatusResolved, types.StatusRetesting, types.StatusOpen,
	}
	for _, st := range statuses {
		b := tui.StatusBadge(st)
		if b == "" {
			t.Errorf("empty status badge for %s", st)
		}
	}
}

func TestTUI_RenderCardsAndWebScanResult(t *testing.T) {
	out := captureStdout(t, func() {
		tui.RenderFindingCard(types.VulnerabilityFinding{
			ID:          "LOR-0001",
			Title:       "SQL Injection",
			Severity:    types.SeverityCritical,
			Status:      types.StatusVerified,
			CVSS:        9.8,
			CWE:         "CWE-89",
			Method:      "POST",
			Route:       "/api/users",
			SourceFile:  "users.js",
			SourceLine:  10,
			PoCCommand:  "curl -X POST http://localhost/api/users",
			Remediation: "Use parameterized queries.",
		})

		tui.RenderLoryFinding(types.LoryFinding{
			Line:       10,
			EndLine:    12,
			Severity:   types.SeverityHigh,
			Title:      "Command Injection",
			CWE:        "CWE-78",
			Confidence: types.ConfidenceHigh,
			Detail:     "Shell exec with user input",
			Fix:        "execFile('ls', [dir])",
			FixNote:    "Avoid shell",
			FilePath:   "cmd.js",
		}, 1)

		for _, score := range []int{90, 60, 20} {
			tui.RenderWebScanResult(&types.WebScanResult{
				Target:    "https://example.test",
				ScannedAt: "2026-12-03",
				Score:     score,
				Categories: []types.WebScanCategory{
					{
						Name: "Headers",
						Checks: []types.WebScanCheck{
							{Name: "HSTS", Status: "pass", Detail: "OK"},
							{Name: "CSP", Status: "fail", Detail: "Missing"},
							{Name: "Server", Status: "warn", Detail: "Exposed"},
							{Name: "TLS", Status: "info", Detail: "TLS 1.3"},
						},
					},
				},
			})
		}
	})

	for _, expected := range []string{"LOR-0001", "Command Injection", "cmd.js:10-12", "90 / 100", "60 / 100", "20 / 100"} {
		if !strings.Contains(out, expected) {
			t.Errorf("expected output to contain %q", expected)
		}
	}
}

func TestTUI_NonInteractiveNoColorAndNoSleep(t *testing.T) {
	// In test pipes, stdout is non-TTY so colors and spinner frames must be disabled.
	t.Setenv("NO_COLOR", "1")
	tui.RefreshColors()
	defer tui.RefreshColors()

	if tui.IsColorEnabled() {
		t.Fatalf("expected IsColorEnabled() == false when NO_COLOR=1")
	}
	if tui.Color("\033[31m") != "" {
		t.Errorf("expected Color() to return empty string when colors disabled")
	}
	if got := tui.Style("\033[31m", "hello"); got != "hello" {
		t.Errorf("expected Style() to return plain text, got %q", got)
	}
	if got := tui.StripANSI("\033[31mred\033[0m"); got != "red" {
		t.Errorf("expected StripANSI to strip escapes, got %q", got)
	}

	t.Setenv("CI", "true")
	if tui.IsInteractive() {
		t.Fatalf("expected IsInteractive() == false when CI=true")
	}

	t.Setenv("CI", "")
	t.Setenv("TERM", "dumb")
	if tui.IsInteractive() {
		t.Fatalf("expected IsInteractive() == false when TERM=dumb")
	}

	// Spin must not sleep for the passed duration or emit \r / ANSI codes in non-TTY output.
	start := time.Now()
	out := captureStdout(t, func() {
		tui.PrintBanner()
		tui.Spin("Checking...", 5*time.Second)
		tui.SpinWhile("Running task", func() {})
		tui.RenderPLGUpsell(1, false, "target")
	})
	elapsed := time.Since(start)
	if elapsed > 200*time.Millisecond {
		t.Fatalf("expected Spin/SpinWhile not to artificially sleep, took %v", elapsed)
	}
	if strings.Contains(out, "\x1b[") {
		t.Errorf("expected no ANSI escape sequences in non-interactive output, got %q", out)
	}
	if strings.Contains(out, "\r") {
		t.Errorf("expected no carriage return spinner frames in non-interactive output, got %q", out)
	}
	if !strings.Contains(out, "Checking...") || !strings.Contains(out, "Running task") {
		t.Errorf("expected Spin and SpinWhile messages in output, got %q", out)
	}
}
