package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/Lorikeet-Security/lory-cli/pkg/auth"
	"github.com/Lorikeet-Security/lory-cli/pkg/retest"
	"github.com/Lorikeet-Security/lory-cli/pkg/tui"
)

func isolateCmdHome(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("LORIKEET_TOKEN", "")
	t.Setenv("LORY_TOKEN", "")
	t.Setenv("LORIKEET_API_KEY", "")
	t.Setenv("CI", "")
	retest.ClearFindings()
	t.Cleanup(retest.ClearFindings)
	return tmp
}

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	defer func() {
		os.Stdout = oldStdout
	}()

	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.String()
	}()

	fn()
	_ = w.Close()
	os.Stdout = oldStdout
	out := <-done
	_ = r.Close()
	return out
}

func captureHelpOutputs(t *testing.T, fn func()) {
	t.Helper()
	oldStdout := os.Stdout
	oldStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	os.Stderr = w
	defer func() {
		os.Stdout = oldStdout
		os.Stderr = oldStderr
	}()

	done := make(chan struct{}, 1)
	go func() {
		_, _ = io.Copy(io.Discard, r)
		done <- struct{}{}
	}()

	fn()
	_ = w.Close()
	os.Stdout = oldStdout
	os.Stderr = oldStderr
	<-done
	_ = r.Close()
}

func installFakeXdgOpenCmd(t *testing.T) {
	t.Helper()
	binDir := t.TempDir()
	script := `#!/bin/sh
python3 - "$1" <<'PY'
import sys, urllib.parse, urllib.request
qs = urllib.parse.parse_qs(urllib.parse.urlparse(sys.argv[1]).query)
target = f"{qs['redirect_uri'][0]}?code=mockcode&state={qs['state'][0]}"
urllib.request.urlopen(target, timeout=5).read()
PY
`
	if err := os.WriteFile(filepath.Join(binDir, "xdg-open"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func newQAPlatformServer(t *testing.T, validAPIKey string, reviewSeverity string, onAuthHeader func(path, authHeader string)) *httptest.Server {
	t.Helper()
	if reviewSeverity == "" {
		reviewSeverity = "high"
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if onAuthHeader != nil {
			onAuthHeader(r.URL.Path, r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/talon/mcp/oauth/userinfo":
			if r.Header.Get("Authorization") != "Bearer "+validAPIKey {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"email":        "qa@example.com",
				"company_name": "QA Org",
				"company_id":   "org_qa",
			})
		case "/ptaas/tools/scan-api.php":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"score":      85,
				"target":     "http://mock.local",
				"scanned_at": "2026-12-03",
				"categories": []map[string]interface{}{
					{
						"name": "Headers",
						"checks": []map[string]string{
							{"name": "CSP", "status": "fail", "detail": "Missing"},
							{"name": "Server", "status": "warn", "detail": "Exposed"},
						},
					},
				},
			})
		case "/ptaas/ajax/lory-code-review.php":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"success": true,
				"findings": []map[string]interface{}{
					{
						"line":       1,
						"severity":   reviewSeverity,
						"title":      "Mock Bug",
						"detail":     "d",
						"confidence": "high",
						"cwe":        "CWE-89",
						"fix":        "const x = safe();",
						"fix_note":   "safe",
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRunTokenAndAuthCommands(t *testing.T) {
	isolateCmdHome(t)
	authSrv := newQAPlatformServer(t, "api_key_qa_test", "high", nil)

	if err := RunToken([]string{}); err != nil {
		t.Fatalf("RunToken() failed: %v", err)
	}
	if err := RunToken([]string{"set"}); err == nil {
		t.Fatalf("expected error on missing token arg")
	}
	if err := RunToken([]string{"set", "tok_1234567890"}); err != nil {
		t.Fatalf("RunToken set failed: %v", err)
	}
	if err := RunToken([]string{}); err != nil {
		t.Fatalf("RunToken() masked failed: %v", err)
	}
	if err := RunToken([]string{"show"}); err != nil {
		t.Fatalf("RunToken show failed: %v", err)
	}
	if err := RunToken([]string{"bogus"}); err == nil {
		t.Fatalf("expected error on unknown token subcommand")
	}
	if err := RunToken([]string{"clear"}); err != nil {
		t.Fatalf("RunToken clear failed: %v", err)
	}
	if err := RunToken([]string{"show"}); err != nil {
		t.Fatalf("RunToken show empty failed: %v", err)
	}

	if err := RunAuth([]string{"login", "--base-url", authSrv.URL, "--api-key", "api_key_qa_test"}); err != nil {
		t.Fatalf("RunAuth login failed: %v", err)
	}
	if err := RunAuth([]string{"whoami"}); err != nil {
		t.Fatalf("RunAuth whoami failed: %v", err)
	}
	if err := RunAuth([]string{"status"}); err != nil {
		t.Fatalf("RunAuth status failed: %v", err)
	}
	if err := RunAuth([]string{"logout"}); err != nil {
		t.Fatalf("RunAuth logout failed: %v", err)
	}
	if err := RunAuth([]string{"whoami"}); err != nil {
		t.Fatalf("RunAuth whoami unauthed failed: %v", err)
	}
	if err := RunAuth([]string{"unknown"}); err == nil {
		t.Fatalf("expected error on unknown auth subcommand")
	}
	if err := RunLogin([]string{"--unknown-flag"}); err == nil {
		t.Fatalf("expected error on unknown login flag")
	}
}

func TestRunLogin_MockOAuthFlow(t *testing.T) {
	isolateCmdHome(t)
	installFakeXdgOpenCmd(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(auth.OAuthTokenResponse{
				AccessToken: "cli_oauth_tok",
				UserEmail:   "cli@example.com",
				CompanyName: "CLI Corp",
				CompanyID:   "org_cli",
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	if err := RunLogin([]string{"--port", "0", "--auth-url", srv.URL + "/auth", "--token-url", srv.URL + "/token"}); err != nil {
		t.Fatalf("RunLogin OAuth failed: %v", err)
	}
}

func TestRunBadge_AllFormatsAndOutputs(t *testing.T) {
	isolateCmdHome(t)
	_, _ = auth.LoginWithAPIKey("badge_test_key")

	outDir := t.TempDir()
	htmlOut := filepath.Join(outDir, "badge.html")
	mdOut := filepath.Join(outDir, "badge.md")
	svgOut := filepath.Join(outDir, "badge.svg")
	allHTMLOut := filepath.Join(outDir, "all.html")
	allSVGOut := filepath.Join(outDir, "all.svg")

	cases := [][]string{
		{"--help"},
		{"--format", "html"},
		{"--format", "html", "--out", htmlOut, "acme.test"},
		{"--format", "markdown"},
		{"--format", "markdown", "--out", mdOut, "acme.test"},
		{"--format", "svg", "--out", svgOut, "acme.test"},
		{"--format", "all", "acme.test"},
		{"--format", "all", "--out", allHTMLOut, "acme.test"},
		{"--format", "all", "--out", allSVGOut, "acme.test"},
	}
	for _, args := range cases {
		if err := RunBadge(args); err != nil {
			t.Fatalf("RunBadge(%v) failed: %v", args, err)
		}
	}

	for _, f := range []string{htmlOut, mdOut, svgOut, allHTMLOut, allSVGOut} {
		data, err := os.ReadFile(f)
		if err != nil || len(data) == 0 {
			t.Errorf("expected non-empty badge output file %s: %v", f, err)
		}
	}
	if err := RunBadge([]string{"--unknown-flag"}); err == nil {
		t.Errorf("expected error for unknown badge flag")
	}
}

func TestRunExport_AllFormatsAndStdoutAndErrors(t *testing.T) {
	isolateCmdHome(t)
	repoDir := t.TempDir()
	outDir := t.TempDir()

	_ = os.WriteFile(filepath.Join(repoDir, "app.js"), []byte(`const sql = "SELECT * FROM users WHERE id = " + req.query.id;`), 0644)

	for _, tc := range []struct {
		format string
		file   string
		prefix string
	}{
		{"sarif", "out.sarif", "{"},
		{"json", "out.json", "["},
		{"soc2", "out.md", "# SOC 2"},
		{"pdf", "out.pdf", "%PDF-1.4"},
		{"badge", "out.svg", "<svg"},
	} {
		outPath := filepath.Join(outDir, tc.file)
		if err := RunExport([]string{"--repo", repoDir, "--format", tc.format, "--out", outPath}); err != nil {
			t.Fatalf("RunExport(%s) failed: %v", tc.format, err)
		}
		data, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("missing exported file %s: %v", outPath, err)
		}
		if !strings.HasPrefix(string(data), tc.prefix) {
			t.Errorf("RunExport(%s) output did not start with %q", tc.format, tc.prefix)
		}
	}

	// Clean repo badge (0 findings -> VERIFIED 100) + stdout path
	cleanDir := t.TempDir()
	if err := RunExport([]string{"--repo", cleanDir, "--format", "badge"}); err != nil {
		t.Fatalf("RunExport clean badge stdout failed: %v", err)
	}
	// Unwritable --out error
	if err := RunExport([]string{"--repo", cleanDir, "--format", "json", "--out", filepath.Join(outDir, "missing_dir", "x.json")}); err == nil {
		t.Errorf("expected error writing export to missing directory")
	}
}

func TestRunScanAndRunReviewAndRunFix_WithMockServer(t *testing.T) {
	isolateCmdHome(t)
	srv := newQAPlatformServer(t, "k", "high", nil)

	// Web scan modes: json, mcp, table, help, error
	for _, args := range [][]string{
		{"--help"},
		{"--base-url", srv.URL, "--format", "json", "http://mock.local"},
		{"--base-url", srv.URL, "--output-mcp", "http://mock.local"},
		{"--base-url", srv.URL, "--format", "table", "http://mock.local"},
	} {
		if err := RunScan(args); err != nil {
			t.Fatalf("RunScan(%v) failed: %v", args, err)
		}
	}
	if err := RunScan([]string{"--base-url", "http://127.0.0.1:1", "http://mock.local"}); err == nil {
		t.Errorf("expected web scan connection error")
	}
	if err := RunScan([]string{"--unknown-flag"}); err == nil {
		t.Errorf("expected unknown scan flag error")
	}

	dir := t.TempDir()
	fp := filepath.Join(dir, "a.js")
	_ = os.WriteFile(fp, []byte("const x = 1;\n"), 0644)

	// RunScan local file forwarding --fix and --output-mcp
	if err := RunScan([]string{"--base-url", srv.URL, "--fix", "--output-mcp", fp}); err != nil {
		t.Fatalf("RunScan local file mcp failed: %v", err)
	}

	// RunReview table streaming, non-streaming, mcp, json, default "."
	_ = os.WriteFile(fp, []byte("const x = 1;\n"), 0644)
	if err := RunReview([]string{"--base-url", srv.URL, "--format", "table", "--stream=true", fp}); err != nil {
		t.Fatalf("RunReview table stream failed: %v", err)
	}
	if err := RunReview([]string{"--base-url", srv.URL, "--format", "table", "--stream=false", "--token", "tok", fp}); err != nil {
		t.Fatalf("RunReview table non-stream failed: %v", err)
	}
	if err := RunReview([]string{"--base-url", srv.URL, "--format", "mcp", fp}); err != nil {
		t.Fatalf("RunReview mcp failed: %v", err)
	}
	if err := RunReview([]string{"--base-url", srv.URL, "--format", "json", fp}); err != nil {
		t.Fatalf("RunReview json failed: %v", err)
	}

	// RunFix
	if err := RunFix([]string{"--base-url", srv.URL, fp}); err != nil {
		t.Fatalf("RunFix failed: %v", err)
	}

	// RunReview default "." inside temp dir
	chdirTemp(t, dir)
	if err := RunReview([]string{"--base-url", srv.URL, "--format", "json"}); err != nil {
		t.Fatalf("RunReview default cwd failed: %v", err)
	}

	t.Setenv("CI", "true")
	if err := RunReview([]string{"--base-url", srv.URL, "--format", "json", fp}); err == nil {
		t.Errorf("expected non-nil error when CI=true and findings > 0")
	}
}

func TestRunRetest_RequestReview_Findings_Diff_Chat(t *testing.T) {
	home := isolateCmdHome(t)

	// RunRequestReview (#60: returns error instead of faking ticket/dispatch)
	if err := RunRequestReview([]string{}); err == nil {
		t.Errorf("expected error for missing finding ID")
	}
	var reqReviewErr error
	reqOut := captureStdout(t, func() {
		reqReviewErr = RunRequestReview([]string{"--notes", "verify patch", "0001"})
	})
	if reqReviewErr == nil {
		t.Fatalf("expected RunRequestReview to return an error, got nil")
	}
	if strings.Contains(reqOut, "REV-") || strings.Contains(reqOut, "Dispatched") {
		t.Fatalf("RunRequestReview must not print fake REV- ticket or Dispatched: %s", reqOut)
	}

	// RunRetest with mock target returning 403 Forbidden (resolved)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	retestRepo := t.TempDir()
	if err := RunRetest([]string{}); err == nil {
		t.Errorf("expected error for missing retest finding ID")
	}
	if err := RunRetest([]string{"--repo", retestRepo, "LOR-MISSING", "--target", srv.URL}); err == nil {
		t.Errorf("expected error for unknown finding ID")
	}
	if err := RunRetest([]string{"--repo", retestRepo, "--target", srv.URL, "LOR-0001"}); err != nil {
		t.Fatalf("RunRetest LOR-0001 resolved failed: %v", err)
	}

	// RunFindings: severity filter, resolved filter (0 match), home dir notice
	repoDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(repoDir, "app.js"), []byte("app.get('/a', (req,res)=>{\n const q='SELECT * FROM x WHERE id='+req.query.id;\n});\n"), 0644)
	if err := RunFindings([]string{"--repo", repoDir, "--severity", "critical", "--status", "open"}); err != nil {
		t.Fatalf("RunFindings critical failed: %v", err)
	}
	if err := RunFindings([]string{"--repo", repoDir, "--status", "resolved"}); err != nil {
		t.Fatalf("RunFindings resolved failed: %v", err)
	}
	oldWd, _ := os.Getwd()
	t.Cleanup(func() { _ = os.Chdir(oldWd) })
	_ = os.Chdir(home)
	_ = RunFindings([]string{"--status", "open"})
	_ = os.Chdir(oldWd)

	// RunDiff: --help, unknown flag, non-git dir, and .loryignore skip
	if err := RunDiff([]string{"--help"}); err != nil {
		t.Fatalf("RunDiff --help failed: %v", err)
	}
	if err := RunDiff([]string{"--unknown-flag"}); err == nil {
		t.Errorf("expected error for unknown diff flag")
	}
	nonGit := t.TempDir()
	_ = os.Chdir(nonGit)
	if err := RunDiff([]string{}); err == nil {
		t.Errorf("expected git diff error outside git repo")
	}
	_ = os.Chdir(oldWd)

	// Diff with .loryignore skipping modified file
	gitDir := t.TempDir()
	_ = exec.Command("git", "-C", gitDir, "init").Run()
	_ = exec.Command("git", "-C", gitDir, "config", "user.email", "qa@example.com").Run()
	_ = exec.Command("git", "-C", gitDir, "config", "user.name", "QA").Run()
	_ = os.WriteFile(filepath.Join(gitDir, ".loryignore"), []byte("ignored.js\n"), 0644)
	_ = os.WriteFile(filepath.Join(gitDir, "ignored.js"), []byte("const a = 1;\n"), 0644)
	_ = exec.Command("git", "-C", gitDir, "add", ".").Run()
	_ = exec.Command("git", "-C", gitDir, "commit", "-m", "init").Run()
	_ = os.WriteFile(filepath.Join(gitDir, "ignored.js"), []byte("const a = 2;\n"), 0644)
	_ = os.Chdir(gitDir)
	if err := RunDiff([]string{}); err != nil {
		t.Fatalf("RunDiff ignored file failed: %v", err)
	}
	_ = os.Chdir(oldWd)

	// RunChat REPL over piped stdin (pointing /target at local httptest server before /scan or /findings)
	chatDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(chatDir, "api.js"), []byte("app.get('/ping', auth, (req,res)=>{});\n"), 0644)
	_ = os.Chdir(chatDir)

	oldStdin := os.Stdin
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdin = r
	defer func() {
		os.Stdin = oldStdin
		_ = r.Close()
	}()

	chatScript := strings.Join([]string{
		"",
		"/help",
		"/target",
		"/target " + srv.URL,
		"/routes",
		"/scan",
		"/findings",
		"/retest",
		"/retest LOR-0001",
		"how do I fix this?",
		"/exit",
	}, "\n") + "\n"
	_, _ = w.WriteString(chatScript)
	_ = w.Close()

	var chatErr error
	chatOut := captureStdout(t, func() {
		chatErr = RunChat([]string{})
	})
	if chatErr != nil {
		t.Fatalf("RunChat failed: %v", chatErr)
	}
	if strings.Contains(chatOut, "Lory ReAct Orchestrator") {
		t.Errorf("RunChat must not print 'Lory ReAct Orchestrator'")
	}
}

func TestCLI_KnownBugs(t *testing.T) {
	t.Run("Issue_45_HelpExitZeroAndNoSideEffects", func(t *testing.T) {
		home := isolateCmdHome(t)

		// Create credentials.json and token so we verify logout --help does not delete them.
		authSrv := newQAPlatformServer(t, "keep_api_key", "high", nil)
		if _, err := auth.LoginWithAPIKeyWithBaseURL(authSrv.URL, "keep_api_key"); err != nil {
			t.Fatalf("LoginWithAPIKeyWithBaseURL failed: %v", err)
		}
		if err := auth.SetToken("tok_keep_intact"); err != nil {
			t.Fatalf("SetToken failed: %v", err)
		}
		credsPath := filepath.Join(home, ".lorikeet", "credentials.json")
		tokPath := filepath.Join(home, ".lorikeet", "token")

		subcommands := [][]string{
			{"login"},
			{"logout"},
			{"whoami"},
			{"status"},
			{"auth"},
			{"auth", "login"},
			{"auth", "logout"},
			{"auth", "whoami"},
			{"review"},
			{"scan"},
			{"fix"},
			{"diff"},
			{"chat"},
			{"retest"},
			{"findings"},
			{"export"},
			{"badge"},
			{"request-review"},
			{"token"},
			{"token", "set"},
			{"mcp"},
			{"mcp", "serve"},
			{"version"},
			{"help"},
		}

		for _, sub := range subcommands {
			args := append(append([]string{}, sub...), "--help")
			var code int
			captureHelpOutputs(t, func() {
				code = Execute(args)
			})
			if code != 0 {
				t.Errorf("Execute(%v) = %d, want 0", args, code)
			}
		}

		// Verify logout --help and auth logout --help left credentials.json and token intact.
		if data, err := os.ReadFile(credsPath); err != nil || len(data) == 0 {
			t.Errorf("expected %s to remain intact after logout --help: err=%v", credsPath, err)
		}
		if data, err := os.ReadFile(tokPath); err != nil || strings.TrimSpace(string(data)) != "tok_keep_intact" {
			t.Errorf("expected %s to remain intact after logout --help: err=%v, got=%q", tokPath, err, string(data))
		}
	})

	t.Run("Issue_46_FlagsAfterPositionalTarget", func(t *testing.T) {
		isolateCmdHome(t)
		srv := newQAPlatformServer(t, "k", "high", nil)
		workDir := t.TempDir()

		// review (before and after)
		revFile := filepath.Join(workDir, "rev.js")
		_ = os.WriteFile(revFile, []byte("const x = 1;\n"), 0644)
		for _, args := range [][]string{
			{"--base-url", srv.URL, "--format", "json", revFile},
			{revFile, "--base-url", srv.URL, "--format", "json"},
		} {
			out := captureStdout(t, func() {
				if err := RunReview(args); err != nil {
					t.Fatalf("RunReview(%v) failed: %v", args, err)
				}
			})
			var parsed map[string]interface{}
			if err := json.Unmarshal([]byte(out), &parsed); err != nil {
				t.Fatalf("RunReview(%v) did not output valid JSON: %v\n%s", args, err, out)
			}
		}

		// fix (before and after)
		fixBefore := filepath.Join(workDir, "fix_before.js")
		fixAfter := filepath.Join(workDir, "fix_after.js")
		_ = os.WriteFile(fixBefore, []byte("const x = 1;\n"), 0644)
		_ = os.WriteFile(fixAfter, []byte("const x = 1;\n"), 0644)
		for _, tc := range []struct {
			args []string
			path string
		}{
			{[]string{"--base-url", srv.URL, "--format", "json", fixBefore}, fixBefore},
			{[]string{fixAfter, "--base-url", srv.URL, "--format", "json"}, fixAfter},
		} {
			out := captureStdout(t, func() {
				if err := RunFix(tc.args); err != nil {
					t.Fatalf("RunFix(%v) failed: %v", tc.args, err)
				}
			})
			var parsed map[string]interface{}
			if err := json.Unmarshal([]byte(out), &parsed); err != nil {
				t.Fatalf("RunFix(%v) did not output valid JSON: %v", tc.args, err)
			}
			content, _ := os.ReadFile(tc.path)
			if !strings.Contains(string(content), "safe()") {
				t.Errorf("RunFix(%v) did not apply fix to %s (got %q)", tc.args, tc.path, string(content))
			}
		}

		// retest (before and after)
		retestSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		}))
		defer retestSrv.Close()
		retestRepo := t.TempDir()
		for _, args := range [][]string{
			{"--repo", retestRepo, "--target", retestSrv.URL, "LOR-0001"},
			{"LOR-0001", "--repo", retestRepo, "--target", retestSrv.URL},
		} {
			if err := RunRetest(args); err != nil {
				t.Fatalf("RunRetest(%v) failed: %v", args, err)
			}
		}

		// request-review (before and after)
		for _, args := range [][]string{
			{"--notes", "verify patch", "0001"},
			{"0001", "--notes", "verify patch"},
		} {
			var rrErr error
			out := captureStdout(t, func() {
				rrErr = RunRequestReview(args)
			})
			if rrErr == nil {
				t.Fatalf("RunRequestReview(%v) expected error, got nil", args)
			}
			if !strings.Contains(out, "verify patch") {
				t.Errorf("RunRequestReview(%v) did not honor --notes flag in output: %s", args, out)
			}
		}

		// scan (local & web, before and after)
		for _, args := range [][]string{
			{"--base-url", srv.URL, "--format", "json", revFile},
			{revFile, "--base-url", srv.URL, "--format", "json"},
			{"--base-url", srv.URL, "--format", "json", "http://mock.local"},
			{"http://mock.local", "--base-url", srv.URL, "--format", "json"},
		} {
			out := captureStdout(t, func() {
				if err := RunScan(args); err != nil {
					t.Fatalf("RunScan(%v) failed: %v", args, err)
				}
			})
			var parsed map[string]interface{}
			if err := json.Unmarshal([]byte(out), &parsed); err != nil {
				t.Fatalf("RunScan(%v) did not output valid JSON: %v", args, err)
			}
		}

		// diff (before and after)
		gitRepo := initTestGitRepo(t)
		diffFile := filepath.Join(gitRepo, "app.js")
		_ = os.WriteFile(diffFile, []byte("const a = 1;\n"), 0644)
		_ = exec.Command("git", "-C", gitRepo, "add", ".").Run()
		_ = exec.Command("git", "-C", gitRepo, "commit", "-m", "init").Run()
		_ = os.WriteFile(diffFile, []byte("const a = 2;\n"), 0644)
		chdirTemp(t, gitRepo)
		for _, args := range [][]string{
			{"--base-url", srv.URL, "--format", "json", "HEAD"},
			{"HEAD", "--base-url", srv.URL, "--format", "json"},
		} {
			out := captureStdout(t, func() {
				if err := RunDiff(args); err != nil {
					t.Fatalf("RunDiff(%v) failed: %v", args, err)
				}
			})
			var parsed map[string]interface{}
			if err := json.Unmarshal([]byte(out), &parsed); err != nil {
				t.Fatalf("RunDiff(%v) did not output valid JSON: %v", args, err)
			}
		}

		// badge (before and after)
		badge1 := filepath.Join(workDir, "b1.svg")
		badge2 := filepath.Join(workDir, "b2.svg")
		if err := RunBadge([]string{"--format", "svg", "--out", badge1, "before.example.com"}); err != nil {
			t.Fatalf("RunBadge before target failed: %v", err)
		}
		if err := RunBadge([]string{"after.example.com", "--format", "svg", "--out", badge2}); err != nil {
			t.Fatalf("RunBadge after target failed: %v", err)
		}
		for _, p := range []string{badge1, badge2} {
			b, err := os.ReadFile(p)
			if err != nil || !strings.Contains(string(b), "<svg") {
				t.Errorf("expected SVG badge at %s: err=%v", p, err)
			}
		}

		// findings (before and after positional)
		findingsRepo := t.TempDir()
		_ = os.WriteFile(filepath.Join(findingsRepo, "api.js"), []byte("app.get('/x', (req,res)=>{\n const q='SELECT * FROM x WHERE id='+req.query.id;\n});\n"), 0644)
		for _, args := range [][]string{
			{"--repo", findingsRepo, "--format", "json"},
			{"ignored-pos", "--repo", findingsRepo, "--format", "json"},
		} {
			out := captureStdout(t, func() {
				if err := RunFindings(args); err != nil {
					t.Fatalf("RunFindings(%v) failed: %v", args, err)
				}
			})
			var parsed map[string]interface{}
			if err := json.Unmarshal([]byte(out), &parsed); err != nil {
				t.Fatalf("RunFindings(%v) did not output valid JSON: %v", args, err)
			}
		}

		// export (before and after positional)
		exp1 := filepath.Join(workDir, "exp1.json")
		exp2 := filepath.Join(workDir, "exp2.json")
		if err := RunExport([]string{"--repo", findingsRepo, "--format", "json", "--out", exp1}); err != nil {
			t.Fatalf("RunExport before positional failed: %v", err)
		}
		if err := RunExport([]string{"ignored-pos", "--repo", findingsRepo, "--format", "json", "--out", exp2}); err != nil {
			t.Fatalf("RunExport after positional failed: %v", err)
		}
		for _, p := range []string{exp1, exp2} {
			b, err := os.ReadFile(p)
			if err != nil || !strings.HasPrefix(string(b), "[") {
				t.Errorf("expected JSON export at %s: err=%v", p, err)
			}
		}
	})

	t.Run("Issue_49_FindingsToRetestPersistence", func(t *testing.T) {
		isolateCmdHome(t)
		repoDir := t.TempDir()
		code := `app.get('/users', (req, res) => {
  const sql = "SELECT * FROM users WHERE id = " + req.query.id;
});
app.post('/orders', (req, res) => {
  const sql2 = "SELECT * FROM orders WHERE id = " + req.body.id;
});
`
		if err := os.WriteFile(filepath.Join(repoDir, "routes.js"), []byte(code), 0644); err != nil {
			t.Fatal(err)
		}

		out := captureStdout(t, func() {
			if err := RunFindings([]string{"--repo", repoDir, "--format", "json"}); err != nil {
				t.Fatalf("RunFindings failed: %v", err)
			}
		})
		var payload struct {
			TotalFindings int `json:"total_findings"`
			Findings      []struct {
				ID     string `json:"id"`
				Method string `json:"method"`
				Route  string `json:"route"`
			} `json:"findings"`
		}
		if err := json.Unmarshal([]byte(out), &payload); err != nil {
			t.Fatalf("RunFindings json invalid: %v\n%s", err, out)
		}
		if payload.TotalFindings < 2 {
			t.Fatalf("expected >= 2 findings, got %d", payload.TotalFindings)
		}

		// Simulate separate CLI invocation by clearing in-memory registry.
		retest.ClearFindings()

		var seenMu sync.Mutex
		var seenMethod, seenPath string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenMu.Lock()
			seenMethod = r.Method
			seenPath = r.URL.Path
			seenMu.Unlock()
			w.WriteHeader(http.StatusForbidden)
		}))
		defer srv.Close()

		// Retest LOR-0002 (non-default finding ID persisted by RunFindings)
		if err := RunRetest([]string{"--repo", repoDir, "--target", srv.URL, "LOR-0002"}); err != nil {
			t.Fatalf("RunRetest LOR-0002 after ClearFindings failed: %v", err)
		}
		seenMu.Lock()
		gotMethod, gotPath := seenMethod, seenPath
		seenMu.Unlock()
		if gotMethod != "POST" || gotPath != "/orders" {
			t.Errorf("expected retest replay POST /orders, got %s %s", gotMethod, gotPath)
		}
	})

	t.Run("Issue_50_IsWebTargetAndScanMissingFile", func(t *testing.T) {
		isolateCmdHome(t)
		cases := []struct {
			input string
			want  bool
		}{
			{"missing.go", false},
			{"app.py", false},
			{"foo.js", false},
			{"config.yaml", false},
			{"--foo.bar", false},
			{"--format=json", false},
			{"example.com", true},
			{"https://missing.go", true},
			{"localhost:8080", true},
			{"127.0.0.1:3000", true},
			{"./local/file.go", false},
		}
		for _, tc := range cases {
			if got := IsWebTarget(tc.input); got != tc.want {
				t.Errorf("IsWebTarget(%q) = %v, want %v", tc.input, got, tc.want)
			}
		}

		chdirTemp(t, t.TempDir())
		err := RunScan([]string{"missing.go"})
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "file not found") {
			t.Fatalf("expected error containing 'file not found', got %v", err)
		}
	})

	t.Run("Issue_52_DiffSubdirSpacesAndCleanTree", func(t *testing.T) {
		isolateCmdHome(t)
		var reviewed []string
		srv := newMockDiffReviewServer(t, func(body map[string]interface{}) {
			if fn, ok := body["filename"].(string); ok {
				reviewed = append(reviewed, fn)
			}
		})

		repoDir := initTestGitRepo(t)
		subDir := filepath.Join(repoDir, "services", "api")
		if err := os.MkdirAll(subDir, 0755); err != nil {
			t.Fatal(err)
		}
		fp := filepath.Join(subDir, "my file.js")
		_ = os.WriteFile(fp, []byte("const v = 1;\n"), 0644)
		_ = exec.Command("git", "-C", repoDir, "add", ".").Run()
		_ = exec.Command("git", "-C", repoDir, "commit", "-m", "init").Run()

		_ = os.WriteFile(fp, []byte("const v = 2;\n"), 0644)
		chdirTemp(t, subDir)

		out := captureStdout(t, func() {
			if err := RunDiff([]string{"--base-url", srv.URL, "--format", "json"}); err != nil {
				t.Fatalf("RunDiff from subdir with spaced filename failed: %v", err)
			}
		})
		var parsed map[string]interface{}
		if err := json.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatalf("expected valid JSON from RunDiff, got %v: %s", err, out)
		}
		if len(reviewed) != 1 || reviewed[0] != "my file.js" {
			t.Fatalf("expected 'my file.js' to be reviewed, got %v", reviewed)
		}

		// Commit change -> clean tree
		_ = exec.Command("git", "-C", repoDir, "add", ".").Run()
		_ = exec.Command("git", "-C", repoDir, "commit", "-m", "clean").Run()
		cleanOut := captureStdout(t, func() {
			if err := RunDiff([]string{"--base-url", srv.URL, "--format", "json"}); err != nil {
				t.Fatalf("RunDiff clean tree failed: %v", err)
			}
		})
		var cleanParsed struct {
			TotalFindings int `json:"total_findings"`
		}
		if err := json.Unmarshal([]byte(cleanOut), &cleanParsed); err != nil {
			t.Fatalf("expected valid JSON on clean tree, got %v: %s", err, cleanOut)
		}
		if cleanParsed.TotalFindings != 0 {
			t.Errorf("expected total_findings 0 on clean tree, got %d", cleanParsed.TotalFindings)
		}
	})

	t.Run("Issue_53_ReviewMissingTargetAndGates", func(t *testing.T) {
		isolateCmdHome(t)
		srv := newQAPlatformServer(t, "k", "high", nil)

		if err := RunReview([]string{"--base-url", srv.URL, "nonexistent.js"}); err == nil {
			t.Errorf("expected error for nonexistent.js")
		}

		fp := filepath.Join(t.TempDir(), "vuln.js")
		_ = os.WriteFile(fp, []byte("const x = 1;\n"), 0644)

		t.Setenv("CI", "true")
		if err := RunReview([]string{"--base-url", srv.URL, "--format", "mcp", fp}); err == nil {
			t.Errorf("expected error for RunReview --format mcp with CI=true and findings")
		}

		t.Setenv("CI", "")
		if err := RunReview([]string{"--base-url", srv.URL, "--format", "mcp", "--fail-on", "high", fp}); err == nil {
			t.Errorf("expected error for RunReview --format mcp --fail-on high when high findings exist")
		}
	})

	t.Run("Issue_58_TLSAndInsecureFlag", func(t *testing.T) {
		isolateCmdHome(t)

		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/ptaas/tools/scan-api.php" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]interface{}{
					"score":      100,
					"target":     "https://mock.local",
					"scanned_at": "2026-12-03",
					"categories": []interface{}{},
				})
				return
			}
			w.WriteHeader(http.StatusForbidden)
		}))
		defer tlsSrv.Close()

		repoDir := t.TempDir()
		if err := RunRetest([]string{"--repo", repoDir, "--target", tlsSrv.URL, "LOR-0001"}); err == nil {
			t.Errorf("expected RunRetest to fail against untrusted TLS server without --insecure")
		}
		if err := RunRetest([]string{"--repo", repoDir, "--target", tlsSrv.URL, "--insecure", "LOR-0001"}); err != nil {
			t.Errorf("expected RunRetest with --insecure to succeed, got %v", err)
		}

		if err := RunScan([]string{"--base-url", tlsSrv.URL, "--format", "json", "https://mock.local"}); err == nil {
			t.Errorf("expected RunScan to fail against untrusted TLS server without --insecure")
		}
		if err := RunScan([]string{"--base-url", tlsSrv.URL, "--insecure", "--format", "json", "https://mock.local"}); err != nil {
			t.Errorf("expected RunScan with --insecure to succeed, got %v", err)
		}
	})

	t.Run("Issue_60_NoFakeDispatchOrFakeOrchestrator", func(t *testing.T) {
		isolateCmdHome(t)

		var reqErr error
		reqOut := captureStdout(t, func() {
			reqErr = RunRequestReview([]string{"--notes", "escalate", "0001"})
		})
		if reqErr == nil {
			t.Errorf("expected RunRequestReview to return error")
		}
		if strings.Contains(reqOut, "REV-") || strings.Contains(reqOut, "Dispatched") {
			t.Errorf("RunRequestReview printed fake dispatch output: %s", reqOut)
		}

		chatDir := t.TempDir()
		chdirTemp(t, chatDir)
		oldStdin := os.Stdin
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdin = r
		defer func() {
			os.Stdin = oldStdin
			_ = r.Close()
		}()
		_, _ = w.WriteString("explain security\n/exit\n")
		_ = w.Close()

		var chatErr error
		chatOut := captureStdout(t, func() {
			chatErr = RunChat([]string{"--repo", chatDir})
		})
		if chatErr != nil {
			t.Fatalf("RunChat failed: %v", chatErr)
		}
		if strings.Contains(chatOut, "Lory ReAct Orchestrator") {
			t.Errorf("RunChat printed forbidden 'Lory ReAct Orchestrator'")
		}
	})

	t.Run("Issue_61_FailOnAndCommonFlagsAcrossAll4", func(t *testing.T) {
		isolateCmdHome(t)

		var authMu sync.Mutex
		seenTokens := map[string]string{}
		srv := newQAPlatformServer(t, "k", "high", func(path, authHeader string) {
			authMu.Lock()
			seenTokens[path] = authHeader
			authMu.Unlock()
		})

		// Prepare local file (3 lines for --max-lines checks)
		workDir := t.TempDir()
		sampleFile := filepath.Join(workDir, "vuln.js")
		_ = os.WriteFile(sampleFile, []byte("const a = 1;\nconst b = 2;\nconst c = 3;\n"), 0644)

		// Prepare git repo for diff
		gitRepo := initTestGitRepo(t)
		diffFile := filepath.Join(gitRepo, "diff.js")
		_ = os.WriteFile(diffFile, []byte("const a = 1;\nconst b = 2;\nconst c = 3;\n"), 0644)
		_ = exec.Command("git", "-C", gitRepo, "add", ".").Run()
		_ = exec.Command("git", "-C", gitRepo, "commit", "-m", "init").Run()
		_ = os.WriteFile(diffFile, []byte("const a = 10;\nconst b = 20;\nconst c = 30;\n"), 0644)

		// Prepare repo for findings (contains critical/high finding)
		findingsRepo := t.TempDir()
		_ = os.WriteFile(filepath.Join(findingsRepo, "routes.js"), []byte("app.get('/u', (req,res)=>{\n const q='SELECT * FROM u WHERE id='+req.query.id;\n});\n"), 0644)

		// 1. --fail-on high errors across all 4 commands (and web scan)
		if err := RunReview([]string{"--base-url", srv.URL, "--fail-on", "high", "--format", "json", sampleFile}); err == nil {
			t.Errorf("RunReview --fail-on high expected error")
		}
		if err := RunScan([]string{"--base-url", srv.URL, "--fail-on", "high", "--format", "json", sampleFile}); err == nil {
			t.Errorf("RunScan (file) --fail-on high expected error")
		}
		if err := RunScan([]string{"--base-url", srv.URL, "--fail-on", "high", "--format", "json", "http://mock.local"}); err == nil {
			t.Errorf("RunScan (web) --fail-on high expected error")
		}
		chdirTemp(t, gitRepo)
		if err := RunDiff([]string{"--base-url", srv.URL, "--fail-on", "high", "--format", "json"}); err == nil {
			t.Errorf("RunDiff --fail-on high expected error")
		}
		if err := RunFindings([]string{"--repo", findingsRepo, "--fail-on", "high", "--format", "json"}); err == nil {
			t.Errorf("RunFindings --fail-on high expected error")
		}

		// 2. --format table|text|json|mcp, --min-severity, --max-lines, --token across all 4
		formats := []string{"table", "text", "json", "mcp"}
		for _, format := range formats {
			for _, tc := range []struct {
				name string
				fn   func() error
			}{
				{"review", func() error {
					return RunReview([]string{"--base-url", srv.URL, "--format", format, "--min-severity", "critical", "--max-lines", "100", "--token", "tok_61", "--fail-on", "none", sampleFile})
				}},
				{"scan-file", func() error {
					return RunScan([]string{"--base-url", srv.URL, "--format", format, "--min-severity", "critical", "--max-lines", "100", "--token", "tok_61", "--fail-on", "none", sampleFile})
				}},
				{"scan-web", func() error {
					return RunScan([]string{"--base-url", srv.URL, "--format", format, "--min-severity", "critical", "--max-lines", "100", "--token", "tok_61", "--fail-on", "none", "http://mock.local"})
				}},
				{"diff", func() error {
					return RunDiff([]string{"--base-url", srv.URL, "--format", format, "--min-severity", "critical", "--max-lines", "100", "--token", "tok_61", "--fail-on", "none"})
				}},
				{"findings", func() error {
					return RunFindings([]string{"--repo", findingsRepo, "--format", format, "--min-severity", "high", "--max-lines", "100", "--token", "tok_61", "--fail-on", "none"})
				}},
			} {
				var err error
				out := captureStdout(t, func() {
					err = tc.fn()
				})
				if err != nil {
					t.Errorf("%s --format %s failed: %v", tc.name, format, err)
				}
				if format == "json" || format == "mcp" {
					var js map[string]interface{}
					if jErr := json.Unmarshal([]byte(out), &js); jErr != nil {
						t.Errorf("%s --format %s produced invalid JSON: %v\n%s", tc.name, format, jErr, out)
					}
				}
			}
		}

		// Verify --token was forwarded on review and web scan requests
		authMu.Lock()
		revAuth := seenTokens["/ptaas/ajax/lory-code-review.php"]
		webAuth := seenTokens["/ptaas/tools/scan-api.php"]
		authMu.Unlock()
		if revAuth != "Bearer tok_61" {
			t.Errorf("expected Bearer tok_61 on review endpoint, got %q", revAuth)
		}
		if webAuth != "Bearer tok_61" {
			t.Errorf("expected Bearer tok_61 on web scan endpoint, got %q", webAuth)
		}

		// Verify --max-lines 1 enforces limit on review, scan, diff
		if err := RunReview([]string{"--base-url", srv.URL, "--max-lines", "1", sampleFile}); err == nil {
			t.Errorf("expected RunReview --max-lines 1 error on 3-line file")
		}
		if err := RunScan([]string{"--base-url", srv.URL, "--max-lines", "1", sampleFile}); err == nil {
			t.Errorf("expected RunScan --max-lines 1 error on 3-line file")
		}
		if err := RunDiff([]string{"--base-url", srv.URL, "--max-lines", "1"}); err == nil {
			t.Errorf("expected RunDiff --max-lines 1 error on 3-line file")
		}
	})

	t.Run("Issue_63_WhoamiTokenSourcesAndLoginValidation", func(t *testing.T) {
		home := isolateCmdHome(t)
		authSrv := newQAPlatformServer(t, "valid_key_63", "high", nil)

		// 1. RunWhoami reflects LORIKEET_TOKEN (table + json)
		t.Setenv("LORIKEET_TOKEN", "lkmcp_env_token_63")
		tableEnvOut := captureStdout(t, func() {
			if err := RunWhoami([]string{}); err != nil {
				t.Fatalf("RunWhoami table with LORIKEET_TOKEN failed: %v", err)
			}
		})
		if !strings.Contains(tableEnvOut, "LORIKEET_TOKEN") {
			t.Errorf("expected LORIKEET_TOKEN in whoami table output: %s", tableEnvOut)
		}

		jsonEnvOut := captureStdout(t, func() {
			if err := RunWhoami([]string{"--format", "json"}); err != nil {
				t.Fatalf("RunWhoami json with LORIKEET_TOKEN failed: %v", err)
			}
		})
		var envPayload struct {
			Authenticated bool   `json:"authenticated"`
			Source        string `json:"source"`
			TokenSource   string `json:"token_source"`
			HasToken      bool   `json:"has_token"`
		}
		if err := json.Unmarshal([]byte(jsonEnvOut), &envPayload); err != nil {
			t.Fatalf("invalid json from RunWhoami: %v", err)
		}
		if !envPayload.Authenticated || envPayload.Source != "LORIKEET_TOKEN" || envPayload.TokenSource != "LORIKEET_TOKEN" || !envPayload.HasToken {
			t.Errorf("unexpected whoami json for LORIKEET_TOKEN: %+v", envPayload)
		}

		// 2. RunWhoami reflects ~/.lorikeet/token (table + json)
		t.Setenv("LORIKEET_TOKEN", "")
		if err := RunToken([]string{"set", "lkmcp_file_token_63"}); err != nil {
			t.Fatalf("RunToken set failed: %v", err)
		}
		tableFileOut := captureStdout(t, func() {
			if err := RunWhoami([]string{}); err != nil {
				t.Fatalf("RunWhoami table with token file failed: %v", err)
			}
		})
		if !strings.Contains(tableFileOut, "token_file") {
			t.Errorf("expected token_file in whoami table output: %s", tableFileOut)
		}

		jsonFileOut := captureStdout(t, func() {
			if err := RunWhoami([]string{"--format", "json"}); err != nil {
				t.Fatalf("RunWhoami json with token file failed: %v", err)
			}
		})
		var filePayload struct {
			Authenticated bool   `json:"authenticated"`
			Source        string `json:"source"`
			TokenSource   string `json:"token_source"`
			HasToken      bool   `json:"has_token"`
		}
		if err := json.Unmarshal([]byte(jsonFileOut), &filePayload); err != nil {
			t.Fatalf("invalid json from RunWhoami: %v", err)
		}
		if !filePayload.Authenticated || filePayload.Source != "token_file" || filePayload.TokenSource != "token_file" || !filePayload.HasToken {
			t.Errorf("unexpected whoami json for token_file: %+v", filePayload)
		}

		// 3. RunLogin rejects invalid --api-key (401) without saving credentials
		credsPath := filepath.Join(home, ".lorikeet", "credentials.json")
		_ = os.Remove(credsPath)
		if err := RunLogin([]string{"--base-url", authSrv.URL, "--api-key", "bad_key_401"}); err == nil {
			t.Fatalf("expected RunLogin to reject invalid API key (401)")
		}
		if _, err := os.Stat(credsPath); !os.IsNotExist(err) {
			t.Fatalf("expected credentials.json not to exist after rejected API key, stat err=%v", err)
		}

		// 4. RunLogin accepts valid --api-key and saves credentials
		if err := RunLogin([]string{"--base-url", authSrv.URL, "--api-key", "valid_key_63"}); err != nil {
			t.Fatalf("expected RunLogin to accept valid API key, got %v", err)
		}
		if data, err := os.ReadFile(credsPath); err != nil || !strings.Contains(string(data), "qa@example.com") {
			t.Fatalf("expected saved credentials.json with qa@example.com, err=%v, data=%s", err, string(data))
		}
	})

	t.Run("Issue_66_ExportFindingsAndBadgeValidation", func(t *testing.T) {
		isolateCmdHome(t)
		repoDir := t.TempDir()

		// Repo with both CRITICAL (CWE-89) and HIGH (CWE-918) findings in routes
		code := `app.get('/users', (req, res) => {
  const sql = "SELECT * FROM users WHERE id = " + req.query.id;
});
app.post('/proxy', (req, res) => {
  axios.get(req.query.target);
});
`
		_ = os.WriteFile(filepath.Join(repoDir, "server.js"), []byte(code), 0644)

		// RunExport validation
		if err := RunExport([]string{"--repo", repoDir, "--format", "xml"}); err == nil {
			t.Errorf("expected RunExport to fail on unknown --format")
		}
		if err := RunExport([]string{"--repo", repoDir, "--format", "pdf"}); err == nil {
			t.Errorf("expected RunExport --format pdf without --out to fail")
		}

		// RunFindings table alignment between [CRITICAL] and [HIGH]
		tableOut := captureStdout(t, func() {
			if err := RunFindings([]string{"--repo", repoDir, "--format", "table"}); err != nil {
				t.Fatalf("RunFindings table failed: %v", err)
			}
		})
		var critLine, highLine string
		for _, line := range strings.Split(tui.StripANSI(tableOut), "\n") {
			if strings.Contains(line, "[CRITICAL]") {
				critLine = line
			}
			if strings.Contains(line, "[ HIGH ]") {
				highLine = line
			}
		}
		if critLine == "" || highLine == "" {
			t.Fatalf("expected both [CRITICAL] and [ HIGH ] rows in output:\n%s", tableOut)
		}
		for _, col := range []struct {
			name string
			crit string
			high string
		}{
			{"CVSS", "9.8", "8.8"},
			{"CWE", "CWE-89", "CWE-918"},
			{"STATUS", "○ OPEN", "○ OPEN"},
			{"ENDPOINT", "GET /users", "POST /proxy"},
		} {
			critIdx := utf8.RuneCountInString(critLine[:strings.Index(critLine, col.crit)])
			highIdx := utf8.RuneCountInString(highLine[:strings.Index(highLine, col.high)])
			if critIdx != highIdx {
				t.Errorf("%s column misalignment: [CRITICAL] at %d, [ HIGH ] at %d\n%s\n%s", col.name, critIdx, highIdx, critLine, highLine)
			}
		}

		// RunFindings --format json outputs valid JSON
		jsonOut := captureStdout(t, func() {
			if err := RunFindings([]string{"--repo", repoDir, "--format", "json"}); err != nil {
				t.Fatalf("RunFindings json failed: %v", err)
			}
		})
		var fPayload struct {
			TotalFindings int           `json:"total_findings"`
			Findings      []interface{} `json:"findings"`
		}
		if err := json.Unmarshal([]byte(jsonOut), &fPayload); err != nil {
			t.Fatalf("RunFindings --format json produced invalid JSON: %v\n%s", err, jsonOut)
		}
		if fPayload.TotalFindings < 2 {
			t.Errorf("expected >= 2 findings in json output, got %d", fPayload.TotalFindings)
		}

		// RunBadge validation
		if err := RunBadge([]string{"--style", "invalid-style"}); err == nil {
			t.Errorf("expected RunBadge to reject invalid --style")
		}
		if err := RunBadge([]string{"--theme", "invalid-theme"}); err == nil {
			t.Errorf("expected RunBadge to reject invalid --theme")
		}
		if err := RunBadge([]string{"--format", "invalid-format"}); err == nil {
			t.Errorf("expected RunBadge to reject invalid --format")
		}
	})
}
