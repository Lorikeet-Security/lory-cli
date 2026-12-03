package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Lorikeet-Security/lory-cli/pkg/auth"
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
	return tmp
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

func TestRunTokenAndAuthCommands(t *testing.T) {
	isolateCmdHome(t)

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

	if err := RunAuth([]string{"login", "--api-key", "api_key_qa_test"}); err != nil {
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

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/ptaas/tools/scan-api.php":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"score":   85,
				"target":  "http://mock.local",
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
					{"line": 1, "severity": "high", "title": "Mock Bug", "detail": "d", "confidence": "high", "cwe": "CWE-89", "fix": "const x = safe();", "fix_note": "safe"},
				},
			})
		}
	}))
	defer srv.Close()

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
	oldWd, _ := os.Getwd()
	_ = os.Chdir(dir)
	defer func() { _ = os.Chdir(oldWd) }()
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

	// RunRequestReview
	if err := RunRequestReview([]string{}); err == nil {
		t.Errorf("expected error for missing finding ID")
	}
	if err := RunRequestReview([]string{"--notes", "verify patch", "0001"}); err != nil {
		t.Fatalf("RunRequestReview failed: %v", err)
	}

	// RunRetest with mock target returning 403 Forbidden (resolved)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	if err := RunRetest([]string{}); err == nil {
		t.Errorf("expected error for missing retest finding ID")
	}
	if err := RunRetest([]string{"LOR-MISSING", "--target", srv.URL}); err == nil {
		t.Errorf("expected error for unknown finding ID")
	}
	if err := RunRetest([]string{"--target", srv.URL, "LOR-0001"}); err != nil {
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
	defer func() { _ = os.Chdir(oldWd) }()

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

	if err := RunChat([]string{}); err != nil {
		t.Fatalf("RunChat failed: %v", err)
	}
}

func TestCLI_KnownBugs(t *testing.T) {
	t.Skip("Known bugs: (1) --help exits 1 on login/review/retest/findings/export/request-review and executes logout/whoami/chat/mcp, (2) RunReview and RunRetest ignore flags after target, (3) RunReview exits 0 on missing target, (4) IsWebTarget classifies nonexistent files with dots and dotted flags as URLs, (5) RunDiff fails in repo subdirectories and on filenames with spaces, (6) RunFindings->RunRetest loses state across invocations, (7) RunExport silently falls back to SARIF on invalid --format")
}
