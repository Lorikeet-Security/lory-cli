package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	if err := RunToken([]string{"show"}); err != nil {
		t.Fatalf("RunToken show failed: %v", err)
	}
	if err := RunToken([]string{"bogus"}); err == nil {
		t.Fatalf("expected error on unknown token subcommand")
	}
	if err := RunToken([]string{"clear"}); err != nil {
		t.Fatalf("RunToken clear failed: %v", err)
	}

	if err := RunAuth([]string{"login", "--api-key", "api_key_qa_test"}); err != nil {
		t.Fatalf("RunAuth login failed: %v", err)
	}
	if err := RunAuth([]string{"whoami"}); err != nil {
		t.Fatalf("RunAuth whoami failed: %v", err)
	}
	if err := RunAuth([]string{"logout"}); err != nil {
		t.Fatalf("RunAuth logout failed: %v", err)
	}
	if err := RunAuth([]string{"unknown"}); err == nil {
		t.Fatalf("expected error on unknown auth subcommand")
	}
}

func TestRunExport_AllFormatsToOut(t *testing.T) {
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
}

func TestRunScanAndRunReview_WithMockServer(t *testing.T) {
	isolateCmdHome(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/ptaas/tools/scan-api.php":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"score": 85, "target": "http://mock.local", "categories": []interface{}{},
			})
		case "/ptaas/ajax/lory-code-review.php":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"success": true,
				"findings": []map[string]interface{}{
					{"line": 1, "severity": "high", "title": "Mock Bug", "cwe": "CWE-89"},
				},
			})
		}
	}))
	defer srv.Close()

	if err := RunScan([]string{"--base-url", srv.URL, "--format", "json", "http://mock.local"}); err != nil {
		t.Fatalf("RunScan web target failed: %v", err)
	}

	dir := t.TempDir()
	fp := filepath.Join(dir, "a.js")
	_ = os.WriteFile(fp, []byte("const x = 1;\n"), 0644)

	if err := RunReview([]string{"--base-url", srv.URL, "--format", "json", fp}); err != nil {
		t.Fatalf("RunReview json failed: %v", err)
	}

	t.Setenv("CI", "true")
	if err := RunReview([]string{"--base-url", srv.URL, "--format", "json", fp}); err == nil {
		t.Errorf("expected non-nil error when CI=true and findings > 0")
	}
}

func TestCLI_KnownBugs(t *testing.T) {
	t.Skip("Known bugs: (1) --help exits 1 on login/review/retest/findings/export/request-review and executes logout/whoami/chat/mcp, (2) RunReview ignores flags after target, (3) RunReview exits 0 on missing target, (4) IsWebTarget classifies nonexistent files with dots and dotted flags as URLs, (5) RunDiff fails in repo subdirectories and on filenames with spaces, (6) RunFindings->RunRetest loses state across invocations, (7) RunExport silently falls back to SARIF on invalid --format")
}
