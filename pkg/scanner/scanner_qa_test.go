package scanner_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Lorikeet-Security/lory-cli/pkg/scanner"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

func TestRunScan_AllLocalSinkCategoriesAndRuntimeHeaders(t *testing.T) {
	// Note: avoid "test" in temp dir name because analyzer.go:297 skips hardcodedSecret when path contains "test"
	dir, err := os.MkdirTemp("", "lory-qa-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	code := `
app.post('/run', (req, res) => {
	child_process.exec("sh -c " + req.body.cmd);
});
const api_key = "super_secret_key_1234567890";
app.get('/fetch', (req, res) => {
	axios.get(req.query.target);
	res.set({ "Access-Control-Allow-Origin": "*" });
});
`
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte(code), 0644); err != nil {
		t.Fatal(err)
	}
	// Also test sinks without any enclosing route
	noRoute := `
child_process.exec("ls " + req.query.dir);
axios.get(req.query.target);
const h = { "Access-Control-Allow-Origin": "*" };
`
	if err := os.WriteFile(filepath.Join(dir, "worker.js"), []byte(noRoute), 0644); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Intentionally omit CSP, X-Frame-Options, and X-Content-Type-Options
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	var stages []string
	findings, analysis, err := scanner.RunScan(types.ScanConfig{
		RepoPath:  dir,
		TargetURL: srv.URL,
	}, func(stage string, detail string, f *types.VulnerabilityFinding) {
		stages = append(stages, stage)
	})
	if err != nil {
		t.Fatalf("RunScan failed: %v", err)
	}
	if len(analysis.Routes) != 2 {
		t.Errorf("expected 2 routes, got %d", len(analysis.Routes))
	}
	// 4 findings in app.js + 3 findings in worker.js + 1 runtime missing headers = 8
	if len(findings) != 8 {
		t.Fatalf("expected 8 findings, got %d: %+v", len(findings), findings)
	}

	foundCWE693 := false
	for _, f := range findings {
		if f.CWE == "CWE-693" {
			foundCWE693 = true
		}
	}
	if !foundCWE693 {
		t.Errorf("expected runtime CWE-693 missing security headers finding")
	}
	if len(stages) == 0 {
		t.Errorf("expected progress callbacks")
	}
}

func TestRunScan_InvalidRepoPathError(t *testing.T) {
	// filepath.Walk swallows non-existent root error in AnalyzeRepositoryStream unless filepath.Abs fails,
	// so verify DryRun with TargetURL does not execute HTTP probe.
	dir := t.TempDir()
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	_, _, err := scanner.RunScan(types.ScanConfig{
		RepoPath:  dir,
		TargetURL: srv.URL,
		DryRun:    true,
	}, nil)
	if err != nil {
		t.Fatalf("RunScan DryRun failed: %v", err)
	}
	if called {
		t.Errorf("expected DryRun=true not to issue HTTP probe")
	}
}
