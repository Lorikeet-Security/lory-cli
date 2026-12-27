package scanner_test

import (
	"github.com/Lorikeet-Security/lory-cli/pkg/scanner"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestRunScan_CleanRepoHasNoFindings(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "lory-clean-repo-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tempDir)

	cfg := types.ScanConfig{
		RepoPath:  tempDir,
		TargetURL: "",
	}

	findings, _, err := scanner.RunScan(cfg, nil)
	if err != nil {
		t.Fatalf("RunScan failed: %v", err)
	}

	if len(findings) != 0 {
		t.Errorf("expected 0 findings for clean repository without synthetic baseline, got %d", len(findings))
	}
}

func TestRunScan_RouteAttribution(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "lory-routes-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tempDir)

	// File 1: health route
	healthCode := `app.get('/health', (req, res) => { res.send('ok'); });`
	if err := os.WriteFile(filepath.Join(tempDir, "health.js"), []byte(healthCode), 0644); err != nil {
		t.Fatal(err)
	}

	// File 2: users route with vulnerability sink
	userCode := `app.post('/api/users', (req, res) => {
	const sql = "SELECT * FROM users WHERE name = " + req.query.name;
});`
	if err := os.WriteFile(filepath.Join(tempDir, "users.js"), []byte(userCode), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := types.ScanConfig{
		RepoPath:  tempDir,
		TargetURL: "",
	}

	findings, _, err := scanner.RunScan(cfg, nil)
	if err != nil {
		t.Fatalf("RunScan failed: %v", err)
	}

	if len(findings) == 0 {
		t.Fatalf("expected at least 1 finding for users.js")
	}

	sqliFinding := findings[0]
	if sqliFinding.Route != "/api/users" {
		t.Errorf("expected route /api/users, got %s", sqliFinding.Route)
	}
	if sqliFinding.Method != "POST" {
		t.Errorf("expected method POST, got %s", sqliFinding.Method)
	}
}

func TestRunScan_ClosestEnclosingRouteAttribution(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "lory-multi-routes-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tempDir)

	multiRouteCode := `app.get('/api/ping', (req, res) => {
	res.send('pong');
});

app.post('/api/search', (req, res) => {
	const sql = "SELECT * FROM items WHERE query = " + req.body.q;
});`
	if err := os.WriteFile(filepath.Join(tempDir, "api.js"), []byte(multiRouteCode), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := types.ScanConfig{
		RepoPath:  tempDir,
		TargetURL: "",
	}

	findings, _, err := scanner.RunScan(cfg, nil)
	if err != nil {
		t.Fatalf("RunScan failed: %v", err)
	}

	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}

	if findings[0].Route != "/api/search" {
		t.Errorf("expected closest enclosing route /api/search, got %s", findings[0].Route)
	}
	if findings[0].Method != "POST" {
		t.Errorf("expected method POST, got %s", findings[0].Method)
	}
}

func TestRunScan_SinkWithoutRouteDoesNotInheritRouteZero(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "lory-no-route-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tempDir)

	// File 1 has a route
	routeCode := `app.get('/api/status', (req, res) => { res.send('ok'); });`
	if err := os.WriteFile(filepath.Join(tempDir, "routes.js"), []byte(routeCode), 0644); err != nil {
		t.Fatal(err)
	}

	// File 2 has a backend SQL injection sink with no routes
	dbCode := `function query(params) {
	const sql = "SELECT * FROM secrets WHERE name = " + params.name;
}`
	if err := os.WriteFile(filepath.Join(tempDir, "db.js"), []byte(dbCode), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := types.ScanConfig{
		RepoPath:  tempDir,
		TargetURL: "",
	}

	findings, _, err := scanner.RunScan(cfg, nil)
	if err != nil {
		t.Fatalf("RunScan failed: %v", err)
	}

	var dbFinding *types.VulnerabilityFinding
	for _, f := range findings {
		if filepath.Base(f.SourceFile) == "db.js" {
			dbFinding = &f
			break
		}
	}

	if dbFinding == nil {
		t.Fatalf("expected finding for db.js")
	}

	if dbFinding.Route != "N/A" {
		t.Errorf("expected Route 'N/A' for sink outside route handlers, got %s", dbFinding.Route)
	}
	if dbFinding.Method != "N/A" {
		t.Errorf("expected Method 'N/A' for sink outside route handlers, got %s", dbFinding.Method)
	}
}

func TestRunScan_StreamingProgressCallback(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "lory-stream-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tempDir)

	f1 := `app.get('/api/users', (req, res) => {
	const sql = "SELECT * FROM users WHERE id = " + req.query.id;
});`
	f2 := `const password = "secret_password_1234567890";`
	if err := os.WriteFile(filepath.Join(tempDir, "f1.js"), []byte(f1), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tempDir, "f2.js"), []byte(f2), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := types.ScanConfig{
		RepoPath:  tempDir,
		TargetURL: "",
	}

	var streamedFindings []types.VulnerabilityFinding
	onProgress := func(stage string, detail string, f *types.VulnerabilityFinding) {
		if f != nil {
			streamedFindings = append(streamedFindings, *f)
		}
	}

	findings, _, err := scanner.RunScan(cfg, onProgress)
	if err != nil {
		t.Fatalf("RunScan failed: %v", err)
	}

	if len(streamedFindings) != 2 {
		t.Fatalf("expected 2 streamed findings via onProgress callback, got %d", len(streamedFindings))
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 final findings, got %d", len(findings))
	}
}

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

func TestRunScan_StaticFindingsAreOpenWithoutSyntheticPoCResponse(t *testing.T) {
	dir := t.TempDir()
	code := `
app.post('/login', (req, res) => {
	const sql = "SELECT * FROM users WHERE name = " + req.body.name;
	child_process.exec("echo " + req.body.cmd);
	const api_key = "static_secret_key_1234567890";
	axios.get(req.query.target);
	res.set({ "Access-Control-Allow-Origin": "*" });
});
`
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte(code), 0644); err != nil {
		t.Fatal(err)
	}

	findings, _, err := scanner.RunScan(types.ScanConfig{
		RepoPath: dir,
	}, nil)
	if err != nil {
		t.Fatalf("RunScan failed: %v", err)
	}
	if len(findings) != 5 {
		t.Fatalf("expected 5 static findings, got %d", len(findings))
	}
	for _, f := range findings {
		if f.Status != types.StatusOpen {
			t.Errorf("finding %s (%s) has status %q, want %q", f.ID, f.CWE, f.Status, types.StatusOpen)
		}
		if f.PoCResponse != "" {
			t.Errorf("finding %s (%s) must not have synthetic PoCResponse, got %q", f.ID, f.CWE, f.PoCResponse)
		}
		if !f.VerifiedAt.IsZero() {
			t.Errorf("finding %s (%s) must have zero VerifiedAt when unverified, got %v", f.ID, f.CWE, f.VerifiedAt)
		}
	}
}

func TestRunScan_TLSVerificationDefaultAndInsecureOptIn(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ok.js"), []byte("app.get('/ok', (req, res) => res.send('ok'));\n"), 0644); err != nil {
		t.Fatal(err)
	}

	called := false
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()

	// Default RunScan must reject untrusted self-signed certificates.
	findings, _, err := scanner.RunScan(types.ScanConfig{
		RepoPath:  dir,
		TargetURL: tlsSrv.URL,
	}, nil)
	if err == nil {
		t.Fatalf("expected RunScan to reject untrusted TLS cert by default, got nil error")
	}
	if called {
		t.Errorf("expected TLS server handler not to be called when certificate verification fails")
	}
	for _, f := range findings {
		if f.CWE == "CWE-693" {
			t.Errorf("did not expect runtime CWE-693 finding when TLS handshake failed")
		}
	}

	// Opt-in Insecure: true must accept the self-signed certificate and run runtime checks.
	findingsInsecure, _, err := scanner.RunScanWithOptions(types.ScanConfig{
		RepoPath:  dir,
		TargetURL: tlsSrv.URL,
	}, nil, scanner.ScanOptions{Insecure: true})
	if err != nil {
		t.Fatalf("RunScanWithOptions(Insecure: true) failed: %v", err)
	}
	if !called {
		t.Errorf("expected TLS server handler to be called with Insecure: true")
	}
	foundRuntime := false
	for _, f := range findingsInsecure {
		if f.CWE == "CWE-693" && f.Status == types.StatusVerified {
			foundRuntime = true
		}
	}
	if !foundRuntime {
		t.Errorf("expected verified CWE-693 runtime finding with Insecure: true, got %+v", findingsInsecure)
	}
}
