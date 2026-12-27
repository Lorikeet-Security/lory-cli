package retest_test

import (
	"github.com/Lorikeet-Security/lory-cli/pkg/retest"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExecuteRetestResolved(t *testing.T) {
	// Mock server that returns 403 Forbidden (patched)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"error":"Forbidden"}`))
	}))
	defer server.Close()

	result, err := retest.ExecuteRetest("LOR-0001", server.URL)
	if err != nil {
		t.Fatalf("ExecuteRetest failed: %v", err)
	}

	if !result.Resolved {
		t.Errorf("expected retest to pass (resolved), but got false")
	}

	if result.NewStatus != types.StatusResolved {
		t.Errorf("expected status RESOLVED, got %s", result.NewStatus)
	}
}

func TestExecuteRetestStillVulnerable(t *testing.T) {
	// Mock server that returns 200 OK with leaked data (still vulnerable)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"balance": 10000}`))
	}))
	defer server.Close()

	result, err := retest.ExecuteRetest("LOR-0001", server.URL)
	if err != nil {
		t.Fatalf("ExecuteRetest failed: %v", err)
	}

	if result.Resolved {
		t.Errorf("expected retest to fail (still vulnerable), but got resolved=true")
	}

	if result.NewStatus != types.StatusVerified {
		t.Errorf("expected status VERIFIED, got %s", result.NewStatus)
	}
}

func TestExecuteRetestServerUnreachable(t *testing.T) {
	// Port 59999 is inactive; connection will be refused
	result, err := retest.ExecuteRetest("LOR-0001", "http://127.0.0.1:59999")
	if err == nil && result.Resolved {
		t.Errorf("expected retest to fail or be unverified on unreachable host, but got resolved=true")
	}
}

func TestExecuteRetest_DynamicReplayVector(t *testing.T) {
	var capturedMethod, capturedPath, capturedBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedMethod = r.Method
		capturedPath = r.URL.Path
		bodyBytes := make([]byte, 1024)
		n, _ := r.Body.Read(bodyBytes)
		capturedBody = string(bodyBytes[:n])
		w.WriteHeader(http.StatusForbidden) // Patched
	}))
	defer server.Close()

	customFinding := types.VulnerabilityFinding{
		ID:         "LOR-SQLI-001",
		Route:      "/api/v1/search",
		Method:     "POST",
		PoCPayload: `{"query":"' OR 1=1--"}`,
	}
	retest.RegisterFinding(customFinding)

	result, err := retest.ExecuteRetest("LOR-SQLI-001", server.URL)
	if err != nil {
		t.Fatalf("ExecuteRetest failed: %v", err)
	}

	if capturedMethod != "POST" {
		t.Errorf("expected method POST, got %s", capturedMethod)
	}
	if capturedPath != "/api/v1/search" {
		t.Errorf("expected path /api/v1/search, got %s", capturedPath)
	}
	if capturedBody != `{"query":"' OR 1=1--"}` {
		t.Errorf("expected body %s, got %s", `{"query":"' OR 1=1--"}`, capturedBody)
	}
	if !result.Resolved {
		t.Errorf("expected resolved=true on 403 Forbidden")
	}
}

func TestExecuteRetest_NonexistentFinding(t *testing.T) {
	_, err := retest.ExecuteRetest("LOR-DOES-NOT-EXIST", "http://localhost:3000")
	if err == nil {
		t.Errorf("expected error for nonexistent finding ID, got nil")
	}
}

func TestRetest_RegisterFindingsAndEdgeCases(t *testing.T) {
	t.Cleanup(retest.ClearFindings)

	retest.RegisterFindings([]types.VulnerabilityFinding{
		{
			ID:     "no-prefix-404",
			Route:  "no-leading-slash",
			Method: "",
		},
		{
			ID:     "LOR-401-UNAUTH",
			Route:  "/protected",
			Method: "DELETE",
		},
	})

	// Lookup without LOR- prefix
	f, err := retest.LookupFinding("no-prefix-404")
	if err != nil || f.Route != "no-leading-slash" {
		t.Fatalf("LookupFinding failed: f=%+v err=%v", f, err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/no-leading-slash":
			w.WriteHeader(http.StatusNotFound)
		case "/protected":
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()

	res404, err := retest.ExecuteRetest("no-prefix-404", srv.URL)
	if err != nil || !res404.Resolved || !strings.Contains(res404.Observation, "404") {
		t.Fatalf("expected 404 to resolve finding, got res=%+v err=%v", res404, err)
	}

	res401, err := retest.ExecuteRetest("401-UNAUTH", srv.URL)
	if err != nil || !res401.Resolved || !strings.Contains(res401.Observation, "401") {
		t.Fatalf("expected 401 to resolve finding, got res=%+v err=%v", res401, err)
	}

	// Invalid URL triggers http.NewRequest error
	if _, err := retest.ExecuteRetest("no-prefix-404", "http://[::1]:badport"); err == nil {
		t.Errorf("expected invalid URL error")
	}
}

func TestRetest_TLSVerificationDefaultAndInsecureOptIn(t *testing.T) {
	t.Cleanup(retest.ClearFindings)

	retest.RegisterFinding(types.VulnerabilityFinding{
		ID:     "LOR-TLS-001",
		Route:  "/api/secret",
		Method: "GET",
		Status: types.StatusOpen,
	})

	called := false
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusForbidden)
	}))
	defer tlsSrv.Close()

	// Default ExecuteRetest must reject untrusted self-signed certificates.
	if _, err := retest.ExecuteRetest("LOR-TLS-001", tlsSrv.URL); err == nil {
		t.Fatalf("expected ExecuteRetest to reject untrusted TLS cert by default")
	}
	if called {
		t.Errorf("expected TLS server handler not to be reached when verification fails")
	}

	// Opt-in Insecure: true must accept the certificate and complete the retest.
	res, err := retest.ExecuteRetestWithOptions("LOR-TLS-001", tlsSrv.URL, retest.RetestOptions{
		Insecure: true,
	})
	if err != nil {
		t.Fatalf("ExecuteRetestWithOptions(Insecure: true) failed: %v", err)
	}
	if !called {
		t.Errorf("expected TLS server handler to be called with Insecure: true")
	}
	if !res.Resolved || res.NewStatus != types.StatusResolved {
		t.Errorf("expected resolved=true, got %+v", res)
	}
	if res.OriginalStatus != types.StatusOpen {
		t.Errorf("expected OriginalStatus OPEN, got %s", res.OriginalStatus)
	}
}

func TestRetest_FindingsPersistenceAcrossInvocations(t *testing.T) {
	t.Cleanup(retest.ClearFindings)

	projectDir := t.TempDir()
	nestedDir := filepath.Join(projectDir, "services", "api")
	if err := os.MkdirAll(nestedDir, 0755); err != nil {
		t.Fatal(err)
	}

	persisted := []types.VulnerabilityFinding{
		{
			ID:         "LOR-0001",
			Title:      "SQL Injection",
			Status:     types.StatusOpen,
			Route:      "/api/persisted-sqli",
			Method:     "POST",
			PoCPayload: `{"q":"' OR 1=1--"}`,
		},
		{
			ID:     "LOR-0002",
			Title:  "SSRF",
			Status: types.StatusOpen,
			Route:  "/api/fetch",
			Method: "GET",
		},
	}

	if err := retest.SaveFindings(projectDir, persisted); err != nil {
		t.Fatalf("SaveFindings failed: %v", err)
	}

	expectedPath := filepath.Join(projectDir, ".lorikeet", "findings.json")
	if _, err := os.Stat(expectedPath); err != nil {
		t.Fatalf("expected persisted file at %s: %v", expectedPath, err)
	}

	// Simulate fresh CLI invocation by clearing in-memory registry and changing CWD to nested subdir.
	retest.ClearFindings()
	origWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(nestedDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWd) })

	foundFile, err := retest.FindFindingsFile("")
	if err != nil {
		t.Fatalf("FindFindingsFile failed from nested dir: %v", err)
	}
	if foundFile != expectedPath {
		t.Errorf("FindFindingsFile = %q, want %q", foundFile, expectedPath)
	}

	all := retest.GetAllFindings()
	if len(all) != 2 {
		t.Fatalf("expected GetAllFindings to auto-load 2 findings, got %d", len(all))
	}

	retest.ClearFindings()
	var seenPath, seenMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		seenMethod = r.Method
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	// ExecuteRetest should auto-load LOR-0001 from .lorikeet/findings.json (overriding default seed).
	res, err := retest.ExecuteRetest("LOR-0001", srv.URL)
	if err != nil {
		t.Fatalf("ExecuteRetest auto-load failed: %v", err)
	}
	if seenPath != "/api/persisted-sqli" || seenMethod != "POST" {
		t.Errorf("expected persisted route POST /api/persisted-sqli, got %s %s", seenMethod, seenPath)
	}
	if !res.Resolved {
		t.Errorf("expected resolved=true, got %+v", res)
	}

	// Verify explicit LoadFindings on a directory works directly.
	retest.ClearFindings()
	if err := retest.LoadFindings(projectDir); err != nil {
		t.Fatalf("LoadFindings failed: %v", err)
	}
	f2, err := retest.GetFinding("LOR-0002")
	if err != nil || f2.Route != "/api/fetch" {
		t.Fatalf("GetFinding LOR-0002 failed: f=%+v err=%v", f2, err)
	}
}

func TestRetest_WithRepoPathReanalyzesWhenNoPersistedFile(t *testing.T) {
	t.Cleanup(retest.ClearFindings)

	repoDir := t.TempDir()
	code := `app.post('/api/reanalyze', (req, res) => {
	const sql = "SELECT * FROM users WHERE id = " + req.body.id;
});`
	if err := os.WriteFile(filepath.Join(repoDir, "server.js"), []byte(code), 0644); err != nil {
		t.Fatal(err)
	}

	var seenPath, seenMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		seenMethod = r.Method
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	res, err := retest.ExecuteRetestWithOptions("LOR-0001", srv.URL, retest.RetestOptions{
		RepoPath: repoDir,
	})
	if err != nil {
		t.Fatalf("ExecuteRetestWithOptions with RepoPath failed: %v", err)
	}
	if seenPath != "/api/reanalyze" || seenMethod != "POST" {
		t.Errorf("expected re-analyzed route POST /api/reanalyze, got %s %s", seenMethod, seenPath)
	}
	if !res.Resolved {
		t.Errorf("expected resolved=true, got %+v", res)
	}
}
