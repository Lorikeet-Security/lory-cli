package reviewer_test

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/Lorikeet-Security/lory-cli/pkg/analyzer"
	"github.com/Lorikeet-Security/lory-cli/pkg/client"
	"github.com/Lorikeet-Security/lory-cli/pkg/reviewer"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestReviewFile_MinSeverityFilter(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "lory-reviewer-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tempDir)

	// Code with a High secret and Critical SQLi
	code := `
const apiKey = "api_key = 'abcdef1234567890abcdef'";
const sql = "SELECT * FROM users WHERE name = " + req.query.name;
`
	filePath := filepath.Join(tempDir, "sample.js")
	if err := os.WriteFile(filePath, []byte(code), 0644); err != nil {
		t.Fatal(err)
	}

	// 1. MinSeverity Critical: should only return Critical SQLi (suppress High)
	res, err := reviewer.ReviewFile(context.Background(), filePath, types.ReviewConfig{
		MinSeverity: types.SeverityCritical,
	}, nil, nil)
	if err != nil {
		t.Fatalf("ReviewFile failed: %v", err)
	}

	for _, f := range res.Findings {
		if f.Severity != types.SeverityCritical {
			t.Errorf("expected only critical findings with MinSeverity=critical, got %s", f.Severity)
		}
	}

	// 2. MinSeverity Low: should include both High and Critical
	resLow, err := reviewer.ReviewFile(context.Background(), filePath, types.ReviewConfig{
		MinSeverity: types.SeverityLow,
	}, nil, nil)
	if err != nil {
		t.Fatalf("ReviewFile with low minSeverity failed: %v", err)
	}

	if len(resLow.Findings) < len(res.Findings) {
		t.Errorf("expected more or equal findings with low minSeverity")
	}
}

func TestReviewPath_LoryIgnore(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "lory-reviewer-ignore-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tempDir)

	// Subdir ignored via .loryignore
	ignoredDir := filepath.Join(tempDir, "legacy")
	os.MkdirAll(ignoredDir, 0755)
	vulnCode := `const sql = "SELECT * FROM legacy WHERE id = " + req.query.id;`
	if err := os.WriteFile(filepath.Join(ignoredDir, "old.js"), []byte(vulnCode), 0644); err != nil {
		t.Fatal(err)
	}

	// Normal file
	normalCode := `const port = 8080;`
	if err := os.WriteFile(filepath.Join(tempDir, "server.js"), []byte(normalCode), 0644); err != nil {
		t.Fatal(err)
	}

	// Write .loryignore
	if err := os.WriteFile(filepath.Join(tempDir, ".loryignore"), []byte("legacy/\n"), 0644); err != nil {
		t.Fatal(err)
	}

	results, err := reviewer.ReviewPath(context.Background(), tempDir, types.ReviewConfig{
		MinSeverity: types.SeverityLow,
	}, nil, nil)
	if err != nil {
		t.Fatalf("ReviewPath failed: %v", err)
	}

	for _, res := range results {
		if filepath.Base(filepath.Dir(res.FilePath)) == "legacy" {
			t.Errorf("expected legacy/ directory to be skipped due to .loryignore, but reviewed %s", res.FilePath)
		}
	}
}

func TestLocalFixTemplates_LanguageAwareAndJSX(t *testing.T) {
	// 1. JavaScript & JSX: // comments, process.env, and CWE-79 without stray ')'
	jsCode := strings.Join([]string{
		`const sql = "SELECT * FROM users WHERE id = " + req.query.id;`,
		`const api_key = "super_secret_token_1234567890";`,
		`return <div dangerouslySetInnerHTML={{__html: req.body.html}} />;`,
	}, "\n")
	jsFindings := analyzer.AnalyzeCodeLocally(jsCode, "app.jsx")
	if len(jsFindings) != 3 {
		t.Fatalf("expected 3 JS findings, got %d: %+v", len(jsFindings), jsFindings)
	}
	if !strings.HasPrefix(jsFindings[0].Fix, "// Fix:") {
		t.Errorf("expected // comment in JS SQLi fix, got %q", jsFindings[0].Fix)
	}
	if jsFindings[1].Fix != `const api_key = process.env.API_KEY;` {
		t.Errorf("expected JS process.env fix, got %q", jsFindings[1].Fix)
	}
	wantJSX := `return <div dangerouslySetInnerHTML={{__html: DOMPurify.sanitize(req.body.html)}} />;`
	if jsFindings[2].Fix != wantJSX {
		t.Errorf("expected JSX fix %q without stray ')', got %q", wantJSX, jsFindings[2].Fix)
	}

	// 2. Python: # comments and os.environ.get("API_KEY"), no /* $1 */ or //
	pyCode := strings.Join([]string{
		`sql = "SELECT * FROM users WHERE id = " + request.args`,
		`os.system("ls " + request.args)`,
		`api_key = "super_secret_token_1234567890"`,
		`requests.get(url_param)`,
	}, "\n")
	pyFindings := analyzer.AnalyzeCodeLocally(pyCode, "app.py")
	if len(pyFindings) != 4 {
		t.Fatalf("expected 4 Python findings, got %d: %+v", len(pyFindings), pyFindings)
	}
	for _, idx := range []int{0, 1, 3} {
		if !strings.HasPrefix(pyFindings[idx].Fix, "# Fix:") {
			t.Errorf("expected # comment in Python fix[%d], got %q", idx, pyFindings[idx].Fix)
		}
		if strings.Contains(pyFindings[idx].Fix, "//") || strings.Contains(pyFindings[idx].Fix, "/*") {
			t.Errorf("unexpected C-style comment in Python fix[%d]: %q", idx, pyFindings[idx].Fix)
		}
	}
	if pyFindings[2].Fix != `api_key = os.environ.get("API_KEY")` {
		t.Errorf("expected Python os.environ.get fix, got %q", pyFindings[2].Fix)
	}

	// 3. Go: // comments and os.Getenv("API_KEY")
	goCode := strings.Join([]string{
		`api_key = "super_secret_token_1234567890"`,
		`http.get(req.query)`,
	}, "\n")
	goFindings := analyzer.AnalyzeCodeLocally(goCode, "main.go")
	if len(goFindings) != 2 {
		t.Fatalf("expected 2 Go findings, got %d: %+v", len(goFindings), goFindings)
	}
	if goFindings[0].Fix != `api_key = os.Getenv("API_KEY")` {
		t.Errorf("expected Go os.Getenv fix, got %q", goFindings[0].Fix)
	}
	if !strings.HasPrefix(goFindings[1].Fix, "// Fix:") {
		t.Errorf("expected // comment in Go fix, got %q", goFindings[1].Fix)
	}

	// 4. Ruby & Shell: # comments and language-appropriate env vars
	rbFindings := analyzer.AnalyzeCodeLocally(`api_key = "super_secret_token_1234567890"`, "app.rb")
	if len(rbFindings) != 1 || rbFindings[0].Fix != `api_key = ENV["API_KEY"]` {
		t.Errorf("expected Ruby ENV fix, got %+v", rbFindings)
	}
	shFindings := analyzer.AnalyzeCodeLocally(`api_key="super_secret_token_1234567890"`, "deploy.sh")
	if len(shFindings) != 1 || shFindings[0].Fix != `api_key="${API_KEY}"` {
		t.Errorf("expected Shell env fix, got %+v", shFindings)
	}
}

func TestApplyFixesToFile_UnsortedAndSameLine_JSAndPython(t *testing.T) {
	dir := t.TempDir()

	// JS file with unsorted findings and two findings on the same line (line 2)
	jsPath := filepath.Join(dir, "app.js")
	jsOrig := strings.Join([]string{
		`const header = "ok";`,
		`const api_key = "super_secret_token_1234567890"; const cors = { "Access-Control-Allow-Origin": "*" };`,
		`const mid = 1;`,
		`child_process.exec("ls " + req.body.dir);`,
		`const footer = "done";`,
	}, "\n") + "\n"
	if err := os.WriteFile(jsPath, []byte(jsOrig), 0644); err != nil {
		t.Fatal(err)
	}

	// Unsorted order: line 4, then line 2 (CORS), then line 2 (Secret)
	jsFindings := []types.LoryFinding{
		{
			Line:     4,
			Severity: types.SeverityCritical,
			Fix:      "// Fix: avoid shell interpolation and use fixed binary path\nchild_process.exec(\"ls \" + req.body.dir);",
		},
		{
			Line:     2,
			Severity: types.SeverityMedium,
			Fix:      `const api_key = "super_secret_token_1234567890"; const cors = { "Access-Control-Allow-Origin": "https://app.yourdomain.com" };`,
		},
		{
			Line:     2,
			Severity: types.SeverityHigh,
			Fix:      `const api_key = process.env.API_KEY; const cors = { "Access-Control-Allow-Origin": "*" };`,
		},
	}
	if err := reviewer.ApplyFixesToFile(jsPath, jsOrig, jsFindings); err != nil {
		t.Fatalf("ApplyFixesToFile JS failed: %v", err)
	}
	jsGotBytes, _ := os.ReadFile(jsPath)
	jsWant := strings.Join([]string{
		`const header = "ok";`,
		`const api_key = process.env.API_KEY; const cors = { "Access-Control-Allow-Origin": "https://app.yourdomain.com" };`,
		`const mid = 1;`,
		`// Fix: avoid shell interpolation and use fixed binary path`,
		`child_process.exec("ls " + req.body.dir);`,
		`const footer = "done";`,
	}, "\n") + "\n"
	if string(jsGotBytes) != jsWant {
		t.Fatalf("JS fixed mismatch:\ngot:\n%s\nwant:\n%s", string(jsGotBytes), jsWant)
	}

	// Python file reviewed end-to-end with DryRun + ApplyFixes:
	// line 4 has 2 findings (SQLi + Cmd Inj) and line 2 has secret; findings verified unsorted/same-line safe
	pyPath := filepath.Join(dir, "app.py")
	pyOrig := strings.Join([]string{
		`def handler(request):`,
		`    api_key = "super_secret_token_1234567890"`,
		`    x = 1`,
		`    os.system("SELECT * FROM users WHERE id=" + request.args)`,
		`    return x`,
	}, "\n") + "\n"
	if err := os.WriteFile(pyPath, []byte(pyOrig), 0644); err != nil {
		t.Fatal(err)
	}

	res, err := reviewer.ReviewFile(context.Background(), pyPath, types.ReviewConfig{
		DryRun:      true,
		MinSeverity: types.SeverityLow,
		ApplyFixes:  true,
	}, nil, nil)
	if err != nil {
		t.Fatalf("ReviewFile Python failed: %v", err)
	}
	if len(res.Findings) != 3 {
		t.Fatalf("expected 3 Python findings (secret + SQLi + CmdInj), got %d: %+v", len(res.Findings), res.Findings)
	}
	pyGotBytes, _ := os.ReadFile(pyPath)
	pyWant := strings.Join([]string{
		`def handler(request):`,
		`    api_key = os.environ.get("API_KEY")`,
		`    x = 1`,
		`    # Fix: use parameterized query`,
		`    # Fix: avoid shell interpolation and use fixed binary path`,
		`    os.system("SELECT * FROM users WHERE id=" + request.args)`,
		`    return x`,
	}, "\n") + "\n"
	if string(pyGotBytes) != pyWant {
		t.Fatalf("Python fixed mismatch:\ngot:\n%s\nwant:\n%s", string(pyGotBytes), pyWant)
	}
}

func TestSeverityWeight_AllValues(t *testing.T) {
	cases := map[types.Severity]int{
		types.SeverityCritical:  4,
		types.SeverityHigh:      3,
		types.SeverityMedium:    2,
		types.SeverityLow:       1,
		types.SeverityInfo:      0,
		types.Severity("other"): 1,
	}
	for sev, want := range cases {
		if got := reviewer.SeverityWeight(sev); got != want {
			t.Errorf("SeverityWeight(%q) = %d, want %d", sev, got, want)
		}
	}
}

func TestReviewFile_MockAPIFilteringAndIgnoreAndFix(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(types.LoryReviewResponse{
			Success: true,
			Summary: "reviewed",
			Findings: []types.LoryFinding{
				{Line: 1, Severity: types.SeverityLow, Title: "Low issue", CWE: "CWE-200"},
				{Line: 2, Severity: types.SeverityHigh, Title: "Suppressed high", CWE: "CWE-89"},
				{Line: 4, Severity: types.SeverityCritical, Title: "Real critical", CWE: "CWE-78", Fix: "const d = safe();"},
			},
		})
	}))
	defer srv.Close()

	dir := t.TempDir()
	fp := filepath.Join(dir, "app.js")
	content := "const a = 1;\n// lory-ignore\nconst c = 3;\nconst d = 4;\n"
	if err := os.WriteFile(fp, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	cli := client.NewLoryClient(srv.URL, "tok")
	res, err := reviewer.ReviewFile(context.Background(), fp, types.ReviewConfig{
		MinSeverity: types.SeverityHigh,
		Stream:      false,
		ApplyFixes:  true,
	}, cli, nil)
	if err != nil {
		t.Fatalf("ReviewFile failed: %v", err)
	}
	if !res.FromAPI {
		t.Errorf("expected FromAPI=true")
	}
	if len(res.Findings) != 1 || res.Findings[0].Title != "Real critical" {
		t.Fatalf("expected only line 4 critical finding after min-severity and lory-ignore filtering, got %+v", res.Findings)
	}
	updated, _ := os.ReadFile(fp)
	if !strings.Contains(string(updated), "const d = safe();") {
		t.Errorf("expected fix applied to file, got %q", string(updated))
	}
}

func TestReviewFile_DryRunCallbackAndIgnoreFile(t *testing.T) {
	dir := t.TempDir()
	fp := filepath.Join(dir, "vuln.js")
	_ = os.WriteFile(fp, []byte(`const sql = "SELECT * FROM users WHERE id = " + req.query.id;`), 0644)

	var cbCount int
	res, err := reviewer.ReviewFile(context.Background(), fp, types.ReviewConfig{
		DryRun:      true,
		MinSeverity: types.SeverityLow,
	}, nil, func(f types.LoryFinding) {
		cbCount++
	})
	if err != nil {
		t.Fatalf("ReviewFile DryRun failed: %v", err)
	}
	if res.FromAPI || len(res.Findings) != 1 || cbCount != 1 {
		t.Fatalf("unexpected DryRun result: res=%+v cbCount=%d", res, cbCount)
	}

	ignored := filepath.Join(dir, "skip.js")
	_ = os.WriteFile(ignored, []byte("// lory-ignore-file\nconst x = 1;"), 0644)
	resIgn, err := reviewer.ReviewFile(context.Background(), ignored, types.ReviewConfig{DryRun: true}, nil, nil)
	if err != nil || resIgn.Summary != "Skipped (lory-ignore-file)" {
		t.Fatalf("unexpected ignored file result: %+v err=%v", resIgn, err)
	}

	// Nonexistent file
	if _, err := reviewer.ReviewFile(context.Background(), filepath.Join(dir, "missing.js"), types.ReviewConfig{DryRun: true}, nil, nil); err == nil {
		t.Errorf("expected error for missing file")
	}
}

func TestReviewFile_MaxLinesAndUnsupportedExt(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big.js")
	_ = os.WriteFile(big, []byte("a\nb\nc\nd\n"), 0644)

	if _, err := reviewer.ReviewFile(context.Background(), big, types.ReviewConfig{MaxFileLines: 2, DryRun: true}, nil, nil); err == nil {
		t.Errorf("expected error when file exceeds MaxFileLines")
	}

	txt := filepath.Join(dir, "notes.txt")
	_ = os.WriteFile(txt, []byte("hello"), 0644)
	if _, err := reviewer.ReviewFile(context.Background(), txt, types.ReviewConfig{DryRun: true}, nil, nil); err == nil {
		t.Errorf("expected error for unsupported extension")
	}
}

func TestReviewPath_SingleFileAndIgnoredDir(t *testing.T) {
	dir := t.TempDir()
	fp := filepath.Join(dir, "one.js")
	_ = os.WriteFile(fp, []byte("const x = 1;\n"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "skip.txt"), []byte("txt"), 0644)
	_ = os.MkdirAll(filepath.Join(dir, "node_modules", "m"), 0755)
	_ = os.WriteFile(filepath.Join(dir, "node_modules", "m", "x.js"), []byte("const y = 2;\n"), 0644)

	// Single file path
	single, err := reviewer.ReviewPath(context.Background(), fp, types.ReviewConfig{DryRun: true}, nil, nil)
	if err != nil || len(single) != 1 {
		t.Fatalf("ReviewPath single file failed: %+v err=%v", single, err)
	}

	// Directory skips node_modules and .txt
	all, err := reviewer.ReviewPath(context.Background(), dir, types.ReviewConfig{DryRun: true}, nil, nil)
	if err != nil || len(all) != 1 {
		t.Fatalf("ReviewPath dir failed: %+v err=%v", all, err)
	}

	// Missing path
	if _, err := reviewer.ReviewPath(context.Background(), filepath.Join(dir, "nope"), types.ReviewConfig{DryRun: true}, nil, nil); err == nil {
		t.Errorf("expected error for missing path")
	}
}

func TestApplyFixesToFile_OrderedAndMultiLineAndEmpty(t *testing.T) {
	dir := t.TempDir()
	fp := filepath.Join(dir, "fix.js")
	orig := "line1\nline2\nline3\nline4\n"
	_ = os.WriteFile(fp, []byte(orig), 0644)

	// No-op when Fix is empty
	if err := reviewer.ApplyFixesToFile(fp, orig, []types.LoryFinding{{Line: 1, Fix: ""}}); err != nil {
		t.Fatalf("ApplyFixesToFile empty fix failed: %v", err)
	}

	findings := []types.LoryFinding{
		{Line: 1, Fix: "fixed1"},
		{Line: 2, EndLine: 3, Fix: "fixed2_3"},
	}
	if err := reviewer.ApplyFixesToFile(fp, orig, findings); err != nil {
		t.Fatalf("ApplyFixesToFile failed: %v", err)
	}
	got, _ := os.ReadFile(fp)
	if string(got) != "fixed1\nfixed2_3\nline4\n" {
		t.Fatalf("unexpected fixed file content: %q", string(got))
	}
}

func TestReviewer_KnownBugs(t *testing.T) {
	// 1. ReviewFile & ReviewPath return HTTP/API errors (401/403/429/500/invalid JSON) instead of silent local fallback
	statuses := []struct {
		name   string
		status int
		body   string
	}{
		{"unauthorized", http.StatusUnauthorized, ""},
		{"forbidden", http.StatusForbidden, "forbidden"},
		{"ratelimit", http.StatusTooManyRequests, ""},
		{"servererr", http.StatusInternalServerError, ""},
		{"badjson", http.StatusOK, "{corrupt"},
	}

	for _, tc := range statuses {
		t.Run("api_error_"+tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				if tc.body != "" {
					_, _ = w.Write([]byte(tc.body))
				}
			}))
			defer srv.Close()

			dir := t.TempDir()
			fp := filepath.Join(dir, "vuln.js")
			_ = os.WriteFile(fp, []byte(`const sql = "SELECT * FROM users WHERE id = " + req.query.id;`), 0644)

			cli := client.NewLoryClient(srv.URL, "tok")
			if _, err := reviewer.ReviewFile(context.Background(), fp, types.ReviewConfig{MinSeverity: types.SeverityLow}, cli, nil); err == nil {
				t.Fatalf("expected ReviewFile to return error on %s, got nil", tc.name)
			} else {
				var apiErr *client.APIError
				if !errors.As(err, &apiErr) {
					t.Fatalf("expected *client.APIError for %s, got %T (%v)", tc.name, err, err)
				}
			}

			if _, err := reviewer.ReviewPath(context.Background(), dir, types.ReviewConfig{MinSeverity: types.SeverityLow}, cli, nil); err == nil {
				t.Fatalf("expected ReviewPath to return error on %s, got nil", tc.name)
			}
		})
	}

	// 2. Connectivity error falls back to local analysis and emits warning to os.Stderr
	t.Run("offline_fallback_warns_stderr", func(t *testing.T) {
		dir := t.TempDir()
		fp := filepath.Join(dir, "vuln.js")
		_ = os.WriteFile(fp, []byte(`const sql = "SELECT * FROM users WHERE id = " + req.query.id;`), 0644)

		origStderr := os.Stderr
		rPipe, wPipe, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stderr = wPipe

		cli := client.NewLoryClient("http://127.0.0.1:1", "tok")
		res, reviewErr := reviewer.ReviewFile(context.Background(), fp, types.ReviewConfig{MinSeverity: types.SeverityLow}, cli, nil)

		_ = wPipe.Close()
		os.Stderr = origStderr
		stderrBytes, _ := io.ReadAll(rPipe)
		_ = rPipe.Close()

		if reviewErr != nil {
			t.Fatalf("expected offline fallback to succeed, got %v", reviewErr)
		}
		if res.FromAPI || len(res.Findings) != 1 {
			t.Fatalf("expected local fallback finding, got %+v", res)
		}
		if !strings.Contains(strings.ToLower(string(stderrBytes)), "warning") || !strings.Contains(string(stderrBytes), "local") {
			t.Fatalf("expected clear stderr warning on offline fallback, got %q", string(stderrBytes))
		}
	})

	// 3. ReviewPath skips test files (never sends them to remote API)
	t.Run("review_path_skips_test_files", func(t *testing.T) {
		var mu sync.Mutex
		var requestedFiles []string

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req types.LoryReviewRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			requestedFiles = append(requestedFiles, req.Filename)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(types.LoryReviewResponse{Success: true, Summary: "ok"})
		}))
		defer srv.Close()

		dir := t.TempDir()
		_ = os.WriteFile(filepath.Join(dir, "prod.js"), []byte("const ok = 1;\n"), 0644)
		_ = os.WriteFile(filepath.Join(dir, "prod.test.js"), []byte(`const api_key = "secret_key_1234567890";`), 0644)
		_ = os.WriteFile(filepath.Join(dir, "prod.spec.ts"), []byte(`const api_key = "secret_key_1234567890";`), 0644)
		_ = os.WriteFile(filepath.Join(dir, "prod_test.go"), []byte("package main\n"), 0644)
		_ = os.MkdirAll(filepath.Join(dir, "tests"), 0755)
		_ = os.WriteFile(filepath.Join(dir, "tests", "helper.js"), []byte(`const api_key = "secret_key_1234567890";`), 0644)
		_ = os.MkdirAll(filepath.Join(dir, "__tests__"), 0755)
		_ = os.WriteFile(filepath.Join(dir, "__tests__", "mock.ts"), []byte(`const api_key = "secret_key_1234567890";`), 0644)
		_ = os.MkdirAll(filepath.Join(dir, "fixtures"), 0755)
		_ = os.WriteFile(filepath.Join(dir, "fixtures", "bad.py"), []byte(`api_key = "secret_key_1234567890"`), 0644)

		cli := client.NewLoryClient(srv.URL, "tok")
		results, err := reviewer.ReviewPath(context.Background(), dir, types.ReviewConfig{}, cli, nil)
		if err != nil {
			t.Fatalf("ReviewPath failed: %v", err)
		}
		if len(results) != 1 || filepath.Base(results[0].FilePath) != "prod.js" {
			t.Fatalf("expected only prod.js to be reviewed, got %+v", results)
		}
		if len(requestedFiles) != 1 || requestedFiles[0] != "prod.js" {
			t.Fatalf("expected only prod.js sent to API, got %v", requestedFiles)
		}

		// Direct single test file call to ReviewPath also skips remote API
		singleRes, err := reviewer.ReviewPath(context.Background(), filepath.Join(dir, "prod.test.js"), types.ReviewConfig{}, cli, nil)
		if err != nil || len(singleRes) != 0 {
			t.Fatalf("expected single test file ReviewPath to skip, got res=%+v err=%v", singleRes, err)
		}
	})

	// 4. ApplyFixesToFile handles unsorted, out-of-bounds, and conflicting same-line findings without corrupting neighbors
	t.Run("apply_fixes_unsorted_bounds_and_same_line", func(t *testing.T) {
		dir := t.TempDir()
		fp := filepath.Join(dir, "unsorted.js")
		orig := "line1\nline2\nline3\nline4\nline5\n"
		_ = os.WriteFile(fp, []byte(orig), 0644)

		findings := []types.LoryFinding{
			{Line: 99, Severity: types.SeverityHigh, Fix: "oob"},
			{Line: 0, Severity: types.SeverityHigh, Fix: "zero"},
			{Line: 4, Severity: types.SeverityHigh, Fix: "// comment4\nfixed4"},
			{Line: 2, Severity: types.SeverityLow, Fix: "// low\nlow2"},
			{Line: 2, Severity: types.SeverityCritical, Fix: "// crit\ncrit2"},
			{Line: 1, Severity: types.SeverityMedium, Fix: "// comment1\nfixed1"},
		}
		if err := reviewer.ApplyFixesToFile(fp, orig, findings); err != nil {
			t.Fatalf("ApplyFixesToFile failed: %v", err)
		}
		got, _ := os.ReadFile(fp)
		want := "// comment1\nfixed1\n// crit\n// low\ncrit2\nline3\n// comment4\nfixed4\nline5\n"
		if string(got) != want {
			t.Fatalf("unexpected fixed content:\ngot:\n%q\nwant:\n%q", string(got), want)
		}
	})
}
