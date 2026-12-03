package reviewer_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Lorikeet-Security/lory-cli/pkg/analyzer"
	"github.com/Lorikeet-Security/lory-cli/pkg/reviewer"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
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
