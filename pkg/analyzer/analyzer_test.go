package analyzer_test

import (
	"github.com/Lorikeet-Security/lory-cli/pkg/analyzer"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
	"os"
	"path/filepath"
	"testing"
)

func TestAnalyzeRepository(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "lorikeet-test-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tempDir)

	// Create dummy express file with a route and SQLi sink
	sampleCode := `
const express = require('express');
const app = express();

app.get('/api/users', (req, res) => {
    const q = "SELECT * FROM users WHERE id = " + req.query.id;
    res.send(q);
});

app.post('/api/admin/login', (req, res) => {
    res.json({ status: 'ok' });
});
`
	if err := os.WriteFile(filepath.Join(tempDir, "server.js"), []byte(sampleCode), 0644); err != nil {
		t.Fatal(err)
	}

	result, err := analyzer.AnalyzeRepository(tempDir)
	if err != nil {
		t.Fatalf("AnalyzeRepository failed: %v", err)
	}

	if len(result.Routes) != 2 {
		t.Errorf("expected 2 routes, found %d", len(result.Routes))
	}

	if len(result.WhiteBoxPoCs) != 1 {
		t.Errorf("expected 1 SQLi sink, found %d", len(result.WhiteBoxPoCs))
	}

	if result.WhiteBoxPoCs[0].CWE != "CWE-89" {
		t.Errorf("expected CWE-89, got %s", result.WhiteBoxPoCs[0].CWE)
	}
}

func TestAnalyze_DoesNotSelfMatchRegex(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "lorikeet-selfmatch-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tempDir)

	// File defining a regex pattern containing SQL keywords
	sampleCode := `package sample
import "regexp"
var myRegex = regexp.MustCompile("(?i)(?:SELECT|INSERT|UPDATE|DELETE).*\\+.*(?:req\\.query|req\\.body|params|request\\.)")
`
	if err := os.WriteFile(filepath.Join(tempDir, "regex.go"), []byte(sampleCode), 0644); err != nil {
		t.Fatal(err)
	}

	result, err := analyzer.AnalyzeRepository(tempDir)
	if err != nil {
		t.Fatalf("AnalyzeRepository failed: %v", err)
	}

	if len(result.WhiteBoxPoCs) > 0 {
		t.Errorf("expected 0 findings for regex definition, found %d", len(result.WhiteBoxPoCs))
	}
}

func TestAnalyze_ModernExtensions(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "lorikeet-mjs-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tempDir)

	mjsCode := `app.get('/api/esm', (req, res) => res.json({ ok: true }));`
	if err := os.WriteFile(filepath.Join(tempDir, "server.mjs"), []byte(mjsCode), 0644); err != nil {
		t.Fatal(err)
	}

	mtsCode := `app.post('/api/ts', (req, res) => res.json({ ok: true }));`
	if err := os.WriteFile(filepath.Join(tempDir, "service.mts"), []byte(mtsCode), 0644); err != nil {
		t.Fatal(err)
	}

	result, err := analyzer.AnalyzeRepository(tempDir)
	if err != nil {
		t.Fatalf("AnalyzeRepository failed: %v", err)
	}

	if result.TotalFiles != 2 {
		t.Errorf("expected 2 files analyzed for .mjs and .mts, got %d", result.TotalFiles)
	}
	if len(result.Routes) != 2 {
		t.Errorf("expected 2 routes discovered, got %d", len(result.Routes))
	}
}

func TestAnalyze_LoryIgnoreDirectivesAndFile(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "lorikeet-ignore-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tempDir)

	// File with lory:ignore
	ignoredLineCode := `// lory:ignore CWE-89
const sql = "SELECT * FROM users WHERE name = " + req.query.name;`
	if err := os.WriteFile(filepath.Join(tempDir, "ignored_line.js"), []byte(ignoredLineCode), 0644); err != nil {
		t.Fatal(err)
	}

	// File with lory-ignore-file
	ignoredFileCode := `// lory-ignore-file
const sql = "SELECT * FROM secrets WHERE id = " + req.body.id;`
	if err := os.WriteFile(filepath.Join(tempDir, "ignored_file.js"), []byte(ignoredFileCode), 0644); err != nil {
		t.Fatal(err)
	}

	// File covered by .loryignore
	os.MkdirAll(filepath.Join(tempDir, "vendor"), 0755)
	vendorCode := `const sql = "SELECT * FROM vendor WHERE id = " + req.query.id;`
	if err := os.WriteFile(filepath.Join(tempDir, "vendor", "lib.js"), []byte(vendorCode), 0644); err != nil {
		t.Fatal(err)
	}

	// File covered by wildcard in .loryignore
	minCode := `const sql = "SELECT * FROM minified WHERE id = " + req.query.id;`
	if err := os.WriteFile(filepath.Join(tempDir, "bundle.min.js"), []byte(minCode), 0644); err != nil {
		t.Fatal(err)
	}

	// Create .loryignore with directory and wildcard patterns
	if err := os.WriteFile(filepath.Join(tempDir, ".loryignore"), []byte("vendor/\n*.min.js\n"), 0644); err != nil {
		t.Fatal(err)
	}

	result, err := analyzer.AnalyzeRepository(tempDir)
	if err != nil {
		t.Fatalf("AnalyzeRepository failed: %v", err)
	}

	if len(result.WhiteBoxPoCs) != 0 {
		t.Errorf("expected 0 findings due to suppressions and .loryignore, got %d", len(result.WhiteBoxPoCs))
	}
}

func TestDetectLanguage_Coverage(t *testing.T) {
	cases := map[string]string{
		"app.py":          "python",
		"main.go":         "go",
		"lib.rs":          "rust",
		"infra.tf":        "terraform",
		"Dockerfile":      "dockerfile",
		"Dockerfile.prod": "dockerfile",
		"App.svelte":      "svelte",
		"View.vue":        "vue",
		"README.md":       "",
	}
	for path, want := range cases {
		if got := analyzer.DetectLanguage(path); got != want {
			t.Errorf("DetectLanguage(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestIsFileIgnored_AndLineIgnored_EdgeCases(t *testing.T) {
	within20 := "// lory-ignore-file\nconst x = 1;"
	if !analyzer.IsFileIgnored(within20) {
		t.Errorf("expected lory-ignore-file on line 1 to ignore file")
	}

	after20 := stringsRepeatNewlines(25) + "// lory-ignore-file\n"
	if analyzer.IsFileIgnored(after20) {
		t.Errorf("expected lory-ignore-file after line 20 not to ignore file")
	}

	lines := []string{"const a = 1; // lory-ignore", "const b = 2;"}
	if analyzer.IsLineIgnored(lines, 0) {
		t.Errorf("expected out-of-bounds line 0 to be false")
	}
	if analyzer.IsLineIgnored(lines, 99) {
		t.Errorf("expected out-of-bounds line 99 to be false")
	}
	if !analyzer.IsLineIgnored(lines, 1) || !analyzer.IsLineIgnored(lines, 2) {
		t.Errorf("expected line 1 and line 2 to be ignored")
	}

	if !analyzer.IsPathIgnored("dist/bundle.js", false, []string{"", "/", "dist/*"}) {
		t.Errorf("expected dist/bundle.js to match dist/* pattern")
	}
}

func stringsRepeatNewlines(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = '\n'
	}
	return string(b)
}

func TestAnalyzeCodeLocally_AllLocalRulesAndIgnores(t *testing.T) {
	code := `
const sql = "SELECT * FROM users WHERE id = " + req.query.id;
child_process.exec("ls " + req.body.dir);
const api_key = "super_secret_token_1234567890";
axios.get(req.query.target);
const headers = { "Access-Control-Allow-Origin": "*" };
return <div dangerouslySetInnerHTML={{__html: req.body.html}} />;
// lory-ignore
const ignored = "SELECT * FROM x WHERE id = " + req.query.id;
`
	findings := analyzer.AnalyzeCodeLocally(code, "src/handler.tsx")
	if len(findings) != 6 {
		t.Fatalf("expected 6 local SAST findings, got %d: %+v", len(findings), findings)
	}

	if got := analyzer.AnalyzeCodeLocally("// lory-ignore-file\n"+code, "src/handler.tsx"); len(got) != 0 {
		t.Errorf("expected 0 findings for lory-ignore-file, got %d", len(got))
	}
	if got := analyzer.AnalyzeCodeLocally(code, "src/handler.test.ts"); len(got) != 0 {
		t.Errorf("expected 0 findings for test file, got %d", len(got))
	}
}

func TestAnalyzeRepository_MultiFrameworkRoutesSinksAndHomeDirSkip(t *testing.T) {
	// Avoid "test" in temp path so hardcodedSecret sink also exercises in AnalyzeRepositoryStream
	dir, err := os.MkdirTemp("", "lory-qa-an-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	// Set HOME=dir to exercise absPath == homeDir branch skipping Desktop/Documents/etc.
	t.Setenv("HOME", dir)
	_ = os.MkdirAll(filepath.Join(dir, "Desktop"), 0755)
	_ = os.WriteFile(filepath.Join(dir, "Desktop", "secret.js"), []byte(`const api_key = "desktop_secret_token_123456";`), 0644)

	_ = os.WriteFile(filepath.Join(dir, ".loryignore"), []byte("skip_me.js\nignored_sub/\n"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "skip_me.js"), []byte(`const api_key = "ignored_file_secret_123456";`), 0644)
	_ = os.MkdirAll(filepath.Join(dir, "ignored_sub"), 0755)
	_ = os.WriteFile(filepath.Join(dir, "ignored_sub", "a.js"), []byte(`const api_key = "ignored_dir_secret_123456";`), 0644)

	_ = os.WriteFile(filepath.Join(dir, "gin_api.go"), []byte("package main\nfunc reg(){ r.GET(\"/health\", h) }\n"), 0644)
	_ = os.MkdirAll(filepath.Join(dir, "app", "api", "users"), 0755)
	_ = os.WriteFile(filepath.Join(dir, "app", "api", "users", "route.ts"), []byte("export async function GET() {}\n"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "express_api.js"), []byte(`
app.get('/first', (req, res) => {});
app.post('/items', auth, (req, res) => {
	const q = "SELECT * FROM x WHERE id=" + req.query.id;
	child_process.exec("ls " + req.body.cmd);
	const api_key = "hardcoded_prod_secret_123456";
	axios.get(req.query.target);
	const h = { "Access-Control-Allow-Origin": "*" };
});
`), 0644)
	_ = os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("ignored extension"), 0644)

	_ = os.MkdirAll(filepath.Join(dir, "node_modules", "pkg"), 0755)
	_ = os.WriteFile(filepath.Join(dir, "node_modules", "pkg", "bad.js"), []byte(`const sql = "SELECT * FROM x WHERE id=" + req.query.id;`), 0644)

	var callbackRoutes []string
	res, err := analyzer.AnalyzeRepositoryStream(dir, func(wb analyzer.WhiteBoxFinding, route *types.EndpointRoute) {
		if route != nil {
			callbackRoutes = append(callbackRoutes, route.Path)
		}
	})
	if err != nil {
		t.Fatalf("AnalyzeRepositoryStream failed: %v", err)
	}
	if len(res.Routes) != 4 {
		t.Fatalf("expected 4 routes across Express/Gin/Next.js, got %d: %+v", len(res.Routes), res.Routes)
	}
	if len(res.WhiteBoxPoCs) != 5 || len(callbackRoutes) != 5 {
		t.Fatalf("expected 5 sinks attributed to /items, got pocs=%d routes=%v", len(res.WhiteBoxPoCs), callbackRoutes)
	}
	for _, rp := range callbackRoutes {
		if rp != "/items" {
			t.Errorf("expected closest enclosing route /items, got %q", rp)
		}
	}

	pyDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(pyDir, "api.py"), []byte("@app.get('/py', dependencies=[Depends(get_current_user)])\ndef get(): pass\n"), 0644)
	pyRes, err := analyzer.AnalyzeRepository(pyDir)
	if err != nil {
		t.Fatalf("AnalyzeRepository python failed: %v", err)
	}
	foundFastAPI := false
	for _, r := range pyRes.Routes {
		if r.Framework == "FastAPI" && r.AuthRequired {
			foundFastAPI = true
		}
	}
	if !foundFastAPI {
		t.Errorf("expected FastAPI route with AuthRequired=true, got %+v", pyRes.Routes)
	}
}

func TestAnalyzer_KnownBugs(t *testing.T) {
	// 1. Issue #48: services/go/ and mod/ are analyzed in normal repos, while ~/go/ is skipped in homeDir.
	repoDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repoDir, "services", "go"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "mod"), 0755); err != nil {
		t.Fatal(err)
	}
	goApp := `package main
func register(r Router) {
	r.GET("/services/health", handler)
	const api_key = "service_go_secret_token_123456"
}
`
	modHelper := `package mod
func query(r Router) {
	r.POST("/mod/items", handler)
}
`
	if err := os.WriteFile(filepath.Join(repoDir, "services", "go", "app.go"), []byte(goApp), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "mod", "helper.go"), []byte(modHelper), 0644); err != nil {
		t.Fatal(err)
	}

	repoRes, err := analyzer.AnalyzeRepository(repoDir)
	if err != nil {
		t.Fatalf("AnalyzeRepository failed: %v", err)
	}
	if repoRes.TotalFiles != 2 {
		t.Errorf("expected 2 files (services/go/app.go and mod/helper.go) to be analyzed, got %d", repoRes.TotalFiles)
	}
	if len(repoRes.Routes) != 2 {
		t.Errorf("expected 2 Gin routes from services/go and mod, got %d: %+v", len(repoRes.Routes), repoRes.Routes)
	}
	if len(repoRes.WhiteBoxPoCs) != 1 {
		t.Errorf("expected 1 finding in services/go/app.go, got %d", len(repoRes.WhiteBoxPoCs))
	}

	// Home directory walk must skip ~/go (including ~/go/pkg/mod)
	homeDir := t.TempDir()
	t.Setenv("HOME", homeDir)
	if err := os.MkdirAll(filepath.Join(homeDir, "go", "pkg", "mod", "dep"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(homeDir, "go", "pkg", "mod", "dep", "leak.go"), []byte(`const api_key = "gopath_mod_secret_1234567890"`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(homeDir, "app.go"), []byte(`package main`), 0644); err != nil {
		t.Fatal(err)
	}
	homeRes, err := analyzer.AnalyzeRepository(homeDir)
	if err != nil {
		t.Fatalf("AnalyzeRepository(homeDir) failed: %v", err)
	}
	if homeRes.TotalFiles != 1 {
		t.Errorf("expected only 1 file analyzed when walking HOME (skipping ~/go), got %d", homeRes.TotalFiles)
	}
	if len(homeRes.WhiteBoxPoCs) != 0 {
		t.Errorf("expected 0 findings from skipped ~/go directory, got %+v", homeRes.WhiteBoxPoCs)
	}

	// 2. Issue #57: Route extraction gated by language (no Express.js false positives on Python).
	langDir := t.TempDir()
	pyCode := `
@app.get('/py/items')
def list_items():
    pass

@app.route('/py/login', methods=['POST'])
def login():
    pass
`
	if err := os.WriteFile(filepath.Join(langDir, "server.py"), []byte(pyCode), 0644); err != nil {
		t.Fatal(err)
	}
	pyOnlyRes, err := analyzer.AnalyzeRepository(langDir)
	if err != nil {
		t.Fatalf("AnalyzeRepository(langDir) failed: %v", err)
	}
	if len(pyOnlyRes.Routes) != 2 {
		t.Fatalf("expected exactly 2 Python routes (FastAPI + Flask), got %d: %+v", len(pyOnlyRes.Routes), pyOnlyRes.Routes)
	}
	for _, r := range pyOnlyRes.Routes {
		if r.Framework != "FastAPI" && r.Framework != "Flask" {
			t.Errorf("expected only FastAPI/Flask routes for .py file, got %q (%+v)", r.Framework, r)
		}
	}

	// 3. Issue #66a: IsTestFile normalizes Windows backslashes and relative test dirs.
	testPaths := []string{
		`src\foo_test.go`,
		`tests\auth.js`,
		`src\tests\auth.js`,
		`C:\repo\__tests__\panel.tsx`,
		`fixtures\seed.ts`,
		`src\handler.spec.mjs`,
	}
	for _, p := range testPaths {
		if !analyzer.IsTestFile(p) {
			t.Errorf("expected IsTestFile(%q) = true", p)
		}
	}
	nonTestPaths := []string{
		`attestation\auth.js`,
		`latest/config.py`,
		`contest/app.go`,
	}
	for _, p := range nonTestPaths {
		if analyzer.IsTestFile(p) {
			t.Errorf("expected IsTestFile(%q) = false", p)
		}
	}

	// 4. Issue #66b & #66c: # comments are ignored, and paths containing "test" (attestation/, latest/, contest/) are scanned for secrets.
	sinksDir := t.TempDir()
	for _, sub := range []string{"attestation", "latest", "contest"} {
		if err := os.MkdirAll(filepath.Join(sinksDir, sub), 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sinksDir, "attestation", "auth.js"), []byte(`const api_key = "attestation_secret_key_123456";`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sinksDir, "latest", "config.py"), []byte("# api_key = \"commented_out_secret_123456\"\napi_key = \"latest_real_secret_key_123456\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sinksDir, "contest", "app.go"), []byte(`const password = "contest_real_password_123456"`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sinksDir, "comments.sh"), []byte("# os.system(req.query.cmd)\n# password = \"shell_comment_secret_123456\"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	sinksRes, err := analyzer.AnalyzeRepository(sinksDir)
	if err != nil {
		t.Fatalf("AnalyzeRepository(sinksDir) failed: %v", err)
	}
	if len(sinksRes.WhiteBoxPoCs) != 3 {
		t.Fatalf("expected 3 secret findings (attestation, latest, contest) and 0 from # comments, got %d: %+v", len(sinksRes.WhiteBoxPoCs), sinksRes.WhiteBoxPoCs)
	}
	localFindings := analyzer.AnalyzeCodeLocally("# api_key = \"commented_secret_1234567890\"\n# os.system(req.args)\n", "script.py")
	if len(localFindings) != 0 {
		t.Errorf("expected AnalyzeCodeLocally to ignore # comments, got %d: %+v", len(localFindings), localFindings)
	}
}
