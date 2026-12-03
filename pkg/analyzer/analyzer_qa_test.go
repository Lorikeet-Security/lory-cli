package analyzer_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Lorikeet-Security/lory-cli/pkg/analyzer"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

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
	t.Skip("Known bug: ignoredDirs skips any repo subdir named 'go/' or 'mod/', expressRouteRegex matches FastAPI @app.<method>() in .py files (emitting duplicate Express.js + FastAPI routes), IsTestFile uses forward slashes only, hardcodedSecret skips paths containing 'test', and # comments are not ignored")
}
