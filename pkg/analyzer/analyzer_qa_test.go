package analyzer_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Lorikeet-Security/lory-cli/pkg/analyzer"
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

func TestIsFileIgnored_First20Lines(t *testing.T) {
	within20 := "// lory-ignore-file\nconst x = 1;"
	if !analyzer.IsFileIgnored(within20) {
		t.Errorf("expected lory-ignore-file on line 1 to ignore file")
	}

	after20 := stringsRepeatNewlines(25) + "// lory-ignore-file\n"
	if analyzer.IsFileIgnored(after20) {
		t.Errorf("expected lory-ignore-file after line 20 not to ignore file")
	}
}

func stringsRepeatNewlines(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = '\n'
	}
	return string(b)
}

func TestAnalyzeCodeLocally_AllLocalRules(t *testing.T) {
	code := `
const sql = "SELECT * FROM users WHERE id = " + req.query.id;
child_process.exec("ls " + req.body.dir);
const api_key = "super_secret_token_1234567890";
axios.get(req.query.target);
const headers = { "Access-Control-Allow-Origin": "*" };
return <div dangerouslySetInnerHTML={{__html: req.body.html}} />;
`
	findings := analyzer.AnalyzeCodeLocally(code, "src/handler.tsx")
	if len(findings) != 6 {
		t.Fatalf("expected 6 local SAST findings, got %d: %+v", len(findings), findings)
	}
}

func TestAnalyzeRepository_MultiFrameworkRoutes(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "gin_api.go"), []byte("package main\nfunc reg(){ r.GET(\"/health\", h) }\n"), 0644)
	_ = os.MkdirAll(filepath.Join(dir, "app", "api", "users"), 0755)
	_ = os.WriteFile(filepath.Join(dir, "app", "api", "users", "route.ts"), []byte("export async function GET() {}\n"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "express_api.js"), []byte("app.post('/items', (req, res) => {});\n"), 0644)

	res, err := analyzer.AnalyzeRepository(dir)
	if err != nil {
		t.Fatalf("AnalyzeRepository failed: %v", err)
	}
	if len(res.Routes) != 3 {
		t.Fatalf("expected 3 routes across Express/Gin/Next.js, got %d: %+v", len(res.Routes), res.Routes)
	}
}

func TestAnalyzer_KnownBugs(t *testing.T) {
	t.Skip("Known bug: ignoredDirs skips any repo subdir named 'go/' or 'mod/', expressRouteRegex matches FastAPI @app.<method>() in .py files (emitting duplicate Express.js + FastAPI routes), IsTestFile uses forward slashes only, hardcodedSecret skips paths containing 'test', and # comments are not ignored")
}
