package main

import (
	"encoding/json"
	"github.com/Lorikeet-Security/lory-cli/apps/cli/cmd"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestMainShorthand_URLRecognition(t *testing.T) {
	urls := []string{
		"http://localhost:8080",
		"https://example.com",
		"https://api.lorikeetsecurity.com",
		"example.com",
		"127.0.0.1:3000",
	}

	for _, u := range urls {
		if !cmd.IsWebTarget(u) {
			t.Errorf("expected URL target %q to be recognized as web target for shorthand scan", u)
		}
	}

	nonUrls := []string{
		"./local/file.go",
		"path/to/file",
	}

	for _, p := range nonUrls {
		if cmd.IsWebTarget(p) {
			t.Errorf("expected path %q not to be recognized as web target", p)
		}
	}
}

func TestAppsCliMain_SafeCommands(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("LORIKEET_TOKEN", "")
	t.Setenv("LORY_TOKEN", "")
	t.Setenv("LORIKEET_API_KEY", "")
	t.Setenv("CI", "")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "findings": []interface{}{}, "score": 95, "target": "http://mock.local"})
	}))
	defer srv.Close()

	workDir := t.TempDir()
	fp := filepath.Join(workDir, "sample.js")
	_ = os.WriteFile(fp, []byte("const x = 1;\n"), 0644)

	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()

	cmd.PrintHelp()
	for _, args := range [][]string{
		{"lory", "version"},
		{"lory", "help"},
		{"lory", "whoami"},
		{"lory", "logout"},
		{"lory", "token"},
		{"lory", "badge", "--format", "svg"},
		{"lory", "export", "--repo", workDir, "--format", "json"},
		{"lory", "findings", "--repo", workDir},
		{"lory", "scan", "--base-url", srv.URL, "--format", "json", "http://mock.local"},
		{"lory", "review", "--base-url", srv.URL, "--format", "json", fp},
		{"lory", "fix", "--base-url", srv.URL, fp},
		{"lory", fp, "--base-url", srv.URL, "--format", "json"},
	} {
		os.Args = args
		main()
	}

	if code := cmd.Execute([]string{"request-review", "LOR-0001"}); code != 1 {
		t.Fatalf("expected request-review to return exit code 1, got %d", code)
	}
}
