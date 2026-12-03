package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Lorikeet-Security/lory-cli/apps/cli/cmd"
)

func TestMain_HelpVersionAndSafeCommands(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("LORIKEET_TOKEN", "")
	t.Setenv("LORY_TOKEN", "")
	t.Setenv("LORIKEET_API_KEY", "")
	t.Setenv("CI", "")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/ptaas/tools/scan-api.php":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"score": 90, "target": "http://mock.local"})
		case "/ptaas/ajax/lory-code-review.php":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "findings": []interface{}{}})
		}
	}))
	defer srv.Close()

	workDir := t.TempDir()
	fp := filepath.Join(workDir, "sample.js")
	_ = os.WriteFile(fp, []byte("const x = 1;\n"), 0644)

	oldArgs := os.Args
	defer func() { os.Args = oldArgs }()

	cmd.PrintHelp()

	cases := [][]string{
		{"lory", "version"},
		{"lory", "--version"},
		{"lory", "help"},
		{"lory", "--help"},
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
	}

	for _, args := range cases {
		os.Args = args
		main()
	}

	if code := cmd.Execute([]string{"request-review", "LOR-0001"}); code != 1 {
		t.Fatalf("expected request-review to return exit code 1, got %d", code)
	}
	if code := cmd.Execute([]string{"logout", "--help"}); code != 0 {
		t.Fatalf("expected logout --help to return exit code 0, got %d", code)
	}
	if code := cmd.Execute([]string{"review", "--help"}); code != 0 {
		t.Fatalf("expected review --help to return exit code 0, got %d", code)
	}
}

func TestEntrypoints_IdenticalThinWrappers(t *testing.T) {
	paths := []string{
		"main.go",
		filepath.Join("cmd", "lory", "main.go"),
		filepath.Join("apps", "cli", "main.go"),
	}

	var baseline []byte
	for i, p := range paths {
		content, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("failed to read %s: %v", p, err)
		}
		if !strings.Contains(string(content), "cmd.Execute(os.Args[1:])") {
			t.Fatalf("%s does not delegate to cmd.Execute(os.Args[1:])", p)
		}
		if i == 0 {
			baseline = content
			continue
		}
		if !bytes.Equal(baseline, content) {
			t.Fatalf("%s differs from %s; all CLI entrypoints must be identical thin wrappers", p, paths[0])
		}
	}
}
