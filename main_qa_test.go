package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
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

	printHelp()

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
		{"lory", "request-review", "LOR-0001"},
		{"lory", "scan", "--base-url", srv.URL, "--format", "json", "http://mock.local"},
		{"lory", "review", "--base-url", srv.URL, "--format", "json", fp},
		{"lory", "fix", "--base-url", srv.URL, fp},
		{"lory", fp, "--base-url", srv.URL, "--format", "json"},
	}

	for _, args := range cases {
		os.Args = args
		main()
	}
}
