package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestCmdLoryMain_SafeCommands(t *testing.T) {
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

	printHelp()
	for _, args := range [][]string{
		{"lory", "version"},
		{"lory", "help"},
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
	} {
		os.Args = args
		main()
	}
}
