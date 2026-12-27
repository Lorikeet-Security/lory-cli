package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunChat_LiveTalonQueries(t *testing.T) {
	isolateCmdHome(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/talon/mcp":
			if r.Header.Get("Authorization") != "Bearer lkmcp_chat" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0",
				"id":      1,
				"result": map[string]interface{}{
					"content": []map[string]interface{}{
						{
							"type": "text",
							"text": `[{"ref":"pentest-42","store":"pentest","id":42,"title":"SQL Injection in login","severity":"High","status":"Open","affected_asset":"https://app.example.com"}]`,
						},
					},
				},
			})
		case "/ptaas/tools/scan-api.php":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"target": "https://app.example.com",
				"score":  82,
				"categories": []map[string]interface{}{
					{
						"name": "Headers",
						"checks": []map[string]interface{}{
							{"name": "Missing CSP", "status": "warn", "detail": "No Content-Security-Policy header"},
						},
					},
				},
			})
		case "/ptaas/ajax/lory-code-review.php":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"success": true,
				"findings": []map[string]interface{}{
					{"line": 2, "severity": "high", "title": "Unsafe SQL concatenation"},
				},
				"summary": "1 high severity issue found",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "app.js"), []byte("const q = 'SELECT * FROM users WHERE id=' + id;\n"), 0644); err != nil {
		t.Fatal(err)
	}

	oldStdin := os.Stdin
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdin = r
	defer func() {
		os.Stdin = oldStdin
		_ = r.Close()
	}()

	script := strings.Join([]string{
		"what open high findings do we have?",
		"scan https://app.example.com",
		"review app.js",
		"CWE-89",
		"/exit",
	}, "\n") + "\n"
	_, _ = w.WriteString(script)
	_ = w.Close()

	var chatErr error
	out := captureStdout(t, func() {
		chatErr = RunChat([]string{"--repo", workDir, "--base-url", srv.URL, "--token", "lkmcp_chat"})
	})
	if chatErr != nil {
		t.Fatalf("RunChat failed: %v", chatErr)
	}
	if strings.Contains(out, "not connected to a remote LLM") {
		t.Fatalf("authenticated RunChat should answer via live Talon endpoints, got: %s", out)
	}
	if !strings.Contains(out, "SQL Injection in login") {
		t.Errorf("expected live Talon findings in output, got: %s", out)
	}
	if !strings.Contains(out, "Score 82/100") || !strings.Contains(out, "Missing CSP") {
		t.Errorf("expected live web scan result in output, got: %s", out)
	}
	if !strings.Contains(out, "Unsafe SQL concatenation") {
		t.Errorf("expected live code review result in output, got: %s", out)
	}
	if !strings.Contains(out, "CWE-89") {
		t.Errorf("expected CWE-89 explanation in output, got: %s", out)
	}
}
