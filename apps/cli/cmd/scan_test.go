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

func TestIsWebTarget(t *testing.T) {
	isolateCmdHome(t)
	tempDir := t.TempDir()

	// Existing file with .com in name
	comFile := filepath.Join(tempDir, "test.com.js")
	if err := os.WriteFile(comFile, []byte("console.log(1);"), 0644); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		target string
		want   bool
	}{
		{target: comFile, want: false},
		{target: "missing.go", want: false},
		{target: "app.py", want: false},
		{target: "foo.js", want: false},
		{target: "config.yaml", want: false},
		{target: "--foo.bar", want: false},
		{target: "--format=json", want: false},
		{target: "./local/file.go", want: false},
		{target: "example.com", want: true},
		{target: "https://missing.go", want: true},
		{target: "http://localhost:8080", want: true},
		{target: "https://app.lorikeetsecurity.com", want: true},
		{target: "https://example.com/api/v1", want: true},
		{target: "localhost:8080", want: true},
		{target: "127.0.0.1:3000", want: true},
	}

	for _, tc := range cases {
		t.Run(tc.target, func(t *testing.T) {
			if got := IsWebTarget(tc.target); got != tc.want {
				t.Errorf("IsWebTarget(%q) = %v, want %v", tc.target, got, tc.want)
			}
		})
	}
}

func TestRunScan_LocalFileWithFlags(t *testing.T) {
	isolateCmdHome(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ptaas/ajax/lory-code-review.php" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"success":  true,
				"findings": []interface{}{},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	tempDir := t.TempDir()
	testFile := filepath.Join(tempDir, "sample.com.js")
	if err := os.WriteFile(testFile, []byte("console.log('hello');\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := RunScan([]string{"--base-url", srv.URL, "--format", "json", testFile}); err != nil {
		t.Fatalf("RunScan failed: %v", err)
	}

	// Positional target preceding flags should parse flags correctly
	if err := RunScan([]string{testFile, "--base-url", srv.URL, "--format", "json"}); err != nil {
		t.Fatalf("RunScan with target preceding --format failed: %v", err)
	}
}

func TestRunScan_MissingFileError(t *testing.T) {
	isolateCmdHome(t)
	tempDir := t.TempDir()
	chdirTemp(t, tempDir)

	err := RunScan([]string{"missing.go"})
	if err == nil {
		t.Fatalf("expected error for missing.go, got nil")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "file not found") {
		t.Fatalf("expected error containing 'file not found', got %v", err)
	}
}
