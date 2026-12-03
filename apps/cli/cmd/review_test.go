package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestRunReview_FormatJSON(t *testing.T) {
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
	sampleFile := filepath.Join(tempDir, "sample.js")
	if err := os.WriteFile(sampleFile, []byte("const x = 1;\n"), 0644); err != nil {
		t.Fatal(err)
	}

	out := captureStdout(t, func() {
		if err := RunReview([]string{"--base-url", srv.URL, "--format", "json", sampleFile}); err != nil {
			t.Fatalf("RunReview with --format json failed: %v", err)
		}
	})

	var payload struct {
		TotalFindings int `json:"total_findings"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("expected valid JSON output, got %v: %s", err, out)
	}
	if payload.TotalFindings != 0 {
		t.Errorf("expected 0 findings, got %d", payload.TotalFindings)
	}
}
