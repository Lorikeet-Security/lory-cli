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

func TestRunRequestReview_LiveTalonMCP(t *testing.T) {
	isolateCmdHome(t)

	var seenID float64
	var seenType string
	var seenNote string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/talon/mcp" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer lkmcp_valid" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var req struct {
			Params struct {
				Name      string                 `json:"name"`
				Arguments map[string]interface{} `json:"arguments"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Params.Name != "retest.request" {
			t.Fatalf("unexpected tool: %s", req.Params.Name)
		}
		seenID, _ = req.Params.Arguments["finding_id"].(float64)
		seenType, _ = req.Params.Arguments["finding_type"].(string)
		seenNote, _ = req.Params.Arguments["note"].(string)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"jsonrpc": "2.0",
			"id":      1,
			"result": map[string]interface{}{
				"content": []map[string]interface{}{
					{
						"type": "text",
						"text": `{"already_open":false,"request_id":88,"status":"requested","finding_id":42,"finding_type":"lory","finding_title":"XSS in search","message":"Retest requested."}`,
					},
				},
			},
		})
	}))
	defer srv.Close()

	out := captureStdout(t, func() {
		err := RunRequestReview([]string{"--base-url", srv.URL, "--token", "lkmcp_valid", "--notes", "escaped output", "engagement-42"})
		if err != nil {
			t.Fatalf("RunRequestReview failed: %v", err)
		}
	})
	if int(seenID) != 42 || seenType != "lory" || seenNote != "escaped output" {
		t.Fatalf("unexpected MCP args: id=%v type=%q note=%q", seenID, seenType, seenNote)
	}
	if !strings.Contains(out, "request #88") || !strings.Contains(out, srv.URL+"/talon/dashboard/findings?finding=engagement-42") {
		t.Fatalf("unexpected output: %s", out)
	}

	// Local finding ID LOR-0001 still prints exact Talon dashboard finding URL and returns error
	var localErr error
	localOut := captureStdout(t, func() {
		localErr = RunRequestReview([]string{"--base-url", srv.URL, "--token", "lkmcp_valid", "0001"})
	})
	if localErr == nil {
		t.Fatalf("expected error for local LOR-0001 ID")
	}
	if !strings.Contains(localOut, srv.URL+"/talon/dashboard/findings?finding=LOR-0001") {
		t.Fatalf("expected exact Talon dashboard finding URL in output: %s", localOut)
	}
}
