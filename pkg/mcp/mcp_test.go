package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/Lorikeet-Security/lory-cli/pkg/client"
	"github.com/Lorikeet-Security/lory-cli/pkg/mcp"
	"github.com/Lorikeet-Security/lory-cli/pkg/webscan"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebScan_AuthenticatedClientRetainsToken(t *testing.T) {
	var capturedAuthHeader string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedAuthHeader = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"score": 95, "target": "http://example.com"}`))
	}))
	defer server.Close()

	cli := client.NewLoryClient(server.URL, "test_token_12345")
	_, err := webscan.ScanTargetURLWithClient(context.Background(), cli, "http://example.com")
	if err != nil {
		t.Fatalf("ScanTargetURLWithClient failed: %v", err)
	}

	if capturedAuthHeader != "Bearer test_token_12345" {
		t.Errorf("expected Authorization header 'Bearer test_token_12345', got '%s'", capturedAuthHeader)
	}
}

func executeMCPRequest(req *mcp.JSONRPCRequest) (*mcp.JSONRPCResponse, error) {
	var buf bytes.Buffer
	mcp.SetOutput(&buf)

	mcp.HandleRequest(req)

	var resp mcp.JSONRPCResponse
	if err := json.Unmarshal(buf.Bytes(), &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func TestMCP_ScanTarget_URLValidation(t *testing.T) {
	invalidURLs := []string{
		"ftp://example.com/payload",
		"javascript:alert(1)",
		"file:///etc/passwd",
		"not-a-valid-url",
		"",
	}

	for _, invalidURL := range invalidURLs {
		t.Run("invalid_url_"+invalidURL, func(t *testing.T) {
			paramsBytes, _ := json.Marshal(map[string]interface{}{
				"name": "lory_scan_target",
				"arguments": map[string]interface{}{
					"url": invalidURL,
				},
			})

			req := &mcp.JSONRPCRequest{
				JSONRPC: "2.0",
				ID:      1,
				Method:  "tools/call",
				Params:  paramsBytes,
			}

			resp, err := executeMCPRequest(req)
			if err != nil {
				t.Fatalf("executeMCPRequest failed: %v", err)
			}

			if resp.Error == nil {
				t.Fatalf("expected error for invalid URL %q, got success", invalidURL)
			}

			errMap, ok := resp.Error.(map[string]interface{})
			if !ok {
				t.Fatalf("expected error object, got %v", resp.Error)
			}

			code, _ := errMap["code"].(float64)
			if int(code) != -32602 {
				t.Errorf("expected error code -32602, got %v", code)
			}
		})
	}
}

func TestMCP_ExplainFinding_ContextualAdvice(t *testing.T) {
	tests := []struct {
		name          string
		cwe           string
		title         string
		expectedTerms []string
		rejectedTerms []string
	}{
		{
			name:          "CWE-311 Missing Encryption",
			cwe:           "CWE-311",
			title:         "Missing Encryption of Sensitive Data",
			expectedTerms: []string{"Encrypt", "TLS", "AES-256-GCM"},
			rejectedTerms: []string{"parameterized queries", "direct shell execution"},
		},
		{
			name:          "CWE-89 SQL Injection",
			cwe:           "CWE-89",
			title:         "SQL Injection (Concatenated query)",
			expectedTerms: []string{"parameterized queries", "prepared statements"},
			rejectedTerms: []string{"shell execution", "SameSite"},
		},
		{
			name:          "CWE-78 Command Injection",
			cwe:           "CWE-78",
			title:         "OS Command Injection",
			expectedTerms: []string{"shell execution", "discrete argument"},
			rejectedTerms: []string{"SQL", "parameterized queries"},
		},
		{
			name:          "CWE-798 Hard-coded Credentials",
			cwe:           "CWE-798",
			title:         "Hard-coded Secrets",
			expectedTerms: []string{"secret manager", "environment variables"},
			rejectedTerms: []string{"parameterized queries"},
		},
		{
			name:          "CWE-918 SSRF",
			cwe:           "CWE-918",
			title:         "Server-Side Request Forgery",
			expectedTerms: []string{"RFC 1918", "metadata"},
			rejectedTerms: []string{"SQL queries"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			paramsBytes, _ := json.Marshal(map[string]interface{}{
				"name": "lory_explain_finding",
				"arguments": map[string]interface{}{
					"cwe":   tc.cwe,
					"title": tc.title,
				},
			})

			req := &mcp.JSONRPCRequest{
				JSONRPC: "2.0",
				ID:      42,
				Method:  "tools/call",
				Params:  paramsBytes,
			}

			resp, err := executeMCPRequest(req)
			if err != nil {
				t.Fatalf("executeMCPRequest failed: %v", err)
			}

			if resp.Error != nil {
				t.Fatalf("unexpected error response: %v", resp.Error)
			}

			resultMap, ok := resp.Result.(map[string]interface{})
			if !ok {
				t.Fatalf("expected result object, got %v", resp.Result)
			}

			content, ok := resultMap["content"].([]interface{})
			if !ok || len(content) == 0 {
				t.Fatalf("expected non-empty content array, got %v", resultMap)
			}

			item := content[0].(map[string]interface{})
			text := item["text"].(string)

			for _, term := range tc.expectedTerms {
				if !strings.Contains(strings.ToLower(text), strings.ToLower(term)) {
					t.Errorf("expected explanation to contain %q, but got:\n%s", term, text)
				}
			}

			for _, term := range tc.rejectedTerms {
				if strings.Contains(strings.ToLower(text), strings.ToLower(term)) {
					t.Errorf("expected explanation NOT to contain %q, but got:\n%s", term, text)
				}
			}
		})
	}
}

func TestMCP_ExplainFinding_ValidationEmptyArgs(t *testing.T) {
	paramsBytes, _ := json.Marshal(map[string]interface{}{
		"name": "lory_explain_finding",
		"arguments": map[string]interface{}{
			"cwe":   "",
			"title": "",
		},
	})

	req := &mcp.JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      99,
		Method:  "tools/call",
		Params:  paramsBytes,
	}

	resp, err := executeMCPRequest(req)
	if err != nil {
		t.Fatalf("executeMCPRequest failed: %v", err)
	}

	if resp.Error == nil {
		t.Fatalf("expected error for empty cwe/title, got success")
	}

	errMap, ok := resp.Error.(map[string]interface{})
	if !ok {
		t.Fatalf("expected error object, got %v", resp.Error)
	}

	code, _ := errMap["code"].(float64)
	if int(code) != -32602 {
		t.Errorf("expected error code -32602, got %v", code)
	}
}

func TestMCP_LifecycleAndUnknownMethod(t *testing.T) {
	initResp, err := executeMCPRequest(&mcp.JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "initialize",
	})
	if err != nil || initResp.Error != nil {
		t.Fatalf("initialize failed: resp=%+v err=%v", initResp, err)
	}
	resMap := initResp.Result.(map[string]interface{})
	if resMap["protocolVersion"] != "2024-11-05" {
		t.Errorf("unexpected protocolVersion: %v", resMap["protocolVersion"])
	}

	listResp, err := executeMCPRequest(&mcp.JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      2,
		Method:  "tools/list",
	})
	if err != nil || listResp.Error != nil {
		t.Fatalf("tools/list failed: resp=%+v err=%v", listResp, err)
	}
	tools := listResp.Result.(map[string]interface{})["tools"].([]interface{})
	if len(tools) != 3 {
		t.Errorf("expected 3 MCP tools, got %d", len(tools))
	}

	var buf bytes.Buffer
	mcp.SetOutput(&buf)
	mcp.HandleRequest(&mcp.JSONRPCRequest{JSONRPC: "2.0", Method: "notifications/initialized"})
	if buf.Len() != 0 {
		t.Errorf("expected no output for notification, got %q", buf.String())
	}

	unkResp, err := executeMCPRequest(&mcp.JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      3,
		Method:  "nonexistent/method",
	})
	if err != nil || unkResp.Error == nil {
		t.Fatalf("expected JSON-RPC error for unknown method, got %+v", unkResp)
	}
}

func TestMCP_ToolsCallEdgeCasesAndExplainCWEs(t *testing.T) {
	// Invalid params JSON in tools/call
	badParamsResp, err := executeMCPRequest(&mcp.JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      4,
		Method:  "tools/call",
		Params:  json.RawMessage(`"not-an-object"`),
	})
	if err != nil || badParamsResp.Error == nil {
		t.Fatalf("expected -32602 error for malformed params")
	}

	// Unknown tool name
	unkToolParams, _ := json.Marshal(map[string]interface{}{"name": "unknown_tool", "arguments": map[string]interface{}{}})
	unkToolResp, err := executeMCPRequest(&mcp.JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      5,
		Method:  "tools/call",
		Params:  unkToolParams,
	})
	if err != nil || unkToolResp.Error == nil {
		t.Fatalf("expected -32601 error for unknown tool")
	}

	// lory_scan_target missing url
	missingURLParams, _ := json.Marshal(map[string]interface{}{"name": "lory_scan_target", "arguments": map[string]interface{}{}})
	if resp, err := executeMCPRequest(&mcp.JSONRPCRequest{JSONRPC: "2.0", ID: 6, Method: "tools/call", Params: missingURLParams}); err != nil || resp.Error == nil {
		t.Fatalf("expected error for missing url")
	}

	// lory_review_file missing file_path & nonexistent file
	missingFP, _ := json.Marshal(map[string]interface{}{"name": "lory_review_file", "arguments": map[string]interface{}{}})
	if resp, err := executeMCPRequest(&mcp.JSONRPCRequest{JSONRPC: "2.0", ID: 10, Method: "tools/call", Params: missingFP}); err != nil || resp.Error == nil {
		t.Fatalf("expected error for missing file_path")
	}
	nonexistentFP, _ := json.Marshal(map[string]interface{}{"name": "lory_review_file", "arguments": map[string]interface{}{"file_path": "/nonexistent/file.js"}})
	if resp, err := executeMCPRequest(&mcp.JSONRPCRequest{JSONRPC: "2.0", ID: 11, Method: "tools/call", Params: nonexistentFP}); err != nil || resp.Error == nil {
		t.Fatalf("expected error for nonexistent file_path")
	}

	// File with lory-ignore-file returns early locally without hitting remote API
	dir := t.TempDir()
	mcp.SetWorkspaceRoot(dir)
	defer mcp.SetWorkspaceRoot("")

	fp := filepath.Join(dir, "ignored.js")
	_ = os.WriteFile(fp, []byte("// lory-ignore-file\nconst x = 1;\n"), 0644)
	paramsIgnored, _ := json.Marshal(map[string]interface{}{
		"name":      "lory_review_file",
		"arguments": map[string]interface{}{"file_path": fp},
	})
	if resp, err := executeMCPRequest(&mcp.JSONRPCRequest{JSONRPC: "2.0", ID: 12, Method: "tools/call", Params: paramsIgnored}); err != nil || resp.Error != nil {
		t.Fatalf("lory_review_file on ignored file failed: resp=%+v err=%v", resp, err)
	}

	// Nonexistent file inside workspace still errors cleanly
	missingInWorkspace, _ := json.Marshal(map[string]interface{}{
		"name":      "lory_review_file",
		"arguments": map[string]interface{}{"file_path": "does-not-exist.js"},
	})
	if resp, err := executeMCPRequest(&mcp.JSONRPCRequest{JSONRPC: "2.0", ID: 14, Method: "tools/call", Params: missingInWorkspace}); err != nil || resp.Error == nil {
		t.Fatalf("expected error for nonexistent file inside workspace")
	}

	// Unsupported extension triggers local ReviewFile error without network call
	txtFP := filepath.Join(dir, "notes.txt")
	_ = os.WriteFile(txtFP, []byte("hello"), 0644)
	paramsTxt, _ := json.Marshal(map[string]interface{}{
		"name":      "lory_review_file",
		"arguments": map[string]interface{}{"file_path": txtFP},
	})
	if resp, err := executeMCPRequest(&mcp.JSONRPCRequest{JSONRPC: "2.0", ID: 13, Method: "tools/call", Params: paramsTxt}); err != nil || resp.Error == nil {
		t.Fatalf("expected error for unsupported extension in lory_review_file")
	}

	// ExplainFinding coverage across remaining CWEs + hasCWE boundary (CWE-79 != CWE-798)
	cases := []struct {
		cwe   string
		title string
		want  string
	}{
		{"CWE-79", "", "Content Security Policy"},
		{"CWE-942", "", "Access-Control-Allow-Origin"},
		{"CWE-352", "", "Anti-CSRF"},
		{"CWE-22", "", "Canonicalize file paths"},
		{"CWE-639", "", "object-level access control"},
		{"CWE-693", "", "X-Frame-Options"},
		{"CWE-384", "", "HttpOnly"},
		{"CWE-9999", "Unknown Issue", "least-privilege"},
		{"", "Just A Title", "Vulnerability: Just A Title"},
		{"CWE-89", "", "Vulnerability: CWE-89"},
	}
	for _, tc := range cases {
		got := mcp.FormatExplanation(tc.cwe, tc.title)
		if !strings.Contains(got, tc.want) {
			t.Errorf("FormatExplanation(%q, %q) = %q, expected %q", tc.cwe, tc.title, got, tc.want)
		}
	}
	// Ensure CWE-79 does NOT match CWE-798
	if got := mcp.ExplainFinding("CWE-798", ""); strings.Contains(got, "Content Security Policy") {
		t.Errorf("CWE-798 wrongly matched CWE-79 rule: %s", got)
	}
}

func TestServeMCP_StdioLoop(t *testing.T) {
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

	var out bytes.Buffer
	mcp.SetOutput(&out)
	defer mcp.SetOutput(os.Stdout)

	input := "\n" +
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}` + "\n" +
		`{bad-json` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lory_explain_finding","arguments":{"cwe":"CWE-22"}}}` + "\n"
	_, _ = w.WriteString(input)
	_ = w.Close()

	if err := mcp.ServeMCP(); err != nil {
		t.Fatalf("ServeMCP returned error: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSON-RPC response lines, got %d:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[0], "lorikeet-lory-mcp") || !strings.Contains(lines[1], "-32700") || !strings.Contains(lines[2], "Canonicalize") {
		t.Errorf("unexpected ServeMCP outputs: %v", lines)
	}
}

func TestMCP_KnownBugs(t *testing.T) {
	// 1. ServeMCP handles >64KB JSON-RPC lines and suppresses responses for notifications (Issue #54)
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

	var out bytes.Buffer
	mcp.SetOutput(&out)
	defer mcp.SetOutput(os.Stdout)

	largeTitle := strings.Repeat("A", 128*1024)
	largeReq, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0",
		"id":      101,
		"method":  "tools/call",
		"params": map[string]interface{}{
			"name": "lory_explain_finding",
			"arguments": map[string]interface{}{
				"cwe":   "CWE-89",
				"title": largeTitle,
			},
		},
	})
	unknownNotif := `{"jsonrpc":"2.0","method":"notifications/unknown"}`
	nullIDNotif := `{"jsonrpc":"2.0","id":null,"method":"nonexistent/method"}`

	go func() {
		_, _ = w.Write(append(largeReq, '\n'))
		_, _ = w.WriteString(unknownNotif + "\n")
		_, _ = w.WriteString(nullIDNotif + "\n")
		_ = w.Close()
	}()

	if err := mcp.ServeMCP(); err != nil {
		t.Fatalf("ServeMCP failed on >64KB line: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 response (notifications must not emit responses), got %d:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[0], "parameterized queries") {
		t.Errorf("unexpected response for >64KB request: %s", lines[0])
	}

	// 2. lory_review_file workspace path confinement (Issue #59)
	ws := t.TempDir()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.js")
	_ = os.WriteFile(outsideFile, []byte("// lory-ignore-file\nconst secret = 'x';\n"), 0644)

	insideFile := filepath.Join(ws, "app.js")
	_ = os.WriteFile(insideFile, []byte("// lory-ignore-file\nconst ok = 1;\n"), 0644)

	symlinkEscape := filepath.Join(ws, "escape.js")
	if err := os.Symlink(outsideFile, symlinkEscape); err != nil {
		t.Fatalf("failed to create symlink: %v", err)
	}

	mcp.SetWorkspaceRoot(ws)
	defer mcp.SetWorkspaceRoot("")

	// Allowed: relative path inside workspace
	relParams, _ := json.Marshal(map[string]interface{}{
		"name":      "lory_review_file",
		"arguments": map[string]interface{}{"file_path": "app.js"},
	})
	if resp, err := executeMCPRequest(&mcp.JSONRPCRequest{JSONRPC: "2.0", ID: 201, Method: "tools/call", Params: relParams}); err != nil || resp.Error != nil {
		t.Fatalf("expected relative in-workspace file to succeed: resp=%+v err=%v", resp, err)
	}

	// Rejected: .. traversal, absolute outside path, symlink escape
	rejectedPaths := []string{
		"../secret.js",
		"../../etc/passwd",
		outsideFile,
		symlinkEscape,
	}
	for _, p := range rejectedPaths {
		params, _ := json.Marshal(map[string]interface{}{
			"name":      "lory_review_file",
			"arguments": map[string]interface{}{"file_path": p},
		})
		resp, err := executeMCPRequest(&mcp.JSONRPCRequest{JSONRPC: "2.0", ID: 202, Method: "tools/call", Params: params})
		if err != nil {
			t.Fatalf("executeMCPRequest failed for %q: %v", p, err)
		}
		if resp.Error == nil {
			t.Fatalf("expected path confinement error for %q, got success", p)
		}
	}

	// Allowed when LORY_MCP_ALLOW_OUTSIDE_WORKSPACE=1
	t.Setenv("LORY_MCP_ALLOW_OUTSIDE_WORKSPACE", "1")
	optInParams, _ := json.Marshal(map[string]interface{}{
		"name":      "lory_review_file",
		"arguments": map[string]interface{}{"file_path": outsideFile},
	})
	if resp, err := executeMCPRequest(&mcp.JSONRPCRequest{JSONRPC: "2.0", ID: 203, Method: "tools/call", Params: optInParams}); err != nil || resp.Error != nil {
		t.Fatalf("expected outside file to succeed with opt-in env var: resp=%+v err=%v", resp, err)
	}
}
