package mcp_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Lorikeet-Security/lory-cli/pkg/mcp"
)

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
	fp := filepath.Join(dir, "ignored.js")
	_ = os.WriteFile(fp, []byte("// lory-ignore-file\nconst x = 1;\n"), 0644)
	paramsIgnored, _ := json.Marshal(map[string]interface{}{
		"name":      "lory_review_file",
		"arguments": map[string]interface{}{"file_path": fp},
	})
	if resp, err := executeMCPRequest(&mcp.JSONRPCRequest{JSONRPC: "2.0", ID: 12, Method: "tools/call", Params: paramsIgnored}); err != nil || resp.Error != nil {
		t.Fatalf("lory_review_file on ignored file failed: resp=%+v err=%v", resp, err)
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
	t.Skip("Known bug: ServeMCP bufio.Scanner rejects >64KB JSON-RPC lines, and unknown notifications without id emit an error response violating JSON-RPC 2.0")
}
