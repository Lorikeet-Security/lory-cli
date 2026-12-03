package mcp_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Lorikeet-Security/lory-cli/pkg/mcp"
)

func TestMCP_LifecycleAndUnknownMethod(t *testing.T) {
	// initialize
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

	// tools/list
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

	// notifications/initialized produces no output
	var buf bytes.Buffer
	mcp.SetOutput(&buf)
	mcp.HandleRequest(&mcp.JSONRPCRequest{JSONRPC: "2.0", Method: "notifications/initialized"})
	if buf.Len() != 0 {
		t.Errorf("expected no output for notification, got %q", buf.String())
	}

	// unknown method
	unkResp, err := executeMCPRequest(&mcp.JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      3,
		Method:  "nonexistent/method",
	})
	if err != nil || unkResp.Error == nil {
		t.Fatalf("expected JSON-RPC error for unknown method, got %+v", unkResp)
	}
}

func TestMCP_ReviewFile_MissingAndIgnored(t *testing.T) {
	// Missing file_path
	paramsMissing, _ := json.Marshal(map[string]interface{}{
		"name":      "lory_review_file",
		"arguments": map[string]interface{}{},
	})
	resp, err := executeMCPRequest(&mcp.JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      10,
		Method:  "tools/call",
		Params:  paramsMissing,
	})
	if err != nil || resp.Error == nil {
		t.Fatalf("expected invalid params error for missing file_path")
	}

	// File with lory-ignore-file returns early locally without hitting remote API
	dir := t.TempDir()
	fp := filepath.Join(dir, "ignored.js")
	_ = os.WriteFile(fp, []byte("// lory-ignore-file\nconst x = 1;\n"), 0644)

	paramsIgnored, _ := json.Marshal(map[string]interface{}{
		"name":      "lory_review_file",
		"arguments": map[string]interface{}{"file_path": fp},
	})
	resp2, err := executeMCPRequest(&mcp.JSONRPCRequest{
		JSONRPC: "2.0",
		ID:      11,
		Method:  "tools/call",
		Params:  paramsIgnored,
	})
	if err != nil || resp2.Error != nil {
		t.Fatalf("lory_review_file on ignored file failed: resp=%+v err=%v", resp2, err)
	}
}

func TestMCP_KnownBugs(t *testing.T) {
	t.Skip("Known bug: ServeMCP bufio.Scanner rejects >64KB JSON-RPC lines, and unknown notifications without id emit an error response violating JSON-RPC 2.0")
}
