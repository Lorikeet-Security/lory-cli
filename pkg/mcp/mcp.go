package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Lorikeet-Security/lory-cli/pkg/auth"
	"github.com/Lorikeet-Security/lory-cli/pkg/client"
	"github.com/Lorikeet-Security/lory-cli/pkg/reviewer"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
	"github.com/Lorikeet-Security/lory-cli/pkg/webscan"
)

type JSONRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      interface{}     `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type JSONRPCResponse struct {
	JSONRPC string      `json:"jsonrpc"`
	ID      interface{} `json:"id"`
	Result  interface{} `json:"result,omitempty"`
	Error   interface{} `json:"error,omitempty"`
}

func ServeMCP() error {
	workspaceRootLock.RLock()
	hasConfiguredRoot := workspaceRoot != ""
	workspaceRootLock.RUnlock()
	if !hasConfiguredRoot {
		if wd, err := os.Getwd(); err == nil {
			SetWorkspaceRoot(wd)
			defer SetWorkspaceRoot("")
		}
	}

	scannerInput := bufio.NewScanner(os.Stdin)
	scannerInput.Buffer(make([]byte, 0, 64*1024), 10<<20)

	for scannerInput.Scan() {
		line := scannerInput.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}

		var req JSONRPCRequest
		if err := json.Unmarshal(line, &req); err != nil {
			sendError(nil, -32700, "Parse error")
			continue
		}

		handleRequest(&req)
	}

	return scannerInput.Err()
}

var (
	outWriterLock sync.Mutex
	outWriter     io.Writer = os.Stdout

	workspaceRootLock sync.RWMutex
	workspaceRoot     string
)

// SetWorkspaceRoot configures the workspace directory to which file-reading MCP tools are confined.
// Passing an empty string resets confinement to the current working directory.
func SetWorkspaceRoot(root string) {
	workspaceRootLock.Lock()
	defer workspaceRootLock.Unlock()
	workspaceRoot = root
}

// SetOutput sets the output destination for MCP responses (useful for testing).
func SetOutput(w io.Writer) {
	outWriterLock.Lock()
	defer outWriterLock.Unlock()
	outWriter = w
}

func replyResult(id interface{}, result interface{}) {
	if id == nil {
		return
	}
	sendResponse(id, result)
}

func replyError(id interface{}, code int, message string) {
	if id == nil {
		return
	}
	sendError(id, code, message)
}

func sendResponse(id interface{}, result interface{}) {
	resp := JSONRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	}
	data, _ := json.Marshal(resp)
	outWriterLock.Lock()
	defer outWriterLock.Unlock()
	fmt.Fprintf(outWriter, "%s\n", data)
}

func sendError(id interface{}, code int, message string) {
	resp := JSONRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: map[string]interface{}{
			"code":    code,
			"message": message,
		},
	}
	data, _ := json.Marshal(resp)
	outWriterLock.Lock()
	defer outWriterLock.Unlock()
	fmt.Fprintf(outWriter, "%s\n", data)
}

// HandleRequest processes an incoming JSON-RPC request.
func HandleRequest(req *JSONRPCRequest) {
	handleRequest(req)
}

func allowOutsideWorkspace() bool {
	v := strings.TrimSpace(os.Getenv("LORY_MCP_ALLOW_OUTSIDE_WORKSPACE"))
	return v == "1" || strings.EqualFold(v, "true")
}

func isWithinBase(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}

func resolveWorkspacePath(filePath string) (string, error) {
	if allowOutsideWorkspace() {
		return filePath, nil
	}

	workspaceRootLock.RLock()
	configured := workspaceRoot
	workspaceRootLock.RUnlock()

	baseRaw := configured
	if baseRaw == "" {
		var err error
		baseRaw, err = os.Getwd()
		if err != nil {
			return "", fmt.Errorf("failed to determine workspace root: %w", err)
		}
	}
	absBase, err := filepath.Abs(baseRaw)
	if err != nil {
		return "", fmt.Errorf("invalid workspace root: %w", err)
	}
	realBase := absBase
	if resolved, err := filepath.EvalSymlinks(absBase); err == nil {
		realBase = resolved
	}

	var candidate string
	if filepath.IsAbs(filePath) {
		candidate = filepath.Clean(filePath)
	} else {
		candidate = filepath.Join(absBase, filePath)
	}

	if !isWithinBase(absBase, candidate) && !isWithinBase(realBase, candidate) {
		return "", fmt.Errorf("invalid file_path: path must reside within workspace root")
	}

	realTarget, err := filepath.EvalSymlinks(candidate)
	if err == nil {
		if !isWithinBase(realBase, realTarget) {
			return "", fmt.Errorf("invalid file_path: symlink target escapes workspace root")
		}
		return realTarget, nil
	}
	if !os.IsNotExist(err) {
		return "", fmt.Errorf("invalid file_path: %w", err)
	}

	parent := filepath.Dir(candidate)
	for {
		if realParent, pErr := filepath.EvalSymlinks(parent); pErr == nil {
			if !isWithinBase(realBase, realParent) {
				return "", fmt.Errorf("invalid file_path: path escapes workspace root")
			}
			break
		} else if !os.IsNotExist(pErr) {
			return "", fmt.Errorf("invalid file_path: %w", pErr)
		}
		next := filepath.Dir(parent)
		if next == parent {
			break
		}
		parent = next
	}

	return candidate, nil
}

func handleRequest(req *JSONRPCRequest) {
	switch req.Method {
	case "initialize":
		replyResult(req.ID, map[string]interface{}{
			"protocolVersion": "2024-11-05",
			"serverInfo": map[string]string{
				"name":    "lorikeet-lory-mcp",
				"version": "1.3.0",
			},
			"capabilities": map[string]interface{}{
				"tools": map[string]bool{
					"listChanged": false,
				},
			},
		})

	case "notifications/initialized":
		// No response required for notifications

	case "tools/list":
		replyResult(req.ID, map[string]interface{}{
			"tools": []map[string]interface{}{
				{
					"name":        "lory_review_file",
					"description": "Reviews a source code file for security vulnerabilities using Lorikeet Security's Lory AI analyst",
					"inputSchema": map[string]interface{}{
						"type": "object",
						"properties": map[string]interface{}{
							"file_path": map[string]string{"type": "string", "description": "Path to file to review"},
						},
						"required": []string{"file_path"},
					},
				},
				{
					"name":        "lory_scan_target",
					"description": "Performs passive PTaaS web security scan against target URL (headers, SSL/TLS, cookies, server info leaks)",
					"inputSchema": map[string]interface{}{
						"type": "object",
						"properties": map[string]interface{}{
							"url": map[string]string{"type": "string", "description": "Target application URL (e.g. https://example.com)"},
						},
						"required": []string{"url"},
					},
				},
				{
					"name":        "lory_explain_finding",
					"description": "Provides in-depth remediation advice for a specific vulnerability or CWE",
					"inputSchema": map[string]interface{}{
						"type": "object",
						"properties": map[string]interface{}{
							"cwe":   map[string]string{"type": "string", "description": "CWE identifier (e.g. CWE-89)"},
							"title": map[string]string{"type": "string", "description": "Vulnerability title"},
						},
					},
				},
			},
		})

	case "tools/call":
		var callParams struct {
			Name      string                 `json:"name"`
			Arguments map[string]interface{} `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &callParams); err != nil {
			replyError(req.ID, -32602, "Invalid params")
			return
		}

		token := auth.GetToken()
		loryCli := client.NewLoryClient(client.DefaultBaseURL, token)

		switch callParams.Name {
		case "lory_review_file":
			filePath, _ := callParams.Arguments["file_path"].(string)
			if filePath == "" {
				replyError(req.ID, -32602, "file_path is required")
				return
			}

			safePath, err := resolveWorkspacePath(filePath)
			if err != nil {
				replyError(req.ID, -32602, err.Error())
				return
			}

			res, err := reviewer.ReviewFile(context.Background(), safePath, types.ReviewConfig{Stream: false}, loryCli, nil)
			if err != nil {
				replyError(req.ID, -32000, err.Error())
				return
			}

			data, _ := json.MarshalIndent(res.Findings, "", "  ")
			replyResult(req.ID, map[string]interface{}{
				"content": []map[string]interface{}{
					{"type": "text", "text": fmt.Sprintf("Lory review for %s (%d lines):\n\n%s", res.FilePath, res.Lines, string(data))},
				},
			})

		case "lory_scan_target":
			rawURL, _ := callParams.Arguments["url"].(string)
			if rawURL == "" {
				replyError(req.ID, -32602, "url is required")
				return
			}

			parsedURL, err := url.ParseRequestURI(rawURL)
			if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
				replyError(req.ID, -32602, "invalid url: must be a valid http or https URL")
				return
			}

			scanRes, err := webscan.ScanTargetURLWithClient(context.Background(), loryCli, rawURL)
			if err != nil {
				replyError(req.ID, -32000, err.Error())
				return
			}

			data, _ := json.MarshalIndent(scanRes, "", "  ")
			replyResult(req.ID, map[string]interface{}{
				"content": []map[string]interface{}{
					{"type": "text", "text": string(data)},
				},
			})

		case "lory_explain_finding":
			cwe, _ := callParams.Arguments["cwe"].(string)
			title, _ := callParams.Arguments["title"].(string)

			if strings.TrimSpace(cwe) == "" && strings.TrimSpace(title) == "" {
				replyError(req.ID, -32602, "at least one of 'cwe' or 'title' is required")
				return
			}

			explanation := FormatExplanation(cwe, title)
			replyResult(req.ID, map[string]interface{}{
				"content": []map[string]interface{}{
					{"type": "text", "text": explanation},
				},
			})

		default:
			replyError(req.ID, -32601, fmt.Sprintf("Unknown tool: %s", callParams.Name))
		}

	default:
		replyError(req.ID, -32601, fmt.Sprintf("Method not found: %s", req.Method))
	}
}

func hasCWE(cweText, target string) bool {
	idx := strings.Index(cweText, target)
	if idx == -1 {
		return false
	}
	end := idx + len(target)
	if end < len(cweText) {
		nextByte := cweText[end]
		if nextByte >= '0' && nextByte <= '9' {
			return false
		}
	}
	return true
}

// ExplainFinding returns contextual remediation advice for a given CWE or vulnerability title.
func ExplainFinding(cwe, title string) string {
	cweUpper := strings.ToUpper(strings.TrimSpace(cwe))
	titleLower := strings.ToLower(strings.TrimSpace(title))

	switch {
	case hasCWE(cweUpper, "CWE-89") || strings.Contains(titleLower, "sql"):
		return "Remediation guidance: Use parameterized queries or prepared statements. Never concatenate untrusted user input directly into SQL queries. Utilize ORM frameworks with parameter binding."
	case hasCWE(cweUpper, "CWE-78") || strings.Contains(titleLower, "command"):
		return "Remediation guidance: Avoid passing unsanitized user input to system shell execution functions. Use APIs that execute binaries with discrete argument slices, or validate input against strict allowlists."
	case hasCWE(cweUpper, "CWE-798") || strings.Contains(titleLower, "hard-coded") || strings.Contains(titleLower, "secret") || strings.Contains(titleLower, "credential"):
		return "Remediation guidance: Store credentials, API keys, and sensitive tokens in environment variables or dedicated secret managers (e.g. HashiCorp Vault, AWS Secrets Manager). Never hardcode secrets in source code."
	case hasCWE(cweUpper, "CWE-79") || strings.Contains(titleLower, "xss") || strings.Contains(titleLower, "cross-site scripting"):
		return "Remediation guidance: Apply context-aware output encoding before rendering user input in HTML, JavaScript, or attribute contexts. Implement Content Security Policy (CSP) and use modern templating engines with automatic contextual escaping."
	case hasCWE(cweUpper, "CWE-918") || strings.Contains(titleLower, "ssrf"):
		return "Remediation guidance: Validate and strictly allowlist destination hostnames and IP addresses. Disallow requests to private RFC 1918 subnets, loopback addresses (127.0.0.1), and cloud metadata services (169.254.169.254)."
	case hasCWE(cweUpper, "CWE-942") || strings.Contains(titleLower, "cors"):
		return "Remediation guidance: Configure Access-Control-Allow-Origin headers with explicit, trusted origin whitelists. Do not reflect arbitrary Origin headers or use wildcard '*' when credentials are included."
	case hasCWE(cweUpper, "CWE-311") || hasCWE(cweUpper, "CWE-312") || hasCWE(cweUpper, "CWE-319") || strings.Contains(titleLower, "encrypt") || strings.Contains(titleLower, "cleartext"):
		return "Remediation guidance: Encrypt sensitive data in transit using TLS/HTTPS with modern cipher suites. Encrypt sensitive data at rest using authenticated cryptography (e.g., AES-256-GCM) with secure key management."
	case hasCWE(cweUpper, "CWE-352") || strings.Contains(titleLower, "csrf"):
		return "Remediation guidance: Implement Anti-CSRF tokens using the Synchronizer Token Pattern or Double Submit Cookies, and ensure session cookies configure SameSite=Lax or SameSite=Strict."
	case hasCWE(cweUpper, "CWE-22") || hasCWE(cweUpper, "CWE-23") || strings.Contains(titleLower, "path traversal") || strings.Contains(titleLower, "directory traversal"):
		return "Remediation guidance: Canonicalize file paths and verify that the resolved path resides strictly within the intended base directory. Reject path traversal sequences such as '../'."
	case hasCWE(cweUpper, "CWE-639") || hasCWE(cweUpper, "CWE-862") || hasCWE(cweUpper, "CWE-285") || strings.Contains(titleLower, "idor") || strings.Contains(titleLower, "authorization"):
		return "Remediation guidance: Enforce server-side object-level access control checks on every request. Validate that the authenticated session is authorized to access the requested record or resource identifier."
	case hasCWE(cweUpper, "CWE-693") || hasCWE(cweUpper, "CWE-1021") || strings.Contains(titleLower, "header") || strings.Contains(titleLower, "clickjacking"):
		return "Remediation guidance: Configure HTTP security headers including Content-Security-Policy, X-Frame-Options, Strict-Transport-Security (HSTS), and X-Content-Type-Options: nosniff."
	case hasCWE(cweUpper, "CWE-384") || hasCWE(cweUpper, "CWE-614") || strings.Contains(titleLower, "cookie") || strings.Contains(titleLower, "session"):
		return "Remediation guidance: Set Secure, HttpOnly, and SameSite attributes on sensitive cookies. Regenerate session identifiers upon user privilege changes or login."
	default:
		return "Remediation guidance: Follow least-privilege principles, validate input against strict whitelists, use parameterized queries, and avoid direct shell execution."
	}
}

// FormatExplanation formats a structured explanation string for a finding.
func FormatExplanation(cwe, title string) string {
	cwe = strings.TrimSpace(cwe)
	title = strings.TrimSpace(title)

	var heading string
	if title != "" && cwe != "" {
		heading = fmt.Sprintf("Vulnerability: %s (%s)", title, cwe)
	} else if title != "" {
		heading = fmt.Sprintf("Vulnerability: %s", title)
	} else {
		heading = fmt.Sprintf("Vulnerability: %s", cwe)
	}

	advice := ExplainFinding(cwe, title)
	return fmt.Sprintf("%s\n\n%s", heading, advice)
}
