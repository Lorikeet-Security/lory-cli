package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

// APIError represents an HTTP or application-level error returned by the Lory API.
type APIError struct {
	StatusCode int
	Message    string
	Err        error
}

func (e *APIError) Error() string {
	return e.Message
}

func (e *APIError) Unwrap() error {
	return e.Err
}

// ConnectionError represents a network or transport failure reaching the Lory API.
type ConnectionError struct {
	Err error
}

func (e *ConnectionError) Error() string {
	return fmt.Sprintf("connection error: %v", e.Err)
}

func (e *ConnectionError) Unwrap() error {
	return e.Err
}

const (
	DefaultBaseURL   = "https://lorikeetsecurity.com"
	ReviewEndpoint   = "/ptaas/ajax/lory-code-review.php"
	WebScanEndpoint  = "/ptaas/tools/scan-api.php"
	MCPEndpoint      = "/talon/mcp"
	UserAgent        = "Lorikeet-Lory-CLI/1.3.1"
)

// TalonFinding represents a finding returned by Talon's MCP findings.search tool.
type TalonFinding struct {
	Ref           string `json:"ref"`
	Store         string `json:"store"`
	ID            int    `json:"id"`
	Title         string `json:"title"`
	Severity      string `json:"severity"`
	Status        string `json:"status"`
	AffectedAsset string `json:"affected_asset"`
	Category      string `json:"category"`
	DiscoveredAt  string `json:"discovered_at"`
	PortalRef     string `json:"portal_ref"`
}

// TalonFindingsFilter filters findings queried from Talon's MCP findings.search tool.
type TalonFindingsFilter struct {
	Severity string
	Status   string
	Store    string
	Query    string
	Limit    int
}

// TalonRetestRequestResult represents the response from Talon's MCP retest.request tool.
type TalonRetestRequestResult struct {
	AlreadyOpen  bool   `json:"already_open"`
	RequestID    int    `json:"request_id"`
	Status       string `json:"status"`
	RequestedAt  string `json:"requested_at,omitempty"`
	FindingID    int    `json:"finding_id"`
	FindingType  string `json:"finding_type,omitempty"`
	FindingTitle string `json:"finding_title,omitempty"`
	Message      string `json:"message"`
}

type FindingCallback func(finding types.LoryFinding)

type LoryClient struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
}

func NewLoryClient(baseURL, token string) *LoryClient {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	baseURL = strings.TrimRight(baseURL, "/")

	return &LoryClient{
		BaseURL: baseURL,
		Token:   token,
		HTTPClient: &http.Client{
			Timeout: 60 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: false},
			},
		},
	}
}

// ReviewCode sends source code to the Lory code review endpoint
func (c *LoryClient) ReviewCode(ctx context.Context, req types.LoryReviewRequest, onFinding FindingCallback) (*types.LoryReviewResponse, error) {
	url := c.BaseURL + ReviewEndpoint

	reqBody, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to encode request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	httpReq.Header.Set("Content-Type", "application/json")
	if req.Stream && onFinding != nil {
		httpReq.Header.Set("Accept", "text/event-stream")
	} else {
		httpReq.Header.Set("Accept", "application/json")
	}
	httpReq.Header.Set("User-Agent", UserAgent)

	if c.Token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.Token)
	}

	resp, err := c.HTTPClient.Do(httpReq)
	if err != nil {
		return nil, &ConnectionError{Err: err}
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized {
		return nil, &APIError{
			StatusCode: resp.StatusCode,
			Message:    "token rejected by Lory (HTTP 401). Run 'lory token set' to update it",
		}
	}

	if resp.StatusCode == http.StatusTooManyRequests {
		retryAfter := resp.Header.Get("Retry-After")
		rateLimit := resp.Header.Get("X-RateLimit-Limit")
		msg := "Lory is rate limiting requests"
		if rateLimit != "" {
			msg += fmt.Sprintf(" (%s/min)", rateLimit)
		}
		if retryAfter != "" {
			msg += fmt.Sprintf(". Retry in %ss", retryAfter)
		}
		if c.Token == "" {
			msg += ". Set a Lory access token ('lory token set <token>') to increase limits."
		}
		return nil, &APIError{
			StatusCode: resp.StatusCode,
			Message:    msg,
		}
	}

	if resp.StatusCode >= 500 {
		return nil, &APIError{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("Lory server error (HTTP %d)", resp.StatusCode),
		}
	}

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, &APIError{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("Lory returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body))),
		}
	}

	contentType := resp.Header.Get("Content-Type")

	// If streaming SSE response (handle even when onFinding is nil)
	if strings.Contains(strings.ToLower(contentType), "text/event-stream") {
		return c.readSSEStream(resp.Body, onFinding)
	}

	// Plain JSON response
	var reviewResp types.LoryReviewResponse
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	if err := json.Unmarshal(bodyBytes, &reviewResp); err != nil {
		return nil, &APIError{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("invalid JSON response from Lory: %v", err),
			Err:        err,
		}
	}

	if !reviewResp.Success && reviewResp.Error != "" {
		return nil, &APIError{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("Lory reported: %s", reviewResp.Error),
		}
	}

	return &reviewResp, nil
}

// ScanWebTarget sends a URL to the Lorikeet PTaaS web security scanner endpoint on the platform
func (c *LoryClient) ScanWebTarget(ctx context.Context, targetURL string) (*types.WebScanResult, error) {
	url := c.BaseURL + WebScanEndpoint

	payload := map[string]string{"url": targetURL}
	reqBody, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to encode scan request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("failed to create scan request: %w", err)
	}

	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("User-Agent", UserAgent)
	if c.Token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.Token)
	}

	resp, err := c.HTTPClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("connection error: %w", err)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	var errCheck struct {
		Error        string `json:"error"`
		LimitReached bool   `json:"limit_reached"`
	}
	if err := json.Unmarshal(bodyBytes, &errCheck); err == nil && errCheck.Error != "" {
		return nil, fmt.Errorf("%s", errCheck.Error)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("platform returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(bodyBytes)))
	}

	var scanResult types.WebScanResult
	if err := json.Unmarshal(bodyBytes, &scanResult); err != nil {
		return nil, fmt.Errorf("invalid response from scan endpoint: %w", err)
	}

	return &scanResult, nil
}

func (c *LoryClient) readSSEStream(reader io.Reader, onFinding FindingCallback) (*types.LoryReviewResponse, error) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, 64*1024), 10<<20)

	result := &types.LoryReviewResponse{
		Success:  true,
		Findings: make([]types.LoryFinding, 0),
	}

	var currentEvent string
	var dataLines []string

	flushEvent := func() error {
		if currentEvent != "" && len(dataLines) > 0 {
			dataStr := strings.TrimSpace(strings.Join(dataLines, "\n"))
			switch currentEvent {
			case "finding":
				var f types.LoryFinding
				if err := json.Unmarshal([]byte(dataStr), &f); err == nil && (f.Title != "" || f.Detail != "" || f.Line > 0) {
					result.Findings = append(result.Findings, f)
					if onFinding != nil {
						onFinding(f)
					}
				}
			case "done":
				var doneData struct {
					Summary string                 `json:"summary"`
					Meta    map[string]interface{} `json:"meta"`
				}
				if err := json.Unmarshal([]byte(dataStr), &doneData); err == nil {
					result.Summary = doneData.Summary
					result.Meta = doneData.Meta
				}
			case "error":
				var errData struct {
					Error string `json:"error"`
				}
				if err := json.Unmarshal([]byte(dataStr), &errData); err == nil && errData.Error != "" {
					return &APIError{
						StatusCode: http.StatusOK,
						Message:    fmt.Sprintf("Lory stream error: %s", errData.Error),
					}
				}
			}
		}
		currentEvent = ""
		dataLines = nil
		return nil
	}

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if err := flushEvent(); err != nil {
				return result, err
			}
			continue
		}

		if strings.HasPrefix(line, "event:") {
			currentEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		} else if strings.HasPrefix(line, "data:") {
			chunk := strings.TrimPrefix(line, "data:")
			chunk = strings.TrimPrefix(chunk, " ")
			dataLines = append(dataLines, chunk)
		}
	}

	if err := scanner.Err(); err != nil {
		return result, err
	}
	if err := flushEvent(); err != nil {
		return result, err
	}

	return result, nil
}

type mcpRPCRequest struct {
	JSONRPC string      `json:"jsonrpc"`
	ID      int         `json:"id"`
	Method  string      `json:"method"`
	Params  interface{} `json:"params,omitempty"`
}

type mcpRPCResponse struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Result  *struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	} `json:"result,omitempty"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

func (c *LoryClient) callMCPTool(ctx context.Context, toolName string, args map[string]interface{}) (string, error) {
	url := c.BaseURL + MCPEndpoint
	if args == nil {
		args = map[string]interface{}{}
	}

	rpcReq := mcpRPCRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "tools/call",
		Params: map[string]interface{}{
			"name":      toolName,
			"arguments": args,
		},
	}

	reqBody, err := json.Marshal(rpcReq)
	if err != nil {
		return "", fmt.Errorf("failed to encode MCP request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(reqBody))
	if err != nil {
		return "", fmt.Errorf("failed to create MCP request: %w", err)
	}

	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("User-Agent", UserAgent)
	if c.Token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.Token)
	}

	resp, err := c.HTTPClient.Do(httpReq)
	if err != nil {
		return "", &ConnectionError{Err: err}
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read MCP response: %w", err)
	}

	if resp.StatusCode == http.StatusUnauthorized {
		return "", &APIError{
			StatusCode: resp.StatusCode,
			Message:    "token rejected by Talon MCP (HTTP 401). Run 'lory login' or 'lory token set' to update it",
		}
	}
	if resp.StatusCode >= 500 {
		return "", &APIError{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("Talon MCP server error (HTTP %d)", resp.StatusCode),
		}
	}

	var rpcResp mcpRPCResponse
	if err := json.Unmarshal(bodyBytes, &rpcResp); err != nil {
		if resp.StatusCode != http.StatusOK {
			return "", &APIError{
				StatusCode: resp.StatusCode,
				Message:    fmt.Sprintf("Talon MCP returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(bodyBytes))),
			}
		}
		return "", &APIError{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("invalid JSON response from Talon MCP: %v", err),
			Err:        err,
		}
	}

	if rpcResp.Error != nil {
		return "", &APIError{
			StatusCode: resp.StatusCode,
			Message:    rpcResp.Error.Message,
		}
	}

	if resp.StatusCode != http.StatusOK {
		return "", &APIError{
			StatusCode: resp.StatusCode,
			Message:    fmt.Sprintf("Talon MCP returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(bodyBytes))),
		}
	}

	if rpcResp.Result == nil {
		return "", &APIError{
			StatusCode: resp.StatusCode,
			Message:    "Talon MCP returned an empty result",
		}
	}

	var text string
	for _, item := range rpcResp.Result.Content {
		if item.Type == "text" && item.Text != "" {
			text = item.Text
			break
		}
	}

	if rpcResp.Result.IsError {
		if text == "" {
			text = "Talon MCP tool execution failed"
		}
		return "", &APIError{
			StatusCode: resp.StatusCode,
			Message:    text,
		}
	}

	return text, nil
}

// GetFindings queries Talon's MCP findings.search tool for workspace findings across all stores.
func (c *LoryClient) GetFindings(ctx context.Context, filter TalonFindingsFilter) ([]TalonFinding, error) {
	args := map[string]interface{}{}
	if filter.Severity != "" {
		args["severity"] = strings.ToLower(strings.TrimSpace(filter.Severity))
	}
	if filter.Status != "" {
		args["status"] = strings.ToLower(strings.TrimSpace(filter.Status))
	}
	if filter.Store != "" {
		args["store"] = strings.ToLower(strings.TrimSpace(filter.Store))
	}
	if filter.Query != "" {
		args["q"] = strings.TrimSpace(filter.Query)
	}
	if filter.Limit > 0 {
		args["limit"] = filter.Limit
	}

	text, err := c.callMCPTool(ctx, "findings.search", args)
	if err != nil {
		return nil, err
	}

	var findings []TalonFinding
	if err := json.Unmarshal([]byte(text), &findings); err != nil {
		return nil, &APIError{
			StatusCode: http.StatusOK,
			Message:    fmt.Sprintf("invalid findings payload from Talon MCP: %v", err),
			Err:        err,
		}
	}
	return findings, nil
}

// RequestRetest submits a retest/review escalation request for a Talon finding via MCP retest.request.
func (c *LoryClient) RequestRetest(ctx context.Context, findingID int, findingType string, note string) (*TalonRetestRequestResult, error) {
	if findingID <= 0 {
		return nil, fmt.Errorf("finding_id must be a positive integer")
	}

	args := map[string]interface{}{
		"finding_id": findingID,
	}
	if findingType != "" {
		args["finding_type"] = strings.ToLower(strings.TrimSpace(findingType))
	}
	if note != "" {
		args["note"] = strings.TrimSpace(note)
	}

	text, err := c.callMCPTool(ctx, "retest.request", args)
	if err != nil {
		return nil, err
	}

	var res TalonRetestRequestResult
	if err := json.Unmarshal([]byte(text), &res); err != nil {
		return nil, &APIError{
			StatusCode: http.StatusOK,
			Message:    fmt.Sprintf("invalid retest response from Talon MCP: %v", err),
			Err:        err,
		}
	}
	return &res, nil
}
