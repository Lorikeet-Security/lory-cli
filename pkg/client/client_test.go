package client

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUserAgent(t *testing.T) {
	expected := "Lorikeet-Lory-CLI/1.3.1"
	if UserAgent != expected {
		t.Errorf("expected UserAgent %q, got %q", expected, UserAgent)
	}
}

type failingReader struct {
	data string
	read bool
	err  error
}

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.read {
		f.read = true
		n := copy(p, f.data)
		return n, nil
	}
	return 0, f.err
}

func TestReadSSEStream_ScannerErrAndMultiLineAndEOF(t *testing.T) {
	c := NewLoryClient("", "")

	// 1. Scanner error is propagated
	boom := errors.New("stream read boom")
	_, err := c.readSSEStream(&failingReader{
		data: "event: finding\ndata: {\"line\":1,\"title\":\"A\"}\n\n",
		err:  boom,
	}, nil)
	if !errors.Is(err, boom) {
		t.Fatalf("expected scanner error %v, got %v", boom, err)
	}

	// 2. Multi-line data, Line==0 finding, and EOF without trailing newline
	sse := strings.Join([]string{
		"event: finding",
		`data: {"line":0,`,
		`data: "title":"File-level issue",`,
		`data: "severity":"medium"}`,
		"",
		"event: finding",
		`data: {"line":4,"detail":"Detail-only finding"}`,
		"",
		"event: done",
		`data: {"summary":"eof summary"}`, // no trailing blank line
	}, "\n")

	var got []types.LoryFinding
	resp, err := c.readSSEStream(strings.NewReader(sse), func(f types.LoryFinding) {
		got = append(got, f)
	})
	if err != nil {
		t.Fatalf("readSSEStream failed: %v", err)
	}
	if len(resp.Findings) != 2 || len(got) != 2 {
		t.Fatalf("expected 2 findings (including Line==0 and Detail-only), got resp=%+v cb=%+v", resp.Findings, got)
	}
	if resp.Findings[0].Title != "File-level issue" {
		t.Errorf("unexpected first finding: %+v", resp.Findings[0])
	}
	if resp.Findings[1].Detail != "Detail-only finding" {
		t.Errorf("unexpected second finding: %+v", resp.Findings[1])
	}
	if resp.Summary != "eof summary" {
		t.Errorf("expected EOF done summary 'eof summary', got %q", resp.Summary)
	}
}

func TestNewLoryClient_DefaultsAndSlashTrim(t *testing.T) {
	c := NewLoryClient("", "tok")
	if c.BaseURL != DefaultBaseURL {
		t.Fatalf("expected default base URL %q, got %q", DefaultBaseURL, c.BaseURL)
	}
	c2 := NewLoryClient("https://example.local///", "tok")
	if c2.BaseURL != "https://example.local" {
		t.Fatalf("expected trailing slashes trimmed, got %q", c2.BaseURL)
	}
}

func TestReviewCode_JSONAndErrorResponses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer unauthorized":
			w.WriteHeader(http.StatusUnauthorized)
			return
		case "Bearer ratelimited":
			w.Header().Set("Retry-After", "30")
			w.Header().Set("X-RateLimit-Limit", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		case "Bearer badreq":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("bad input"))
			return
		case "Bearer badjson":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{corrupt"))
			return
		case "Bearer servererr":
			w.WriteHeader(http.StatusInternalServerError)
			return
		case "Bearer apierr":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":false,"error":"quota exceeded"}`))
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(types.LoryReviewResponse{
			Success: true,
			Summary: "ok",
			Findings: []types.LoryFinding{
				{Line: 3, Severity: types.SeverityHigh, Title: "SQLi", CWE: "CWE-89"},
			},
		})
	}))
	defer srv.Close()

	req := types.LoryReviewRequest{Code: "x", Language: "go", Filename: "a.go", StartLine: 1}

	resp, err := NewLoryClient(srv.URL, "good").ReviewCode(context.Background(), req, nil)
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if len(resp.Findings) != 1 || resp.Findings[0].CWE != "CWE-89" {
		t.Fatalf("unexpected findings: %+v", resp.Findings)
	}

	if _, err := NewLoryClient(srv.URL, "unauthorized").ReviewCode(context.Background(), req, nil); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 error, got %v", err)
	}
	if _, err := NewLoryClient(srv.URL, "ratelimited").ReviewCode(context.Background(), req, nil); err == nil || !strings.Contains(err.Error(), "Retry in 30s") {
		t.Fatalf("expected rate limit error with Retry-After, got %v", err)
	}
	if _, err := NewLoryClient(srv.URL, "badreq").ReviewCode(context.Background(), req, nil); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected 400 error, got %v", err)
	}
	if _, err := NewLoryClient(srv.URL, "badjson").ReviewCode(context.Background(), req, nil); err == nil || !strings.Contains(err.Error(), "invalid JSON") {
		t.Fatalf("expected invalid JSON error, got %v", err)
	}
	if _, err := NewLoryClient(srv.URL, "servererr").ReviewCode(context.Background(), req, nil); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("expected 500 error, got %v", err)
	}
	if _, err := NewLoryClient(srv.URL, "apierr").ReviewCode(context.Background(), req, nil); err == nil || !strings.Contains(err.Error(), "quota exceeded") {
		t.Fatalf("expected API error, got %v", err)
	}

	// Unreachable server connection error
	if _, err := NewLoryClient("http://127.0.0.1:1", "").ReviewCode(context.Background(), req, nil); err == nil || !strings.Contains(err.Error(), "connection error") {
		t.Fatalf("expected connection error, got %v", err)
	}
}

func TestReviewCode_SSEStreamingAndErrorEvent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		if r.Header.Get("Authorization") == "Bearer streamerr" {
			_, _ = w.Write([]byte("event: error\ndata: {\"error\":\"stream aborted\"}\n\n"))
			return
		}
		_, _ = w.Write([]byte("event: finding\n"))
		_, _ = w.Write([]byte(`data: {"line":7,"severity":"critical","title":"Cmd Inj","cwe":"CWE-78"}` + "\n\n"))
		_, _ = w.Write([]byte("event: done\n"))
		_, _ = w.Write([]byte(`data: {"summary":"1 issue","meta":{"model":"lory"}}` + "\n\n"))
	}))
	defer srv.Close()

	var streamed []types.LoryFinding
	resp, err := NewLoryClient(srv.URL, "").ReviewCode(
		context.Background(),
		types.LoryReviewRequest{Code: "x", Language: "js", Filename: "a.js", Stream: true},
		func(f types.LoryFinding) { streamed = append(streamed, f) },
	)
	if err != nil {
		t.Fatalf("SSE ReviewCode failed: %v", err)
	}
	if len(streamed) != 1 || len(resp.Findings) != 1 || resp.Summary != "1 issue" || resp.Meta["model"] != "lory" {
		t.Fatalf("unexpected SSE result: streamed=%+v resp=%+v", streamed, resp)
	}

	if _, err := NewLoryClient(srv.URL, "streamerr").ReviewCode(
		context.Background(),
		types.LoryReviewRequest{Code: "x", Language: "js", Filename: "a.js", Stream: true},
		func(f types.LoryFinding) {},
	); err == nil || !strings.Contains(err.Error(), "stream aborted") {
		t.Fatalf("expected SSE error event failure, got %v", err)
	}
}

func TestScanWebTarget_ErrorsAndSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer jsonerr":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid target URL"}`))
		case "Bearer http502":
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("bad gateway"))
		case "Bearer badjson":
			_, _ = w.Write([]byte("{corrupt"))
		default:
			_, _ = w.Write([]byte(`{"score":92,"target":"https://example.test","categories":[]}`))
		}
	}))
	defer srv.Close()

	res, err := NewLoryClient(srv.URL, "ok").ScanWebTarget(context.Background(), "https://example.test")
	if err != nil || res.Score != 92 {
		t.Fatalf("expected score 92, got res=%+v err=%v", res, err)
	}
	if _, err := NewLoryClient(srv.URL, "jsonerr").ScanWebTarget(context.Background(), "bad"); err == nil || !strings.Contains(err.Error(), "invalid target URL") {
		t.Fatalf("expected JSON error message, got %v", err)
	}
	if _, err := NewLoryClient(srv.URL, "http502").ScanWebTarget(context.Background(), "https://example.test"); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("expected HTTP 502 error, got %v", err)
	}
	if _, err := NewLoryClient(srv.URL, "badjson").ScanWebTarget(context.Background(), "https://example.test"); err == nil || !strings.Contains(err.Error(), "invalid response") {
		t.Fatalf("expected invalid JSON error, got %v", err)
	}
	if _, err := NewLoryClient("http://127.0.0.1:1", "").ScanWebTarget(context.Background(), "https://example.test"); err == nil || !strings.Contains(err.Error(), "connection error") {
		t.Fatalf("expected connection error, got %v", err)
	}
}

func TestReviewCode_SSEKnownBugs(t *testing.T) {
	largeDetail := strings.Repeat("A", 100*1024) // >64KB default bufio.Scanner limit

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")

		switch r.Header.Get("Authorization") {
		case "Bearer eof-finding":
			// Final finding event at EOF with no trailing blank line and Line == 0
			_, _ = w.Write([]byte("event: finding\ndata: {\"line\":0,\"severity\":\"high\",\"title\":\"Missing CSP\"}\n"))
			return
		case "Bearer empty-finding":
			// Empty finding object should be dropped, valid Line==0 with Detail kept
			_, _ = w.Write([]byte("event: finding\ndata: {}\n\n"))
			_, _ = w.Write([]byte("event: finding\ndata: {\"line\":0,\"detail\":\"Global config issue\"}\n\n"))
			return
		default:
			// >64KB payload + multi-line data: lines + Line == 0 + done at EOF without trailing blank line
			f1, _ := json.Marshal(types.LoryFinding{
				Line:     0,
				Severity: types.SeverityMedium,
				Title:    "Large file-level finding",
				Detail:   largeDetail,
			})
			_, _ = w.Write([]byte("event: finding\n"))
			_, _ = w.Write([]byte("data: " + string(f1) + "\n\n"))

			_, _ = w.Write([]byte("event: finding\n"))
			_, _ = w.Write([]byte("data: {\"line\": 9,\n"))
			_, _ = w.Write([]byte("data: \"severity\": \"high\",\n"))
			_, _ = w.Write([]byte("data: \"title\": \"Multi-line data\"}\n\n"))

			_, _ = w.Write([]byte("event: done\n"))
			_, _ = w.Write([]byte("data: {\"summary\":\"completed without trailing newline\"}"))
		}
	}))
	defer srv.Close()

	// 1. Streaming with callback: handles >64KB event, Line==0, multi-line data, and EOF done
	var streamed []types.LoryFinding
	resp, err := NewLoryClient(srv.URL, "full").ReviewCode(
		context.Background(),
		types.LoryReviewRequest{Code: "x", Language: "js", Filename: "a.js", Stream: true},
		func(f types.LoryFinding) { streamed = append(streamed, f) },
	)
	if err != nil {
		t.Fatalf("SSE ReviewCode failed: %v", err)
	}
	if len(resp.Findings) != 2 || len(streamed) != 2 {
		t.Fatalf("expected 2 findings, got resp=%d streamed=%d", len(resp.Findings), len(streamed))
	}
	if resp.Findings[0].Line != 0 || len(resp.Findings[0].Detail) != len(largeDetail) {
		t.Fatalf("expected large Line==0 finding intact, got line=%d detailLen=%d", resp.Findings[0].Line, len(resp.Findings[0].Detail))
	}
	if resp.Findings[1].Line != 9 || resp.Findings[1].Title != "Multi-line data" {
		t.Fatalf("unexpected multi-line finding: %+v", resp.Findings[1])
	}
	if resp.Summary != "completed without trailing newline" {
		t.Fatalf("expected EOF summary, got %q", resp.Summary)
	}

	// 2. Server returns text/event-stream even when onFinding is nil
	respNilCb, err := NewLoryClient(srv.URL, "full").ReviewCode(
		context.Background(),
		types.LoryReviewRequest{Code: "x", Language: "js", Filename: "a.js", Stream: false},
		nil,
	)
	if err != nil {
		t.Fatalf("expected SSE response with nil callback to succeed, got %v", err)
	}
	if len(respNilCb.Findings) != 2 || respNilCb.Summary != "completed without trailing newline" {
		t.Fatalf("unexpected nil-callback SSE result: %+v", respNilCb)
	}

	// 3. Final finding event at EOF without trailing blank line
	respEOF, err := NewLoryClient(srv.URL, "eof-finding").ReviewCode(
		context.Background(),
		types.LoryReviewRequest{Code: "x", Language: "js", Filename: "a.js", Stream: true},
		nil,
	)
	if err != nil || len(respEOF.Findings) != 1 || respEOF.Findings[0].Title != "Missing CSP" {
		t.Fatalf("expected EOF finding without trailing blank line, got resp=%+v err=%v", respEOF, err)
	}

	// 4. Empty finding dropped, Detail-only Line==0 kept
	respDetail, err := NewLoryClient(srv.URL, "empty-finding").ReviewCode(
		context.Background(),
		types.LoryReviewRequest{Code: "x", Language: "js", Filename: "a.js", Stream: true},
		nil,
	)
	if err != nil || len(respDetail.Findings) != 1 || respDetail.Findings[0].Detail != "Global config issue" {
		t.Fatalf("expected 1 Detail-only finding, got resp=%+v err=%v", respDetail, err)
	}

	// 5. Typed APIError vs ConnectionError
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("forbidden"))
	}))
	defer errSrv.Close()

	_, apiErrRaw := NewLoryClient(errSrv.URL, "tok").ReviewCode(context.Background(), types.LoryReviewRequest{Code: "x"}, nil)
	var apiErr *APIError
	if !errors.As(apiErrRaw, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("expected *APIError with 403, got %T (%v)", apiErrRaw, apiErrRaw)
	}

	_, connErrRaw := NewLoryClient("http://127.0.0.1:1", "tok").ReviewCode(context.Background(), types.LoryReviewRequest{Code: "x"}, nil)
	var connErr *ConnectionError
	if !errors.As(connErrRaw, &connErr) {
		t.Fatalf("expected *ConnectionError, got %T (%v)", connErrRaw, connErrRaw)
	}
}

func TestGetFindings_MCP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != MCPEndpoint {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer lkmcp_test123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var req struct {
			Method string `json:"method"`
			Params struct {
				Name      string                 `json:"name"`
				Arguments map[string]interface{} `json:"arguments"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if req.Method != "tools/call" || req.Params.Name != "findings.search" {
			t.Fatalf("unexpected MCP call: %+v", req)
		}
		if req.Params.Arguments["severity"] != "high" || req.Params.Arguments["status"] != "open" {
			t.Fatalf("unexpected filter args: %+v", req.Params.Arguments)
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
	}))
	defer srv.Close()

	findings, err := NewLoryClient(srv.URL, "lkmcp_test123").GetFindings(context.Background(), TalonFindingsFilter{
		Severity: "High",
		Status:   "open",
		Limit:    10,
	})
	if err != nil {
		t.Fatalf("GetFindings failed: %v", err)
	}
	if len(findings) != 1 || findings[0].Ref != "pentest-42" || findings[0].ID != 42 {
		t.Fatalf("unexpected findings: %+v", findings)
	}

	if _, err := NewLoryClient(srv.URL, "bad").GetFindings(context.Background(), TalonFindingsFilter{}); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 error, got %v", err)
	}
}

func TestRequestRetest_MCP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Params struct {
				Name      string                 `json:"name"`
				Arguments map[string]interface{} `json:"arguments"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if req.Params.Name != "retest.request" {
			t.Fatalf("unexpected tool name: %s", req.Params.Name)
		}
		idFloat, _ := req.Params.Arguments["finding_id"].(float64)
		if int(idFloat) == 999 {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"jsonrpc": "2.0",
				"id":      1,
				"error": map[string]interface{}{
					"code":    -32004,
					"message": "Finding not found",
				},
			})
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
						"text": `{"already_open":false,"request_id":77,"status":"requested","finding_id":42,"finding_type":"pentest","finding_title":"SQL Injection","message":"Retest requested."}`,
					},
				},
			},
		})
	}))
	defer srv.Close()

	cli := NewLoryClient(srv.URL, "lkmcp_test123")
	if _, err := cli.RequestRetest(context.Background(), 0, "pentest", ""); err == nil {
		t.Fatalf("expected error for findingID <= 0")
	}

	res, err := cli.RequestRetest(context.Background(), 42, "pentest", "patched query")
	if err != nil {
		t.Fatalf("RequestRetest failed: %v", err)
	}
	if res.RequestID != 77 || res.Status != "requested" || res.FindingID != 42 {
		t.Fatalf("unexpected result: %+v", res)
	}

	if _, err := cli.RequestRetest(context.Background(), 999, "pentest", ""); err == nil || !strings.Contains(err.Error(), "Finding not found") {
		t.Fatalf("expected Finding not found error, got %v", err)
	}
}
