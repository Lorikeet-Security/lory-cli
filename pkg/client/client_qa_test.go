package client_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Lorikeet-Security/lory-cli/pkg/client"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

func TestNewLoryClient_DefaultsAndSlashTrim(t *testing.T) {
	c := client.NewLoryClient("", "tok")
	if c.BaseURL != client.DefaultBaseURL {
		t.Fatalf("expected default base URL %q, got %q", client.DefaultBaseURL, c.BaseURL)
	}
	c2 := client.NewLoryClient("https://example.local///", "tok")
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

	resp, err := client.NewLoryClient(srv.URL, "good").ReviewCode(context.Background(), req, nil)
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if len(resp.Findings) != 1 || resp.Findings[0].CWE != "CWE-89" {
		t.Fatalf("unexpected findings: %+v", resp.Findings)
	}

	if _, err := client.NewLoryClient(srv.URL, "unauthorized").ReviewCode(context.Background(), req, nil); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 error, got %v", err)
	}
	if _, err := client.NewLoryClient(srv.URL, "ratelimited").ReviewCode(context.Background(), req, nil); err == nil || !strings.Contains(err.Error(), "Retry in 30s") {
		t.Fatalf("expected rate limit error with Retry-After, got %v", err)
	}
	if _, err := client.NewLoryClient(srv.URL, "badreq").ReviewCode(context.Background(), req, nil); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected 400 error, got %v", err)
	}
	if _, err := client.NewLoryClient(srv.URL, "badjson").ReviewCode(context.Background(), req, nil); err == nil || !strings.Contains(err.Error(), "invalid JSON") {
		t.Fatalf("expected invalid JSON error, got %v", err)
	}
	if _, err := client.NewLoryClient(srv.URL, "servererr").ReviewCode(context.Background(), req, nil); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("expected 500 error, got %v", err)
	}
	if _, err := client.NewLoryClient(srv.URL, "apierr").ReviewCode(context.Background(), req, nil); err == nil || !strings.Contains(err.Error(), "quota exceeded") {
		t.Fatalf("expected API error, got %v", err)
	}

	// Unreachable server connection error
	if _, err := client.NewLoryClient("http://127.0.0.1:1", "").ReviewCode(context.Background(), req, nil); err == nil || !strings.Contains(err.Error(), "connection error") {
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
	resp, err := client.NewLoryClient(srv.URL, "").ReviewCode(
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

	if _, err := client.NewLoryClient(srv.URL, "streamerr").ReviewCode(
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

	res, err := client.NewLoryClient(srv.URL, "ok").ScanWebTarget(context.Background(), "https://example.test")
	if err != nil || res.Score != 92 {
		t.Fatalf("expected score 92, got res=%+v err=%v", res, err)
	}
	if _, err := client.NewLoryClient(srv.URL, "jsonerr").ScanWebTarget(context.Background(), "bad"); err == nil || !strings.Contains(err.Error(), "invalid target URL") {
		t.Fatalf("expected JSON error message, got %v", err)
	}
	if _, err := client.NewLoryClient(srv.URL, "http502").ScanWebTarget(context.Background(), "https://example.test"); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("expected HTTP 502 error, got %v", err)
	}
	if _, err := client.NewLoryClient(srv.URL, "badjson").ScanWebTarget(context.Background(), "https://example.test"); err == nil || !strings.Contains(err.Error(), "invalid response") {
		t.Fatalf("expected invalid JSON error, got %v", err)
	}
	if _, err := client.NewLoryClient("http://127.0.0.1:1", "").ScanWebTarget(context.Background(), "https://example.test"); err == nil || !strings.Contains(err.Error(), "connection error") {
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
	resp, err := client.NewLoryClient(srv.URL, "full").ReviewCode(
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
	respNilCb, err := client.NewLoryClient(srv.URL, "full").ReviewCode(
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
	respEOF, err := client.NewLoryClient(srv.URL, "eof-finding").ReviewCode(
		context.Background(),
		types.LoryReviewRequest{Code: "x", Language: "js", Filename: "a.js", Stream: true},
		nil,
	)
	if err != nil || len(respEOF.Findings) != 1 || respEOF.Findings[0].Title != "Missing CSP" {
		t.Fatalf("expected EOF finding without trailing blank line, got resp=%+v err=%v", respEOF, err)
	}

	// 4. Empty finding dropped, Detail-only Line==0 kept
	respDetail, err := client.NewLoryClient(srv.URL, "empty-finding").ReviewCode(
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

	_, apiErrRaw := client.NewLoryClient(errSrv.URL, "tok").ReviewCode(context.Background(), types.LoryReviewRequest{Code: "x"}, nil)
	var apiErr *client.APIError
	if !errors.As(apiErrRaw, &apiErr) || apiErr.StatusCode != http.StatusForbidden {
		t.Fatalf("expected *client.APIError with 403, got %T (%v)", apiErrRaw, apiErrRaw)
	}

	_, connErrRaw := client.NewLoryClient("http://127.0.0.1:1", "tok").ReviewCode(context.Background(), types.LoryReviewRequest{Code: "x"}, nil)
	var connErr *client.ConnectionError
	if !errors.As(connErrRaw, &connErr) {
		t.Fatalf("expected *client.ConnectionError, got %T (%v)", connErrRaw, connErrRaw)
	}
}
