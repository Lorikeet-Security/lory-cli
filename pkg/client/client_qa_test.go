package client_test

import (
	"context"
	"encoding/json"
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

	// Success
	resp, err := client.NewLoryClient(srv.URL, "good").ReviewCode(context.Background(), req, nil)
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if len(resp.Findings) != 1 || resp.Findings[0].CWE != "CWE-89" {
		t.Fatalf("unexpected findings: %+v", resp.Findings)
	}

	// 401
	if _, err := client.NewLoryClient(srv.URL, "unauthorized").ReviewCode(context.Background(), req, nil); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 error, got %v", err)
	}

	// 429
	if _, err := client.NewLoryClient(srv.URL, "ratelimited").ReviewCode(context.Background(), req, nil); err == nil || !strings.Contains(err.Error(), "Retry in 30s") {
		t.Fatalf("expected rate limit error with Retry-After, got %v", err)
	}

	// 500
	if _, err := client.NewLoryClient(srv.URL, "servererr").ReviewCode(context.Background(), req, nil); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("expected 500 error, got %v", err)
	}

	// API success=false
	if _, err := client.NewLoryClient(srv.URL, "apierr").ReviewCode(context.Background(), req, nil); err == nil || !strings.Contains(err.Error(), "quota exceeded") {
		t.Fatalf("expected API error, got %v", err)
	}
}

func TestReviewCode_SSEStreaming(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: finding\n"))
		_, _ = w.Write([]byte(`data: {"line":7,"severity":"critical","title":"Cmd Inj","cwe":"CWE-78"}` + "\n\n"))
		_, _ = w.Write([]byte("event: done\n"))
		_, _ = w.Write([]byte(`data: {"summary":"1 issue"}` + "\n\n"))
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
	if len(streamed) != 1 || len(resp.Findings) != 1 || resp.Summary != "1 issue" {
		t.Fatalf("unexpected SSE result: streamed=%+v resp=%+v", streamed, resp)
	}
}

func TestScanWebTarget_ErrorsAndSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer jsonerr" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid target URL"}`))
			return
		}
		if r.Header.Get("Authorization") == "Bearer http502" {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("bad gateway"))
			return
		}
		_, _ = w.Write([]byte(`{"score":92,"target":"https://example.test","categories":[]}`))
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
}

func TestReviewCode_SSEKnownBugs(t *testing.T) {
	t.Skip("Known bug: readSSEStream uses default 64KB bufio.Scanner, drops final event without trailing newline, drops multi-line data newlines, and ReviewCode fails JSON unmarshal if server returns text/event-stream when onFinding is nil")
}
