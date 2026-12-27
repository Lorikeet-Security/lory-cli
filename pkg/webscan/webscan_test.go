package webscan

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

func TestScanTargetURLWithClient_SuccessAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != client.WebScanEndpoint {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") == "Bearer fail" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(types.WebScanResult{
			Score:     88,
			Target:    "https://example.test",
			ScannedAt: "2026-12-03T00:00:00Z",
			Categories: []types.WebScanCategory{
				{
					Name: "TLS",
					Checks: []types.WebScanCheck{
						{Name: "HTTPS", Status: "pass", Detail: "Valid"},
					},
				},
			},
		})
	}))
	defer srv.Close()

	cli := client.NewLoryClient(srv.URL, "good-token")
	res, err := ScanTargetURLWithClient(context.Background(), cli, "https://example.test")
	if err != nil {
		t.Fatalf("ScanTargetURLWithClient failed: %v", err)
	}
	if res.Score != 88 || res.Target != "https://example.test" || len(res.Categories) != 1 {
		t.Fatalf("unexpected WebScanResult: %+v", res)
	}

	errCli := client.NewLoryClient(srv.URL, "fail")
	if _, err := ScanTargetURLWithClient(context.Background(), errCli, "https://example.test"); err == nil {
		t.Fatalf("expected error on 401 unauthorized response")
	}
}

func TestScanTargetURLWithClient_SecurityHeadersTLSCookieCORSAndScores(t *testing.T) {
	tests := []struct {
		name           string
		target         string
		token          string
		response       types.WebScanResult
		wantScore      int
		wantCategories []string
		wantFailCheck  string
	}{
		{
			name:   "all security headers, TLS, cookies, and CORS pass",
			target: "https://secure.example.test",
			token:  "tok-secure",
			response: types.WebScanResult{
				Score:          100,
				Target:         "https://secure.example.test",
				ScannedAt:      "2026-12-27T00:00:00Z",
				ScansRemaining: 9,
				Categories: []types.WebScanCategory{
					{
						Name: "Security Headers",
						Icon: "shield",
						Checks: []types.WebScanCheck{
							{Name: "Content-Security-Policy", Status: "pass", Detail: "Strict CSP configured"},
							{Name: "Strict-Transport-Security", Status: "pass", Detail: "max-age=31536000; includeSubDomains"},
							{Name: "X-Frame-Options", Status: "pass", Detail: "DENY"},
							{Name: "X-Content-Type-Options", Status: "pass", Detail: "nosniff"},
							{Name: "Referrer-Policy", Status: "pass", Detail: "strict-origin-when-cross-origin"},
							{Name: "Permissions-Policy", Status: "pass", Detail: "Restricted"},
						},
					},
					{
						Name: "TLS",
						Icon: "lock",
						Checks: []types.WebScanCheck{
							{Name: "TLS Version", Status: "pass", Detail: "TLS 1.3"},
							{Name: "Certificate Validity", Status: "pass", Detail: "Valid for 85 days"},
						},
					},
					{
						Name: "Cookies",
						Icon: "cookie",
						Checks: []types.WebScanCheck{
							{Name: "Secure Flag", Status: "pass", Detail: "All cookies marked Secure"},
							{Name: "HttpOnly Flag", Status: "pass", Detail: "Session cookie HttpOnly"},
							{Name: "SameSite Attribute", Status: "pass", Detail: "SameSite=Lax"},
						},
					},
					{
						Name: "CORS",
						Icon: "globe",
						Checks: []types.WebScanCheck{
							{Name: "Access-Control-Allow-Origin", Status: "pass", Detail: "No wildcard origin"},
						},
					},
				},
			},
			wantScore:      100,
			wantCategories: []string{"Security Headers", "TLS", "Cookies", "CORS"},
		},
		{
			name:   "missing headers, weak cookies, and permissive CORS lower score",
			target: "https://weak.example.test",
			token:  "",
			response: types.WebScanResult{
				Score:          42,
				Target:         "https://weak.example.test",
				ScannedAt:      "2026-12-27T00:00:00Z",
				ScansRemaining: 4,
				Categories: []types.WebScanCategory{
					{
						Name: "Security Headers",
						Checks: []types.WebScanCheck{
							{Name: "Content-Security-Policy", Status: "fail", Detail: "Missing CSP header"},
							{Name: "Strict-Transport-Security", Status: "warn", Detail: "Short max-age"},
						},
					},
					{
						Name: "Cookies",
						Checks: []types.WebScanCheck{
							{Name: "Secure Flag", Status: "fail", Detail: "Cookie missing Secure flag"},
						},
					},
					{
						Name: "CORS",
						Checks: []types.WebScanCheck{
							{Name: "Access-Control-Allow-Origin", Status: "fail", Detail: "Wildcard * with credentials"},
						},
					},
				},
			},
			wantScore:      42,
			wantCategories: []string{"Security Headers", "Cookies", "CORS"},
			wantFailCheck:  "Content-Security-Policy",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					t.Errorf("expected POST method, got %s", r.Method)
				}
				if r.URL.Path != client.WebScanEndpoint {
					t.Errorf("expected path %s, got %s", client.WebScanEndpoint, r.URL.Path)
				}
				if tc.token == "" && r.Header.Get("Authorization") != "" {
					t.Errorf("expected no Authorization header when token empty, got %q", r.Header.Get("Authorization"))
				}
				if tc.token != "" && r.Header.Get("Authorization") != "Bearer "+tc.token {
					t.Errorf("expected Bearer %s, got %q", tc.token, r.Header.Get("Authorization"))
				}

				var body map[string]string
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Fatalf("failed to decode request body: %v", err)
				}
				if body["url"] != tc.target {
					t.Errorf("expected payload url %q, got %q", tc.target, body["url"])
				}

				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(tc.response)
			}))
			defer srv.Close()

			cli := client.NewLoryClient(srv.URL, tc.token)
			res, err := ScanTargetURLWithClient(context.Background(), cli, tc.target)
			if err != nil {
				t.Fatalf("ScanTargetURLWithClient failed: %v", err)
			}
			if res.Score != tc.wantScore {
				t.Errorf("expected score %d, got %d", tc.wantScore, res.Score)
			}
			if res.ScansRemaining != tc.response.ScansRemaining {
				t.Errorf("expected scans_remaining %d, got %d", tc.response.ScansRemaining, res.ScansRemaining)
			}
			if len(res.Categories) != len(tc.wantCategories) {
				t.Fatalf("expected %d categories, got %d", len(tc.wantCategories), len(res.Categories))
			}
			for i, name := range tc.wantCategories {
				if res.Categories[i].Name != name {
					t.Errorf("category[%d]: expected %q, got %q", i, name, res.Categories[i].Name)
				}
			}
			if tc.wantFailCheck != "" {
				found := false
				for _, cat := range res.Categories {
					for _, chk := range cat.Checks {
						if chk.Name == tc.wantFailCheck && chk.Status == "fail" {
							found = true
						}
					}
				}
				if !found {
					t.Errorf("expected failing check %q", tc.wantFailCheck)
				}
			}
		})
	}
}

func TestScanTargetURLWithClient_ErrorHandling(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer ratelimit":
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"daily scan limit reached","limit_reached":true}`))
		case "Bearer badgateway":
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("upstream bad gateway"))
		case "Bearer badjson":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("{invalid-json"))
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"score":75,"target":"https://example.test","categories":[]}`))
		}
	}))
	defer srv.Close()

	if _, err := ScanTargetURLWithClient(context.Background(), client.NewLoryClient(srv.URL, "ratelimit"), "https://example.test"); err == nil || !strings.Contains(err.Error(), "daily scan limit reached") {
		t.Fatalf("expected rate limit error, got %v", err)
	}
	if _, err := ScanTargetURLWithClient(context.Background(), client.NewLoryClient(srv.URL, "badgateway"), "https://example.test"); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("expected HTTP 502 error, got %v", err)
	}
	if _, err := ScanTargetURLWithClient(context.Background(), client.NewLoryClient(srv.URL, "badjson"), "https://example.test"); err == nil || !strings.Contains(err.Error(), "invalid response") {
		t.Fatalf("expected invalid JSON error, got %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ScanTargetURLWithClient(ctx, client.NewLoryClient(srv.URL, "ok"), "https://example.test"); err == nil || !strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("expected context canceled error, got %v", err)
	}

	// Closed server triggers connection error without hitting any external host.
	closedSrv := httptest.NewServer(http.NewServeMux())
	closedURL := closedSrv.URL
	closedSrv.Close()
	if _, err := ScanTargetURLWithClient(context.Background(), client.NewLoryClient(closedURL, ""), "https://example.test"); err == nil || !strings.Contains(err.Error(), "connection error") {
		t.Fatalf("expected connection error, got %v", err)
	}
}

func TestScanTargetURL_AndNilClientUsesDefaultFactory(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != client.WebScanEndpoint {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(types.WebScanResult{
			Score:  91,
			Target: "https://default.example.test",
			Categories: []types.WebScanCategory{
				{
					Name: "TLS",
					Checks: []types.WebScanCheck{
						{Name: "HTTPS", Status: "pass", Detail: "TLS 1.3"},
					},
				},
			},
		})
	}))
	defer srv.Close()

	origFactory := newDefaultClient
	newDefaultClient = func() *client.LoryClient {
		return client.NewLoryClient(srv.URL, "")
	}
	t.Cleanup(func() {
		newDefaultClient = origFactory
	})

	res, err := ScanTargetURL("https://default.example.test")
	if err != nil {
		t.Fatalf("ScanTargetURL failed: %v", err)
	}
	if res.Score != 91 || res.Target != "https://default.example.test" {
		t.Fatalf("unexpected ScanTargetURL result: %+v", res)
	}

	nilCliRes, err := ScanTargetURLWithClient(context.Background(), nil, "https://default.example.test")
	if err != nil {
		t.Fatalf("ScanTargetURLWithClient(nil) failed: %v", err)
	}
	if nilCliRes.Score != 91 {
		t.Fatalf("expected score 91 with nil client fallback, got %d", nilCliRes.Score)
	}
}
