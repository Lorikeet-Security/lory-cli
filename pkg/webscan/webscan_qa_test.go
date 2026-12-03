package webscan_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Lorikeet-Security/lory-cli/pkg/client"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
	"github.com/Lorikeet-Security/lory-cli/pkg/webscan"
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
	res, err := webscan.ScanTargetURLWithClient(context.Background(), cli, "https://example.test")
	if err != nil {
		t.Fatalf("ScanTargetURLWithClient failed: %v", err)
	}
	if res.Score != 88 || res.Target != "https://example.test" || len(res.Categories) != 1 {
		t.Fatalf("unexpected WebScanResult: %+v", res)
	}

	errCli := client.NewLoryClient(srv.URL, "fail")
	if _, err := webscan.ScanTargetURLWithClient(context.Background(), errCli, "https://example.test"); err == nil {
		t.Fatalf("expected error on 401 unauthorized response")
	}
}
