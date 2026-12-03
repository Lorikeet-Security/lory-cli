package retest_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Lorikeet-Security/lory-cli/pkg/retest"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

func TestRetest_RegisterFindingsAndEdgeCases(t *testing.T) {
	retest.RegisterFindings([]types.VulnerabilityFinding{
		{
			ID:     "no-prefix-404",
			Route:  "no-leading-slash",
			Method: "",
		},
		{
			ID:     "LOR-401-UNAUTH",
			Route:  "/protected",
			Method: "DELETE",
		},
	})

	// Lookup without LOR- prefix
	f, err := retest.LookupFinding("no-prefix-404")
	if err != nil || f.Route != "no-leading-slash" {
		t.Fatalf("LookupFinding failed: f=%+v err=%v", f, err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/no-leading-slash":
			w.WriteHeader(http.StatusNotFound)
		case "/protected":
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()

	res404, err := retest.ExecuteRetest("no-prefix-404", srv.URL)
	if err != nil || !res404.Resolved || !strings.Contains(res404.Observation, "404") {
		t.Fatalf("expected 404 to resolve finding, got res=%+v err=%v", res404, err)
	}

	res401, err := retest.ExecuteRetest("401-UNAUTH", srv.URL)
	if err != nil || !res401.Resolved || !strings.Contains(res401.Observation, "401") {
		t.Fatalf("expected 401 to resolve finding, got res=%+v err=%v", res401, err)
	}

	// Invalid URL triggers http.NewRequest error
	if _, err := retest.ExecuteRetest("no-prefix-404", "http://[::1]:badport"); err == nil {
		t.Errorf("expected invalid URL error")
	}
}
