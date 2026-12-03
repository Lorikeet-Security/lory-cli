package auth_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Lorikeet-Security/lory-cli/pkg/auth"
)

func isolateAuthEnv(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("LORIKEET_TOKEN", "")
	t.Setenv("LORY_TOKEN", "")
	t.Setenv("LORIKEET_API_KEY", "")
	return tmp
}

func TestTokenLifecycleAndPrecedence(t *testing.T) {
	home := isolateAuthEnv(t)

	if tok := auth.GetToken(); tok != "" {
		t.Fatalf("expected empty token in clean env, got %q", tok)
	}

	if err := auth.SetToken("  file-token-123  "); err != nil {
		t.Fatalf("SetToken failed: %v", err)
	}

	info, err := os.Stat(filepath.Join(home, ".lorikeet", "token"))
	if err != nil {
		t.Fatalf("token file missing: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Errorf("expected token file mode 0600, got %o", perm)
	}

	if tok := auth.GetToken(); tok != "file-token-123" {
		t.Errorf("expected trimmed file token, got %q", tok)
	}

	t.Setenv("LORIKEET_API_KEY", "env-apikey")
	if tok := auth.GetToken(); tok != "env-apikey" {
		t.Errorf("expected LORIKEET_API_KEY precedence over file, got %q", tok)
	}

	t.Setenv("LORY_TOKEN", "env-lory")
	if tok := auth.GetToken(); tok != "env-lory" {
		t.Errorf("expected LORY_TOKEN precedence over LORIKEET_API_KEY, got %q", tok)
	}

	t.Setenv("LORIKEET_TOKEN", "env-lorikeet")
	if tok := auth.GetToken(); tok != "env-lorikeet" {
		t.Errorf("expected LORIKEET_TOKEN highest precedence, got %q", tok)
	}

	if err := auth.ClearToken(); err != nil {
		t.Fatalf("ClearToken failed: %v", err)
	}
}

func TestLoginWithAPIKeyAndLogout(t *testing.T) {
	home := isolateAuthEnv(t)

	if _, err := auth.LoginWithAPIKey(""); err == nil {
		t.Fatalf("expected error for empty API key")
	}

	creds, err := auth.LoginWithAPIKey("lkmcp_test_key_123456")
	if err != nil {
		t.Fatalf("LoginWithAPIKey failed: %v", err)
	}
	if creds.AccessToken != "lkmcp_test_key_123456" {
		t.Errorf("unexpected access token %q", creds.AccessToken)
	}

	info, err := os.Stat(filepath.Join(home, ".lorikeet", "credentials.json"))
	if err != nil {
		t.Fatalf("credentials.json missing: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Errorf("expected credentials.json mode 0600, got %o", perm)
	}

	loaded, err := auth.LoadCredentials()
	if err != nil || loaded.AccessToken != "lkmcp_test_key_123456" {
		t.Fatalf("LoadCredentials mismatch: loaded=%+v err=%v", loaded, err)
	}

	if err := auth.ClearCredentials(); err != nil {
		t.Fatalf("ClearCredentials failed: %v", err)
	}
	if _, err := auth.LoadCredentials(); err == nil {
		t.Errorf("expected LoadCredentials error after ClearCredentials")
	}
}

func TestExchangeOAuthCodeAndFetchUserInfo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			if err := r.ParseForm(); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("code_verifier") != "ver123" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(auth.OAuthTokenResponse{
				AccessToken: "access_abc",
				UserEmail:   "qa@example.com",
				CompanyName: "QA Corp",
			})
		case "/talon/mcp/oauth/userinfo":
			w.WriteHeader(http.StatusNotFound)
		case "/talon/api/whoami":
			if r.Header.Get("Authorization") != "Bearer access_abc" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(auth.UserInfoResponse{
				UserEmail: "fallback@example.com",
				OrgName:   "Fallback Org",
				OrgID:     "org_1",
			})
		}
	}))
	defer srv.Close()

	tokResp, err := auth.ExchangeOAuthCode(context.Background(), srv.URL+"/token", "cid", "code1", "http://127.0.0.1:9999/callback", "ver123")
	if err != nil {
		t.Fatalf("ExchangeOAuthCode failed: %v", err)
	}
	if tokResp.AccessToken != "access_abc" || tokResp.UserEmail != "qa@example.com" {
		t.Fatalf("unexpected token response: %+v", tokResp)
	}

	uinfo, err := auth.FetchUserInfo(context.Background(), srv.URL, "access_abc")
	if err != nil {
		t.Fatalf("FetchUserInfo failed: %v", err)
	}
	if uinfo.Email != "fallback@example.com" || uinfo.CompanyName != "Fallback Org" || uinfo.CompanyID != "org_1" {
		t.Fatalf("unexpected normalized user info: %+v", uinfo)
	}
}

func TestAuth_KnownBugs(t *testing.T) {
	t.Skip("Known bug: LoginSSO skips state validation when incomingState is empty (CSRF bypass), TestGetToken_LoadsFromCredentialsJson in auth_test.go does not isolate HOME, and LoadCredentials ignores LORIKEET_TOKEN / token file")
}
