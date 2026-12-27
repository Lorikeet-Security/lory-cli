package auth_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"github.com/Lorikeet-Security/lory-cli/pkg/auth"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDecodeSSOToken(t *testing.T) {
	// Sample base64 token payload from Talon / loryaipentester SSO
	sampleToken := "eyJ1c2VyX2lkIjoiODlkZTc1NGExOWZhMjAxYzhjM2Q1M2YwNTgzMjhhN2Y4ZDNlZjU4ZDRmMjViMTQzYTRmMjg1ZWUzNjM2NmIxMjE3ZjU1Y2RjODRjZmZiMmU5NWE5YWYxZmEzNTJmZDhhM2RkIiwiZW1haWwiOiJyd2lsa2VAbG9yaWtlZXRzZWN1cml0eS5jb20iLCJjb21wYW55X2lkIjoiMjgxODAxNzQiLCJwcm92aWRlciI6Im1pY3Jvc29mdCJ9"

	payload, err := auth.DecodeSSOToken(sampleToken)
	if err != nil {
		t.Fatalf("failed to decode SSO token: %v", err)
	}

	if payload.Email != "rwilke@lorikeetsecurity.com" {
		t.Errorf("expected email rwilke@lorikeetsecurity.com, got %s", payload.Email)
	}

	if payload.CompanyID != "28180174" {
		t.Errorf("expected company_id 28180174, got %s", payload.CompanyID)
	}

	if payload.Provider != "microsoft" {
		t.Errorf("expected provider microsoft, got %s", payload.Provider)
	}
}

func TestGeneratePKCE(t *testing.T) {
	verifier, challenge := auth.GeneratePKCE()
	if len(verifier) < 43 {
		t.Errorf("expected verifier length >= 43, got %d", len(verifier))
	}
	if len(challenge) == 0 {
		t.Errorf("expected non-empty challenge")
	}
}

func TestOAuthTokenResponseParsing(t *testing.T) {
	jsonBlob := []byte(`{
		"access_token": "talon_token_12345",
		"token_type": "Bearer",
		"expires_in": 3600,
		"refresh_token": "talon_refresh_67890",
		"scope": "findings:read kb:read",
		"user_email": "alice@acme.corp",
		"company_name": "Acme Corp",
		"company_id": "org_acme_prod"
	}`)

	var resp auth.OAuthTokenResponse
	if err := json.Unmarshal(jsonBlob, &resp); err != nil {
		t.Fatalf("failed to unmarshal OAuthTokenResponse: %v", err)
	}

	if resp.AccessToken != "talon_token_12345" {
		t.Errorf("expected token talon_token_12345, got %s", resp.AccessToken)
	}
	if resp.UserEmail != "alice@acme.corp" {
		t.Errorf("expected user_email alice@acme.corp, got %s", resp.UserEmail)
	}
	if resp.CompanyName != "Acme Corp" {
		t.Errorf("expected company_name Acme Corp, got %s", resp.CompanyName)
	}
	if resp.CompanyID != "org_acme_prod" {
		t.Errorf("expected company_id org_acme_prod, got %s", resp.CompanyID)
	}
}

func TestOAuthTokenResponseParsing_AltFields(t *testing.T) {
	jsonBlob := []byte(`{
		"access_token": "talon_token_99999",
		"token_type": "Bearer",
		"expires_in": 3600,
		"email": "bob@defense.gov",
		"org_name": "Defense Systems",
		"org_id": "org_defense_1"
	}`)

	var resp auth.OAuthTokenResponse
	if err := json.Unmarshal(jsonBlob, &resp); err != nil {
		t.Fatalf("failed to unmarshal OAuthTokenResponse: %v", err)
	}

	if resp.Email != "bob@defense.gov" {
		t.Errorf("expected email bob@defense.gov, got %s", resp.Email)
	}
	if resp.OrgName != "Defense Systems" {
		t.Errorf("expected org_name Defense Systems, got %s", resp.OrgName)
	}
	if resp.OrgID != "org_defense_1" {
		t.Errorf("expected org_id org_defense_1, got %s", resp.OrgID)
	}
}

func TestGetToken_LoadsFromCredentialsJson(t *testing.T) {
	// Isolate HOME, XDG_CONFIG_HOME, and token env vars so real ~/.lorikeet is never touched
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("LORIKEET_TOKEN", "")
	t.Setenv("LORY_TOKEN", "")
	t.Setenv("LORIKEET_API_KEY", "")

	// Save test credentials to credentials.json
	creds := &types.AuthCredentials{
		AccessToken: "test-oauth-token-xyz-987",
		UserEmail:   "dev@example.com",
		OrgName:     "Test Org",
		OrgID:       "org_test_123",
		AuthMethod:  "talon-oauth",
	}
	if err := auth.SaveCredentials(creds); err != nil {
		t.Fatalf("SaveCredentials failed: %v", err)
	}

	loaded, err := auth.LoadCredentials()
	if err != nil {
		t.Fatalf("LoadCredentials failed: %v", err)
	}
	if loaded.UserEmail != "dev@example.com" {
		t.Errorf("expected user email dev@example.com, got %s", loaded.UserEmail)
	}
	if loaded.OrgName != "Test Org" {
		t.Errorf("expected org name Test Org, got %s", loaded.OrgName)
	}
	if loaded.AuthMethod != "talon-oauth" {
		t.Errorf("expected auth method talon-oauth, got %s", loaded.AuthMethod)
	}

	tok := auth.GetToken()
	if tok != "test-oauth-token-xyz-987" {
		t.Errorf("expected 'test-oauth-token-xyz-987' from credentials.json, got '%s'", tok)
	}

	_ = auth.ClearCredentials()
}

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

func installFakeXdgOpen(t *testing.T, queryMode string) {
	t.Helper()
	binDir := t.TempDir()
	script := `#!/bin/sh
python3 - "$1" "` + queryMode + `" <<'PY'
import sys, urllib.parse, urllib.request
auth_url = sys.argv[1]
mode = sys.argv[2]
qs = urllib.parse.parse_qs(urllib.parse.urlparse(auth_url).query)
redir = qs["redirect_uri"][0]
state = qs["state"][0]
if mode == "code":
    target = f"{redir}?code=authcode123&state={state}"
elif mode == "sso":
    sso = "eyJ1c2VyX2lkIjoiMSIsImVtYWlsIjoic3NvQGV4YW1wbGUuY29tIiwiY29tcGFueV9pZCI6ImNvbXBfMSIsInByb3ZpZGVyIjoiZ29vZ2xlIn0"
    target = f"{redir}?sso_token={sso}&state={state}"
elif mode == "denied":
    target = f"{redir}?error=access_denied&error_description=nope&state={state}"
elif mode == "badstate":
    target = f"{redir}?code=authcode123&state=wrong_state"
elif mode == "missing":
    target = f"{redir}?state={state}"
elif mode == "jwttoken":
    import base64, json
    p = base64.urlsafe_b64encode(json.dumps({"user_email":"tok@example.com","company_name":"TokOrg","company_id":"cid_tok"}).encode()).decode().rstrip("=")
    jwt = f"eyJhbGciOiJub25lIn0.{p}.sig"
    target = f"{redir}?token={jwt}&state={state}"
elif mode == "emptystate":
    target = f"{redir}?code=authcode123"
elif mode == "concurrentbad":
    import threading
    urls = [
        f"{redir}?code=authcode123&state=wrong1",
        f"{redir}?code=authcode123",
        f"{redir}?error=access_denied&state={state}",
    ]
    def hit(u):
        try:
            urllib.request.urlopen(u, timeout=5).read()
        except Exception:
            pass
    threads = [threading.Thread(target=hit, args=(u,)) for u in urls]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    sys.exit(0)
else:
    target = redir
try:
    urllib.request.urlopen(target, timeout=5).read()
except Exception:
    pass
PY
`
	xdgPath := filepath.Join(binDir, "xdg-open")
	if err := os.WriteFile(xdgPath, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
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
	// Calling ClearToken again when missing should succeed
	if err := auth.ClearToken(); err != nil {
		t.Fatalf("ClearToken idempotent failed: %v", err)
	}
}

func TestLoginWithAPIKey_EnvAndXDGAndHelpers(t *testing.T) {
	home := isolateAuthEnv(t)

	if _, err := auth.LoginWithAPIKey(""); err == nil {
		t.Fatalf("expected error for empty API key")
	}

	// Base64 SSO payload as API key
	ssoKey := "eyJ1c2VyX2lkIjoiMSIsImVtYWlsIjoiYWRtaW5AYWNtZS5jb20iLCJjb21wYW55X2lkIjoiOTk5IiwicHJvdmlkZXIiOiJnaXRodWIifQ"
	creds, err := auth.LoginWithAPIKey(ssoKey)
	if err != nil {
		t.Fatalf("LoginWithAPIKey failed: %v", err)
	}
	if creds.UserEmail != "admin@acme.com" || creds.OrgID != "999" {
		t.Errorf("expected decoded SSO email/org, got %+v", creds)
	}

	// LoadCredentials via LORIKEET_API_KEY env var
	t.Setenv("LORIKEET_API_KEY", "ci_api_key")
	envCreds, err := auth.LoadCredentials()
	if err != nil || envCreds.AccessToken != "ci_api_key" || envCreds.AuthMethod != "api_key" {
		t.Fatalf("unexpected env LoadCredentials: %+v err=%v", envCreds, err)
	}
	t.Setenv("LORIKEET_API_KEY", "")

	// Corrupt credentials.json error
	credPath := filepath.Join(home, ".lorikeet", "credentials.json")
	_ = os.WriteFile(credPath, []byte("{corrupt"), 0600)
	if _, err := auth.LoadCredentials(); err == nil {
		t.Errorf("expected error for corrupt credentials.json")
	}

	// ClearCredentials
	if err := auth.ClearCredentials(); err != nil {
		t.Fatalf("ClearCredentials failed: %v", err)
	}

	// XDG_CONFIG_HOME fallback when HOME is a regular file (MkdirAll fails)
	blockerFile := filepath.Join(home, "not_a_dir")
	_ = os.WriteFile(blockerFile, []byte("x"), 0600)
	xdgDir := t.TempDir()
	t.Setenv("HOME", blockerFile)
	t.Setenv("XDG_CONFIG_HOME", xdgDir)
	if err := auth.SetToken("xdg_tok"); err != nil {
		t.Fatalf("SetToken XDG fallback failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(xdgDir, "lorikeet", "token")); err != nil {
		t.Errorf("expected token in XDG_CONFIG_HOME/lorikeet/token: %v", err)
	}
	if _, err := auth.LoginWithAPIKey("plain_key_123"); err != nil {
		t.Fatalf("LoginWithAPIKey XDG fallback failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(xdgDir, "lorikeet", "credentials.json")); err != nil {
		t.Errorf("expected credentials.json in XDG_CONFIG_HOME/lorikeet: %v", err)
	}

	// GenerateRandomHex & DecodeSSOToken error
	if hx := auth.GenerateRandomHex(8); len(hx) != 16 {
		t.Errorf("expected 16 hex chars, got %d", len(hx))
	}
	if _, err := auth.DecodeSSOToken("%%%invalid%%%"); err == nil {
		t.Errorf("expected error for invalid base64")
	}
	if _, err := auth.DecodeSSOToken(base64.StdEncoding.EncodeToString([]byte("not-json"))); err == nil {
		t.Errorf("expected error for invalid JSON in DecodeSSOToken")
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
		case "/token-err":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("bad code"))
		case "/token-badjson":
			_, _ = w.Write([]byte("{notjson"))
		case "/talon/mcp/oauth/userinfo":
			w.WriteHeader(http.StatusNotFound)
		case "/talon/api/whoami":
			if r.Header.Get("Authorization") != "Bearer access_abc" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(auth.UserInfoResponse{
				Sub:     "subuser@example.com",
				OrgName: "Fallback Org",
				OrgID:   "org_1",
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

	if _, err := auth.ExchangeOAuthCode(context.Background(), srv.URL+"/token-err", "cid", "code1", "http://127.0.0.1:9999/callback", "ver123"); err == nil {
		t.Errorf("expected HTTP 400 error from ExchangeOAuthCode")
	}
	if _, err := auth.ExchangeOAuthCode(context.Background(), srv.URL+"/token-badjson", "cid", "code1", "http://127.0.0.1:9999/callback", "ver123"); err == nil {
		t.Errorf("expected JSON error from ExchangeOAuthCode")
	}

	uinfo, err := auth.FetchUserInfo(context.Background(), srv.URL, "access_abc")
	if err != nil {
		t.Fatalf("FetchUserInfo failed: %v", err)
	}
	if uinfo.Email != "subuser@example.com" || uinfo.CompanyName != "Fallback Org" || uinfo.CompanyID != "org_1" {
		t.Fatalf("unexpected normalized user info: %+v", uinfo)
	}
	if _, err := auth.FetchUserInfo(context.Background(), srv.URL, "wrong"); err == nil {
		t.Errorf("expected FetchUserInfo error when unauthorized")
	}
}

func TestLoginSSO_FlowsWithMockServer(t *testing.T) {
	// 1. Standard OAuth code exchange + userinfo fallback
	isolateAuthEnv(t)
	installFakeXdgOpen(t, "code")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(auth.OAuthTokenResponse{
				AccessToken:  "tok_1",
				RefreshToken: "ref_1",
				UserEmail:    "oauth@example.com",
				CompanyName:  "OAuth Org",
				CompanyID:    "org_oauth",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	creds, err := auth.LoginOAuth(0, "", srv.URL+"/auth", srv.URL+"/token")
	if err != nil {
		t.Fatalf("LoginOAuth failed: %v", err)
	}
	if creds.UserEmail != "oauth@example.com" || creds.OrgID != "org_oauth" {
		t.Fatalf("unexpected LoginOAuth creds: %+v", creds)
	}

	// 2. JWT claims fallback when token response + userinfo lack email/org
	isolateAuthEnv(t)
	installFakeXdgOpen(t, "code")
	jwtPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"email":"jwt@example.com","org_name":"JWT Org","org_id":"org_jwt"}`))
	jwtToken := "eyJhbGciOiJub25lIn0." + jwtPayload + ".sig"

	srvJWT := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(auth.OAuthTokenResponse{AccessToken: jwtToken})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srvJWT.Close()

	credsJWT, err := auth.LoginSSO(0, "cid", srvJWT.URL+"/auth", srvJWT.URL+"/token")
	if err != nil {
		t.Fatalf("LoginSSO JWT fallback failed: %v", err)
	}
	if credsJWT.UserEmail != "jwt@example.com" || credsJWT.OrgName != "JWT Org" || credsJWT.OrgID != "org_jwt" {
		t.Fatalf("unexpected JWT creds: %+v", credsJWT)
	}

	// 3. Missing email fails explicitly instead of fake creds
	isolateAuthEnv(t)
	installFakeXdgOpen(t, "code")
	srvNoEmail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(auth.OAuthTokenResponse{AccessToken: "opaque_no_email"})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srvNoEmail.Close()

	if _, err := auth.LoginSSO(0, "cid", srvNoEmail.URL+"/auth", srvNoEmail.URL+"/token"); err == nil || !strings.Contains(err.Error(), "email claim missing") {
		t.Fatalf("expected missing email error, got %v", err)
	}

	// 4. sso_token callback path
	isolateAuthEnv(t)
	installFakeXdgOpen(t, "sso")
	credsSSO, err := auth.LoginSSO(0, "cid", srvJWT.URL+"/auth", srvJWT.URL+"/token")
	if err != nil {
		t.Fatalf("LoginSSO sso_token failed: %v", err)
	}
	if credsSSO.UserEmail != "sso@example.com" || credsSSO.AuthMethod != "sso-google" {
		t.Fatalf("unexpected sso_token creds: %+v", credsSSO)
	}

	// 5. ?token=... callback path falls through to ExchangeOAuthCode (because token isn't DecodeSSOToken JSON)
	isolateAuthEnv(t)
	installFakeXdgOpen(t, "jwttoken")
	srvTok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_ = json.NewEncoder(w).Encode(auth.OAuthTokenResponse{
				AccessToken: "exchanged_tok",
				Sub:         "tok@example.com",
				OrgID:       "cid_tok",
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srvTok.Close()
	credsTok, err := auth.LoginSSO(0, "cid", srvTok.URL+"/auth", srvTok.URL+"/token")
	if err != nil {
		t.Fatalf("LoginSSO token query param failed: %v", err)
	}
	if credsTok.UserEmail != "tok@example.com" || credsTok.OrgID != "cid_tok" {
		t.Fatalf("unexpected token query param creds: %+v", credsTok)
	}

	// 6. Token exchange failure (HTTP 500 from /token)
	isolateAuthEnv(t)
	installFakeXdgOpen(t, "code")
	srv500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom"))
	}))
	defer srv500.Close()
	if _, err := auth.LoginSSO(0, "cid", srv500.URL+"/auth", srv500.URL+"/token"); err == nil || !strings.Contains(err.Error(), "token exchange failed") {
		t.Errorf("expected token exchange error on HTTP 500, got %v", err)
	}

	// 7. Error callback branches: access_denied, state mismatch, missing params
	for _, tc := range []struct {
		mode string
		want string
	}{
		{"denied", "authorization denied"},
		{"badstate", "state mismatch"},
		{"missing", "no authorization parameters"},
	} {
		isolateAuthEnv(t)
		installFakeXdgOpen(t, tc.mode)
		_, err := auth.LoginSSO(0, "cid", srvJWT.URL+"/auth", srvJWT.URL+"/token")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("mode %s: expected error containing %q, got %v", tc.mode, tc.want, err)
		}
	}
}

func TestAuth_KnownBugs(t *testing.T) {
	// 1. Regression test for Issue #55: LoginSSO rejects missing/empty state (no CSRF bypass)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	isolateAuthEnv(t)
	installFakeXdgOpen(t, "emptystate")
	if _, err := auth.LoginSSO(0, "cid", srv.URL+"/auth", srv.URL+"/token"); err == nil || !strings.Contains(err.Error(), "state mismatch") {
		t.Fatalf("expected state mismatch on empty state, got %v", err)
	}

	// 2. Regression test for Issue #55: concurrent bad /callback hits must not deadlock LoginSSO
	isolateAuthEnv(t)
	installFakeXdgOpen(t, "concurrentbad")
	done := make(chan error, 1)
	go func() {
		_, err := auth.LoginSSO(0, "cid", srv.URL+"/auth", srv.URL+"/token")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("expected error from concurrent bad callbacks, got nil")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("LoginSSO deadlocked on concurrent bad /callback requests")
	}

	// 3. Regression test for Issue #63: LoadCredentials & LoadEffectiveCredentials & GetTokenWithSource
	// honor LORIKEET_TOKEN, LORY_TOKEN, and token file.
	isolateAuthEnv(t)
	t.Setenv("LORIKEET_TOKEN", "lk_env_tok_123")
	creds, src, err := auth.LoadEffectiveCredentials()
	if err != nil || creds.AccessToken != "lk_env_tok_123" || src != "LORIKEET_TOKEN" {
		t.Fatalf("unexpected LORIKEET_TOKEN LoadEffectiveCredentials: creds=%+v src=%q err=%v", creds, src, err)
	}
	if tok, tokSrc := auth.GetTokenWithSource(); tok != "lk_env_tok_123" || tokSrc != "LORIKEET_TOKEN" {
		t.Fatalf("unexpected GetTokenWithSource for LORIKEET_TOKEN: (%q, %q)", tok, tokSrc)
	}
	t.Setenv("LORIKEET_TOKEN", "")

	t.Setenv("LORY_TOKEN", "lory_env_tok_456")
	creds, err = auth.LoadCredentials()
	if err != nil || creds.AccessToken != "lory_env_tok_456" {
		t.Fatalf("unexpected LORY_TOKEN LoadCredentials: creds=%+v err=%v", creds, err)
	}
	if tok, tokSrc := auth.GetTokenWithSource(); tok != "lory_env_tok_456" || tokSrc != "LORY_TOKEN" {
		t.Fatalf("unexpected GetTokenWithSource for LORY_TOKEN: (%q, %q)", tok, tokSrc)
	}
	t.Setenv("LORY_TOKEN", "")

	if err := auth.SetToken("file_only_tok_789"); err != nil {
		t.Fatalf("SetToken failed: %v", err)
	}
	creds, src, err = auth.LoadEffectiveCredentials()
	if err != nil || creds.AccessToken != "file_only_tok_789" || src != "token_file" || creds.AuthMethod != "token_file" {
		t.Fatalf("unexpected token_file LoadEffectiveCredentials: creds=%+v src=%q err=%v", creds, src, err)
	}
	if tok, tokSrc := auth.GetTokenWithSource(); tok != "file_only_tok_789" || tokSrc != "token_file" {
		t.Fatalf("unexpected GetTokenWithSource for token_file: (%q, %q)", tok, tokSrc)
	}
}

func TestConfigDirHardening_NoCwdOrTmpFallback(t *testing.T) {
	cwdDir := t.TempDir()
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd failed: %v", err)
	}
	if err := os.Chdir(cwdDir); err != nil {
		t.Fatalf("Chdir failed: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })

	tmpRoot := t.TempDir()
	t.Setenv("TMPDIR", tmpRoot)
	t.Setenv("HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("LORIKEET_TOKEN", "")
	t.Setenv("LORY_TOKEN", "")
	t.Setenv("LORIKEET_API_KEY", "")

	if err := auth.SetToken("should_fail"); err == nil {
		t.Errorf("expected SetToken to fail when HOME and XDG_CONFIG_HOME are unset")
	}
	if _, err := auth.LoginWithAPIKey("should_fail"); err == nil {
		t.Errorf("expected LoginWithAPIKey to fail when HOME and XDG_CONFIG_HOME are unset")
	}
	if err := auth.ClearToken(); err == nil {
		t.Errorf("expected ClearToken to fail when HOME and XDG_CONFIG_HOME are unset")
	}
	if err := auth.ClearCredentials(); err == nil {
		t.Errorf("expected ClearCredentials to fail when HOME and XDG_CONFIG_HOME are unset")
	}
	if _, err := os.Stat(filepath.Join(cwdDir, ".lorikeet")); !os.IsNotExist(err) {
		t.Errorf("CWD .lorikeet fallback must not be created")
	}
	if _, err := os.Stat(filepath.Join(tmpRoot, ".lorikeet")); !os.IsNotExist(err) {
		t.Errorf("TempDir .lorikeet fallback must not be created")
	}
	if _, err := os.Stat(filepath.Join(tmpRoot, "lory_token")); !os.IsNotExist(err) {
		t.Errorf("TempDir lory_token fallback must not be created")
	}
}

func TestValidateAndLoginWithAPIKeyWithBaseURL(t *testing.T) {
	home := isolateAuthEnv(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHdr := r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/talon/mcp/oauth/userinfo":
			switch authHdr {
			case "Bearer valid-key":
				_ = json.NewEncoder(w).Encode(auth.UserInfo{
					Email:       "api@example.com",
					CompanyName: "API Corp",
					CompanyID:   "org_api_1",
				})
			case "Bearer empty-json-key":
				_, _ = w.Write([]byte(`{}`))
			case "Bearer forbidden-key":
				w.WriteHeader(http.StatusForbidden)
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
		case "/talon/api/whoami":
			switch authHdr {
			case "Bearer valid-key":
				_ = json.NewEncoder(w).Encode(auth.UserInfo{Email: "api@example.com"})
			case "Bearer empty-json-key":
				_, _ = w.Write([]byte(`{}`))
			case "Bearer forbidden-key":
				w.WriteHeader(http.StatusForbidden)
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Invalid / unauthorized keys must be rejected and NOT saved to disk
	for _, badKey := range []string{"", "bad-key", "forbidden-key", "empty-json-key"} {
		if _, err := auth.LoginWithAPIKeyWithBaseURL(srv.URL, badKey); err == nil {
			t.Errorf("expected LoginWithAPIKeyWithBaseURL to reject %q", badKey)
		}
		if _, err := os.Stat(filepath.Join(home, ".lorikeet", "credentials.json")); !os.IsNotExist(err) {
			t.Errorf("invalid key %q must not save credentials.json", badKey)
		}
		if _, err := os.Stat(filepath.Join(home, ".lorikeet", "token")); !os.IsNotExist(err) {
			t.Errorf("invalid key %q must not save token", badKey)
		}
	}

	if _, err := auth.ValidateAPIKey(context.Background(), srv.URL, "bad-key"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("expected 401 error from ValidateAPIKey, got %v", err)
	}
	if _, err := auth.ValidateAPIKey(context.Background(), srv.URL, "forbidden-key"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Errorf("expected 403 error from ValidateAPIKey, got %v", err)
	}

	creds, err := auth.LoginWithAPIKeyWithBaseURL(srv.URL, "valid-key")
	if err != nil {
		t.Fatalf("expected valid API key to succeed, got %v", err)
	}
	if creds.UserEmail != "api@example.com" || creds.OrgName != "API Corp" || creds.OrgID != "org_api_1" {
		t.Fatalf("unexpected validated credentials: %+v", creds)
	}
	loaded, src, err := auth.LoadEffectiveCredentials()
	if err != nil || src != "credentials_file" || loaded.AccessToken != "valid-key" {
		t.Fatalf("expected saved credentials after valid login: loaded=%+v src=%q err=%v", loaded, src, err)
	}
}
