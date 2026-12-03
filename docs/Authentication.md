# Authentication & Session Management

`lory` offers seamless authentication designed for both interactive developer workstations and automated headless CI/CD systems.

---

## 1. Authentication Mechanisms

`lory` supports three primary authentication paths:

| Mode | Command / Environment | Use Case |
| :--- | :--- | :--- |
| **Talon OAuth 2.0 PKCE** | `lory login` | Interactive terminal sessions on local developer machines |
| **API Key Flag** | `lory login --api-key <key>` | Standalone API key login without opening a browser |
| **Environment Variable** | `LORIKEET_TOKEN`, `LORY_TOKEN`, or `LORIKEET_API_KEY` | CI/CD pipelines, Docker containers, headless agents |

---

## 2. Interactive Talon OAuth Login (`lory login`)

To log in interactively:

```bash
lory login
```

### Options & Flags
- `--port <port>`: Specify a custom port for the local callback listener (default: `54321`). If port 54321 is occupied, `lory` automatically falls back to an ephemeral OS-assigned port.
- `--api-key <key>`: Pass an API key directly without launching the browser (validated against the platform userinfo/whoami endpoints before saving).
- `--base-url <url>`: Override the Lorikeet Security platform base URL used when validating `--api-key` (default: `https://lorikeetsecurity.com`).
- `--client-id <id>`, `--auth-url <url>`, `--token-url <url>`: Override OAuth endpoints or client ID for custom Talon deployments.

### Authentication Flow
1. `lory` starts an HTTP loopback server listening on `127.0.0.1:54321`.
2. Generates an RFC 7636 PKCE `code_verifier` (32 bytes entropy) and SHA-256 `code_challenge`.
3. Opens the system default browser to:
   ```text
   https://lorikeetsecurity.com/talon/mcp/oauth/authorize?response_type=code&client_id=...&redirect_uri=http://127.0.0.1:54321/callback&code_challenge=...&code_challenge_method=S256&state=...
   ```
4. Upon successful login in the browser, Talon redirects back to the loopback callback.
5. The loopback server renders the **Lorikeet Security Talon Claw Dual-Tone Shield** page with confirmation of your identity.
6. The CLI exchanges the authorization code and `code_verifier` at:
   ```text
   POST https://lorikeetsecurity.com/talon/mcp/oauth/token
   ```
7. Extracts the user profile (user email, company name, company ID). If the token endpoint omits these, `lory` automatically resolves identity via `/talon/api/whoami` or `/talon/mcp/oauth/userinfo`.
8. Saves credentials to disk and sets the active token.

---

## 3. Credentials File Security & Token Precedence

Credentials and standalone tokens are stored in:
```text
~/.lorikeet/credentials.json
~/.lorikeet/token
```

If `$HOME/.lorikeet` is unavailable or not writable, `lory` falls back **only** to `$XDG_CONFIG_HOME/lorikeet/` (no current-directory or `/tmp` fallback is ever used). If neither directory can be created, credential operations return an explicit error.

### Resolution Order & Source Reporting
`lory` resolves active credentials and tokens in the following priority order (reported by `lory whoami` as `Source` / `source` / `token_source`):
1. `LORIKEET_TOKEN` environment variable (source: `LORIKEET_TOKEN`)
2. `LORY_TOKEN` environment variable (source: `LORY_TOKEN`)
3. `LORIKEET_API_KEY` environment variable (source: `LORIKEET_API_KEY`)
4. `~/.lorikeet/token` (or `$XDG_CONFIG_HOME/lorikeet/token`, source: `token_file`)
5. `~/.lorikeet/credentials.json` (or `$XDG_CONFIG_HOME/lorikeet/credentials.json`, source: `credentials_file`)

If both `credentials.json` and `token` exist and hold different tokens (for example after running `lory token set`), `token_file` takes precedence so `lory whoami` matches the active bearer token.

### File Permissions
The credentials directory and file are created with strict **`0700`** directory permissions and **`0600`** (`-rw-------`) file permissions to ensure that only the owning operating system user can read or write tokens.

### File Schema (`credentials.json`)
```json
{
  "access_token": "talon_token_94a8e...",
  "refresh_token": "talon_refresh_b32c1...",
  "user_email": "engineer@acme.com",
  "org_name": "Acme Security",
  "org_id": "org_acme_prod",
  "auth_method": "talon-oauth",
  "expires_at": "2026-11-28T19:30:00Z"
}
```

---

## 4. Identity Inspection (`lory whoami`)

Inspect your currently active Talon session, organization context, and active credential/token source (`lory status` is an alias):

```bash
lory whoami
```

### Example Output
```text
Active Lorikeet Session:
  User:        engineer@acme.com
  Org:         Acme Security (org_acme_prod)
  Auth Method: talon-oauth
  Source:      credentials_file
  Session:     Active (Synced with Talon Graph)
```

To output machine-readable JSON (useful for scripts):
```bash
lory whoami --format=json
```

```json
{
  "authenticated": true,
  "user_email": "engineer@acme.com",
  "org_name": "Acme Security",
  "org_id": "org_acme_prod",
  "auth_method": "talon-oauth",
  "source": "credentials_file",
  "has_token": true,
  "token_source": "credentials_file"
}
```

---

## 5. Session Logout (`lory logout`)

To clear stored session tokens and revoke active credentials:

```bash
lory logout
```

This immediately deletes `~/.lorikeet/credentials.json` and `~/.lorikeet/token` (or their `$XDG_CONFIG_HOME/lorikeet/` equivalents).

---

## 6. Access Token Management (`lory token`)

Developers who possess a direct Talon Access Token can configure it directly:

```bash
# Set an access token
lory token set talon_token_abc12345

# View the active token
lory token show

# Clear the token
lory token clear
```

Alternatively, set the environment variable:
```bash
export LORIKEET_TOKEN="talon_token_abc12345"
```
