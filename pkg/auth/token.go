package auth

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func getConfigDir() (string, error) {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dir := filepath.Join(home, ".lorikeet")
		if err := os.MkdirAll(dir, 0700); err == nil {
			return dir, nil
		}
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		dir := filepath.Join(xdg, "lorikeet")
		if err := os.MkdirAll(dir, 0700); err == nil {
			return dir, nil
		}
	}
	return "", fmt.Errorf("could not establish writable config directory: neither HOME/.lorikeet nor XDG_CONFIG_HOME/lorikeet is available")
}

func getTokenFilePath() (string, error) {
	dir, err := getConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "token"), nil
}

// GetTokenWithSource returns the active Lorikeet/Lory token and its source
// ("LORIKEET_TOKEN", "LORY_TOKEN", "LORIKEET_API_KEY", "token_file", "credentials_file", or "").
func GetTokenWithSource() (string, string) {
	if token := strings.TrimSpace(os.Getenv("LORIKEET_TOKEN")); token != "" {
		return token, "LORIKEET_TOKEN"
	}
	if token := strings.TrimSpace(os.Getenv("LORY_TOKEN")); token != "" {
		return token, "LORY_TOKEN"
	}
	if token := strings.TrimSpace(os.Getenv("LORIKEET_API_KEY")); token != "" {
		return token, "LORIKEET_API_KEY"
	}

	path, err := getTokenFilePath()
	if err == nil {
		if data, err := os.ReadFile(path); err == nil {
			if tok := strings.TrimSpace(string(data)); tok != "" {
				return tok, "token_file"
			}
		}
	}

	// Fallback to credentials.json saved during lory login
	if creds, err := readStoredCredentials(); err == nil && creds != nil && creds.AccessToken != "" {
		return strings.TrimSpace(creds.AccessToken), "credentials_file"
	}

	return "", ""
}

// GetToken returns the active Lorikeet/Lory token
func GetToken() string {
	tok, _ := GetTokenWithSource()
	return tok
}

// SetToken saves the user's access token
func SetToken(token string) error {
	path, err := getTokenFilePath()
	if err != nil {
		return err
	}
	return os.WriteFile(path, []byte(strings.TrimSpace(token)), 0600)
}

// ClearToken removes the stored token
func ClearToken() error {
	path, err := getTokenFilePath()
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
