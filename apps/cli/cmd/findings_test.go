package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Lorikeet-Security/lory-cli/pkg/retest"
)

func TestRunFindings_StatusFilter(t *testing.T) {
	isolateCmdHome(t)
	t.Cleanup(retest.ClearFindings)
	tempDir := t.TempDir()

	sampleCode := `app.post('/api/users', (req, res) => {
	const sql = "SELECT * FROM users WHERE id = " + req.query.id;
});`
	if err := os.WriteFile(filepath.Join(tempDir, "users.js"), []byte(sampleCode), 0644); err != nil {
		t.Fatal(err)
	}

	// Should succeed without error
	if err := RunFindings([]string{"--repo", tempDir, "--status", "open"}); err != nil {
		t.Fatalf("RunFindings with --status open failed: %v", err)
	}

	if err := RunFindings([]string{"--repo", tempDir, "--status", "verified"}); err != nil {
		t.Fatalf("RunFindings with --status verified failed: %v", err)
	}

	if err := RunFindings([]string{"--repo", tempDir, "--status", "all"}); err != nil {
		t.Fatalf("RunFindings with --status all failed: %v", err)
	}
}
