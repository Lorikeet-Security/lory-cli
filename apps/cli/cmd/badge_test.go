package cmd

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunBadge_Flags(t *testing.T) {
	isolateCmdHome(t)

	// Test basic execution
	if err := RunBadge([]string{"--format", "svg", "--target", "example.com"}); err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	// Test output to file in isolated temp dir
	outDir := t.TempDir()
	tmpFile := filepath.Join(outDir, "test_badge.svg")

	if err := RunBadge([]string{"--format", "svg", "--out", tmpFile, "--target", "test.com"}); err != nil {
		t.Fatalf("expected nil error on write file, got %v", err)
	}

	data, err := os.ReadFile(tmpFile)
	if err != nil || len(data) == 0 {
		t.Fatalf("expected non-empty badge file: %v", err)
	}

	// Test positional target preceding flags
	tmpFile2 := filepath.Join(outDir, "test_badge_pos.svg")

	if err := RunBadge([]string{"myapp.com", "--format", "svg", "--out", tmpFile2}); err != nil {
		t.Fatalf("expected nil error when target precedes flags, got %v", err)
	}

	data2, err := os.ReadFile(tmpFile2)
	if err != nil || len(data2) == 0 {
		t.Fatalf("expected non-empty badge file when target precedes flags: %v", err)
	}

	// Reject invalid --style, --theme, --format (#66)
	if err := RunBadge([]string{"--style", "neon"}); err == nil {
		t.Errorf("expected error for invalid --style")
	}
	if err := RunBadge([]string{"--theme", "solarized"}); err == nil {
		t.Errorf("expected error for invalid --theme")
	}
	if err := RunBadge([]string{"--format", "png"}); err == nil {
		t.Errorf("expected error for invalid --format")
	}
}
