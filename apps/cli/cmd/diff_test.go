package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func initTestGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, args := range [][]string{
		{"-C", dir, "init"},
		{"-C", dir, "config", "user.email", "test@example.com"},
		{"-C", dir, "config", "user.name", "Test"},
	} {
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}
	return dir
}

func chdirTemp(t *testing.T, dir string) {
	t.Helper()
	oldWd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(oldWd)
	})
}

func newMockDiffReviewServer(t *testing.T, onRequest func(reqBody map[string]interface{})) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ptaas/ajax/lory-code-review.php" {
			if onRequest != nil {
				var body map[string]interface{}
				_ = json.NewDecoder(r.Body).Decode(&body)
				onRequest(body)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"success":  true,
				"findings": []interface{}{},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRunDiff_SkipsDeletedFiles(t *testing.T) {
	isolateCmdHome(t)
	srv := newMockDiffReviewServer(t, nil)
	tempDir := initTestGitRepo(t)

	file1 := filepath.Join(tempDir, "file1.js")
	file2 := filepath.Join(tempDir, "file2.js")
	if err := os.WriteFile(file1, []byte("console.log(1);\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file2, []byte("console.log(2);\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if out, err := exec.Command("git", "-C", tempDir, "add", ".").CombinedOutput(); err != nil {
		t.Fatalf("git add failed: %v (%s)", err, string(out))
	}
	if out, err := exec.Command("git", "-C", tempDir, "commit", "-m", "init").CombinedOutput(); err != nil {
		t.Fatalf("git commit failed: %v (%s)", err, string(out))
	}

	// Delete file2 and modify file1
	if err := os.Remove(file2); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file1, []byte("console.log(3);\n"), 0644); err != nil {
		t.Fatal(err)
	}

	chdirTemp(t, tempDir)

	if err := RunDiff([]string{"--base-url", srv.URL}); err != nil {
		t.Fatalf("RunDiff failed on git diff with deleted file: %v", err)
	}
}

func TestRunDiff_FlagsForwarding(t *testing.T) {
	isolateCmdHome(t)
	srv := newMockDiffReviewServer(t, nil)
	tempDir := initTestGitRepo(t)

	file1 := filepath.Join(tempDir, "sample.js")
	if err := os.WriteFile(file1, []byte("console.log(1);\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", tempDir, "add", ".").CombinedOutput(); err != nil {
		t.Fatalf("git add failed: %v (%s)", err, string(out))
	}
	if out, err := exec.Command("git", "-C", tempDir, "commit", "-m", "init").CombinedOutput(); err != nil {
		t.Fatalf("git commit failed: %v (%s)", err, string(out))
	}

	// Modify file
	if err := os.WriteFile(file1, []byte("console.log(2);\n"), 0644); err != nil {
		t.Fatal(err)
	}

	chdirTemp(t, tempDir)

	// Passing --fix should not exit with status 129
	if err := RunDiff([]string{"--base-url", srv.URL, "--fix"}); err != nil {
		t.Fatalf("RunDiff with --fix failed: %v", err)
	}

	// Passing --format json should not fail
	if err := RunDiff([]string{"--base-url", srv.URL, "--format", "json"}); err != nil {
		t.Fatalf("RunDiff with --format json failed: %v", err)
	}

	// Git ref preceding flag should not fail with exit status 129
	if err := RunDiff([]string{"HEAD", "--base-url", srv.URL, "--fix"}); err != nil {
		t.Fatalf("RunDiff with git ref preceding --fix failed: %v", err)
	}

	// Git ref preceding --format json should work
	if err := RunDiff([]string{"HEAD", "--base-url", srv.URL, "--format", "json"}); err != nil {
		t.Fatalf("RunDiff with git ref preceding --format json failed: %v", err)
	}
}

func TestRunDiff_CachedAndStagedFlags(t *testing.T) {
	isolateCmdHome(t)
	srv := newMockDiffReviewServer(t, nil)
	tempDir := initTestGitRepo(t)

	file1 := filepath.Join(tempDir, "sample.js")
	if err := os.WriteFile(file1, []byte("console.log(1);\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", tempDir, "add", ".").CombinedOutput(); err != nil {
		t.Fatalf("git add failed: %v (%s)", err, string(out))
	}
	if out, err := exec.Command("git", "-C", tempDir, "commit", "-m", "init").CombinedOutput(); err != nil {
		t.Fatalf("git commit failed: %v (%s)", err, string(out))
	}

	// Modify and stage file
	if err := os.WriteFile(file1, []byte("console.log(2);\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", tempDir, "add", ".").CombinedOutput(); err != nil {
		t.Fatalf("git add failed: %v (%s)", err, string(out))
	}

	chdirTemp(t, tempDir)

	// --cached should parse and work
	if err := RunDiff([]string{"--base-url", srv.URL, "--cached"}); err != nil {
		t.Fatalf("RunDiff with --cached failed: %v", err)
	}

	// --staged with other flags should work
	if err := RunDiff([]string{"--base-url", srv.URL, "--staged", "--format", "json"}); err != nil {
		t.Fatalf("RunDiff with --staged --format json failed: %v", err)
	}
}

func TestRunDiff_SubdirectorySpacesAndCleanTree(t *testing.T) {
	isolateCmdHome(t)
	var reviewedFiles []string
	srv := newMockDiffReviewServer(t, func(body map[string]interface{}) {
		if fn, ok := body["filename"].(string); ok {
			reviewedFiles = append(reviewedFiles, fn)
		}
	})

	repoDir := initTestGitRepo(t)
	subDir := filepath.Join(repoDir, "nested", "subdir")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatal(err)
	}

	spaceFile := filepath.Join(subDir, "my file.js")
	if err := os.WriteFile(spaceFile, []byte("const a = 1;\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", repoDir, "add", ".").CombinedOutput(); err != nil {
		t.Fatalf("git add failed: %v (%s)", err, string(out))
	}
	if out, err := exec.Command("git", "-C", repoDir, "commit", "-m", "init").CombinedOutput(); err != nil {
		t.Fatalf("git commit failed: %v (%s)", err, string(out))
	}

	// Modify file with space in name and run from subdirectory
	if err := os.WriteFile(spaceFile, []byte("const a = 2;\n"), 0644); err != nil {
		t.Fatal(err)
	}
	chdirTemp(t, subDir)

	out := captureStdout(t, func() {
		if err := RunDiff([]string{"--base-url", srv.URL, "--format", "json"}); err != nil {
			t.Fatalf("RunDiff from subdir with space filename failed: %v", err)
		}
	})

	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("expected valid JSON output from RunDiff, got error %v: %s", err, out)
	}
	if len(reviewedFiles) != 1 || reviewedFiles[0] != "my file.js" {
		t.Fatalf("expected mock server to review 'my file.js', got %v", reviewedFiles)
	}

	// Clean tree with --format json must print valid JSON with total_findings: 0
	if out, err := exec.Command("git", "-C", repoDir, "add", ".").CombinedOutput(); err != nil {
		t.Fatalf("git add failed: %v (%s)", err, string(out))
	}
	if out, err := exec.Command("git", "-C", repoDir, "commit", "-m", "clean").CombinedOutput(); err != nil {
		t.Fatalf("git commit failed: %v (%s)", err, string(out))
	}

	cleanOut := captureStdout(t, func() {
		if err := RunDiff([]string{"--base-url", srv.URL, "--format", "json"}); err != nil {
			t.Fatalf("RunDiff on clean tree failed: %v", err)
		}
	})
	var cleanPayload struct {
		TotalFindings int `json:"total_findings"`
	}
	if err := json.Unmarshal([]byte(cleanOut), &cleanPayload); err != nil {
		t.Fatalf("expected valid JSON output on clean tree, got %v: %s", err, cleanOut)
	}
	if cleanPayload.TotalFindings != 0 {
		t.Errorf("expected total_findings 0 on clean tree, got %d", cleanPayload.TotalFindings)
	}
}
