package cmd

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Lorikeet-Security/lory-cli/pkg/analyzer"
)

func RunDiff(args []string) error {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	common := registerCommonScanFlags(fs, "table")
	fixFlag := fs.Bool("fix", false, "Automatically apply suggested Lory quick fixes")
	cachedFlag := fs.Bool("cached", false, "Review staged changes in the git index")
	stagedFlag := fs.Bool("staged", false, "Review staged changes in the git index")

	if err := parseFlagsReordered(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := common.validate(); err != nil {
		return err
	}

	gitRefs := fs.Args()
	cmdArgs := []string{"-c", "core.quotePath=false", "diff", "--relative", "--name-only", "-z"}
	if *cachedFlag || *stagedFlag {
		cmdArgs = append(cmdArgs, "--cached")
	}
	if len(gitRefs) > 0 {
		cmdArgs = append(cmdArgs, gitRefs...)
	}

	out, err := exec.Command("git", cmdArgs...).Output()
	if err != nil {
		return fmt.Errorf("git diff failed: %w", err)
	}

	customIgnore := analyzer.LoadIgnorePatterns(".")
	rawFiles := strings.Split(string(out), "\x00")
	validFiles := make([]string, 0, len(rawFiles))
	for _, f := range rawFiles {
		if f == "" || analyzer.DetectLanguage(f) == "" {
			continue
		}
		if analyzer.IsPathIgnored(filepath.ToSlash(f), false, customIgnore) {
			continue
		}
		// Skip deleted files that no longer exist on disk
		if _, err := os.Stat(f); err == nil {
			validFiles = append(validFiles, f)
		}
	}

	if len(validFiles) == 0 {
		switch common.Format {
		case "mcp":
			return printReviewMCP(".", 0, nil)
		case "json":
			return printReviewJSON(0, nil, nil)
		case "text":
			fmt.Println("0 findings detected.")
		case "table":
			fmt.Println("No modified files detected in git diff.")
		}
		return nil
	}

	if common.Format == "table" {
		fmt.Printf("Reviewing %d modified file(s) from git diff...\n\n", len(validFiles))
	}

	reviewArgs := common.toReviewArgs()
	if *fixFlag {
		reviewArgs = append(reviewArgs, "--fix")
	}
	reviewArgs = append(reviewArgs, validFiles...)
	return RunReview(reviewArgs)
}
