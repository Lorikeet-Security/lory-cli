package reviewer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Lorikeet-Security/lory-cli/pkg/analyzer"
	"github.com/Lorikeet-Security/lory-cli/pkg/client"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

var ignoredDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"dist":         true,
	"build":        true,
	".next":        true,
	".cache":       true,
	"out":          true,
	"coverage":     true,
	".venv":        true,
	"venv":         true,
}

type FileReviewResult struct {
	FilePath string
	Language string
	Lines    int
	Findings []types.LoryFinding
	Summary  string
	FromAPI  bool
}

// SeverityWeight maps finding severity to comparable integer ranks
func SeverityWeight(s types.Severity) int {
	switch strings.ToLower(string(s)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	case "info":
		return 0
	default:
		return 1
	}
}

func isConnectivityError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		return false
	}
	var connErr *client.ConnectionError
	if errors.As(err, &connErr) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	return errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)
}

// ReviewFile reviews a single source code file
func ReviewFile(ctx context.Context, filePath string, cfg types.ReviewConfig, loryCli *client.LoryClient, onFinding client.FindingCallback) (*FileReviewResult, error) {
	contentBytes, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	content := string(contentBytes)
	lines := strings.Split(content, "\n")
	lineCount := len(lines)

	if cfg.MaxFileLines > 0 && lineCount > cfg.MaxFileLines {
		return nil, fmt.Errorf("file has %d lines (exceeds max %d)", lineCount, cfg.MaxFileLines)
	}

	lang := analyzer.DetectLanguage(filePath)
	if lang == "" {
		return nil, fmt.Errorf("unsupported language for %s", filePath)
	}

	if analyzer.IsFileIgnored(content) {
		return &FileReviewResult{
			FilePath: filePath,
			Language: lang,
			Lines:    lineCount,
			Findings: []types.LoryFinding{},
			Summary:  "Skipped (lory-ignore-file)",
		}, nil
	}

	// 1. Try remote Lory API
	var apiFindings []types.LoryFinding
	var summary string
	fromAPI := false

	if loryCli != nil && !cfg.DryRun {
		req := types.LoryReviewRequest{
			Code:      content,
			Language:  lang,
			Filename:  filepath.Base(filePath),
			StartLine: 1,
			Stream:    cfg.Stream,
		}

		resp, err := loryCli.ReviewCode(ctx, req, onFinding)
		if err != nil {
			if isConnectivityError(err) {
				fmt.Fprintf(os.Stderr, "Warning: Lory API unavailable (%v); falling back to local offline analysis for %s\n", err, filepath.Base(filePath))
			} else {
				return nil, err
			}
		} else if resp != nil {
			fromAPI = true
			apiFindings = resp.Findings
			summary = resp.Summary
		}
	}

	// 2. If API is unreachable (e.g. offline or sandboxed), use local analysis engine
	if !fromAPI {
		localFindings := analyzer.AnalyzeCodeLocally(content, filePath)
		apiFindings = localFindings
		summary = fmt.Sprintf("Locally reviewed %s (%s)", filepath.Base(filePath), lang)
	}

	minWeight := SeverityWeight(cfg.MinSeverity)

	// Filter findings according to ignore comments and thresholds
	filtered := make([]types.LoryFinding, 0)
	for _, f := range apiFindings {
		if analyzer.IsLineIgnored(lines, f.Line) {
			continue
		}
		if SeverityWeight(f.Severity) < minWeight {
			continue
		}
		f.FilePath = filePath
		filtered = append(filtered, f)
	}

	if !fromAPI && onFinding != nil {
		for _, f := range filtered {
			onFinding(f)
		}
	}

	// Apply fixes if requested
	if cfg.ApplyFixes && len(filtered) > 0 {
		_ = ApplyFixesToFile(filePath, content, filtered)
	}

	return &FileReviewResult{
		FilePath: filePath,
		Language: lang,
		Lines:    lineCount,
		Findings: filtered,
		Summary:  summary,
		FromAPI:  fromAPI,
	}, nil
}

// ReviewPath reviews a file or recursively reviews all supported files in a directory
func ReviewPath(ctx context.Context, targetPath string, cfg types.ReviewConfig, loryCli *client.LoryClient, onFinding client.FindingCallback) ([]FileReviewResult, error) {
	fi, err := os.Stat(targetPath)
	if err != nil {
		return nil, err
	}

	if !fi.IsDir() {
		if analyzer.IsTestFile(filepath.ToSlash(targetPath)) {
			return []FileReviewResult{}, nil
		}
		res, err := ReviewFile(ctx, targetPath, cfg, loryCli, onFinding)
		if err != nil {
			return nil, err
		}
		return []FileReviewResult{*res}, nil
	}

	results := make([]FileReviewResult, 0)
	absTarget, _ := filepath.Abs(targetPath)
	customIgnore := analyzer.LoadIgnorePatterns(absTarget)

	err = filepath.Walk(absTarget, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return nil
		}

		relPath, _ := filepath.Rel(absTarget, path)
		relSlash := filepath.ToSlash(relPath)
		if analyzer.IsPathIgnored(relSlash, info.IsDir(), customIgnore) {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		if info.IsDir() {
			if ignoredDirs[info.Name()] {
				return filepath.SkipDir
			}
			return nil
		}

		if analyzer.DetectLanguage(path) == "" || analyzer.IsTestFile(filepath.ToSlash(path)) {
			return nil
		}

		res, err := ReviewFile(ctx, path, cfg, loryCli, onFinding)
		if err != nil {
			var apiErr *client.APIError
			if errors.As(err, &apiErr) || errors.Is(err, context.Canceled) {
				return err
			}
			return nil
		}
		if res != nil {
			results = append(results, *res)
		}
		return nil
	})

	return results, err
}

type fixSpan struct {
	startLine int
	endLine   int
	fix       string
	weight    int
	order     int
}

type lineEdit struct {
	start       int
	end         int
	replacement string
	weight      int
	order       int
}

func isCommentLine(line string) bool {
	trimmed := strings.TrimSpace(line)
	return strings.HasPrefix(trimmed, "//") ||
		strings.HasPrefix(trimmed, "#") ||
		strings.HasPrefix(trimmed, "--") ||
		(strings.HasPrefix(trimmed, "<!--") && strings.HasSuffix(trimmed, "-->"))
}

func diffSingleLine(orig, modified string, weight, order int) (lineEdit, bool) {
	if orig == modified {
		return lineEdit{}, false
	}

	prefix := 0
	for prefix < len(orig) && prefix < len(modified) && orig[prefix] == modified[prefix] {
		prefix++
	}
	for prefix > 0 && (!utf8.RuneStart(orig[prefix]) || !utf8.RuneStart(modified[prefix])) {
		prefix--
	}

	suffix := 0
	for suffix < len(orig)-prefix && suffix < len(modified)-prefix &&
		orig[len(orig)-1-suffix] == modified[len(modified)-1-suffix] {
		suffix++
	}
	for suffix > 0 && (!utf8.RuneStart(orig[len(orig)-suffix]) || !utf8.RuneStart(modified[len(modified)-suffix])) {
		suffix--
	}

	return lineEdit{
		start:       prefix,
		end:         len(orig) - suffix,
		replacement: modified[prefix : len(modified)-suffix],
		weight:      weight,
		order:       order,
	}, true
}

func mergeSameLineFixes(origLine string, group []fixSpan) string {
	var comments []string
	seenComments := make(map[string]bool)
	type bodyEntry struct {
		text   string
		weight int
		order  int
	}
	var bodies []bodyEntry

	for _, item := range group {
		parts := strings.Split(item.fix, "\n")
		for len(parts) > 1 && isCommentLine(parts[0]) {
			if !seenComments[parts[0]] {
				seenComments[parts[0]] = true
				comments = append(comments, parts[0])
			}
			parts = parts[1:]
		}
		body := strings.Join(parts, "\n")
		if body != origLine {
			bodies = append(bodies, bodyEntry{
				text:   body,
				weight: item.weight,
				order:  item.order,
			})
		}
	}

	mergedBody := origLine
	if len(bodies) == 1 {
		mergedBody = bodies[0].text
	} else if len(bodies) > 1 {
		allSingleLine := true
		for _, b := range bodies {
			if strings.Contains(b.text, "\n") {
				allSingleLine = false
				break
			}
		}

		if allSingleLine {
			var edits []lineEdit
			for _, b := range bodies {
				if edit, ok := diffSingleLine(origLine, b.text, b.weight, b.order); ok {
					edits = append(edits, edit)
				}
			}
			// Sort by priority (highest weight first, then original order) to resolve conflicts cleanly
			sort.SliceStable(edits, func(i, j int) bool {
				if edits[i].weight != edits[j].weight {
					return edits[i].weight > edits[j].weight
				}
				return edits[i].order < edits[j].order
			})
			var accepted []lineEdit
			for _, cand := range edits {
				overlaps := false
				for _, acc := range accepted {
					if cand.start < acc.end && acc.start < cand.end {
						overlaps = true
						break
					}
					if cand.start == cand.end && acc.start == acc.end && cand.start == acc.start {
						overlaps = true
						break
					}
				}
				if !overlaps {
					accepted = append(accepted, cand)
				}
			}
			// Apply non-overlapping edits from right to left so byte offsets stay valid
			sort.Slice(accepted, func(i, j int) bool {
				return accepted[i].start > accepted[j].start
			})
			mergedBody = origLine
			for _, e := range accepted {
				mergedBody = mergedBody[:e.start] + e.replacement + mergedBody[e.end:]
			}
		} else {
			// Multi-line replacement: pick highest-priority body
			best := bodies[0]
			for _, b := range bodies[1:] {
				if b.weight > best.weight || (b.weight == best.weight && b.order < best.order) {
					best = b
				}
			}
			mergedBody = best.text
		}
	}

	if len(comments) > 0 {
		return strings.Join(comments, "\n") + "\n" + mergedBody
	}
	return mergedBody
}

// ApplyFixesToFile applies suggested code fixes to the file
func ApplyFixesToFile(filePath string, originalContent string, findings []types.LoryFinding) error {
	lines := strings.Split(originalContent, "\n")

	spans := make([]fixSpan, 0, len(findings))
	for idx, f := range findings {
		if f.Fix == "" || f.Line < 1 {
			continue
		}
		startLine := f.Line - 1
		endLine := startLine
		if f.EndLine > f.Line {
			endLine = f.EndLine - 1
		}
		if startLine < 0 || endLine >= len(lines) || startLine > endLine {
			continue
		}
		spans = append(spans, fixSpan{
			startLine: startLine,
			endLine:   endLine,
			fix:       f.Fix,
			weight:    SeverityWeight(f.Severity),
			order:     idx,
		})
	}

	if len(spans) == 0 {
		return nil
	}

	sort.SliceStable(spans, func(i, j int) bool {
		if spans[i].startLine != spans[j].startLine {
			return spans[i].startLine < spans[j].startLine
		}
		if spans[i].weight != spans[j].weight {
			return spans[i].weight > spans[j].weight
		}
		return spans[i].endLine < spans[j].endLine
	})

	// Merge same-line findings and drop conflicting overlapping multi-line spans
	resolved := make([]fixSpan, 0, len(spans))
	for i := 0; i < len(spans); {
		curr := spans[i]
		if curr.startLine == curr.endLine {
			j := i + 1
			for j < len(spans) && spans[j].startLine == curr.startLine && spans[j].endLine == curr.startLine {
				j++
			}
			if j-i > 1 {
				curr.fix = mergeSameLineFixes(lines[curr.startLine], spans[i:j])
			}
			// Skip any remaining overlapping multi-line spans that start on curr.startLine
			for j < len(spans) && spans[j].startLine <= curr.endLine {
				j++
			}
			resolved = append(resolved, curr)
			i = j
			continue
		}

		// Multi-line span: skip any subsequent spans that overlap with it
		j := i + 1
		for j < len(spans) && spans[j].startLine <= curr.endLine {
			j++
		}
		resolved = append(resolved, curr)
		i = j
	}

	// Apply fixes from bottom to top so earlier line indices remain valid
	for i := len(resolved) - 1; i >= 0; i-- {
		item := resolved[i]
		fixLines := strings.Split(item.fix, "\n")
		updated := make([]string, 0, len(lines)-(item.endLine-item.startLine+1)+len(fixLines))
		updated = append(updated, lines[:item.startLine]...)
		updated = append(updated, fixLines...)
		updated = append(updated, lines[item.endLine+1:]...)
		lines = updated
	}

	return os.WriteFile(filePath, []byte(strings.Join(lines, "\n")), 0644)
}
