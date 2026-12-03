package export_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Lorikeet-Security/lory-cli/pkg/export"
	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

func TestExportToFile_AndPDFEdgeCases(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "report.sarif")
	if err := export.ExportToFile(out, []byte("{}")); err != nil {
		t.Fatalf("ExportToFile failed: %v", err)
	}
	got, err := os.ReadFile(out)
	if err != nil || string(got) != "{}" {
		t.Fatalf("unexpected exported content: %q err=%v", string(got), err)
	}

	// Exercise escapePDFString (backslashes, parens, tabs, non-ASCII) and wrapText (whitespace line, long word > 80 chars)
	longWord := strings.Repeat("A", 95)
	text := "Line with (parens) and \\backslash\\ and\ttab and non-ascii: café\n   \n" + longWord + " short words that wrap across multiple lines cleanly without breaking."
	pdf := export.GeneratePDF(text)
	if !bytes.HasPrefix(pdf, []byte("%PDF-1.4")) || !bytes.HasSuffix(pdf, []byte("%%EOF\n")) {
		t.Fatalf("invalid PDF generated for edge-case text")
	}

	// Verify PDF evidence with findings containing special chars
	pdfEv := export.GeneratePDFEvidence([]types.VulnerabilityFinding{
		{
			ID:             "LOR-0001",
			Title:          "Test (Title) \\Escaped",
			Severity:       types.SeverityHigh,
			CVSS:           7.5,
			Status:         types.StatusOpen,
			CWE:            "CWE-79",
			Method:         "GET",
			Route:          "/search",
			SourceFile:     "app.js",
			SourceLine:     5,
			PoCCommand:     "curl 'http://localhost/search?q=(1)'",
			Remediation:    "Escape output.",
			ComplianceTags: []string{"SOC2"},
		},
	}, "Org (Test)")
	if !bytes.HasPrefix(pdfEv, []byte("%PDF-1.4")) {
		t.Fatalf("invalid PDF evidence header")
	}
}

func TestSARIF_StartLineAtLeastOne(t *testing.T) {
	findings := []types.VulnerabilityFinding{
		{
			ID:          "LOR-0001",
			Title:       "Missing Security Header",
			Severity:    types.SeverityLow,
			CWE:         "CWE-693",
			SourceFile:  "headers.go",
			SourceLine:  0,
			Description: "Line 0 should clamp to 1",
		},
		{
			ID:          "LOR-0002",
			Title:       "Negative Line Finding",
			Severity:    types.SeverityMedium,
			CWE:         "CWE-79",
			SourceFile:  "app.go",
			SourceLine:  -3,
			Description: "Negative line should clamp to 1",
		},
	}

	data, err := export.GenerateSARIF(findings)
	if err != nil {
		t.Fatalf("GenerateSARIF failed: %v", err)
	}

	var sarif map[string]interface{}
	if err := json.Unmarshal(data, &sarif); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	runs := sarif["runs"].([]interface{})
	results := runs[0].(map[string]interface{})["results"].([]interface{})
	for i, rawRes := range results {
		res := rawRes.(map[string]interface{})
		locs := res["locations"].([]interface{})
		phys := locs[0].(map[string]interface{})["physicalLocation"].(map[string]interface{})
		region := phys["region"].(map[string]interface{})
		startLine := int(region["startLine"].(float64))
		if startLine < 1 {
			t.Errorf("result %d: expected startLine >= 1, got %d", i, startLine)
		}
	}
}

func TestPDF_UTF8WrapSafety(t *testing.T) {
	// "a" + 95 two-byte runes = 96 runes (191 bytes). Byte-slicing at 80 would split
	// a multi-byte rune and produce 3 lines; rune-slicing wraps at 80 runes into 2 lines.
	text := "a" + strings.Repeat("é", 95)

	pdf := export.GeneratePDF(text)
	if !bytes.HasPrefix(pdf, []byte("%PDF-1.4")) || !bytes.HasSuffix(pdf, []byte("%%EOF\n")) {
		t.Fatalf("invalid PDF generated for multi-byte UTF-8 text")
	}
	if !utf8.Valid(pdf[:bytes.Index(pdf, []byte("\n"))]) {
		t.Fatalf("unexpected header encoding")
	}
	if got := bytes.Count(pdf, []byte("Tj T*")); got != 2 {
		t.Fatalf("expected rune-based wrapping into 2 PDF lines, got %d", got)
	}
}
