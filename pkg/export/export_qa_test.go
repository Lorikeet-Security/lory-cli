package export_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
