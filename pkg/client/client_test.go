package client

import (
	"errors"
	"strings"
	"testing"

	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

func TestUserAgent(t *testing.T) {
	expected := "Lorikeet-Lory-CLI/1.2.5"
	if UserAgent != expected {
		t.Errorf("expected UserAgent %q, got %q", expected, UserAgent)
	}
}

type failingReader struct {
	data string
	read bool
	err  error
}

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.read {
		f.read = true
		n := copy(p, f.data)
		return n, nil
	}
	return 0, f.err
}

func TestReadSSEStream_ScannerErrAndMultiLineAndEOF(t *testing.T) {
	c := NewLoryClient("", "")

	// 1. Scanner error is propagated
	boom := errors.New("stream read boom")
	_, err := c.readSSEStream(&failingReader{
		data: "event: finding\ndata: {\"line\":1,\"title\":\"A\"}\n\n",
		err:  boom,
	}, nil)
	if !errors.Is(err, boom) {
		t.Fatalf("expected scanner error %v, got %v", boom, err)
	}

	// 2. Multi-line data, Line==0 finding, and EOF without trailing newline
	sse := strings.Join([]string{
		"event: finding",
		`data: {"line":0,`,
		`data: "title":"File-level issue",`,
		`data: "severity":"medium"}`,
		"",
		"event: finding",
		`data: {"line":4,"detail":"Detail-only finding"}`,
		"",
		"event: done",
		`data: {"summary":"eof summary"}`, // no trailing blank line
	}, "\n")

	var got []types.LoryFinding
	resp, err := c.readSSEStream(strings.NewReader(sse), func(f types.LoryFinding) {
		got = append(got, f)
	})
	if err != nil {
		t.Fatalf("readSSEStream failed: %v", err)
	}
	if len(resp.Findings) != 2 || len(got) != 2 {
		t.Fatalf("expected 2 findings (including Line==0 and Detail-only), got resp=%+v cb=%+v", resp.Findings, got)
	}
	if resp.Findings[0].Title != "File-level issue" {
		t.Errorf("unexpected first finding: %+v", resp.Findings[0])
	}
	if resp.Findings[1].Detail != "Detail-only finding" {
		t.Errorf("unexpected second finding: %+v", resp.Findings[1])
	}
	if resp.Summary != "eof summary" {
		t.Errorf("expected EOF done summary 'eof summary', got %q", resp.Summary)
	}
}
