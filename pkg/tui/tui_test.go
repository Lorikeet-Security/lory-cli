package tui

import (
	"io"
	"os"
	"strings"
	"testing"
)

func captureStdout(t *testing.T, f func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	f()
	w.Close()
	os.Stdout = old
	out, _ := io.ReadAll(r)
	return string(out)
}

func TestPLGUpsellBoxRowsLineUp(t *testing.T) {
	cases := []struct {
		name     string
		findings int
		authed   bool
	}{
		{"anonymous", 4, false},
		{"authed with findings", 4, true},
		{"authed clean", 0, true},
	}
	for _, c := range cases {
		out := captureStdout(t, func() { RenderPLGUpsell(c.findings, c.authed, ".") })
		var rows []string
		for _, l := range strings.Split(out, "\n") {
			if strings.TrimSpace(l) != "" {
				rows = append(rows, l)
			}
		}
		if len(rows) < 3 {
			t.Fatalf("%s: box has %d rows", c.name, len(rows))
		}
		want := visibleWidth(rows[0])
		for _, r := range rows {
			if got := visibleWidth(r); got != want {
				t.Errorf("%s: row %q is %d columns, want %d", c.name, ansiEscape.ReplaceAllString(r, ""), got, want)
			}
		}
	}
}

func TestPLGUpsellAnonymousPointsAtRealLoginAndFreeSignup(t *testing.T) {
	body := strings.Join(plgUpsellLines(4, false), "\n")
	if strings.Contains(body, "lory auth login") {
		t.Error("upsell tells users to run `lory auth login`, which is not a command")
	}
	if !strings.Contains(body, "lory login") {
		t.Error("upsell does not mention `lory login`")
	}
	if !strings.Contains(body, TalonFreeSignupURL) {
		t.Errorf("upsell does not link to %s", TalonFreeSignupURL)
	}
}

func TestVisibleWidthIgnoresANSI(t *testing.T) {
	if got := visibleWidth("\033[1mabc\033[0m"); got != 3 {
		t.Fatalf("visibleWidth = %d, want 3", got)
	}
	if got := visibleWidth(ColorBold + "abc" + ColorReset); got != 3 {
		t.Fatalf("visibleWidth = %d, want 3", got)
	}
}
