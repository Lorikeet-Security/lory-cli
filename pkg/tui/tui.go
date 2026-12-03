package tui

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Lorikeet-Security/lory-cli/pkg/types"
)

const (
	ansiReset   = "\033[0m"
	ansiBold    = "\033[1m"
	ansiDim     = "\033[2m"
	ansiRed     = "\033[31m"
	ansiGreen   = "\033[32m"
	ansiYellow  = "\033[33m"
	ansiBlue    = "\033[34m"
	ansiMagenta = "\033[35m"
	ansiCyan    = "\033[36m"
	ansiWhite   = "\033[37m"
	ansiGray    = "\033[90m"
)

var (
	ColorReset   string
	ColorBold    string
	ColorDim     string
	ColorRed     string
	ColorGreen   string
	ColorYellow  string
	ColorBlue    string
	ColorMagenta string
	ColorCyan    string
	ColorWhite   string
	ColorGray    string
)

func init() {
	RefreshColors()
}

// IsInteractive reports whether stdout is attached to an interactive terminal
// and not running under CI or a dumb terminal.
func IsInteractive() bool {
	if os.Getenv("CI") != "" || strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return false
	}
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

// IsColorEnabled reports whether ANSI color output should be emitted.
func IsColorEnabled() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	return IsInteractive()
}

// RefreshColors updates exported Color* variables according to IsColorEnabled().
func RefreshColors() {
	if IsColorEnabled() {
		ColorReset = ansiReset
		ColorBold = ansiBold
		ColorDim = ansiDim
		ColorRed = ansiRed
		ColorGreen = ansiGreen
		ColorYellow = ansiYellow
		ColorBlue = ansiBlue
		ColorMagenta = ansiMagenta
		ColorCyan = ansiCyan
		ColorWhite = ansiWhite
		ColorGray = ansiGray
		return
	}
	ColorReset = ""
	ColorBold = ""
	ColorDim = ""
	ColorRed = ""
	ColorGreen = ""
	ColorYellow = ""
	ColorBlue = ""
	ColorMagenta = ""
	ColorCyan = ""
	ColorWhite = ""
	ColorGray = ""
}

// Color returns the ANSI sequence when colors are enabled, or an empty string otherwise.
func Color(code string) string {
	if !IsColorEnabled() {
		return ""
	}
	return code
}

// Style wraps text in the given ANSI code and reset sequence when colors are enabled.
func Style(code, text string) string {
	if !IsColorEnabled() || code == "" {
		return text
	}
	return code + text + ansiReset
}

// StripANSI removes ANSI escape sequences from s.
func StripANSI(s string) string {
	return ansiEscape.ReplaceAllString(s, "")
}

func PrintBanner() {
	cCyan := Color(ansiCyan)
	cBold := Color(ansiBold)
	cDim := Color(ansiDim)
	cGreen := Color(ansiGreen)
	cGray := Color(ansiGray)
	cReset := Color(ansiReset)

	banner := `
 _        ___   ____  __   __
| |      / _ \ |  _ \ \ \ / /  ` + cCyan + cBold + `LORIKEET SECURITY` + cReset + `
| |     | | | || |_) | \ V /   ` + cDim + `AI Security Analyst & PTaaS Platform` + cReset + `
| |___  | |_| ||  _ <   | |    ` + cGreen + `Lory Review & Web Security Scanner` + cReset + `
|_____|  \___/ |_| \_\  |_|    ` + cGray + `v1.3.0` + cReset + `
`
	fmt.Println(banner)
}

func SeverityBadge(s types.Severity) string {
	cBold := Color(ansiBold)
	cReset := Color(ansiReset)
	switch strings.ToLower(string(s)) {
	case "critical":
		return fmt.Sprintf("%s%s[CRITICAL]%s", Color(ansiRed), cBold, cReset)
	case "high":
		return fmt.Sprintf("%s%s[ HIGH ]%s", Color(ansiRed), cBold, cReset)
	case "medium":
		return fmt.Sprintf("%s%s[MEDIUM]%s", Color(ansiYellow), cBold, cReset)
	case "low":
		return fmt.Sprintf("%s%s[ LOW  ]%s", Color(ansiBlue), cBold, cReset)
	default:
		return fmt.Sprintf("%s%s[ INFO ]%s", Color(ansiGray), cBold, cReset)
	}
}

func StatusBadge(s types.FindingStatus) string {
	cBold := Color(ansiBold)
	cReset := Color(ansiReset)
	switch s {
	case types.StatusVerified:
		return fmt.Sprintf("%s%s● VERIFIED%s", Color(ansiRed), cBold, cReset)
	case types.StatusResolved:
		return fmt.Sprintf("%s%s✔ RESOLVED%s", Color(ansiGreen), cBold, cReset)
	case types.StatusRetesting:
		return fmt.Sprintf("%s%s↻ RETESTING%s", Color(ansiYellow), cBold, cReset)
	default:
		return fmt.Sprintf("%s%s○ OPEN%s", Color(ansiCyan), cBold, cReset)
	}
}

func RenderFindingCard(f types.VulnerabilityFinding) {
	width := 76
	divider := strings.Repeat("─", width)
	cCyan := Color(ansiCyan)
	cBold := Color(ansiBold)
	cYellow := Color(ansiYellow)
	cWhite := Color(ansiWhite)
	cDim := Color(ansiDim)
	cGreen := Color(ansiGreen)
	cReset := Color(ansiReset)

	fmt.Printf("\n%s%s%s\n", cCyan, divider, cReset)
	fmt.Printf(" %s  %s%s%s (%s)\n", SeverityBadge(f.Severity), cBold, f.Title, cReset, f.ID)
	fmt.Printf(" Status:     %s   CVSS: %s%.1f%s   CWE: %s%s%s\n",
		StatusBadge(f.Status), cYellow, f.CVSS, cReset, cCyan, f.CWE, cReset)
	fmt.Printf(" Location:   %s%s %s%s (Line %d)\n", cWhite, f.Method, f.Route, cReset, f.SourceLine)
	fmt.Printf(" Source:     %s%s%s\n", cDim, f.SourceFile, cReset)
	fmt.Printf("\n %sExploit Synthesis PoC:%s\n", cBold, cReset)
	fmt.Printf("   %s%s%s\n", cYellow, f.PoCCommand, cReset)
	fmt.Printf("\n %sRemediation Guidance:%s\n", cGreen, cReset)
	fmt.Printf("   %s\n", f.Remediation)
	fmt.Printf("%s%s%s\n", cCyan, divider, cReset)
}

func RenderLoryFinding(f types.LoryFinding, index int) {
	cCyan := Color(ansiCyan)
	cBold := Color(ansiBold)
	cDim := Color(ansiDim)
	cWhite := Color(ansiWhite)
	cGreen := Color(ansiGreen)
	cYellow := Color(ansiYellow)
	cReset := Color(ansiReset)

	fmt.Printf("\n%s#%d  %s %s%s%s", cCyan, index, SeverityBadge(f.Severity), cBold, f.Title, cReset)
	if f.CWE != "" {
		fmt.Printf(" (%s%s%s)", cCyan, f.CWE, cReset)
	}
	fmt.Println()

	loc := fmt.Sprintf("%s:%d", f.FilePath, f.Line)
	if f.EndLine > f.Line {
		loc = fmt.Sprintf("%s:%d-%d", f.FilePath, f.Line, f.EndLine)
	}
	fmt.Printf("    %sLocation:%s   %s%s%s (confidence: %s)\n", cDim, cReset, cWhite, loc, cReset, f.Confidence)

	if f.Detail != "" {
		fmt.Printf("    %sDetail:%s     %s\n", cDim, cReset, f.Detail)
	}

	if f.Fix != "" {
		fmt.Printf("    %sQuick Fix:%s  %s%s%s\n", cGreen, cReset, cYellow, strings.TrimSpace(f.Fix), cReset)
		if f.FixNote != "" {
			fmt.Printf("    %sNote:%s       %s\n", cDim, cReset, f.FixNote)
		}
	}
}

func RenderWebScanResult(res *types.WebScanResult) {
	cBold := Color(ansiBold)
	cCyan := Color(ansiCyan)
	cRed := Color(ansiRed)
	cGreen := Color(ansiGreen)
	cYellow := Color(ansiYellow)
	cBlue := Color(ansiBlue)
	cDim := Color(ansiDim)
	cReset := Color(ansiReset)

	fmt.Printf("\n%s=== Web Security Scan Results ===%s\n", cBold, cReset)
	fmt.Printf("Target:     %s%s%s\n", cCyan, res.Target, cReset)
	fmt.Printf("Scanned At: %s\n", res.ScannedAt)

	// Score badge
	scoreColor := cRed
	if res.Score >= 80 {
		scoreColor = cGreen
	} else if res.Score >= 50 {
		scoreColor = cYellow
	}
	fmt.Printf("Security Score: %s%s%d / 100%s\n\n", scoreColor, cBold, res.Score, cReset)

	for _, cat := range res.Categories {
		fmt.Printf("%s%s%s\n", cBold, cat.Name, cReset)
		for _, chk := range cat.Checks {
			icon := fmt.Sprintf("%s✔%s", cGreen, cReset)
			if chk.Status == "fail" {
				icon = fmt.Sprintf("%s✗%s", cRed, cReset)
			} else if chk.Status == "warn" {
				icon = fmt.Sprintf("%s!%s", cYellow, cReset)
			} else if chk.Status == "info" {
				icon = fmt.Sprintf("%si%s", cBlue, cReset)
			}
			fmt.Printf("  %s %-32s %s%s%s\n", icon, chk.Name, cDim, chk.Detail, cReset)
		}
		fmt.Println()
	}
}

// Spin prints the status completion line immediately without artificial sleep.
func Spin(msg string, _ time.Duration) {
	if !IsInteractive() {
		fmt.Printf("✔ %s\n", msg)
		return
	}
	fmt.Printf("%s✔%s %s\n", Color(ansiGreen), Color(ansiReset), msg)
}

// SpinWhile runs fn while rendering an animated spinner on interactive TTYs,
// or prints clean start/completion status lines in non-interactive environments.
func SpinWhile(msg string, fn func()) {
	if fn == nil {
		Spin(msg, 0)
		return
	}
	if !IsInteractive() {
		fmt.Printf("%s...\n", msg)
		fn()
		fmt.Printf("✔ %s\n", msg)
		return
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()

	frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	ticker := time.NewTicker(80 * time.Millisecond)
	defer ticker.Stop()

	i := 0
	cCyan := Color(ansiCyan)
	cReset := Color(ansiReset)
	fmt.Printf("\r%s%s%s %s", cCyan, frames[0], cReset, msg)
	for {
		select {
		case <-done:
			fmt.Printf("\r%s✔%s %s\n", Color(ansiGreen), cReset, msg)
			return
		case <-ticker.C:
			i++
			fmt.Printf("\r%s%s%s %s", cCyan, frames[i%len(frames)], cReset, msg)
		}
	}
}

// TalonFreeSignupURL is where unauthenticated users are sent to open a $0 Talon workspace.
const TalonFreeSignupURL = "https://lorikeetsecurity.com/talon/signup?tier=free"

var ansiEscape = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// visibleWidth is the number of terminal columns s occupies once ANSI colour codes are removed.
func visibleWidth(s string) int {
	return utf8.RuneCountInString(ansiEscape.ReplaceAllString(s, ""))
}

// plgUpsellLines returns the content rows of the upsell box, without borders.
func plgUpsellLines(findingCount int, isAuthed bool) []string {
	cBold := Color(ansiBold)
	cWhite := Color(ansiWhite)
	cYellow := Color(ansiYellow)
	cGreen := Color(ansiGreen)
	cCyan := Color(ansiCyan)
	cReset := Color(ansiReset)

	header := "  " + cBold + cWhite + "LORIKEET TALON PTaaS" + cReset + " - Automated Security & Auditor Attestation"
	lines := []string{header, ""}

	switch {
	case !isAuthed:
		lines = append(lines,
			"  * "+cBold+"1-Click GitHub PR Fixes"+cReset+": Automatically open verified remediation PRs",
			"  * "+cBold+"99.8% Human Attestation"+cReset+": OSCP-signed letters for SOC 2 & ISO 27001",
			"  * "+cBold+"Continuous MCP Sync"+cReset+": Stream real-time findings to Cursor & Claude Code",
			"",
			"  "+cYellow+"Connect your free workspace (no credit card):"+cReset,
			"    $ "+cGreen+"lory login"+cReset,
			"    or sign up at: "+cCyan+TalonFreeSignupURL+cReset,
		)
	case findingCount > 0:
		lines = append(lines,
			"  * "+cBold+"Sync to Dashboard"+cReset+": View full finding AST & attack graphs online",
			"  * "+cBold+"Request Human Retest"+cReset+": Run "+cCyan+"lory request-review <id>"+cReset+" for senior triage",
			"  * "+cBold+"Full PTaaS Programs"+cReset+": Continuous Lory AI starting at $165/mo",
			"",
			"  Manage findings online: "+cCyan+"https://lorikeetsecurity.com/talon/dashboard"+cReset,
		)
	default:
		lines = append(lines,
			"  * "+cGreen+"Clean Code Audit!"+cReset+" Embed a live verified security badge in README:",
			"    $ "+cGreen+"lory badge markdown"+cReset,
			"  * Add continuous blocking gates in GitHub Actions:",
			"    See: "+cCyan+"https://lorikeetsecurity.com/talon/dashboard/mcp-docs"+cReset,
		)
	}
	return lines
}

// RenderPLGUpsell outputs a high-converting terminal attribution box upon scan completion.
// Each row is padded to the widest row's visible width so the right border lines up.
func RenderPLGUpsell(findingCount int, isAuthed bool, target string) {
	lines := plgUpsellLines(findingCount, isAuthed)
	cCyan := Color(ansiCyan)
	cReset := Color(ansiReset)

	inner := 0
	for _, l := range lines {
		if w := visibleWidth(l); w > inner {
			inner = w
		}
	}
	inner += 2

	border := cCyan + "+" + strings.Repeat("-", inner) + "+" + cReset

	fmt.Println()
	fmt.Println(border)
	for _, l := range lines {
		pad := strings.Repeat(" ", inner-visibleWidth(l))
		fmt.Printf("%s|%s%s%s%s|%s\n", cCyan, cReset, l, pad, cCyan, cReset)
	}
	fmt.Printf("%s\n\n", border)
}
