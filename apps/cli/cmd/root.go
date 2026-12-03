package cmd

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/Lorikeet-Security/lory-cli/pkg/mcp"
	"github.com/Lorikeet-Security/lory-cli/pkg/tui"
)

const Version = "1.3.0"

// PrintHelp renders the CLI usage, command catalog, and flag reference.
func PrintHelp() {
	tui.PrintBanner()
	fmt.Printf("%sUSAGE:%s\n", tui.ColorBold, tui.ColorReset)
	fmt.Println("  lory <command> [arguments] [flags]")
	fmt.Println()
	fmt.Printf("%sCOMMANDS:%s\n", tui.ColorBold, tui.ColorReset)
	fmt.Printf("  %-24s %s\n", "login", "Authenticate interactively via Talon SSO or with API key")
	fmt.Printf("  %-24s %s\n", "logout", "Clear active session credentials")
	fmt.Printf("  %-24s %s\n", "whoami, status", "Inspect current Talon session and active token source")
	fmt.Printf("  %-24s %s\n", "auth [login|logout|...]", "Manage Lorikeet authentication state")
	fmt.Printf("  %-24s %s\n", "review [path...]", "Run Lory AI code review on files or directories")
	fmt.Printf("  %-24s %s\n", "scan <path|url>", "Review code or run PTaaS web security scan against URL")
	fmt.Printf("  %-24s %s\n", "fix [path...]", "Review code and automatically apply suggested fixes")
	fmt.Printf("  %-24s %s\n", "diff [git-args...]", "Review only changed files in current git diff")
	fmt.Printf("  %-24s %s\n", "chat", "Start interactive security REPL session")
	fmt.Printf("  %-24s %s\n", "retest <finding-id>", "1-click replay test to verify if a patch resolved a finding")
	fmt.Printf("  %-24s %s\n", "findings", "Stream active, verified vulnerabilities and triage state")
	fmt.Printf("  %-24s %s\n", "export", "Generate SARIF 2.1.0, JSON, PDF, badge, or SOC 2 packs")
	fmt.Printf("  %-24s %s\n", "badge [target]", "Generate 'Secured by Lorikeet Security' badge for footers")
	fmt.Printf("  %-24s %s\n", "token [set|clear|show]", "Manage Lorikeet/Lory access token for higher rate limits")
	fmt.Printf("  %-24s %s\n", "mcp serve", "Launch Model Context Protocol stdio server for Claude Code & Cursor")
	fmt.Printf("  %-24s %s\n", "request-review <id>", "Instructions for escalating finding to Lorikeet human team")
	fmt.Printf("  %-24s %s\n", "version", "Show CLI version information")
	fmt.Printf("  %-24s %s\n", "help", "Show this help screen")
	fmt.Println()
	fmt.Printf("%sFLAGS:%s\n", tui.ColorBold, tui.ColorReset)
	fmt.Println("  --api-key <key>        Lorikeet API Key for headless/automated authentication")
	fmt.Println("  --port <port>          Local callback port for Talon SSO flow (default: 54321)")
	fmt.Println("  --fix                  Automatically apply suggested fixes to source files")
	fmt.Println("  --stream               Stream findings in real-time as they arrive (default: true)")
	fmt.Println("  --min-severity <level> Minimum severity to report (info, low, medium, high, critical; default: low)")
	fmt.Println("  --fail-on <level>      Exit non-zero on findings >= level (none, info, low, medium, high, critical)")
	fmt.Println("  --max-lines <lines>    Maximum source file lines to analyze per file (default: 1500)")
	fmt.Println("  --insecure             Skip TLS certificate verification on web scan / retest")
	fmt.Println("  --cached, --staged     Review staged git index changes when running lory diff")
	fmt.Println("  --base-url <url>       Lorikeet Security platform base URL (default: https://lorikeetsecurity.com)")
	fmt.Println("  --token <token>        Lory access token (or set LORIKEET_TOKEN env var)")
	fmt.Println("  --format <format>      Output format: table, text, json, mcp (review/diff/scan/findings);")
	fmt.Println("                         sarif, json, soc2, pdf, badge (export); all, html, markdown, svg (badge)")
	fmt.Println("  --output-mcp           Alias for --format mcp")
	fmt.Println("  --help, -h             Show help for the command")
	fmt.Println()
	fmt.Printf("%sLEARN MORE:%s\n", tui.ColorBold, tui.ColorReset)
	fmt.Println("  Lorikeet Security: https://lorikeetsecurity.com")
	fmt.Println()
}

// RunMCP handles `lory mcp [serve]`.
func RunMCP(args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: lory mcp serve\n\nLaunch Model Context Protocol stdio server for Claude Code & Cursor.\n")
		fs.PrintDefaults()
	}
	if err := parseFlagsReordered(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	pos := fs.Args()
	if len(pos) > 0 && pos[0] != "serve" {
		return fmt.Errorf("unknown mcp subcommand: %s (use 'lory mcp serve')", pos[0])
	}
	if len(pos) > 1 {
		return fmt.Errorf("unexpected argument %q (usage: lory mcp serve)", pos[1])
	}

	return mcp.ServeMCP()
}

// RunVersion prints CLI version information and honors --help / -h.
func RunVersion(args []string) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: lory version\n\nShow CLI version information.\n")
		fs.PrintDefaults()
	}
	if err := parseFlagsReordered(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	fmt.Printf("lory version %s (Lorikeet Security AI Reviewer)\n", Version)
	return nil
}

// RunHelp displays the top-level CLI help screen.
func RunHelp(args []string) error {
	fs := flag.NewFlagSet("help", flag.ContinueOnError)
	fs.Usage = func() {
		PrintHelp()
	}
	if err := parseFlagsReordered(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	PrintHelp()
	return nil
}

// Execute dispatches CLI arguments (excluding argv[0]) and returns an exit code.
func Execute(args []string) int {
	tui.RefreshColors()

	if len(args) == 0 {
		PrintHelp()
		return 0
	}

	command := args[0]
	subArgs := args[1:]

	var err error
	switch command {
	case "login":
		err = RunLogin(subArgs)
	case "logout":
		err = RunLogout(subArgs)
	case "whoami", "status":
		err = RunWhoami(subArgs)
	case "auth":
		err = RunAuth(subArgs)
	case "review":
		err = RunReview(subArgs)
	case "scan":
		err = RunScan(subArgs)
	case "fix":
		err = RunFix(subArgs)
	case "diff":
		err = RunDiff(subArgs)
	case "chat":
		err = RunChat(subArgs)
	case "retest":
		err = RunRetest(subArgs)
	case "findings":
		err = RunFindings(subArgs)
	case "export":
		err = RunExport(subArgs)
	case "badge":
		err = RunBadge(subArgs)
	case "request-review":
		err = RunRequestReview(subArgs)
	case "token":
		err = RunToken(subArgs)
	case "mcp":
		err = RunMCP(subArgs)
	case "version", "-v", "--version":
		err = RunVersion(subArgs)
	case "help", "--help", "-h":
		err = RunHelp(subArgs)
	default:
		// If first arg looks like a file, directory or URL, treat as `lory scan <arg>`
		if _, statErr := os.Stat(command); statErr == nil || command == "." || IsWebTarget(command) {
			err = RunScan(args)
		} else {
			fmt.Fprintf(os.Stderr, "%sError: unknown command '%s'%s\n\n", tui.ColorRed, command, tui.ColorReset)
			PrintHelp()
			return 1
		}
	}

	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(os.Stderr, "\n%sError:%s %v\n", tui.ColorRed, tui.ColorReset, err)
		return 1
	}

	return 0
}
