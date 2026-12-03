package cmd

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/Lorikeet-Security/lory-cli/pkg/auth"
	"github.com/Lorikeet-Security/lory-cli/pkg/tui"
)

func RunAuth(args []string) error {
	if len(args) == 0 {
		return RunLogin([]string{})
	}

	sub := args[0]
	switch sub {
	case "--help", "-h", "help":
		fmt.Println("Usage: lory auth <subcommand> [flags]")
		fmt.Println()
		fmt.Println("Subcommands:")
		fmt.Println("  login   Authenticate via Talon SSO or --api-key")
		fmt.Println("  logout  Clear active session credentials")
		fmt.Println("  whoami  Inspect current Talon session and active token source")
		fmt.Println("  status  Alias for whoami")
		return nil
	case "login":
		return RunLogin(args[1:])
	case "logout":
		return RunLogout(args[1:])
	case "whoami", "status":
		return RunWhoami(args[1:])
	default:
		return fmt.Errorf("unknown auth subcommand: %s (choose login, logout, whoami, status)", sub)
	}
}

func RunLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	baseURLFlag := fs.String("base-url", auth.DefaultPlatformURL, "Lorikeet Security platform base URL")
	apiKeyFlag := fs.String("api-key", "", "Lorikeet API Key for headless/automated authentication")
	clientIDFlag := fs.String("client-id", auth.DefaultClientID, "OAuth client ID")
	authURLFlag := fs.String("auth-url", auth.TalonOAuthAuthURL, "Talon OAuth authorize URL")
	tokenURLFlag := fs.String("token-url", auth.TalonOAuthTokenURL, "Talon OAuth token URL")
	portFlag := fs.Int("port", auth.DefaultSSOPort, "Local callback port for browser OAuth flow")
	if err := parseFlagsReordered(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	tui.PrintBanner()

	if *apiKeyFlag != "" {
		tui.Spin("Validating Lorikeet credentials with Talon...", 300)
		creds, err := auth.LoginWithAPIKeyWithBaseURL(*baseURLFlag, *apiKeyFlag)
		if err != nil {
			return fmt.Errorf("failed to authenticate with API key: %w", err)
		}
		fmt.Printf("\n%s✔ Successfully authenticated via API Key!%s\n", tui.ColorGreen, tui.ColorReset)
		fmt.Printf("  Org:  %s (%s)\n", creds.OrgName, creds.OrgID)
		fmt.Printf("  User: %s\n\n", creds.UserEmail)
		return nil
	}

	// Interactive browser Talon OAuth flow
	fmt.Println("Initiating Talon OAuth Authorize connection...")
	creds, err := auth.LoginSSO(*portFlag, *clientIDFlag, *authURLFlag, *tokenURLFlag)
	if err != nil {
		return fmt.Errorf("OAuth authorization failed: %w", err)
	}

	fmt.Printf("\n%s✔ Logged in as %s (%s)%s\n", tui.ColorGreen, creds.UserEmail, creds.OrgName, tui.ColorReset)
	fmt.Printf("  Method: %s\n", creds.AuthMethod)
	fmt.Printf("  Credentials securely saved to ~/.lorikeet/credentials.json\n\n")
	return nil
}

func RunLogout(args []string) error {
	fs := flag.NewFlagSet("logout", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: lory logout\n\nClear active session credentials and stored access token.\n")
		fs.PrintDefaults()
	}
	if err := parseFlagsReordered(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	if err := auth.ClearCredentials(); err != nil {
		return fmt.Errorf("failed to clear credentials: %w", err)
	}
	fmt.Printf("%s✔ Successfully logged out of Lorikeet Talon.%s\n", tui.ColorGreen, tui.ColorReset)
	return nil
}

func RunWhoami(args []string) error {
	fs := flag.NewFlagSet("whoami", flag.ContinueOnError)
	formatFlag := fs.String("format", "table", "Output format: table, json")
	if err := parseFlagsReordered(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	format := strings.ToLower(strings.TrimSpace(*formatFlag))
	if format != "table" && format != "json" {
		return fmt.Errorf("unsupported format %q (choose table or json)", *formatFlag)
	}

	creds, source, err := auth.LoadEffectiveCredentials()
	tok, tokSource := auth.GetTokenWithSource()
	if source == "" && tokSource != "" {
		source = tokSource
	}

	if err != nil {
		if format == "json" {
			data, marshalErr := json.MarshalIndent(map[string]interface{}{
				"authenticated": false,
			}, "", "  ")
			if marshalErr != nil {
				return marshalErr
			}
			fmt.Println(string(data))
			return nil
		}
		fmt.Printf("%s✗ Not logged in.%s Run 'lory login' or set LORIKEET_API_KEY\n", tui.ColorYellow, tui.ColorReset)
		return nil
	}

	if format == "json" {
		payload := map[string]interface{}{
			"authenticated": true,
			"user_email":    creds.UserEmail,
			"org_name":      creds.OrgName,
			"org_id":        creds.OrgID,
			"auth_method":   creds.AuthMethod,
			"source":        source,
			"has_token":     tok != "",
		}
		if tokSource != "" {
			payload["token_source"] = tokSource
		}
		data, marshalErr := json.MarshalIndent(payload, "", "  ")
		if marshalErr != nil {
			return marshalErr
		}
		fmt.Println(string(data))
		return nil
	}

	tui.PrintBanner()
	fmt.Printf("%sActive Lorikeet Session:%s\n", tui.ColorBold, tui.ColorReset)
	fmt.Printf("  User:        %s\n", creds.UserEmail)
	fmt.Printf("  Org:         %s (%s)\n", creds.OrgName, creds.OrgID)
	fmt.Printf("  Auth Method: %s\n", creds.AuthMethod)
	if source != "" {
		fmt.Printf("  Source:      %s\n", source)
	}
	fmt.Printf("  Session:     Active (Synced with Talon Graph)\n\n")
	return nil
}
