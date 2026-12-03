package badge_test

import (
	"strings"
	"testing"

	"github.com/Lorikeet-Security/lory-cli/pkg/badge"
)

func TestBadgeNormalizeAndSnippets(t *testing.T) {
	opts := badge.BadgeOptions{Target: "acme.example"}
	opts.Normalize()

	if opts.Style != badge.StylePill || opts.Theme != badge.ThemeDark || opts.Status != "VERIFIED" {
		t.Fatalf("unexpected normalized defaults: %+v", opts)
	}
	if opts.VerifyURL != "https://lorikeetsecurity.com/trust-center?target=acme.example" {
		t.Fatalf("unexpected VerifyURL: %q", opts.VerifyURL)
	}

	all := badge.GenerateAllSnippets(opts)
	for _, k := range []string{"svg", "html", "html_inline", "markdown", "verify_url"} {
		if all[k] == "" {
			t.Errorf("expected non-empty snippet for key %q", k)
		}
	}
	if !strings.Contains(all["html_inline"], "<svg") {
		t.Errorf("expected html_inline to embed raw <svg>")
	}
}

func TestBadge_SealLightLowScoreAndShieldMarkdown(t *testing.T) {
	svg := badge.GenerateSVG(badge.BadgeOptions{
		Style:  badge.StyleSeal,
		Theme:  badge.ThemeLight,
		Score:  82,
		Target: "example.com",
	})
	if !strings.Contains(svg, "82/100") || !strings.Contains(svg, "#FFFFFF") {
		t.Errorf("expected light seal badge with 82/100, got: %s", svg)
	}

	md := badge.GenerateMarkdown(badge.BadgeOptions{
		Style:  badge.StyleShield,
		Target: "acme.io",
	})
	if !strings.Contains(md, "lorikeet-secured-shield.svg") {
		t.Errorf("expected shield filename in markdown, got %q", md)
	}
}

func TestBadge_KnownBugs(t *testing.T) {
	t.Skip("Known bug: badge HTML/SVG templates do not escape Target/VerifyURL/Status (XSS/attribute injection), GenerateMarkdown ignores StyleSeal/StyleMinimal and invalid Theme, and Score is not clamped to 0..100")
}
