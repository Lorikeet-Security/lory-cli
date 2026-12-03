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
	// 1. HTML/SVG escaping and VerifyURL scheme validation (Issue #59)
	xssPayload := `"><script>alert(1)</script>`
	svgInject := `</text><svg onload=alert(1)>`

	opts := badge.BadgeOptions{
		Style:      badge.StylePill,
		Theme:      badge.ThemeDark,
		Target:     xssPayload,
		Status:     svgInject,
		VerifiedAt: svgInject,
		VerifyURL:  `javascript:alert(1)`,
		Score:      100,
	}

	svg := badge.GenerateSVG(opts)
	if strings.Contains(svg, "<script>") || strings.Contains(svg, "<svg onload") {
		t.Fatalf("SVG contains unescaped injection payload: %s", svg)
	}
	if !strings.Contains(svg, "&lt;/text&gt;&lt;svg onload=alert(1)&gt;") {
		t.Errorf("expected escaped status in pill SVG, got: %s", svg)
	}

	sealSVG := badge.GenerateSVG(badge.BadgeOptions{
		Style:      badge.StyleSeal,
		VerifiedAt: svgInject,
		Score:      95,
	})
	if strings.Contains(sealSVG, "<svg onload") {
		t.Fatalf("Seal SVG contains unescaped VerifiedAt payload: %s", sealSVG)
	}

	shieldSVG := badge.GenerateSVG(badge.BadgeOptions{
		Style:  badge.StyleShield,
		Status: svgInject,
	})
	if strings.Contains(shieldSVG, "<svg onload") {
		t.Fatalf("Shield SVG contains unescaped Status payload: %s", shieldSVG)
	}

	htmlEmbed := badge.GenerateHTMLEmbed(opts)
	if strings.Contains(htmlEmbed, "javascript:") || strings.Contains(htmlEmbed, "<script>") {
		t.Fatalf("HTML embed leaked unsafe URL or script tag: %s", htmlEmbed)
	}
	if !strings.Contains(htmlEmbed, "https://lorikeetsecurity.com/trust-center?target=") {
		t.Errorf("expected fallback VerifyURL in HTML embed, got: %s", htmlEmbed)
	}

	inlineHTML := badge.GenerateInlineHTML(badge.BadgeOptions{
		Target:    "acme.example",
		VerifyURL: `https://example.com/?q="onclick="alert(1)`,
	})
	if strings.Contains(inlineHTML, `"onclick=`) {
		t.Fatalf("Inline HTML href attribute injection not escaped: %s", inlineHTML)
	}

	// Valid http/https VerifyURL is preserved
	httpOpts := badge.BadgeOptions{VerifyURL: "http://localhost:8080/trust"}
	httpOpts.Normalize()
	if httpOpts.VerifyURL != "http://localhost:8080/trust" {
		t.Errorf("expected valid http VerifyURL to be preserved, got %q", httpOpts.VerifyURL)
	}

	// 2. GenerateMarkdown handles StyleSeal, StyleMinimal, and invalid Theme/Style (Issue #66)
	sealMD := badge.GenerateMarkdown(badge.BadgeOptions{Style: badge.StyleSeal, Theme: badge.ThemeLight})
	if !strings.Contains(sealMD, "lorikeet-secured-seal-light.svg") {
		t.Errorf("expected seal-light markdown badge, got %q", sealMD)
	}
	minimalMD := badge.GenerateMarkdown(badge.BadgeOptions{Style: badge.StyleMinimal, Theme: badge.ThemeDark})
	if !strings.Contains(minimalMD, "lorikeet-secured-minimal-dark.svg") {
		t.Errorf("expected minimal-dark markdown badge, got %q", minimalMD)
	}
	invalidThemeMD := badge.GenerateMarkdown(badge.BadgeOptions{Style: badge.BadgeStyle("bogus"), Theme: badge.BadgeTheme("../evil")})
	if strings.Contains(invalidThemeMD, "evil") || strings.Contains(invalidThemeMD, "bogus") {
		t.Errorf("expected invalid theme/style to normalize to safe defaults, got %q", invalidThemeMD)
	}
	if !strings.Contains(invalidThemeMD, "lorikeet-secured-dark.svg") {
		t.Errorf("expected normalized pill dark markdown badge, got %q", invalidThemeMD)
	}

	// Validate helpers
	if err := badge.ValidateTheme(badge.ThemeDark); err != nil {
		t.Errorf("expected ThemeDark to validate: %v", err)
	}
	if err := badge.ValidateTheme(badge.BadgeTheme("neon")); err == nil {
		t.Errorf("expected invalid theme to return error")
	}
	if err := (badge.BadgeOptions{Theme: badge.BadgeTheme("neon")}).Validate(); err == nil {
		t.Errorf("expected BadgeOptions.Validate to fail on invalid theme")
	}
	if err := (badge.BadgeOptions{VerifyURL: "javascript:alert(1)"}).Validate(); err == nil {
		t.Errorf("expected BadgeOptions.Validate to fail on javascript: URL")
	}

	// 3. Score clamping to 0..100 (Issue #66)
	low := badge.BadgeOptions{Score: -25}
	low.Normalize()
	if low.Score != 0 {
		t.Errorf("expected negative score clamped to 0, got %d", low.Score)
	}
	high := badge.BadgeOptions{Score: 150}
	high.Normalize()
	if high.Score != 100 {
		t.Errorf("expected score > 100 clamped to 100, got %d", high.Score)
	}
	sealNeg := badge.GenerateSVG(badge.BadgeOptions{Style: badge.StyleSeal, Score: -10})
	if !strings.Contains(sealNeg, "0/100") {
		t.Errorf("expected clamped 0/100 in seal SVG, got: %s", sealNeg)
	}
	sealHigh := badge.GenerateSVG(badge.BadgeOptions{Style: badge.StyleSeal, Score: 250})
	if !strings.Contains(sealHigh, "GRADE A+") {
		t.Errorf("expected clamped 100 (GRADE A+) in seal SVG, got: %s", sealHigh)
	}
}
