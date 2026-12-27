package badge

import (
	"strings"
	"testing"
)

func TestGenerateSVG_DefaultPill(t *testing.T) {
	opts := DefaultOptions()
	svg := GenerateSVG(opts)

	if !strings.Contains(svg, "<svg") {
		t.Errorf("expected SVG root tag, got %s", svg)
	}
	if !strings.Contains(svg, "Lorikeet Security") {
		t.Errorf("expected brand text, got %s", svg)
	}
	if !strings.Contains(svg, "SECURED BY") {
		t.Errorf("expected 'SECURED BY' label, got %s", svg)
	}
	if !strings.Contains(svg, "VERIFIED") {
		t.Errorf("expected status 'VERIFIED', got %s", svg)
	}
}

func TestGenerateSVG_Styles(t *testing.T) {
	styles := []BadgeStyle{StylePill, StyleShield, StyleSeal, StyleMinimal}

	for _, style := range styles {
		opts := BadgeOptions{
			Style:  style,
			Target: "example.com",
			Score:  95,
		}
		svg := GenerateSVG(opts)
		if !strings.Contains(svg, "<svg") || !strings.Contains(svg, "</svg>") {
			t.Errorf("style %s did not generate valid svg", style)
		}
	}
}

func TestGenerateSVG_Themes(t *testing.T) {
	darkOpts := BadgeOptions{Theme: ThemeDark}
	darkSVG := GenerateSVG(darkOpts)
	if !strings.Contains(darkSVG, "#0A1628") {
		t.Errorf("expected dark theme background")
	}

	lightOpts := BadgeOptions{Theme: ThemeLight}
	lightSVG := GenerateSVG(lightOpts)
	if !strings.Contains(strings.ToUpper(lightSVG), "#FFFFFF") {
		t.Errorf("expected light theme background")
	}
}

func TestGenerateHTMLEmbed(t *testing.T) {
	opts := BadgeOptions{
		Target: "acme-corp.com",
	}
	html := GenerateHTMLEmbed(opts)

	if !strings.Contains(html, "<a href=") {
		t.Errorf("expected anchor tag in html embed")
	}
	if !strings.Contains(html, "data:image/svg+xml;base64,") {
		t.Errorf("expected base64 data uri in html embed")
	}
	if !strings.Contains(html, "https://lorikeetsecurity.com/trust-center") {
		t.Errorf("expected normalized verification URL in html embed")
	}
}

func TestGenerateMarkdown(t *testing.T) {
	opts := BadgeOptions{
		Theme: ThemeDark,
	}
	md := GenerateMarkdown(opts)
	if !strings.Contains(md, "[![Secured by Lorikeet Security]") {
		t.Errorf("expected markdown image link format, got %s", md)
	}
}

func TestBadgeNormalizeAndSnippets(t *testing.T) {
	opts := BadgeOptions{Target: "acme.example"}
	opts.Normalize()

	if opts.Style != StylePill || opts.Theme != ThemeDark || opts.Status != "VERIFIED" {
		t.Fatalf("unexpected normalized defaults: %+v", opts)
	}
	if opts.VerifyURL != "https://lorikeetsecurity.com/trust-center?target=acme.example" {
		t.Fatalf("unexpected VerifyURL: %q", opts.VerifyURL)
	}

	all := GenerateAllSnippets(opts)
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
	svg := GenerateSVG(BadgeOptions{
		Style:  StyleSeal,
		Theme:  ThemeLight,
		Score:  82,
		Target: "example.com",
	})
	if !strings.Contains(svg, "82/100") || !strings.Contains(svg, "#FFFFFF") {
		t.Errorf("expected light seal badge with 82/100, got: %s", svg)
	}

	md := GenerateMarkdown(BadgeOptions{
		Style:  StyleShield,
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

	opts := BadgeOptions{
		Style:      StylePill,
		Theme:      ThemeDark,
		Target:     xssPayload,
		Status:     svgInject,
		VerifiedAt: svgInject,
		VerifyURL:  `javascript:alert(1)`,
		Score:      100,
	}

	svg := GenerateSVG(opts)
	if strings.Contains(svg, "<script>") || strings.Contains(svg, "<svg onload") {
		t.Fatalf("SVG contains unescaped injection payload: %s", svg)
	}
	if !strings.Contains(svg, "&lt;/text&gt;&lt;svg onload=alert(1)&gt;") {
		t.Errorf("expected escaped status in pill SVG, got: %s", svg)
	}

	sealSVG := GenerateSVG(BadgeOptions{
		Style:      StyleSeal,
		VerifiedAt: svgInject,
		Score:      95,
	})
	if strings.Contains(sealSVG, "<svg onload") {
		t.Fatalf("Seal SVG contains unescaped VerifiedAt payload: %s", sealSVG)
	}

	shieldSVG := GenerateSVG(BadgeOptions{
		Style:  StyleShield,
		Status: svgInject,
	})
	if strings.Contains(shieldSVG, "<svg onload") {
		t.Fatalf("Shield SVG contains unescaped Status payload: %s", shieldSVG)
	}

	htmlEmbed := GenerateHTMLEmbed(opts)
	if strings.Contains(htmlEmbed, "javascript:") || strings.Contains(htmlEmbed, "<script>") {
		t.Fatalf("HTML embed leaked unsafe URL or script tag: %s", htmlEmbed)
	}
	if !strings.Contains(htmlEmbed, "https://lorikeetsecurity.com/trust-center?target=") {
		t.Errorf("expected fallback VerifyURL in HTML embed, got: %s", htmlEmbed)
	}

	inlineHTML := GenerateInlineHTML(BadgeOptions{
		Target:    "acme.example",
		VerifyURL: `https://example.com/?q="onclick="alert(1)`,
	})
	if strings.Contains(inlineHTML, `"onclick=`) {
		t.Fatalf("Inline HTML href attribute injection not escaped: %s", inlineHTML)
	}

	// Valid http/https VerifyURL is preserved
	httpOpts := BadgeOptions{VerifyURL: "http://localhost:8080/trust"}
	httpOpts.Normalize()
	if httpOpts.VerifyURL != "http://localhost:8080/trust" {
		t.Errorf("expected valid http VerifyURL to be preserved, got %q", httpOpts.VerifyURL)
	}

	// 2. GenerateMarkdown handles StyleSeal, StyleMinimal, and invalid Theme/Style (Issue #66)
	sealMD := GenerateMarkdown(BadgeOptions{Style: StyleSeal, Theme: ThemeLight})
	if !strings.Contains(sealMD, "lorikeet-secured-seal-light.svg") {
		t.Errorf("expected seal-light markdown badge, got %q", sealMD)
	}
	minimalMD := GenerateMarkdown(BadgeOptions{Style: StyleMinimal, Theme: ThemeDark})
	if !strings.Contains(minimalMD, "lorikeet-secured-minimal-dark.svg") {
		t.Errorf("expected minimal-dark markdown badge, got %q", minimalMD)
	}
	invalidThemeMD := GenerateMarkdown(BadgeOptions{Style: BadgeStyle("bogus"), Theme: BadgeTheme("../evil")})
	if strings.Contains(invalidThemeMD, "evil") || strings.Contains(invalidThemeMD, "bogus") {
		t.Errorf("expected invalid theme/style to normalize to safe defaults, got %q", invalidThemeMD)
	}
	if !strings.Contains(invalidThemeMD, "lorikeet-secured-dark.svg") {
		t.Errorf("expected normalized pill dark markdown badge, got %q", invalidThemeMD)
	}

	// Validate helpers
	if err := ValidateTheme(ThemeDark); err != nil {
		t.Errorf("expected ThemeDark to validate: %v", err)
	}
	if err := ValidateTheme(BadgeTheme("neon")); err == nil {
		t.Errorf("expected invalid theme to return error")
	}
	if err := (BadgeOptions{Theme: BadgeTheme("neon")}).Validate(); err == nil {
		t.Errorf("expected BadgeOptions.Validate to fail on invalid theme")
	}
	if err := (BadgeOptions{VerifyURL: "javascript:alert(1)"}).Validate(); err == nil {
		t.Errorf("expected BadgeOptions.Validate to fail on javascript: URL")
	}

	// 3. Score clamping to 0..100 (Issue #66)
	low := BadgeOptions{Score: -25}
	low.Normalize()
	if low.Score != 0 {
		t.Errorf("expected negative score clamped to 0, got %d", low.Score)
	}
	high := BadgeOptions{Score: 150}
	high.Normalize()
	if high.Score != 100 {
		t.Errorf("expected score > 100 clamped to 100, got %d", high.Score)
	}
	sealNeg := GenerateSVG(BadgeOptions{Style: StyleSeal, Score: -10})
	if !strings.Contains(sealNeg, "0/100") {
		t.Errorf("expected clamped 0/100 in seal SVG, got: %s", sealNeg)
	}
	sealHigh := GenerateSVG(BadgeOptions{Style: StyleSeal, Score: 250})
	if !strings.Contains(sealHigh, "GRADE A+") {
		t.Errorf("expected clamped 100 (GRADE A+) in seal SVG, got: %s", sealHigh)
	}
}
