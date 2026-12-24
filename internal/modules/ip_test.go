package modules

import (
	"bytes"
	"strings"
	"testing"
)

func TestIPHelpersAndRenderSmoke(t *testing.T) {
	tz := detectSystemTimezone()
	if strings.TrimSpace(tz) == "" {
		t.Fatal("detectSystemTimezone returned empty string")
	}
	if got := formatUTCOffset(3 * 3600); got != "UTC+03:00" {
		t.Fatalf("formatUTCOffset(+3h) = %q, want UTC+03:00", got)
	}
	if got := formatUTCOffset(-5*3600 - 30*60); got != "UTC-05:30" {
		t.Fatalf("formatUTCOffset(-5h30m) = %q, want UTC-05:30", got)
	}
	if got := countryFlagEmoji("FI"); got == "" {
		t.Fatal("expected non-empty flag emoji for FI")
	}

	var buf bytes.Buffer
	RenderIPReport(&buf, IPCheckReport{
		TimestampUTC: "2026-12-25 00:00:00 UTC",
		TunnelMode:   "Direct",
		Target:       ResolvedTarget{Raw: "1.1.1.1", IP: "1.1.1.1", Version: "IPv4"},
		Verdict:      VerdictSection{RiskScore: 5, TrustGrade: "A", RiskLevel: "LOW", UsageType: "CDN"},
	}, true, 10)
	if !strings.Contains(buf.String(), "1.1.1.1") {
		t.Fatal("RenderIPReport output missing IP")
	}
}
