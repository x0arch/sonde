package ui

import (
	"bytes"
	"strings"
	"testing"
)

func TestFormatTableCellURLTruncationAndOSC8(t *testing.T) {
	longURL := "https://data.typeracer.com/pit/profile?user=verylonghandle1234567890"

	stColor := Styler{NoColor: false}
	cellsColor := FormatTableCell(stColor, longURL, 30)
	if len(cellsColor) != 1 {
		t.Fatalf("expected single-line URL cell with ANSI, got %d lines: %#v", len(cellsColor), cellsColor)
	}
	if !strings.Contains(cellsColor[0], "\x1b]8;;"+longURL+"\x1b\\") {
		t.Fatalf("expected OSC 8 hyperlink sequence, got %q", cellsColor[0])
	}
	if VisibleLen(cellsColor[0]) > 30 {
		t.Fatalf("expected visible length <= 30, got %d", VisibleLen(cellsColor[0]))
	}

	stPlain := Styler{NoColor: true}
	cellsPlain := FormatTableCell(stPlain, longURL, 30)
	if len(cellsPlain) != 1 {
		t.Fatalf("expected single-line URL cell without ANSI, got %d lines", len(cellsPlain))
	}
	if strings.Contains(cellsPlain[0], "\x1b]") {
		t.Fatalf("unexpected OSC 8 sequence in NoColor mode: %q", cellsPlain[0])
	}
	if !strings.HasSuffix(cellsPlain[0], "…") || VisibleLen(cellsPlain[0]) > 30 {
		t.Fatalf("expected clean ellipsis truncation <= 30, got %q (vis=%d)", cellsPlain[0], VisibleLen(cellsPlain[0]))
	}

	// Regular multi-word prose should wrap cleanly across lines.
	wrapped := FormatTableCell(stPlain, "This is a multi-word description that wraps neatly", 20)
	if len(wrapped) < 2 {
		t.Fatalf("expected prose to wrap across >= 2 lines, got %#v", wrapped)
	}
}

func TestStripANSIAndTruncateANSI(t *testing.T) {
	st := Styler{NoColor: false}
	styled := st.BoldWhite("hello") + " " + st.Dim("world")
	if got := StripANSI(styled); got != "hello world" {
		t.Fatalf("StripANSI() = %q, want 'hello world'", got)
	}
	if got := VisibleLen(styled); got != 11 {
		t.Fatalf("VisibleLen() = %d, want 11", got)
	}

	trunc := TruncateANSI(styled, 7)
	if VisibleLen(trunc) > 7 {
		t.Fatalf("TruncateANSI visible len = %d, want <= 7 (%q)", VisibleLen(trunc), StripANSI(trunc))
	}
	if !strings.HasSuffix(StripANSI(trunc), "…") {
		t.Fatalf("expected ellipsis suffix in %q", StripANSI(trunc))
	}

	// OSC 8 sequences must not count toward visible length.
	osc := "\x1b]8;;https://example.com\x1b\\example.com\x1b]8;;\x1b\\"
	if got := StripANSI(osc); got != "example.com" {
		t.Fatalf("StripANSI(OSC8) = %q, want 'example.com'", got)
	}
}

func TestRenderPanelKVAndTable(t *testing.T) {
	st := Styler{NoColor: true}
	var buf bytes.Buffer

	PrintPanel(&buf, st, "SUMMARY", []string{"Line one", "Line two"}, 72, st.Dim)
	PrintSectionHeader(&buf, st, "01", "Details", 72)
	PrintKV(&buf, st, []KVPair{{Key: "Host", Val: "example.com"}}, 16, 72)
	PrintTable(&buf, st, []ColSpec{
		{Title: "Name", Width: 14},
		{Title: "URL", Width: 30},
	}, [][]string{
		{"Example", "https://example.com/very/long/path/that/truncates/cleanly"},
	}, 72)

	out := buf.String()
	for _, want := range []string{"SUMMARY", "Line one", "[01] Details", "Host", "example.com", "Name", "URL"} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered output missing %q", want)
		}
	}

	bar := RenderBarMono(st, 50, 100, 10)
	if VisibleLen(bar) != 10 {
		t.Fatalf("RenderBarMono width = %d, want 10 (%q)", VisibleLen(bar), bar)
	}
}
