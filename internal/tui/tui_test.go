package tui

import (
	"strings"
	"testing"
	"time"

	termui "github.com/x0arch/sonde/internal/ui"
)

func TestParseRawBytesToKeys(t *testing.T) {
	evCh := make(chan tuiEvent, 32)
	parseRawBytesToKeys([]byte{
		3,            // ctrl+c
		4,            // ctrl+d
		9,            // tab
		13,           // enter
		20,           // ctrl+t
		127,          // backspace
		27, '[', 'A', // up
		27, '[', 'B', // down
		27, '[', 'C', // right
		27, '[', 'D', // left
		'a', 'b',
	}, evCh)
	close(evCh)

	var got []string
	for ev := range evCh {
		if ev.Key.Name == "rune" {
			got = append(got, "rune:"+ev.Key.Text)
		} else {
			got = append(got, ev.Key.Name)
		}
	}
	want := []string{"ctrl+c", "ctrl+d", "tab", "enter", "ctrl+t", "backspace", "up", "down", "right", "left", "rune:a", "rune:b"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("keys = %v, want %v", got, want)
	}
}

func TestRenderEditablePromptAndRunningWidth(t *testing.T) {
	st := termui.Styler{NoColor: true}

	masked := renderEditablePrompt(st, "", []rune("secret"), 6, "", true, true)
	if strings.Contains(masked, "secret") || !strings.Contains(masked, "••••••│") {
		t.Fatalf("expected masked prompt with cursor, got %q", masked)
	}

	plain := renderEditablePrompt(st, "", []rune("abc"), 1, "", true, false)
	if plain != "a│bc" {
		t.Fatalf("plain prompt = %q, want 'a│bc'", plain)
	}

	ui := &WorkstationTUI{
		runStart:  time.Now().Add(-2 * time.Second),
		runPhase:  "Very long phase description that must clamp cleanly inside block width",
		runDetail: "https://example.com/very/long/detail/string/that/must/truncate",
		runDone:   3,
		runTotal:  6,
		spinFrame: 1,
	}
	lines := ui.buildRunningLines(st, 52)
	for i, ln := range lines {
		if w := termui.VisibleLen(ln); w > 52 {
			t.Errorf("running line %d overflows width 52: len=%d (%q)", i, w, ln)
		}
	}
}
