package ui

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

var SpinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

type PhaseDef struct {
	Key   string
	Title string
}

type phaseState struct {
	Key    string
	Title  string
	Detail string
	Done   bool
}

type ProgressUI struct {
	mu          sync.Mutex
	out         *os.File
	enabled     bool
	noColor     bool
	headerTitle string
	target      string
	tunnelDesc  string
	startTime   time.Time
	phases      []*phaseState
	phaseIndex  map[string]*phaseState
	onUpdate    func(phaseKey, detail string, doneCount, totalCount int)
	stopCh      chan struct{}
	doneCh      chan struct{}
	stopped     bool
	inAltScreen bool
}

func NewCustomProgressUI(out *os.File, enabled, noColor bool, headerTitle, target, tunnelDesc string, defs []PhaseDef) *ProgressUI {
	active := enabled && out != nil && IsTTY(out)
	p := &ProgressUI{
		out:         out,
		enabled:     active,
		noColor:     noColor,
		headerTitle: headerTitle,
		target:      target,
		tunnelDesc:  tunnelDesc,
		startTime:   time.Now(),
		phaseIndex:  make(map[string]*phaseState),
		stopCh:      make(chan struct{}),
		doneCh:      make(chan struct{}),
	}
	for _, ph := range defs {
		st := &phaseState{Key: ph.Key, Title: ph.Title}
		p.phases = append(p.phases, st)
		p.phaseIndex[ph.Key] = st
	}
	return p
}

func NewSiteProgressUI(out *os.File, enabled, noColor bool, target, tunnelDesc string) *ProgressUI {
	return NewCustomProgressUI(out, enabled, noColor, "SITE AUDIT", target, tunnelDesc, []PhaseDef{
		{"opsec", "Verifying tunnel and exit node (OPSEC)"},
		{"dns", "Resolving DNS-over-HTTPS and subnet registries (RDAP)"},
		{"tls", "Analyzing TLS configuration and X.509 chain"},
		{"ct", "Enumerating subdomains (Certificate Transparency)"},
		{"paths", "Analyzing web endpoints, manifests & JS bundles"},
		{"subs", "Probing subdomain reachability"},
	})
}

func (p *ProgressUI) PhaseTitle(key string) (string, bool) {
	if p == nil {
		return "", false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if ps, ok := p.phaseIndex[key]; ok {
		return ps.Title, true
	}
	return "", false
}

func (p *ProgressUI) SetCallback(cb func(phaseKey, detail string, doneCount, totalCount int)) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.onUpdate = cb
	p.mu.Unlock()
}

func (p *ProgressUI) Start() {
	if p == nil || !p.enabled {
		if p != nil {
			close(p.doneCh)
		}
		return
	}
	p.mu.Lock()
	p.inAltScreen = true
	p.mu.Unlock()
	_, _ = p.out.Write([]byte("\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H"))
	go p.loop()
}

func (p *ProgressUI) notifyLocked(key, detail string) {
	if p.onUpdate == nil {
		return
	}
	done := 0
	for _, ph := range p.phases {
		if ph.Done {
			done++
		}
	}
	cb := p.onUpdate
	tot := len(p.phases)
	go cb(key, detail, done, tot)
}

func (p *ProgressUI) UpdatePhase(key, detail string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if st, ok := p.phaseIndex[key]; ok {
		st.Detail = detail
	}
	p.notifyLocked(key, detail)
	p.mu.Unlock()
}

func (p *ProgressUI) DonePhase(key, detail string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if st, ok := p.phaseIndex[key]; ok {
		st.Done = true
		if detail != "" {
			st.Detail = detail
		}
	}
	p.notifyLocked(key, detail)
	p.mu.Unlock()
}

func (p *ProgressUI) Stop(keepAltUntilFlush bool) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if p.stopped {
		if !keepAltUntilFlush && p.inAltScreen {
			p.inAltScreen = false
			_, _ = p.out.Write([]byte("\x1b[?25h\x1b[?1049l"))
		}
		p.mu.Unlock()
		return
	}
	p.stopped = true
	en := p.enabled
	p.mu.Unlock()

	if !en {
		return
	}
	close(p.stopCh)
	<-p.doneCh

	p.mu.Lock()
	if !keepAltUntilFlush && p.inAltScreen {
		p.inAltScreen = false
		_, _ = p.out.Write([]byte("\x1b[?25h\x1b[?1049l"))
	}
	p.mu.Unlock()
}

func (p *ProgressUI) FlushFinalOutput(reportBytes []byte, clearHistory bool) {
	if p == nil || p.out == nil || !IsTTY(p.out) {
		if p != nil && p.out != nil {
			_, _ = p.out.Write(reportBytes)
		}
		return
	}
	p.mu.Lock()
	wasAlt := p.inAltScreen
	p.inAltScreen = false
	p.mu.Unlock()

	var outBuf bytes.Buffer
	outBuf.Grow(len(reportBytes) + 64)
	outBuf.WriteString("\x1b[?2026h")
	if wasAlt {
		outBuf.WriteString("\x1b[?25h\x1b[?1049l")
	}
	if clearHistory {
		outBuf.WriteString("\x1b[2J\x1b[3J\x1b[H")
	}
	outBuf.Write(reportBytes)
	outBuf.WriteString("\x1b[?2026l")
	_, _ = p.out.Write(outBuf.Bytes())
}

func (p *ProgressUI) loop() {
	defer close(p.doneCh)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	frame := 0
	p.renderFrame(frame)
	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			frame = (frame + 1) % len(SpinnerFrames)
			p.renderFrame(frame)
		}
	}
}

func (p *ProgressUI) renderFrame(frame int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped {
		return
	}

	cols, _ := GetTerminalSize(p.out)
	if cols <= 0 {
		cols = 100
	}
	maxLineCols := cols - 2
	if maxLineCols < 36 {
		maxLineCols = 36
	}

	st := Styler{NoColor: p.noColor}
	spin := SpinnerFrames[frame]
	elapsed := time.Since(p.startTime).Seconds()

	doneCount := 0
	for _, ph := range p.phases {
		if ph.Done {
			doneCount++
		}
	}
	totalCount := maxInt(len(p.phases), 1)
	barWidth := 28
	if maxLineCols < 64 {
		barWidth = 16
	}
	filled := (doneCount * barWidth) / totalCount
	bar := st.BoldWhite(strings.Repeat("━", filled)) + st.Dim(strings.Repeat("─", barWidth-filled))

	var lines []string
	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("  %s %s  %s  %s",
		st.BoldWhite(spin),
		st.BoldWhite(p.headerTitle+": "+p.target),
		st.Muted("["+p.tunnelDesc+"]"),
		st.Dim(fmt.Sprintf("%.1fs", elapsed)),
	))
	lines = append(lines, fmt.Sprintf("  %s  %s", bar, st.Dim(fmt.Sprintf("%d/%d steps", doneCount, totalCount))))
	lines = append(lines, "")

	for _, ph := range p.phases {
		var icon, titleTxt string
		if ph.Done {
			icon = st.BoldWhite("✓")
			titleTxt = st.Muted(ph.Title)
		} else {
			icon = st.BoldWhite(spin)
			titleTxt = st.Bold(ph.Title)
		}
		sfx := ""
		if ph.Detail != "" {
			if ph.Done {
				sfx = " " + st.Dim("— "+ph.Detail)
			} else {
				sfx = " " + st.Muted("["+ph.Detail+"]")
			}
		}
		lines = append(lines, fmt.Sprintf("    %s  %s%s", icon, titleTxt, sfx))
	}

	var buf bytes.Buffer
	buf.Grow(2048)
	buf.WriteString("\x1b[?2026h\x1b[H")
	for _, ln := range lines {
		buf.WriteString(TruncateANSI(ln, maxLineCols))
		buf.WriteString("\x1b[K\r\n")
	}
	buf.WriteString("\x1b[J\x1b[?2026l")

	_, _ = p.out.Write(buf.Bytes())
}
