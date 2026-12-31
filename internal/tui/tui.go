package tui

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/x0arch/sonde/internal/engine"
	"github.com/x0arch/sonde/internal/netx"
	"github.com/x0arch/sonde/internal/paths"
	termui "github.com/x0arch/sonde/internal/ui"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

type tuiScreen int

const (
	screenHome tuiScreen = iota
	screenModule
)

type tuiFocus int

const (
	focusInput tuiFocus = iota
	focusOutput
	focusPivots
	focusHistory
	focusSearch
)

type tuiEventKind int

const (
	evKey tuiEventKind = iota
	evTick
	evResize
	evScanDone
	evVPNStatus
)

type tuiKey struct {
	Name string
	Text string
}

type tuiEvent struct {
	Kind    tuiEventKind
	Key     tuiKey
	Res     engine.ExecutionResult
	Err     error
	ScanID  int
	VPN     netx.VPNExitStatus
	ProbeID int
}

type WorkstationTUI struct {
	proxy        *netx.ProxyConfig
	allowDirect  bool
	strict       bool
	timeout      time.Duration
	noColor      bool
	screen       tuiScreen
	focus        tuiFocus
	modIdx       int
	revealSecret bool

	// Home menu state
	homeRunes []rune
	homePos   int

	// Module input state
	inputRunes []rune
	cursorPos  int

	// VPN / exit country state
	vpnStatus  netx.VPNExitStatus
	vpnProbeID int
	vpnCancel  context.CancelFunc

	// Running scan state
	mu         sync.Mutex
	running    bool
	scanID     int
	cancelScan context.CancelFunc
	runStart   time.Time
	runPhase   string
	runDetail  string
	runDone    int
	runTotal   int
	spinFrame  int

	// Current report & session history
	lines          []string
	scrollY        int
	currentRes     *engine.ExecutionResult
	history        []engine.ExecutionResult
	histCursor     int
	histReturnHome bool
	pivotCursor    int

	// Search state
	searchRunes []rune
	activeQuery string
	matchLines  []int
	matchIdx    int

	statusMsg string
}

func RunInteractiveTUI(initialProxy *netx.ProxyConfig, allowDirect bool, strict bool, timeout time.Duration, noColor bool) error {
	if !termui.IsTTY(os.Stdin) || !termui.IsTTY(os.Stdout) {
		return fmt.Errorf("interactive TUI requires a TTY terminal (for pipes use CLI: sonde <target>)")
	}

	origTerm, err := termui.EnableRawTerminal(os.Stdin)
	if err != nil {
		return fmt.Errorf("failed to enter raw terminal mode: %w", err)
	}
	defer termui.RestoreTerminal(os.Stdin, origTerm)

	_, _ = os.Stdout.Write([]byte("\x1b[?1049h\x1b[?25l\x1b[?2004h\x1b[2J\x1b[H"))
	defer func() {
		_, _ = os.Stdout.Write([]byte("\x1b[?2004l\x1b[?25h\x1b[?1049l"))
	}()

	ui := &WorkstationTUI{
		proxy:       initialProxy,
		allowDirect: allowDirect,
		strict:      strict,
		timeout:     timeout,
		noColor:     noColor,
		screen:      screenHome,
		focus:       focusInput,
	}

	evCh := make(chan tuiEvent, 128)
	stopCh := make(chan struct{})
	defer func() {
		if ui.vpnCancel != nil {
			ui.vpnCancel()
		}
		close(stopCh)
	}()

	ui.triggerVPNProbe(evCh)

	termui.WatchTermResize(stopCh, func() {
		select {
		case evCh <- tuiEvent{Kind: evResize}:
		default:
		}
	})

	go func() {
		tk := time.NewTicker(110 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-tk.C:
				if ui.isRunning() {
					evCh <- tuiEvent{Kind: evTick}
				}
			}
		}
	}()

	go readStdinKeys(stopCh, evCh)

	ui.render()
	for ev := range evCh {
		switch ev.Kind {
		case evResize:
			ui.render()
		case evTick:
			ui.spinFrame = (ui.spinFrame + 1) % len(termui.SpinnerFrames)
			ui.render()
		case evVPNStatus:
			if ev.ProbeID == ui.vpnProbeID {
				ui.vpnStatus = ev.VPN
				ui.render()
			}
		case evScanDone:
			if ev.ScanID != ui.scanID {
				continue
			}
			ui.mu.Lock()
			ui.running = false
			ui.cancelScan = nil
			ui.mu.Unlock()

			if ev.Err != nil {
				st := termui.Styler{NoColor: ui.noColor}
				var b bytes.Buffer
				termui.RenderErrorPanel(&b, st, "EXECUTION ERROR", ev.Err.Error())
				ui.lines = strings.Split(strings.TrimRight(b.String(), "\n"), "\n")
				ui.scrollY = 0
				ui.focus = focusOutput
				ui.statusMsg = ""
			} else {
				res := ev.Res
				ui.currentRes = &res
				ui.history = append([]engine.ExecutionResult{res}, ui.history...)
				ui.lines = strings.Split(strings.TrimRight(res.RenderedANSI, "\n"), "\n")
				ui.scrollY = 0
				ui.focus = focusOutput
				ui.recomputeSearchMatches()
				ui.statusMsg = ""
			}
			ui.render()

		case evKey:
			if quit := ui.handleKey(ev.Key, evCh); quit {
				if ui.cancelScan != nil {
					ui.cancelScan()
				}
				return nil
			}
			ui.render()
		}
	}
	return nil
}

func (ui *WorkstationTUI) triggerVPNProbe(evCh chan<- tuiEvent) {
	if ui.vpnCancel != nil {
		ui.vpnCancel()
	}
	ui.vpnProbeID++
	probeID := ui.vpnProbeID

	sysActive, sysIface := netx.DetectSystemVPNInterface()
	active := ui.proxy != nil || sysActive
	checking := active || ui.allowDirect
	ui.vpnStatus = netx.VPNExitStatus{
		Active:      active,
		ViaProxy:    ui.proxy != nil,
		SystemIface: sysIface,
		Checking:    checking,
	}
	if !checking {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	ui.vpnCancel = cancel
	proxyCopy := ui.proxy
	allowCopy := ui.allowDirect

	go func() {
		st := netx.ProbeVPNExitStatus(ctx, proxyCopy, allowCopy)
		select {
		case evCh <- tuiEvent{Kind: evVPNStatus, VPN: st, ProbeID: probeID}:
		default:
		}
	}()
}

func readStdinKeys(stopCh <-chan struct{}, evCh chan<- tuiEvent) {
	buf := make([]byte, 2048)
	inBracketPaste := false
	var pasteBuf strings.Builder

	for {
		n, err := os.Stdin.Read(buf)
		if err != nil || n == 0 {
			return
		}
		data := buf[:n]

		s := string(data)
		if strings.Contains(s, "\x1b[200~") || inBracketPaste {
			for len(s) > 0 {
				if !inBracketPaste {
					idx := strings.Index(s, "\x1b[200~")
					if idx < 0 {
						parseRawBytesToKeys([]byte(s), evCh)
						break
					}
					if idx > 0 {
						parseRawBytesToKeys([]byte(s[:idx]), evCh)
					}
					s = s[idx+6:]
					inBracketPaste = true
					pasteBuf.Reset()
				} else {
					endIdx := strings.Index(s, "\x1b[201~")
					if endIdx < 0 {
						pasteBuf.WriteString(s)
						break
					}
					pasteBuf.WriteString(s[:endIdx])
					s = s[endIdx+6:]
					inBracketPaste = false
					cleanPaste := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(pasteBuf.String(), "\r", " "), "\n", " "))
					if cleanPaste != "" {
						evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "rune", Text: cleanPaste}}
					}
				}
			}
			continue
		}

		select {
		case <-stopCh:
			return
		default:
			parseRawBytesToKeys(data, evCh)
		}
	}
}

func parseRawBytesToKeys(data []byte, evCh chan<- tuiEvent) {
	i := 0
	for i < len(data) {
		b := data[i]
		switch {
		case b == 3:
			evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "ctrl+c"}}
			i++
		case b == 4:
			evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "ctrl+d"}}
			i++
		case b == 9:
			evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "tab"}}
			i++
		case b == 13 || b == 10:
			evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "enter"}}
			i++
		case b == 18:
			evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "ctrl+r"}}
			i++
		case b == 20:
			evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "ctrl+t"}}
			i++
		case b == 21:
			evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "ctrl+u"}}
			i++
		case b == 23:
			evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "ctrl+w"}}
			i++
		case b == 127 || b == 8:
			evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "backspace"}}
			i++
		case b == 27:
			if i+1 >= len(data) {
				evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "esc"}}
				i++
				continue
			}
			if data[i+1] == '[' {
				if i+2 < len(data) {
					switch data[i+2] {
					case 'A':
						evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "up"}}
						i += 3
						continue
					case 'B':
						evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "down"}}
						i += 3
						continue
					case 'C':
						evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "right"}}
						i += 3
						continue
					case 'D':
						evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "left"}}
						i += 3
						continue
					case 'H':
						evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "home"}}
						i += 3
						continue
					case 'F':
						evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "end"}}
						i += 3
						continue
					case 'Z':
						evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "shifttab"}}
						i += 3
						continue
					}
					if i+3 < len(data) && data[i+3] == '~' {
						switch data[i+2] {
						case '5':
							evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "pgup"}}
						case '6':
							evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "pgdn"}}
						case '1', '7':
							evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "home"}}
						case '4', '8':
							evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "end"}}
						case '3':
							evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "delete"}}
						}
						i += 4
						continue
					}
				}
			}
			i += 2
			for i < len(data) && data[i] >= 0x20 && data[i] <= 0x3F {
				i++
			}
			if i < len(data) {
				i++
			}
		default:
			r, sz := utf8.DecodeRune(data[i:])
			if r != utf8.RuneError && r >= 32 {
				evCh <- tuiEvent{Kind: evKey, Key: tuiKey{Name: "rune", Text: string(r)}}
			}
			i += sz
		}
	}
}

func editRuneBuffer(runes []rune, pos int, k tuiKey) ([]rune, int, bool) {
	switch k.Name {
	case "left":
		if pos > 0 {
			pos--
		}
		return runes, pos, true
	case "right":
		if pos < len(runes) {
			pos++
		}
		return runes, pos, true
	case "home":
		return runes, 0, true
	case "end":
		return runes, len(runes), true
	case "backspace":
		if pos > 0 {
			runes = append(runes[:pos-1], runes[pos:]...)
			pos--
		}
		return runes, pos, true
	case "delete":
		if pos < len(runes) {
			runes = append(runes[:pos], runes[pos+1:]...)
		}
		return runes, pos, true
	case "ctrl+u":
		return nil, 0, true
	case "ctrl+w":
		for pos > 0 && runes[pos-1] == ' ' {
			runes = append(runes[:pos-1], runes[pos:]...)
			pos--
		}
		for pos > 0 && runes[pos-1] != ' ' {
			runes = append(runes[:pos-1], runes[pos:]...)
			pos--
		}
		return runes, pos, true
	case "rune":
		ins := []rune(k.Text)
		tail := append([]rune{}, runes[pos:]...)
		runes = append(append(runes[:pos], ins...), tail...)
		pos += len(ins)
		return runes, pos, true
	}
	return runes, pos, false
}

func (ui *WorkstationTUI) openModule(idx int, presetTarget string, evCh chan<- tuiEvent) {
	if idx < 0 || idx >= len(engine.AllModules) {
		return
	}
	ui.screen = screenModule
	ui.modIdx = idx
	ui.currentRes = nil
	ui.lines = nil
	ui.scrollY = 0
	ui.activeQuery = ""
	ui.matchLines = nil
	ui.statusMsg = ""
	ui.histReturnHome = false
	ui.inputRunes = []rune(presetTarget)
	ui.cursorPos = len(ui.inputRunes)
	ui.focus = focusInput

	if engine.AllModules[idx].ID == "opsec" || presetTarget != "" {
		ui.launchScan(evCh)
	}
}

func (ui *WorkstationTUI) returnToHome() {
	if ui.isRunning() {
		ui.stopActiveScan()
	}
	ui.screen = screenHome
	ui.focus = focusInput
	ui.statusMsg = ""
	ui.histReturnHome = false
}

func (ui *WorkstationTUI) handleKey(k tuiKey, evCh chan<- tuiEvent) bool {
	// Global shortcuts
	switch k.Name {
	case "ctrl+c":
		if ui.isRunning() {
			ui.stopActiveScan()
			return false
		}
		return true
	case "ctrl+d":
		return true
	case "ctrl+t":
		ui.cycleTunnelMode(evCh)
		return false
	case "ctrl+r":
		ui.revealSecret = !ui.revealSecret
		if ui.revealSecret {
			ui.statusMsg = "Password masking disabled"
		} else {
			ui.statusMsg = "Password masking enabled"
		}
		return false
	}

	// 1. HOME MENU
	if ui.screen == screenHome {
		switch k.Name {
		case "esc":
			if len(ui.homeRunes) > 0 {
				ui.homeRunes = nil
				ui.homePos = 0
				ui.statusMsg = ""
				return false
			}
			return true
		case "enter":
			raw := strings.TrimSpace(string(ui.homeRunes))
			if raw == "" {
				return false
			}
			low := strings.ToLower(raw)
			if low == "q" || low == "quit" || low == "exit" {
				return true
			}
			if low == "h" || low == "history" || low == "dossier" {
				ui.homeRunes = nil
				ui.homePos = 0
				if len(ui.history) == 0 {
					ui.statusMsg = "Session history is empty"
					return false
				}
				ui.histCursor = 0
				ui.histReturnHome = true
				ui.screen = screenModule
				ui.focus = focusHistory
				return false
			}
			if idx, ok := engine.ResolveMenuModuleIndex(raw); ok {
				ui.homeRunes = nil
				ui.homePos = 0
				ui.openModule(idx, "", evCh)
				return false
			}
			// Report an unknown module error for short unrecognized codes (1-2 chars, except "me").
			if utf8.RuneCountInString(raw) <= 2 && low != "me" {
				ui.statusMsg = "Unknown module code: " + raw
				return false
			}
			// Otherwise treat the input as a target and auto-dispatch its module.
			modID, cleanTgt, _ := engine.DetectTargetModule(raw)
			if idx, ok := engine.ResolveMenuModuleIndex(modID); ok {
				ui.homeRunes = nil
				ui.homePos = 0
				ui.openModule(idx, cleanTgt, evCh)
			}
			return false
		}

		if nextRunes, nextPos, edited := editRuneBuffer(ui.homeRunes, ui.homePos, k); edited {
			ui.homeRunes = nextRunes
			ui.homePos = nextPos
			ui.statusMsg = ""
		}
		return false
	}

	// 2. MODULE / REPORT SCREEN
	if k.Name == "esc" {
		if ui.isRunning() {
			ui.stopActiveScan()
			return false
		}
		if ui.focus == focusPivots || ui.focus == focusSearch {
			ui.focus = focusOutput
			return false
		}
		if ui.focus == focusHistory {
			if ui.histReturnHome || len(ui.lines) == 0 {
				ui.returnToHome()
			} else {
				ui.focus = focusOutput
			}
			return false
		}
		ui.returnToHome()
		return false
	}

	if k.Name == "tab" || k.Name == "shifttab" {
		if len(ui.lines) > 0 && !ui.isRunning() {
			if ui.focus == focusInput {
				ui.focus = focusOutput
			} else {
				ui.focus = focusInput
			}
		}
		return false
	}

	// Report search
	if ui.focus == focusSearch {
		switch k.Name {
		case "enter":
			ui.activeQuery = strings.TrimSpace(string(ui.searchRunes))
			ui.recomputeSearchMatches()
			ui.focus = focusOutput
			if len(ui.matchLines) > 0 {
				ui.scrollY = max(0, ui.matchLines[0]-2)
				ui.statusMsg = fmt.Sprintf("Matches: %d", len(ui.matchLines))
			} else if ui.activeQuery != "" {
				ui.statusMsg = "No matches"
			}
		case "backspace":
			if len(ui.searchRunes) > 0 {
				ui.searchRunes = ui.searchRunes[:len(ui.searchRunes)-1]
			}
		case "ctrl+u":
			ui.searchRunes = nil
		case "rune":
			ui.searchRunes = append(ui.searchRunes, []rune(k.Text)...)
		}
		return false
	}

	// Pivot selector
	if ui.focus == focusPivots {
		if ui.currentRes == nil || len(ui.currentRes.Pivots) == 0 {
			ui.focus = focusOutput
			return false
		}
		pivs := ui.currentRes.Pivots
		switch k.Name {
		case "up":
			ui.pivotCursor = max(0, ui.pivotCursor-1)
		case "down":
			ui.pivotCursor = min(len(pivs)-1, ui.pivotCursor+1)
		case "rune":
			switch k.Text {
			case "k":
				ui.pivotCursor = max(0, ui.pivotCursor-1)
			case "j":
				ui.pivotCursor = min(len(pivs)-1, ui.pivotCursor+1)
			case "p", "q":
				ui.focus = focusOutput
			}
		case "enter":
			chosen := pivs[ui.pivotCursor]
			modID, cleanTgt, _ := engine.DetectTargetModule(chosen)
			for i, m := range engine.AllModules {
				if m.ID == modID {
					ui.modIdx = i
					break
				}
			}
			ui.inputRunes = []rune(cleanTgt)
			ui.cursorPos = len(ui.inputRunes)
			ui.focus = focusOutput
			ui.launchScan(evCh)
		}
		return false
	}

	// Session history
	if ui.focus == focusHistory {
		if len(ui.history) == 0 {
			if ui.histReturnHome {
				ui.returnToHome()
			} else {
				ui.focus = focusOutput
			}
			return false
		}
		switch k.Name {
		case "up":
			ui.histCursor = max(0, ui.histCursor-1)
		case "down":
			ui.histCursor = min(len(ui.history)-1, ui.histCursor+1)
		case "rune":
			switch k.Text {
			case "k":
				ui.histCursor = max(0, ui.histCursor-1)
			case "j":
				ui.histCursor = min(len(ui.history)-1, ui.histCursor+1)
			case "h", "q":
				if ui.histReturnHome || len(ui.lines) == 0 {
					ui.returnToHome()
				} else {
					ui.focus = focusOutput
				}
			}
		case "enter":
			picked := ui.history[ui.histCursor]
			if idx, ok := engine.ResolveMenuModuleIndex(picked.ModuleID); ok {
				ui.modIdx = idx
			}
			ui.histReturnHome = false
			ui.currentRes = &picked
			ui.inputRunes = []rune(picked.Target)
			ui.cursorPos = len(ui.inputRunes)
			ui.lines = strings.Split(strings.TrimRight(picked.RenderedANSI, "\n"), "\n")
			ui.scrollY = 0
			ui.focus = focusOutput
			ui.statusMsg = ""
		}
		return false
	}

	// Report viewer
	if ui.focus == focusOutput {
		_, rows := termui.GetTerminalSize(os.Stdout)
		viewH := max(5, rows-5)
		maxScroll := max(0, len(ui.lines)-viewH)

		switch k.Name {
		case "up":
			ui.scrollY = max(0, ui.scrollY-1)
		case "down":
			ui.scrollY = min(maxScroll, ui.scrollY+1)
		case "pgup":
			ui.scrollY = max(0, ui.scrollY-viewH+2)
		case "pgdn":
			ui.scrollY = min(maxScroll, ui.scrollY+viewH-2)
		case "home":
			ui.scrollY = 0
		case "end":
			ui.scrollY = maxScroll
		case "enter":
			ui.focus = focusInput
		case "rune":
			switch k.Text {
			case "j":
				ui.scrollY = min(maxScroll, ui.scrollY+1)
			case "k":
				ui.scrollY = max(0, ui.scrollY-1)
			case " ":
				ui.scrollY = min(maxScroll, ui.scrollY+viewH-2)
			case "g":
				ui.scrollY = 0
			case "G":
				ui.scrollY = maxScroll
			case "i":
				ui.focus = focusInput
			case "m":
				ui.returnToHome()
			case "/":
				ui.focus = focusSearch
				ui.searchRunes = []rune(ui.activeQuery)
			case "n":
				if len(ui.matchLines) > 0 {
					ui.matchIdx = (ui.matchIdx + 1) % len(ui.matchLines)
					ui.scrollY = min(maxScroll, max(0, ui.matchLines[ui.matchIdx]-2))
					ui.statusMsg = fmt.Sprintf("%d/%d", ui.matchIdx+1, len(ui.matchLines))
				}
			case "p":
				if ui.currentRes != nil && len(ui.currentRes.Pivots) > 0 {
					ui.pivotCursor = 0
					ui.focus = focusPivots
				} else {
					ui.statusMsg = "No pivots found"
				}
			case "h":
				if len(ui.history) > 0 {
					ui.histCursor = 0
					ui.histReturnHome = false
					ui.focus = focusHistory
				} else {
					ui.statusMsg = "Session history is empty"
				}
			case "s":
				ui.exportCurrentReport(false)
			case "S":
				ui.exportCurrentReport(true)
			case "q":
				return true
			}
		}
		return false
	}

	// Target input inside the selected module (focusInput)
	switch k.Name {
	case "enter":
		ui.launchScan(evCh)
		return false
	case "pgdn", "down":
		if len(ui.lines) > 0 && !ui.isRunning() {
			ui.focus = focusOutput
		}
		return false
	}
	if nextRunes, nextPos, edited := editRuneBuffer(ui.inputRunes, ui.cursorPos, k); edited {
		ui.inputRunes = nextRunes
		ui.cursorPos = nextPos
		ui.statusMsg = ""
	}
	return false
}

func (ui *WorkstationTUI) isRunning() bool {
	ui.mu.Lock()
	defer ui.mu.Unlock()
	return ui.running
}

func (ui *WorkstationTUI) stopActiveScan() {
	ui.mu.Lock()
	cancel := ui.cancelScan
	ui.running = false
	ui.cancelScan = nil
	ui.scanID++
	ui.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	ui.focus = focusInput
	ui.statusMsg = "Request cancelled"
}

func (ui *WorkstationTUI) cycleTunnelMode(evCh chan<- tuiEvent) {
	defer ui.triggerVPNProbe(evCh)

	if ui.proxy != nil && (ui.proxy.Port == 9050 || ui.proxy.Port == 9150) {
		ui.proxy = nil
		ui.allowDirect = true
		ui.statusMsg = "Tunnel: direct egress (--direct)"
		return
	}
	if ui.proxy == nil {
		if p, err := netx.ResolveAnonymityTunnel(false, "", false, false); err == nil && p != nil {
			ui.proxy = p
			ui.allowDirect = false
			ui.statusMsg = "Tunnel: " + p.DisplayURL()
			return
		}
	}
	if torP, err := netx.ResolveTorProxy(); err == nil && torP != nil {
		ui.proxy = torP
		ui.allowDirect = false
		ui.statusMsg = "Tunnel: Tor " + torP.DisplayURL()
		return
	}
	if ui.proxy != nil {
		ui.proxy = nil
		ui.allowDirect = true
		ui.statusMsg = "Local Tor not found -> direct egress (--direct)"
	} else {
		ui.statusMsg = "No local SOCKS5h/Tor gateways detected"
	}
}

func (ui *WorkstationTUI) launchScan(evCh chan<- tuiEvent) {
	if ui.isRunning() {
		ui.stopActiveScan()
	}
	mod := engine.AllModules[ui.modIdx]
	rawTarget := strings.TrimSpace(string(ui.inputRunes))
	if rawTarget == "" && mod.ID != "opsec" && mod.ID != "ip" {
		ui.statusMsg = "Enter a target for module " + strings.ToLower(mod.ID)
		return
	}

	effMod := mod.ID
	effTarget := rawTarget
	if effMod == "auto" {
		effMod, effTarget, _ = engine.DetectTargetModule(rawTarget)
	}
	spec, _ := engine.FindModuleSpec(effMod)

	if !spec.OfflineOnly && ui.proxy == nil && ui.strict && !ui.allowDirect {
		ui.statusMsg = "Network blocked (--strict): no SOCKS5h/Tor tunnel"
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	phases := engine.BuildProgressPhasesForModule(effMod)

	ui.mu.Lock()
	ui.scanID++
	myID := ui.scanID
	ui.running = true
	ui.cancelScan = cancel
	ui.runStart = time.Now()
	ui.runPhase = phases[0].Title
	ui.runDetail = ""
	ui.runDone = 0
	ui.runTotal = len(phases)
	ui.mu.Unlock()

	prog := termui.NewCustomProgressUI(nil, false, ui.noColor, spec.Title, effTarget, "", phases)
	prog.SetCallback(func(phaseKey, detail string, doneCount, totalCount int) {
		ui.mu.Lock()
		if ui.scanID == myID {
			if title, ok := prog.PhaseTitle(phaseKey); ok {
				ui.runPhase = title
			}
			ui.runDetail = detail
			ui.runDone = doneCount
			ui.runTotal = totalCount
		}
		ui.mu.Unlock()
	})

	ui.statusMsg = ""

	opts := engine.ExecutionOptions{
		Module:        effMod,
		Target:        effTarget,
		Proxy:         ui.proxy,
		Timeout:       ui.timeout,
		NoColor:       ui.noColor,
		MaxSubdomains: 50,
		MaxDomains:    25,
	}

	go func() {
		res, err := engine.ExecuteModule(ctx, opts, prog)
		evCh <- tuiEvent{
			Kind:   evScanDone,
			Res:    res,
			Err:    err,
			ScanID: myID,
		}
	}()
}

func (ui *WorkstationTUI) recomputeSearchMatches() {
	ui.matchLines = nil
	ui.matchIdx = 0
	q := strings.ToLower(strings.TrimSpace(ui.activeQuery))
	if q == "" {
		return
	}
	for idx, ln := range ui.lines {
		if strings.Contains(strings.ToLower(termui.StripANSI(ln)), q) {
			ui.matchLines = append(ui.matchLines, idx)
		}
	}
}

func (ui *WorkstationTUI) exportCurrentReport(fullDossier bool) {
	if len(ui.history) == 0 && ui.currentRes == nil {
		ui.statusMsg = "Nothing to save"
		return
	}
	outDir := paths.ResolveExportDir()
	ts := time.Now().Format("2006-01-02_15-04-05")
	if fullDossier {
		txtPath := filepath.Join(outDir, "sonde_dossier_"+ts+".txt")
		jsonPath := filepath.Join(outDir, "sonde_dossier_"+ts+".json")
		var tb strings.Builder
		var payloads []any
		fmt.Fprintf(&tb, "SONDE DOSSIER — %s (%d)\n%s\n\n", ts, len(ui.history), strings.Repeat("=", 78))
		for i := len(ui.history) - 1; i >= 0; i-- {
			item := ui.history[i]
			fmt.Fprintf(&tb, ">>> [%s] %s (%s)\n", item.ModuleTitle, item.Target, item.TimestampUTC)
			tb.WriteString(item.RenderedText)
			tb.WriteString("\n" + strings.Repeat("-", 78) + "\n\n")
			payloads = append(payloads, map[string]any{
				"module":    item.ModuleID,
				"target":    item.Target,
				"timestamp": item.TimestampUTC,
				"pivots":    item.Pivots,
				"report":    item.JSONPayload,
			})
		}
		_ = os.WriteFile(txtPath, []byte(tb.String()), 0o600)
		if jb, err := json.MarshalIndent(payloads, "", "  "); err == nil {
			_ = os.WriteFile(jsonPath, append(jb, '\n'), 0o600)
		}
		ui.statusMsg = "Saved: " + txtPath
		return
	}

	cur := ui.currentRes
	if cur == nil {
		return
	}
	txtPath := filepath.Join(outDir, fmt.Sprintf("sonde_%s_%s.txt", cur.ModuleID, ts))
	jsonPath := filepath.Join(outDir, fmt.Sprintf("sonde_%s_%s.json", cur.ModuleID, ts))
	_ = os.WriteFile(txtPath, []byte(cur.RenderedText), 0o600)
	if jb, err := json.MarshalIndent(cur.JSONPayload, "", "  "); err == nil {
		_ = os.WriteFile(jsonPath, append(jb, '\n'), 0o600)
	}
	ui.statusMsg = "Saved: " + txtPath
}

var sondeASCIILogo = []string{
	"╭───────╮ ╭───────╮ ╭─╮     ╭─╮ ╭───────╮ ╭───────╮ ",
	"│ ╭─────╯ │ ╭───╮ │ │ ╰───╮ │ │ │ ╭───╮ │ │ ╭─────╯ ",
	"│ ╰─────╮ │ │   │ │ │ ╭─╮ ╰─╯ │ │ │   │ │ │ ╰───╮   ",
	"╰─────╮ │ │ │   │ │ │ │ ╰─╮   │ │ │   │ │ │ ╭───╯   ",
	"╭─────╯ │ │ ╰───╯ │ │ │   ╰─╮ │ │ ╰───╯ │ │ ╰─────╮ ",
	"╰───────╯ ╰───────╯ ╰─╯     ╰─╯ ╰───────╯ ╰───────╯ ",
}

func centerLine(s string, cols int) string {
	pad := max(0, (cols-termui.VisibleLen(s))/2)
	return strings.Repeat(" ", pad) + s
}

// Keep the editable buffer intact. The visible window follows the cursor;
// inactive fields show the end of the value, including the file extension.
func renderEditablePrompt(st termui.Styler, input []rune, cursor, width int, focused, mask bool) string {
	if width <= 0 {
		return ""
	}
	cursor = min(max(0, cursor), len(input))
	caret := ""
	if focused {
		caret = "│"
		width--
	} else {
		cursor = len(input)
	}
	if width < 1 {
		return st.BoldWhite(caret)
	}
	cellWidth := func(r rune) int {
		if !mask && (unicode.In(r, unicode.Han, unicode.Hangul, unicode.Hiragana, unicode.Katakana) ||
			r >= 0xff01 && r <= 0xff60 || r >= 0x1f300 && r <= 0x1faff) {
			return 2
		}
		return 1
	}
	// Grow both sides, reserving one cell for each hidden edge.
	left, right := cursor, cursor
	if left > 0 {
		width--
	}
	if right < len(input) {
		width--
	}
	if width < 0 {
		return st.Text("…" + caret)
	}
	for {
		prevLeft, prevRight := left, right
		if left > 0 {
			cost := cellWidth(input[left-1])
			if left == 1 {
				cost--
			}
			if cost <= width {
				left--
				width -= cost
			}
		}
		if right < len(input) {
			cost := cellWidth(input[right])
			if right == len(input)-1 {
				cost--
			}
			if cost <= width {
				right++
				width -= cost
			}
		}
		if left == prevLeft && right == prevRight {
			break
		}
	}
	part := func(r []rune) string {
		if mask {
			return strings.Repeat("•", len(r))
		}
		return string(r)
	}
	text := part(input[left:cursor]) + caret + part(input[cursor:right])
	if left > 0 {
		text = "…" + text
	}
	if right < len(input) {
		text += "…"
	}
	if focused {
		return st.BoldWhite(text)
	}
	return st.Text(text)
}

func (ui *WorkstationTUI) render() {
	cols, rows := termui.GetTerminalSize(os.Stdout)
	st := termui.Styler{NoColor: ui.noColor}

	var frame bytes.Buffer
	frame.Grow(32768)
	frame.WriteString("\x1b[?2026h\x1b[H")

	linesWritten := 0
	writeLine := func(s string) {
		if linesWritten >= rows-1 {
			return
		}
		frame.WriteString(termui.TruncateANSI(s, cols-1))
		frame.WriteString("\x1b[K\r\n")
		linesWritten++
	}

	finishFrame := func(lastLine string) {
		for linesWritten < rows-1 {
			writeLine("")
		}
		frame.WriteString(termui.TruncateANSI(lastLine, cols-1))
		frame.WriteString("\x1b[K\x1b[?2026l")
		_, _ = os.Stdout.Write(frame.Bytes())
	}

	if cols < 26 || rows < 11 {
		writeLine(st.Muted("Enlarge terminal"))
		finishFrame("")
		return
	}
	if ui.screen == screenHome {
		ui.renderHomeScreen(st, cols, rows, writeLine, finishFrame)
		return
	}
	ui.renderModuleScreen(st, cols, rows, writeLine, finishFrame)
}

func (ui *WorkstationTUI) renderHomeScreen(
	st termui.Styler,
	cols, rows int,
	writeLine func(string),
	finishFrame func(string),
) {
	vpnTxt := ui.vpnStatus.FormatLine()
	vpnStyled := st.Muted(vpnTxt)
	if ui.vpnStatus.Active {
		vpnStyled = st.Text(vpnTxt)
	}

	activeIdx := -1
	if typedIdx, ok := engine.ResolveMenuModuleIndex(string(ui.homeRunes)); ok {
		activeIdx = typedIdx
	}

	menuW := 0
	for _, m := range engine.AllModules {
		w := termui.VisibleLen("[" + strings.ToLower(m.ShortKey) + "] " + termui.PadRight(m.ID, 9) + " " + m.MenuDesc)
		if w > menuW {
			menuW = w
		}
	}
	menuW = min(cols-4, max(termui.VisibleLen(sondeASCIILogo[0])+2, menuW))
	padN := max(2, (cols-menuW)/2)
	menuPad := strings.Repeat(" ", padN)
	menuPadSel := strings.Repeat(" ", max(1, padN-1))

	logoLines := len(sondeASCIILogo)
	useCompactLogo := rows < logoLines+20 || termui.VisibleLen(sondeASCIILogo[0]) > menuW
	if useCompactLogo {
		logoLines = 1
	}
	// header (logo + gap + VPN + 2 gaps) + 1 gap before prompt + prompt + underline + optional status
	headerOverhead := logoLines + 1 + 1 + 2 + 1 + 2
	if ui.statusMsg != "" {
		headerOverhead += 2
	}
	availList := max(1, rows-1-headerOverhead)
	startIdx := 0
	endIdx := len(engine.AllModules)
	if endIdx > availList {
		if activeIdx >= availList {
			startIdx = min(len(engine.AllModules)-availList, activeIdx-availList+1)
		}
		endIdx = min(len(engine.AllModules), startIdx+availList)
	}

	var content []string
	if useCompactLogo {
		content = append(content, centerLine(st.BoldWhite("S O N D E"), cols))
	} else {
		logoW := 0
		for _, ln := range sondeASCIILogo {
			if w := termui.VisibleLen(ln); w > logoW {
				logoW = w
			}
		}
		logoPad := strings.Repeat(" ", max(0, (cols-logoW)/2))
		for _, ln := range sondeASCIILogo {
			content = append(content, logoPad+st.BoldWhite(ln))
		}
	}
	content = append(content, "")
	content = append(content, centerLine(termui.TruncateANSI(st.Muted("VPN · ")+vpnStyled, menuW), cols))
	content = append(content, "", "")

	for i := startIdx; i < endIdx; i++ {
		m := engine.AllModules[i]
		keyTag := "[" + strings.ToLower(m.ShortKey) + "]"
		nameCol := termui.PadRight(m.ID, 9)
		desc := termui.TruncateANSI(m.MenuDesc, menuW-termui.VisibleLen(keyTag)-termui.VisibleLen(nameCol)-2)
		if i == activeIdx {
			row := fmt.Sprintf(" %s %s %s ", keyTag, nameCol, desc)
			content = append(content, menuPadSel+st.Selected(row))
		} else {
			content = append(content, menuPad+st.BoldWhite(keyTag)+" "+st.Text(nameCol)+" "+st.Muted(desc))
		}
	}

	content = append(content, "")
	prompt := renderEditablePrompt(st, ui.homeRunes, ui.homePos, menuW, true, false)
	content = append(content, menuPad+prompt)
	content = append(content, menuPad+st.Dim(strings.Repeat("─", menuW)))

	if ui.statusMsg != "" {
		content = append(content, "")
		content = append(content, centerLine(st.Muted(ui.statusMsg), cols))
	}

	topPad := max(0, (rows-1-len(content))*45/100)
	for i := 0; i < topPad; i++ {
		writeLine("")
	}
	for _, ln := range content {
		writeLine(ln)
	}
	finishFrame("")
}

func (ui *WorkstationTUI) renderModuleScreen(
	st termui.Styler,
	cols, rows int,
	writeLine func(string),
	finishFrame func(string),
) {
	curMod := engine.AllModules[ui.modIdx]
	hasReport := len(ui.lines) > 0 || ui.focus == focusHistory || ui.focus == focusPivots
	isRun := ui.isRunning()
	maskInput := curMod.SecretInput && !ui.revealSecret

	// Clean centered module screen before the first report
	if !hasReport {
		blockW := min(52, cols-4)
		blockPad := strings.Repeat(" ", max(2, (cols-blockW)/2))

		var content []string
		content = append(content, centerLine(st.Muted("sonde / ")+st.BoldWhite(curMod.ID), cols))
		content = append(content, "")
		for _, line := range termui.WrapVisibleText(curMod.MenuDesc, blockW) {
			content = append(content, centerLine(st.Muted(line), cols))
		}
		if !curMod.OfflineOnly && !ui.vpnStatus.Active && !ui.vpnStatus.Checking {
			content = append(content, "")
			content = append(content, centerLine(st.Muted("VPN · off"), cols))
		}
		content = append(content, "")
		if rows >= 14 {
			content = append(content, "")
		}

		prompt := renderEditablePrompt(st, ui.inputRunes, ui.cursorPos, blockW, !isRun, maskInput)
		content = append(content, blockPad+prompt)
		content = append(content, blockPad+st.Dim(strings.Repeat("─", blockW)))

		rawIn := strings.TrimSpace(string(ui.inputRunes))
		if !isRun && curMod.ID == "auto" && rawIn != "" {
			detID, _, reason := engine.DetectTargetModule(rawIn)
			content = append(content, blockPad+st.Dim("detected: "+detID+" · "+reason))
		}

		if isRun {
			for _, ln := range ui.buildRunningLines(st, blockW) {
				if ln == "" {
					content = append(content, "")
				} else {
					content = append(content, blockPad+ln)
				}
			}
		}

		if ui.statusMsg != "" {
			content = append(content, "")
			content = append(content, blockPad+st.Muted(ui.statusMsg))
		}

		topPad := max(0, (rows-1-len(content))*45/100)
		for i := 0; i < topPad; i++ {
			writeLine("")
		}
		for _, ln := range content {
			writeLine(ln)
		}
		finishFrame("")
		return
	}

	// Centered report view (avoiding right-side border clipping)
	reportMaxW := 0
	for _, ln := range ui.lines {
		if w := termui.VisibleLen(ln); w > reportMaxW {
			reportMaxW = w
		}
	}
	contentW := reportMaxW
	if contentW < 88 {
		contentW = 88
	}
	if contentW > 144 {
		contentW = 144
	}
	if contentW > cols-2 {
		contentW = max(20, cols-2)
	}
	padStr := strings.Repeat(" ", max(0, (cols-1-contentW)/2))
	bodyPad := padStr
	if ui.focus == focusOutput && reportMaxW > 0 {
		bodyPad = strings.Repeat(" ", max(0, (cols-1-reportMaxW)/2))
	}

	leftHdr := st.Muted("sonde / ") + st.BoldWhite(curMod.ID)
	rightHdr := ""
	if !curMod.OfflineOnly && !ui.vpnStatus.Active && !ui.vpnStatus.Checking {
		rightHdr = st.Muted("VPN: off")
	}
	if rightHdr != "" {
		gap := max(2, contentW-termui.VisibleLen(leftHdr)-termui.VisibleLen(rightHdr))
		writeLine(padStr + leftHdr + strings.Repeat(" ", gap) + rightHdr)
	} else {
		writeLine(padStr + leftHdr)
	}
	writeLine("")

	prompt := renderEditablePrompt(st, ui.inputRunes, ui.cursorPos, contentW, ui.focus == focusInput && !isRun, maskInput)
	writeLine(padStr + prompt)
	writeLine(padStr + st.Dim(strings.Repeat("─", max(10, contentW))))

	viewH := max(4, rows-5)
	body := ui.buildViewportLines(st, contentW, viewH)
	for i := 0; i < viewH; i++ {
		if i < len(body) && body[i] != "" {
			writeLine(bodyPad + body[i])
		} else {
			writeLine("")
		}
	}

	var bottom string
	if ui.focus == focusSearch {
		bottom = padStr + st.BoldWhite("/ "+string(ui.searchRunes)) + st.BoldWhite("│")
	} else {
		leftMsg := ""
		if ui.statusMsg != "" {
			leftMsg = st.Muted(termui.TruncateEllipsis(ui.statusMsg, max(20, contentW-16)))
		}
		rightPos := ""
		if !isRun && ui.focus == focusOutput && len(ui.lines) > viewH {
			rightPos = fmt.Sprintf("%d/%d", min(len(ui.lines), ui.scrollY+1), len(ui.lines))
		}
		if rightPos != "" {
			pad := max(1, contentW-termui.VisibleLen(leftMsg)-len(rightPos))
			bottom = padStr + leftMsg + strings.Repeat(" ", pad) + st.Dim(rightPos)
		} else if leftMsg != "" {
			bottom = padStr + leftMsg
		}
	}
	finishFrame(bottom)
}

func (ui *WorkstationTUI) buildRunningLines(st termui.Styler, width int) []string {
	ui.mu.Lock()
	phase := ui.runPhase
	detail := ui.runDetail
	done := ui.runDone
	tot := max(1, ui.runTotal)
	elapsed := time.Since(ui.runStart).Seconds()
	ui.mu.Unlock()

	if width < 28 {
		width = 28
	}
	spin := termui.SpinnerFrames[ui.spinFrame%len(termui.SpinnerFrames)]
	timeStr := fmt.Sprintf("%.1fs", elapsed)
	cntStr := fmt.Sprintf("%d/%d", done, tot)

	maxPhaseW := max(10, width-3-termui.VisibleLen(timeStr)-2)
	phaseDisp := termui.TruncateEllipsis(phase, maxPhaseW)
	leftPhase := st.BoldWhite(spin) + "  " + st.Text(phaseDisp)
	gap1 := max(2, width-termui.VisibleLen(leftPhase)-termui.VisibleLen(timeStr))
	line1 := leftPhase + strings.Repeat(" ", gap1) + st.Dim(timeStr)

	barW := max(10, width-3-2-len(cntStr))
	filled := (done * barW) / tot
	if filled > barW {
		filled = barW
	}
	bar := st.BoldWhite(strings.Repeat("━", filled)) + st.Dim(strings.Repeat("─", barW-filled))
	line2 := "   " + bar + "  " + st.Dim(cntStr)

	out := []string{
		"",
		line1,
		line2,
	}
	if d := strings.TrimSpace(detail); d != "" {
		out = append(out, "   "+st.Muted(termui.TruncateEllipsis(d, max(10, width-3))))
	}
	return out
}

func (ui *WorkstationTUI) buildViewportLines(st termui.Styler, width, height int) []string {
	if ui.isRunning() {
		return ui.buildRunningLines(st, width)
	}

	if ui.focus == focusPivots && ui.currentRes != nil {
		var out []string
		out = append(out, "")
		out = append(out, st.BoldWhite("Report pivots"))
		out = append(out, "")
		for i, pv := range ui.currentRes.Pivots {
			if len(out) >= height-1 {
				break
			}
			modID, tgt, reason := engine.DetectTargetModule(pv)
			row := fmt.Sprintf(" %-7s %-38s %s ", "["+modID+"]", termui.TruncateEllipsis(tgt, 38), reason)
			if i == ui.pivotCursor {
				out = append(out, st.Selected(row))
			} else {
				out = append(out, st.Text(row))
			}
		}
		return out
	}

	if ui.focus == focusHistory {
		var out []string
		out = append(out, "")
		out = append(out, st.BoldWhite(fmt.Sprintf("Session history (%d)", len(ui.history))))
		out = append(out, "")
		for i, item := range ui.history {
			if len(out) >= height-1 {
				break
			}
			row := fmt.Sprintf(" %-8s %-36s %s ",
				"["+strings.ToLower(item.ModuleID)+"]",
				termui.TruncateEllipsis(item.Target, 36),
				item.TimestampUTC,
			)
			if i == ui.histCursor {
				out = append(out, st.Selected(row))
			} else {
				out = append(out, st.Text(row))
			}
		}
		return out
	}

	if len(ui.lines) == 0 {
		return nil
	}
	start := min(ui.scrollY, max(0, len(ui.lines)-1))
	end := min(len(ui.lines), start+height)
	slice := ui.lines[start:end]

	if ui.activeQuery == "" {
		return slice
	}
	qLow := strings.ToLower(ui.activeQuery)
	out := make([]string, len(slice))
	for i, ln := range slice {
		if strings.Contains(strings.ToLower(termui.StripANSI(ln)), qLow) {
			out[i] = st.Invert("»") + " " + ln
		} else {
			out[i] = ln
		}
	}
	return out
}
