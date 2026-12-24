package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Desktop-Mono palette (#eeeeee bright, #d7d7d7 primary, #a5a5a5 secondary, #6c6c6c border/dim, #202020 base)
const (
	monoBrightFg = "38;2;238;238;238"
	monoTextFg   = "38;2;215;215;215"
	monoSecFg    = "38;2;165;165;165"
	monoBorderFg = "38;2;108;108;108"
	monoBaseBg   = "48;2;32;32;32"
	monoSelBg    = "48;2;66;66;66"
	monoInvFg    = "38;2;27;27;27"
	monoInvBg    = "48;2;238;238;238"
	monoMidBg    = "48;2;165;165;165"
	monoDarkBg   = "48;2;52;52;52"
)

// GlobalColorAccent optionally enables ANSI color accents via --color;
// strict Desktop-Mono monochrome is enabled by default.
var GlobalColorAccent = false

type Styler struct {
	NoColor bool
}

func (s Styler) wrap(code, text string) string {
	if s.NoColor || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s Styler) Bold(t string) string {
	if !GlobalColorAccent {
		return s.wrap("1;"+monoBrightFg, t)
	}
	return s.wrap("1", t)
}

func (s Styler) Text(t string) string {
	return s.wrap(monoTextFg, t)
}

func (s Styler) Muted(t string) string {
	return s.wrap(monoSecFg, t)
}

func (s Styler) Dim(t string) string {
	if !GlobalColorAccent {
		return s.wrap(monoBorderFg, t)
	}
	return s.wrap("2", t)
}

func (s Styler) Selected(t string) string {
	if s.NoColor || t == "" {
		return "> " + t
	}
	return "\x1b[1;" + monoBrightFg + ";" + monoSelBg + "m" + t + "\x1b[0m"
}

func (s Styler) Invert(t string) string {
	if s.NoColor || t == "" {
		return "[" + t + "]"
	}
	return "\x1b[1;" + monoInvFg + ";" + monoInvBg + "m" + t + "\x1b[0m"
}

// In monochrome mode, semantic helpers rely on luminance and weight hierarchy
// (#eeeeee bold, #d7d7d7 regular, #a5a5a5 medium, underline/reverse for critical alerts),
// keeping the UI strictly monochrome without rainbow noise.
func (s Styler) BoldWhite(t string) string {
	return s.wrap("1;"+monoBrightFg, t)
}

func (s Styler) Green(t string) string {
	if GlobalColorAccent {
		return s.wrap("32", t)
	}
	return s.wrap(monoTextFg, t)
}

func (s Styler) BoldGreen(t string) string {
	if GlobalColorAccent {
		return s.wrap("1;32", t)
	}
	return s.wrap("1;"+monoBrightFg, t)
}

func (s Styler) Yellow(t string) string {
	if GlobalColorAccent {
		return s.wrap("33", t)
	}
	return s.wrap(monoSecFg, t)
}

func (s Styler) BoldYellow(t string) string {
	if GlobalColorAccent {
		return s.wrap("1;33", t)
	}
	return s.wrap("1;"+monoTextFg, t)
}

func (s Styler) Red(t string) string {
	if GlobalColorAccent {
		return s.wrap("31", t)
	}
	return s.wrap(monoTextFg, t)
}

func (s Styler) BoldRed(t string) string {
	if GlobalColorAccent {
		return s.wrap("1;31", t)
	}
	return s.wrap("1;4;"+monoBrightFg, t)
}

func (s Styler) Cyan(t string) string {
	if GlobalColorAccent {
		return s.wrap("36", t)
	}
	return s.wrap(monoSecFg, t)
}

func (s Styler) BoldCyan(t string) string {
	if GlobalColorAccent {
		return s.wrap("1;36", t)
	}
	return s.wrap("1;"+monoTextFg, t)
}

func (s Styler) Magenta(t string) string {
	if GlobalColorAccent {
		return s.wrap("35", t)
	}
	return s.wrap(monoSecFg, t)
}

func (s Styler) BoldMagenta(t string) string {
	if GlobalColorAccent {
		return s.wrap("1;35", t)
	}
	return s.wrap("1;"+monoBrightFg, t)
}

func (s Styler) Badge(status string) string {
	up := strings.ToUpper(strings.TrimSpace(status))
	if s.NoColor {
		switch up {
		case "OK":
			return "[ OK ]"
		case "WARN":
			return "[WARN]"
		case "FAIL", "HIGH", "CRIT":
			return "[!" + up + "]"
		default:
			return "[" + up + "]"
		}
	}
	if !GlobalColorAccent {
		switch up {
		case "OK", "ANON", "VALID", "CLEAN", "FOUND":
			return "\x1b[1;" + monoBrightFg + ";" + monoDarkBg + "m  " + up + "  \x1b[0m"
		case "WARN", "MEDIUM":
			return "\x1b[1;" + monoInvFg + ";" + monoMidBg + "m " + up + " \x1b[0m"
		case "FAIL", "HIGH", "CRIT", "DIRECT", "LEAK", "SANCTIONED":
			return "\x1b[1;" + monoInvFg + ";" + monoInvBg + "m !" + up + " \x1b[0m"
		case "INFO", "SELF", "PASSIVE":
			return "\x1b[" + monoSecFg + ";" + monoDarkBg + "m " + up + " \x1b[0m"
		default:
			return "\x1b[" + monoTextFg + ";" + monoDarkBg + "m " + up + " \x1b[0m"
		}
	}
	switch up {
	case "OK", "ANON":
		return "\x1b[1;30;42m  " + up + "  \x1b[0m"
	case "WARN":
		return "\x1b[1;30;43m WARN \x1b[0m"
	case "FAIL", "HIGH", "DIRECT":
		return "\x1b[1;97;41m " + up + " \x1b[0m"
	default:
		return "\x1b[1;97;44m " + up + " \x1b[0m"
	}
}

func (s Styler) BoolFlag(val bool, badWhenTrue bool) string {
	if val {
		if badWhenTrue {
			return s.BoldRed("YES [!]")
		}
		return s.BoldGreen("YES")
	}
	return s.Dim("no")
}

func (s Styler) HTTPCodeBadge(code int, state string) string {
	switch state {
	case "LIVE", "OK":
		lbl := fmt.Sprintf(" %3d  ", code)
		if s.NoColor {
			return fmt.Sprintf("[%3d ]", code)
		}
		if !GlobalColorAccent {
			return "\x1b[1;" + monoBrightFg + ";" + monoDarkBg + "m" + lbl + "\x1b[0m"
		}
		return "\x1b[1;30;42m" + lbl + "\x1b[0m"
	case "RESTRICTED", "AUTH":
		lbl := fmt.Sprintf(" %3d  ", code)
		if s.NoColor {
			return fmt.Sprintf("[%3d ]", code)
		}
		if !GlobalColorAccent {
			return "\x1b[1;" + monoInvFg + ";" + monoMidBg + "m" + lbl + "\x1b[0m"
		}
		return "\x1b[1;30;43m" + lbl + "\x1b[0m"
	case "REDIRECT":
		lbl := fmt.Sprintf(" %3d  ", code)
		if s.NoColor {
			return fmt.Sprintf("[%3d ]", code)
		}
		if !GlobalColorAccent {
			return "\x1b[" + monoSecFg + ";" + monoDarkBg + "m" + lbl + "\x1b[0m"
		}
		return "\x1b[1;30;46m" + lbl + "\x1b[0m"
	case "HTTP_ERROR", "ERROR":
		lbl := fmt.Sprintf(" %3d  ", code)
		if s.NoColor {
			return fmt.Sprintf("[%3d!]", code)
		}
		if !GlobalColorAccent {
			return "\x1b[1;" + monoInvFg + ";" + monoInvBg + "m" + lbl + "\x1b[0m"
		}
		return "\x1b[1;97;41m" + lbl + "\x1b[0m"
	case "TLS_ERROR":
		if s.NoColor {
			return "[TLS!]"
		}
		return s.Invert(" TLS! ")
	case "PRIVATE_IP":
		if s.NoColor {
			return "[LAN ]"
		}
		return "\x1b[" + monoTextFg + ";" + monoDarkBg + "m LAN  \x1b[0m"
	case "NO_DNS":
		return s.Dim("[DNS ]")
	case "DOWN":
		return s.Dim("[OFF ]")
	case "UNPROBED":
		return s.Cyan("[ROBO]")
	default:
		return s.Dim("[ —  ]")
	}
}

func (s Styler) Grade(grade string, score int) string {
	txt := fmt.Sprintf("%s (%d/100)", grade, score)
	switch {
	case strings.HasPrefix(grade, "A"):
		return s.BoldGreen(txt)
	case grade == "B":
		return s.BoldCyan(txt)
	case grade == "C":
		return s.BoldYellow(txt)
	default:
		return s.BoldRed(txt)
	}
}

var reANSI = regexp.MustCompile(`\x1b\[[0-9;?]*[a-zA-Z]|\x1b\]8;;[^\x1b\x07]*(?:\x1b\\|\x07)`)

func StripANSI(str string) string {
	return reANSI.ReplaceAllString(str, "")
}

func visibleLen(str string) int {
	clean := reANSI.ReplaceAllString(str, "")
	return utf8.RuneCountInString(clean)
}

func padRight(str string, width int) string {
	v := visibleLen(str)
	if v >= width {
		return str
	}
	return str + strings.Repeat(" ", width-v)
}

func padLeft(str string, width int) string {
	v := visibleLen(str)
	if v >= width {
		return str
	}
	return strings.Repeat(" ", width-v) + str
}

func detectTermWidth() int {
	if envCols := strings.TrimSpace(os.Getenv("COLUMNS")); envCols != "" {
		if n, err := strconv.Atoi(envCols); err == nil && n >= 72 {
			if n > 144 {
				return 144
			}
			return n
		}
	}
	if cols, _ := GetTerminalSize(os.Stdout); cols >= 60 {
		w := cols - 2
		if w > 144 {
			w = 144
		}
		return w
	}
	return 116
}

func truncateANSI(s string, maxCols int) string {
	if maxCols <= 4 {
		return ""
	}
	if visibleLen(s) <= maxCols {
		return s
	}
	target := maxCols - 1
	var out strings.Builder
	vis := 0
	hasANSI := false
	inOSC8 := false
	i := 0
	for i < len(s) {
		if s[i] == '\x1b' && i+1 < len(s) && s[i+1] == '[' {
			hasANSI = true
			end := i + 2
			for end < len(s) && !((s[end] >= 'a' && s[end] <= 'z') || (s[end] >= 'A' && s[end] <= 'Z')) {
				end++
			}
			if end < len(s) {
				end++
			}
			out.WriteString(s[i:end])
			i = end
			continue
		}
		if s[i] == '\x1b' && i+4 < len(s) && strings.HasPrefix(s[i:], "\x1b]8;;") {
			end := i + 5
			termLen := 0
			for end < len(s) {
				if s[end] == '\x07' {
					termLen = 1
					break
				}
				if s[end] == '\x1b' && end+1 < len(s) && s[end+1] == '\\' {
					termLen = 2
					break
				}
				end++
			}
			if termLen > 0 {
				seq := s[i : end+termLen]
				out.WriteString(seq)
				payload := s[i+5 : end]
				inOSC8 = payload != ""
				i = end + termLen
				continue
			}
		}
		r, sz := utf8.DecodeRuneInString(s[i:])
		if vis >= target {
			break
		}
		out.WriteRune(r)
		vis++
		i += sz
	}
	out.WriteRune('…')
	if inOSC8 {
		out.WriteString("\x1b]8;;\x1b\\")
	}
	if hasANSI {
		out.WriteString("\x1b[0m")
	}
	return out.String()
}

func wrapVisibleText(text string, maxWidth int) []string {
	if maxWidth < 16 {
		maxWidth = 16
	}
	var result []string
	for _, rawLine := range strings.Split(text, "\n") {
		if visibleLen(rawLine) <= maxWidth {
			result = append(result, rawLine)
			continue
		}
		words := strings.Fields(rawLine)
		if len(words) == 0 {
			result = append(result, "")
			continue
		}
		cur := ""
		for _, w := range words {
			wLen := visibleLen(w)
			if cur == "" {
				if wLen <= maxWidth {
					cur = w
				} else {
					clean := StripANSI(w)
					runes := []rune(clean)
					for len(runes) > maxWidth {
						result = append(result, string(runes[:maxWidth]))
						runes = runes[maxWidth:]
					}
					cur = string(runes)
				}
				continue
			}
			if visibleLen(cur)+1+wLen <= maxWidth {
				cur += " " + w
			} else {
				result = append(result, cur)
				cur = w
			}
		}
		if cur != "" {
			result = append(result, cur)
		}
	}
	if len(result) == 0 {
		return []string{""}
	}
	return result
}

func printPanel(w io.Writer, st Styler, title string, lines []string, width int, borderColor func(string) string) {
	inner := width - 4
	if inner < 40 {
		inner = 40
		width = inner + 4
	}
	if borderColor == nil || !GlobalColorAccent {
		borderColor = st.Dim
	}

	var top string
	if title == "" {
		top = borderColor("╭" + strings.Repeat("─", width-2) + "╮")
	} else {
		tVis := visibleLen(title)
		if tVis > width-6 {
			title = truncateANSI(title, width-6)
			tVis = visibleLen(title)
		}
		rem := (width - 2) - (tVis + 2)
		if rem < 2 {
			rem = 2
		}
		left := rem / 2
		right := rem - left
		top = borderColor("╭"+strings.Repeat("─", left)+" ") + title + borderColor(" "+strings.Repeat("─", right)+"╮")
	}
	fmt.Fprintln(w, top)
	for _, ln := range lines {
		for _, sub := range wrapVisibleText(ln, inner) {
			fmt.Fprintf(w, "%s %s %s\n", borderColor("│"), padRight(sub, inner), borderColor("│"))
		}
	}
	fmt.Fprintln(w, borderColor("╰"+strings.Repeat("─", width-2)+"╯"))
}

func printSectionHeader(w io.Writer, st Styler, num, title string, width int) {
	fmt.Fprintln(w)
	hdr := fmt.Sprintf("[%s] %s ", num, title)
	if visibleLen(hdr) > width-4 {
		hdr = truncateANSI(hdr, width-4) + " "
	}
	rem := width - visibleLen(hdr)
	if rem < 2 {
		rem = 2
	}
	fmt.Fprintln(w, st.BoldWhite(hdr)+st.Dim(strings.Repeat("─", rem)))
}

type kvPair struct {
	Key string
	Val string
}

func formatKVLines(st Styler, rows []kvPair, keyWidth, totalWidth int) []string {
	valWidth := totalWidth - keyWidth - 2
	if valWidth < 24 {
		valWidth = 24
	}
	var out []string
	for _, r := range rows {
		if strings.TrimSpace(StripANSI(r.Val)) == "" {
			continue
		}
		wrapped := wrapVisibleText(r.Val, valWidth)
		for i, ln := range wrapped {
			if i == 0 {
				out = append(out, st.Muted(padRight(r.Key, keyWidth))+"  "+ln)
			} else {
				out = append(out, strings.Repeat(" ", keyWidth+2)+ln)
			}
		}
	}
	return out
}

func printKV(w io.Writer, st Styler, rows []kvPair, keyWidth, totalWidth int) {
	valWidth := totalWidth - keyWidth - 4
	if valWidth < 28 {
		valWidth = 28
	}
	for _, r := range rows {
		if strings.TrimSpace(StripANSI(r.Val)) == "" {
			continue
		}
		wrapped := wrapVisibleText(r.Val, valWidth)
		for i, ln := range wrapped {
			if i == 0 {
				fmt.Fprintf(w, "  %s  %s\n", st.Muted(padRight(r.Key, keyWidth)), ln)
			} else {
				fmt.Fprintf(w, "  %s  %s\n", strings.Repeat(" ", keyWidth), ln)
			}
		}
	}
}

type colSpec struct {
	Title      string
	Width      int
	RightAlign bool
}

func fitColumnsToWidth(cols []colSpec, maxTermWidth int) []colSpec {
	out := make([]colSpec, len(cols))
	copy(out, cols)
	if len(out) == 0 {
		return out
	}
	overhead := 3 + 3*(len(out)-1)
	avail := maxTermWidth - overhead
	if avail < len(out)*8 {
		return out
	}
	sumW := 0
	for _, c := range out {
		sumW += c.Width
	}
	if sumW <= avail {
		return out
	}
	for sumW > avail {
		widestIdx := -1
		widestVal := 10
		for i, c := range out {
			if c.Width > widestVal {
				widestVal = c.Width
				widestIdx = i
			}
		}
		if widestIdx < 0 {
			break
		}
		out[widestIdx].Width--
		sumW--
	}
	return out
}

func formatTableCell(st Styler, val string, colWidth int) []string {
	clean := strings.TrimSpace(StripANSI(val))
	if clean != "" && !strings.ContainsAny(clean, " \t\n") {
		if visibleLen(val) <= colWidth {
			return []string{val}
		}
		if strings.HasPrefix(clean, "http://") || strings.HasPrefix(clean, "https://") {
			disp := truncateEllipsis(clean, colWidth)
			if !st.NoColor {
				return []string{"\x1b]8;;" + clean + "\x1b\\" + st.Text(disp) + "\x1b]8;;\x1b\\"}
			}
			return []string{disp}
		}
		return []string{truncateANSI(val, colWidth)}
	}
	return wrapVisibleText(val, colWidth)
}

func printTable(w io.Writer, st Styler, cols []colSpec, rows [][]string, optWidth ...int) {
	if len(rows) == 0 {
		return
	}
	maxTermWidth := detectTermWidth()
	if len(optWidth) > 0 && optWidth[0] > 0 {
		maxTermWidth = optWidth[0]
	}
	cols = fitColumnsToWidth(cols, maxTermWidth)

	var hdrParts []string
	totalW := 2
	for i, c := range cols {
		titleTxt := truncateStr(c.Title, c.Width)
		cell := padRight(titleTxt, c.Width)
		if c.RightAlign {
			cell = padLeft(titleTxt, c.Width)
		}
		hdrParts = append(hdrParts, st.Bold(cell))
		totalW += c.Width
		if i > 0 {
			totalW += 3
		}
	}
	fmt.Fprintln(w, "  "+strings.Join(hdrParts, "   "))
	fmt.Fprintln(w, " "+st.Dim(strings.Repeat("─", minInt(totalW, maxTermWidth-1))))

	for _, row := range rows {
		wrappedCols := make([][]string, len(cols))
		maxH := 1
		for i, c := range cols {
			val := ""
			if i < len(row) {
				val = row[i]
			}
			wl := formatTableCell(st, val, c.Width)
			wrappedCols[i] = wl
			if len(wl) > maxH {
				maxH = len(wl)
			}
		}
		for lineIdx := 0; lineIdx < maxH; lineIdx++ {
			var parts []string
			for i, c := range cols {
				seg := ""
				if lineIdx < len(wrappedCols[i]) {
					seg = wrappedCols[i][lineIdx]
				}
				if c.RightAlign {
					parts = append(parts, padLeft(seg, c.Width))
				} else {
					parts = append(parts, padRight(seg, c.Width))
				}
			}
			fmt.Fprintln(w, "  "+strings.Join(parts, "   "))
		}
	}
}

func RenderErrorPanel(w io.Writer, st Styler, title, msg string) {
	width := detectTermWidth()
	printPanel(w, st, st.BoldWhite(title), strings.Split(msg, "\n"), width, st.Dim)
}

func RenderBarMono(st Styler, val, maxVal, width int) string {
	if width < 4 {
		width = 4
	}
	if maxVal <= 0 {
		return st.Dim(strings.Repeat("·", width))
	}
	filled := (val * width) / maxVal
	if val > 0 && filled == 0 {
		filled = 1
	}
	if filled > width {
		filled = width
	}
	return st.BoldWhite(strings.Repeat("█", filled)) + st.Dim(strings.Repeat("░", width-filled))
}

// ---------------------------------------------------------------------------
// ProgressUI — atomic progress screen for any module (Alternate Screen + DEC 2026)
// ---------------------------------------------------------------------------

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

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
			frame = (frame + 1) % len(spinnerFrames)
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
	spin := spinnerFrames[frame]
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
		buf.WriteString(truncateANSI(ln, maxLineCols))
		buf.WriteString("\x1b[K\r\n")
	}
	buf.WriteString("\x1b[J\x1b[?2026l")

	_, _ = p.out.Write(buf.Bytes())
}
