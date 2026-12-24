package modules

import (
	"io"
	"strings"

	"github.com/x0arch/sonde/internal/netx"
	"github.com/x0arch/sonde/internal/ui"
)

type (
	AnonymityStatus = netx.AnonymityStatus
	ResolvedTarget  = netx.ResolvedTarget
	ProxyConfig     = netx.ProxyConfig
	Styler          = ui.Styler
	ProgressUI      = ui.ProgressUI
	PhaseDef        = ui.PhaseDef
)

type kvPair struct {
	Key string
	Val string
}

type colSpec struct {
	Title      string
	Width      int
	RightAlign bool
}

func toUIKVPairs(rows []kvPair) []ui.KVPair {
	out := make([]ui.KVPair, len(rows))
	for i, r := range rows {
		out[i] = ui.KVPair{Key: r.Key, Val: r.Val}
	}
	return out
}

func toUIColSpecs(cols []colSpec) []ui.ColSpec {
	out := make([]ui.ColSpec, len(cols))
	for i, c := range cols {
		out[i] = ui.ColSpec{Title: c.Title, Width: c.Width, RightAlign: c.RightAlign}
	}
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func firstNonEmpty(vals ...string) string { return netx.FirstNonEmpty(vals...) }
func truncateStr(s string, n int) string  { return ui.TruncateStr(s, n) }
func truncateEllipsis(s string, n int) string {
	return ui.TruncateEllipsis(s, n)
}
func visibleLen(s string) int                  { return ui.VisibleLen(s) }
func padRight(s string, w int) string          { return ui.PadRight(s, w) }
func padLeft(s string, w int) string           { return ui.PadLeft(s, w) }
func detectTermWidth() int                     { return ui.DetectTermWidth() }
func StripANSI(s string) string                { return ui.StripANSI(s) }
func wrapVisibleText(s string, w int) []string { return ui.WrapVisibleText(s, w) }
func RenderBarMono(st Styler, val, maxVal, width int) string {
	return ui.RenderBarMono(st, val, maxVal, width)
}
func printPanel(w io.Writer, st Styler, title string, lines []string, width int, borderColor func(string) string) {
	ui.PrintPanel(w, st, title, lines, width, borderColor)
}
func printSectionHeader(w io.Writer, st Styler, num, title string, width int) {
	ui.PrintSectionHeader(w, st, num, title, width)
}
func printKV(w io.Writer, st Styler, rows []kvPair, keyWidth, totalWidth int) {
	ui.PrintKV(w, st, toUIKVPairs(rows), keyWidth, totalWidth)
}
func formatKVLines(st Styler, rows []kvPair, keyWidth, totalWidth int) []string {
	return ui.FormatKVLines(st, toUIKVPairs(rows), keyWidth, totalWidth)
}
func printTable(w io.Writer, st Styler, cols []colSpec, rows [][]string, optWidth ...int) {
	ui.PrintTable(w, st, toUIColSpecs(cols), rows, optWidth...)
}

// Exported target classifiers and helpers used by internal/engine and CLI.

func MaskSecretString(s string) string { return maskSecretString(s) }

func LooksLikeToken(s string) bool {
	return strings.Contains(s, "-----BEGIN ") ||
		(strings.HasPrefix(s, "eyJ") && strings.Count(s, ".") == 2) ||
		reDiscordTok.MatchString(s) ||
		reTelegramBot.MatchString(s) ||
		reAWSKeyID.MatchString(s) ||
		reGitHubClassic.MatchString(s) ||
		reGitHubFine.MatchString(s) ||
		reGoogleAIza.MatchString(s) ||
		reSlackToken.MatchString(s) ||
		strings.HasPrefix(s, "sk_live_") || strings.HasPrefix(s, "sk-proj-") || strings.HasPrefix(s, "sk-ant-") ||
		strings.HasPrefix(s, "glpat-") || strings.HasPrefix(s, "hf_") || strings.HasPrefix(s, "npm_") ||
		strings.HasPrefix(s, "ssh-ed25519 ") || strings.HasPrefix(s, "ssh-rsa ") ||
		reUUID.MatchString(s)
}

func LooksLikeCVE(s string) bool { return reCVEID.MatchString(s) }
func LooksLikeASN(s string) bool { return reASNID.MatchString(s) }
func LooksLikeMAC(s string) bool { return reMACAddr.MatchString(s) }
func LooksLikeHash(s string) bool {
	return reMD5.MatchString(s) || reSHA1.MatchString(s) || reSHA256.MatchString(s)
}
func LooksLikeEmail(s string) bool {
	return reStrictEmail.MatchString(s)
}

func ClassifyCryptoAddress(raw string) (chain, format, norm string, validChecksum bool, err error) {
	return classifyCryptoAddress(raw)
}

func CheckLuhnMod10(digits string) bool { return checkLuhnMod10(digits) }
func LooksLikeUsername(s string) bool   { return reUsernameValid.MatchString(s) }
func ExtractEmailsFromText(s string, n int) []string {
	return reEmailInText.FindAllString(s, n)
}
func AppendUniqueStr(slice []string, item string) []string {
	return appendUniqueStr(slice, item)
}
