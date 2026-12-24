package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------------------
// GIT OSINT — Developer / repository recon (GitHub & GitLab):
// real emails and author names from commit history, SSH/GPG keys (.keys / .gpg)
// with binary RFC 4880 & OpenSSH parsing, true OS timezone from .patch headers,
// and a chronobiological activity profile (24h schedule and sleep window).
// ---------------------------------------------------------------------------

type GitSSHKeyInfo struct {
	KeyType     string `json:"key_type"`
	Bits        int    `json:"bits,omitempty"`
	Fingerprint string `json:"sha256_fingerprint"`
	Comment     string `json:"comment,omitempty"`
}

type GitGPGKeyInfo struct {
	KeyID       string   `json:"key_id"`
	Algo        string   `json:"algorithm"`
	CreatedDate string   `json:"created_date,omitempty"`
	UserIDs     []string `json:"user_ids,omitempty"`
}

type GitIdentityHit struct {
	Name       string   `json:"name"`
	Email      string   `json:"email"`
	IsNoReply  bool     `json:"is_noreply"`
	DecodedUID string   `json:"decoded_numeric_uid,omitempty"`
	Commits    int      `json:"commits_seen"`
	Repos      []string `json:"repos,omitempty"`
}

type GitTimezoneVote struct {
	Offset string `json:"utc_offset"`
	Count  int    `json:"commits"`
}

type GitChronoProfile struct {
	TotalSamples     int               `json:"total_timestamps"`
	PrimaryTZOffset  string            `json:"primary_utc_offset"`
	TimezoneSource   string            `json:"timezone_source"` // "Git .patch Raw Header (Exact OS TZ)" or "Sleep-Window Inference"
	RegionHint       string            `json:"region_hint"`
	SleepWindowLocal string            `json:"estimated_sleep_window"`
	PeakHoursLocal   string            `json:"peak_work_hours"`
	ScheduleType     string            `json:"schedule_archetype"` // Daytime office / Night owl / Flexible freelance
	WeekdayPct       float64           `json:"weekday_percent"`
	WeekendPct       float64           `json:"weekend_percent"`
	HourlyLocal      [24]int           `json:"hourly_histogram_local"`
	WeekdayCounts    [7]int            `json:"weekday_histogram"` // 0=Mon .. 6=Sun
	ObservedOffsets  []GitTimezoneVote `json:"observed_patch_offsets,omitempty"`
}

type GitReport struct {
	Platform        string           `json:"platform"` // GitHub | GitLab
	TargetKind      string           `json:"target_kind"` // Profile | Repository
	Owner           string           `json:"owner"`
	Repo            string           `json:"repo,omitempty"`
	TimestampUTC    string           `json:"timestamp_utc"`
	DurationMS      int64            `json:"duration_ms"`
	TunnelMode      string           `json:"tunnel_mode"`
	DisplayName     string           `json:"display_name,omitempty"`
	NumericID       string           `json:"numeric_id,omitempty"`
	Bio             string           `json:"bio,omitempty"`
	Company         string           `json:"company,omitempty"`
	Location        string           `json:"location,omitempty"`
	Blog            string           `json:"blog,omitempty"`
	PublicEmail     string           `json:"public_email,omitempty"`
	CreatedAt       string           `json:"created_at,omitempty"`
	PublicRepos     int              `json:"public_repos"`
	Followers       int              `json:"followers"`
	TopLanguages    []string         `json:"top_languages,omitempty"`
	Organizations   []string         `json:"organizations,omitempty"`
	SSHKeys         []GitSSHKeyInfo  `json:"ssh_keys,omitempty"`
	GPGKeys         []GitGPGKeyInfo  `json:"gpg_keys,omitempty"`
	Identities      []GitIdentityHit `json:"commit_identities"`
	SecretHints     []string         `json:"commit_secret_warnings,omitempty"`
	Chrono          GitChronoProfile `json:"chronobiology"`
	Pivots          []string         `json:"suggested_pivots,omitempty"`
}

var (
	reNoReplyGH    = regexp.MustCompile(`^(\d+)\+([^@]+)@users\.noreply\.github\.com$`)
	rePatchDateTZ  = regexp.MustCompile(`(?m)^Date:\s+[^\r\n]*?([+-]\d{4})\s*$`)
	reCommitSecret = regexp.MustCompile(`(?i)(ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|sk-[A-Za-z0-9]{32,}|\d{8,10}:AA[A-Za-z0-9_-]{33})`)
)

func parseGitTargetInput(raw string) (platform, owner, repo string, err error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "@")
	if s == "" {
		return "", "", "", fmt.Errorf("empty git recon target")
	}
	platform = "GitHub"
	if strings.Contains(s, "://") {
		u, uerr := url.Parse(s)
		if uerr != nil {
			return "", "", "", uerr
		}
		h := strings.ToLower(u.Hostname())
		if strings.Contains(h, "gitlab") {
			platform = "GitLab"
		}
		parts := filterNonEmpty(strings.Split(strings.Trim(u.Path, "/"), "/")...)
		if len(parts) == 0 {
			return "", "", "", fmt.Errorf("failed to extract username from URL '%s'", raw)
		}
		owner = parts[0]
		if len(parts) >= 2 && parts[1] != "-" {
			repo = strings.TrimSuffix(parts[1], ".git")
		}
		return platform, owner, repo, nil
	}
	if strings.HasPrefix(strings.ToLower(s), "gitlab.com/") {
		platform = "GitLab"
		s = s[len("gitlab.com/"):]
	} else if strings.HasPrefix(strings.ToLower(s), "github.com/") {
		s = s[len("github.com/"):]
	} else if strings.HasPrefix(strings.ToLower(s), "gitlab:") {
		platform = "GitLab"
		s = s[len("gitlab:"):]
	}
	parts := filterNonEmpty(strings.Split(strings.Trim(s, "/"), "/")...)
	if len(parts) == 0 {
		return "", "", "", fmt.Errorf("invalid target '%s'", raw)
	}
	owner = parts[0]
	if len(parts) >= 2 {
		repo = strings.TrimSuffix(parts[1], ".git")
	}
	return platform, owner, repo, nil
}

// Parse public OpenSSH keys (.keys): type, RSA/ECDSA/Ed25519 bit size, SHA256 fingerprint, and comment
func parseOpenSSHAuthorizedKeys(raw string) []GitSSHKeyInfo {
	var out []GitSSHKeyInfo
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ktype := fields[0]
		blob, err := base64.StdEncoding.DecodeString(fields[1])
		if err != nil {
			continue
		}
		sum := sha256.Sum256(blob)
		fp := "SHA256:" + strings.TrimRight(base64.StdEncoding.EncodeToString(sum[:]), "=")
		comment := ""
		if len(fields) >= 3 {
			comment = strings.Join(fields[2:], " ")
		}
		bits := estimateSSHKeyBits(ktype, blob)
		out = append(out, GitSSHKeyInfo{
			KeyType:     ktype,
			Bits:        bits,
			Fingerprint: fp,
			Comment:     comment,
		})
	}
	return out
}

func estimateSSHKeyBits(ktype string, blob []byte) int {
	switch {
	case strings.Contains(ktype, "ed25519"):
		return 256
	case strings.Contains(ktype, "nistp256"):
		return 256
	case strings.Contains(ktype, "nistp384"):
		return 384
	case strings.Contains(ktype, "nistp521"):
		return 521
	case ktype == "ssh-rsa":
		// OpenSSH wire format: [len:string "ssh-rsa"] [len:mpint e] [len:mpint n]
		r := blob
		readBytes := func() ([]byte, bool) {
			if len(r) < 4 {
				return nil, false
			}
			n := int(binary.BigEndian.Uint32(r[:4]))
			r = r[4:]
			if n < 0 || n > len(r) {
				return nil, false
			}
			b := r[:n]
			r = r[n:]
			return b, true
		}
		if _, ok := readBytes(); !ok {
			return 0
		}
		if _, ok := readBytes(); !ok {
			return 0
		}
		mod, ok := readBytes()
		if !ok {
			return 0
		}
		for len(mod) > 0 && mod[0] == 0 {
			mod = mod[1:]
		}
		if len(mod) == 0 {
			return 0
		}
		lead := mod[0]
		topBits := 0
		for lead > 0 {
			topBits++
			lead >>= 1
		}
		return (len(mod)-1)*8 + topBits
	}
	return 0
}

// Native RFC 4880 parser for OpenPGP ASCII-armored keys (.gpg): extracts creation date, algorithm, and UserIDs
func parseArmoredGPGKeys(armored string) []GitGPGKeyInfo {
	var out []GitGPGKeyInfo
	blocks := strings.Split(armored, "-----BEGIN PGP PUBLIC KEY BLOCK-----")
	for _, blk := range blocks[1:] {
		endIdx := strings.Index(blk, "-----END PGP PUBLIC KEY BLOCK-----")
		if endIdx > 0 {
			blk = blk[:endIdx]
		}
		var b64Buf strings.Builder
		inBody := false
		lines := strings.Split(strings.ReplaceAll(blk, "\r\n", "\n"), "\n")
		for i, ln := range lines {
			trimmed := strings.TrimSpace(ln)
			if i == 0 && trimmed == "" {
				continue
			}
			if !inBody {
				if trimmed == "" {
					inBody = true
				} else if !strings.Contains(trimmed, ":") {
					inBody = true
					b64Buf.WriteString(trimmed)
				}
				continue
			}
			if strings.HasPrefix(trimmed, "=") { // CRC24 checksum
				break
			}
			b64Buf.WriteString(trimmed)
		}
		raw, err := base64.StdEncoding.DecodeString(b64Buf.String())
		if err != nil || len(raw) < 8 {
			continue
		}
		if info := parseOpenPGPPackets(raw); info.Algo != "" || len(info.UserIDs) > 0 {
			out = append(out, info)
		}
	}
	return out
}

func parseOpenPGPPackets(data []byte) GitGPGKeyInfo {
	var info GitGPGKeyInfo
	algoNames := map[byte]string{
		1: "RSA", 2: "RSA-Enc", 3: "RSA-Sign", 16: "ElGamal",
		17: "DSA", 18: "ECDH", 19: "ECDSA", 22: "Ed25519",
	}
	i := 0
	seenPrimary := false
	for i < len(data) {
		hdr := data[i]
		if hdr&0x80 == 0 {
			break
		}
		i++
		var tag byte
		var bodyLen int
		if hdr&0x40 != 0 {
			// New packet format
			tag = hdr & 0x3F
			if i >= len(data) {
				break
			}
			l0 := data[i]
			i++
			switch {
			case l0 < 192:
				bodyLen = int(l0)
			case l0 < 224:
				if i >= len(data) {
					return info
				}
				bodyLen = ((int(l0) - 192) << 8) + int(data[i]) + 192
				i++
			case l0 == 255:
				if i+4 > len(data) {
					return info
				}
				bodyLen = int(binary.BigEndian.Uint32(data[i : i+4]))
				i += 4
			default:
				return info // partial body length
			}
		} else {
			// Old packet format
			tag = (hdr >> 2) & 0x0F
			lenType := hdr & 0x03
			switch lenType {
			case 0:
				if i >= len(data) {
					return info
				}
				bodyLen = int(data[i])
				i++
			case 1:
				if i+2 > len(data) {
					return info
				}
				bodyLen = int(binary.BigEndian.Uint16(data[i : i+2]))
				i += 2
			case 2:
				if i+4 > len(data) {
					return info
				}
				bodyLen = int(binary.BigEndian.Uint32(data[i : i+4]))
				i += 4
			default:
				bodyLen = len(data) - i
			}
		}
		if bodyLen < 0 || i+bodyLen > len(data) {
			break
		}
		pkt := data[i : i+bodyLen]
		i += bodyLen

		if tag == 6 && !seenPrimary && len(pkt) >= 6 { // Public-Key Packet (Tag 6)
			seenPrimary = true
			ver := pkt[0]
			if ver == 4 && len(pkt) >= 6 {
				ts := int64(binary.BigEndian.Uint32(pkt[1:5]))
				algo := pkt[5]
				info.CreatedDate = time.Unix(ts, 0).UTC().Format("2006-01-02")
				info.Algo = firstNonEmpty(algoNames[algo], fmt.Sprintf("OpenPGP-Algo-%d", algo))
				// RFC 4880 v4 fingerprint = SHA-1(0x99 || uint16(len(pkt)) || pkt)
				// Compute v4 KeyID per RFC 4880 Section 12.2
				info.KeyID = computeOpenPGPv4Fingerprint(pkt)
			}
		} else if tag == 13 { // User ID Packet (Tag 13)
			uid := strings.TrimSpace(string(bytes.ToValidUTF8(pkt, []byte("?"))))
			if uid != "" {
				info.UserIDs = appendUniqueStr(info.UserIDs, uid)
			}
		}
	}
	return info
}

func computeOpenPGPv4Fingerprint(pubPkt []byte) string {
	// Delegate to sha1OpenPGPv4KeyID in mod_pass_token.go (shared with HIBP k-Anonymity)
	return sha1OpenPGPv4KeyID(pubPkt)
}

func regionHintFromOffset(offsetStr string) string {
	hints := map[string]string{
		"-1000": "US Hawaii (HST)",
		"-0800": "US/CA West Coast (PST: California / Seattle / Vancouver)",
		"-0700": "US West / Mountain (PDT / MST)",
		"-0600": "US Central / Mexico (CST)",
		"-0500": "US East Coast / Colombia (EST: NY / Toronto)",
		"-0400": "US East DST / Chile / Atlantic (EDT)",
		"-0300": "Brazil / Argentina (BRT / ART)",
		"+0000": "UK / Ireland / Portugal / Iceland (UTC/GMT) or CI/Server UTC",
		"+0100": "Central Europe / UK BST (CET: DE / FR / PL / NL / ES)",
		"+0200": "Eastern Europe / CEST (UA / Baltics / FI / IL / DE-Summer)",
		"+0300": "MSK / TRT / EEST (Moscow, Minsk, St. Petersburg, Istanbul, Helsinki-Summer)",
		"+0330": "Iran (IRST)",
		"+0400": "Caucasus / UAE / Samara (Tbilisi, Yerevan, Baku, Dubai)",
		"+0430": "Afghanistan",
		"+0500": "Urals / Western Kazakhstan / Uzbekistan (Yekaterinburg, Tashkent, Almaty)",
		"+0530": "India / Sri Lanka (IST)",
		"+0600": "Omsk / Kyrgyzstan / Bangladesh (Bishkek)",
		"+0700": "Siberia / SE Asia (Novosibirsk, Krasnoyarsk, Tomsk, Bangkok, Vietnam, Jakarta)",
		"+0800": "Irkutsk / China / Singapore / Hong Kong / Taiwan (CST / SGT)",
		"+0900": "Yakutsk / Japan / South Korea (JST / KST)",
		"+1000": "Vladivostok / Eastern Australia (VLAT / AEST)",
	}
	if h, ok := hints[offsetStr]; ok {
		return h
	}
	return "Local offset " + offsetStr
}

func parseOffsetMinutes(off string) (int, bool) {
	if len(off) != 5 || (off[0] != '+' && off[0] != '-') {
		return 0, false
	}
	hh, err1 := strconv.Atoi(off[1:3])
	mm, err2 := strconv.Atoi(off[3:5])
	if err1 != nil || err2 != nil {
		return 0, false
	}
	mins := hh*60 + mm
	if off[0] == '-' {
		mins = -mins
	}
	return mins, true
}

func buildChronoProfile(utcTimestamps []time.Time, patchOffsets map[string]int) GitChronoProfile {
	var prof GitChronoProfile
	prof.TotalSamples = len(utcTimestamps)
	if len(utcTimestamps) == 0 {
		return prof
	}

	var votes []GitTimezoneVote
	for k, v := range patchOffsets {
		votes = append(votes, GitTimezoneVote{Offset: k, Count: v})
	}
	sort.Slice(votes, func(i, j int) bool {
		if votes[i].Count != votes[j].Count {
			return votes[i].Count > votes[j].Count
		}
		return votes[i].Offset < votes[j].Offset
	})
	prof.ObservedOffsets = votes

	chosenOffsetMin := 0
	hasExactPatchTZ := false
	// If a non-zero offset is present in .patch (or +0000 dominates exclusively)
	for _, v := range votes {
		if v.Offset != "+0000" {
			if m, ok := parseOffsetMinutes(v.Offset); ok {
				chosenOffsetMin = m
				prof.PrimaryTZOffset = v.Offset
				prof.TimezoneSource = "Git .patch Raw Header (author OS timezone)"
				hasExactPatchTZ = true
				break
			}
		}
	}
	if !hasExactPatchTZ && len(votes) > 0 && votes[0].Offset == "+0000" {
		prof.PrimaryTZOffset = "+0000"
		prof.TimezoneSource = "Git .patch Raw Header (+0000 UTC / UK)"
		hasExactPatchTZ = true
	}

	// If .patch is unavailable (e.g., events only), estimate TZ from the 7-hour UTC sleep trough (assuming 01:00..08:00 local)
	if !hasExactPatchTZ {
		var utcHours [24]int
		for _, t := range utcTimestamps {
			utcHours[t.UTC().Hour()]++
		}
		minSum := math.MaxInt32
		sleepStartUTC := 0
		for start := 0; start < 24; start++ {
			s := 0
			for d := 0; d < 7; d++ {
				s += utcHours[(start+d)%24]
			}
			if s < minSum {
				minSum = s
				sleepStartUTC = start
			}
		}
		// Assume sleep starts ~01:00 local => local = UTC + offset => 1 = sleepStartUTC + offset
		offHours := 1 - sleepStartUTC
		for offHours <= -12 {
			offHours += 24
		}
		for offHours > 14 {
			offHours -= 24
		}
		chosenOffsetMin = offHours * 60
		sign := "+"
		absH := offHours
		if absH < 0 {
			sign = "-"
			absH = -absH
		}
		prof.PrimaryTZOffset = fmt.Sprintf("%s%02d00", sign, absH)
		prof.TimezoneSource = "Chronobiological estimate from 7h sleep window"
	}

	prof.RegionHint = regionHintFromOffset(prof.PrimaryTZOffset)
	locZone := time.FixedZone("TargetLocal", chosenOffsetMin*60)

	weekdays := 0
	weekends := 0
	for _, ts := range utcTimestamps {
		lt := ts.In(locZone)
		prof.HourlyLocal[lt.Hour()]++
		wd := int(lt.Weekday()) // 0=Sun, 1=Mon..6=Sat
		monIdx := (wd + 6) % 7  // 0=Mon .. 6=Sun
		prof.WeekdayCounts[monIdx]++
		if monIdx < 5 {
			weekdays++
		} else {
			weekends++
		}
	}
	prof.WeekdayPct = math.Round((float64(weekdays)/float64(len(utcTimestamps)))*1000) / 10
	prof.WeekendPct = math.Round((float64(weekends)/float64(len(utcTimestamps)))*1000) / 10

	// Find the 7-hour minimum activity window (sleep) and 4-hour local peak
	minSleep := math.MaxInt32
	sleepStart := 0
	maxPeak := -1
	peakStart := 0
	for h := 0; h < 24; h++ {
		s7 := 0
		for d := 0; d < 7; d++ {
			s7 += prof.HourlyLocal[(h+d)%24]
		}
		if s7 < minSleep {
			minSleep = s7
			sleepStart = h
		}
		p4 := 0
		for d := 0; d < 4; d++ {
			p4 += prof.HourlyLocal[(h+d)%24]
		}
		if p4 > maxPeak {
			maxPeak = p4
			peakStart = h
		}
	}
	prof.SleepWindowLocal = fmt.Sprintf("%02d:00–%02d:00", sleepStart, (sleepStart+7)%24)
	prof.PeakHoursLocal = fmt.Sprintf("%02d:00–%02d:00", peakStart, (peakStart+4)%24)

	nightCommits := 0
	officeCommits := 0
	for h := 0; h < 24; h++ {
		if h >= 22 || h <= 4 {
			nightCommits += prof.HourlyLocal[h]
		}
		if h >= 9 && h <= 18 {
			officeCommits += prof.HourlyLocal[h]
		}
	}
	switch {
	case prof.WeekdayPct >= 78 && officeCommits*100/len(utcTimestamps) >= 58:
		prof.ScheduleType = "Corporate / Office Schedule (weekdays 09:00–18:00)"
	case nightCommits*100/len(utcTimestamps) >= 35:
		prof.ScheduleType = "Night Owl (late-night / after-hours coding)"
	case prof.WeekendPct >= 38:
		prof.ScheduleType = "Hobby / Open-Source (evenings and weekends)"
	default:
		prof.ScheduleType = "Mixed / Flexible Engineering Schedule (Remote/Freelance)"
	}
	return prof
}

func RunGitOSINT(ctx context.Context, rawTarget string, proxy *ProxyConfig, timeout time.Duration, prog *ProgressUI) (GitReport, error) {
	t0 := time.Now()
	platform, owner, repo, err := parseGitTargetInput(rawTarget)
	if err != nil {
		return GitReport{}, err
	}
	tunnelDesc := "Direct (--direct)"
	if proxy != nil {
		tunnelDesc = proxy.DisplayURL()
	}

	kind := "Profile"
	if repo != "" {
		kind = "Repository"
	}
	rep := GitReport{
		Platform:     platform,
		TargetKind:   kind,
		Owner:        owner,
		Repo:         repo,
		TimestampUTC: time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
		TunnelMode:   tunnelDesc,
	}

	client := NewHTTPClient(proxy, maxDuration(timeout, 8*time.Second), false, true)
	defer client.CloseIdleConnections()

	identMap := map[string]*GitIdentityHit{}
	var identMu sync.Mutex
	recordIdentity := func(name, email, repoName, msg string) {
		name = strings.TrimSpace(name)
		email = strings.ToLower(strings.TrimSpace(email))
		if email == "" && name == "" {
			return
		}
		key := email + "|" + strings.ToLower(name)
		identMu.Lock()
		defer identMu.Unlock()
		hit, ok := identMap[key]
		if !ok {
			isNR := strings.HasSuffix(email, "noreply.github.com") || strings.HasSuffix(email, "noreply.gitlab.com")
			uid := ""
			if m := reNoReplyGH.FindStringSubmatch(email); len(m) > 1 {
				uid = m[1]
			}
			hit = &GitIdentityHit{
				Name:       name,
				Email:      email,
				IsNoReply:  isNR,
				DecodedUID: uid,
			}
			identMap[key] = hit
		}
		hit.Commits++
		if repoName != "" && len(hit.Repos) < 5 {
			hit.Repos = appendUniqueStr(hit.Repos, repoName)
		}
		if msg != "" {
			for _, sm := range reCommitSecret.FindAllString(msg, 2) {
				masked := sm[:minInt(8, len(sm))] + "…" + sm[maxInt(0, len(sm)-4):]
				rep.SecretHints = appendUniqueStr(rep.SecretHints, fmt.Sprintf("%s in commit %s", masked, repoName))
			}
		}
	}

	var timestamps []time.Time
	patchOffsets := map[string]int{}
	var tsMu sync.Mutex
	addTS := func(iso string) {
		for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05.000Z", "2006-01-02T15:04:05.000-07:00"} {
			if parsed, perr := time.Parse(layout, strings.TrimSpace(iso)); perr == nil {
				tsMu.Lock()
				timestamps = append(timestamps, parsed)
				tsMu.Unlock()
				return
			}
		}
	}

	if platform == "GitLab" {
		if err := collectGitLabIntel(ctx, client, &rep, recordIdentity, addTS, patchOffsets, prog); err != nil {
			return rep, err
		}
	} else {
		if err := collectGitHubIntel(ctx, client, &rep, recordIdentity, addTS, patchOffsets, prog); err != nil {
			return rep, err
		}
	}

	for _, v := range identMap {
		rep.Identities = append(rep.Identities, *v)
	}
	sort.Slice(rep.Identities, func(i, j int) bool {
		if rep.Identities[i].IsNoReply != rep.Identities[j].IsNoReply {
			return !rep.Identities[i].IsNoReply // Real emails always first
		}
		return rep.Identities[i].Commits > rep.Identities[j].Commits
	})

	rep.Chrono = buildChronoProfile(timestamps, patchOffsets)

	// Build follow-up pivots
	rep.Pivots = appendUniqueStr(rep.Pivots, "nick:"+rep.Owner)
	if rep.PublicEmail != "" {
		rep.Pivots = appendUniqueStr(rep.Pivots, "email:"+rep.PublicEmail)
	}
	for _, id := range rep.Identities {
		if id.Email != "" && !id.IsNoReply {
			rep.Pivots = appendUniqueStr(rep.Pivots, "email:"+id.Email)
		}
	}
	for _, g := range rep.GPGKeys {
		for _, uid := range g.UserIDs {
			for _, em := range reEmailInText.FindAllString(uid, 3) {
				rep.Pivots = appendUniqueStr(rep.Pivots, "email:"+strings.ToLower(em))
			}
		}
	}
	if rep.Blog != "" {
		b := rep.Blog
		if !strings.HasPrefix(b, "http") {
			b = "https://" + b
		}
		if pu, perr := url.Parse(b); perr == nil && pu.Hostname() != "" {
			rep.Pivots = appendUniqueStr(rep.Pivots, "site:"+pu.Hostname())
		}
	}

	rep.DurationMS = time.Since(t0).Milliseconds()
	return rep, nil
}

func collectGitHubIntel(
	ctx context.Context,
	client *http.Client,
	rep *GitReport,
	recordIdentity func(name, email, repoName, msg string),
	addTS func(iso string),
	patchOffsets map[string]int,
	prog *ProgressUI,
) error {
	ghHeaders := map[string]string{
		"Accept":     "application/vnd.github+json",
		"User-Agent": curlUA,
	}
	uEsc := url.PathEscape(rep.Owner)

	if prog != nil {
		prog.UpdatePhase("profile", "GitHub profile, organizations, .keys and .gpg")
	}

	// 1. Owner profile
	var uData struct {
		ID          int64  `json:"id"`
		Login       string `json:"login"`
		Name        string `json:"name"`
		Bio         string `json:"bio"`
		Company     string `json:"company"`
		Blog        string `json:"blog"`
		Location    string `json:"location"`
		Email       string `json:"email"`
		PublicRepos int    `json:"public_repos"`
		Followers   int    `json:"followers"`
		CreatedAt   string `json:"created_at"`
	}
	st, err := FetchJSON(ctx, client, "https://api.github.com/users/"+uEsc, ghHeaders, &uData, 200, 404)
	if err != nil {
		return err
	}
	if st == 404 || uData.Login == "" {
		return fmt.Errorf("GitHub profile '%s' not found", rep.Owner)
	}
	rep.Owner = uData.Login
	rep.DisplayName = strings.TrimSpace(uData.Name)
	rep.NumericID = strconv.FormatInt(uData.ID, 10)
	rep.Bio = strings.Join(strings.Fields(uData.Bio), " ")
	rep.Company = strings.TrimSpace(uData.Company)
	rep.Location = strings.TrimSpace(uData.Location)
	rep.Blog = strings.TrimSpace(uData.Blog)
	rep.PublicEmail = strings.ToLower(strings.TrimSpace(uData.Email))
	rep.PublicRepos = uData.PublicRepos
	rep.Followers = uData.Followers
	if len(uData.CreatedAt) >= 10 {
		rep.CreatedAt = uData.CreatedAt[:10]
	}

	// Fetch in parallel: .keys, .gpg, orgs, events
	var wg sync.WaitGroup
	wg.Add(4)

	go func() {
		defer wg.Done()
		stK, bodyK, _, errK := FetchBytes(ctx, client, "https://github.com/"+uEsc+".keys", nil, 128*1024)
		if errK == nil && stK == 200 {
			rep.SSHKeys = parseOpenSSHAuthorizedKeys(string(bodyK))
		}
	}()

	go func() {
		defer wg.Done()
		stG, bodyG, _, errG := FetchBytes(ctx, client, "https://github.com/"+uEsc+".gpg", nil, 256*1024)
		if errG == nil && stG == 200 {
			rep.GPGKeys = parseArmoredGPGKeys(string(bodyG))
		}
	}()

	go func() {
		defer wg.Done()
		var orgs []struct {
			Login string `json:"login"`
		}
		if stO, errO := FetchJSON(ctx, client, "https://api.github.com/users/"+uEsc+"/orgs", ghHeaders, &orgs, 200); errO == nil && stO == 200 {
			for _, o := range orgs {
				rep.Organizations = appendUniqueStr(rep.Organizations, o.Login)
			}
		}
	}()

	go func() {
		defer wg.Done()
		var events []struct {
			Type      string `json:"type"`
			CreatedAt string `json:"created_at"`
			Repo      struct {
				Name string `json:"name"`
			} `json:"repo"`
			Payload struct {
				Commits []struct {
					Message string `json:"message"`
					Author  struct {
						Name  string `json:"name"`
						Email string `json:"email"`
					} `json:"author"`
				} `json:"commits"`
			} `json:"payload"`
		}
		if stE, errE := FetchJSON(ctx, client, "https://api.github.com/users/"+uEsc+"/events/public?per_page=100", ghHeaders, &events, 200); errE == nil && stE == 200 {
			for _, ev := range events {
				addTS(ev.CreatedAt)
				for _, c := range ev.Payload.Commits {
					recordIdentity(c.Author.Name, c.Author.Email, ev.Repo.Name, c.Message)
				}
			}
		}
	}()

	wg.Wait()
	if prog != nil {
		prog.DonePhase("profile", fmt.Sprintf("SSH:%d GPG:%d", len(rep.SSHKeys), len(rep.GPGKeys)))
		prog.UpdatePhase("commits", "scanning commit history and extracting .patch TZ")
	}

	// 2. Repositories to scan for commits
	type repoTarget struct {
		FullName string
		HTMLURL  string
	}
	var targets []repoTarget
	if rep.Repo != "" {
		full := rep.Owner + "/" + rep.Repo
		targets = append(targets, repoTarget{FullName: full, HTMLURL: "https://github.com/" + full})
	} else {
		var repos []struct {
			FullName string `json:"full_name"`
			HTMLURL  string `json:"html_url"`
			Fork     bool   `json:"fork"`
			Language string `json:"language"`
			Size     int    `json:"size"`
		}
		langCount := map[string]int{}
		if stR, errR := FetchJSON(ctx, client, "https://api.github.com/users/"+uEsc+"/repos?sort=pushed&per_page=20", ghHeaders, &repos, 200); errR == nil && stR == 200 {
			for _, r := range repos {
				if r.Language != "" {
					langCount[r.Language]++
				}
				if !r.Fork && r.Size > 0 && len(targets) < 6 {
					targets = append(targets, repoTarget{FullName: r.FullName, HTMLURL: r.HTMLURL})
				}
			}
		}
		type kv struct {
			L string
			C int
		}
		var ls []kv
		for l, c := range langCount {
			ls = append(ls, kv{l, c})
		}
		sort.Slice(ls, func(i, j int) bool { return ls[i].C > ls[j].C })
		for i := 0; i < minInt(6, len(ls)); i++ {
			rep.TopLanguages = append(rep.TopLanguages, fmt.Sprintf("%s (%d)", ls[i].L, ls[i].C))
		}
	}

	// 3. Scan commits across selected repositories and fetch .patch headers for exact TZ detection
	var patchURLs []string
	var patchMu sync.Mutex
	var cwg sync.WaitGroup
	for _, rt := range targets {
		cwg.Add(1)
		go func(rt repoTarget) {
			defer cwg.Done()
			var commits []struct {
				SHA    string `json:"sha"`
				Author struct {
					Login string `json:"login"`
				} `json:"author"`
				Commit struct {
					Message string `json:"message"`
					Author  struct {
						Name  string `json:"name"`
						Email string `json:"email"`
						Date  string `json:"date"`
					} `json:"author"`
					Committer struct {
						Name  string `json:"name"`
						Email string `json:"email"`
						Date  string `json:"date"`
					} `json:"committer"`
				} `json:"commit"`
			}
			u := "https://api.github.com/repos/" + rt.FullName + "/commits?per_page=35"
			if rep.Repo == "" {
				u += "&author=" + url.QueryEscape(rep.Owner)
			}
			stC, errC := FetchJSON(ctx, client, u, ghHeaders, &commits, 200)
			if errC != nil || stC != 200 {
				return
			}
			pickedForRepo := 0
			for _, c := range commits {
				recordIdentity(c.Commit.Author.Name, c.Commit.Author.Email, rt.FullName, c.Commit.Message)
				if c.Commit.Committer.Email != "" && c.Commit.Committer.Email != "noreply@github.com" {
					recordIdentity(c.Commit.Committer.Name, c.Commit.Committer.Email, rt.FullName, "")
				}
				addTS(c.Commit.Author.Date)
				// Skip GitHub web-UI commits (committer = noreply@github.com); keep real local git commits
				if c.SHA != "" && c.Commit.Committer.Email != "noreply@github.com" && pickedForRepo < 2 {
					pickedForRepo++
					patchMu.Lock()
					if len(patchURLs) < 8 {
						patchURLs = append(patchURLs, rt.HTMLURL+"/commit/"+c.SHA+".patch")
					}
					patchMu.Unlock()
				}
			}
		}(rt)
	}
	cwg.Wait()

	// Download only the first 1.5 KB of each .patch (the Date: ... +0700 header is in the first 250 bytes)
	var pwg sync.WaitGroup
	var tzMu sync.Mutex
	for _, pu := range patchURLs {
		pwg.Add(1)
		go func(u string) {
			defer pwg.Done()
			pctx, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
			defer cancel()
			stP, bodyP, _, errP := FetchBytes(pctx, client, u, nil, 1536)
			if errP == nil && stP == 200 {
				if m := rePatchDateTZ.FindSubmatch(bodyP); len(m) > 1 {
					tzMu.Lock()
					patchOffsets[string(m[1])]++
					tzMu.Unlock()
				}
			}
		}(pu)
	}
	pwg.Wait()

	if prog != nil {
		prog.DonePhase("commits", fmt.Sprintf("repos: %d · TZ patches: %d", len(targets), len(patchURLs)))
	}
	return nil
}

func collectGitLabIntel(
	ctx context.Context,
	client *http.Client,
	rep *GitReport,
	recordIdentity func(name, email, repoName, msg string),
	addTS func(iso string),
	patchOffsets map[string]int,
	prog *ProgressUI,
) error {
	if prog != nil {
		prog.UpdatePhase("profile", "GitLab profile, .keys and .gpg")
	}
	var users []struct {
		ID        int    `json:"id"`
		Username  string `json:"username"`
		Name      string `json:"name"`
		WebURL    string `json:"web_url"`
	}
	st, err := FetchJSON(ctx, client, "https://gitlab.com/api/v4/users?username="+url.QueryEscape(rep.Owner), nil, &users, 200)
	if err != nil {
		return err
	}
	if st != 200 || len(users) == 0 {
		return fmt.Errorf("GitLab user '%s' not found", rep.Owner)
	}
	uid := users[0].ID
	rep.Owner = users[0].Username
	rep.DisplayName = users[0].Name
	rep.NumericID = strconv.Itoa(uid)

	var fullUser struct {
		Bio         string `json:"bio"`
		Location    string `json:"location"`
		PublicEmail string `json:"public_email"`
		WebsiteURL  string `json:"website_url"`
		Organization string `json:"organization"`
		CreatedAt   string `json:"created_at"`
		Followers   int    `json:"followers"`
	}
	if stF, errF := FetchJSON(ctx, client, fmt.Sprintf("https://gitlab.com/api/v4/users/%d", uid), nil, &fullUser, 200); errF == nil && stF == 200 {
		rep.Bio = strings.Join(strings.Fields(fullUser.Bio), " ")
		rep.Location = fullUser.Location
		rep.PublicEmail = strings.ToLower(strings.TrimSpace(fullUser.PublicEmail))
		rep.Blog = fullUser.WebsiteURL
		rep.Company = fullUser.Organization
		rep.Followers = fullUser.Followers
		if len(fullUser.CreatedAt) >= 10 {
			rep.CreatedAt = fullUser.CreatedAt[:10]
		}
	}

	uEsc := url.PathEscape(rep.Owner)
	if stK, bodyK, _, errK := FetchBytes(ctx, client, "https://gitlab.com/"+uEsc+".keys", nil, 128*1024); errK == nil && stK == 200 {
		rep.SSHKeys = parseOpenSSHAuthorizedKeys(string(bodyK))
	}
	if stG, bodyG, _, errG := FetchBytes(ctx, client, "https://gitlab.com/"+uEsc+".gpg", nil, 256*1024); errG == nil && stG == 200 {
		rep.GPGKeys = parseArmoredGPGKeys(string(bodyG))
	}

	if prog != nil {
		prog.DonePhase("profile", fmt.Sprintf("SSH:%d GPG:%d", len(rep.SSHKeys), len(rep.GPGKeys)))
		prog.UpdatePhase("commits", "scanning GitLab projects and commits")
	}

	var projs []struct {
		ID                int    `json:"id"`
		PathWithNamespace string `json:"path_with_namespace"`
	}
	if rep.Repo != "" {
		projSlug := url.PathEscape(rep.Owner + "/" + rep.Repo)
		var single struct {
			ID                int    `json:"id"`
			PathWithNamespace string `json:"path_with_namespace"`
		}
		if stP, errP := FetchJSON(ctx, client, "https://gitlab.com/api/v4/projects/"+projSlug, nil, &single, 200); errP == nil && stP == 200 {
			projs = append(projs, single)
		}
	} else {
		_, _ = FetchJSON(ctx, client, fmt.Sprintf("https://gitlab.com/api/v4/users/%d/projects?per_page=8&order_by=last_activity_at", uid), nil, &projs, 200)
	}
	rep.PublicRepos = len(projs)

	for _, pr := range projs {
		var commits []struct {
			AuthorName    string `json:"author_name"`
			AuthorEmail   string `json:"author_email"`
			AuthoredDate  string `json:"authored_date"` // GitLab API authored_date already includes the original TZ offset (+03:00 / +07:00)
			Message       string `json:"message"`
		}
		u := fmt.Sprintf("https://gitlab.com/api/v4/projects/%d/repository/commits?per_page=35", pr.ID)
		if stC, errC := FetchJSON(ctx, client, u, nil, &commits, 200); errC == nil && stC == 200 {
			for _, c := range commits {
				recordIdentity(c.AuthorName, c.AuthorEmail, pr.PathWithNamespace, c.Message)
				addTS(c.AuthoredDate)
				// Extract +HH:MM from the end of authored_date (e.g., 2026-04-10T18:22:11.000+07:00)
				if len(c.AuthoredDate) >= 6 {
					tail := c.AuthoredDate[len(c.AuthoredDate)-6:]
					if (tail[0] == '+' || tail[0] == '-') && tail[3] == ':' {
						off := tail[:3] + tail[4:]
						patchOffsets[off]++
					}
				}
			}
		}
	}
	if prog != nil {
		prog.DonePhase("commits", fmt.Sprintf("projects: %d", len(projs)))
	}
	return nil
}

func RenderGitReport(w io.Writer, rep GitReport, noColor bool) {
	st := Styler{NoColor: noColor}
	width := detectTermWidth()

	realMails := 0
	for _, id := range rep.Identities {
		if id.Email != "" && !id.IsNoReply {
			realMails++
		}
	}
	badge := "OK"
	if len(rep.SecretHints) > 0 {
		badge = "HIGH"
	} else if realMails > 0 {
		badge = "FOUND"
	}

	targetTitle := rep.Owner
	if rep.Repo != "" {
		targetTitle = rep.Owner + "/" + rep.Repo
	}

	var head []string
	head = append(head, fmt.Sprintf("%s  %s (%s): %s   UID: %s   Created: %s   Time: %.1f s",
		st.Badge(badge),
		rep.Platform,
		rep.TargetKind,
		st.BoldWhite(targetTitle),
		firstNonEmpty(rep.NumericID, "—"),
		firstNonEmpty(rep.CreatedAt, "—"),
		float64(rep.DurationMS)/1000.0,
	))
	if rep.DisplayName != "" || rep.Company != "" || rep.Location != "" {
		head = append(head, fmt.Sprintf("Profile: %s   Company: %s   Location: %s",
			st.BoldWhite(firstNonEmpty(rep.DisplayName, "—")),
			st.Text(firstNonEmpty(rep.Company, "—")),
			st.Text(firstNonEmpty(rep.Location, "—")),
		))
	}
	head = append(head, fmt.Sprintf("Metrics: repos:%d  followers:%d  SSH keys:%d  GPG keys:%d  real_emails:%s",
		rep.PublicRepos, rep.Followers, len(rep.SSHKeys), len(rep.GPGKeys), st.BoldWhite(strconv.Itoa(realMails)),
	))
	if len(rep.Organizations) > 0 {
		head = append(head, "Organizations: "+strings.Join(rep.Organizations, ", "))
	}
	if len(rep.TopLanguages) > 0 {
		head = append(head, "Primary Stack: "+strings.Join(rep.TopLanguages, " · "))
	}
	if rep.Bio != "" {
		head = append(head, "Bio: "+rep.Bio)
	}
	head = append(head, "OPSEC: "+st.Muted(rep.TunnelMode))

	fmt.Fprintln(w)
	printPanel(w, st, st.BoldWhite("GIT RECON REPORT (COMMIT & KEY FORENSICS)"), head, width, st.Dim)

	sec := 0
	nextSec := func() string {
		sec++
		return fmt.Sprintf("%02d", sec)
	}

	printSectionHeader(w, st, nextSec(), fmt.Sprintf("Extracted Emails & Author Identities from Commit History (%d)", len(rep.Identities)), width)
	if len(rep.Identities) == 0 {
		fmt.Fprintf(w, "  %s\n", st.Muted("No public commits found."))
	} else {
		var rows [][]string
		for _, id := range rep.Identities {
			tag := st.Badge("FOUND")
			mailTxt := st.BoldWhite(id.Email)
			note := strings.Join(id.Repos, ", ")
			if id.IsNoReply {
				tag = st.Muted("[MASK]")
				mailTxt = st.Muted(id.Email)
				if id.DecodedUID != "" {
					note = "internal_uid:" + id.DecodedUID + " · " + note
				}
			}
			rows = append(rows, []string{
				tag,
				mailTxt,
				st.Text(firstNonEmpty(id.Name, "—")),
				strconv.Itoa(id.Commits),
				st.Muted(note),
			})
		}
		printTable(w, st, []colSpec{
			{Title: "Type", Width: 8},
			{Title: "Email from Git History", Width: 34},
			{Title: "Author Name (git config)", Width: 22},
			{Title: "Comm.", Width: 6, RightAlign: true},
			{Title: "Repositories / Details", Width: maxInt(22, width-84)},
		}, rows, width)
	}

	if len(rep.SSHKeys) > 0 || len(rep.GPGKeys) > 0 {
		printSectionHeader(w, st, nextSec(), "Public Cryptographic Keys (.keys / .gpg)", width)
		for idx, sk := range rep.SSHKeys {
			bits := ""
			if sk.Bits > 0 {
				bits = fmt.Sprintf(" (%d bit)", sk.Bits)
			}
			cmt := ""
			if sk.Comment != "" {
				cmt = "  comment: " + st.BoldWhite(sk.Comment)
			}
			fmt.Fprintf(w, "  %s  %s%s  %s%s\n",
				st.Bold(fmt.Sprintf("SSH #%d", idx+1)),
				st.Text(sk.KeyType),
				st.Muted(bits),
				st.Muted(sk.Fingerprint),
				cmt,
			)
		}
		for idx, gk := range rep.GPGKeys {
			fmt.Fprintf(w, "  %s  KeyID:%s  Algo:%s  Created:%s  UIDs: %s\n",
				st.Bold(fmt.Sprintf("GPG #%d", idx+1)),
				st.BoldWhite(firstNonEmpty(gk.KeyID, "v4")),
				st.Text(gk.Algo),
				firstNonEmpty(gk.CreatedDate, "—"),
				st.BoldWhite(strings.Join(gk.UserIDs, " | ")),
			)
		}
	}

	if rep.Chrono.TotalSamples > 0 {
		printSectionHeader(w, st, nextSec(), "Chronobiological Profile, Timezone & Schedule", width)
		var offStrs []string
		for _, v := range rep.Chrono.ObservedOffsets {
			offStrs = append(offStrs, fmt.Sprintf("%s (%d)", v.Offset, v.Count))
		}
		printKV(w, st, []kvPair{
			{Key: "Likely Timezone", Val: st.BoldWhite("UTC"+rep.Chrono.PrimaryTZOffset) + " — " + rep.Chrono.RegionHint},
			{Key: "Timezone Source", Val: rep.Chrono.TimezoneSource},
			{Key: "Observed .patch Offsets", Val: strings.Join(offStrs, ", ")},
			{Key: "Sleep Window (local)", Val: st.BoldWhite(rep.Chrono.SleepWindowLocal) + "   Peak Hours: " + st.BoldWhite(rep.Chrono.PeakHoursLocal)},
			{Key: "Schedule Archetype", Val: rep.Chrono.ScheduleType},
			{Key: "Weekdays vs Weekends", Val: fmt.Sprintf("Weekdays: %.1f%%   Weekends: %.1f%%   (total timestamps: %d)", rep.Chrono.WeekdayPct, rep.Chrono.WeekendPct, rep.Chrono.TotalSamples)},
		}, 25, width)

		fmt.Fprintln(w)
		maxH := 1
		for _, c := range rep.Chrono.HourlyLocal {
			if c > maxH {
				maxH = c
			}
		}
		// Compact two-column 24-hour monochrome histogram (00..11 and 12..23)
		fmt.Fprintf(w, "  %s\n", st.Bold("Hourly Activity Matrix (author local time UTC"+rep.Chrono.PrimaryTZOffset+"):"))
		for h := 0; h < 12; h++ {
			c1 := rep.Chrono.HourlyLocal[h]
			c2 := rep.Chrono.HourlyLocal[h+12]
			b1 := RenderBarMono(st, c1, maxH, 18)
			b2 := RenderBarMono(st, c2, maxH, 18)
			fmt.Fprintf(w, "    %s %s %s      %s %s %s\n",
				st.Muted(fmt.Sprintf("%02d:00", h)), b1, padLeft(strconv.Itoa(c1), 3),
				st.Muted(fmt.Sprintf("%02d:00", h+12)), b2, padLeft(strconv.Itoa(c2), 3),
			)
		}

		days := []string{"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}
		maxD := 1
		for _, c := range rep.Chrono.WeekdayCounts {
			if c > maxD {
				maxD = c
			}
		}
		var dayParts []string
		for i, d := range days {
			dayParts = append(dayParts, fmt.Sprintf("%s:%d", d, rep.Chrono.WeekdayCounts[i]))
		}
		fmt.Fprintf(w, "\n  %s %s\n", st.Muted("By weekday:"), st.Text(strings.Join(dayParts, "  ·  ")))
	}

	if len(rep.SecretHints) > 0 {
		printSectionHeader(w, st, nextSec(), "Suspicious Secrets / Tokens in Commit Messages", width)
		for _, sh := range rep.SecretHints {
			fmt.Fprintf(w, "  %s  %s\n", st.Badge("HIGH"), st.BoldWhite(sh))
		}
	}

	if len(rep.Pivots) > 0 {
		printSectionHeader(w, st, nextSec(), "Suggested OSINT Pivots", width)
		for _, pv := range rep.Pivots {
			fmt.Fprintf(w, "  %s  %s\n", st.BoldWhite("→"), st.Text(pv))
		}
	}
	fmt.Fprintln(w)
}
