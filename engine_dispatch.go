package main

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// UNIFIED MODULE REGISTRY, SMART AUTO-DETECTOR & EXECUTION DISPATCHER
// ---------------------------------------------------------------------------

type ModuleSpec struct {
	ID          string
	ShortKey    string
	Title       string
	MenuDesc    string
	Subtitle    string
	Placeholder string
	OfflineOnly bool
	SecretInput bool
}

var AllModules = []ModuleSpec{
	{
		ID:          "site",
		ShortKey:    "1",
		Title:       "SITE",
		MenuDesc:    "Domain, TLS, subdomains & WAF audit",
		Subtitle:    "Web perimeter audit: DNS/DoH, RDAP, TLS/X.509, CT subdomains, WAF & paths",
		Placeholder: "example.com",
	},
	{
		ID:          "ip",
		ShortKey:    "2",
		Title:       "IP",
		MenuDesc:    "Network & antifraud IP intelligence",
		Subtitle:    "IP node intel: BGP/RPKI, 7 GeoIP feeds, antifraud, 12 DNSBL & threat lists",
		Placeholder: "1.1.1.1 or me",
	},
	{
		ID:          "nick",
		ShortKey:    "3",
		Title:       "NICK",
		MenuDesc:    "Username search across 220+ platforms",
		Subtitle:    "Username OSINT: 220+ sites, Soft-404 filter, bio & correlation graph",
		Placeholder: "username",
	},
	{
		ID:          "email",
		ShortKey:    "4",
		Title:       "EMAIL",
		MenuDesc:    "Email, PGP, commits & breach check",
		Subtitle:    "Email OSINT: service bindings, Gravatar, PGP keys, commits & breaches",
		Placeholder: "user@domain.com",
	},
	{
		ID:          "git",
		ShortKey:    "5",
		Title:       "GIT",
		MenuDesc:    "GitHub / GitLab profile & repo recon",
		Subtitle:    "GitHub/GitLab recon: commit emails, SSH/GPG keys & timezone analysis",
		Placeholder: "username or owner/repo",
	},
	{
		ID:          "wallet",
		ShortKey:    "6",
		Title:       "WALLET",
		MenuDesc:    "On-chain crypto wallet & AML check",
		Subtitle:    "Crypto wallet BTC / ETH / TON / TRON / SOL: balance, tokens, OFAC/AML",
		Placeholder: "0x..., bc1q..., EQ..., T...",
	},
	{
		ID:          "phone",
		ShortKey:    "7",
		Title:       "PHONE",
		MenuDesc:    "Offline phone number breakdown",
		Subtitle:    "Offline E.164 phone parsing: country, carrier & DEF/ABC region, +888",
		Placeholder: "+1 415 555-0100",
		OfflineOnly: true,
	},
	{
		ID:          "pass",
		ShortKey:    "8",
		Title:       "PASS",
		MenuDesc:    "Password breach check via HIBP",
		Subtitle:    "Password audit: HIBP breaches (k-Anonymity, 5 hex SHA-1) & entropy",
		Placeholder: "password (masked)",
		SecretInput: true,
	},
	{
		ID:          "token",
		ShortKey:    "9",
		Title:       "TOKEN",
		MenuDesc:    "Offline token & key decoder",
		Subtitle:    "Offline forensics: JWT, AWS AKIA, Discord, GitHub, Telegram, SSH & PEM",
		Placeholder: "eyJ..., AKIA..., ghp_..., ssh-ed25519...",
		OfflineOnly: true,
	},
	{
		ID:          "bin",
		ShortKey:    "B",
		Title:       "BIN",
		MenuDesc:    "Bank card BIN & issuer lookup",
		Subtitle:    "Antifraud check on first 6-8 card digits: issuer, country & card type",
		Placeholder: "427638 or 42763800",
	},
	{
		ID:          "ioc",
		ShortKey:    "I",
		Title:       "IOC",
		MenuDesc:    "CVE, file hash, ASN & MAC intel",
		Subtitle:    "Threat Intel: CVEs (EPSS/KEV), malware hashes, BGP ASNs & MAC vendors",
		Placeholder: "CVE-2024-3094, SHA256, AS13335, MAC",
	},
	{
		ID:          "file",
		ShortKey:    "F",
		Title:       "FILE",
		MenuDesc:    "Offline file forensics & metadata",
		Subtitle:    "Offline file analysis: hashes, entropy, ELF/PE/Mach-O, EXIF/PDF & strings",
		Placeholder: "/path/to/file",
		OfflineOnly: true,
	},
	{
		ID:          "opsec",
		ShortKey:    "O",
		Title:       "OPSEC",
		MenuDesc:    "Operator anonymity self-check",
		Subtitle:    "Check local SOCKS5h/Tor ports, exit IP, DoH reachability & timezone",
		Placeholder: "Press Enter to run self-check",
	},
	{
		ID:          "auto",
		ShortKey:    "0",
		Title:       "AUTO",
		MenuDesc:    "Auto-detect target type & module",
		Subtitle:    "Automatically classify target object and dispatch the matching module",
		Placeholder: "domain, IP, @nick, email, repo, wallet, phone, BIN, token, CVE, file",
	},
}

// ResolveMenuModuleIndex maps a short key ("7", "b") or module name/alias ("phone") to an index in AllModules.
func ResolveMenuModuleIndex(raw string) (int, bool) {
	s := strings.TrimSpace(strings.Trim(strings.TrimSpace(raw), "[]"))
	if s == "" {
		return -1, false
	}
	up := strings.ToUpper(s)
	low := strings.ToLower(s)
	for i, m := range AllModules {
		if strings.ToUpper(m.ShortKey) == up || m.ID == low {
			return i, true
		}
	}
	if spec, ok := FindModuleSpec(low); ok {
		for i, m := range AllModules {
			if m.ID == spec.ID {
				return i, true
			}
		}
	}
	return -1, false
}

func FindModuleSpec(id string) (ModuleSpec, bool) {
	low := strings.ToLower(strings.TrimSpace(id))
	aliases := map[string]string{
		"domain": "site", "web": "site", "url": "site", "site-audit": "site",
		"ip-check": "ip", "geo": "ip", "bgp": "ip",
		"user": "nick", "username": "nick", "sherlock": "nick", "maigret": "nick",
		"mail": "email", "holehe": "email",
		"github": "git", "gitlab": "git", "repo": "git",
		"crypto": "wallet", "btc": "wallet", "eth": "wallet", "ton": "wallet", "tron": "wallet", "sol": "wallet",
		"tel": "phone", "number": "phone",
		"password": "pass", "pwned": "pass", "hibp": "pass",
		"jwt": "token", "secret": "token", "key": "token",
		"card": "bin", "iin": "bin",
		"cve": "ioc", "hash": "ioc", "asn": "ioc", "mac": "ioc", "threat": "ioc",
		"meta": "file", "forensics": "file", "exif": "file",
		"tunnel": "opsec", "anon": "opsec",
	}
	if mapped, ok := aliases[low]; ok {
		low = mapped
	}
	for _, m := range AllModules {
		if m.ID == low {
			return m, true
		}
	}
	return ModuleSpec{}, false
}

var (
	reDomainLike   = regexp.MustCompile(`^(?i)(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$`)
	reDigitsSpaces = regexp.MustCompile(`^[\d\s\-()+]{6,22}$`)
	reGitRepoSlug  = regexp.MustCompile(`^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$`)
)

// DetectTargetModule deterministically classifies an input string into the matching module.
// Also supports explicit pivot prefixes like "email:user@x.com", "git:torvalds", "site:example.com".
func DetectTargetModule(raw string) (moduleID, cleanTarget, reason string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "opsec", "self", "empty input -> OPSEC self-check"
	}

	// 0. Explicit module:target prefix (used by pivots)
	if idx := strings.IndexByte(s, ':'); idx > 1 && idx <= 10 && !strings.HasPrefix(s, "http:") && !strings.HasPrefix(s, "https:") && !strings.HasPrefix(s, "socks") {
		pref := strings.ToLower(s[:idx])
		rest := strings.TrimSpace(s[idx+1:])
		if spec, ok := FindModuleSpec(pref); ok && spec.ID != "auto" && rest != "" {
			return spec.ID, rest, "explicit module prefix " + spec.Title
		}
	}

	// 1. Local file on disk
	if looksLikeLocalPath(s) {
		expanded := expandUserPath(s)
		if fi, err := os.Stat(expanded); err == nil && !fi.IsDir() {
			return "file", expanded, "local file on disk"
		}
	}

	// 2. Self IP / OPSEC keywords
	low := strings.ToLower(s)
	if low == "me" || low == "self" || low == "myip" {
		return "ip", "me", "current external IP"
	}
	if low == "opsec" {
		return "opsec", "self", "OPSEC self-check"
	}

	// 3. PEM / SSH / JWT / specific secrets and tokens (before hashes and wallets)
	if strings.Contains(s, "-----BEGIN ") ||
		strings.HasPrefix(s, "eyJ") && strings.Count(s, ".") == 2 ||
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
		reUUID.MatchString(s) {
		return "token", s, "token / API key / cryptographic block"
	}

	// 4. Threat IOC: CVE, ASN, MAC, File Hashes (MD5/SHA1/SHA256)
	if reCVEID.MatchString(s) {
		return "ioc", strings.ToUpper(s), "CVE vulnerability identifier"
	}
	if reASNID.MatchString(s) {
		return "ioc", strings.ToUpper(s), "BGP autonomous system number (ASN)"
	}
	if reMACAddr.MatchString(s) {
		return "ioc", s, "IEEE 802 hardware MAC address"
	}
	if reMD5.MatchString(s) || reSHA1.MatchString(s) || reSHA256.MatchString(s) {
		return "ioc", strings.ToLower(s), "file hash (MD5 / SHA-1 / SHA-256)"
	}

	// 5. Email
	if reStrictEmail.MatchString(s) {
		return "email", s, "email address"
	}

	// 6. IPv4 / IPv6 literal
	if addr, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil && addr.IsValid() {
		return "ip", addr.Unmap().String(), "IP address (" + func() string {
			if addr.Is6() {
				return "IPv6"
			}
			return "IPv4"
		}() + ")"
	}

	// 7. GitHub / GitLab URL or owner/repo
	if strings.Contains(low, "github.com/") || strings.Contains(low, "gitlab.com/") || reGitRepoSlug.MatchString(s) {
		return "git", s, "GitHub/GitLab profile or repository"
	}

	// 8. URL or Domain name
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		return "site", s, "web resource (URL)"
	}
	if hostOnly := ExtractHostFromInput(s); reDomainLike.MatchString(hostOnly) && !strings.HasPrefix(s, "@") {
		return "site", s, "domain name"
	}

	// 9. Crypto wallet (BTC / ETH / TON / TRON / SOL)
	if chain, _, _, _, err := classifyCryptoAddress(s); err == nil {
		return "wallet", s, "crypto address (" + chain + ")"
	}

	// 10. Phone vs Bank BIN
	if reDigitsSpaces.MatchString(s) {
		var digits strings.Builder
		for _, r := range s {
			if r >= '0' && r <= '9' {
				digits.WriteRune(r)
			}
		}
		d := digits.String()
		if strings.HasPrefix(s, "+") {
			return "phone", s, "phone number (international +E.164)"
		}
		if len(d) == 6 || len(d) == 8 {
			return "bin", d, fmt.Sprintf("bank BIN-%d", len(d))
		}
		if len(d) >= 13 && len(d) <= 19 && checkLuhnMod10(d) {
			return "bin", d, "bank card number (Luhn OK -> safe BIN lookup)"
		}
		if len(d) >= 10 && len(d) <= 15 {
			return "phone", s, "phone number"
		}
	}

	// 11. Username (@handle or bare handle)
	cleanNick := strings.TrimPrefix(s, "@")
	if reUsernameValid.MatchString(cleanNick) {
		return "nick", cleanNick, "username handle"
	}

	// 12. Fallback: high-entropy string / token inspection
	return "token", s, "arbitrary string / secret"
}

// ExecutionOptions holds shared parameters for running any module from CLI or TUI.
type ExecutionOptions struct {
	Module        string
	Target        string
	Proxy         *ProxyConfig
	Timeout       time.Duration
	NoColor       bool
	PreferIPv6    bool
	PassiveOnly   bool
	TLSPort       int
	MaxSubdomains int
	MaxDomains    int
	NoCT          bool
	NoSubProbe    bool
	NoExitCheck   bool
	RawHeaders    bool
}

// ExecutionResult contains rendered ANSI/text reports, typed JSON payload, and extracted pivots.
type ExecutionResult struct {
	ModuleID     string
	ModuleTitle  string
	Target       string
	TimestampUTC string
	DurationMS   int64
	RenderedANSI string
	RenderedText string
	JSONPayload  any
	Pivots       []string
}

func BuildProgressPhasesForModule(modID string) []PhaseDef {
	switch modID {
	case "site":
		return []PhaseDef{
			{"opsec", "Verifying tunnel and exit node (OPSEC)"},
			{"dns", "Resolving DNS-over-HTTPS and subnet registries (RDAP)"},
			{"tls", "Analyzing TLS configuration and X.509 chain"},
			{"ct", "Enumerating subdomains (Certificate Transparency)"},
			{"paths", "Analyzing web endpoints, manifests & JS bundles"},
			{"subs", "Probing subdomain reachability"},
		}
	case "ip":
		return []PhaseDef{
			{"resolve", "Resolving target via DoH (bypassing local Fake-IP)"},
			{"intel", "Querying 25+ GeoIP/BGP/RPKI/Threat/DNSBL sources"},
			{"score", "Computing antifraud risk score and visibility matrix"},
		}
	case "nick":
		return []PhaseDef{
			{"probe", "Scanning 215 platforms + Soft-404 Canary"},
			{"corr", "Extracting metadata and account correlation graph"},
		}
	case "email":
		return []PhaseDef{
			{"mx", "Analyzing MX/SPF/DMARC, disposable domains & relays"},
			{"grav", "Querying Gravatar avatar and linked profiles"},
			{"pgp", "Searching OpenPGP / Ubuntu / Proton keyservers"},
			{"gh", "Searching exposed commits and GitHub profile"},
			{"services", "Passive check of service bindings & breach indexes"},
		}
	case "git":
		return []PhaseDef{
			{"profile", "Fetching profile, orgs, .keys (SSH) & .gpg (PGP)"},
			{"commits", "Analyzing commit history & timezone from .patch"},
		}
	case "wallet":
		return []PhaseDef{
			{"chain", "Verifying checksum, on-chain balances, tokens & OFAC/AML labels"},
		}
	default:
		return []PhaseDef{
			{"run", "Running analysis module " + strings.ToUpper(modID)},
		}
	}
}

func ExecuteModule(ctx context.Context, opts ExecutionOptions, prog *ProgressUI) (ExecutionResult, error) {
	t0 := time.Now()
	modID := strings.ToLower(strings.TrimSpace(opts.Module))
	target := strings.TrimSpace(opts.Target)

	if modID == "" || modID == "auto" {
		detectedMod, cleanTgt, _ := DetectTargetModule(target)
		modID = detectedMod
		target = cleanTgt
	}
	spec, ok := FindModuleSpec(modID)
	if !ok {
		return ExecutionResult{}, fmt.Errorf("unknown module '%s'", modID)
	}
	modID = spec.ID

	var ansiBuf, plainBuf bytes.Buffer
	var payload any
	var pivots []string

	switch modID {
	case "site":
		if opts.MaxSubdomains == 0 {
			opts.MaxSubdomains = 50
		}
		rep, err := RunSiteAudit(ctx, target, opts.Proxy, opts.Timeout, opts.NoExitCheck, opts.NoCT, opts.NoSubProbe, opts.MaxSubdomains, prog)
		if err != nil {
			return ExecutionResult{}, err
		}
		RenderSiteReport(&ansiBuf, rep, opts.NoColor, opts.RawHeaders, opts.MaxSubdomains)
		RenderSiteReport(&plainBuf, rep, true, opts.RawHeaders, opts.MaxSubdomains)
		payload = rep
		for _, ip := range rep.IPIntel {
			if ip.IP != "" {
				pivots = appendUniqueStr(pivots, "ip:"+ip.IP)
			}
		}
		for _, c := range rep.HTTP.PathMap.SecurityTxt.Contacts {
			for _, em := range reEmailInText.FindAllString(c, 3) {
				pivots = appendUniqueStr(pivots, "email:"+strings.ToLower(em))
			}
		}

	case "ip":
		if opts.MaxDomains == 0 {
			opts.MaxDomains = 25
		}
		if target == "" {
			target = "me"
		}
		client := NewHTTPClient(opts.Proxy, opts.Timeout, false, true)
		defer client.CloseIdleConnections()
		if prog != nil {
			prog.UpdatePhase("resolve", target)
		}
		res := ResolveTarget(ctx, target, client, opts.PreferIPv6)
		if res.Error != "" {
			return ExecutionResult{}, fmt.Errorf("%s", res.Error)
		}
		if prog != nil {
			prog.DonePhase("resolve", res.IP)
			prog.UpdatePhase("intel", "25+ sources -> "+res.IP)
		}
		feeds := NewFeedCache()
		bundle := CollectAllIntel(ctx, res, client, opts.Proxy, feeds, opts.Timeout, opts.PassiveOnly, opts.TLSPort)
		if prog != nil {
			prog.DonePhase("intel", "responses received")
			prog.UpdatePhase("score", "computing risk score")
		}
		rep := BuildIPReport(res, bundle, opts.Proxy)
		if prog != nil {
			prog.DonePhase("score", fmt.Sprintf("risk %d/100 (%s)", rep.Verdict.RiskScore, rep.Verdict.TrustGrade))
		}
		RenderIPReport(&ansiBuf, rep, opts.NoColor, opts.MaxDomains)
		RenderIPReport(&plainBuf, rep, true, opts.MaxDomains)
		payload = rep
		if rep.Network.ASNNumber > 0 {
			pivots = appendUniqueStr(pivots, fmt.Sprintf("ioc:AS%d", rep.Network.ASNNumber))
		} else if rep.Network.ASN != "" {
			pivots = appendUniqueStr(pivots, "ioc:"+rep.Network.ASN)
		}
		for _, ab := range rep.Network.AbuseContacts {
			if reStrictEmail.MatchString(ab) {
				pivots = appendUniqueStr(pivots, "email:"+strings.ToLower(ab))
			}
		}
		for i := 0; i < minInt(4, len(rep.Domains.CombinedDomains)); i++ {
			pivots = appendUniqueStr(pivots, "site:"+rep.Domains.CombinedDomains[i])
		}
		if rep.Domains.Shodan != nil {
			for _, v := range rep.Domains.Shodan.Vulns {
				pivots = appendUniqueStr(pivots, "ioc:"+v)
			}
		}

	case "nick":
		rep, err := RunNickOSINT(ctx, target, opts.Proxy, opts.Timeout, prog)
		if err != nil {
			return ExecutionResult{}, err
		}
		RenderNickReport(&ansiBuf, rep, opts.NoColor)
		RenderNickReport(&plainBuf, rep, true)
		payload = rep
		pivots = rep.Pivots

	case "email":
		rep, err := RunEmailOSINT(ctx, target, opts.Proxy, opts.Timeout, prog)
		if err != nil {
			return ExecutionResult{}, err
		}
		RenderEmailReport(&ansiBuf, rep, opts.NoColor)
		RenderEmailReport(&plainBuf, rep, true)
		payload = rep
		pivots = rep.Pivots

	case "git":
		rep, err := RunGitOSINT(ctx, target, opts.Proxy, opts.Timeout, prog)
		if err != nil {
			return ExecutionResult{}, err
		}
		RenderGitReport(&ansiBuf, rep, opts.NoColor)
		RenderGitReport(&plainBuf, rep, true)
		payload = rep
		pivots = rep.Pivots

	case "wallet":
		rep, err := RunWalletOSINT(ctx, target, opts.Proxy, opts.Timeout, prog)
		if err != nil {
			return ExecutionResult{}, err
		}
		RenderWalletReport(&ansiBuf, rep, opts.NoColor)
		RenderWalletReport(&plainBuf, rep, true)
		payload = rep
		for _, cp := range rep.Counterparties {
			addrOnly := strings.Fields(cp)[0]
			if addrOnly != "" {
				pivots = appendUniqueStr(pivots, "wallet:"+addrOnly)
			}
		}
		if strings.HasSuffix(rep.DomainAlias, ".eth") || strings.Contains(rep.DomainAlias, ".") {
			base := strings.TrimSuffix(rep.DomainAlias, ".eth")
			base = strings.TrimSuffix(base, ".ton")
			if reUsernameValid.MatchString(base) {
				pivots = appendUniqueStr(pivots, "nick:"+base)
			}
		}

	case "phone":
		if prog != nil {
			prog.UpdatePhase("run", "offline E.164 / DEF numbering analysis")
		}
		rep, err := ParsePhoneOffline(target)
		if err != nil {
			return ExecutionResult{}, err
		}
		if prog != nil {
			prog.DonePhase("run", rep.E164)
		}
		RenderPhoneReport(&ansiBuf, rep, opts.NoColor)
		RenderPhoneReport(&plainBuf, rep, true)
		payload = rep

	case "pass":
		if prog != nil {
			prog.UpdatePhase("run", "HIBP k-Anonymity Range API (5 hex chars)")
		}
		rep, err := RunPassCheck(ctx, target, opts.Proxy, opts.Timeout)
		if err != nil {
			return ExecutionResult{}, err
		}
		if prog != nil {
			prog.DonePhase("run", rep.StrengthGrade)
		}
		RenderPassReport(&ansiBuf, rep, opts.NoColor)
		RenderPassReport(&plainBuf, rep, true)
		payload = rep
		target = rep.MaskedPreview // never persist plaintext passwords in session history

	case "token":
		if prog != nil {
			prog.UpdatePhase("run", "offline secret / key forensics")
		}
		rep, err := InspectTokenOffline(target)
		if err != nil {
			return ExecutionResult{}, err
		}
		if prog != nil {
			prog.DonePhase("run", rep.DetectedType)
		}
		RenderTokenReport(&ansiBuf, rep, opts.NoColor)
		RenderTokenReport(&plainBuf, rep, true)
		payload = rep
		if em, ok := rep.MetaMap["Claim 'email'"]; ok && reStrictEmail.MatchString(em) {
			pivots = appendUniqueStr(pivots, "email:"+em)
		}
		if iss, ok := rep.MetaMap["Claim 'iss'"]; ok && strings.Contains(iss, ".") {
			pivots = appendUniqueStr(pivots, "site:"+ExtractHostFromInput(iss))
		}
		target = rep.MaskedSample // mask secret in history

	case "bin":
		if prog != nil {
			prog.UpdatePhase("run", "checking BIN in local & online registries")
		}
		rep, err := RunBINCheck(ctx, target, opts.Proxy, opts.Timeout)
		if err != nil {
			return ExecutionResult{}, err
		}
		if prog != nil {
			prog.DonePhase("run", rep.Scheme+" · "+rep.IssuerBank)
		}
		RenderBINReport(&ansiBuf, rep, opts.NoColor)
		RenderBINReport(&plainBuf, rep, true)
		payload = rep
		target = firstNonEmpty(rep.BIN8, rep.BIN6)
		if rep.IssuerURL != "" {
			pivots = appendUniqueStr(pivots, "site:"+ExtractHostFromInput(rep.IssuerURL))
		}

	case "ioc":
		if prog != nil {
			prog.UpdatePhase("run", "querying Threat Intelligence feeds")
		}
		rep, err := RunIOCIntel(ctx, target, opts.Proxy, opts.Timeout)
		if err != nil {
			return ExecutionResult{}, err
		}
		if prog != nil {
			prog.DonePhase("run", rep.Kind)
		}
		RenderIOCReport(&ansiBuf, rep, opts.NoColor)
		RenderIOCReport(&plainBuf, rep, true)
		payload = rep
		pivots = rep.Pivots

	case "file":
		if prog != nil {
			prog.UpdatePhase("run", "offline header, metadata & string extraction")
		}
		rep, err := InspectLocalFileForensics(target)
		if err != nil {
			return ExecutionResult{}, err
		}
		if prog != nil {
			prog.DonePhase("run", rep.DetectedFormat)
		}
		RenderFileForensicReport(&ansiBuf, rep, opts.NoColor)
		RenderFileForensicReport(&plainBuf, rep, true)
		payload = rep
		pivots = rep.Pivots

	case "opsec":
		if prog != nil {
			prog.UpdatePhase("run", "checking tunnel, Tor Exit, DoH & timezones")
		}
		rep, err := RunOpsecSelfAudit(ctx, opts.Proxy, opts.Timeout)
		if err != nil {
			return ExecutionResult{}, err
		}
		if prog != nil {
			prog.DonePhase("run", rep.Posture)
		}
		RenderOpsecReport(&ansiBuf, rep, opts.NoColor)
		RenderOpsecReport(&plainBuf, rep, true)
		payload = rep
		target = "workstation-self"
		if rep.ExitIP != "" {
			pivots = appendUniqueStr(pivots, "ip:"+rep.ExitIP)
		}
	}

	return ExecutionResult{
		ModuleID:     modID,
		ModuleTitle:  spec.Title,
		Target:       target,
		TimestampUTC: time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
		DurationMS:   time.Since(t0).Milliseconds(),
		RenderedANSI: ansiBuf.String(),
		RenderedText: plainBuf.String(),
		JSONPayload:  payload,
		Pivots:       pivots,
	}, nil
}
