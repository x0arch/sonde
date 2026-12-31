package engine

import (
	"bytes"
	"context"
	"fmt"
	"github.com/x0arch/sonde/internal/modules"
	"github.com/x0arch/sonde/internal/netx"
	"github.com/x0arch/sonde/internal/paths"
	"github.com/x0arch/sonde/internal/ui"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"
)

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

	if paths.LooksLikeLocalPath(s) {
		expanded := paths.ExpandUserPath(s)
		if fi, err := os.Stat(expanded); err == nil && !fi.IsDir() {
			return "file", expanded, "local file on disk"
		}
	}

	low := strings.ToLower(s)
	if low == "me" || low == "self" || low == "myip" {
		return "ip", "me", "current external IP"
	}
	if low == "opsec" {
		return "opsec", "self", "OPSEC self-check"
	}

	// 3. PEM / SSH / JWT / specific secrets and tokens (before hashes and wallets)
	if modules.LooksLikeToken(s) {
		return "token", s, "token / API key / cryptographic block"
	}

	if modules.LooksLikeCVE(s) {
		return "ioc", strings.ToUpper(s), "CVE vulnerability identifier"
	}
	if modules.LooksLikeASN(s) {
		return "ioc", strings.ToUpper(s), "BGP autonomous system number (ASN)"
	}
	if modules.LooksLikeMAC(s) {
		return "ioc", s, "IEEE 802 hardware MAC address"
	}
	if modules.LooksLikeHash(s) {
		return "ioc", strings.ToLower(s), "file hash (MD5 / SHA-1 / SHA-256)"
	}

	if modules.LooksLikeEmail(s) {
		return "email", s, "email address"
	}

	if addr, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil && addr.IsValid() {
		return "ip", addr.Unmap().String(), "IP address (" + func() string {
			if addr.Is6() {
				return "IPv6"
			}
			return "IPv4"
		}() + ")"
	}

	if strings.Contains(low, "github.com/") || strings.Contains(low, "gitlab.com/") || reGitRepoSlug.MatchString(s) {
		return "git", s, "GitHub/GitLab profile or repository"
	}

	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		return "site", s, "web resource (URL)"
	}
	if hostOnly := netx.ExtractHostFromInput(s); reDomainLike.MatchString(hostOnly) && !strings.HasPrefix(s, "@") {
		return "site", s, "domain name"
	}

	if chain, _, _, _, err := modules.ClassifyCryptoAddress(s); err == nil {
		return "wallet", s, "crypto address (" + chain + ")"
	}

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
		if len(d) >= 13 && len(d) <= 19 && modules.CheckLuhnMod10(d) {
			return "bin", d, "bank card number (Luhn OK -> safe BIN lookup)"
		}
		if len(d) >= 10 && len(d) <= 15 {
			return "phone", s, "phone number"
		}
	}

	cleanNick := strings.TrimPrefix(s, "@")
	if modules.LooksLikeUsername(cleanNick) {
		return "nick", cleanNick, "username handle"
	}

	return "token", s, "arbitrary string / secret"
}

// ExecutionOptions holds shared parameters for running any module from CLI or TUI.
type ExecutionOptions struct {
	Module        string
	Target        string
	Proxy         *netx.ProxyConfig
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

func BuildProgressPhasesForModule(modID string) []ui.PhaseDef {
	switch modID {
	case "site":
		return []ui.PhaseDef{
			{Key: "opsec", Title: "Verifying tunnel and exit node (OPSEC)"},
			{Key: "dns", Title: "Resolving DNS-over-HTTPS and subnet registries (RDAP)"},
			{Key: "tls", Title: "Analyzing TLS configuration and X.509 chain"},
			{Key: "ct", Title: "Enumerating subdomains (Certificate Transparency)"},
			{Key: "paths", Title: "Analyzing web endpoints, manifests & JS bundles"},
			{Key: "subs", Title: "Probing subdomain reachability"},
		}
	case "ip":
		return []ui.PhaseDef{
			{Key: "resolve", Title: "Resolving target via DoH (bypassing local Fake-IP)"},
			{Key: "intel", Title: "Querying 25+ GeoIP/BGP/RPKI/Threat/DNSBL sources"},
			{Key: "score", Title: "Computing antifraud risk score and visibility matrix"},
		}
	case "nick":
		return []ui.PhaseDef{
			{Key: "probe", Title: "Scanning 215 platforms + Soft-404 Canary"},
			{Key: "corr", Title: "Extracting metadata and account correlation graph"},
		}
	case "email":
		return []ui.PhaseDef{
			{Key: "mx", Title: "Analyzing MX/SPF/DMARC, disposable domains & relays"},
			{Key: "grav", Title: "Querying Gravatar avatar and linked profiles"},
			{Key: "pgp", Title: "Searching OpenPGP / Ubuntu / Proton keyservers"},
			{Key: "gh", Title: "Searching exposed commits and GitHub profile"},
			{Key: "services", Title: "Passive check of service bindings & breach indexes"},
		}
	case "git":
		return []ui.PhaseDef{
			{Key: "profile", Title: "Fetching profile, orgs, .keys (SSH) & .gpg (PGP)"},
			{Key: "commits", Title: "Analyzing commit history & timezone from .patch"},
		}
	case "wallet":
		return []ui.PhaseDef{
			{Key: "chain", Title: "Verifying checksum, on-chain balances, tokens & OFAC/AML labels"},
		}
	default:
		return []ui.PhaseDef{
			{Key: "run", Title: "Running analysis module " + strings.ToUpper(modID)},
		}
	}
}

func ExecuteModule(ctx context.Context, opts ExecutionOptions, prog *ui.ProgressUI) (ExecutionResult, error) {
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
		rep, err := modules.RunSiteAudit(ctx, target, opts.Proxy, opts.Timeout, opts.NoExitCheck, opts.NoCT, opts.NoSubProbe, opts.MaxSubdomains, prog)
		if err != nil {
			return ExecutionResult{}, err
		}
		modules.RenderSiteReport(&ansiBuf, rep, opts.NoColor, opts.RawHeaders, opts.MaxSubdomains)
		modules.RenderSiteReport(&plainBuf, rep, true, opts.RawHeaders, opts.MaxSubdomains)
		payload = rep
		for _, ip := range rep.IPIntel {
			if ip.IP != "" {
				pivots = modules.AppendUniqueStr(pivots, "ip:"+ip.IP)
			}
		}
		for _, c := range rep.HTTP.PathMap.SecurityTxt.Contacts {
			for _, em := range modules.ExtractEmailsFromText(c, 3) {
				pivots = modules.AppendUniqueStr(pivots, "email:"+strings.ToLower(em))
			}
		}

	case "ip":
		if opts.MaxDomains == 0 {
			opts.MaxDomains = 25
		}
		if target == "" {
			target = "me"
		}
		client := netx.NewHTTPClient(opts.Proxy, opts.Timeout, false, true)
		defer client.CloseIdleConnections()
		if prog != nil {
			prog.UpdatePhase("resolve", target)
		}
		res := netx.ResolveTarget(ctx, target, client, opts.PreferIPv6)
		if res.Error != "" {
			return ExecutionResult{}, fmt.Errorf("%s", res.Error)
		}
		if prog != nil {
			prog.DonePhase("resolve", res.IP)
			prog.UpdatePhase("intel", "25+ sources -> "+res.IP)
		}
		feeds := modules.NewFeedCache()
		bundle := modules.CollectAllIntel(ctx, res, client, opts.Proxy, feeds, opts.Timeout, opts.PassiveOnly, opts.TLSPort)
		if prog != nil {
			prog.DonePhase("intel", "responses received")
			prog.UpdatePhase("score", "computing risk score")
		}
		rep := modules.BuildIPReport(res, bundle, opts.Proxy)
		if prog != nil {
			if rep.Verdict.RiskUnavailable {
				prog.DonePhase("score", rep.Verdict.RiskLevel)
			} else {
				prog.DonePhase("score", fmt.Sprintf("risk %d/100 (%s)", rep.Verdict.RiskScore, rep.Verdict.TrustGrade))
			}
		}
		modules.RenderIPReport(&ansiBuf, rep, opts.NoColor, opts.MaxDomains)
		modules.RenderIPReport(&plainBuf, rep, true, opts.MaxDomains)
		payload = rep
		if rep.Network.ASNNumber > 0 {
			pivots = modules.AppendUniqueStr(pivots, fmt.Sprintf("ioc:AS%d", rep.Network.ASNNumber))
		} else if rep.Network.ASN != "" {
			pivots = modules.AppendUniqueStr(pivots, "ioc:"+rep.Network.ASN)
		}
		for _, ab := range rep.Network.AbuseContacts {
			if modules.LooksLikeEmail(ab) {
				pivots = modules.AppendUniqueStr(pivots, "email:"+strings.ToLower(ab))
			}
		}
		for i := 0; i < min(4, len(rep.Domains.CombinedDomains)); i++ {
			pivots = modules.AppendUniqueStr(pivots, "site:"+rep.Domains.CombinedDomains[i])
		}
		if rep.Domains.Shodan != nil {
			for _, v := range rep.Domains.Shodan.Vulns {
				pivots = modules.AppendUniqueStr(pivots, "ioc:"+v)
			}
		}

	case "nick":
		rep, err := modules.RunNickOSINT(ctx, target, opts.Proxy, opts.Timeout, prog)
		if err != nil {
			return ExecutionResult{}, err
		}
		modules.RenderNickReport(&ansiBuf, rep, opts.NoColor)
		modules.RenderNickReport(&plainBuf, rep, true)
		payload = rep
		pivots = rep.Pivots

	case "email":
		rep, err := modules.RunEmailOSINT(ctx, target, opts.Proxy, opts.Timeout, prog)
		if err != nil {
			return ExecutionResult{}, err
		}
		modules.RenderEmailReport(&ansiBuf, rep, opts.NoColor)
		modules.RenderEmailReport(&plainBuf, rep, true)
		payload = rep
		pivots = rep.Pivots

	case "git":
		rep, err := modules.RunGitOSINT(ctx, target, opts.Proxy, opts.Timeout, prog)
		if err != nil {
			return ExecutionResult{}, err
		}
		modules.RenderGitReport(&ansiBuf, rep, opts.NoColor)
		modules.RenderGitReport(&plainBuf, rep, true)
		payload = rep
		pivots = rep.Pivots

	case "wallet":
		rep, err := modules.RunWalletOSINT(ctx, target, opts.Proxy, opts.Timeout, prog)
		if err != nil {
			return ExecutionResult{}, err
		}
		modules.RenderWalletReport(&ansiBuf, rep, opts.NoColor)
		modules.RenderWalletReport(&plainBuf, rep, true)
		payload = rep
		for _, cp := range rep.Counterparties {
			addrOnly := strings.Fields(cp)[0]
			if addrOnly != "" {
				pivots = modules.AppendUniqueStr(pivots, "wallet:"+addrOnly)
			}
		}
		if strings.HasSuffix(rep.DomainAlias, ".eth") || strings.Contains(rep.DomainAlias, ".") {
			base := strings.TrimSuffix(rep.DomainAlias, ".eth")
			base = strings.TrimSuffix(base, ".ton")
			if modules.LooksLikeUsername(base) {
				pivots = modules.AppendUniqueStr(pivots, "nick:"+base)
			}
		}

	case "phone":
		if prog != nil {
			prog.UpdatePhase("run", "offline E.164 / DEF numbering analysis")
		}
		rep, err := modules.ParsePhoneOffline(target)
		if err != nil {
			return ExecutionResult{}, err
		}
		if prog != nil {
			prog.DonePhase("run", rep.E164)
		}
		modules.RenderPhoneReport(&ansiBuf, rep, opts.NoColor)
		modules.RenderPhoneReport(&plainBuf, rep, true)
		payload = rep

	case "pass":
		if prog != nil {
			prog.UpdatePhase("run", "HIBP k-Anonymity Range API (5 hex chars)")
		}
		rep, err := modules.RunPassCheck(ctx, target, opts.Proxy, opts.Timeout)
		if err != nil {
			return ExecutionResult{}, err
		}
		if prog != nil {
			prog.DonePhase("run", rep.StrengthGrade)
		}
		modules.RenderPassReport(&ansiBuf, rep, opts.NoColor)
		modules.RenderPassReport(&plainBuf, rep, true)
		payload = rep
		target = rep.MaskedPreview // never persist plaintext passwords in session history

	case "token":
		if prog != nil {
			prog.UpdatePhase("run", "offline secret / key forensics")
		}
		rep, err := modules.InspectTokenOffline(target)
		if err != nil {
			return ExecutionResult{}, err
		}
		if prog != nil {
			prog.DonePhase("run", rep.DetectedType)
		}
		modules.RenderTokenReport(&ansiBuf, rep, opts.NoColor)
		modules.RenderTokenReport(&plainBuf, rep, true)
		payload = rep
		if em, ok := rep.MetaMap["Claim 'email'"]; ok && modules.LooksLikeEmail(em) {
			pivots = modules.AppendUniqueStr(pivots, "email:"+em)
		}
		if iss, ok := rep.MetaMap["Claim 'iss'"]; ok && strings.Contains(iss, ".") {
			pivots = modules.AppendUniqueStr(pivots, "site:"+netx.ExtractHostFromInput(iss))
		}
		target = rep.MaskedSample // mask secret in history

	case "bin":
		if prog != nil {
			prog.UpdatePhase("run", "checking BIN in local & online registries")
		}
		rep, err := modules.RunBINCheck(ctx, target, opts.Proxy, opts.Timeout)
		if err != nil {
			return ExecutionResult{}, err
		}
		if prog != nil {
			prog.DonePhase("run", rep.Scheme+" · "+rep.IssuerBank)
		}
		modules.RenderBINReport(&ansiBuf, rep, opts.NoColor)
		modules.RenderBINReport(&plainBuf, rep, true)
		payload = rep
		target = netx.FirstNonEmpty(rep.BIN8, rep.BIN6)
		if rep.IssuerURL != "" {
			pivots = modules.AppendUniqueStr(pivots, "site:"+netx.ExtractHostFromInput(rep.IssuerURL))
		}

	case "ioc":
		if prog != nil {
			prog.UpdatePhase("run", "querying Threat Intelligence feeds")
		}
		rep, err := modules.RunIOCIntel(ctx, target, opts.Proxy, opts.Timeout)
		if err != nil {
			return ExecutionResult{}, err
		}
		if prog != nil {
			prog.DonePhase("run", rep.Kind)
		}
		modules.RenderIOCReport(&ansiBuf, rep, opts.NoColor)
		modules.RenderIOCReport(&plainBuf, rep, true)
		payload = rep
		pivots = rep.Pivots

	case "file":
		if prog != nil {
			prog.UpdatePhase("run", "offline header, metadata & string extraction")
		}
		rep, err := modules.InspectLocalFileContext(ctx, target)
		if err != nil {
			return ExecutionResult{}, err
		}
		if prog != nil {
			prog.DonePhase("run", rep.DetectedFormat)
		}
		modules.RenderFileForensicReport(&ansiBuf, rep, opts.NoColor)
		modules.RenderFileForensicReport(&plainBuf, rep, true)
		payload = rep
		pivots = rep.Pivots

	case "opsec":
		if prog != nil {
			prog.UpdatePhase("run", "checking tunnel, Tor Exit, DoH & timezones")
		}
		rep, err := modules.RunOpsecSelfAudit(ctx, opts.Proxy, opts.Timeout)
		if err != nil {
			return ExecutionResult{}, err
		}
		if prog != nil {
			prog.DonePhase("run", rep.Posture)
		}
		modules.RenderOpsecReport(&ansiBuf, rep, opts.NoColor)
		modules.RenderOpsecReport(&plainBuf, rep, true)
		payload = rep
		target = "workstation-self"
		if rep.ExitIP != "" {
			pivots = modules.AppendUniqueStr(pivots, "ip:"+rep.ExitIP)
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
