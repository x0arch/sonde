package modules

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"github.com/x0arch/sonde/internal/netx"
	"html"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type rawGreyNoise struct {
	IP             string `json:"ip"`
	Noise          bool   `json:"noise"`
	RIOT           bool   `json:"riot"`
	Classification string `json:"classification"`
	Name           string `json:"name"`
	Link           string `json:"link"`
	LastSeen       string `json:"last_seen"`
	Message        string `json:"message"`
}

type rawStopForumSpam struct {
	Success int `json:"success"`
	IP      struct {
		Value      string  `json:"value"`
		Appears    int     `json:"appears"`
		Frequency  int     `json:"frequency"`
		LastSeen   string  `json:"lastseen"`
		TorExit    int     `json:"torexit"`
		Confidence float64 `json:"confidence"`
	} `json:"ip"`
}

type rawRapidDNS struct {
	Total   int
	Domains []string
}

type rawURLScan struct {
	Total int
	Sites []URLScanEntry
}

type feodoEntry struct {
	IPAddress string `json:"ip_address"`
	Port      int    `json:"port"`
	Status    string `json:"status"`
	Malware   string `json:"malware"`
	LastSeen  string `json:"last_online"`
}

type dropSubnet struct {
	Prefix netip.Prefix
	SBL    string
}

// FeedCache stores threat lists downloaded during the session so batch checks (-f) do not re-download them.
type FeedCache struct {
	mu sync.Mutex

	ipsumUpdate, dropUpdate, feodoEvent time.Time

	torLoaded bool
	torSet    map[string]bool

	ipsumLoaded bool
	ipsumMap    map[string]int

	dropLoaded bool
	dropList   []dropSubnet

	feodoLoaded bool
	feodoMap    map[string]feodoEntry

	cinsLoaded bool
	cinsSet    map[string]bool
}

func NewFeedCache() *FeedCache {
	return &FeedCache{}
}

func (fc *FeedCache) CheckTorExit(ctx context.Context, client *http.Client, ip string) (hit bool, loaded bool) {
	fc.mu.Lock()
	if fc.torLoaded {
		h, ok := fc.torSet[ip], len(fc.torSet) > 0
		fc.mu.Unlock()
		return h, ok
	}
	fc.mu.Unlock()

	st, body, _, err := netx.FetchBytes(ctx, client, "https://check.torproject.org/torbulkexitlist", map[string]string{"User-Agent": netx.CurlUA}, 2<<20)
	set := make(map[string]bool)
	if err == nil && st == 200 {
		sc := bufio.NewScanner(bytes.NewReader(body))
		for sc.Scan() {
			ln := strings.TrimSpace(sc.Text())
			if ln != "" && !strings.HasPrefix(ln, "#") {
				if _, err := netip.ParseAddr(ln); err == nil {
					set[ln] = true
				}
			}
		}
	}

	fc.mu.Lock()
	if !fc.torLoaded {
		fc.torSet = set
		fc.torLoaded = true
	}
	h, ok := fc.torSet[ip], len(fc.torSet) > 0
	fc.mu.Unlock()
	return h, ok
}

func (fc *FeedCache) CheckIPsum(ctx context.Context, client *http.Client, ip string) (count int, loaded bool) {
	fc.mu.Lock()
	if fc.ipsumLoaded {
		c, ok := fc.ipsumMap[ip], len(fc.ipsumMap) > 0
		fc.mu.Unlock()
		return c, ok
	}
	fc.mu.Unlock()

	st, body, _, err := netx.FetchBytes(ctx, client, "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt", map[string]string{"User-Agent": netx.CurlUA}, 8<<20)
	var updated time.Time
	m := make(map[string]int)
	if err == nil && st == 200 {
		sc := bufio.NewScanner(bytes.NewReader(body))
		for sc.Scan() {
			ln := strings.TrimSpace(sc.Text())
			if date, ok := strings.CutPrefix(ln, "# Last update:"); ok {
				updated, _ = time.Parse(time.RFC1123Z, strings.TrimSpace(date))
				continue
			}
			if ln == "" || strings.HasPrefix(ln, "#") {
				continue
			}
			fields := strings.Fields(ln)
			if len(fields) >= 2 {
				if n, nerr := strconv.Atoi(fields[1]); nerr == nil {
					m[fields[0]] = n
				}
			}
		}
	}

	fc.mu.Lock()
	if !fc.ipsumLoaded {
		fc.ipsumMap = m
		fc.ipsumUpdate = updated
		fc.ipsumLoaded = true
	}
	c, ok := fc.ipsumMap[ip], len(fc.ipsumMap) > 0
	fc.mu.Unlock()
	return c, ok
}

func (fc *FeedCache) CheckSpamhausDROP(ctx context.Context, client *http.Client, addr netip.Addr) (hit bool, cidr string, sbl string, loaded bool) {
	fc.mu.Lock()
	if fc.dropLoaded {
		list := fc.dropList
		fc.mu.Unlock()
		for _, item := range list {
			if item.Prefix.Contains(addr) {
				return true, item.Prefix.String(), item.SBL, len(list) > 0
			}
		}
		return false, "", "", len(list) > 0
	}
	fc.mu.Unlock()

	dropURL := "https://www.spamhaus.org/drop/drop.txt"
	if addr.Is6() {
		dropURL = "https://www.spamhaus.org/drop/dropv6.txt"
	}
	st, body, _, err := netx.FetchBytes(ctx, client, dropURL, map[string]string{"User-Agent": netx.CurlUA}, 2<<20)
	var updated time.Time
	var list []dropSubnet
	if err == nil && st == 200 {
		sc := bufio.NewScanner(bytes.NewReader(body))
		for sc.Scan() {
			ln := strings.TrimSpace(sc.Text())
			if date, ok := strings.CutPrefix(ln, "; Last-Modified:"); ok {
				updated, _ = http.ParseTime(strings.TrimSpace(date))
				continue
			}
			if ln == "" || strings.HasPrefix(ln, ";") || strings.HasPrefix(ln, "#") {
				continue
			}
			left, right, _ := strings.Cut(ln, ";")
			if p, perr := netip.ParsePrefix(strings.TrimSpace(left)); perr == nil {
				list = append(list, dropSubnet{
					Prefix: p,
					SBL:    strings.TrimSpace(right),
				})
			}
		}
	}

	fc.mu.Lock()
	if !fc.dropLoaded {
		fc.dropList = list
		fc.dropUpdate = updated
		fc.dropLoaded = true
	}
	curList := fc.dropList
	fc.mu.Unlock()

	for _, item := range curList {
		if item.Prefix.Contains(addr) {
			return true, item.Prefix.String(), item.SBL, len(curList) > 0
		}
	}
	return false, "", "", len(curList) > 0
}

func (fc *FeedCache) CheckFeodo(ctx context.Context, client *http.Client, ip string) (hit bool, malware string, status string, loaded bool) {
	fc.mu.Lock()
	if fc.feodoLoaded {
		e, exists := fc.feodoMap[ip]
		ok := fc.feodoMap != nil
		fc.mu.Unlock()
		return exists, e.Malware, e.Status, ok
	}
	fc.mu.Unlock()

	var arr []feodoEntry
	_, err := netx.FetchJSON(ctx, client, "https://feodotracker.abuse.ch/downloads/ipblocklist.json", map[string]string{"User-Agent": netx.CurlUA}, &arr, 200)
	var latest time.Time
	var m map[string]feodoEntry
	if err == nil {
		m = make(map[string]feodoEntry, len(arr))
		for _, item := range arr {
			if item.IPAddress != "" {
				m[item.IPAddress] = item
				if seen, err := time.Parse(time.DateOnly, item.LastSeen); err == nil && seen.After(latest) {
					latest = seen
				}
			}
		}
	}

	fc.mu.Lock()
	if !fc.feodoLoaded {
		fc.feodoMap = m
		fc.feodoEvent = latest
		fc.feodoLoaded = true
	}
	var e feodoEntry
	var exists bool
	if fc.feodoMap != nil {
		e, exists = fc.feodoMap[ip]
	}
	ok := fc.feodoMap != nil
	fc.mu.Unlock()
	return exists, e.Malware, e.Status, ok
}

func (fc *FeedCache) CheckCINSArmy(ctx context.Context, client *http.Client, ip string) (hit bool, loaded bool) {
	fc.mu.Lock()
	if fc.cinsLoaded {
		h, ok := fc.cinsSet[ip], len(fc.cinsSet) > 0
		fc.mu.Unlock()
		return h, ok
	}
	fc.mu.Unlock()

	st, body, _, err := netx.FetchBytes(ctx, client, "https://cinsscore.com/list/ci-badguys.txt", map[string]string{"User-Agent": netx.CurlUA}, 3<<20)
	set := make(map[string]bool)
	if err == nil && st == 200 {
		sc := bufio.NewScanner(bytes.NewReader(body))
		for sc.Scan() {
			ln := strings.TrimSpace(sc.Text())
			if ln != "" && !strings.HasPrefix(ln, "#") {
				if _, err := netip.ParseAddr(ln); err == nil {
					set[ln] = true
				}
			}
		}
	}

	fc.mu.Lock()
	if !fc.cinsLoaded {
		fc.cinsSet = set
		fc.cinsLoaded = true
	}
	h, ok := fc.cinsSet[ip], len(fc.cinsSet) > 0
	fc.mu.Unlock()
	return h, ok
}

var (
	reScamPre      = regexp.MustCompile(`(?is)<pre[^>]*>(.*?)</pre>`)
	reScamScore    = regexp.MustCompile(`(?i)"score"\s*:\s*"(\d+)"`)
	reScamRisk     = regexp.MustCompile(`(?i)"risk"\s*:\s*"([a-z_ -]+)"`)
	reScamExtBL    = regexp.MustCompile(`(?i)"is_blacklisted_external"\s*:\s*(true|false)`)
	reScamAltScore = regexp.MustCompile(`(?i)Fraud\s+Score[:\s]*(\d{1,3})`)
	reScamRow      = regexp.MustCompile(`(?is)(Anonymizing VPN|Tor Exit Node|Server|Public Proxy|Web Proxy|Search Engine Robot)</th>\s*<td[^>]*>(.*?)</td>`)
	reHTMLTags     = regexp.MustCompile(`<[^>]+>`)
	reRapidRow     = regexp.MustCompile(`(?i)<tr>\s*<th[^>]*>\d+</th>\s*<td>([a-zA-Z0-9.*_-]+\.[a-zA-Z0-9-]{2,})</td>`)
	reRapidTotal   = regexp.MustCompile(`(?i)Total:\s*<span[^>]*>(\d+)</span>`)
	reHTMLTitle    = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
)

func fetchScamalytics(ctx context.Context, client *http.Client, ip string) (*ScamalyticsInfo, error) {
	u := fmt.Sprintf("https://scamalytics.com/ip/%s", url.PathEscape(ip))
	st, bodyBytes, _, err := netx.FetchBytes(ctx, client, u, map[string]string{"Accept": "text/html,application/xhtml+xml"}, 1<<20)
	if err != nil {
		return nil, err
	}
	if st != 200 {
		return nil, fmt.Errorf("HTTP %d", st)
	}
	body := string(bodyBytes)
	out := &ScamalyticsInfo{
		Score: -1,
		Flags: make(map[string]bool),
	}

	for _, m := range reScamPre.FindAllStringSubmatch(body, -1) {
		snippet := html.UnescapeString(m[1])
		if sm := reScamScore.FindStringSubmatch(snippet); len(sm) >= 2 {
			if n, err := strconv.Atoi(sm[1]); err == nil {
				out.Score = n
			}
		}
		if rm := reScamRisk.FindStringSubmatch(snippet); len(rm) >= 2 {
			out.Risk = strings.ToLower(strings.TrimSpace(rm[1]))
		}
		if bm := reScamExtBL.FindStringSubmatch(snippet); len(bm) >= 2 {
			out.ExternalBlacklist = strings.EqualFold(bm[1], "true")
		}
	}
	if out.Score < 0 {
		if am := reScamAltScore.FindStringSubmatch(body); len(am) >= 2 {
			if n, err := strconv.Atoi(am[1]); err == nil {
				out.Score = n
			}
		}
	}
	for _, rm := range reScamRow.FindAllStringSubmatch(body, -1) {
		key := strings.TrimSpace(rm[1])
		val := strings.ToLower(strings.TrimSpace(reHTMLTags.ReplaceAllString(rm[2], "")))
		if strings.HasPrefix(val, "yes") {
			out.Flags[key] = true
		} else if strings.HasPrefix(val, "no") {
			out.Flags[key] = false
		}
	}
	if out.Score < 0 && len(out.Flags) == 0 {
		return nil, fmt.Errorf("failed to parse Scamalytics response")
	}
	if out.Score < 0 {
		out.Score = 0
	}
	return out, nil
}

func fetchGreyNoise(ctx context.Context, client *http.Client, ip string) (*rawGreyNoise, error) {
	u := fmt.Sprintf("https://api.greynoise.io/v3/community/%s", url.PathEscape(ip))
	var out rawGreyNoise
	_, err := netx.FetchJSON(ctx, client, u, nil, &out, 200, 404)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

func fetchStopForumSpam(ctx context.Context, client *http.Client, ip string) (*rawStopForumSpam, error) {
	u := fmt.Sprintf("https://api.stopforumspam.org/api?ip=%s&json", url.QueryEscape(ip))
	var out rawStopForumSpam
	if _, err := netx.FetchJSON(ctx, client, u, nil, &out, 200); err != nil {
		return nil, err
	}
	return &out, nil
}

func fetchAbuseIPDB(ctx context.Context, client *http.Client, ip string) (*AbuseIPDBInfo, error) {
	apiKey := strings.TrimSpace(os.Getenv("ABUSEIPDB_API_KEY"))
	if apiKey == "" {
		return nil, nil
	}
	u := fmt.Sprintf("https://api.abuseipdb.com/api/v2/check?ipAddress=%s&maxAgeInDays=90", url.QueryEscape(ip))
	var resp struct {
		Data struct {
			AbuseConfidenceScore int    `json:"abuseConfidenceScore"`
			TotalReports         int    `json:"totalReports"`
			NumDistinctUsers     int    `json:"numDistinctUsers"`
			UsageType            string `json:"usageType"`
			LastReportedAt       string `json:"lastReportedAt"`
		} `json:"data"`
	}
	_, err := netx.FetchJSON(ctx, client, u, map[string]string{"Key": apiKey, "Accept": "application/json"}, &resp, 200)
	if err != nil {
		return nil, err
	}
	return &AbuseIPDBInfo{
		ConfidenceScore: resp.Data.AbuseConfidenceScore,
		TotalReports:    resp.Data.TotalReports,
		DistinctUsers:   resp.Data.NumDistinctUsers,
		UsageType:       resp.Data.UsageType,
		LastReportedAt:  resp.Data.LastReportedAt,
	}, nil
}

func fetchTorOnionoo(ctx context.Context, client *http.Client, ip string) (*TorNodeDetails, error) {
	u := fmt.Sprintf("https://onionoo.torproject.org/details?search=%s&limit=4", url.QueryEscape(ip))
	var resp struct {
		Relays []struct {
			Nickname            string   `json:"nickname"`
			Fingerprint         string   `json:"fingerprint"`
			ORAddresses         []string `json:"or_addresses"`
			ExitAddresses       []string `json:"exit_addresses"`
			Running             bool     `json:"running"`
			Flags               []string `json:"flags"`
			FirstSeen           string   `json:"first_seen"`
			LastSeen            string   `json:"last_seen"`
			AdvertisedBandwidth int64    `json:"advertised_bandwidth"`
			Contact             string   `json:"contact"`
			Platform            string   `json:"platform"`
		} `json:"relays"`
	}
	if _, err := netx.FetchJSON(ctx, client, u, nil, &resp, 200); err != nil {
		return nil, err
	}
	for _, r := range resp.Relays {
		matched := false
		for _, ex := range r.ExitAddresses {
			if ex == ip {
				matched = true
				break
			}
		}
		if !matched {
			for _, oa := range r.ORAddresses {
				if strings.HasPrefix(oa, ip+":") || strings.HasPrefix(oa, "["+ip+"]:") || oa == ip {
					matched = true
					break
				}
			}
		}
		if !matched {
			continue
		}
		contact := strings.TrimSpace(r.Contact)
		if len([]rune(contact)) > 90 {
			contact = string([]rune(contact)[:90]) + "…"
		}
		return &TorNodeDetails{
			Nickname:            r.Nickname,
			Fingerprint:         r.Fingerprint,
			Running:             r.Running,
			Flags:               r.Flags,
			FirstSeen:           r.FirstSeen,
			LastSeen:            r.LastSeen,
			AdvertisedBandwidth: r.AdvertisedBandwidth,
			ORAddresses:         r.ORAddresses,
			Contact:             contact,
			Platform:            r.Platform,
		}, nil
	}
	return nil, nil
}

var dnsblZones = []struct {
	Zone     string
	Label    string
	IPv4Only bool
}{
	{"zen.spamhaus.org", "Spamhaus ZEN", false},
	{"bl.spamcop.net", "SpamCop", false},
	{"b.barracudacentral.org", "Barracuda", false},
	{"dnsbl.sorbs.net", "SORBS", false},
	{"psbl.surriel.com", "PSBL", false},
	{"bl.blocklist.de", "Blocklist.de (Brute/SSH)", false},
	{"dnsbl.dronebl.org", "DroneBL (Abuse/Proxy)", false},
	{"all.s5h.net", "s5h.net", false},
	{"rbl.interserver.net", "InterServer RBL", false},
	{"dnsbl-1.uceprotect.net", "UCEPROTECT L1", false},
	{"ips.backscatterer.org", "Backscatterer", true},
	{"torexit.dan.me.uk", "DAN Tor Exit", true},
}

func classifyDNSBLAnswer(zone string, codes []string) (valid []string, policyOnly bool, note string) {
	for _, c := range codes {
		c = strings.TrimSpace(c)
		if !strings.HasPrefix(c, "127.") {
			continue
		}
		if strings.HasPrefix(c, "127.255.255.") {
			continue
		}
		valid = append(valid, c)
	}
	if len(valid) == 0 {
		return nil, false, ""
	}
	if zone == "zen.spamhaus.org" {
		var notes []string
		seen := map[string]bool{}
		nonPBL := false
		addNote := func(s string) {
			if !seen[s] {
				seen[s] = true
				notes = append(notes, s)
			}
		}
		for _, c := range valid {
			switch c {
			case "127.0.0.2":
				addNote("SBL (spam source)")
				nonPBL = true
			case "127.0.0.3":
				addNote("CSS (compromised/spam)")
				nonPBL = true
			case "127.0.0.4", "127.0.0.5", "127.0.0.6", "127.0.0.7":
				addNote("XBL (exploit/botnet/proxy)")
				nonPBL = true
			case "127.0.0.9":
				addNote("DROP (critical hijack/botnet block)")
				nonPBL = true
			case "127.0.0.10", "127.0.0.11":
				addNote("PBL (ISP policy: no direct SMTP, not spam)")
			default:
				addNote(c)
				nonPBL = true
			}
		}
		return valid, !nonPBL, strings.Join(notes, ", ")
	}
	if zone == "torexit.dan.me.uk" {
		for _, c := range valid {
			if c == "127.0.0.100" {
				return valid, false, "active Tor Exit node"
			}
		}
	}
	return valid, false, strings.Join(valid, ", ")
}

func checkAllDNSBL(ctx context.Context, client *http.Client, addr netip.Addr) DNSBLSummary {
	_, rev := netx.ReverseDNSName(addr)

	type zoneResult struct {
		state string // clean | listed | policy | skipped
		hit   DNSBLHit
	}

	var activeZones []struct {
		Zone  string
		Label string
	}
	for _, z := range dnsblZones {
		if addr.Is6() && z.IPv4Only {
			continue
		}
		activeZones = append(activeZones, struct {
			Zone  string
			Label string
		}{z.Zone, z.Label})
	}

	results := make([]zoneResult, len(activeZones))
	var wg sync.WaitGroup
	for idx, z := range activeZones {
		wg.Add(1)
		go func(i int, zone, label string) {
			defer wg.Done()
			qctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			// Google DoH is more reliable for DNSBL (fewer false blocks on open resolvers)
			resp, err := netx.QueryDoH(qctx, client, rev+"."+zone, "A", []string{"https://dns.google/resolve"})
			if err != nil || resp == nil {
				results[i] = zoneResult{state: "skipped"}
				return
			}
			if resp.Status == 3 {
				results[i] = zoneResult{state: "clean"}
				return
			}
			if resp.Status != 0 {
				results[i] = zoneResult{state: "skipped"}
				return
			}
			var codes []string
			for _, a := range resp.Answer {
				if a.Type == 1 {
					codes = append(codes, a.Data)
				}
			}
			valid, policyOnly, note := classifyDNSBLAnswer(zone, codes)
			if len(valid) == 0 {
				if len(codes) > 0 {
					results[i] = zoneResult{state: "skipped"}
				} else {
					results[i] = zoneResult{state: "clean"}
				}
				return
			}
			st := "listed"
			if policyOnly {
				st = "policy"
			}
			results[i] = zoneResult{
				state: st,
				hit: DNSBLHit{
					Zone:         zone,
					Label:        label,
					Codes:        valid,
					IsPolicyOnly: policyOnly,
					Note:         note,
				},
			}
		}(idx, z.Zone, z.Label)
	}
	wg.Wait()

	sum := DNSBLSummary{TotalZones: len(activeZones)}
	for _, r := range results {
		switch r.state {
		case "skipped":
			sum.Skipped++
		case "clean":
			sum.Checked++
			sum.Clean++
		case "policy":
			sum.Checked++
			sum.Clean++
			sum.PolicyInfo = append(sum.PolicyInfo, r.hit)
		case "listed":
			sum.Checked++
			sum.Listed = append(sum.Listed, r.hit)
		}
	}
	return sum
}

func fetchPTRAndFCrDNS(ctx context.Context, client *http.Client, addr netip.Addr) (ptrs []string, fcrdns *bool, resolvedIPs []string, lookupErr error) {
	ptrArpa, _ := netx.ReverseDNSName(addr)
	seen := map[string]bool{}
	res, err := netx.QueryDoH(ctx, client, ptrArpa, "PTR", nil)
	if err == nil && res != nil {
		for _, a := range res.Answer {
			if a.Type == 12 {
				d := strings.TrimSuffix(strings.TrimSpace(a.Data), ".")
				low := strings.ToLower(d)
				if d != "" && !seen[low] {
					seen[low] = true
					ptrs = append(ptrs, d)
				}
			}
		}
	}
	if len(ptrs) == 0 {
		return nil, nil, nil, err
	}

	// Verify Forward-Confirmed rDNS (FCrDNS) on primary PTR
	qtype := "A"
	wantType := 1
	if addr.Is6() {
		qtype = "AAAA"
		wantType = 28
	}
	fwd, ferr := netx.QueryDoH(ctx, client, ptrs[0], qtype, nil)
	if ferr != nil || fwd == nil {
		return ptrs, nil, nil, ferr
	}
	matched := false
	seenIP := map[string]bool{}
	targetStr := addr.Unmap().String()
	for _, a := range fwd.Answer {
		if a.Type == wantType {
			ipS := strings.TrimSpace(a.Data)
			if parsed, perr := netip.ParseAddr(ipS); perr == nil {
				norm := parsed.Unmap().String()
				if !seenIP[norm] {
					seenIP[norm] = true
					resolvedIPs = append(resolvedIPs, norm)
				}
				if norm == targetStr {
					matched = true
				}
			}
		}
	}
	return ptrs, &matched, resolvedIPs, nil
}

func fetchRapidDNS(ctx context.Context, client *http.Client, ip string) (*rawRapidDNS, error) {
	u := fmt.Sprintf("https://rapiddns.io/sameip/%s", url.PathEscape(ip))
	st, bodyBytes, _, err := netx.FetchBytes(ctx, client, u, map[string]string{"Accept": "text/html,application/xhtml+xml"}, 2<<20)
	if err != nil {
		return nil, err
	}
	if st != 200 {
		return nil, fmt.Errorf("HTTP %d", st)
	}
	body := string(bodyBytes)
	seen := map[string]bool{}
	var domains []string
	for _, m := range reRapidRow.FindAllStringSubmatch(body, -1) {
		d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(m[1])), ".")
		if d != "" && !seen[d] {
			seen[d] = true
			domains = append(domains, d)
		}
	}
	total := len(domains)
	if tm := reRapidTotal.FindStringSubmatch(body); len(tm) >= 2 {
		if n, nerr := strconv.Atoi(tm[1]); nerr == nil && n > total {
			total = n
		}
	}
	return &rawRapidDNS{Total: total, Domains: domains}, nil
}

func fetchURLScan(ctx context.Context, client *http.Client, ip string) (*rawURLScan, error) {
	q := fmt.Sprintf("ip:%s", ip)
	if strings.Contains(ip, ":") {
		q = fmt.Sprintf("ip:\"%s\"", ip)
	}
	u := fmt.Sprintf("https://urlscan.io/api/v1/search/?q=%s&size=25", url.QueryEscape(q))
	var resp struct {
		Total   int `json:"total"`
		Results []struct {
			Task struct {
				Time   string `json:"time"`
				Domain string `json:"domain"`
			} `json:"task"`
			Page struct {
				Domain string `json:"domain"`
				URL    string `json:"url"`
				Title  string `json:"title"`
				Server string `json:"server"`
				Status string `json:"status"`
			} `json:"page"`
		} `json:"results"`
	}
	if _, err := netx.FetchJSON(ctx, client, u, nil, &resp, 200); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var sites []URLScanEntry
	for _, r := range resp.Results {
		dom := strings.TrimSpace(r.Page.Domain)
		if dom == "" {
			dom = strings.TrimSpace(r.Task.Domain)
		}
		if dom == "" {
			continue
		}
		key := strings.ToLower(dom) + "|" + strings.TrimSpace(r.Page.Server) + "|" + strings.TrimSpace(r.Page.Title)
		if seen[key] {
			continue
		}
		seen[key] = true
		seenAt := r.Task.Time
		if len(seenAt) >= 10 {
			seenAt = seenAt[:10]
		}
		title := strings.Join(strings.Fields(r.Page.Title), " ")
		if len([]rune(title)) > 70 {
			title = string([]rune(title)[:70]) + "…"
		}
		sites = append(sites, URLScanEntry{
			Domain: dom,
			URL:    r.Page.URL,
			Title:  title,
			Server: strings.TrimSpace(r.Page.Server),
			Status: strings.TrimSpace(r.Page.Status),
			SeenAt: seenAt,
		})
		if len(sites) >= 10 {
			break
		}
	}
	return &rawURLScan{Total: resp.Total, Sites: sites}, nil
}

func fetchShodanInternetDB(ctx context.Context, client *http.Client, ip string) (*ShodanInfo, error) {
	u := fmt.Sprintf("https://internetdb.shodan.io/%s", url.PathEscape(ip))
	var resp struct {
		Ports     []int    `json:"ports"`
		Hostnames []string `json:"hostnames"`
		Tags      []string `json:"tags"`
		CPEs      []string `json:"cpes"`
		Vulns     []string `json:"vulns"`
	}
	st, err := netx.FetchJSON(ctx, client, u, nil, &resp, 200, 404)
	if err != nil {
		return nil, err
	}
	if st == 404 {
		return &ShodanInfo{}, nil
	}
	sort.Ints(resp.Ports)
	sort.Strings(resp.Vulns)
	return &ShodanInfo{
		Ports:     resp.Ports,
		Hostnames: resp.Hostnames,
		Tags:      resp.Tags,
		CPEs:      resp.CPEs,
		Vulns:     resp.Vulns,
	}, nil
}

func tlsVersionString(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func probeTLSOnIP(ctx context.Context, ip string, port int, serverName string, proxy *ProxyConfig, timeout time.Duration) *TLSProbeInfo {
	out := &TLSProbeInfo{Port: port}
	pTimeout := timeout
	if pTimeout > 3500*time.Millisecond {
		pTimeout = 3500 * time.Millisecond
	}
	pctx, cancel := context.WithTimeout(ctx, pTimeout)
	defer cancel()

	rawConn, err := netx.DialContextWithProxy(pctx, ip, port, proxy, pTimeout)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	defer rawConn.Close()

	_ = rawConn.SetDeadline(time.Now().Add(pTimeout))
	cfg := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
		MinVersion:         tls.VersionTLS10,
	}
	if serverName != "" {
		cfg.ServerName = serverName
	}
	tlsConn := tls.Client(rawConn, cfg)
	if err := tlsConn.HandshakeContext(pctx); err != nil {
		out.Error = err.Error()
		return out
	}
	st := tlsConn.ConnectionState()
	out.Connected = true
	out.TLSVersion = tlsVersionString(st.Version)
	out.CipherSuite = tls.CipherSuiteName(st.CipherSuite)
	out.ALPN = st.NegotiatedProtocol

	if len(st.PeerCertificates) == 0 {
		out.Error = "certificate not provided"
		return out
	}
	leaf := st.PeerCertificates[0]
	out.SubjectCN = strings.TrimSpace(leaf.Subject.CommonName)
	seenSAN := map[string]bool{}
	for _, dnsName := range leaf.DNSNames {
		n := strings.TrimSpace(dnsName)
		if n != "" && !seenSAN[strings.ToLower(n)] {
			seenSAN[strings.ToLower(n)] = true
			out.SANs = append(out.SANs, n)
		}
	}
	for _, ipSAN := range leaf.IPAddresses {
		s := ipSAN.String()
		if !seenSAN[s] {
			seenSAN[s] = true
			out.SANs = append(out.SANs, s)
		}
	}

	issOrg := ""
	if len(leaf.Issuer.Organization) > 0 {
		issOrg = strings.TrimSpace(leaf.Issuer.Organization[0])
	}
	issCN := strings.TrimSpace(leaf.Issuer.CommonName)
	switch {
	case issOrg != "" && issCN != "" && !strings.Contains(strings.ToLower(issCN), strings.ToLower(issOrg)):
		out.Issuer = fmt.Sprintf("%s (%s)", issOrg, issCN)
	case issCN != "":
		out.Issuer = issCN
	case issOrg != "":
		out.Issuer = issOrg
	default:
		out.Issuer = leaf.Issuer.String()
	}

	switch pk := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		out.PublicKeyAlgo = fmt.Sprintf("RSA-%d", pk.N.BitLen())
	case *ecdsa.PublicKey:
		out.PublicKeyAlgo = fmt.Sprintf("ECDSA-%s", pk.Curve.Params().Name)
	case ed25519.PublicKey:
		out.PublicKeyAlgo = "Ed25519"
	default:
		out.PublicKeyAlgo = leaf.PublicKeyAlgorithm.String()
	}

	out.NotBefore = leaf.NotBefore.UTC().Format("2006-01-02")
	out.NotAfter = leaf.NotAfter.UTC().Format("2006-01-02")
	now := time.Now().UTC()
	out.DaysRemaining = int(math.Floor(leaf.NotAfter.Sub(now).Hours() / 24))
	out.Expired = now.After(leaf.NotAfter)
	out.SelfSigned = bytes.Equal(leaf.RawIssuer, leaf.RawSubject)
	sum := sha256.Sum256(leaf.Raw)
	out.SHA256 = strings.ToUpper(hex.EncodeToString(sum[:]))
	return out
}

func probeHTTPOnIP(ctx context.Context, ip string, tlsPort int, hostHeader string, proxy *ProxyConfig, timeout time.Duration) *HTTPProbeInfo {
	pTimeout := timeout
	if pTimeout > 3500*time.Millisecond {
		pTimeout = 3500 * time.Millisecond
	}
	client := netx.NewHTTPClient(proxy, pTimeout, true)
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}

	hostBracket := ip
	if strings.Contains(ip, ":") {
		hostBracket = "[" + ip + "]"
	}

	type candidate struct {
		scheme string
		port   int
	}
	cands := []candidate{{"https", tlsPort}}
	if tlsPort != 80 {
		cands = append(cands, candidate{"http", 80})
	}

	var lastErr string
	for _, c := range cands {
		portSuffix := ""
		if (c.scheme == "https" && c.port != 443) || (c.scheme == "http" && c.port != 80) {
			portSuffix = fmt.Sprintf(":%d", c.port)
		}
		targetURL := fmt.Sprintf("%s://%s%s/", c.scheme, hostBracket, portSuffix)
		rctx, cancel := context.WithTimeout(ctx, pTimeout)
		req, err := http.NewRequestWithContext(rctx, http.MethodGet, targetURL, nil)
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("User-Agent", netx.BrowserUA)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
		if hostHeader != "" {
			req.Host = hostHeader
		}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = err.Error()
			continue
		}
		buf := make([]byte, 32768)
		n, _ := resp.Body.Read(buf)
		_ = resp.Body.Close()
		cancel()

		snippet := string(buf[:n])
		title := ""
		if tm := reHTMLTitle.FindStringSubmatch(snippet); len(tm) >= 2 {
			title = html.UnescapeString(reHTMLTags.ReplaceAllString(tm[1], ""))
			title = strings.Join(strings.Fields(title), " ")
			if len([]rune(title)) > 80 {
				title = string([]rune(title)[:80]) + "…"
			}
		}

		return &HTTPProbeInfo{
			Scheme:      c.scheme,
			Port:        c.port,
			StatusCode:  resp.StatusCode,
			Status:      resp.Status,
			Server:      strings.TrimSpace(resp.Header.Get("Server")),
			PoweredBy:   strings.TrimSpace(resp.Header.Get("X-Powered-By")),
			Title:       title,
			Location:    strings.TrimSpace(resp.Header.Get("Location")),
			CFRay:       strings.TrimSpace(resp.Header.Get("CF-Ray")),
			ContentType: strings.TrimSpace(resp.Header.Get("Content-Type")),
		}
	}
	return &HTTPProbeInfo{Error: lastErr}
}

func probeSSHBanner(ctx context.Context, ip string, proxy *ProxyConfig) string {
	pctx, cancel := context.WithTimeout(ctx, 2200*time.Millisecond)
	defer cancel()
	conn, err := netx.DialContextWithProxy(pctx, ip, 22, proxy, 2200*time.Millisecond)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	rd := bufio.NewReader(conn)
	line, err := rd.ReadString('\n')
	if err != nil && line == "" {
		return ""
	}
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "SSH-") {
		if len(line) > 100 {
			line = line[:100]
		}
		return line
	}
	return ""
}

// Source timestamps are independent of when Sonde fetched the lists.
func (fc *FeedCache) dates(now time.Time) []FeedDate {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	var dates []FeedDate
	if len(fc.ipsumMap) > 0 && !fc.ipsumUpdate.IsZero() {
		dates = append(dates, FeedDate{Source: "IPsum", LastUpdate: fc.ipsumUpdate.UTC().Format(time.RFC3339), Old: now.Sub(fc.ipsumUpdate) > 72*time.Hour})
	}
	if len(fc.dropList) > 0 && !fc.dropUpdate.IsZero() {
		dates = append(dates, FeedDate{Source: "Spamhaus DROP", LastUpdate: fc.dropUpdate.UTC().Format(time.RFC3339), Old: now.Sub(fc.dropUpdate) > 7*24*time.Hour})
	}
	if !fc.feodoEvent.IsZero() {
		dates = append(dates, FeedDate{Source: "Feodo", LastEvent: fc.feodoEvent.Format(time.DateOnly), Old: now.UTC().Truncate(24*time.Hour).Sub(fc.feodoEvent) > 30*24*time.Hour})
	}
	return dates
}

// CollectAllIntel runs all 25+ OSINT/BGP/Geo/Threat/DNSBL and direct probes for a single IP in parallel.
func CollectAllIntel(
	ctx context.Context,
	target ResolvedTarget,
	client *http.Client,
	proxy *ProxyConfig,
	feeds *FeedCache,
	timeout time.Duration,
	passiveOnly bool,
	tlsPort int,
) *RawIntelBundle {
	bundle := &RawIntelBundle{
		StartedAt: time.Now(),
		Errors:    make(map[string]string),
	}
	addr, err := netip.ParseAddr(target.IP)
	if err != nil || target.IsBogon {
		return bundle
	}
	addr = addr.Unmap()
	ip := addr.String()

	var mu sync.Mutex
	// Count completed checks, including optional enrichments only when attempted.
	record := func(name string, failure string) {
		mu.Lock()
		defer mu.Unlock()
		bundle.Queried++
		if failure != "" {
			bundle.Errors[name] = failure
		}
	}
	recErr := func(name string, e error) {
		if e != nil {
			record(name, e.Error())
			return
		}
		record(name, "")
	}
	recStatus := func(name string, ok bool) {
		if ok {
			record(name, "")
			return
		}
		record(name, "unavailable")
	}

	var wg sync.WaitGroup

	// Phase 1: Massive parallel fan-out across independent sources
	spawn := func(fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fn()
		}()
	}

	spawn(func() {
		v, e := fetchIPAPI(ctx, client, ip)
		mu.Lock()
		bundle.IPAPI = v
		mu.Unlock()
		recErr("ip-api.com", e)
	})
	spawn(func() {
		v, e := fetchIPWho(ctx, client, ip)
		mu.Lock()
		bundle.IPWho = v
		mu.Unlock()
		recErr("ipwho.is", e)
	})
	spawn(func() {
		v, e := fetchIPAPIIS(ctx, client, ip)
		mu.Lock()
		bundle.IPAPIIS = v
		mu.Unlock()
		recErr("ipapi.is", e)
	})
	spawn(func() {
		v, e := fetchProxyCheck(ctx, client, ip)
		mu.Lock()
		bundle.ProxyCheck = v
		mu.Unlock()
		recErr("proxycheck.io", e)
	})
	spawn(func() {
		v, e := fetchIPInfo(ctx, client, ip)
		mu.Lock()
		bundle.IPInfo = v
		mu.Unlock()
		recErr("ipinfo.io", e)
	})
	spawn(func() {
		v, e := fetchFreeIPAPI(ctx, client, ip)
		mu.Lock()
		bundle.FreeIPAPI = v
		mu.Unlock()
		recErr("freeipapi.com", e)
	})
	spawn(func() {
		v, e := fetchMaxMindRIPE(ctx, client, ip)
		mu.Lock()
		bundle.MaxMindRIPE = v
		mu.Unlock()
		recErr("maxmind-ripe", e)
	})
	spawn(func() {
		v, e := fetchRDAP(ctx, client, ip)
		mu.Lock()
		bundle.RDAP = v
		mu.Unlock()
		recErr("rdap.org", e)
	})
	spawn(func() {
		v, e := fetchRIPENetInfo(ctx, client, ip)
		mu.Lock()
		bundle.RIPENetInfo = v
		mu.Unlock()
		recErr("ripestat-bgp", e)
	})
	spawn(func() {
		v, e := fetchRIPEAbuse(ctx, client, ip)
		mu.Lock()
		bundle.RIPEAbuse = v
		mu.Unlock()
		recErr("ripestat-abuse", e)
	})
	spawn(func() {
		v, e := fetchCymruOrigin(ctx, client, addr)
		mu.Lock()
		bundle.CymruOrigin = v
		mu.Unlock()
		recErr("cymru-bgp", e)
	})
	spawn(func() {
		v, e := fetchScamalytics(ctx, client, ip)
		mu.Lock()
		bundle.Scamalytics = v
		mu.Unlock()
		recErr("scamalytics", e)
	})
	spawn(func() {
		v, e := fetchGreyNoise(ctx, client, ip)
		mu.Lock()
		bundle.GreyNoise = v
		mu.Unlock()
		recErr("greynoise", e)
	})
	spawn(func() {
		v, e := fetchStopForumSpam(ctx, client, ip)
		mu.Lock()
		bundle.StopForumSpam = v
		mu.Unlock()
		recErr("stopforumspam", e)
	})
	spawn(func() {
		v, e := fetchAbuseIPDB(ctx, client, ip)
		mu.Lock()
		bundle.AbuseIPDB = v
		mu.Unlock()
		if v != nil || e != nil {
			recErr("abuseipdb", e)
		}
	})
	spawn(func() {
		hit, ok := feeds.CheckTorExit(ctx, client, ip)
		mu.Lock()
		bundle.TorBulkHit = hit
		bundle.TorBulkLoaded = ok
		mu.Unlock()
		recStatus("Tor", ok)
	})
	spawn(func() {
		v, e := fetchTorOnionoo(ctx, client, ip)
		mu.Lock()
		bundle.Onionoo = v
		mu.Unlock()
		recErr("onionoo", e)
	})
	spawn(func() {
		cnt, ok := feeds.CheckIPsum(ctx, client, ip)
		mu.Lock()
		bundle.IPsumCount = cnt
		bundle.IPsumLoaded = ok
		mu.Unlock()
		recStatus("IPsum", ok)
	})
	spawn(func() {
		hit, cidr, sbl, ok := feeds.CheckSpamhausDROP(ctx, client, addr)
		mu.Lock()
		bundle.DropHit = hit
		bundle.DropCIDR = cidr
		bundle.DropSBL = sbl
		bundle.DropLoaded = ok
		mu.Unlock()
		recStatus("Spamhaus DROP", ok)
	})
	spawn(func() {
		hit, mw, st, ok := feeds.CheckFeodo(ctx, client, ip)
		mu.Lock()
		bundle.FeodoHit = hit
		bundle.FeodoMalware = mw
		bundle.FeodoStatus = st
		bundle.FeodoLoaded = ok
		mu.Unlock()
		recStatus("Feodo", ok)
	})
	if addr.Is4() {
		spawn(func() {
			results := collectActivity(ctx, client, addr)
			mu.Lock()
			bundle.Activity = results
			mu.Unlock()
		})
	}
	spawn(func() {
		hit, ok := feeds.CheckCINSArmy(ctx, client, ip)
		mu.Lock()
		bundle.CINSHit = hit
		bundle.CINSLoaded = ok
		mu.Unlock()
		recStatus("CINS Army", ok)
	})
	spawn(func() {
		sum := checkAllDNSBL(ctx, client, addr)
		mu.Lock()
		bundle.DNSBL = sum
		mu.Unlock()
		recStatus("DNSBL", sum.Checked > 0)
	})
	spawn(func() {
		ptrs, ok, ips, e := fetchPTRAndFCrDNS(ctx, client, addr)
		mu.Lock()
		bundle.PTRs = ptrs
		bundle.FCrDNSOk = ok
		bundle.FCrDNSIP = ips
		mu.Unlock()
		recErr("ptr", e)
	})
	spawn(func() {
		v, e := fetchRapidDNS(ctx, client, ip)
		mu.Lock()
		bundle.RapidDNS = v
		mu.Unlock()
		recErr("rapiddns", e)
	})
	spawn(func() {
		v, e := fetchURLScan(ctx, client, ip)
		mu.Lock()
		bundle.URLScan = v
		mu.Unlock()
		recErr("urlscan.io", e)
	})
	spawn(func() {
		v, e := fetchShodanInternetDB(ctx, client, ip)
		mu.Lock()
		bundle.Shodan = v
		mu.Unlock()
		recErr("shodan-internetdb", e)
	})

	if !passiveOnly {
		spawn(func() {
			tp := probeTLSOnIP(ctx, ip, tlsPort, target.InputDomain, proxy, timeout)
			mu.Lock()
			bundle.TLSProbe = tp
			mu.Unlock()
			recStatus("tls", tp != nil && tp.Error == "")
		})
		spawn(func() {
			hp := probeHTTPOnIP(ctx, ip, tlsPort, target.InputDomain, proxy, timeout)
			mu.Lock()
			bundle.HTTPProbe = hp
			mu.Unlock()
			recStatus("http", hp != nil && hp.Error == "")
		})
	}

	wg.Wait()

	// Phase 2: ASN-dependent enrichments (RPKI ROA, PeeringDB, BGP Neighbours, Cymru ASN date, SSH banner if port 22 in Shodan)
	asn := 0
	bgpPrefix := ""
	if bundle.RIPENetInfo != nil {
		bgpPrefix = bundle.RIPENetInfo.Prefix
		if len(bundle.RIPENetInfo.ASNs) > 0 {
			asn = parseASNNumber(bundle.RIPENetInfo.ASNs[0])
		}
	}
	if bundle.CymruOrigin != nil {
		if asn == 0 && bundle.CymruOrigin.ASN > 0 {
			asn = bundle.CymruOrigin.ASN
		}
		if bgpPrefix == "" && bundle.CymruOrigin.BGPPrefix != "" {
			bgpPrefix = bundle.CymruOrigin.BGPPrefix
		}
	}
	if asn == 0 && bundle.IPWho != nil && bundle.IPWho.Connection.ASN > 0 {
		asn = bundle.IPWho.Connection.ASN
	}
	if asn == 0 && bundle.IPAPI != nil {
		asn = parseASNNumber(bundle.IPAPI.AS)
	}
	if asn == 0 && bundle.ProxyCheck != nil {
		asn = parseASNNumber(bundle.ProxyCheck.ASN)
	}
	if bgpPrefix == "" && bundle.ProxyCheck != nil {
		bgpPrefix = bundle.ProxyCheck.Range
	}

	hasSSHInShodan := false
	if bundle.Shodan != nil {
		for _, p := range bundle.Shodan.Ports {
			if p == 22 {
				hasSSHInShodan = true
				break
			}
		}
	}

	var wg2 sync.WaitGroup
	spawn2 := func(fn func()) {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			fn()
		}()
	}

	if asn > 0 {
		if bgpPrefix != "" {
			spawn2(func() {
				v, e := fetchRIPERPKI(ctx, client, asn, bgpPrefix)
				mu.Lock()
				bundle.RIPERPKI = v
				mu.Unlock()
				recErr("rpki", e)
			})
		}
		spawn2(func() {
			v, e := fetchPeeringDB(ctx, client, asn)
			mu.Lock()
			bundle.PeeringDB = v
			mu.Unlock()
			recErr("peeringdb", e)
		})
		spawn2(func() {
			v, e := fetchRIPENeighbours(ctx, client, asn)
			mu.Lock()
			bundle.RIPENeighbours = v
			mu.Unlock()
			recErr("ripestat-neighbours", e)
		})
		spawn2(func() {
			v, e := fetchCymruASN(ctx, client, asn)
			mu.Lock()
			bundle.CymruASN = v
			mu.Unlock()
			recErr("cymru-asn", e)
		})
	}
	if !passiveOnly && hasSSHInShodan {
		spawn2(func() {
			banner := probeSSHBanner(ctx, ip, proxy)
			mu.Lock()
			bundle.SSHBanner = banner
			mu.Unlock()
			recStatus("ssh", banner != "")
		})
	}

	wg2.Wait()
	bundle.FeedDates = feeds.dates(time.Now())
	return bundle
}
