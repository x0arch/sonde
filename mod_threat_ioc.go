package main

import (
	"context"
	"fmt"
	"io"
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
// THREAT INTEL & IOC INSPECTOR (mod_threat_ioc.go)
// Supports:
//   1) CVE-YYYY-NNNNN — CVSS, EPSS (FIRST.org exploit probability), CISA KEV,
//      ransomware status, CWE, CPE, advisories and references (cvedb.shodan.io + api.first.org).
//   2) Malware / File Hashes (MD5 / SHA-1 / SHA-256) — CIRCL Hashlookup (NIST NSRL whitelist),
//      Abuse.ch MalwareBazaar and ThreatFox IOC (malware family, C2 tags, dates, signatures).
//   3) ASN (AS13335, etc.) — autonomous system profile, IPv4/IPv6 prefixes, peers, RPKI, holder.
//   4) MAC / BSSID (AA:BB:CC:DD:EE:FF) — offline IEEE 802 bit analysis (OUI vendor, VM/Hypervisor,
//      locally administered / randomized MAC detector, SLAAC EUI-64).
// ---------------------------------------------------------------------------

type IOCReport struct {
	Kind         string            `json:"ioc_kind"` // CVE | HASH | ASN | MAC
	Target       string            `json:"target"`
	TimestampUTC string            `json:"timestamp_utc"`
	DurationMS   int64             `json:"duration_ms"`
	TunnelMode   string            `json:"tunnel_mode"`
	Verdict      string            `json:"verdict"` // CLEAN / KNOWN_GOOD | INFO | WARN | CRITICAL
	Headline     string            `json:"headline"`
	SummaryKV    []kvPair          `json:"-"`
	Fields       map[string]string `json:"fields"`
	Tags         []string          `json:"tags,omitempty"`
	References   []string          `json:"references,omitempty"`
	SubItems     [][]string        `json:"sub_items,omitempty"`
	SubCols      []colSpec         `json:"-"`
	Pivots       []string          `json:"pivots,omitempty"`
}

var (
	reCVEID   = regexp.MustCompile(`^(?i)CVE-\d{4}-\d{4,8}$`)
	reASNID   = regexp.MustCompile(`^(?i)AS(\d{1,10})$`)
	reMACAddr = regexp.MustCompile(`^(?i)([0-9a-f]{2}[:\-]){5}[0-9a-f]{2}$|^(?i)[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$`)
	reMD5     = regexp.MustCompile(`^(?i)^[0-9a-f]{32}$`)
	reSHA1    = regexp.MustCompile(`^(?i)^[0-9a-f]{40}$`)
	reSHA256  = regexp.MustCompile(`^(?i)^[0-9a-f]{64}$`)
)

// Built-in OUI directory for instant offline attribution of hardware, routers, and VMs/hypervisors
var builtinOUIVendors = map[string]string{
	"00:05:69": "VMware, Inc. (Virtual Machine)",
	"00:0C:29": "VMware, Inc. (ESXi / Workstation Guest)",
	"00:50:56": "VMware, Inc. (vSphere Virtual NIC)",
	"00:1C:14": "VMware, Inc.",
	"08:00:27": "Oracle VirtualBox (PCS Systemtechnik)",
	"52:54:00": "QEMU / KVM / libvirt Virtual NIC",
	"BC:24:11": "Proxmox Server Solutions GmbH (PVE VM/LXC)",
	"00:15:5D": "Microsoft Hyper-V / WSL2 Virtual Switch",
	"00:16:3E": "Xen Source / AWS Xen Virtual NIC",
	"02:42:AC": "Docker Container Bridge Network",
	"00:1C:42": "Parallels Desktop Virtual Machine",
	"B8:27:EB": "Raspberry Pi Foundation",
	"DC:A6:32": "Raspberry Pi Trading Ltd",
	"E4:5F:01": "Raspberry Pi Trading Ltd",
	"28:CD:C1": "Raspberry Pi Trading Ltd",
	"D8:3A:DD": "Raspberry Pi Trading Ltd",
	"48:8F:5A": "Routerboard.com (MikroTik)",
	"E4:8D:8C": "Routerboard.com (MikroTik)",
	"64:D1:54": "Routerboard.com (MikroTik)",
	"DC:2C:6E": "Routerboard.com (MikroTik)",
	"18:FD:74": "Routerboard.com (MikroTik)",
	"C4:AD:34": "Routerboard.com (MikroTik)",
	"24:A4:3C": "Ubiquiti Inc.",
	"F0:9F:C2": "Ubiquiti Inc.",
	"78:8A:20": "Ubiquiti Inc.",
	"80:2A:A8": "Ubiquiti Inc.",
	"00:1B:21": "Intel Corporate",
	"3C:FD:FE": "Intel Corporate (Server X710/XL710)",
	"A4:BF:01": "Intel Corporate",
	"8C:85:90": "Apple, Inc.",
	"F0:18:98": "Apple, Inc.",
	"A4:83:E7": "Apple, Inc.",
	"BC:D0:74": "Apple, Inc.",
	"3C:22:FB": "Apple, Inc.",
	"00:1A:11": "Google, Inc.",
	"3C:5A:B4": "Google, Inc.",
	"50:C7:BF": "TP-Link Technologies",
	"C0:25:E9": "TP-Link Technologies",
	"B0:BE:76": "TP-Link Technologies",
	"00:E0:4C": "Realtek Semiconductor Corp.",
	"04:D9:F5": "ASUSTek COMPUTER INC.",
	"2C:FD:A1": "ASUSTek COMPUTER INC.",
	"00:25:90": "Super Micro Computer, Inc. (Server BMC/NIC)",
	"AC:1F:6B": "Super Micro Computer, Inc.",
	"3C:EC:EF": "Super Micro Computer, Inc.",
	"00:00:5E": "IANA VRRP / HSRP Virtual Router Redundancy",
	"00:00:0C": "Cisco Systems, Inc.",
	"00:1E:BD": "Cisco Systems, Inc.",
}

func RunIOCIntel(ctx context.Context, rawTarget string, proxy *ProxyConfig, timeout time.Duration) (IOCReport, error) {
	t0 := time.Now()
	s := strings.TrimSpace(rawTarget)
	if s == "" {
		return IOCReport{}, fmt.Errorf("empty IOC indicator")
	}
	tunnelDesc := "Direct (--direct)"
	if proxy != nil {
		tunnelDesc = proxy.DisplayURL()
	}

	rep := IOCReport{
		Target:       s,
		TimestampUTC: time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
		TunnelMode:   tunnelDesc,
		Verdict:      "INFO",
		Fields:       map[string]string{},
	}
	put := func(k, v string) {
		if strings.TrimSpace(v) == "" {
			return
		}
		rep.SummaryKV = append(rep.SummaryKV, kvPair{Key: k, Val: v})
		rep.Fields[k] = v
	}

	// 1. MAC Address (100% Offline IEEE 802 + Built-in OUI)
	if reMACAddr.MatchString(s) {
		rep.Kind = "MAC"
		var hexOnly strings.Builder
		for _, r := range strings.ToUpper(s) {
			if (r >= '0' && r <= '9') || (r >= 'A' && r <= 'F') {
				hexOnly.WriteRune(r)
			}
		}
		h := hexOnly.String()
		norm := fmt.Sprintf("%s:%s:%s:%s:%s:%s", h[0:2], h[2:4], h[4:6], h[6:8], h[8:10], h[10:12])
		oui := norm[:8]
		rep.Target = norm

		b0, _ := strconv.ParseUint(h[0:2], 16, 8)
		isMulticast := (b0 & 0x01) != 0
		isLocallyAdmin := (b0 & 0x02) != 0

		vendor := builtinOUIVendors[oui]
		if vendor == "" && isLocallyAdmin {
			vendor = "Locally Administered / Randomized MAC (iOS / Android / Linux Wi-Fi privacy or container)"
		} else if vendor == "" {
			vendor = "Not listed in local VM/Server OUI database (prefix " + oui + ")"
		}

		rep.Headline = vendor
		put("Normalized MAC", norm)
		put("OUI Prefix (24-bit)", oui)
		put("Vendor / Profile", vendor)
		if isLocallyAdmin {
			put("U/L Bit (Universal/Local)", "LOCAL (LAA=1 — generated by OS for anti-tracking or virtual bridge)")
			rep.Verdict = "WARN"
		} else {
			put("U/L Bit (Universal/Local)", "UNIVERSAL (UAA=0 — factory hardware IEEE OUI)")
		}
		if isMulticast {
			put("Transmission Mode (I/G)", "Multicast / Broadcast")
		} else {
			put("Transmission Mode (I/G)", "Unicast (individual host)")
		}
		lowV := strings.ToLower(vendor)
		if strings.Contains(lowV, "vmware") || strings.Contains(lowV, "virtualbox") || strings.Contains(lowV, "qemu") || strings.Contains(lowV, "proxmox") || strings.Contains(lowV, "hyper-v") || strings.Contains(lowV, "docker") || strings.Contains(lowV, "xen") {
			rep.Tags = append(rep.Tags, "VIRTUAL_MACHINE / HYPERVISOR")
			rep.Verdict = "INFO"
		}
		// Compute EUI-64 SLAAC link-local IPv6 address
		eui0 := b0 ^ 0x02
		slaac := fmt.Sprintf("fe80::%02x%s:%sff:fe%s:%s%s",
			eui0, strings.ToLower(h[2:4]), strings.ToLower(h[4:6]),
			strings.ToLower(h[6:8]), strings.ToLower(h[8:10]), strings.ToLower(h[10:12]),
		)
		put("Derived IPv6 SLAAC EUI-64", slaac)
		rep.DurationMS = time.Since(t0).Milliseconds()
		return rep, nil
	}

	client := NewHTTPClient(proxy, maxDuration(timeout, 8*time.Second), false, true)
	defer client.CloseIdleConnections()

	// 2. CVE Vulnerability Intelligence
	if reCVEID.MatchString(s) {
		cve := strings.ToUpper(s)
		rep.Kind = "CVE"
		rep.Target = cve

		var wg sync.WaitGroup
		var cveDB struct {
			CVEID         string   `json:"cve_id"`
			Summary       string   `json:"summary"`
			CVSS          float64  `json:"cvss"`
			CVSSv3        float64  `json:"cvss_v3"`
			EPSS          float64  `json:"epss"`
			RankingEPSS   float64  `json:"ranking_epss"`
			KEV           bool     `json:"kev"`
			Ransomware    string   `json:"ransomware_campaign"`
			ProposeAction string   `json:"propose_action"`
			PublishedTime string   `json:"published_time"`
			CPEs          []string `json:"cpes"`
			References    []string `json:"references"`
		}
		var firstEPSS struct {
			Data []struct {
				EPSS       string `json:"epss"`
				Percentile string `json:"percentile"`
			} `json:"data"`
		}
		var errMain error

		wg.Add(2)
		go func() {
			defer wg.Done()
			_, errMain = FetchJSON(ctx, client, "https://cvedb.shodan.io/cve/"+url.PathEscape(cve), nil, &cveDB, 200)
		}()
		go func() {
			defer wg.Done()
			_, _ = FetchJSON(ctx, client, "https://api.first.org/data/v1/epss?cve="+url.QueryEscape(cve), nil, &firstEPSS, 200)
		}()
		wg.Wait()

		if errMain != nil && len(firstEPSS.Data) == 0 {
			return rep, fmt.Errorf("CVE '%s' not found or cvedb.shodan.io unavailable: %v", cve, errMain)
		}

		score := cveDB.CVSSv3
		if score == 0 {
			score = cveDB.CVSS
		}
		epssPct := cveDB.EPSS * 100
		epssRank := cveDB.RankingEPSS * 100
		if len(firstEPSS.Data) > 0 {
			if v, perr := strconv.ParseFloat(firstEPSS.Data[0].EPSS, 64); perr == nil {
				epssPct = v * 100
			}
			if r, perr := strconv.ParseFloat(firstEPSS.Data[0].Percentile, 64); perr == nil {
				epssRank = r * 100
			}
		}

		switch {
		case cveDB.KEV || score >= 9.0 || epssPct >= 25.0:
			rep.Verdict = "CRITICAL"
		case score >= 7.0 || epssPct >= 5.0:
			rep.Verdict = "WARN"
		default:
			rep.Verdict = "INFO"
		}

		rep.Headline = fmt.Sprintf("CVSS: %.1f  |  EPSS (30d exploit prob): %.2f%% (top %.1f%%)  |  CISA KEV: %v",
			score, epssPct, 100.0-epssRank, cveDB.KEV)
		put("Identifier", cve)
		put("Published Date", cveDB.PublishedTime)
		put("Base CVSS Score", fmt.Sprintf("%.1f / 10.0", score))
		put("Exploit Probability (EPSS)", fmt.Sprintf("%.2f%% (percentile: %.2f%%)", epssPct, epssRank))
		put("CISA KEV Catalog (ITW)", fmt.Sprintf("%v", cveDB.KEV))
		if cveDB.Ransomware != "" {
			put("Ransomware Association", cveDB.Ransomware)
			rep.Tags = append(rep.Tags, "RANSOMWARE")
		}
		if cveDB.KEV {
			rep.Tags = append(rep.Tags, "ACTIVE_EXPLOITATION_KEV")
		}
		put("Description", cveDB.Summary)
		put("CISA Action", cveDB.ProposeAction)
		if len(cveDB.CPEs) > 0 {
			put("Affected CPEs", strings.Join(cveDB.CPEs[:minInt(8, len(cveDB.CPEs))], "\n"))
		}
		for i := 0; i < minInt(8, len(cveDB.References)); i++ {
			rep.References = append(rep.References, cveDB.References[i])
		}
		rep.DurationMS = time.Since(t0).Milliseconds()
		return rep, nil
	}

	// 3. ASN Intelligence (AS13335, etc.)
	if m := reASNID.FindStringSubmatch(s); len(m) == 2 {
		asnNum := m[1]
		asnStr := "AS" + asnNum
		rep.Kind = "ASN"
		rep.Target = asnStr

		var holderResp struct {
			Data struct {
				Holder string `json:"holder"`
			} `json:"data"`
		}
		var prefResp struct {
			Data struct {
				Prefixes []struct {
					Prefix string `json:"prefix"`
				} `json:"prefixes"`
			} `json:"data"`
		}
		var neighResp struct {
			Data struct {
				Neighbours []struct {
					ASN   int    `json:"asn"`
					Type  string `json:"type"` // left (upstream), right (downstream)
					Power int    `json:"power"`
				} `json:"neighbours"`
			} `json:"data"`
		}

		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			_, _ = FetchJSON(ctx, client, "https://stat.ripe.net/data/as-overview/data.json?resource="+asnStr, nil, &holderResp, 200)
		}()
		go func() {
			defer wg.Done()
			_, _ = FetchJSON(ctx, client, "https://stat.ripe.net/data/announced-prefixes/data.json?resource="+asnStr, nil, &prefResp, 200)
		}()
		go func() {
			defer wg.Done()
			_, _ = FetchJSON(ctx, client, "https://stat.ripe.net/data/asn-neighbours/data.json?resource="+asnStr, nil, &neighResp, 200)
		}()
		wg.Wait()

		var v4Prefs, v6Prefs []string
		for _, p := range prefResp.Data.Prefixes {
			if strings.Contains(p.Prefix, ":") {
				v6Prefs = append(v6Prefs, p.Prefix)
			} else {
				v4Prefs = append(v4Prefs, p.Prefix)
			}
		}
		sort.Strings(v4Prefs)
		sort.Strings(v6Prefs)

		var upstreams, peers []string
		sort.Slice(neighResp.Data.Neighbours, func(i, j int) bool {
			return neighResp.Data.Neighbours[i].Power > neighResp.Data.Neighbours[j].Power
		})
		for _, nb := range neighResp.Data.Neighbours {
			lbl := fmt.Sprintf("AS%d", nb.ASN)
			if nb.Type == "left" && len(upstreams) < 10 {
				upstreams = append(upstreams, lbl)
			} else if len(peers) < 10 {
				peers = append(peers, lbl)
			}
		}

		rep.Headline = firstNonEmpty(holderResp.Data.Holder, "Autonomous System "+asnStr)
		put("ASN", asnStr)
		put("Holder (RIPEstat)", holderResp.Data.Holder)
		put("Announced Prefixes", fmt.Sprintf("IPv4: %d  |  IPv6: %d  (total: %d)", len(v4Prefs), len(v6Prefs), len(v4Prefs)+len(v6Prefs)))
		if len(upstreams) > 0 {
			put("Primary Upstreams", strings.Join(upstreams, ", "))
		}
		if len(peers) > 0 {
			put("Peers & Downstreams", strings.Join(peers, ", "))
		}
		if len(v4Prefs) > 0 {
			put("Sample IPv4 Prefixes", strings.Join(v4Prefs[:minInt(12, len(v4Prefs))], ", "))
			firstIP := strings.Split(v4Prefs[0], "/")[0]
			rep.Pivots = append(rep.Pivots, "ip:"+firstIP)
		}
		if len(v6Prefs) > 0 {
			put("Sample IPv6 Prefixes", strings.Join(v6Prefs[:minInt(8, len(v6Prefs))], ", "))
		}
		rep.DurationMS = time.Since(t0).Milliseconds()
		return rep, nil
	}

	// 4. File / Malware Hash (MD5 / SHA-1 / SHA-256)
	hashAlgo := ""
	switch {
	case reMD5.MatchString(s):
		hashAlgo = "md5"
	case reSHA1.MatchString(s):
		hashAlgo = "sha1"
	case reSHA256.MatchString(s):
		hashAlgo = "sha256"
	}
	if hashAlgo != "" {
		lowH := strings.ToLower(s)
		rep.Kind = "HASH"
		rep.Target = lowH
		put("Hash Algorithm", strings.ToUpper(hashAlgo))
		put("Digest", lowH)

		var wg sync.WaitGroup

		// A) CIRCL Hashlookup (NIST NSRL / Known Good System Files)
		var circl map[string]any
		var circlStatus int
		wg.Add(1)
		go func() {
			defer wg.Done()
			circlStatus, _ = FetchJSON(ctx, client, fmt.Sprintf("https://hashlookup.circl.lu/lookup/%s/%s", hashAlgo, lowH), nil, &circl, 200, 404)
		}()

		// B) Abuse.ch MalwareBazaar
		var mbResp struct {
			QueryStatus string `json:"query_status"`
			Data        []struct {
				SHA256       string   `json:"sha256_hash"`
				FileName     string   `json:"file_name"`
				FileType     string   `json:"file_type"`
				FileSize     int64    `json:"file_size"`
				Signature    string   `json:"signature"`
				FirstSeen    string   `json:"first_seen"`
				LastSeen     string   `json:"last_seen"`
				Tags         []string `json:"tags"`
				Intelligence struct {
					ClamAV []string `json:"clamav"`
				} `json:"intelligence"`
			} `json:"data"`
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			form := "query=get_info&hash=" + url.QueryEscape(lowH)
			stB, bodyB, _, errB := PostBytes(ctx, client, "https://mb-api.abuse.ch/api/v1/", "application/x-www-form-urlencoded", []byte(form), nil, 512*1024)
			if errB == nil && stB == 200 {
				_ = unmarshalJSONSafe(bodyB, &mbResp)
			}
		}()

		// C) Abuse.ch ThreatFox IOC search_hash
		var tfResp struct {
			QueryStatus string `json:"query_status"`
			Data        []struct {
				IOC          string `json:"ioc"`
				ThreatType   string `json:"threat_type"`
				MalwarePrint string `json:"malware_printable"`
				Confidence   int    `json:"confidence_level"`
				FirstSeen    string `json:"first_seen"`
			} `json:"data"`
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = PostJSON(ctx, client, "https://threatfox-api.abuse.ch/api/v1/", map[string]string{
				"query": "search_hash",
				"hash":  lowH,
			}, nil, &tfResp, 200)
		}()

		wg.Wait()

		if len(mbResp.Data) > 0 {
			d := mbResp.Data[0]
			rep.Verdict = "CRITICAL"
			rep.Headline = fmt.Sprintf("MALWARE CONFIRMED: %s (%s)", firstNonEmpty(d.Signature, "Malicious Payload"), d.FileType)
			put("Malware Family (Bazaar)", firstNonEmpty(d.Signature, "Detected Malware"))
			put("Sample Name / Format", fmt.Sprintf("%s (%s, %d bytes)", d.FileName, d.FileType, d.FileSize))
			put("First Seen (UTC)", d.FirstSeen)
			put("Sample SHA-256", d.SHA256)
			if len(d.Intelligence.ClamAV) > 0 {
				put("ClamAV Signatures", strings.Join(d.Intelligence.ClamAV, ", "))
			}
			rep.Tags = appendUniqueStr(rep.Tags, d.Tags...)
		}

		if len(tfResp.Data) > 0 {
			rep.Verdict = "CRITICAL"
			var iocs []string
			for _, it := range tfResp.Data {
				iocs = appendUniqueStr(iocs, fmt.Sprintf("%s [%s, conf:%d%%]", it.IOC, it.MalwarePrint, it.Confidence))
			}
			put("Related C2 / IOC (ThreatFox)", strings.Join(iocs, "\n"))
		}

		if circlStatus == 200 && len(circl) > 0 {
			fn := fmt.Sprint(circl["FileName"])
			prod := ""
			if pmap, ok := circl["ProductCode"].(map[string]any); ok {
				prod = fmt.Sprint(pmap["ProductName"])
			}
			if rep.Verdict != "CRITICAL" {
				rep.Verdict = "CLEAN"
				rep.Headline = "KNOWN GOOD (CIRCL / NIST NSRL Whitelist): " + fn
			}
			put("CIRCL Hashlookup (NSRL)", strings.TrimSpace(fn+" "+prod))
			if tr, ok := circl["hashlookup:trust"].(float64); ok {
				put("CIRCL Trust Index", fmt.Sprintf("%.0f / 100", tr))
			}
		}

		if rep.Headline == "" {
			rep.Headline = "Hash not found in public malware feeds (MalwareBazaar/ThreatFox) or NSRL whitelist"
			put("Lookup Status", rep.Headline)
		}
		rep.DurationMS = time.Since(t0).Milliseconds()
		return rep, nil
	}

	return rep, fmt.Errorf("unrecognized IOC format '%s' (expected CVE-YYYY-NNNN, MD5/SHA1/SHA256, AS12345, or MAC AA:BB:CC:DD:EE:FF)", s)
}

func unmarshalJSONSafe(b []byte, out any) error {
	return jsonUnmarshal(b, out)
}

func RenderIOCReport(w io.Writer, rep IOCReport, noColor bool) {
	st := Styler{NoColor: noColor}
	width := detectTermWidth()

	badge := "INFO"
	switch rep.Verdict {
	case "CRITICAL":
		badge = "HIGH"
	case "WARN":
		badge = "WARN"
	case "CLEAN":
		badge = "CLEAN"
	}

	var head []string
	head = append(head, fmt.Sprintf("%s  IOC Type: %s   Target: %s   Elapsed: %.1f s",
		st.Badge(badge),
		st.BoldWhite(rep.Kind),
		st.BoldWhite(rep.Target),
		float64(rep.DurationMS)/1000.0,
	))
	if rep.Headline != "" {
		head = append(head, "Verdict: "+st.BoldWhite(rep.Headline))
	}
	if len(rep.Tags) > 0 {
		head = append(head, "Tags: "+st.Text(strings.Join(rep.Tags, " · ")))
	}
	head = append(head, "OPSEC: "+st.Muted(rep.TunnelMode))

	fmt.Fprintln(w)
	printPanel(w, st, st.BoldWhite("INDICATOR OF COMPROMISE / THREAT INTEL ("+rep.Kind+")"), head, width, st.Dim)

	secIdx := 0
	nextSec := func() string {
		secIdx++
		return fmt.Sprintf("%02d", secIdx)
	}

	printSectionHeader(w, st, nextSec(), "Attributes & Verification Results", width)
	printKV(w, st, rep.SummaryKV, 28, width)

	if len(rep.References) > 0 {
		printSectionHeader(w, st, nextSec(), "Advisories, Exploits & References", width)
		for _, r := range rep.References {
			fmt.Fprintf(w, "  %s  %s\n", st.Muted("•"), st.Text(r))
		}
	}
	if len(rep.Pivots) > 0 {
		printSectionHeader(w, st, nextSec(), "Recommended Pivots", width)
		for _, pv := range rep.Pivots {
			fmt.Fprintf(w, "  %s  %s\n", st.BoldWhite("→"), st.Text(pv))
		}
	}
	fmt.Fprintln(w)
}

var _ = http.MethodGet
