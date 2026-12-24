package main

import (
	"context"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func formatPKIXName(n pkix.Name) string {
	var parts []string
	if n.CommonName != "" {
		parts = append(parts, "CN="+n.CommonName)
	}
	if len(n.Organization) > 0 && n.Organization[0] != "" {
		parts = append(parts, "O="+n.Organization[0])
	}
	if len(n.Country) > 0 && n.Country[0] != "" {
		parts = append(parts, "C="+n.Country[0])
	}
	if len(parts) > 0 {
		return strings.Join(parts, ", ")
	}
	return n.String()
}

func describePublicKey(cert *x509.Certificate) (string, int) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", pub.N.BitLen()
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ECDSA (%s)", pub.Curve.Params().Name), pub.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	case *dsa.PublicKey:
		return "DSA", pub.P.BitLen()
	default:
		return cert.PublicKeyAlgorithm.String(), 0
	}
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func cipherBitsFromName(name string) int {
	up := strings.ToUpper(name)
	for _, sfx := range []string{"_SHA256", "_SHA384", "_SHA512", "_SHA"} {
		up = strings.TrimSuffix(up, sfx)
	}
	switch {
	case strings.Contains(up, "256") || strings.Contains(up, "CHACHA20"):
		return 256
	case strings.Contains(up, "128"):
		return 128
	case strings.Contains(up, "3DES"):
		return 112
	default:
		return 0
	}
}

func AuditTLS(ctx context.Context, hostname string, port int, proxy *ProxyConfig, timeout time.Duration) TlsReport {
	rep := TlsReport{
		SANAll: []string{},
	}
	tlsPort := port
	if tlsPort == 80 {
		tlsPort = 443
	}

	connectOnce := func(verify bool) (tls.ConnectionState, error) {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		rawConn, err := DialTunnelContext(cctx, hostname, tlsPort, proxy)
		if err != nil {
			return tls.ConnectionState{}, err
		}
		defer rawConn.Close()
		_ = rawConn.SetDeadline(time.Now().Add(timeout))

		cfg := &tls.Config{
			ServerName:         strings.Trim(hostname, "[]"),
			NextProtos:         []string{"h2", "http/1.1"},
			InsecureSkipVerify: !verify,
			MinVersion:         tls.VersionTLS10,
		}
		tconn := tls.Client(rawConn, cfg)
		if err := tconn.HandshakeContext(cctx); err != nil {
			return tls.ConnectionState{}, err
		}
		st := tconn.ConnectionState()
		_ = tconn.Close()
		return st, nil
	}

	st, err := connectOnce(true)
	if err == nil {
		rep.Available = true
		rep.Trusted = true
	} else {
		rep.TrustError = err.Error()
		st2, err2 := connectOnce(false)
		if err2 != nil {
			return rep
		}
		st = st2
		rep.Available = true
		rep.Trusted = false
	}

	rep.Protocol = tlsVersionName(st.Version)
	rep.ALPN = st.NegotiatedProtocol
	rep.CipherName = tls.CipherSuiteName(st.CipherSuite)
	rep.CipherBits = cipherBitsFromName(rep.CipherName)
	upCipher := strings.ToUpper(rep.CipherName)
	rep.ForwardSecrecy = (st.Version == tls.VersionTLS13) ||
		strings.Contains(upCipher, "ECDHE") ||
		(strings.Contains(upCipher, "DHE") && !strings.Contains(upCipher, "ANON"))

	if len(st.PeerCertificates) > 0 {
		cert := st.PeerCertificates[0]
		rep.Subject = formatPKIXName(cert.Subject)
		rep.Issuer = formatPKIXName(cert.Issuer)
		if cert.SerialNumber != nil {
			rep.SerialHex = strings.ToUpper(cert.SerialNumber.Text(16))
		}
		rep.PubKeyType, rep.PubKeyBits = describePublicKey(cert)
		rep.SigAlgorithm = cert.SignatureAlgorithm.String()

		nb := cert.NotBefore.UTC()
		na := cert.NotAfter.UTC()
		rep.NotBefore = nb.Format("2006-01-02 15:04 UTC")
		rep.NotAfter = na.Format("2006-01-02 15:04 UTC")
		days := int(na.Sub(time.Now().UTC()).Hours() / 24)
		rep.DaysRemaining = &days

		var sans []string
		seenSAN := map[string]bool{}
		for _, d := range cert.DNSNames {
			if !seenSAN[d] {
				seenSAN[d] = true
				sans = append(sans, d)
			}
		}
		for _, ip := range cert.IPAddresses {
			s := ip.String()
			if !seenSAN[s] {
				seenSAN[s] = true
				sans = append(sans, s)
			}
		}
		rep.SANCount = len(sans)
		if len(sans) > 100 {
			sans = sans[:100]
		}
		if sans != nil {
			rep.SANAll = sans
		}

		for _, ext := range cert.Extensions {
			if ext.Id.String() == "1.3.6.1.4.1.11129.2.4.2" {
				rep.HasSCT = true
				break
			}
		}
	}
	return rep
}

// ---------------------------------------------------------------------------
// Passive OSINT subdomain collection (Certificate Transparency: crt.sh + CertSpotter)
// ---------------------------------------------------------------------------

type ctEntryInfo struct {
	Active bool
	Expiry string
}

var reISODate = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

func FetchCTSubdomains(ctx context.Context, baseDomain string, proxy *ProxyConfig, timeout time.Duration) (string, map[string]ctEntryInfo, map[string]bool) {
	ctMap := make(map[string]ctEntryInfo)
	wildcards := make(map[string]bool)

	if isIPLiteral(baseDomain) || !strings.Contains(baseDomain, ".") {
		return "", ctMap, wildcards
	}

	nowISO := time.Now().UTC().Format("2006-01-02")

	ingestName := func(rawName, expiryDate string) {
		name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawName)), ".")
		if name == "" || strings.Contains(name, "@") || strings.Contains(name, " ") {
			return
		}
		if strings.HasPrefix(name, "*.") {
			cleanW := name[2:]
			if cleanW == baseDomain || strings.HasSuffix(cleanW, "."+baseDomain) {
				wildcards["*."+cleanW] = true
			}
			name = cleanW
		}
		if name != baseDomain && !strings.HasSuffix(name, "."+baseDomain) {
			return
		}
		isAct := expiryDate != "" && expiryDate >= nowISO
		prev, exists := ctMap[name]
		if !exists {
			ctMap[name] = ctEntryInfo{Active: isAct, Expiry: expiryDate}
		} else {
			bestExp := prev.Expiry
			if expiryDate > bestExp {
				bestExp = expiryDate
			}
			ctMap[name] = ctEntryInfo{Active: prev.Active || isAct, Expiry: bestExp}
		}
	}

	t1 := timeout
	if t1 < 8*time.Second {
		t1 = 8 * time.Second
	}
	if t1 > 14*time.Second {
		t1 = 14 * time.Second
	}
	client1 := NewHTTPClient(proxy, t1, false, true)
	defer client1.CloseIdleConnections()

	u1 := "https://crt.sh/?q=" + url.QueryEscape(baseDomain) + "&output=json"
	if req, err := http.NewRequestWithContext(ctx, http.MethodGet, u1, nil); err == nil {
		req.Header.Set("User-Agent", anonUserAgent)
		req.Header.Set("Accept", "application/json")
		if resp, err := client1.Do(req); err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 6*1024*1024))
			_ = resp.Body.Close()
			trimmed := strings.TrimSpace(string(body))
			if resp.StatusCode == 200 && strings.HasPrefix(trimmed, "[") {
				var rows []struct {
					NotAfter   string `json:"not_after"`
					NameValue  string `json:"name_value"`
					CommonName string `json:"common_name"`
				}
				if json.Unmarshal(body, &rows) == nil {
					limit := len(rows)
					if limit > 4000 {
						limit = 4000
					}
					for _, row := range rows[:limit] {
						exp := ""
						if len(row.NotAfter) >= 10 && reISODate.MatchString(row.NotAfter[:10]) {
							exp = row.NotAfter[:10]
						}
						for _, line := range strings.Split(row.NameValue, "\n") {
							ingestName(line, exp)
						}
						if row.CommonName != "" {
							ingestName(row.CommonName, exp)
						}
					}
					if len(ctMap) > 0 || len(wildcards) > 0 {
						return "crt.sh (Certificate Transparency)", ctMap, wildcards
					}
				}
			}
		}
	}

	t2 := timeout
	if t2 > 8*time.Second {
		t2 = 8 * time.Second
	}
	client2 := NewHTTPClient(proxy, t2, false, true)
	defer client2.CloseIdleConnections()

	u2 := "https://api.certspotter.com/v1/issuances?domain=" + url.QueryEscape(baseDomain) + "&include_subdomains=true&expand=dns_names"
	if req, err := http.NewRequestWithContext(ctx, http.MethodGet, u2, nil); err == nil {
		req.Header.Set("User-Agent", anonUserAgent)
		req.Header.Set("Accept", "application/json")
		if resp, err := client2.Do(req); err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
			_ = resp.Body.Close()
			trimmed := strings.TrimSpace(string(body))
			if resp.StatusCode == 200 && strings.HasPrefix(trimmed, "[") {
				var rows []struct {
					NotAfter string   `json:"not_after"`
					DNSNames []string `json:"dns_names"`
				}
				if json.Unmarshal(body, &rows) == nil {
					limit := len(rows)
					if limit > 1000 {
						limit = 1000
					}
					for _, row := range rows[:limit] {
						exp := ""
						if len(row.NotAfter) >= 10 && reISODate.MatchString(row.NotAfter[:10]) {
							exp = row.NotAfter[:10]
						}
						for _, d := range row.DNSNames {
							ingestName(d, exp)
						}
					}
					if len(ctMap) > 0 || len(wildcards) > 0 {
						return "CertSpotter (Certificate Transparency)", ctMap, wildcards
					}
				}
			}
		}
	}

	return "", ctMap, wildcards
}

func AggregateSubdomains(
	baseDomain, targetHost, ctProvider string,
	ctMap map[string]ctEntryInfo,
	wildcards map[string]bool,
	tlsSANs []string,
	dnsRep DnsReport,
	htmlSubdomains []string,
) SubdomainReport {
	rep := SubdomainReport{
		BaseDomain:    baseDomain,
		CTProvider:    ctProvider,
		WildcardCerts: []string{},
		Entries:       []SubdomainEntry{},
	}
	if isIPLiteral(baseDomain) {
		return rep
	}

	wSet := make(map[string]bool)
	for w := range wildcards {
		wSet[w] = true
	}

	type acc struct {
		sources  []string
		ctActive *bool
		ctExp    string
	}
	merged := make(map[string]*acc)

	addSub := func(name, src string, ctAct *bool, ctExp string) {
		n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
		if strings.HasPrefix(n, "*.") {
			w := n[2:]
			if w == baseDomain || strings.HasSuffix(w, "."+baseDomain) {
				wSet["*."+w] = true
			}
			n = w
		}
		if n == "" || (n != baseDomain && !strings.HasSuffix(n, "."+baseDomain)) {
			return
		}
		if n == baseDomain && n == targetHost {
			return
		}
		rec, ok := merged[n]
		if !ok {
			rec = &acc{}
			merged[n] = rec
		}
		hasSrc := false
		for _, s := range rec.sources {
			if s == src {
				hasSrc = true
				break
			}
		}
		if !hasSrc {
			rec.sources = append(rec.sources, src)
		}
		if ctAct != nil {
			val := *ctAct
			if rec.ctActive != nil && *rec.ctActive {
				val = true
			}
			rec.ctActive = &val
		}
		if ctExp > rec.ctExp {
			rec.ctExp = ctExp
		}
	}

	for sub, info := range ctMap {
		act := info.Active
		addSub(sub, "CT", &act, info.Expiry)
	}
	trueVal := true
	for _, san := range tlsSANs {
		addSub(san, "TLS-SAN", &trueVal, "")
	}
	for _, sub := range htmlSubdomains {
		addSub(sub, "HTML/CSP", nil, "")
	}
	for _, rtype := range []string{"CNAME", "MX", "NS"} {
		for _, val := range dnsRep.Records[rtype] {
			fields := strings.Fields(val)
			if len(fields) > 0 {
				tok := strings.TrimSuffix(strings.ToLower(fields[len(fields)-1]), ".")
				addSub(tok, "DNS-"+rtype, nil, "")
			}
		}
	}

	for w := range wSet {
		rep.WildcardCerts = append(rep.WildcardCerts, w)
	}
	sort.Strings(rep.WildcardCerts)

	entries := make([]SubdomainEntry, 0, len(merged))
	for sub, info := range merged {
		entries = append(entries, SubdomainEntry{
			Subdomain:    sub,
			Sources:      info.sources,
			CTActive:     info.ctActive,
			CTValidUntil: info.ctExp,
			ProbeState:   "SKIPPED",
		})
	}

	hasPrioritySource := func(srcs []string) bool {
		for _, s := range srcs {
			if s == "HTML/CSP" || s == "TLS-SAN" {
				return true
			}
		}
		return false
	}

	sort.Slice(entries, func(i, j int) bool {
		rank := func(e SubdomainEntry) int {
			if hasPrioritySource(e.Sources) {
				return 0
			}
			if e.CTActive != nil && *e.CTActive {
				return 1
			}
			return 2
		}
		ri, rj := rank(entries[i]), rank(entries[j])
		if ri != rj {
			return ri < rj
		}
		if len(entries[i].Sources) != len(entries[j].Sources) {
			return len(entries[i].Sources) > len(entries[j].Sources)
		}
		return entries[i].Subdomain < entries[j].Subdomain
	})

	rep.Entries = entries
	rep.TotalFound = len(entries)
	for _, e := range entries {
		if e.CTActive != nil && *e.CTActive {
			rep.ActiveCTCount++
		}
	}
	return rep
}

// ---------------------------------------------------------------------------
// Probe live subdomain reachability through the tunnel and sort active ones to the top
// ---------------------------------------------------------------------------

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isInternalIP(ipStr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false
	}
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() || cgnatPrefix.Contains(addr)
}

func extractShortTitle(rawHTML []byte) string {
	m := reTitleTag.FindSubmatch(rawHTML)
	if len(m) < 2 {
		return ""
	}
	ws := regexp.MustCompile(`\s+`)
	clean := strings.TrimSpace(ws.ReplaceAllString(html.UnescapeString(string(m[1])), " "))
	return truncateEllipsis(clean, 38)
}

func probeStateRank(state string) int {
	switch state {
	case "LIVE":
		return 0 // Reachable (HTTP 2xx) — top priority
	case "RESTRICTED":
		return 1 // Live server, but requires auth / blocked by ACL (401/403/405/429)
	case "REDIRECT":
		return 2 // Live server, redirects externally (3xx)
	case "HTTP_ERROR":
		return 3 // Web server returned an error (404 / 5xx)
	case "TLS_ERROR":
		return 4 // Port open, but TLS rejected the connection
	case "PRIVATE_IP":
		return 5 // Internal/private IP in DNS (10.x / 172.16.x / 192.168.x / 100.64.x)
	case "DOWN":
		return 6 // DNS exists, but port 443/80 is not responding
	case "SKIPPED":
		return 7
	case "NO_DNS":
		return 8 // Stale subdomain from old CT logs (NXDOMAIN)
	default:
		return 9
	}
}

func ProbeSubdomains(
	ctx context.Context,
	rep *SubdomainReport,
	proxy *ProxyConfig,
	timeout time.Duration,
	maxToProbe int,
	onProgress func(done, total int),
) {
	if len(rep.Entries) == 0 {
		return
	}
	limit := len(rep.Entries)
	if maxToProbe > 0 && limit > maxToProbe {
		limit = maxToProbe
	}

	probeTimeout := timeout
	if probeTimeout > 4500*time.Millisecond {
		probeTimeout = 4500 * time.Millisecond
	}
	if probeTimeout < 2500*time.Millisecond {
		probeTimeout = 2500 * time.Millisecond
	}

	dohClient := NewHTTPClient(proxy, 4*time.Second, false, true)
	defer dohClient.CloseIdleConnections()

	httpsVerified := NewHTTPClient(proxy, probeTimeout, false, false)
	defer httpsVerified.CloseIdleConnections()

	httpsInsecure := NewHTTPClient(proxy, probeTimeout, true, false)
	defer httpsInsecure.CloseIdleConnections()

	httpPlain := NewHTTPClient(proxy, 2500*time.Millisecond, true, false)
	defer httpPlain.CloseIdleConnections()

	tryFetch := func(client *http.Client, startURL, sameHost string) (code int, finalU, loc, title string, dtMS float64, err error) {
		curURL := startURL
		t0 := time.Now()
		for hop := 0; hop < 3; hop++ {
			req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, curURL, nil)
			if rErr != nil {
				return 0, curURL, "", "", 0, rErr
			}
			applyDefaultHeaders(req)
			resp, dErr := client.Do(req)
			if dErr != nil {
				return 0, curURL, "", "", 0, dErr
			}
			locHdr := strings.TrimSpace(resp.Header.Get("Location"))
			isRedir := resp.StatusCode == 301 || resp.StatusCode == 302 || resp.StatusCode == 303 || resp.StatusCode == 307 || resp.StatusCode == 308
			if isRedir && locHdr != "" && hop < 2 {
				baseU, e1 := url.Parse(curURL)
				relU, e2 := url.Parse(locHdr)
				if e1 == nil && e2 == nil {
					nextU := baseU.ResolveReference(relU)
					if strings.EqualFold(nextU.Hostname(), sameHost) {
						_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
						_ = resp.Body.Close()
						curURL = nextU.String()
						continue
					}
				}
			}
			chunk, _ := io.ReadAll(io.LimitReader(resp.Body, 24576))
			_ = resp.Body.Close()
			return resp.StatusCode, curURL, locHdr, extractShortTitle(chunk), roundMS(time.Since(t0)), nil
		}
		return 0, curURL, "", "", roundMS(time.Since(t0)), nil
	}

	var doneCount int32
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)

	for i := 0; i < limit; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() {
				<-sem
				d := int(atomic.AddInt32(&doneCount, 1))
				if onProgress != nil {
					onProgress(d, limit)
				}
			}()

			entry := &rep.Entries[idx]
			entry.Probed = true
			sub := entry.Subdomain

			// 1. Fast DNS check via DoH inside the tunnel (filters NXDOMAIN and internal IPs in ~80ms)
			ips, _ := dohResolve(ctx, dohClient, sub, "A")
			if len(ips) == 0 {
				ips6, _ := dohResolve(ctx, dohClient, sub, "AAAA")
				ips = append(ips, ips6...)
			}
			if len(ips) == 0 {
				cnames, _ := dohResolve(ctx, dohClient, sub, "CNAME")
				if len(cnames) == 0 {
					entry.ProbeState = "NO_DNS"
					entry.ProbeDetail = "No DNS record (NXDOMAIN)"
					return
				}
			} else {
				allInternal := true
				firstIP := ""
				for _, cand := range ips {
					if netAddr, err := netip.ParseAddr(cand); err == nil {
						if firstIP == "" {
							firstIP = netAddr.String()
						}
						if !isInternalIP(cand) {
							allInternal = false
							break
						}
					}
				}
				if firstIP != "" && allInternal {
					entry.ProbeState = "PRIVATE_IP"
					entry.ProbeDetail = fmt.Sprintf("Internal network (%s)", firstIP)
					return
				}
			}

			// 2. HTTPS reachability check (verified cert first, then insecure TLS fallback and plain HTTP)
			tlsNote := ""
			code, finalU, loc, title, dtMS, err := tryFetch(httpsVerified, "https://"+sub+"/", sub)
			if err != nil {
				errLow := strings.ToLower(err.Error())
				if strings.Contains(errLow, "x509:") || strings.Contains(errLow, "certificate") || strings.Contains(errLow, "tls:") {
					c2, f2, l2, t2, d2, err2 := tryFetch(httpsInsecure, "https://"+sub+"/", sub)
					if err2 == nil {
						code, finalU, loc, title, dtMS, err = c2, f2, l2, t2, d2, nil
						tlsNote = " [TLS untrusted]"
					} else {
						entry.ProbeState = "TLS_ERROR"
						entry.ProbeDetail = "TLS handshake error"
						return
					}
				}
			}
			if err != nil {
				// Try plain HTTP (port 80)
				c3, f3, l3, t3, d3, err3 := tryFetch(httpPlain, "http://"+sub+"/", sub)
				if err3 == nil {
					code, finalU, loc, title, dtMS, err = c3, f3, l3, t3, d3, nil
					if strings.HasPrefix(finalU, "http://") {
						tlsNote = " [HTTP only]"
					}
				} else {
					errMsg := strings.ToLower(err.Error())
					switch {
					case strings.Contains(errMsg, "host not found") || strings.Contains(errMsg, "no such host") || strings.Contains(errMsg, "nxdomain"):
						entry.ProbeState = "NO_DNS"
						entry.ProbeDetail = "No DNS record (NXDOMAIN)"
					case strings.Contains(errMsg, "refused") || strings.Contains(errMsg, "connection refused"):
						entry.ProbeState = "DOWN"
						entry.ProbeDetail = "Port 443/80 closed"
					default:
						entry.ProbeState = "DOWN"
						entry.ProbeDetail = "No response (timeout)"
					}
					return
				}
			}

			entry.Reachable = true
			entry.StatusCode = code
			entry.FinalURL = finalU
			entry.LatencyMS = dtMS
			entry.PageTitle = title

			titleSfx := ""
			if title != "" {
				titleSfx = fmt.Sprintf(" — «%s»", title)
			}

			switch {
			case code >= 200 && code < 300:
				entry.ProbeState = "LIVE"
				entry.ProbeDetail = fmt.Sprintf("Reachable (%.0f ms)%s%s", dtMS, tlsNote, titleSfx)
			case code >= 300 && code < 400:
				entry.ProbeState = "REDIRECT"
				targetLoc := truncateEllipsis(loc, 38)
				if targetLoc == "" {
					targetLoc = finalU
				}
				entry.ProbeDetail = fmt.Sprintf("Redirect → %s", targetLoc)
			case code == 401 || code == 403 || code == 405 || code == 429:
				entry.ProbeState = "RESTRICTED"
				reason := "Restricted by access policy / WAF"
				if code == 401 {
					reason = "Authentication required (401)"
				} else if code == 403 {
					reason = "Access forbidden by ACL/WAF (403)"
				} else if code == 429 {
					reason = "Rate limited (429)"
				}
				entry.ProbeDetail = fmt.Sprintf("%s%s%s", reason, tlsNote, titleSfx)
			case code == 404:
				entry.ProbeState = "HTTP_ERROR"
				entry.ProbeDetail = fmt.Sprintf("Host active, root route 404 (%.0f ms)%s", dtMS, tlsNote)
			default:
				entry.ProbeState = "HTTP_ERROR"
				entry.ProbeDetail = fmt.Sprintf("Application error (HTTP %d)%s", code, tlsNote)
			}
		}(i)
	}
	wg.Wait()

	rep.ProbedCount = limit
	live := 0
	for _, e := range rep.Entries {
		if e.ProbeState == "LIVE" || e.ProbeState == "RESTRICTED" || e.ProbeState == "REDIRECT" {
			live++
		}
	}
	rep.LiveCount = live

	// Re-sort: reachable and active subdomains strictly at the top
	sort.SliceStable(rep.Entries, func(i, j int) bool {
		ri, rj := probeStateRank(rep.Entries[i].ProbeState), probeStateRank(rep.Entries[j].ProbeState)
		if ri != rj {
			return ri < rj
		}
		// Within the same status: active CT first, then more sources, then by name
		ai := rep.Entries[i].CTActive != nil && *rep.Entries[i].CTActive
		aj := rep.Entries[j].CTActive != nil && *rep.Entries[j].CTActive
		if ai != aj {
			return ai
		}
		if len(rep.Entries[i].Sources) != len(rep.Entries[j].Sources) {
			return len(rep.Entries[i].Sources) > len(rep.Entries[j].Sources)
		}
		return rep.Entries[i].Subdomain < rep.Entries[j].Subdomain
	})
}
