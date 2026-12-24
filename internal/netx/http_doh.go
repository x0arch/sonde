package netx

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type AnonymityStatus struct {
	AnonymousMode bool   `json:"anonymous_mode"`
	TunnelURL     string `json:"tunnel_url"`
	TunnelLabel   string `json:"tunnel_label"`
	DNSMode       string `json:"dns_mode"`
	ExitIPMasked  string `json:"exit_ip_masked,omitempty"`
	IsTorExit     *bool  `json:"is_tor_exit,omitempty"`
}

type ResolvedTarget struct {
	Raw         string `json:"input"`
	IP          string `json:"ip"`
	Version     string `json:"version"`
	InputDomain string `json:"input_domain,omitempty"`
	IsSelf      bool   `json:"is_self"`
	SelfTrace   string `json:"self_trace_colo,omitempty"`
	IsBogon     bool   `json:"is_private_or_bogon"`
	Error       string `json:"error,omitempty"`
}

func NewHTTPClient(proxy *ProxyConfig, timeout time.Duration, insecureTLS bool, followRedirects ...bool) *http.Client {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	follow := true
	if len(followRedirects) > 0 {
		follow = followRedirects[0]
	}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			port, err := strconv.Atoi(portStr)
			if err != nil {
				return nil, err
			}
			return DialContextWithProxy(ctx, host, port, proxy, timeout)
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       25 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: insecureTLS,
			MinVersion:         tls.VersionTLS12,
		},
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout + 3*time.Second,
	}
	if !follow {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 8 {
				return errors.New("redirect limit exceeded (8)")
			}
			ApplyDefaultHeaders(req)
			return nil
		}
	}
	return client
}

func FetchBytes(ctx context.Context, client *http.Client, rawURL string, headers map[string]string, maxBytes int64) (int, []byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("User-Agent", BrowserUA)
	req.Header.Set("Accept", "application/json, text/plain, text/html;q=0.9, */*;q=0.8")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	if maxBytes <= 0 {
		maxBytes = 2 << 20
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		return resp.StatusCode, nil, resp.Header, err
	}
	return resp.StatusCode, body, resp.Header, nil
}

func PostBytes(ctx context.Context, client *http.Client, rawURL string, contentType string, payload []byte, headers map[string]string, maxBytes int64) (int, []byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("User-Agent", BrowserUA)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json, text/plain, */*;q=0.8")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	if maxBytes <= 0 {
		maxBytes = 2 << 20
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		return resp.StatusCode, nil, resp.Header, err
	}
	return resp.StatusCode, body, resp.Header, nil
}

func FetchJSON(ctx context.Context, client *http.Client, rawURL string, headers map[string]string, out any, allowedStatuses ...int) (int, error) {
	status, body, _, err := FetchBytes(ctx, client, rawURL, headers, 2<<20)
	if err != nil {
		return status, err
	}
	allowed := false
	if len(allowedStatuses) == 0 {
		allowed = (status == 200)
	} else {
		for _, s := range allowedStatuses {
			if status == s {
				allowed = true
				break
			}
		}
	}
	if !allowed {
		return status, fmt.Errorf("HTTP %d", status)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return status, err
	}
	return status, nil
}

func PostJSON(ctx context.Context, client *http.Client, rawURL string, reqBody any, headers map[string]string, out any, allowedStatuses ...int) (int, error) {
	rawReq, err := json.Marshal(reqBody)
	if err != nil {
		return 0, err
	}
	status, body, _, err := PostBytes(ctx, client, rawURL, "application/json", rawReq, headers, 2<<20)
	if err != nil {
		return status, err
	}
	allowed := false
	if len(allowedStatuses) == 0 {
		allowed = (status == 200)
	} else {
		for _, s := range allowedStatuses {
			if status == s {
				allowed = true
				break
			}
		}
	}
	if !allowed {
		return status, fmt.Errorf("HTTP %d", status)
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return status, err
		}
	}
	return status, nil
}

type DoHResponse struct {
	Status int  `json:"Status"`
	AD     bool `json:"AD"`
	Answer []struct {
		Name string `json:"name"`
		Type int    `json:"type"`
		TTL  int    `json:"TTL"`
		Data string `json:"data"`
	} `json:"Answer"`
}

func QueryDoH(ctx context.Context, client *http.Client, qname, qtype string, endpoints []string) (*DoHResponse, error) {
	if len(endpoints) == 0 {
		endpoints = DoHEndpoints
	}
	var lastErr error
	for _, ep := range endpoints {
		u := fmt.Sprintf("%s?name=%s&type=%s", ep, url.QueryEscape(qname), url.QueryEscape(qtype))
		var parsed DoHResponse
		_, err := FetchJSON(ctx, client, u, map[string]string{"Accept": "application/dns-json"}, &parsed, 200)
		if err == nil {
			return &parsed, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no DoH response")
	}
	return nil, lastErr
}

func IsBogonOrFakeIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	if fakeIPv4Prefix.Contains(addr) || benchmark6Prefix.Contains(addr) {
		return true
	}
	for _, p := range []string{
		"100.64.0.0/10",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"240.0.0.0/4",
		"2001:db8::/32",
	} {
		if netip.MustParsePrefix(p).Contains(addr) {
			return true
		}
	}
	return false
}

func ReverseDNSName(addr netip.Addr) (ptrArpa string, revLabels string) {
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		rev := fmt.Sprintf("%d.%d.%d.%d", b[3], b[2], b[1], b[0])
		return rev + ".in-addr.arpa", rev
	}
	b := addr.As16()
	const hexDigits = "0123456789abcdef"
	parts := make([]string, 0, 32)
	for i := 15; i >= 0; i-- {
		lo := b[i] & 0x0f
		hi := (b[i] >> 4) & 0x0f
		parts = append(parts, string(hexDigits[lo]), string(hexDigits[hi]))
	}
	rev := strings.Join(parts, ".")
	return rev + ".ip6.arpa", rev
}

func DetectSelfIP(ctx context.Context, client *http.Client) (ip string, traceInfo string, err error) {
	for _, ep := range selfIPEndpoints {
		cctx, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
		st, body, _, ferr := FetchBytes(cctx, client, ep, map[string]string{"User-Agent": CurlUA}, 8192)
		cancel()
		if ferr != nil || st != 200 {
			err = ferr
			continue
		}
		txt := strings.TrimSpace(string(body))
		if strings.Contains(ep, "cdn-cgi/trace") {
			var foundIP, colo, warp, httpVer, tlsVer string
			for _, line := range strings.Split(txt, "\n") {
				k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
				if !ok {
					continue
				}
				switch k {
				case "ip":
					foundIP = v
				case "colo":
					colo = v
				case "warp":
					warp = v
				case "http":
					httpVer = v
				case "tls":
					tlsVer = v
				}
			}
			if parsed, perr := netip.ParseAddr(foundIP); perr == nil {
				var meta []string
				if colo != "" {
					meta = append(meta, "CF-PoP: "+colo)
				}
				if warp != "" && warp != "off" {
					meta = append(meta, "WARP: "+warp)
				}
				if tlsVer != "" || httpVer != "" {
					meta = append(meta, strings.TrimSpace(tlsVer+" "+httpVer))
				}
				return parsed.Unmap().String(), strings.Join(meta, ", "), nil
			}
			continue
		}
		if parsed, perr := netip.ParseAddr(txt); perr == nil {
			return parsed.Unmap().String(), "", nil
		}
	}
	if err == nil {
		err = errors.New("no external IP lookup service responded")
	}
	return "", "", err
}

func MaskIP(ip string) string {
	ip = strings.TrimSpace(ip)
	if strings.Contains(ip, ":") {
		parts := strings.Split(ip, ":")
		if len(parts) >= 3 {
			return strings.Join(parts[:3], ":") + ":*:*:*"
		}
		return ip
	}
	parts := strings.Split(ip, ".")
	if len(parts) == 4 {
		return fmt.Sprintf("%s.%s.xxx.%s", parts[0], parts[1], parts[3])
	}
	return ip
}

func CheckExitNode(ctx context.Context, proxy *ProxyConfig, timeout time.Duration, skipCheck bool) AnonymityStatus {
	if proxy == nil {
		return AnonymityStatus{
			AnonymousMode: false,
			TunnelURL:     "Direct connection (--direct)",
			TunnelLabel:   "Direct IP",
			DNSMode:       "DoH without proxy tunnel",
		}
	}
	st := AnonymityStatus{
		AnonymousMode: true,
		TunnelURL:     proxy.DisplayURL(),
		TunnelLabel:   proxy.Label,
		DNSMode:       "DoH via tunnel (0 local DNS queries)",
	}
	if skipCheck {
		return st
	}

	t := timeout
	if t > 6*time.Second {
		t = 6 * time.Second
	}
	client := NewHTTPClient(proxy, t, false, true)
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://check.torproject.org/api/ip", nil)
	if err == nil {
		req.Header.Set("User-Agent", AnonUserAgent)
		req.Header.Set("Accept", "application/json")
		if resp, err := client.Do(req); err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				var payload struct {
					IP    string `json:"IP"`
					IsTor bool   `json:"IsTor"`
				}
				if json.Unmarshal(body, &payload) == nil && strings.TrimSpace(payload.IP) != "" {
					st.ExitIPMasked = MaskIP(payload.IP)
					isTor := payload.IsTor
					st.IsTorExit = &isTor
					return st
				}
			}
		}
	}

	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://icanhazip.com", nil)
	if err == nil {
		req2.Header.Set("User-Agent", AnonUserAgent)
		if resp, err := client.Do(req2); err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
			_ = resp.Body.Close()
			ipTxt := strings.TrimSpace(string(body))
			if resp.StatusCode == 200 && ipTxt != "" {
				st.ExitIPMasked = MaskIP(ipTxt)
			}
		}
	}
	return st
}

// RFC 3492 Punycode / IDNA ToASCII (stdlib-only)
func ToASCII(domain string) string {
	domain = strings.TrimSpace(strings.TrimSuffix(domain, "."))
	if domain == "" || IsIPLiteral(domain) {
		return strings.ToLower(domain)
	}
	asciiOnly := true
	for i := 0; i < len(domain); i++ {
		if domain[i] >= 0x80 {
			asciiOnly = false
			break
		}
	}
	if asciiOnly {
		return strings.ToLower(domain)
	}

	labels := strings.Split(strings.ToLower(domain), ".")
	for i, lbl := range labels {
		needEncode := false
		for j := 0; j < len(lbl); j++ {
			if lbl[j] >= 0x80 {
				needEncode = true
				break
			}
		}
		if needEncode {
			if enc, err := punycodeEncode(lbl); err == nil {
				labels[i] = "xn--" + enc
			}
		}
	}
	return strings.Join(labels, ".")
}

func punycodeEncode(input string) (string, error) {
	const (
		base        = 36
		tmin        = 1
		tmax        = 26
		skew        = 38
		damp        = 700
		initialBias = 72
		initialN    = 0x80
	)
	runes := []rune(input)
	var out bytes.Buffer
	for _, r := range runes {
		if r < 0x80 {
			out.WriteRune(r)
		}
	}
	basicLen := out.Len()
	handled := basicLen
	if basicLen > 0 && basicLen < len(runes) {
		out.WriteByte('-')
	}

	n := initialN
	delta := 0
	bias := initialBias

	adapt := func(d, numPoints int, firstTime bool) int {
		if firstTime {
			d /= damp
		} else {
			d /= 2
		}
		d += d / numPoints
		k := 0
		for d > ((base-tmin)*tmax)/2 {
			d /= base - tmin
			k += base
		}
		return k + (((base - tmin + 1) * d) / (d + skew))
	}

	encodeDigit := func(d int) byte {
		if d < 26 {
			return byte('a' + d)
		}
		return byte('0' + (d - 26))
	}

	for handled < len(runes) {
		m := int(^uint(0) >> 1)
		for _, r := range runes {
			if int(r) >= n && int(r) < m {
				m = int(r)
			}
		}
		delta += (m - n) * (handled + 1)
		n = m
		for _, r := range runes {
			if int(r) < n {
				delta++
			} else if int(r) == n {
				q := delta
				for k := base; ; k += base {
					t := tmin
					if k > bias {
						t = k - bias
						if t > tmax {
							t = tmax
						}
					}
					if q < t {
						break
					}
					out.WriteByte(encodeDigit(t + ((q - t) % (base - t))))
					q = (q - t) / (base - t)
				}
				out.WriteByte(encodeDigit(q))
				bias = adapt(delta, handled+1, handled == basicLen)
				delta = 0
				handled++
			}
		}
		delta++
		n++
	}
	return out.String(), nil
}

func IsIPLiteral(host string) bool {
	_, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil
}

func RegisteredDomainGuess(hostname string) string {
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	if IsIPLiteral(hostname) {
		return hostname
	}
	parts := strings.Split(hostname, ".")
	if len(parts) <= 2 {
		return hostname
	}
	twoLevel := map[string]bool{
		"co.uk": true, "org.uk": true, "ac.uk": true, "com.au": true,
		"co.jp": true, "com.br": true, "com.ru": true, "org.ru": true,
		"net.ru": true, "spb.ru": true, "msk.ru": true, "com.ua": true, "co.il": true,
	}
	last2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if twoLevel[last2] && len(parts) >= 3 {
		return strings.Join(parts[len(parts)-3:], ".")
	}
	return last2
}

func ParseTarget(raw string) (hostname string, port int, basePath string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0, "", errors.New("empty target address")
	}
	if !regexp.MustCompile(`(?i)^https?://`).MatchString(raw) {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", 0, "", fmt.Errorf("invalid address '%s': %w", raw, err)
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	if h == "" {
		return "", 0, "", fmt.Errorf("could not extract hostname from '%s'", raw)
	}
	hostname = ToASCII(h)
	port = 443
	if strings.EqualFold(u.Scheme, "http") {
		port = 80
	}
	if u.Port() != "" {
		p, err := strconv.Atoi(u.Port())
		if err != nil || p < 1 || p > 65535 {
			return "", 0, "", fmt.Errorf("invalid port '%s'", u.Port())
		}
		port = p
	}
	basePath = u.EscapedPath()
	if basePath == "" {
		basePath = "/"
	}
	if u.RawQuery != "" {
		basePath += "?" + u.RawQuery
	}
	return hostname, port, basePath, nil
}

func ExtractHostFromInput(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return strings.TrimSpace(u.Hostname())
		}
	}
	if strings.HasPrefix(s, "[") && strings.Contains(s, "]") {
		end := strings.IndexByte(s, ']')
		return strings.TrimSpace(s[1:end])
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr.Unmap().String()
	}
	s, _, _ = strings.Cut(s, "/")
	if strings.Count(s, ":") == 1 {
		h, p, ok := strings.Cut(s, ":")
		if ok {
			if _, err := strconv.Atoi(p); err == nil {
				return strings.TrimSpace(h)
			}
		}
	}
	return strings.TrimSpace(s)
}

func ResolveTarget(ctx context.Context, raw string, client *http.Client, preferIPv6 bool) ResolvedTarget {
	val := strings.TrimSpace(raw)
	low := strings.ToLower(val)
	if low == "me" || low == "self" || low == "my" || low == "myip" || low == "auto" {
		ipStr, traceMeta, err := DetectSelfIP(ctx, client)
		if err != nil {
			return ResolvedTarget{Raw: raw, IsSelf: true, Error: "Failed to determine current external IP: " + err.Error()}
		}
		addr, _ := netip.ParseAddr(ipStr)
		ver := "IPv4"
		if addr.Is6() {
			ver = "IPv6"
		}
		return ResolvedTarget{
			Raw:       raw,
			IP:        addr.Unmap().String(),
			Version:   ver,
			IsSelf:    true,
			SelfTrace: traceMeta,
			IsBogon:   IsBogonOrFakeIP(addr),
		}
	}

	host := ExtractHostFromInput(val)
	if host == "" {
		return ResolvedTarget{Raw: raw, Error: "Empty target address"}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		ver := "IPv4"
		if addr.Is6() {
			ver = "IPv6"
		}
		return ResolvedTarget{
			Raw:     raw,
			IP:      addr.String(),
			Version: ver,
			IsBogon: IsBogonOrFakeIP(addr),
		}
	}

	qtypes := []string{"A", "AAAA"}
	if preferIPv6 {
		qtypes = []string{"AAAA", "A"}
	}
	for _, qt := range qtypes {
		res, err := QueryDoH(ctx, client, ToASCII(host), qt, nil)
		if err != nil || res == nil {
			continue
		}
		for _, ans := range res.Answer {
			if qt == "A" && ans.Type != 1 {
				continue
			}
			if qt == "AAAA" && ans.Type != 28 {
				continue
			}
			if addr, perr := netip.ParseAddr(strings.TrimSpace(ans.Data)); perr == nil {
				addr = addr.Unmap()
				if fakeIPv4Prefix.Contains(addr) || benchmark6Prefix.Contains(addr) {
					continue
				}
				ver := "IPv4"
				if addr.Is6() {
					ver = "IPv6"
				}
				return ResolvedTarget{
					Raw:         raw,
					IP:          addr.String(),
					Version:     ver,
					InputDomain: host,
					IsBogon:     IsBogonOrFakeIP(addr),
				}
			}
		}
	}

	return ResolvedTarget{
		Raw:         raw,
		InputDomain: host,
		Error:       fmt.Sprintf("Failed to resolve domain '%s' to a public IP via DoH", host),
	}
}

// Common numeric / string helpers shared across all modules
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

func FirstNonEmpty(vals ...string) string {
	for _, v := range vals {
		s := strings.TrimSpace(v)
		if s == "" {
			continue
		}
		low := strings.ToLower(s)
		if low == "none" || low == "null" || low == "unknown" || low == "n/a" || low == "-" {
			continue
		}
		return s
	}
	return ""
}

func truncateStr(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes])
}

func truncateEllipsis(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	if maxRunes <= 1 {
		return "…"
	}
	return string(r[:maxRunes-1]) + "…"
}
