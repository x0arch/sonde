package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	anonUserAgent = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"
	browserUA     = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	curlUA        = "curl/8.11.0"
)

var (
	fakeIPv4Prefix   = netip.MustParsePrefix("198.18.0.0/15")
	benchmark6Prefix = netip.MustParsePrefix("2001:2::/48")
)

var selfIPEndpoints = []string{
	"https://1.1.1.1/cdn-cgi/trace",
	"https://api.ipify.org",
	"https://icanhazip.com",
	"https://ident.me",
}

var dohEndpoints = []string{
	"https://cloudflare-dns.com/dns-query",
	"https://dns.google/resolve",
}

var commonLocalSocksPorts = []struct {
	Port  int
	Label string
}{
	{9050, "Tor Daemon"},
	{9150, "Tor Browser"},
	{7897, "Local Mixed Proxy (Mihomo/Clash)"},
	{7890, "Local SOCKS/Mixed Proxy (Clash)"},
	{10808, "Local Proxy (Xray/v2ray)"},
	{2080, "Local Proxy (sing-box/nekoray)"},
	{1080, "Local SOCKS5"},
}

type ProxyConfig struct {
	Scheme   string `json:"scheme"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"-"`
	Password string `json:"-"`
	Label    string `json:"label"`
}

func (p *ProxyConfig) DisplayURL() string {
	if p == nil {
		return "Direct (--direct)"
	}
	auth := ""
	if p.Username != "" {
		auth = "***@"
	}
	return p.Scheme + "://" + auth + p.Host + ":" + itoa(p.Port)
}

type AnonymityError struct {
	Msg string
}

func (e *AnonymityError) Error() string { return e.Msg }

func itoa(n int) string { return strconv.Itoa(n) }

func applyDefaultHeaders(req *http.Request) {
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", anonUserAgent)
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	}
	if req.Header.Get("Accept-Language") == "" {
		req.Header.Set("Accept-Language", "en-US,en;q=0.5")
	}
	if req.Header.Get("Sec-Fetch-Dest") == "" {
		req.Header.Set("Sec-Fetch-Dest", "document")
		req.Header.Set("Sec-Fetch-Mode", "navigate")
		req.Header.Set("Sec-Fetch-Site", "none")
	}
}

func ParseProxyURL(raw, label string) (*ProxyConfig, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if !strings.Contains(raw, "://") {
		raw = "socks5h://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, &AnonymityError{Msg: fmt.Sprintf("Invalid proxy URL '%s': %v", raw, err)}
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "socks5", "socks5h", "socks":
		scheme = "socks5h"
	case "http", "https":
	default:
		return nil, &AnonymityError{Msg: fmt.Sprintf("Unsupported proxy scheme '%s' (use socks5h:// or http://)", scheme)}
	}
	host := u.Hostname()
	portStr := u.Port()
	if host == "" || portStr == "" {
		return nil, &AnonymityError{Msg: fmt.Sprintf("Invalid proxy address '%s' (expected host:port)", raw)}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, &AnonymityError{Msg: fmt.Sprintf("Invalid proxy port '%s'", portStr)}
	}
	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	if label == "" {
		label = fmt.Sprintf("%s://%s:%d", scheme, host, port)
	}
	return &ProxyConfig{
		Scheme:   scheme,
		Host:     host,
		Port:     port,
		Username: user,
		Password: pass,
		Label:    label,
	}, nil
}

func ProbeSOCKS5Port(host string, port int, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return false
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return false
	}
	return resp[0] == 0x05 && resp[1] != 0xFF
}

func ResolveTorProxy() (*ProxyConfig, error) {
	for _, cand := range []struct {
		Port  int
		Label string
	}{{9050, "Tor Daemon"}, {9150, "Tor Browser"}} {
		if ProbeSOCKS5Port("127.0.0.1", cand.Port, 500*time.Millisecond) {
			return &ProxyConfig{
				Scheme: "socks5h",
				Host:   "127.0.0.1",
				Port:   cand.Port,
				Label:  fmt.Sprintf("%s (127.0.0.1:%d)", cand.Label, cand.Port),
			}, nil
		}
	}
	return nil, &AnonymityError{
		Msg: "Local Tor is not responding on 127.0.0.1:9050 or 127.0.0.1:9150.\nExecution blocked (fail-closed) to protect your real IP.",
	}
}

// ResolveAnonymityTunnel finds an active SOCKS5h/Tor tunnel.
// Explicit --tor / --proxy always fail closed when unreachable.
// When strict == false (default), missing local proxies fall back to direct egress (nil, nil).
// When strict == true (--strict / SONDE_STRICT=1), missing tunnels return an AnonymityError.
func ResolveAnonymityTunnel(forceTor bool, explicitProxy string, allowDirect bool, strict bool) (*ProxyConfig, error) {
	if forceTor {
		return ResolveTorProxy()
	}
	if explicitProxy != "" {
		cfg, err := ParseProxyURL(explicitProxy, "Custom Proxy")
		if err != nil {
			return nil, err
		}
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), 2*time.Second)
		if err != nil {
			return nil, &AnonymityError{
				Msg: fmt.Sprintf("Specified proxy %s is unreachable (%v).\nExecution blocked (fail-closed).", cfg.DisplayURL(), err),
			}
		}
		_ = conn.Close()
		return cfg, nil
	}
	if allowDirect {
		return nil, nil
	}

	for _, envKey := range []string{"ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		val := strings.TrimSpace(os.Getenv(envKey))
		if val == "" {
			continue
		}
		cfg, err := ParseProxyURL(val, "Env $"+envKey)
		if err != nil {
			continue
		}
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), 900*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return cfg, nil
		}
	}

	for _, cand := range commonLocalSocksPorts {
		if ProbeSOCKS5Port("127.0.0.1", cand.Port, 250*time.Millisecond) {
			return &ProxyConfig{Scheme: "socks5h", Host: "127.0.0.1", Port: cand.Port, Label: cand.Label}, nil
		}
	}

	if strict {
		return nil, &AnonymityError{
			Msg: "No active SOCKS5h/Tor tunnel detected (9050/9150/7897/7890/10808/2080/1080).\n" +
				"Strict fail-closed mode (--strict / SONDE_STRICT=1) blocks direct requests from your real IP.\n" +
				"Pass --proxy socks5h://127.0.0.1:PORT, start Tor (--tor), or omit --strict for direct fallback.",
		}
	}
	return nil, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func DialContextWithProxy(ctx context.Context, targetHost string, targetPort int, proxy *ProxyConfig, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 25 * time.Second}
	if proxy == nil {
		return dialer.DialContext(ctx, "tcp", net.JoinHostPort(ToASCII(targetHost), strconv.Itoa(targetPort)))
	}

	proxyAddr := net.JoinHostPort(proxy.Host, strconv.Itoa(proxy.Port))
	conn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("tunnel %s unreachable: %w", proxyAddr, err)
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	deadline := time.Now().Add(timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	success := false
	defer func() {
		if !success {
			_ = conn.Close()
		} else {
			_ = conn.SetDeadline(time.Time{})
		}
	}()

	if proxy.Scheme == "socks5h" {
		if proxy.Username != "" {
			if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
				return nil, err
			}
		} else {
			if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
				return nil, err
			}
		}
		var greet [2]byte
		if _, err := io.ReadFull(conn, greet[:]); err != nil {
			return nil, fmt.Errorf("SOCKS5 handshake error: %w", err)
		}
		if greet[0] != 0x05 || greet[1] == 0xFF {
			return nil, errors.New("SOCKS5 proxy rejected authentication methods")
		}
		if greet[1] == 0x02 {
			uBytes := []byte(proxy.Username)
			pBytes := []byte(proxy.Password)
			if len(uBytes) > 255 || len(pBytes) > 255 {
				return nil, errors.New("SOCKS5 credentials exceed maximum length")
			}
			authBuf := make([]byte, 0, 3+len(uBytes)+len(pBytes))
			authBuf = append(authBuf, 0x01, byte(len(uBytes)))
			authBuf = append(authBuf, uBytes...)
			authBuf = append(authBuf, byte(len(pBytes)))
			authBuf = append(authBuf, pBytes...)
			if _, err := conn.Write(authBuf); err != nil {
				return nil, err
			}
			var authResp [2]byte
			if _, err := io.ReadFull(conn, authResp[:]); err != nil {
				return nil, err
			}
			if authResp[1] != 0x00 {
				return nil, errors.New("SOCKS5 authentication failed")
			}
		} else if greet[1] != 0x00 {
			return nil, fmt.Errorf("unsupported SOCKS5 auth method: %d", greet[1])
		}

		req := make([]byte, 0, 300)
		req = append(req, 0x05, 0x01, 0x00)
		if addr, err := netip.ParseAddr(strings.Trim(targetHost, "[]")); err == nil {
			addr = addr.Unmap()
			if addr.Is4() {
				ip4 := addr.As4()
				req = append(req, 0x01)
				req = append(req, ip4[:]...)
			} else {
				ip6 := addr.As16()
				req = append(req, 0x04)
				req = append(req, ip6[:]...)
			}
		} else {
			asciiHost := ToASCII(targetHost)
			if len(asciiHost) > 255 {
				return nil, errors.New("hostname exceeds SOCKS5 limit (255 bytes)")
			}
			req = append(req, 0x03, byte(len(asciiHost)))
			req = append(req, []byte(asciiHost)...)
		}
		var portBytes [2]byte
		binary.BigEndian.PutUint16(portBytes[:], uint16(targetPort))
		req = append(req, portBytes[:]...)

		if _, err := conn.Write(req); err != nil {
			return nil, err
		}
		var hdr [4]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return nil, fmt.Errorf("failed to read SOCKS5 response: %w", err)
		}
		if hdr[0] != 0x05 {
			return nil, errors.New("invalid version in SOCKS5 response")
		}
		if hdr[1] != 0x00 {
			reasons := map[byte]string{
				1: "general SOCKS server failure",
				2: "connection not allowed by ruleset",
				3: "network unreachable",
				4: "host unreachable via remote DNS",
				5: "connection refused by destination host",
				6: "TTL expired",
			}
			reason := reasons[hdr[1]]
			if reason == "" {
				reason = "unknown error"
			}
			return nil, fmt.Errorf("SOCKS5 error (%d): %s", hdr[1], reason)
		}
		switch hdr[3] {
		case 0x01:
			var skip [6]byte
			if _, err := io.ReadFull(conn, skip[:]); err != nil {
				return nil, err
			}
		case 0x03:
			var dlen [1]byte
			if _, err := io.ReadFull(conn, dlen[:]); err != nil {
				return nil, err
			}
			skip := make([]byte, int(dlen[0])+2)
			if _, err := io.ReadFull(conn, skip); err != nil {
				return nil, err
			}
		case 0x04:
			var skip [18]byte
			if _, err := io.ReadFull(conn, skip[:]); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("unknown ATYP in SOCKS5 response: %d", hdr[3])
		}
		success = true
		return conn, nil
	}

	// HTTP / HTTPS CONNECT
	if proxy.Scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName: proxy.Host,
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, fmt.Errorf("TLS handshake failed to HTTPS proxy: %w", err)
		}
		conn = tlsConn
	}

	targetAddr := net.JoinHostPort(ToASCII(targetHost), strconv.Itoa(targetPort))
	var connectReq bytes.Buffer
	fmt.Fprintf(&connectReq, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n", targetAddr, targetAddr, curlUA)
	if proxy.Username != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(proxy.Username + ":" + proxy.Password))
		fmt.Fprintf(&connectReq, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	connectReq.WriteString("\r\n")
	if _, err := conn.Write(connectReq.Bytes()); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP CONNECT status %d", resp.StatusCode)
	}
	success = true
	return &bufferedConn{Conn: conn, r: br}, nil
}

func DialTunnelContext(ctx context.Context, targetHost string, targetPort int, proxy *ProxyConfig) (net.Conn, error) {
	return DialContextWithProxy(ctx, targetHost, targetPort, proxy, 10*time.Second)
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
			applyDefaultHeaders(req)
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
	req.Header.Set("User-Agent", browserUA)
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
	req.Header.Set("User-Agent", browserUA)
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

type dohResponse struct {
	Status int  `json:"Status"`
	AD     bool `json:"AD"`
	Answer []struct {
		Name string `json:"name"`
		Type int    `json:"type"`
		TTL  int    `json:"TTL"`
		Data string `json:"data"`
	} `json:"Answer"`
}

func QueryDoH(ctx context.Context, client *http.Client, qname, qtype string, endpoints []string) (*dohResponse, error) {
	if len(endpoints) == 0 {
		endpoints = dohEndpoints
	}
	var lastErr error
	for _, ep := range endpoints {
		u := fmt.Sprintf("%s?name=%s&type=%s", ep, url.QueryEscape(qname), url.QueryEscape(qtype))
		var parsed dohResponse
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
		st, body, _, ferr := FetchBytes(cctx, client, ep, map[string]string{"User-Agent": curlUA}, 8192)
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
		req.Header.Set("User-Agent", anonUserAgent)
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
		req2.Header.Set("User-Agent", anonUserAgent)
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
	if domain == "" || isIPLiteral(domain) {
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

func isIPLiteral(host string) bool {
	_, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil
}

func RegisteredDomainGuess(hostname string) string {
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	if isIPLiteral(hostname) {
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

func firstNonEmpty(vals ...string) string {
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

// ---------------------------------------------------------------------------
// VPN / TUNNEL & EXIT COUNTRY TELEMETRY (OPSEC-safe)
// ---------------------------------------------------------------------------

type VPNExitStatus struct {
	Active      bool
	ViaProxy    bool
	SystemIface string
	CountryCode string
	CountryText string
	Checking    bool
}

func (v VPNExitStatus) FormatLine() string {
	state := "off"
	if v.Active {
		state = "on"
	}
	if v.CountryText != "" {
		return state + " · " + v.CountryText
	}
	if v.Checking {
		return state + " · resolving country…"
	}
	return state
}

func (v VPNExitStatus) FormatCompact() string {
	state := "VPN: off"
	if v.Active {
		state = "VPN: on"
	}
	if v.CountryCode != "" {
		return state + " · " + v.CountryCode
	}
	return state
}

func hasUnicastIP(iface net.Interface) bool {
	addrs, err := iface.Addrs()
	if err != nil || len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		return true
	}
	return false
}

func detectLinuxSysfsVPN() (bool, string) {
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return false, ""
	}
	for _, ent := range entries {
		name := ent.Name()
		low := strings.ToLower(name)
		if low == "lo" || strings.HasPrefix(low, "docker") || strings.HasPrefix(low, "br-") ||
			strings.HasPrefix(low, "veth") || strings.HasPrefix(low, "virbr") || strings.HasPrefix(low, "wlan") ||
			strings.HasPrefix(low, "eth") || strings.HasPrefix(low, "en") || strings.HasPrefix(low, "wl") {
			continue
		}

		flagsRaw, ferr := os.ReadFile("/sys/class/net/" + name + "/flags")
		if ferr != nil {
			continue
		}
		fStr := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(flagsRaw)), "0x"))
		fVal, perr := strconv.ParseUint(fStr, 16, 32)
		if perr != nil || (fVal&0x1) == 0 { // IFF_UP == 0x1
			continue
		}

		isVPN := false
		if _, stErr := os.Stat("/sys/class/net/" + name + "/tun_flags"); stErr == nil {
			isVPN = true
		}
		if !isVPN {
			if uev, uerr := os.ReadFile("/sys/class/net/" + name + "/uevent"); uerr == nil {
				if strings.Contains(strings.ToLower(string(uev)), "devtype=wireguard") {
					isVPN = true
				}
			}
		}
		if !isVPN {
			for _, pref := range []string{"tun", "tap", "wg", "utun", "meta", "nekoray", "sing", "clash", "mihomo", "proton", "mullvad", "nordlynx", "tailscale", "warp"} {
				if strings.HasPrefix(low, pref) {
					isVPN = true
					break
				}
			}
		}
		if !isVPN {
			continue
		}

		if netIf, ierr := net.InterfaceByName(name); ierr == nil && hasUnicastIP(*netIf) {
			return true, name
		}
	}
	return false, ""
}

func isVPNInterfaceName(low string) bool {
	switch runtime.GOOS {
	case "darwin":
		for _, pref := range []string{"utun", "ppp", "ipsec", "wg"} {
			if strings.HasPrefix(low, pref) {
				return true
			}
		}
		return false
	case "windows":
		if strings.Contains(low, "teredo") || strings.Contains(low, "isatap") {
			return false
		}
		for _, sub := range []string{"wireguard", "wintun", "tap", "tun", "proton", "mullvad", "tailscale", "warp", "sing", "clash", "mihomo", "nekoray"} {
			if strings.Contains(low, sub) {
				return true
			}
		}
		return false
	case "freebsd", "openbsd", "netbsd":
		for _, pref := range []string{"tun", "tap", "wg"} {
			if strings.HasPrefix(low, pref) {
				return true
			}
		}
		return false
	default:
		if low == "lo" || strings.HasPrefix(low, "docker") || strings.HasPrefix(low, "br-") ||
			strings.HasPrefix(low, "veth") || strings.HasPrefix(low, "virbr") || strings.HasPrefix(low, "wlan") ||
			strings.HasPrefix(low, "eth") || strings.HasPrefix(low, "en") || strings.HasPrefix(low, "wl") {
			return false
		}
		for _, pref := range []string{"tun", "tap", "wg", "utun", "meta", "nekoray", "sing", "clash", "mihomo", "proton", "mullvad", "nordlynx", "tailscale", "warp"} {
			if strings.HasPrefix(low, pref) {
				return true
			}
		}
		return false
	}
}

// DetectSystemVPNInterface checks for an active TUN/WireGuard/VPN interface across Linux, macOS, Windows, and BSD.
func DetectSystemVPNInterface() (bool, string) {
	if runtime.GOOS == "linux" {
		if ok, name := detectLinuxSysfsVPN(); ok {
			return true, name
		}
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return false, ""
	}
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		low := strings.ToLower(iface.Name)
		if !isVPNInterfaceName(low) {
			continue
		}
		if hasUnicastIP(iface) {
			return true, iface.Name
		}
	}
	return false, ""
}

var isoCountryNamesEN = map[string]string{
	"FI": "Finland",
	"NL": "Netherlands",
	"DE": "Germany",
	"SE": "Sweden",
	"NO": "Norway",
	"DK": "Denmark",
	"IS": "Iceland",
	"EE": "Estonia",
	"LV": "Latvia",
	"LT": "Lithuania",
	"PL": "Poland",
	"CZ": "Czechia",
	"SK": "Slovakia",
	"AT": "Austria",
	"CH": "Switzerland",
	"FR": "France",
	"GB": "United Kingdom",
	"UK": "United Kingdom",
	"IE": "Ireland",
	"LU": "Luxembourg",
	"BE": "Belgium",
	"ES": "Spain",
	"PT": "Portugal",
	"IT": "Italy",
	"RO": "Romania",
	"BG": "Bulgaria",
	"HU": "Hungary",
	"GR": "Greece",
	"CY": "Cyprus",
	"MT": "Malta",
	"MD": "Moldova",
	"RS": "Serbia",
	"AL": "Albania",
	"TR": "Turkey",
	"IL": "Israel",
	"AE": "UAE",
	"RU": "Russia",
	"BY": "Belarus",
	"UA": "Ukraine",
	"KZ": "Kazakhstan",
	"UZ": "Uzbekistan",
	"KG": "Kyrgyzstan",
	"AM": "Armenia",
	"GE": "Georgia",
	"AZ": "Azerbaijan",
	"US": "United States",
	"CA": "Canada",
	"MX": "Mexico",
	"BR": "Brazil",
	"AR": "Argentina",
	"CL": "Chile",
	"SG": "Singapore",
	"JP": "Japan",
	"KR": "South Korea",
	"HK": "Hong Kong",
	"TW": "Taiwan",
	"IN": "India",
	"ID": "Indonesia",
	"TH": "Thailand",
	"VN": "Vietnam",
	"MY": "Malaysia",
	"AU": "Australia",
	"NZ": "New Zealand",
	"ZA": "South Africa",
}

func FormatCountryCodeEN(code string) string {
	cc := strings.ToUpper(strings.TrimSpace(code))
	if cc == "" || cc == "XX" || cc == "T1" {
		if cc == "T1" {
			return "Tor Exit (T1)"
		}
		return ""
	}
	if name, ok := isoCountryNamesEN[cc]; ok {
		return name + " (" + cc + ")"
	}
	return cc
}

// ProbeVPNExitStatus detects VPN/tunnel state and exit IP country.
// Strictly enforces fail-closed OPSEC: if neither proxy nor system TUN is active and allowDirect == false,
// no external requests are sent.
func ProbeVPNExitStatus(ctx context.Context, proxy *ProxyConfig, allowDirect bool) VPNExitStatus {
	sysActive, sysIface := DetectSystemVPNInterface()
	st := VPNExitStatus{
		Active:      proxy != nil || sysActive,
		ViaProxy:    proxy != nil,
		SystemIface: sysIface,
	}
	if !st.Active && !allowDirect {
		return st
	}

	client := NewHTTPClient(proxy, 3500*time.Millisecond, false, true)
	defer client.CloseIdleConnections()

	// 1. Fast Cloudflare trace request (returns loc=XX in one lightweight GET)
	for _, traceURL := range []string{"https://1.1.1.1/cdn-cgi/trace", "https://cloudflare.com/cdn-cgi/trace"} {
		cctx, cancel := context.WithTimeout(ctx, 3200*time.Millisecond)
		code, body, _, err := FetchBytes(cctx, client, traceURL, map[string]string{"User-Agent": curlUA}, 4096)
		cancel()
		if err == nil && code == 200 {
			for _, ln := range strings.Split(string(body), "\n") {
				k, v, ok := strings.Cut(strings.TrimSpace(ln), "=")
				if ok && k == "loc" {
					cc := strings.ToUpper(strings.TrimSpace(v))
					if len(cc) == 2 {
						st.CountryCode = cc
						st.CountryText = FormatCountryCodeEN(cc)
						return st
					}
				}
			}
		}
	}

	// 2. Fallback to api.country.is
	var countryResp struct {
		Country string `json:"country"`
	}
	cctx, cancel := context.WithTimeout(ctx, 3200*time.Millisecond)
	_, err := FetchJSON(cctx, client, "https://api.country.is/", nil, &countryResp, 200)
	cancel()
	if err == nil && len(strings.TrimSpace(countryResp.Country)) == 2 {
		cc := strings.ToUpper(strings.TrimSpace(countryResp.Country))
		st.CountryCode = cc
		st.CountryText = FormatCountryCodeEN(cc)
	}
	return st
}
