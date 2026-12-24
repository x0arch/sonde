package netx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	AnonUserAgent = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"
	BrowserUA     = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	CurlUA        = "curl/8.11.0"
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

var DoHEndpoints = []string{
	"https://cloudflare-dns.com/dns-query",
	"https://dns.google/resolve",
}

var CommonLocalSocksPorts = []struct {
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

func ApplyDefaultHeaders(req *http.Request) {
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", AnonUserAgent)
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

	for _, cand := range CommonLocalSocksPorts {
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
	fmt.Fprintf(&connectReq, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n", targetAddr, targetAddr, CurlUA)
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
