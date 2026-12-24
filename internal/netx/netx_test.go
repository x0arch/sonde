package netx

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestParseProxyURLUpgradeAndErrors(t *testing.T) {
	cases := []struct {
		raw        string
		wantScheme string
		wantHost   string
		wantPort   int
		wantDisp   string
	}{
		{"socks5://127.0.0.1:9050", "socks5h", "127.0.0.1", 9050, "socks5h://127.0.0.1:9050"},
		{"socks://127.0.0.1:1080", "socks5h", "127.0.0.1", 1080, "socks5h://127.0.0.1:1080"},
		{"127.0.0.1:7897", "socks5h", "127.0.0.1", 7897, "socks5h://127.0.0.1:7897"},
		{"http://alice:secret@127.0.0.1:8080", "http", "127.0.0.1", 8080, "http://***@127.0.0.1:8080"},
		{"https://proxy.example:8443", "https", "proxy.example", 8443, "https://proxy.example:8443"},
	}
	for _, tc := range cases {
		cfg, err := ParseProxyURL(tc.raw, "")
		if err != nil {
			t.Fatalf("ParseProxyURL(%q) error: %v", tc.raw, err)
		}
		if cfg.Scheme != tc.wantScheme || cfg.Host != tc.wantHost || cfg.Port != tc.wantPort {
			t.Fatalf("ParseProxyURL(%q) = %+v", tc.raw, cfg)
		}
		if got := cfg.DisplayURL(); got != tc.wantDisp {
			t.Fatalf("DisplayURL(%q) = %q, want %q", tc.raw, got, tc.wantDisp)
		}
	}

	if cfg, err := ParseProxyURL("   ", ""); err != nil || cfg != nil {
		t.Fatalf("empty proxy URL should return (nil, nil), got (%v, %v)", cfg, err)
	}

	for _, bad := range []string{"ftp://127.0.0.1:21", "socks5h://127.0.0.1", "socks5h://127.0.0.1:99999"} {
		if _, err := ParseProxyURL(bad, ""); err == nil {
			t.Errorf("ParseProxyURL(%q) expected error, got nil", bad)
		}
	}
}

func TestResolveAnonymityTunnelModes(t *testing.T) {
	var ae *AnonymityError

	// Unreachable explicit proxy fails closed even when strict=false.
	p, err := ResolveAnonymityTunnel(false, "socks5h://127.0.0.1:1", false, false)
	if err == nil || p != nil || !errors.As(err, &ae) {
		t.Fatalf("expected *AnonymityError for unreachable proxy, got proxy=%v err=%v", p, err)
	}

	// Explicit --direct bypasses proxy discovery even when strict=true.
	dp, derr := ResolveAnonymityTunnel(false, "", true, true)
	if derr != nil || dp != nil {
		t.Fatalf("expected direct (nil, nil), got proxy=%v err=%v", dp, derr)
	}

	// ResolveTorProxy must either return an active Tor proxy or fail closed (never nil, nil).
	tp, terr := ResolveTorProxy()
	if terr == nil && tp == nil {
		t.Fatal("ResolveTorProxy must never fall back to (nil, nil)")
	}
	if terr != nil && !errors.As(terr, &ae) {
		t.Fatalf("expected *AnonymityError from ResolveTorProxy, got %T: %v", terr, terr)
	}

	// Clear env vars; if no local proxy port is listening, verify strict vs default fallback.
	for _, k := range []string{"ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		t.Setenv(k, "")
	}
	hasLocal := false
	for _, cand := range CommonLocalSocksPorts {
		if ProbeSOCKS5Port("127.0.0.1", cand.Port, 150*time.Millisecond) {
			hasLocal = true
			break
		}
	}
	if !hasLocal {
		if sp, serr := ResolveAnonymityTunnel(false, "", false, true); serr == nil || sp != nil || !errors.As(serr, &ae) {
			t.Fatalf("strict mode without local proxy must fail closed, got proxy=%v err=%v", sp, serr)
		}
		if ap, aerr := ResolveAnonymityTunnel(false, "", false, false); aerr != nil || ap != nil {
			t.Fatalf("default mode without local proxy must fall back to (nil, nil), got proxy=%v err=%v", ap, aerr)
		}
	}
}

func TestLoopbackSOCKS5hNoLocalDNSLeak(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback SOCKS5: %v", err)
	}
	defer ln.Close()

	type socksResult struct {
		greetingVer byte
		atyp        byte
		host        string
		port        uint16
		err         error
	}
	resCh := make(chan socksResult, 1)

	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			resCh <- socksResult{err: aerr}
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		var greet [3]byte
		if _, err := io.ReadFull(conn, greet[:2]); err != nil {
			resCh <- socksResult{err: fmt.Errorf("read greeting header: %w", err)}
			return
		}
		methods := make([]byte, int(greet[1]))
		if _, err := io.ReadFull(conn, methods); err != nil {
			resCh <- socksResult{err: fmt.Errorf("read greeting methods: %w", err)}
			return
		}
		if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
			resCh <- socksResult{err: err}
			return
		}

		var reqHdr [4]byte
		if _, err := io.ReadFull(conn, reqHdr[:]); err != nil {
			resCh <- socksResult{err: fmt.Errorf("read CONNECT header: %w", err)}
			return
		}
		atyp := reqHdr[3]
		var host string
		if atyp == 0x03 {
			var lenB [1]byte
			if _, err := io.ReadFull(conn, lenB[:]); err != nil {
				resCh <- socksResult{err: err}
				return
			}
			hb := make([]byte, int(lenB[0]))
			if _, err := io.ReadFull(conn, hb); err != nil {
				resCh <- socksResult{err: err}
				return
			}
			host = string(hb)
		}
		var portB [2]byte
		if _, err := io.ReadFull(conn, portB[:]); err != nil {
			resCh <- socksResult{err: err}
			return
		}
		port := uint16(portB[0])<<8 | uint16(portB[1])

		if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80}); err != nil {
			resCh <- socksResult{err: err}
			return
		}

		br := bufio.NewReader(conn)
		for {
			line, rerr := br.ReadString('\n')
			if rerr != nil || line == "\r\n" || line == "\n" {
				break
			}
		}
		body := "sonde-socks5h-ok"
		resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		_, _ = conn.Write([]byte(resp))

		resCh <- socksResult{greetingVer: greet[0], atyp: atyp, host: host, port: port}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	proxy := &ProxyConfig{Scheme: "socks5h", Host: "127.0.0.1", Port: tcpAddr.Port, Label: "test-loopback"}
	client := NewHTTPClient(proxy, 4*time.Second, false, false)
	defer client.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	status, body, _, err := FetchBytes(ctx, client, "http://test.invalid.example/probe", nil, 4096)
	if err != nil {
		t.Fatalf("FetchBytes over loopback SOCKS5h failed: %v", err)
	}
	if status != 200 || string(body) != "sonde-socks5h-ok" {
		t.Fatalf("unexpected HTTP response: status=%d body=%q", status, string(body))
	}

	sr := <-resCh
	if sr.err != nil {
		t.Fatalf("SOCKS5 server error: %v", sr.err)
	}
	if sr.greetingVer != 0x05 || sr.atyp != 0x03 || sr.host != "test.invalid.example" || sr.port != 80 {
		t.Fatalf("unexpected SOCKS5h request: %+v (expected ATYP=0x03 remote domain)", sr)
	}
}

func TestTargetParsingAndReverseDNS(t *testing.T) {
	host, port, path, err := ParseTarget("https://Sub.Example.COM:8443/api/v1")
	if err != nil || host != "sub.example.com" || port != 8443 || path != "/api/v1" {
		t.Fatalf("ParseTarget unexpected: host=%q port=%d path=%q err=%v", host, port, path, err)
	}

	if got := ExtractHostFromInput("https://API.GitHub.com/users/torvalds"); !strings.EqualFold(got, "api.github.com") {
		t.Fatalf("ExtractHostFromInput = %q, want api.github.com", got)
	}
	if got := RegisteredDomainGuess("a.b.example.co.uk"); got != "example.co.uk" {
		t.Fatalf("RegisteredDomainGuess = %q, want example.co.uk", got)
	}

	ptr4, rev4 := ReverseDNSName(netip.MustParseAddr("1.2.3.4"))
	if ptr4 != "4.3.2.1.in-addr.arpa" || rev4 != "4.3.2.1" {
		t.Fatalf("ReverseDNSName(IPv4) = (%q, %q)", ptr4, rev4)
	}
	ptr6, _ := ReverseDNSName(netip.MustParseAddr("2001:db8::1"))
	if !strings.HasSuffix(ptr6, ".ip6.arpa") || !strings.HasPrefix(ptr6, "1.0.0.0.") {
		t.Fatalf("ReverseDNSName(IPv6) = %q", ptr6)
	}
}

func TestVPNHelpers(t *testing.T) {
	_, _ = DetectSystemVPNInterface()
	if got := FormatCountryCodeEN("FI"); got != "Finland (FI)" {
		t.Fatalf("FormatCountryCodeEN(FI) = %q", got)
	}
	st := VPNExitStatus{Active: true, CountryCode: "DE", CountryText: FormatCountryCodeEN("DE")}
	if got := st.FormatLine(); got != "on · Germany (DE)" {
		t.Fatalf("FormatLine = %q", got)
	}
	if got := st.FormatCompact(); got != "VPN: on · DE" {
		t.Fatalf("FormatCompact = %q", got)
	}
}
