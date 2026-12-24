package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAutoDetectorAllModules(t *testing.T) {
	selfBin, _ := os.Executable()
	cases := []struct {
		in   string
		want string
	}{
		{"example.com", "site"},
		{"https://news.ycombinator.com/item?id=1", "site"},
		{"1.1.1.1", "ip"},
		{"2606:4700:4700::1111", "ip"},
		{"me", "ip"},
		{"@torvalds", "nick"},
		{"torvalds", "nick"},
		{"security@example.org", "email"},
		{"torvalds/linux", "git"},
		{"https://gitlab.com/inkscape/inkscape", "git"},
		{"0xd90e2f925da726b50c4ed8d0fb90ad053324f31b", "wallet"},
		{"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "wallet"},
		{"bc1qgdjqv0av3q56jvd82tkdjpy7gdp9ut8tlqmgrpmv24sq90ecnvqqjwvw97", "wallet"},
		{"TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t", "wallet"},
		{"+7 (926) 123-45-67", "phone"},
		{"+888 0123 4567", "phone"},
		{"220070", "bin"},
		{"42763800", "bin"},
		{"AKIAIOSFODNN7EXAMPLE", "token"},
		{"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "token"},
		{"CVE-2024-3094", "ioc"},
		{"AS13335", "ioc"},
		{"00:50:56:c0:00:08", "ioc"},
		{"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "ioc"},
		{"opsec", "opsec"},
		{"email:analyst@example.org", "email"},
		{"pass:hunter2!", "pass"},
	}
	for _, tc := range cases {
		got, _, _ := DetectTargetModule(tc.in)
		if got != tc.want {
			t.Fatalf("DetectTargetModule(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Cross-platform local path auto-detection (syntactic check via looksLikeLocalPath)
	for _, p := range []string{
		"/tmp/sample.bin",
		"./sample.bin",
		"../sample.bin",
		"~/sample.bin",
		`C:\Windows\System32\cmd.exe`,
		`D:/builds/app.pdf`,
		`.\relative.exe`,
		`~\docs\report.pdf`,
		`\\server\share\artifact.bin`,
	} {
		if !looksLikeLocalPath(p) {
			t.Fatalf("looksLikeLocalPath(%q) = false, want true", p)
		}
	}

	// Real temp file on disk must be auto-detected as "file"
	tmpFile := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(tmpFile, []byte("sonde-test"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := DetectTargetModule(tmpFile); got != "file" {
		t.Fatalf("DetectTargetModule(%q) = %q, want file", tmpFile, got)
	}

	// Confirm expandUserPath preserves absolute paths and expands ~/ and ~\
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		want := filepath.Join(home, "sub", "file.bin")
		if got := expandUserPath("~/sub/file.bin"); got != want {
			t.Fatalf("expandUserPath(~/) = %q, want %q", got, want)
		}
		if got := expandUserPath(`~\sub\file.bin`); got != filepath.Join(home, `sub\file.bin`) {
			t.Fatalf("expandUserPath(~\\) = %q, want %q", got, filepath.Join(home, `sub\file.bin`))
		}
	}

	if selfBin != "" {
		if got, _, _ := DetectTargetModule(selfBin); got != "file" {
			t.Fatalf("DetectTargetModule(selfBin=%q) = %q, want file", selfBin, got)
		}
	}
}

func TestTokenForensicsAndAWSAccountExtraction(t *testing.T) {
	acc, ok := decodeAWSAccountIDFromKeyID("AKIAIOSFODNN7EXAMPLE")
	if !ok || acc != "581039954779" {
		t.Fatalf("AWS Account ID decode failed: ok=%v acc=%q", ok, acc)
	}

	// Fake GitHub token must fail CRC32 check
	if verifyGitHubTokenCRC32("ghp_123456789012345678901234567890123456") {
		t.Fatal("expected fake GitHub token to fail CRC32")
	}

	// JWT with alg=none must trigger CRITICAL severity
	jwtNone := "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJyb290In0."
	rep, err := InspectTokenOffline(jwtNone)
	if err != nil {
		t.Fatalf("InspectTokenOffline JWT error: %v", err)
	}
	if rep.Severity != "CRITICAL" || !strings.Contains(rep.DecodedPayload, "admin") {
		t.Fatalf("unexpected JWT report: severity=%s payload=%s", rep.Severity, rep.DecodedPayload)
	}
}

func TestPhoneOfflineParsingAndSequentialSections(t *testing.T) {
	r1, err := ParsePhoneOffline("+79137771122")
	if err != nil {
		t.Fatal(err)
	}
	if r1.E164 != "+79137771122" || r1.ISO2 != "RU" || !strings.Contains(r1.Carrier, "MTS") {
		t.Fatalf("unexpected RU phone parse: %+v", r1)
	}
	if len(r1.AntifraudFlags) != 0 {
		t.Fatalf("expected no antifraud flags for standard MTS number, got: %v", r1.AntifraudFlags)
	}

	// Verify RenderPhoneReport numbers sections [01] then [02] consecutively when AntifraudFlags is empty.
	var buf bytes.Buffer
	RenderPhoneReport(&buf, r1, true)
	rendered := StripANSI(buf.String())
	if !strings.Contains(rendered, "[01]") || !strings.Contains(rendered, "[02]") {
		t.Fatalf("expected consecutive sections [01] and [02] in rendered phone report:\n%s", rendered)
	}
	if strings.Contains(rendered, "[03]") {
		t.Fatalf("unexpected [03] section jump when AntifraudFlags is empty:\n%s", rendered)
	}

	r2, err := ParsePhoneOffline("+7 701 555 44 33")
	if err != nil || r2.ISO2 != "KZ" {
		t.Fatalf("expected KZ for +7701, got: %+v err=%v", r2, err)
	}

	r3, err := ParsePhoneOffline("+888 0111 2233")
	if err != nil || r3.ISO2 != "ANON" {
		t.Fatalf("expected Telegram ANON +888, got: %+v err=%v", r3, err)
	}

	r4, err := ParsePhoneOffline("+1 800 555-0199")
	if err != nil || r4.ISO2 != "US/CA" || r4.LineType != "TOLL_FREE" {
		t.Fatalf("expected US/CA TOLL_FREE for +1 800 555-0199, got: %+v err=%v", r4, err)
	}
	// With AntifraudFlags present, sections should be [01], [02], [03].
	buf.Reset()
	RenderPhoneReport(&buf, r4, true)
	renderedTollFree := StripANSI(buf.String())
	if !strings.Contains(renderedTollFree, "[01]") || !strings.Contains(renderedTollFree, "[02]") || !strings.Contains(renderedTollFree, "[03]") {
		t.Fatalf("expected [01], [02], [03] when AntifraudFlags is non-empty:\n%s", renderedTollFree)
	}
}

func TestEmailCanonicalizationAndDisposable(t *testing.T) {
	_, canon, _, dom, handle, byear, _ := canonicalizeEmail("John.Doe.1996+promo@googlemail.com")
	if canon != "johndoe1996@gmail.com" || dom != "googlemail.com" || byear != "1996" || handle != "john.doe.1996" {
		t.Fatalf("unexpected email canonicalization: canon=%s dom=%s handle=%s year=%s", canon, dom, handle, byear)
	}
	if !disposableDomainsSet["10minutemail.com"] || !disposableDomainsSet["yopmail.com"] {
		t.Fatal("expected disposable domains to be detected")
	}
}

func TestCryptoChecksumValidation(t *testing.T) {
	// Valid TRON Base58Check address
	ch, _, _, ok, err := classifyCryptoAddress("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t")
	if err != nil || ch != "TRON" || !ok {
		t.Fatalf("TRON validation failed: ch=%s ok=%v err=%v", ch, ok, err)
	}
	// Corrupted TRON Base58Check address
	if _, _, _, _, err := classifyCryptoAddress("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6X"); err == nil {
		t.Fatal("corrupted TRON Base58Check address should fail")
	}
	// Valid ETH address
	ch, _, _, ok, err = classifyCryptoAddress("0xd90e2f925da726b50c4ed8d0fb90ad053324f31b")
	if err != nil || ch != "ETH" || !ok {
		t.Fatalf("ETH validation failed: ch=%s ok=%v err=%v", ch, ok, err)
	}
	// Valid BTC Bech32 and legacy P2PKH addresses
	ch, _, _, ok, err = classifyCryptoAddress("bc1qgdjqv0av3q56jvd82tkdjpy7gdp9ut8tlqmgrpmv24sq90ecnvqqjwvw97")
	if err != nil || ch != "BTC" || !ok {
		t.Fatalf("BTC Bech32 validation failed: ch=%s ok=%v err=%v", ch, ok, err)
	}
	ch, _, _, ok, err = classifyCryptoAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
	if err != nil || ch != "BTC" || !ok {
		t.Fatalf("BTC P2PKH validation failed: ch=%s ok=%v err=%v", ch, ok, err)
	}
}

func TestBINValidationAndLuhn(t *testing.T) {
	if s := detectPaymentSchemeByDigits("220220"); !strings.Contains(s, "MIR") {
		t.Fatalf("detectPaymentSchemeByDigits(220220) = %q, want MIR", s)
	}
	if s := detectPaymentSchemeByDigits("424242"); s != "VISA" {
		t.Fatalf("detectPaymentSchemeByDigits(424242) = %q, want VISA", s)
	}
	if !checkLuhnMod10("4242424242424242") {
		t.Fatal("expected valid Luhn test card 4242424242424242 to pass")
	}
	if checkLuhnMod10("4242424242424243") {
		t.Fatal("expected invalid Luhn test card 4242424242424243 to fail")
	}
	if checkLuhnMod10("12345") {
		t.Fatal("expected short digit string to fail Luhn check")
	}
}

func TestResolveExportDirXDGAndEnv(t *testing.T) {
	tmp := t.TempDir()
	fakeHome := filepath.Join(tmp, "fakehome")
	cfgHome := filepath.Join(fakeHome, ".config")
	if err := os.MkdirAll(cfgHome, 0o700); err != nil {
		t.Fatal(err)
	}

	// Redirect home lookup without touching real user directories.
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv("XDG_CONFIG_HOME", cfgHome)

	// 1. $SONDE_EXPORT_DIR takes top priority and is created if missing.
	customExport := filepath.Join(tmp, "sonde-out")
	t.Setenv("SONDE_EXPORT_DIR", customExport)
	t.Setenv("XDG_DOWNLOAD_DIR", "")
	if got := resolveExportDir(); got != customExport {
		t.Fatalf("SONDE_EXPORT_DIR: got %q, want %q", got, customExport)
	}
	if !isExistingDir(customExport) {
		t.Fatalf("expected SONDE_EXPORT_DIR %q to be created", customExport)
	}

	// 2. $XDG_DOWNLOAD_DIR is used when SONDE_EXPORT_DIR is unset and directory exists.
	xdgDir := filepath.Join(tmp, "xdg-dl")
	if err := os.MkdirAll(xdgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SONDE_EXPORT_DIR", "")
	t.Setenv("XDG_DOWNLOAD_DIR", xdgDir)
	if got := resolveExportDir(); got != xdgDir {
		t.Fatalf("XDG_DOWNLOAD_DIR: got %q, want %q", got, xdgDir)
	}

	// 3. user-dirs.dirs with $HOME expansion when env vars are unset.
	cfgDL := filepath.Join(fakeHome, "custom-downloads")
	if err := os.MkdirAll(cfgDL, 0o700); err != nil {
		t.Fatal(err)
	}
	userDirs := "# comment\nXDG_DOWNLOAD_DIR=\"$HOME/custom-downloads\"\n"
	if err := os.WriteFile(filepath.Join(cfgHome, "user-dirs.dirs"), []byte(userDirs), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_DOWNLOAD_DIR", "")
	if got := resolveExportDir(); got != filepath.Clean(cfgDL) {
		t.Fatalf("user-dirs.dirs: got %q, want %q", got, filepath.Clean(cfgDL))
	}

	// Verify capitalized Downloads was never created inside fakeHome.
	if _, err := os.Stat(filepath.Join(fakeHome, "Downloads")); !os.IsNotExist(err) {
		t.Fatal("resolveExportDir must never create ~/Downloads")
	}
}

func TestFailClosedOPSECGuard(t *testing.T) {
	// Unreachable explicit proxy must fail closed even when strict=false.
	proxy, err := ResolveAnonymityTunnel(false, "socks5h://127.0.0.1:1", false, false)
	if err == nil || proxy != nil {
		t.Fatalf("expected fail-closed error for unreachable proxy, got proxy=%v err=%v", proxy, err)
	}
	var ae *AnonymityError
	if !errors.As(err, &ae) {
		t.Fatalf("expected *AnonymityError, got %T: %v", err, err)
	}

	// Explicit --direct always returns (nil, nil) without failing.
	dp, derr := ResolveAnonymityTunnel(false, "", true, true)
	if derr != nil || dp != nil {
		t.Fatalf("expected direct (nil, nil), got proxy=%v err=%v", dp, derr)
	}

	// ResolveTorProxy must either find an active Tor SOCKS5 port or fail closed (never nil, nil).
	torProxy, torErr := ResolveTorProxy()
	if torErr == nil && torProxy == nil {
		t.Fatal("ResolveTorProxy must never return (nil, nil) direct fallback")
	}
	if torErr != nil && !errors.As(torErr, &ae) {
		t.Fatalf("expected *AnonymityError from ResolveTorProxy, got %T: %v", torErr, torErr)
	}

	// Strict mode flag and SONDE_STRICT env parsing.
	t.Setenv("SONDE_STRICT", "")
	if cfg, err := parseCLI([]string{"--strict", "example.com"}); err != nil || !cfg.Strict {
		t.Fatalf("expected --strict to set Strict=true, got %+v err=%v", cfg, err)
	}
	if cfg, err := parseCLI([]string{"--fail-closed", "example.com"}); err != nil || !cfg.Strict {
		t.Fatalf("expected --fail-closed to set Strict=true, got %+v err=%v", cfg, err)
	}
	t.Setenv("SONDE_STRICT", "1")
	if cfg, err := parseCLI([]string{"example.com"}); err != nil || !cfg.Strict {
		t.Fatalf("expected SONDE_STRICT=1 to set Strict=true, got %+v err=%v", cfg, err)
	}

	// Clear proxy env vars so strict-mode auto-discovery fallback is verified deterministically when no local port is open.
	for _, k := range []string{"ALL_PROXY", "all_proxy", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		t.Setenv(k, "")
	}
	hasLocalProxy := false
	for _, cand := range commonLocalSocksPorts {
		if ProbeSOCKS5Port("127.0.0.1", cand.Port, 150*time.Millisecond) {
			hasLocalProxy = true
			break
		}
	}
	if !hasLocalProxy {
		if sp, serr := ResolveAnonymityTunnel(false, "", false, true); serr == nil || sp != nil || !errors.As(serr, &ae) {
			t.Fatalf("expected strict AnonymityError with no local proxy, got proxy=%v err=%v", sp, serr)
		}
		if ap, aerr := ResolveAnonymityTunnel(false, "", false, false); aerr != nil || ap != nil {
			t.Fatalf("expected default direct fallback (nil, nil) with no local proxy, got proxy=%v err=%v", ap, aerr)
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

		var greetHdr [2]byte
		if _, err := io.ReadFull(conn, greetHdr[:]); err != nil {
			resCh <- socksResult{err: err}
			return
		}
		methods := make([]byte, int(greetHdr[1]))
		if _, err := io.ReadFull(conn, methods); err != nil {
			resCh <- socksResult{err: err}
			return
		}
		// Reply: SOCKS5, no authentication required.
		if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
			resCh <- socksResult{err: err}
			return
		}

		var reqHdr [4]byte
		if _, err := io.ReadFull(conn, reqHdr[:]); err != nil {
			resCh <- socksResult{err: err}
			return
		}
		res := socksResult{greetingVer: greetHdr[0], atyp: reqHdr[3]}
		if reqHdr[3] == 0x03 {
			var lenBuf [1]byte
			if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
				res.err = err
				resCh <- res
				return
			}
			hostBuf := make([]byte, int(lenBuf[0]))
			if _, err := io.ReadFull(conn, hostBuf); err != nil {
				res.err = err
				resCh <- res
				return
			}
			res.host = string(hostBuf)
		}
		var portBuf [2]byte
		if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
			res.err = err
			resCh <- res
			return
		}
		res.port = binary.BigEndian.Uint16(portBuf[:])
		resCh <- res

		// Reply: succeeded, bound IPv4 0.0.0.0:0.
		if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			return
		}
		// Drain HTTP request headers minimally before sending mock response.
		buf := make([]byte, 1024)
		_, _ = conn.Read(buf)
		mockResp := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 14\r\nConnection: close\r\n\r\nsocks5h-ok-dns"
		_, _ = conn.Write([]byte(mockResp))
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	proxy := &ProxyConfig{
		Scheme: "socks5h",
		Host:   "127.0.0.1",
		Port:   tcpAddr.Port,
		Label:  "Loopback Test SOCKS5h",
	}
	client := NewHTTPClient(proxy, 5*time.Second, false, false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	status, body, _, err := FetchBytes(ctx, client, "http://test.invalid.example/probe", nil, 4096)
	if err != nil {
		t.Fatalf("SOCKS5h FetchBytes error: %v", err)
	}
	if status != http.StatusOK || string(body) != "socks5h-ok-dns" {
		t.Fatalf("unexpected mock response: status=%d body=%q", status, string(body))
	}

	got := <-resCh
	if got.err != nil {
		t.Fatalf("mock SOCKS5 server error: %v", got.err)
	}
	if got.greetingVer != 0x05 {
		t.Fatalf("SOCKS greeting version = 0x%02x, want 0x05", got.greetingVer)
	}
	if got.atyp != 0x03 {
		t.Fatalf("SOCKS5 CONNECT ATYP = 0x%02x, want 0x03 (remote DNS domain name, no local DNS leak)", got.atyp)
	}
	if got.host != "test.invalid.example" || got.port != 80 {
		t.Fatalf("SOCKS5 CONNECT target = %s:%d, want test.invalid.example:80", got.host, got.port)
	}
}

func TestFileForensicsELFPEAndMachO(t *testing.T) {
	checkBinary := func(t *testing.T, label, path, wantFormatSubstr, wantMetaKey string) {
		t.Helper()
		rep, err := InspectLocalFileForensics(path)
		if err != nil {
			t.Fatalf("%s InspectLocalFileForensics(%q) error: %v", label, path, err)
		}
		if !strings.Contains(rep.DetectedFormat, wantFormatSubstr) {
			t.Fatalf("%s format = %q, want substring %q", label, rep.DetectedFormat, wantFormatSubstr)
		}
		if len(rep.SHA256) != 64 || len(rep.MD5) != 32 || len(rep.SHA1) != 40 {
			t.Fatalf("%s invalid hashes: md5=%q sha1=%q sha256=%q", label, rep.MD5, rep.SHA1, rep.SHA256)
		}
		if rep.EntropyBPB <= 0 || rep.EntropyBPB > 8.0 {
			t.Fatalf("%s invalid entropy: %f", label, rep.EntropyBPB)
		}
		if wantMetaKey != "" && rep.MetaMap[wantMetaKey] == "" {
			t.Fatalf("%s missing expected metadata key %q (got keys: %v)", label, wantMetaKey, rep.MetaMap)
		}
	}

	// Always inspect current executable (ELF on Linux, PE on Windows, Mach-O on macOS).
	selfBin, err := os.Executable()
	if err == nil && selfBin != "" {
		rep, rerr := InspectLocalFileForensics(selfBin)
		if rerr != nil {
			t.Fatalf("InspectLocalFileForensics(os.Executable=%q) error: %v", selfBin, rerr)
		}
		if len(rep.SHA256) != 64 || rep.EntropyBPB <= 0 || rep.DetectedFormat == "" {
			t.Fatalf("unexpected self-binary forensics report: format=%q sha256=%q entropy=%f", rep.DetectedFormat, rep.SHA256, rep.EntropyBPB)
		}
	}

	fixtures := []struct {
		env     string
		label   string
		fmtSub  string
		metaKey string
	}{
		{"SONDE_TEST_ELF", "ELF", "ELF", "ELF Sections"},
		{"SONDE_TEST_PE", "PE", "PE / MZ", "PE Sections"},
		{"SONDE_TEST_MACHO", "Mach-O", "Mach-O", "Mach-O Sections"},
	}
	for _, fx := range fixtures {
		p := strings.TrimSpace(os.Getenv(fx.env))
		if p == "" {
			continue
		}
		t.Run(fx.label, func(t *testing.T) {
			checkBinary(t, fx.label, p, fx.fmtSub, fx.metaKey)
		})
	}
}

func TestURLTableCellFormattingAndOSC8(t *testing.T) {
	longURL := "https://example.com/very/long/path/segment/for/testing/osc8/hyperlink/truncation"

	// With ANSI enabled: single line + OSC 8 sequence.
	stANSI := Styler{NoColor: false}
	linesANSI := formatTableCell(stANSI, longURL, 28)
	if len(linesANSI) != 1 {
		t.Fatalf("expected single-line URL cell with ANSI, got %d lines: %q", len(linesANSI), linesANSI)
	}
	if !strings.Contains(linesANSI[0], "\x1b]8;;"+longURL+"\x1b\\") {
		t.Fatalf("expected OSC 8 hyperlink sequence in %q", linesANSI[0])
	}
	if !strings.Contains(StripANSI(linesANSI[0]), "…") {
		t.Fatalf("expected ellipsis in truncated URL cell: %q", StripANSI(linesANSI[0]))
	}

	// With NoColor: single line + plain ellipsis, no OSC 8 escape sequence.
	stPlain := Styler{NoColor: true}
	linesPlain := formatTableCell(stPlain, longURL, 28)
	if len(linesPlain) != 1 {
		t.Fatalf("expected single-line URL cell without ANSI, got %d lines: %q", len(linesPlain), linesPlain)
	}
	if strings.Contains(linesPlain[0], "\x1b]8;;") {
		t.Fatalf("unexpected OSC 8 escape when NoColor=true: %q", linesPlain[0])
	}
	if !strings.Contains(linesPlain[0], "…") {
		t.Fatalf("expected plain ellipsis in truncated URL cell: %q", linesPlain[0])
	}
}

func TestLocalPathDetectionCrossPlatform(t *testing.T) {
	mustMatch := []string{
		"/tmp/a",
		"./a",
		"../a",
		"~/a",
		`C:\foo\bar.exe`,
		`D:/foo.pdf`,
		`.\rel.bin`,
		`~\doc.pdf`,
		`\\server\share\file`,
	}
	for _, s := range mustMatch {
		if !looksLikeLocalPath(s) {
			t.Fatalf("looksLikeLocalPath(%q) = false, want true", s)
		}
	}

	mustNotMatch := []string{
		"torvalds/linux",
		"https://example.com/a/b",
		"http://example.com",
		"example.com",
		"user@example.org",
		"",
		"C:",
		"CVE-2024-3094",
	}
	for _, s := range mustNotMatch {
		if looksLikeLocalPath(s) {
			t.Fatalf("looksLikeLocalPath(%q) = true, want false", s)
		}
	}
}

func TestDetectSystemVPNInterfaceDoesNotPanic(t *testing.T) {
	_, _ = DetectSystemVPNInterface()
}

func TestDetectSystemTimezoneNonEmpty(t *testing.T) {
	tz := strings.TrimSpace(detectSystemTimezone())
	if tz == "" {
		t.Fatal("detectSystemTimezone() returned empty string")
	}
}
