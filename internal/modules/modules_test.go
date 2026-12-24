package modules

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestTokenForensicsComprehensive(t *testing.T) {
	// AWS AKIA -> exact 12-digit Account ID
	acc, ok := decodeAWSAccountIDFromKeyID("AKIAIOSFODNN7EXAMPLE")
	if !ok || acc != "581039954779" {
		t.Fatalf("AWS Account ID decode failed: ok=%v acc=%q", ok, acc)
	}
	awsRep, err := InspectTokenOffline("AKIAIOSFODNN7EXAMPLE")
	if err != nil || !strings.Contains(awsRep.DetectedType, "AWS") || awsRep.MetaMap["Extracted AWS Account ID"] != "581039954779" {
		t.Fatalf("unexpected AWS token report: %+v err=%v", awsRep, err)
	}

	// Fake GitHub token fails CRC32 check
	if verifyGitHubTokenCRC32("ghp_123456789012345678901234567890123456") {
		t.Fatal("expected fake GitHub token to fail CRC32")
	}

	// JWT with alg=none -> CRITICAL severity
	jwtNone := "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJyb290In0."
	jwtRep, err := InspectTokenOffline(jwtNone)
	if err != nil || jwtRep.Severity != "CRITICAL" || !strings.Contains(jwtRep.DecodedPayload, "admin") {
		t.Fatalf("unexpected JWT report: severity=%s payload=%s err=%v", jwtRep.Severity, jwtRep.DecodedPayload, err)
	}

	// Discord token -> Snowflake ID & creation date extraction
	discordID := base64.RawStdEncoding.EncodeToString([]byte("175928847299117063"))
	discordTok := discordID + ".X9aBcD.abcdefghijklmnopqrstuvwxyz12345"
	discRep, err := InspectTokenOffline(discordTok)
	if err != nil || !strings.Contains(discRep.DetectedType, "Discord") || !strings.Contains(fmt.Sprint(discRep.MetaMap), "175928847299117063") {
		t.Fatalf("unexpected Discord token report: type=%q meta=%v err=%v", discRep.DetectedType, discRep.MetaMap, err)
	}

	// Self-signed X.509 PEM certificate
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "sonde-test.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	pemCert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	certRep, err := InspectTokenOffline(pemCert)
	if err != nil || !strings.Contains(certRep.DetectedType, "X.509") || !strings.Contains(certRep.MetaMap["Subject"], "sonde-test.example") {
		t.Fatalf("unexpected X.509 PEM report: type=%q meta=%v err=%v", certRep.DetectedType, certRep.MetaMap, err)
	}

	// PEM Private Key block -> CRITICAL
	keyDER, _ := x509.MarshalECPrivateKey(priv)
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	keyRep, err := InspectTokenOffline(pemKey)
	if err != nil || keyRep.Severity != "CRITICAL" {
		t.Fatalf("expected CRITICAL for private key PEM, got severity=%q err=%v", keyRep.Severity, err)
	}
}

func TestPassHIBPPaddingFilterAndStrength(t *testing.T) {
	pw := "SondeTestPass!2026"
	sum := sha1.Sum([]byte(pw))
	hexSHA1 := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix5 := hexSHA1[:5]
	suffix35 := hexSHA1[5:]

	// First test: server returns real breach count (42) alongside padded :0 decoys.
	var gotPath, gotPadding string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotPadding = r.Header.Get("Add-Padding")
		fmt.Fprintf(w, "00000000000000000000000000000000001:0\r\n%s:42\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n", suffix35)
	}))
	defer srv.Close()

	origBase := hibpRangeBaseURL
	hibpRangeBaseURL = srv.URL + "/range/"
	defer func() { hibpRangeBaseURL = origBase }()

	rep, err := RunPassCheck(context.Background(), pw, nil, 5*time.Second)
	if err != nil {
		t.Fatalf("RunPassCheck error: %v", err)
	}
	if gotPath != "/range/"+prefix5 {
		t.Fatalf("HIBP request path = %q, want %q (only 5-hex prefix allowed)", gotPath, "/range/"+prefix5)
	}
	if gotPadding != "true" {
		t.Fatalf("Add-Padding header = %q, want 'true'", gotPadding)
	}
	if !rep.HIBPChecked || rep.HIBPLeakCount != 42 {
		t.Fatalf("expected pwned count 42, got checked=%v count=%d", rep.HIBPChecked, rep.HIBPLeakCount)
	}

	// Second test: server returns our suffix with :0 (HIBP padding decoy) -> must NOT count as pwned!
	srvDecoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s:0\r\n", suffix35)
	}))
	defer srvDecoy.Close()
	hibpRangeBaseURL = srvDecoy.URL + "/range/"

	repDecoy, err := RunPassCheck(context.Background(), pw, nil, 5*time.Second)
	if err != nil {
		t.Fatalf("RunPassCheck decoy error: %v", err)
	}
	if !repDecoy.HIBPChecked || repDecoy.HIBPLeakCount != 0 {
		t.Fatalf("padded :0 row must be ignored, got count=%d", repDecoy.HIBPLeakCount)
	}

	// Offline weakness heuristics (keyboard walk + short length).
	bits, _, findings := evaluatePasswordEntropy("qwerty123")
	if bits >= 60 || len(findings) == 0 {
		t.Fatalf("expected weak rating and findings for qwerty123, got bits=%.1f findings=%v", bits, findings)
	}
}

func TestPhoneOfflineParsingAndSequentialSections(t *testing.T) {
	r1, err := ParsePhoneOffline("8 (913) 777-11-22")
	if err != nil {
		t.Fatal(err)
	}
	if r1.E164 != "+79137771122" || r1.ISO2 != "RU" || !strings.Contains(r1.Carrier, "MTS") {
		t.Fatalf("unexpected RU phone parse: %+v", r1)
	}

	// Empty AntifraudFlags must render sequential [01], [02] with no [03] jump.
	if len(r1.AntifraudFlags) != 0 {
		t.Fatalf("expected no antifraud flags for standard RU MTS number, got %v", r1.AntifraudFlags)
	}
	var buf bytes.Buffer
	RenderPhoneReport(&buf, r1, true)
	out := buf.String()
	if !strings.Contains(out, "[01]") || !strings.Contains(out, "[02]") || strings.Contains(out, "[03]") {
		t.Fatalf("expected sequential [01] and [02] without [03]:\n%s", out)
	}

	r2, err := ParsePhoneOffline("+7 701 555 44 33")
	if err != nil || r2.ISO2 != "KZ" {
		t.Fatalf("expected KZ for +7701, got: %+v err=%v", r2, err)
	}

	r3, err := ParsePhoneOffline("+888 0111 2233")
	if err != nil || r3.ISO2 != "ANON" {
		t.Fatalf("expected Telegram ANON +888, got: %+v err=%v", r3, err)
	}

	r4, err := ParsePhoneOffline("+1 (800) 555-0199")
	if err != nil || r4.ISO2 != "US/CA" || r4.LineType != "TOLL_FREE" || len(r4.AntifraudFlags) == 0 {
		t.Fatalf("expected US/CA TOLL_FREE with antifraud note, got: %+v err=%v", r4, err)
	}
	var buf4 bytes.Buffer
	RenderPhoneReport(&buf4, r4, true)
	if !strings.Contains(buf4.String(), "[01]") || !strings.Contains(buf4.String(), "[02]") || !strings.Contains(buf4.String(), "[03]") {
		t.Fatalf("expected [01], [02], [03] when antifraud flags are present:\n%s", buf4.String())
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
	ch, _, _, ok, err := classifyCryptoAddress("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t")
	if err != nil || ch != "TRON" || !ok {
		t.Fatalf("TRON validation failed: ch=%s ok=%v err=%v", ch, ok, err)
	}
	if _, _, _, _, err := classifyCryptoAddress("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6X"); err == nil {
		t.Fatal("corrupted TRON Base58Check address should fail")
	}
	if ch, _, _, ok, err := classifyCryptoAddress("0xd90e2f925da726b50c4ed8d0fb90ad053324f31b"); err != nil || ch != "ETH" || !ok {
		t.Fatalf("ETH validation failed: ch=%s ok=%v err=%v", ch, ok, err)
	}
	if ch, _, _, ok, err := classifyCryptoAddress("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"); err != nil || ch != "BTC" || !ok {
		t.Fatalf("BTC Base58Check validation failed: ch=%s ok=%v err=%v", ch, ok, err)
	}
}

func TestBINOfflineAndLuhn(t *testing.T) {
	if !checkLuhnMod10("4242424242424242") {
		t.Fatal("expected valid Luhn test card to pass")
	}
	if checkLuhnMod10("4242424242424243") {
		t.Fatal("expected invalid Luhn check digit to fail")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	deadProxy := &ProxyConfig{Scheme: "socks5h", Host: "127.0.0.1", Port: 1}

	rep, err := RunBINCheck(ctx, "220220", deadProxy, time.Second)
	if err != nil {
		t.Fatalf("RunBINCheck(220220) error: %v", err)
	}
	if !strings.EqualFold(rep.Scheme, "Mir") || !strings.Contains(rep.IssuerBank, "Sberbank") {
		t.Fatalf("expected Mir / Sberbank, got scheme=%q issuer=%q", rep.Scheme, rep.IssuerBank)
	}

	repPAN, err := RunBINCheck(ctx, "4242 4242 4242 4242", deadProxy, time.Second)
	if err != nil {
		t.Fatalf("RunBINCheck(full PAN) error: %v", err)
	}
	if !strings.EqualFold(repPAN.Scheme, "Visa") || !repPAN.LuhnChecked || !repPAN.LuhnValid || !strings.Contains(repPAN.MaskedInput, "•") && !strings.Contains(repPAN.MaskedInput, "*") {
		t.Fatalf("unexpected PAN report: %+v", repPAN)
	}
}

func TestIOCOfflineMACAnalysis(t *testing.T) {
	rep, err := RunIOCIntel(context.Background(), "00:50:56:c0:00:08", nil, 2*time.Second)
	if err != nil {
		t.Fatalf("RunIOCIntel(MAC) error: %v", err)
	}
	if rep.Kind != "MAC" || !strings.Contains(strings.ToLower(rep.Headline), "vmware") {
		t.Fatalf("expected VMware MAC detection, got kind=%q headline=%q", rep.Kind, rep.Headline)
	}

	// Locally administered (randomized) MAC has bit 1 of first octet set (0x02).
	repLAA, err := RunIOCIntel(context.Background(), "02:aa:bb:cc:dd:ee", nil, 2*time.Second)
	if err != nil {
		t.Fatalf("RunIOCIntel(LAA MAC) error: %v", err)
	}
	if repLAA.Kind != "MAC" || !strings.Contains(strings.ToLower(repLAA.Headline+" "+fmt.Sprint(repLAA.Fields)), "random") {
		t.Fatalf("expected randomized LAA MAC detection, got headline=%q fields=%v", repLAA.Headline, repLAA.Fields)
	}
}

func TestFileForensicsELFPEAndMachOAndDocs(t *testing.T) {
	// Always verify against current test executable (ELF on Linux, PE on Windows, Mach-O on macOS).
	if selfBin, err := os.Executable(); err == nil && selfBin != "" {
		rep, err := InspectLocalFileForensics(selfBin)
		if err != nil {
			t.Fatalf("InspectLocalFileForensics(selfBin) error: %v", err)
		}
		if len(rep.SHA256) != 64 || rep.EntropyBPB <= 0 {
			t.Fatalf("invalid hashes/entropy: sha256=%q entropy=%v", rep.SHA256, rep.EntropyBPB)
		}
		switch runtime.GOOS {
		case "linux":
			if !strings.Contains(rep.DetectedFormat, "ELF") || rep.MetaMap["ELF Sections"] == "" {
				t.Fatalf("expected ELF format/sections, got fmt=%q meta=%v", rep.DetectedFormat, rep.MetaMap)
			}
		case "windows":
			if !strings.Contains(rep.DetectedFormat, "PE") || rep.MetaMap["PE Sections"] == "" {
				t.Fatalf("expected PE format/sections, got fmt=%q meta=%v", rep.DetectedFormat, rep.MetaMap)
			}
		case "darwin":
			if !strings.Contains(rep.DetectedFormat, "Mach-O") {
				t.Fatalf("expected Mach-O format, got fmt=%q", rep.DetectedFormat)
			}
		}
	}

	// Synthetic PDF with /Author, /OpenAction alert, embedded URL & email.
	tmp := t.TempDir()
	pdfPath := filepath.Join(tmp, "sample.pdf")
	pdfData := "%PDF-1.7\n/Author (Alice Analyst)\n/Creator (SondeTest)\n/OpenAction << /S /JavaScript >>\nhttps://audit.example.org/drop alice@example.org 203.0.113.42\n%%EOF\n"
	if err := os.WriteFile(pdfPath, []byte(pdfData), 0o600); err != nil {
		t.Fatal(err)
	}
	pdfRep, err := InspectLocalFileForensics(pdfPath)
	if err != nil {
		t.Fatalf("PDF forensics error: %v", err)
	}
	if !strings.Contains(pdfRep.DetectedFormat, "PDF") || pdfRep.MetaMap["PDF Author"] != "Alice Analyst" || len(pdfRep.SecretAlerts) == 0 {
		t.Fatalf("unexpected PDF report: fmt=%q meta=%v alerts=%v", pdfRep.DetectedFormat, pdfRep.MetaMap, pdfRep.SecretAlerts)
	}
	if len(pdfRep.EmbeddedURLs) == 0 || len(pdfRep.EmbeddedEmails) == 0 || len(pdfRep.EmbeddedIPs) == 0 {
		t.Fatalf("expected embedded IOCs in PDF, got urls=%v emails=%v ips=%v", pdfRep.EmbeddedURLs, pdfRep.EmbeddedEmails, pdfRep.EmbeddedIPs)
	}

	// Synthetic OOXML ZIP with docProps/core.xml creator.
	zipPath := filepath.Join(tmp, "doc.docx")
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	w, err := zw.Create("docProps/core.xml")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(`<cp:coreProperties><dc:creator>Bob Forensic</dc:creator></cp:coreProperties>`))
	_ = zw.Close()
	if err := os.WriteFile(zipPath, zb.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	zipRep, err := InspectLocalFileForensics(zipPath)
	if err != nil {
		t.Fatalf("ZIP forensics error: %v", err)
	}
	if zipRep.MetaMap["OOXML Author / App"] != "Bob Forensic" {
		t.Fatalf("expected OOXML creator 'Bob Forensic', got meta=%v", zipRep.MetaMap)
	}

	// Optional cross-compiled ELF / PE / Mach-O fixtures passed by QA/CI.
	for _, tc := range []struct {
		envVar     string
		wantFormat string
		wantKey    string
	}{
		{"SONDE_TEST_ELF", "ELF", "ELF Sections"},
		{"SONDE_TEST_PE", "PE", "PE Sections"},
		{"SONDE_TEST_MACHO", "Mach-O", "Mach-O CPU / Type"},
	} {
		p := os.Getenv(tc.envVar)
		if p == "" {
			continue
		}
		t.Run(tc.envVar, func(t *testing.T) {
			rep, err := InspectLocalFileForensics(p)
			if err != nil {
				t.Fatalf("InspectLocalFileForensics(%q) error: %v", p, err)
			}
			if !strings.Contains(rep.DetectedFormat, tc.wantFormat) || rep.MetaMap[tc.wantKey] == "" {
				t.Fatalf("fixture %s: fmt=%q meta=%v", tc.envVar, rep.DetectedFormat, rep.MetaMap)
			}
		})
	}
}
