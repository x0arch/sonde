package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"math/big"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// ---------------------------------------------------------------------------
// PASS & TOKEN FORENSICS
// 1) pass  — Password audit via Have I Been Pwned (k-Anonymity SHA-1 prefix-5 + Add-Padding: true)
//            plus cryptographic strength, entropy, and crack-time estimation.
// 2) token — Offline forensic dissection of tokens, secrets, keys, and certificates
//            (JWT, AWS AKIA->AccountID, Discord->Snowflake Creation Date, Telegram Bot,
//             GitHub CRC32 check, Stripe, OpenAI, Anthropic, Slack, Google AIza, SSH, PGP,
//             X.509 PEM, WIF/Hex Private Key, UUIDv1/v7, ULID, MongoDB ObjectID).
// ---------------------------------------------------------------------------

// sha1OpenPGPv4KeyID computes the standard RFC 4880 Section 12.2 v4 key ID (SHA-1) for mod_git.go.
func sha1OpenPGPv4KeyID(pubPkt []byte) string {
	h := sha1.New()
	var hdr [3]byte
	hdr[0] = 0x99
	binary.BigEndian.PutUint16(hdr[1:3], uint16(len(pubPkt)))
	_, _ = h.Write(hdr[:])
	_, _ = h.Write(pubPkt)
	sum := h.Sum(nil)
	return strings.ToUpper(hex.EncodeToString(sum[len(sum)-8:]))
}

type PassStrengthReport struct {
	MaskedPreview    string   `json:"masked_preview"`
	LengthRunes      int      `json:"length"`
	SHA1Prefix5      string   `json:"sha1_k_anonymity_prefix"`
	HIBPChecked      bool     `json:"hibp_checked"`
	HIBPLeakCount    int64    `json:"hibp_breach_count"`
	HIBPError        string   `json:"hibp_error,omitempty"`
	EntropyBits      float64  `json:"effective_entropy_bits"`
	CharsetPool      int      `json:"charset_pool_size"`
	StrengthGrade    string   `json:"strength_grade"` // CRITICAL | WEAK | MODERATE | STRONG | FORTRESS
	CrackOnline100ps string   `json:"crack_time_online_throttled"`
	CrackBcrypt50k   string   `json:"crack_time_slow_kdf_argon2_bcrypt"`
	CrackGPU150GH    string   `json:"crack_time_fast_hash_8x4090"`
	WeaknessFindings []string `json:"weakness_findings,omitempty"`
	TunnelMode       string   `json:"tunnel_mode"`
	TimestampUTC     string   `json:"timestamp_utc"`
}

func maskSecretString(s string) string {
	r := []rune(s)
	n := len(r)
	if n == 0 {
		return ""
	}
	if n <= 4 {
		return strings.Repeat("•", n)
	}
	if n <= 10 {
		return string(r[:1]) + strings.Repeat("•", n-2) + string(r[n-1:])
	}
	return string(r[:3]) + strings.Repeat("•", minInt(12, n-6)) + string(r[n-3:]) + fmt.Sprintf(" (len:%d)", n)
}

var commonWeakRoots = []string{
	"password", "passw0rd", "qwerty", "123456", "12345678", "111111", "admin",
	"welcome", "letmein", "monkey", "dragon", "baseball", "football", "iloveyou",
	"master", "sunshine", "ashley", "bailey", "shadow", "superman", "qazwsx",
	"1q2w3e4r", "1qaz2wsx", "zaq12wsx", "trustno1", "bitcoin", "crypto", "secret",
	"root", "toor", "postgres", "docker", "linux", "archlinux", "kali", "hacker",
}

var keyboardWalks = []string{
	"qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "0987654321",
	"1qaz2wsx", "qazwsxedc",
	// Russian JCUKEN keyboard rows (escaped to keep source ASCII-clean)
	"\u0439\u0446\u0443\u043a\u0435\u043d\u0433\u0448\u0449\u0437",
	"\u0444\u044b\u0432\u0430\u043f\u0440\u043e\u043b\u0434\u0436",
	"\u044f\u0447\u0441\u043c\u0438\u0442\u044c\u0431\u044e",
}

func formatCrackDuration(seconds float64) string {
	switch {
	case seconds < 0.001:
		return "instant (< 1 ms)"
	case seconds < 1:
		return fmt.Sprintf("%.0f ms", seconds*1000)
	case seconds < 60:
		return fmt.Sprintf("%.1f sec", seconds)
	case seconds < 3600:
		return fmt.Sprintf("%.1f min", seconds/60)
	case seconds < 86400:
		return fmt.Sprintf("%.1f hr", seconds/3600)
	case seconds < 86400*365:
		return fmt.Sprintf("%.1f days", seconds/86400)
	case seconds < 86400*365*1000:
		return fmt.Sprintf("%.1f yr", seconds/(86400*365))
	case seconds < 86400*365*1e9:
		return fmt.Sprintf("%.2e yr", seconds/(86400*365))
	default:
		return "> 10^9 yr (infeasible by brute force)"
	}
}

func evaluatePasswordEntropy(pw string) (bits float64, pool int, findings []string) {
	runes := []rune(pw)
	n := len(runes)
	if n == 0 {
		return 0, 0, []string{"Empty password"}
	}

	var hasLow, hasUp, hasDig, hasSym, hasUni bool
	freq := map[rune]int{}
	for _, r := range runes {
		freq[r]++
		switch {
		case r >= 'a' && r <= 'z':
			hasLow = true
		case r >= 'A' && r <= 'Z':
			hasUp = true
		case r >= '0' && r <= '9':
			hasDig = true
		case r < 128 && (unicode.IsPunct(r) || unicode.IsSymbol(r) || r == ' '):
			hasSym = true
		default:
			hasUni = true
		}
	}
	if hasLow {
		pool += 26
	}
	if hasUp {
		pool += 26
	}
	if hasDig {
		pool += 10
	}
	if hasSym {
		pool += 33
	}
	if hasUni {
		pool += 66
	}
	if pool == 0 {
		pool = 26
	}

	// Base combinatorial entropy adjusted for repeated characters
	uniqRatio := float64(len(freq)) / float64(n)
	effLen := float64(n) * (0.45 + 0.55*uniqRatio)
	bits = effLen * math.Log2(float64(pool))

	low := strings.ToLower(pw)
	deleet := strings.NewReplacer("@", "a", "4", "a", "0", "o", "1", "i", "!", "i", "3", "e", "$", "s", "5", "s", "7", "t").Replace(low)

	for _, root := range commonWeakRoots {
		if strings.Contains(low, root) || strings.Contains(deleet, root) {
			findings = append(findings, fmt.Sprintf("Contains common dictionary word '%s' (vulnerable to Hashcat hybrid rules)", root))
			bits -= 18
			break
		}
	}
	for _, kw := range keyboardWalks {
		kwRunes := []rune(kw)
		for l := 4; l <= len(kwRunes); l++ {
			for start := 0; start+l <= len(kwRunes); start++ {
				sub := string(kwRunes[start : start+l])
				if strings.Contains(low, sub) {
					findings = append(findings, fmt.Sprintf("Keyboard walk sequence detected: '%s'", sub))
					bits -= 12
					goto doneWalk
				}
			}
		}
	}
doneWalk:
	if regexp.MustCompile(`(19[5-9]\d|20[0-3]\d)`).MatchString(pw) {
		findings = append(findings, "Contains a year pattern (1950..2039) — tested early by mask attacks")
		bits -= 8
	}
	if len(freq) <= 2 && n >= 4 {
		findings = append(findings, "Extremely low character diversity (only 1-2 unique characters repeated)")
		bits = math.Min(bits, 10)
	}
	if n < 10 {
		findings = append(findings, fmt.Sprintf("Insufficient length (%d chars; >= 14 chars or a passphrase is recommended)", n))
	}
	if bits < 4 {
		bits = 4
	}
	bits = math.Round(bits*10) / 10
	return bits, pool, findings
}

func RunPassCheck(ctx context.Context, password string, proxy *ProxyConfig, timeout time.Duration) (PassStrengthReport, error) {
	if password == "" {
		return PassStrengthReport{}, fmt.Errorf("empty password")
	}
	tunnelDesc := "Direct (--direct)"
	if proxy != nil {
		tunnelDesc = proxy.DisplayURL()
	}

	sum := sha1.Sum([]byte(password))
	fullHex := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix5 := fullHex[:5]
	suffix35 := fullHex[5:]

	bits, pool, findings := evaluatePasswordEntropy(password)

	rep := PassStrengthReport{
		MaskedPreview:    maskSecretString(password),
		LengthRunes:      len([]rune(password)),
		SHA1Prefix5:      prefix5,
		EntropyBits:      bits,
		CharsetPool:      pool,
		WeaknessFindings: findings,
		TunnelMode:       tunnelDesc,
		TimestampUTC:     time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
	}

	// Have I Been Pwned k-Anonymity Range API (sends ONLY 5 hex chars + Add-Padding: true)
	client := NewHTTPClient(proxy, maxDuration(timeout, 6*time.Second), false, true)
	defer client.CloseIdleConnections()

	st, body, _, err := FetchBytes(ctx, client, "https://api.pwnedpasswords.com/range/"+prefix5, map[string]string{
		"Add-Padding": "true",
		"User-Agent":  "sonde-hibp-kanon/1.0",
	}, 256*1024)
	if err != nil || st != 200 {
		if err != nil {
			rep.HIBPError = err.Error()
		} else {
			rep.HIBPError = fmt.Sprintf("HTTP %d", st)
		}
	} else {
		rep.HIBPChecked = true
		sc := bufio.NewScanner(bytes.NewReader(body))
		for sc.Scan() {
			ln := strings.TrimSpace(sc.Text())
			sfx, cntStr, ok := strings.Cut(ln, ":")
			if !ok {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(sfx), suffix35) {
				cnt, _ := strconv.ParseInt(strings.TrimSpace(cntStr), 10, 64)
				if cnt > 0 { // Add-Padding injects fake :0 entries — ignore 0!
					rep.HIBPLeakCount = cnt
				}
				break
			}
		}
	}

	if rep.HIBPLeakCount > 0 {
		rep.EntropyBits = math.Min(rep.EntropyBits, 12.0)
		rep.WeaknessFindings = append([]string{
			fmt.Sprintf("Compromised! Password appears %d times in known breach corpora (HIBP) — crackable in a fraction of a second", rep.HIBPLeakCount),
		}, rep.WeaknessFindings...)
	}

	guesses := math.Pow(2, rep.EntropyBits-1) // expected average = half the keyspace
	rep.CrackOnline100ps = formatCrackDuration(guesses / 100.0)
	rep.CrackBcrypt50k = formatCrackDuration(guesses / 50_000.0)
	rep.CrackGPU150GH = formatCrackDuration(guesses / 150_000_000_000.0)

	switch {
	case rep.HIBPLeakCount > 0 || rep.EntropyBits < 28:
		rep.StrengthGrade = "CRITICAL (Rotate immediately)"
	case rep.EntropyBits < 45:
		rep.StrengthGrade = "WEAK (Vulnerable to GPU cluster)"
	case rep.EntropyBits < 65:
		rep.StrengthGrade = "MODERATE (Acceptable only with Argon2id + 2FA)"
	case rep.EntropyBits < 85:
		rep.StrengthGrade = "STRONG (Resilient password)"
	default:
		rep.StrengthGrade = "FORTRESS (Cryptographic-grade strength)"
	}
	return rep, nil
}

func RenderPassReport(w io.Writer, rep PassStrengthReport, noColor bool) {
	st := Styler{NoColor: noColor}
	width := detectTermWidth()

	badge := "OK"
	if rep.HIBPLeakCount > 0 || rep.EntropyBits < 35 {
		badge = "LEAK"
	} else if rep.EntropyBits < 60 {
		badge = "WARN"
	}

	hibpStr := "not checked (" + rep.HIBPError + ")"
	if rep.HIBPChecked {
		if rep.HIBPLeakCount > 0 {
			hibpStr = fmt.Sprintf("FOUND IN BREACHES: %d times [!]", rep.HIBPLeakCount)
		} else {
			hibpStr = "0 matches in HIBP breach database (clean)"
		}
	}

	var head []string
	head = append(head, fmt.Sprintf("%s  Sample: %s   Entropy: %s   Grade: %s",
		st.Badge(badge),
		st.BoldWhite(rep.MaskedPreview),
		st.BoldWhite(fmt.Sprintf("%.1f bits", rep.EntropyBits)),
		st.BoldWhite(rep.StrengthGrade),
	))
	head = append(head, fmt.Sprintf("HIBP k-Anonymity (SHA-1 prefix %s…): %s", rep.SHA1Prefix5, st.BoldWhite(hibpStr)))
	head = append(head, st.Muted("OPSEC guarantee: password and full hash NEVER left this host (only 5 hex chars + TLS padding via "+rep.TunnelMode+")"))

	fmt.Fprintln(w)
	printPanel(w, st, st.BoldWhite("PASSWORD STRENGTH & BREACH AUDIT (HIBP k-ANONYMITY)"), head, width, st.Dim)

	printSectionHeader(w, st, "01", "Cryptographic Strength & Estimated Crack Times", width)
	printKV(w, st, []kvPair{
		{Key: "Length / Charset Pool", Val: fmt.Sprintf("%d chars · alphabet size: %d", rep.LengthRunes, rep.CharsetPool)},
		{Key: "Effective Entropy", Val: fmt.Sprintf("%.1f bits", rep.EntropyBits)},
		{Key: "Online API (100 req/s)", Val: rep.CrackOnline100ps},
		{Key: "Argon2id / Bcrypt (50 kH/s)", Val: rep.CrackBcrypt50k},
		{Key: "MD5 / NTLM / SHA256 (8×4090)", Val: rep.CrackGPU150GH},
	}, 27, width)

	if len(rep.WeaknessFindings) > 0 {
		printSectionHeader(w, st, "02", "Structural Weaknesses Detected", width)
		for _, f := range rep.WeaknessFindings {
			fmt.Fprintf(w, "  %s  %s\n", st.BoldWhite("•"), st.Text(f))
		}
	}
	fmt.Fprintln(w)
}

// ===========================================================================
// TOKEN / SECRET / KEY FORENSIC INSPECTOR (100% OFFLINE)
// ===========================================================================

type TokenForensicReport struct {
	MaskedSample   string            `json:"masked_sample"`
	RawLength      int               `json:"raw_length"`
	ShannonEntropy float64           `json:"shannon_entropy_bpc"`
	DetectedType   string            `json:"detected_type"`
	Provider       string            `json:"provider"`
	IsLiveSecret   bool              `json:"is_live_secret_warning"`
	Severity       string            `json:"severity"` // INFO | WARN | CRITICAL
	ChecksumStatus string            `json:"checksum_or_structure,omitempty"`
	IssuedAtUTC    string            `json:"issued_at_utc,omitempty"`
	NotBeforeUTC   string            `json:"not_before_utc,omitempty"`
	ExpiresAtUTC   string            `json:"expires_at_utc,omitempty"`
	TTLStatus      string            `json:"ttl_status,omitempty"`
	ExtractedMeta  []kvPair          `json:"-"`
	MetaMap        map[string]string `json:"extracted_fields,omitempty"`
	DecodedHeader  string            `json:"decoded_header,omitempty"`
	DecodedPayload string            `json:"decoded_payload,omitempty"`
	SecurityNotes  []string          `json:"security_notes,omitempty"`
	TimestampUTC   string            `json:"timestamp_utc"`
}

func shannonEntropyBPC(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	counts := map[byte]int{}
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	var ent float64
	n := float64(len(s))
	for _, c := range counts {
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return math.Round(ent*100) / 100
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "=")); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "=")); err == nil {
		return b, nil
	}
	return nil, fmt.Errorf("not valid base64")
}

// Offline extraction of the 12-digit AWS Account ID from a public AWS Access Key ID (AKIA/ASIA/ABIA/ACCA)
func decodeAWSAccountIDFromKeyID(keyID string) (string, bool) {
	keyID = strings.ToUpper(strings.TrimSpace(keyID))
	if len(keyID) != 20 {
		return "", false
	}
	p4 := keyID[:4]
	if p4 != "AKIA" && p4 != "ASIA" && p4 != "ABIA" && p4 != "ACCA" && p4 != "AROA" && p4 != "AIDA" {
		return "", false
	}
	// Chars 5..16 (12 Base32 chars -> 60 bits -> AWS mask shift (x & 0x7fffffffff80) >> 7)
	b32Part := keyID[4:16] + "===="
	decoded, err := base32.StdEncoding.DecodeString(b32Part)
	if err != nil || len(decoded) < 6 {
		return "", false
	}
	var buf [8]byte
	copy(buf[2:], decoded[:6]) // lower 6 bytes of uint64 (48 bits)
	val := binary.BigEndian.Uint64(buf[:])
	mask := uint64(0x7fffffffff80)
	accID := (val & mask) >> 7
	if accID == 0 || accID > 999999999999 {
		return "", false
	}
	return fmt.Sprintf("%012d", accID), true
}

// Verifies the embedded CRC32 Base62 checksum of modern GitHub tokens (ghp_/gho_/ghu_/ghs_/ghr_)
const base62Chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func verifyGitHubTokenCRC32(tok string) bool {
	if len(tok) != 40 || tok[3] != '_' {
		return false
	}
	body30 := tok[4:34]
	crcPart6 := tok[34:40]
	val := big.NewInt(0)
	b62 := big.NewInt(62)
	for i := 0; i < len(crcPart6); i++ {
		idx := strings.IndexByte(base62Chars, crcPart6[i])
		if idx < 0 {
			return false
		}
		val.Mul(val, b62)
		val.Add(val, big.NewInt(int64(idx)))
	}
	gotCRC := uint32(val.Uint64())
	wantCRC := crc32.ChecksumIEEE([]byte(body30))
	return gotCRC == wantCRC
}

func estimateTelegramCreationYear(uid int64) string {
	switch {
	case uid < 100_000_000:
		return "2013–2015 (early Telegram ID)"
	case uid < 400_000_000:
		return "2016–2017"
	case uid < 900_000_000:
		return "2018–2019"
	case uid < 1_600_000_000:
		return "2020–2021"
	case uid < 5_500_000_000:
		return "2022"
	case uid < 6_800_000_000:
		return "2023"
	case uid < 7_600_000_000:
		return "2024"
	default:
		return "2025–2026+"
	}
}

var (
	reDiscordTok    = regexp.MustCompile(`^([MN][A-Za-z\d]{23,28})\.([\w-]{6})\.([\w-]{27,40})$`)
	reTelegramBot   = regexp.MustCompile(`^(\d{7,11}):(AA[A-Za-z0-9_-]{33})$`)
	reAWSKeyID      = regexp.MustCompile(`^(AKIA|ASIA|ABIA|ACCA|AROA|AIDA)[0-9A-Z]{16}$`)
	reGitHubClassic = regexp.MustCompile(`^(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}$`)
	reGitHubFine    = regexp.MustCompile(`^github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}$`)
	reGoogleAIza    = regexp.MustCompile(`^AIza[0-9A-Za-z\-_]{35}$`)
	reSlackToken    = regexp.MustCompile(`^(xox[baprs])-([0-9A-Za-z\-]{10,})`)
	reUUID          = regexp.MustCompile(`^(?i)([0-9a-f]{8})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{4})-([0-9a-f]{12})$`)
	reMongoOID      = regexp.MustCompile(`^(?i)[0-9a-f]{24}$`)
	reHex64Key      = regexp.MustCompile(`^(?i)(?:0x)?([0-9a-f]{64})$`)
	reULID          = regexp.MustCompile(`^[0-7][0-9A-HJKMNP-TV-Z]{25}$`)
)

func InspectTokenOffline(raw string) (TokenForensicReport, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return TokenForensicReport{}, fmt.Errorf("empty token or key string")
	}
	// Work strictly on the raw string (stripping an optional Bearer prefix).
	if strings.HasPrefix(strings.ToLower(s), "bearer ") {
		s = strings.TrimSpace(s[7:])
	}

	rep := TokenForensicReport{
		MaskedSample:   maskSecretString(s),
		RawLength:      len(s),
		ShannonEntropy: shannonEntropyBPC(s),
		DetectedType:   "Unknown token / high-entropy string",
		Provider:       "Generic",
		Severity:       "INFO",
		MetaMap:        map[string]string{},
		TimestampUTC:   time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
	}
	addMeta := func(k, v string) {
		if v == "" {
			return
		}
		rep.ExtractedMeta = append(rep.ExtractedMeta, kvPair{Key: k, Val: v})
		rep.MetaMap[k] = v
	}

	// 1. X.509 PEM Certificate
	if strings.Contains(s, "-----BEGIN CERTIFICATE-----") {
		rep.DetectedType = "X.509 PEM Certificate"
		rep.Provider = "PKI / TLS X.509"
		if blk, _ := pem.Decode([]byte(s)); blk != nil {
			if cert, err := x509.ParseCertificate(blk.Bytes); err == nil {
				sum := sha256.Sum256(cert.Raw)
				rep.ChecksumStatus = "X.509 ASN.1 DER Valid"
				rep.IssuedAtUTC = cert.NotBefore.UTC().Format("2006-01-02 15:04:05 UTC")
				rep.ExpiresAtUTC = cert.NotAfter.UTC().Format("2006-01-02 15:04:05 UTC")
				addMeta("Subject", cert.Subject.String())
				addMeta("Issuer", cert.Issuer.String())
				addMeta("Serial", cert.SerialNumber.Text(16))
				addMeta("SHA-256 Fingerprint", strings.ToUpper(hex.EncodeToString(sum[:])))
				if len(cert.DNSNames) > 0 {
					addMeta("SAN DNSNames", strings.Join(cert.DNSNames, ", "))
				}
				updateTTLFields(&rep, cert.NotAfter)
				return rep, nil
			}
		}
	}

	// 2. Private Keys (PEM / OpenSSH / PGP)
	if strings.Contains(s, "PRIVATE KEY-----") {
		rep.DetectedType = "Private Cryptographic Key (PEM / OpenSSH)"
		rep.Provider = "SSH / TLS / PGP PKI"
		rep.IsLiveSecret = true
		rep.Severity = "CRITICAL"
		encrypted := strings.Contains(s, "ENCRYPTED") || strings.Contains(s, "Proc-Type: 4,ENCRYPTED")
		addMeta("Password-Encrypted", fmt.Sprintf("%v", encrypted))
		rep.SecurityNotes = append(rep.SecurityNotes, "LIVE SECRET: Private key! If exposed in chat, logs, or git, revoke and rotate the key pair immediately.")
		return rep, nil
	}

	// 3. PGP Public Key Block
	if strings.Contains(s, "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
		rep.DetectedType = "OpenPGP Public Key Block (RFC 4880)"
		rep.Provider = "OpenPGP / GPG"
		keys := parseArmoredGPGKeys(s)
		for i, k := range keys {
			addMeta(fmt.Sprintf("Key #%d ID / Algo", i+1), k.KeyID+" ("+k.Algo+")")
			addMeta(fmt.Sprintf("Key #%d Created", i+1), k.CreatedDate)
			addMeta(fmt.Sprintf("Key #%d UserIDs", i+1), strings.Join(k.UserIDs, " | "))
		}
		return rep, nil
	}

	// 4. OpenSSH Public Key (ssh-ed25519 / ssh-rsa / ecdsa-sha2-*)
	if strings.HasPrefix(s, "ssh-ed25519 ") || strings.HasPrefix(s, "ssh-rsa ") || strings.HasPrefix(s, "ecdsa-sha2-") || strings.HasPrefix(s, "sk-ssh-ed25519") {
		rep.DetectedType = "OpenSSH Public Key"
		rep.Provider = "OpenSSH"
		keys := parseOpenSSHAuthorizedKeys(s)
		if len(keys) > 0 {
			k := keys[0]
			rep.ChecksumStatus = "OpenSSH Wire Format Valid"
			addMeta("Algorithm / Key Size", fmt.Sprintf("%s (%d bit)", k.KeyType, k.Bits))
			addMeta("Fingerprint", k.Fingerprint)
			addMeta("Comment (user@host)", k.Comment)
			if k.Bits > 0 && k.KeyType == "ssh-rsa" && k.Bits < 2048 {
				rep.Severity = "WARN"
				rep.SecurityNotes = append(rep.SecurityNotes, "Legacy RSA key size (< 2048 bits)!")
			}
		}
		return rep, nil
	}

	// 5. Discord Token (Snowflake ID + Timestamp extraction) — checked BEFORE JWT because it also has 3 dot-separated parts
	if m := reDiscordTok.FindStringSubmatch(s); len(m) == 4 {
		rep.DetectedType = "Discord User / Bot Authentication Token"
		rep.Provider = "Discord"
		rep.IsLiveSecret = true
		rep.Severity = "CRITICAL"
		if uidBytes, err := decodeBase64Flexible(m[1]); err == nil {
			uidStr := strings.TrimSpace(string(uidBytes))
			if snowflake, perr := strconv.ParseUint(uidStr, 10, 64); perr == nil {
				discordEpochMS := int64((snowflake >> 22) + 1420070400000)
				created := time.UnixMilli(discordEpochMS).UTC().Format("2006-01-02 15:04:05 UTC")
				addMeta("Discord User/Bot ID", uidStr)
				addMeta("Account Created (Snowflake)", created)
			}
		}
		if tsBytes, err := decodeBase64Flexible(m[2]); err == nil && len(tsBytes) == 4 {
			sec := int64(binary.BigEndian.Uint32(tsBytes))
			// Discord token epoch offset (1293840000 = 2011-01-01) or direct Unix timestamp
			if sec < 1400000000 {
				sec += 1293840000
			}
			if sec > 1420070400 && sec < 2100000000 {
				rep.IssuedAtUTC = time.Unix(sec, 0).UTC().Format("2006-01-02 15:04:05 UTC")
			}
		}
		rep.SecurityNotes = append(rep.SecurityNotes, "LIVE SECRET: Full-access Discord account/bot token! Reset password or regenerate token in Developer Portal.")
		return rep, nil
	}

	// 6. JWT (JSON Web Token: Header.Payload.Signature)
	if parts := strings.Split(s, "."); len(parts) == 3 && strings.HasPrefix(parts[0], "eyJ") {
		hdrB, err1 := decodeBase64Flexible(parts[0])
		payB, err2 := decodeBase64Flexible(parts[1])
		if err1 == nil && err2 == nil {
			var hdrMap, payMap map[string]any
			if json.Unmarshal(hdrB, &hdrMap) == nil && json.Unmarshal(payB, &payMap) == nil {
				rep.DetectedType = "JSON Web Token (JWT / JWS)"
				rep.Provider = "OAuth2 / OIDC / Custom Auth"
				rep.IsLiveSecret = parts[2] != ""
				rep.Severity = "WARN"

				prettyH, _ := json.MarshalIndent(hdrMap, "", "  ")
				prettyP, _ := json.MarshalIndent(payMap, "", "  ")
				rep.DecodedHeader = string(prettyH)
				rep.DecodedPayload = string(prettyP)

				alg := fmt.Sprint(hdrMap["alg"])
				addMeta("Algorithm (alg)", alg)
				if kid, ok := hdrMap["kid"]; ok {
					addMeta("Key ID (kid)", fmt.Sprint(kid))
				}
				if strings.EqualFold(alg, "none") || parts[2] == "" {
					rep.Severity = "CRITICAL"
					rep.SecurityNotes = append(rep.SecurityNotes, "CRITICAL JWT VULNERABILITY: alg=none or empty signature (forgery possible without a key)!")
				} else if strings.HasPrefix(strings.ToUpper(alg), "HS") {
					rep.SecurityNotes = append(rep.SecurityNotes, "Symmetric HMAC signature ("+alg+"): vulnerable to offline cracking if secret is weak (hashcat -m 16500).")
				}

				for _, k := range []string{"iss", "sub", "aud", "email", "preferred_username", "name", "role", "roles", "scope", "scp", "client_id", "azp", "jti", "ip"} {
					if v, ok := payMap[k]; ok && v != nil {
						addMeta("Claim '"+k+"'", fmt.Sprint(v))
					}
				}
				if iat, ok := asUnixSeconds(payMap["iat"]); ok {
					rep.IssuedAtUTC = time.Unix(iat, 0).UTC().Format("2006-01-02 15:04:05 UTC")
				}
				if nbf, ok := asUnixSeconds(payMap["nbf"]); ok {
					rep.NotBeforeUTC = time.Unix(nbf, 0).UTC().Format("2006-01-02 15:04:05 UTC")
				}
				if exp, ok := asUnixSeconds(payMap["exp"]); ok {
					expTime := time.Unix(exp, 0).UTC()
					rep.ExpiresAtUTC = expTime.Format("2006-01-02 15:04:05 UTC")
					updateTTLFields(&rep, expTime)
					if time.Now().Before(expTime) {
						rep.Severity = "CRITICAL"
						rep.SecurityNotes = append(rep.SecurityNotes, "WARNING: JWT token is CURRENTLY ACTIVE (not yet expired)!")
					}
				} else {
					rep.SecurityNotes = append(rep.SecurityNotes, "Missing 'exp' claim (non-expiring JWT violates OWASP Session Management guidance)!")
				}
				return rep, nil
			}
		}
	}

	// 7. AWS Access Key ID -> Offline 12-digit AWS Account ID extraction
	if m := reAWSKeyID.FindStringSubmatch(s); len(m) == 2 {
		kindMap := map[string]string{
			"AKIA": "Long-Term IAM User Access Key",
			"ASIA": "Temporary STS Session Access Key",
			"ABIA": "AWS STS Service Bearer Token",
			"ACCA": "Context-Specific Credential",
			"AROA": "IAM Role Unique ID",
			"AIDA": "IAM User Unique ID",
		}
		rep.DetectedType = "AWS " + kindMap[m[1]]
		rep.Provider = "Amazon Web Services (IAM)"
		rep.Severity = "WARN"
		if m[1] == "AKIA" || m[1] == "ASIA" {
			rep.IsLiveSecret = true
		}
		addMeta("Resource Type Prefix", m[1]+" ("+kindMap[m[1]]+")")
		if accID, ok := decodeAWSAccountIDFromKeyID(s); ok {
			rep.ChecksumStatus = "Base32 Bit-Shifted AWS Account ID Decoded"
			addMeta("Extracted AWS Account ID", accID)
		}
		rep.SecurityNotes = append(rep.SecurityNotes, "12-digit owner AWS Account ID decoded offline from the public AKIA/ASIA identifier.")
		return rep, nil
	}

	// 8. Telegram Bot API Token
	if m := reTelegramBot.FindStringSubmatch(s); len(m) == 3 {
		rep.DetectedType = "Telegram Bot API Token"
		rep.Provider = "Telegram BotFather"
		rep.IsLiveSecret = true
		rep.Severity = "CRITICAL"
		botID, _ := strconv.ParseInt(m[1], 10, 64)
		addMeta("Bot User ID", m[1])
		addMeta("Estimated Creation Era", estimateTelegramCreationYear(botID))
		rep.SecurityNotes = append(rep.SecurityNotes, "LIVE SECRET: Grants full control over the bot via api.telegram.org! Revoke via @BotFather (/revoke).")
		return rep, nil
	}

	// 9. GitHub Classic & Fine-Grained Tokens (with CRC32 check)
	if m := reGitHubClassic.FindStringSubmatch(s); len(m) == 2 {
		types := map[string]string{
			"ghp": "Personal Access Token (Classic)",
			"gho": "OAuth Access Token",
			"ghu": "GitHub App User-to-Server Token",
			"ghs": "GitHub App Server-to-Server Installation Token",
			"ghr": "GitHub App Refresh Token",
		}
		crcOK := verifyGitHubTokenCRC32(s)
		rep.DetectedType = "GitHub " + types[m[1]]
		rep.Provider = "GitHub"
		rep.IsLiveSecret = crcOK
		if crcOK {
			rep.Severity = "CRITICAL"
			rep.ChecksumStatus = "CRC32 IEEE Base62 VALID (genuine GitHub token!)"
			rep.SecurityNotes = append(rep.SecurityNotes, "LIVE SECRET: CRC32 checksum passed — this is a genuine GitHub-issued token!")
		} else {
			rep.Severity = "INFO"
			rep.ChecksumStatus = "CRC32 INVALID (dummy/fake string not issued by GitHub)"
			rep.SecurityNotes = append(rep.SecurityNotes, "CRC32 checksum failed: string only mimics ghp_* format and is not a real token.")
		}
		return rep, nil
	}
	if reGitHubFine.MatchString(s) {
		rep.DetectedType = "GitHub Fine-Grained Personal Access Token"
		rep.Provider = "GitHub"
		rep.IsLiveSecret = true
		rep.Severity = "CRITICAL"
		rep.SecurityNotes = append(rep.SecurityNotes, "LIVE SECRET: GitHub fine-grained PAT.")
		return rep, nil
	}

	// 10. Well-known commercial API keys (Stripe, OpenAI, Anthropic, Slack, Google, GitLab, HuggingFace, npm, PyPI, SendGrid)
	switch {
	case strings.HasPrefix(s, "sk_live_") || strings.HasPrefix(s, "rk_live_"):
		rep.DetectedType = "Stripe LIVE Secret / Restricted API Key"
		rep.Provider = "Stripe Payments"
		rep.IsLiveSecret = true
		rep.Severity = "CRITICAL"
		rep.SecurityNotes = append(rep.SecurityNotes, "CRITICAL FINANCIAL SECRET: Live Stripe payment key (sk_live_ / rk_live_)!")
		return rep, nil
	case strings.HasPrefix(s, "sk_test_") || strings.HasPrefix(s, "pk_test_") || strings.HasPrefix(s, "pk_live_"):
		rep.DetectedType = "Stripe Publishable / Test Key"
		rep.Provider = "Stripe Payments"
		addMeta("Environment", strings.Split(s, "_")[1])
		return rep, nil
	case strings.HasPrefix(s, "sk-ant-api"):
		rep.DetectedType = "Anthropic Claude API Key"
		rep.Provider = "Anthropic"
		rep.IsLiveSecret = true
		rep.Severity = "CRITICAL"
		return rep, nil
	case strings.HasPrefix(s, "sk-proj-") || (strings.HasPrefix(s, "sk-") && len(s) >= 45):
		rep.DetectedType = "OpenAI API Secret Key"
		rep.Provider = "OpenAI"
		rep.IsLiveSecret = true
		rep.Severity = "CRITICAL"
		return rep, nil
	case reGoogleAIza.MatchString(s):
		rep.DetectedType = "Google Cloud / Firebase / Gemini API Key (AIza)"
		rep.Provider = "Google Cloud Platform"
		rep.IsLiveSecret = true
		rep.Severity = "WARN"
		rep.SecurityNotes = append(rep.SecurityNotes, "Verify API key restrictions (HTTP Referrer / IP / API restrictions) in GCP Console.")
		return rep, nil
	case strings.HasPrefix(s, "glpat-"):
		rep.DetectedType = "GitLab Personal Access Token"
		rep.Provider = "GitLab"
		rep.IsLiveSecret = true
		rep.Severity = "CRITICAL"
		return rep, nil
	case reSlackToken.MatchString(s):
		rep.DetectedType = "Slack Workspace API Token"
		rep.Provider = "Slack"
		rep.IsLiveSecret = true
		rep.Severity = "CRITICAL"
		parts := strings.Split(s, "-")
		if len(parts) >= 3 {
			addMeta("Token Type", parts[0])
			addMeta("Workspace / Team ID", parts[1])
		}
		return rep, nil
	case strings.HasPrefix(s, "hf_") && len(s) >= 34:
		rep.DetectedType = "HuggingFace Access Token"
		rep.Provider = "HuggingFace"
		rep.IsLiveSecret = true
		rep.Severity = "CRITICAL"
		return rep, nil
	case strings.HasPrefix(s, "npm_") && len(s) >= 36:
		rep.DetectedType = "npm Registry Access Token"
		rep.Provider = "npm"
		rep.IsLiveSecret = true
		rep.Severity = "CRITICAL"
		return rep, nil
	case strings.HasPrefix(s, "pypi-") && len(s) >= 60:
		rep.DetectedType = "PyPI Macaroon API Token"
		rep.Provider = "Python Package Index"
		rep.IsLiveSecret = true
		rep.Severity = "CRITICAL"
		return rep, nil
	case strings.HasPrefix(s, "SG.") && strings.Count(s, ".") == 2:
		rep.DetectedType = "SendGrid Mail API Key"
		rep.Provider = "Twilio SendGrid"
		rep.IsLiveSecret = true
		rep.Severity = "CRITICAL"
		return rep, nil
	}

	// 11. Bitcoin WIF Private Key (5..., K..., L... Base58Check 0x80)
	if (strings.HasPrefix(s, "5") || strings.HasPrefix(s, "K") || strings.HasPrefix(s, "L")) && len(s) >= 50 && len(s) <= 52 {
		if payload, ok := verifyBase58Check(s); ok && len(payload) >= 33 && payload[0] == 0x80 {
			rep.DetectedType = "Bitcoin Private Key (WIF Base58Check)"
			rep.Provider = "Bitcoin Self-Custody"
			rep.IsLiveSecret = true
			rep.Severity = "CRITICAL"
			rep.ChecksumStatus = "Double-SHA256 Base58Check 0x80 VALID"
			rep.SecurityNotes = append(rep.SecurityNotes, "CRITICAL CRYPTO SECRET: Full BTC wallet private key in WIF format!")
			return rep, nil
		}
	}

	// 12. UUID (v1 / v4 / v7 — extracts embedded timestamp and MAC address from v1 and v7)
	if m := reUUID.FindStringSubmatch(s); len(m) == 6 {
		ver := m[3][0]
		rep.DetectedType = fmt.Sprintf("UUID v%c (RFC 9562)", ver)
		rep.Provider = "Identifier Forensics"
		addMeta("UUID Version", string(ver))
		switch ver {
		case '7':
			// First 48 bits (m[1] + m[2]) = Unix timestamp in milliseconds
			hex48 := m[1] + m[2]
			if ms, err := strconv.ParseInt(hex48, 16, 64); err == nil {
				rep.IssuedAtUTC = time.UnixMilli(ms).UTC().Format("2006-01-02 15:04:05.000 UTC")
				addMeta("Embedded Timestamp (UUIDv7)", rep.IssuedAtUTC)
			}
		case '1':
			// 60-bit 100ns intervals since 15 Oct 1582 + 48-bit MAC address in m[5]
			timeLow, _ := strconv.ParseUint(m[1], 16, 64)
			timeMid, _ := strconv.ParseUint(m[2], 16, 64)
			timeHi, _ := strconv.ParseUint(m[3][1:], 16, 64)
			ts100ns := (timeHi << 48) | (timeMid << 32) | timeLow
			const uuid1EpochOffset = 122192928000000000
			if ts100ns > uuid1EpochOffset {
				unixNS := int64((ts100ns - uuid1EpochOffset) * 100)
				rep.IssuedAtUTC = time.Unix(0, unixNS).UTC().Format("2006-01-02 15:04:05 UTC")
				addMeta("Embedded Timestamp (UUIDv1)", rep.IssuedAtUTC)
			}
			mac := fmt.Sprintf("%s:%s:%s:%s:%s:%s", m[5][0:2], m[5][2:4], m[5][4:6], m[5][6:8], m[5][8:10], m[5][10:12])
			addMeta("Generator Node / MAC", strings.ToUpper(mac))
			rep.SecurityNotes = append(rep.SecurityNotes, "UUIDv1 leaks the exact generation time and generator NIC MAC address!")
		}
		return rep, nil
	}

	// 13. ULID (Crockford Base32: first 10 chars = 48-bit Unix ms timestamp)
	if reULID.MatchString(s) {
		const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
		var ms int64
		for i := 0; i < 10; i++ {
			ms = (ms << 5) | int64(strings.IndexByte(crockford, s[i]))
		}
		rep.DetectedType = "ULID (Universally Unique Lexicographically Sortable ID)"
		rep.Provider = "Identifier Forensics"
		rep.IssuedAtUTC = time.UnixMilli(ms).UTC().Format("2006-01-02 15:04:05.000 UTC")
		addMeta("Embedded Timestamp (ULID)", rep.IssuedAtUTC)
		return rep, nil
	}

	// 14. MongoDB ObjectID (24 hex: 4-byte Unix timestamp + 5-byte machine/process random + 3-byte counter)
	if reMongoOID.MatchString(s) {
		tsSec, _ := strconv.ParseInt(s[:8], 16, 64)
		cnt, _ := strconv.ParseInt(s[18:24], 16, 64)
		if tsSec > 946684800 && tsSec < 2200000000 {
			rep.DetectedType = "MongoDB ObjectID (12-byte BSON ID)"
			rep.Provider = "MongoDB Forensics"
			rep.IssuedAtUTC = time.Unix(tsSec, 0).UTC().Format("2006-01-02 15:04:05 UTC")
			addMeta("Creation Time (UTC)", rep.IssuedAtUTC)
			addMeta("Node/Process Random ID", strings.ToLower(s[8:18]))
			addMeta("Incremental Counter", strconv.FormatInt(cnt, 10))
			return rep, nil
		}
	}

	// 15. 64-char Hex (SHA-256 digest OR raw 32-byte EVM/BTC private key)
	if m := reHex64Key.FindStringSubmatch(s); len(m) == 2 {
		rep.DetectedType = "256-bit Hex (SHA-256 Digest OR Raw ECDSA secp256k1 Private Key)"
		rep.Provider = "Crypto / Hash"
		if strings.HasPrefix(strings.ToLower(s), "0x") {
			rep.Severity = "CRITICAL"
			rep.IsLiveSecret = true
			rep.SecurityNotes = append(rep.SecurityNotes, "0x + 64 hex prefix is typical of an Ethereum/EVM private key or txHash!")
		} else {
			rep.SecurityNotes = append(rep.SecurityNotes, "32 hex bytes: could be either a SHA-256 hash or a raw private key / HMAC secret.")
		}
		return rep, nil
	}

	// 16. BIP-39 Seed Phrase heuristic (12 / 15 / 18 / 21 / 24 lowercase English words)
	words := strings.Fields(s)
	if len(words) == 12 || len(words) == 15 || len(words) == 18 || len(words) == 21 || len(words) == 24 {
		allAlpha := true
		for _, w := range words {
			if len(w) < 3 || len(w) > 8 {
				allAlpha = false
				break
			}
			for _, r := range w {
				if r < 'a' || r > 'z' {
					allAlpha = false
					break
				}
			}
		}
		if allAlpha {
			rep.DetectedType = fmt.Sprintf("%d-word Mnemonic Phrase (likely BIP-39 Crypto Seed)", len(words))
			rep.Provider = "Self-Custody Wallet"
			rep.IsLiveSecret = true
			rep.Severity = "CRITICAL"
			rep.SecurityNotes = append(rep.SecurityNotes, "CRITICAL SECRET: A mnemonic seed phrase grants full access to all wallet private keys!")
			return rep, nil
		}
	}

	// Generic High-Entropy Secret Warning
	if rep.RawLength >= 20 && rep.ShannonEntropy >= 4.1 {
		rep.IsLiveSecret = true
		rep.Severity = "WARN"
		rep.SecurityNotes = append(rep.SecurityNotes, fmt.Sprintf("High Shannon entropy (%.2f bits/char over %d chars): string resembles a live API key, Bearer secret, or session token.", rep.ShannonEntropy, rep.RawLength))
	}
	// Attempt to decode plain Base64 JSON/text preview
	if decoded, derr := decodeBase64Flexible(s); derr == nil && len(decoded) >= 8 && utf8ValidPrintable(decoded) {
		addMeta("Base64 Decoded Preview", truncateEllipsis(string(decoded), 140))
	}
	return rep, nil
}

func asUnixSeconds(v any) (int64, bool) {
	switch x := v.(type) {
	case float64:
		if x > 1e12 {
			return int64(x / 1000), true
		}
		return int64(x), true
	case int64:
		return x, true
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	}
	return 0, false
}

func updateTTLFields(rep *TokenForensicReport, expTime time.Time) {
	now := time.Now().UTC()
	if now.Before(expTime) {
		rem := expTime.Sub(now)
		rep.TTLStatus = fmt.Sprintf("ACTIVE (%s remaining)", formatCrackDuration(rem.Seconds()))
	} else {
		ago := now.Sub(expTime)
		rep.TTLStatus = fmt.Sprintf("EXPIRED (%s ago)", formatCrackDuration(ago.Seconds()))
	}
}

func utf8ValidPrintable(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	printable := 0
	total := 0
	for _, r := range string(b) {
		if r == unicode.ReplacementChar {
			return false
		}
		total++
		if unicode.IsPrint(r) || r == '\n' || r == '\t' || r == '\r' {
			printable++
		}
	}
	return total > 0 && printable*100/total >= 90
}

func RenderTokenReport(w io.Writer, rep TokenForensicReport, noColor bool) {
	st := Styler{NoColor: noColor}
	width := detectTermWidth()

	badge := "INFO"
	if rep.Severity == "CRITICAL" {
		badge = "LEAK"
	} else if rep.Severity == "WARN" {
		badge = "WARN"
	}

	var head []string
	head = append(head, fmt.Sprintf("%s  Type: %s   Ecosystem: %s",
		st.Badge(badge),
		st.BoldWhite(rep.DetectedType),
		st.Text(rep.Provider),
	))
	head = append(head, fmt.Sprintf("Sample Mask: %s   Entropy: %.2f bits/char   Live Secret: %s",
		st.Muted(rep.MaskedSample),
		rep.ShannonEntropy,
		st.BoolFlag(rep.IsLiveSecret, true),
	))
	if rep.ChecksumStatus != "" {
		head = append(head, "Structure Check: "+st.BoldWhite(rep.ChecksumStatus))
	}
	head = append(head, st.Muted("OPSEC Mode: 100% offline dissection (secret never left process memory)"))

	fmt.Fprintln(w)
	printPanel(w, st, st.BoldWhite("TOKEN / KEY FORENSIC ANALYSIS (OFFLINE SECRET INSPECTOR)"), head, width, st.Dim)

	var kv []kvPair
	if rep.IssuedAtUTC != "" {
		kv = append(kv, kvPair{Key: "Issued / Created (iat)", Val: st.BoldWhite(rep.IssuedAtUTC)})
	}
	if rep.NotBeforeUTC != "" {
		kv = append(kv, kvPair{Key: "Not Before (nbf)", Val: rep.NotBeforeUTC})
	}
	if rep.ExpiresAtUTC != "" {
		kv = append(kv, kvPair{Key: "Expires (exp)", Val: rep.ExpiresAtUTC})
	}
	if rep.TTLStatus != "" {
		kv = append(kv, kvPair{Key: "TTL Status", Val: st.BoldWhite(rep.TTLStatus)})
	}
	kv = append(kv, rep.ExtractedMeta...)

	sec := 0
	nextSec := func() string {
		sec++
		return fmt.Sprintf("%02d", sec)
	}

	if len(kv) > 0 {
		printSectionHeader(w, st, nextSec(), "Extracted Fields & Metadata", width)
		printKV(w, st, kv, 28, width)
	}

	if rep.DecodedHeader != "" || rep.DecodedPayload != "" {
		printSectionHeader(w, st, nextSec(), "Decoded JWT Header & Payload", width)
		if rep.DecodedHeader != "" {
			fmt.Fprintf(w, "  %s\n", st.Muted("// Header"))
			for _, ln := range strings.Split(rep.DecodedHeader, "\n") {
				fmt.Fprintf(w, "  %s\n", st.Text(ln))
			}
		}
		if rep.DecodedPayload != "" {
			fmt.Fprintf(w, "  %s\n", st.Muted("// Payload"))
			for _, ln := range strings.Split(rep.DecodedPayload, "\n") {
				fmt.Fprintf(w, "  %s\n", st.BoldWhite(ln))
			}
		}
	}

	if len(rep.SecurityNotes) > 0 {
		printSectionHeader(w, st, nextSec(), "Security Warnings & Recommendations", width)
		for _, n := range rep.SecurityNotes {
			fmt.Fprintf(w, "  %s  %s\n", st.BoldWhite("!"), st.Text(n))
		}
	}
	fmt.Fprintln(w)
}

var _ = os.Getenv
var _ = sort.Strings
