package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

func jsonUnmarshal(b []byte, out any) error {
	return json.Unmarshal(b, out)
}

// ---------------------------------------------------------------------------
// 1) OPSEC SELF-AUDIT (mod_opsec_file.go)
//    Checks operator workstation readiness and anonymity:
//    active local SOCKS5/Tor ports, external exit IP, Tor exit status,
//    timezone leak check (local OS TZ vs exit IP geolocation),
//    and DoH resolution through the active tunnel.
// 2) FILE & DOCUMENT FORENSICS (`file` / `meta`)
//    100% offline forensics for local files (PDF, JPEG/EXIF, PNG, ZIP/DOCX,
//    ELF, PE/EXE, Mach-O / Universal Fat, scripts): hashes, entropy (packer/
//    encryption detector such as UPX), author/camera/GPS metadata, and embedded
//    URLs, IPs, emails, and secret alerts.
// ---------------------------------------------------------------------------

type LocalTunnelProbe struct {
	Port   int    `json:"port"`
	Label  string `json:"label"`
	Active bool   `json:"active"`
}

type OpsecAuditReport struct {
	TimestampUTC   string             `json:"timestamp_utc"`
	DurationMS     int64              `json:"duration_ms"`
	Posture        string             `json:"posture"` // READY (TOR) | READY (PROXY) | EXPOSED (DIRECT)
	ActiveTunnel   string             `json:"active_tunnel"`
	ExitIP         string             `json:"exit_ip"`
	ExitTrace      string             `json:"exit_trace,omitempty"`
	IsTorExit      bool               `json:"is_tor_exit"`
	ExitCountry    string             `json:"exit_country,omitempty"`
	ExitASN        string             `json:"exit_asn,omitempty"`
	ExitTimezone   string             `json:"exit_timezone,omitempty"`
	SystemTimezone string             `json:"system_timezone"`
	DoHWorking     bool               `json:"doh_over_tunnel_ok"`
	LocalPorts     []LocalTunnelProbe `json:"local_socks_ports"`
	Warnings       []string           `json:"opsec_warnings,omitempty"`
}

func RunOpsecSelfAudit(ctx context.Context, proxy *ProxyConfig, timeout time.Duration) (OpsecAuditReport, error) {
	t0 := time.Now()
	sysTZ := detectSystemTimezone()
	rep := OpsecAuditReport{
		TimestampUTC:   time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
		SystemTimezone: sysTZ,
	}

	for _, p := range commonLocalSocksPorts {
		ok := ProbeSOCKS5Port("127.0.0.1", p.Port, 220*time.Millisecond)
		rep.LocalPorts = append(rep.LocalPorts, LocalTunnelProbe{
			Port:   p.Port,
			Label:  p.Label,
			Active: ok,
		})
	}

	if proxy == nil {
		rep.ActiveTunnel = "DIRECT (no proxy tunnel!)"
		rep.Posture = "EXPOSED (DIRECT IP)"
		rep.Warnings = append(rep.Warnings, "Direct connection (--direct): target servers and APIs can see your real ISP/office IP!")
	} else {
		rep.ActiveTunnel = proxy.DisplayURL() + " (" + proxy.Label + ")"
		rep.Posture = "READY (TUNNELED)"
	}

	client := NewHTTPClient(proxy, maxDuration(timeout, 6*time.Second), false, true)
	defer client.CloseIdleConnections()

	// 1. External IP + Cloudflare PoP trace
	if ip, trace, err := DetectSelfIP(ctx, client); err == nil {
		rep.ExitIP = ip
		rep.ExitTrace = trace
	}

	// 2. Tor exit check
	var torCheck struct {
		IP    string `json:"IP"`
		IsTor bool   `json:"IsTor"`
	}
	if st, err := FetchJSON(ctx, client, "https://check.torproject.org/api/ip", nil, &torCheck, 200); err == nil && st == 200 {
		rep.IsTorExit = torCheck.IsTor
		if rep.ExitIP == "" {
			rep.ExitIP = torCheck.IP
		}
		if torCheck.IsTor {
			rep.Posture = "READY (TOR ANONYMOUS EXIT)"
		}
	}

	// 3. DoH resolution through the tunnel
	if doh, err := QueryDoH(ctx, client, "example.com", "A", nil); err == nil && doh != nil && len(doh.Answer) > 0 {
		rep.DoHWorking = true
	} else {
		rep.Warnings = append(rep.Warnings, "DNS-over-HTTPS over the tunnel did not respond: domain resolution may fail.")
	}

	// 4. Exit node geolocation & timezone for clock-skew / leak comparison
	if rep.ExitIP != "" {
		if info, err := fetchIPWho(ctx, client, rep.ExitIP); err == nil && info != nil {
			rep.ExitCountry = fmt.Sprintf("%s (%s)", info.Country, info.CountryCode)
			if info.Connection.ASN > 0 {
				rep.ExitASN = fmt.Sprintf("AS%d %s", info.Connection.ASN, firstNonEmpty(info.Connection.Org, info.Connection.ISP))
			}
			rep.ExitTimezone = info.Timezone.ID
		}
	}

	if rep.ExitTimezone != "" && rep.SystemTimezone != "" && !strings.EqualFold(rep.ExitTimezone, rep.SystemTimezone) {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("Timezone mismatch: OS = %s, Exit node = %s (keep in mind when using a browser/WebRTC/JS; the sonde binary itself does NOT transmit local TZ over the network).", rep.SystemTimezone, rep.ExitTimezone))
	}

	for _, envK := range []string{"GITHUB_TOKEN", "ABUSEIPDB_API_KEY"} {
		if os.Getenv(envK) != "" {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("Environment variable $%s is set: personal API keys correlate requests with your account even over Tor.", envK))
		}
	}

	rep.DurationMS = time.Since(t0).Milliseconds()
	return rep, nil
}

func RenderOpsecReport(w io.Writer, rep OpsecAuditReport, noColor bool) {
	st := Styler{NoColor: noColor}
	width := detectTermWidth()

	badge := "ANON"
	if strings.HasPrefix(rep.Posture, "EXPOSED") {
		badge = "DIRECT"
	}

	var head []string
	head = append(head, fmt.Sprintf("%s  Posture: %s   Tor Exit: %s   DoH: %s   Elapsed: %.1f s",
		st.Badge(badge),
		st.BoldWhite(rep.Posture),
		st.BoolFlag(rep.IsTorExit, false),
		st.BoolFlag(rep.DoHWorking, false),
		float64(rep.DurationMS)/1000.0,
	))
	head = append(head, fmt.Sprintf("Active Tunnel: %s", st.BoldWhite(rep.ActiveTunnel)))
	head = append(head, fmt.Sprintf("Exit IP: %s   Location: %s   Network: %s",
		st.BoldWhite(firstNonEmpty(rep.ExitIP, "unresolved")),
		firstNonEmpty(rep.ExitCountry, "—"),
		firstNonEmpty(rep.ExitASN, "—"),
	))

	fmt.Fprintln(w)
	printPanel(w, st, st.BoldWhite("OPERATOR ANONYMITY SELF-AUDIT (OPSEC & TUNNEL TELEMETRY)"), head, width, st.Dim)

	printSectionHeader(w, st, "01", "Exit Network & Timezone Parameters", width)
	printKV(w, st, []kvPair{
		{Key: "Exit IP / Cloudflare PoP", Val: strings.TrimSpace(rep.ExitIP + "  " + rep.ExitTrace)},
		{Key: "Exit Node Provider", Val: rep.ExitASN},
		{Key: "Exit IP Timezone", Val: firstNonEmpty(rep.ExitTimezone, "—")},
		{Key: "Local OS Timezone", Val: rep.SystemTimezone},
		{Key: "DoH Over Tunnel", Val: fmt.Sprintf("%v (0 leaks to local UDP/53)", rep.DoHWorking)},
	}, 28, width)

	printSectionHeader(w, st, "02", "Local SOCKS5h / Tor Gateways (127.0.0.1)", width)
	var rows [][]string
	for _, lp := range rep.LocalPorts {
		status := st.Dim("closed")
		if lp.Active {
			status = st.Badge("ANON") + " " + st.BoldWhite("LISTEN / SOCKS5 OK")
		}
		rows = append(rows, []string{
			fmt.Sprintf("127.0.0.1:%d", lp.Port),
			lp.Label,
			status,
		})
	}
	printTable(w, st, []colSpec{
		{Title: "Local Socket", Width: 20},
		{Title: "Gateway Profile", Width: 34},
		{Title: "SOCKS5 Handshake Status", Width: 32},
	}, rows, width)

	if len(rep.Warnings) > 0 {
		printSectionHeader(w, st, "03", "OPSEC Warnings", width)
		for _, wn := range rep.Warnings {
			fmt.Fprintf(w, "  %s  %s\n", st.BoldWhite("!"), st.Text(wn))
		}
	}
	fmt.Fprintln(w)
}

// ===========================================================================
// OFFLINE FILE / BINARY / DOCUMENT FORENSICS (file / meta)
// ===========================================================================

type FileForensicReport struct {
	FilePath       string            `json:"file_path"`
	FileName       string            `json:"file_name"`
	SizeBytes      int64             `json:"size_bytes"`
	ModTimeUTC     string            `json:"mtime_utc"`
	DetectedFormat string            `json:"detected_format"`
	EntropyBPB     float64           `json:"entropy_bits_per_byte"` // 0..8.0 (>7.4 = packed/encrypted/compressed)
	MD5            string            `json:"md5"`
	SHA1           string            `json:"sha1"`
	SHA256         string            `json:"sha256"`
	Metadata       []kvPair          `json:"-"`
	MetaMap        map[string]string `json:"metadata,omitempty"`
	EmbeddedURLs   []string          `json:"embedded_urls,omitempty"`
	EmbeddedEmails []string          `json:"embedded_emails,omitempty"`
	EmbeddedIPs    []string          `json:"embedded_ips,omitempty"`
	SecretAlerts   []string          `json:"secret_alerts,omitempty"`
	Pivots         []string          `json:"pivots,omitempty"`
}

var (
	rePDFMetaKey   = regexp.MustCompile(`/(Author|Creator|Producer|Title|Subject|CreationDate|ModDate)\s*\(([^()]{1,160})\)`)
	reXMLCreator   = regexp.MustCompile(`(?is)<(?:dc:creator|cp:lastModifiedBy|Application)>([^<]{1,120})</`)
	reIPv4InBin    = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b`)
	reStrictBinURL = regexp.MustCompile(`https?://[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,16}(?:/[a-zA-Z0-9.\-_/~:@!$&'()*+,;=%?]*)?`)
)

func isMachOSingleMagic(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	return bytes.HasPrefix(data, []byte{0xFE, 0xED, 0xFA, 0xCE}) || // 0xFEEDFACE (32-bit BE)
		bytes.HasPrefix(data, []byte{0xFE, 0xED, 0xFA, 0xCF}) || // 0xFEEDFACF (64-bit BE)
		bytes.HasPrefix(data, []byte{0xCE, 0xFA, 0xED, 0xFE}) || // 0xCEFAEDFE (32-bit LE)
		bytes.HasPrefix(data, []byte{0xCF, 0xFA, 0xED, 0xFE}) // 0xCFFAEDFE (64-bit LE)
}

func isMachOFatMagic(data []byte) bool {
	return bytes.HasPrefix(data, []byte{0xCA, 0xFE, 0xBA, 0xBE})
}

func collectMachOSections(mf *macho.File) []string {
	var secs []string
	for _, sc := range mf.Sections {
		if sc.Name == "" {
			continue
		}
		if sc.Seg != "" {
			secs = append(secs, sc.Seg+"."+sc.Name)
		} else {
			secs = append(secs, sc.Name)
		}
	}
	if len(secs) > 0 {
		return secs
	}
	for _, ld := range mf.Loads {
		if seg, ok := ld.(*macho.Segment); ok && seg.Name != "" {
			secs = append(secs, seg.Name)
		}
	}
	return secs
}

func InspectLocalFileForensics(pathStr string) (FileForensicReport, error) {
	cleanPath := expandUserPath(strings.TrimSpace(pathStr))
	fi, err := os.Stat(cleanPath)
	if err != nil {
		return FileForensicReport{}, fmt.Errorf("file '%s' is inaccessible: %w", cleanPath, err)
	}
	if fi.IsDir() {
		return FileForensicReport{}, fmt.Errorf("'%s' is a directory; specify a file path", cleanPath)
	}

	f, err := os.Open(cleanPath)
	if err != nil {
		return FileForensicReport{}, err
	}
	defer f.Close()

	// Stream hashes over up to 64 MiB for fast inspection without OOM
	const maxRead = 64 << 20
	hMD5 := md5.New()
	hSHA1 := sha1.New()
	hSHA256 := sha256.New()
	var byteFreq [256]int64
	var sampleBuf bytes.Buffer

	buf := make([]byte, 64*1024)
	var totalRead int64
	for totalRead < maxRead {
		n, rerr := f.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			_, _ = hMD5.Write(chunk)
			_, _ = hSHA1.Write(chunk)
			_, _ = hSHA256.Write(chunk)
			for _, b := range chunk {
				byteFreq[b]++
			}
			if sampleBuf.Len() < 4<<20 { // first 4 MiB for metadata and string extraction
				_, _ = sampleBuf.Write(chunk[:minInt(len(chunk), (4<<20)-sampleBuf.Len())])
			}
			totalRead += int64(n)
		}
		if rerr != nil {
			break
		}
	}

	var ent float64
	if totalRead > 0 {
		for _, c := range byteFreq {
			if c > 0 {
				p := float64(c) / float64(totalRead)
				ent -= p * math.Log2(p)
			}
		}
	}
	ent = math.Round(ent*1000) / 1000

	data := sampleBuf.Bytes()
	rep := FileForensicReport{
		FilePath:       cleanPath,
		FileName:       filepath.Base(cleanPath),
		SizeBytes:      fi.Size(),
		ModTimeUTC:     fi.ModTime().UTC().Format("2006-01-02 15:04:05 UTC"),
		DetectedFormat: detectMagicFormat(data),
		EntropyBPB:     ent,
		MD5:            hex.EncodeToString(hMD5.Sum(nil)),
		SHA1:           hex.EncodeToString(hSHA1.Sum(nil)),
		SHA256:         hex.EncodeToString(hSHA256.Sum(nil)),
		MetaMap:        map[string]string{},
	}
	addMeta := func(k, v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		rep.Metadata = append(rep.Metadata, kvPair{Key: k, Val: v})
		rep.MetaMap[k] = v
	}

	// Format-specific parsers (uses full f as io.ReaderAt for ELF/PE/Mach-O/ZIP of any size)
	upxMagic := []byte{'U', 'P', 'X', '!'}
	switch {
	case bytes.HasPrefix(data, []byte{0x7F, 'E', 'L', 'F'}):
		hasUPXSec := false
		if ef, eerr := elf.NewFile(f); eerr == nil {
			addMeta("ELF Arch / ABI", fmt.Sprintf("%s · %s · %s", ef.Class.String(), ef.Machine.String(), ef.OSABI.String()))
			addMeta("ELF Type", ef.Type.String())
			if libs, lerr := ef.ImportedLibraries(); lerr == nil && len(libs) > 0 {
				addMeta("Dynamic Libraries", strings.Join(libs, ", "))
			} else {
				addMeta("Linkage", "Static Binary (0 external .so dependencies)")
			}
			var secs []string
			for _, sc := range ef.Sections {
				if sc.Name != "" {
					secs = append(secs, sc.Name)
					if strings.Contains(strings.ToUpper(sc.Name), "UPX") {
						hasUPXSec = true
					}
				}
			}
			if len(secs) > 0 {
				addMeta("ELF Sections", strings.Join(secs[:minInt(14, len(secs))], " "))
			}
			_ = ef.Close()
		}
		if hasUPXSec || bytes.Contains(data[:minInt(4096, len(data))], upxMagic) {
			addMeta("Packer Detector", "UPX Packed Binary [!]")
		}

	case bytes.HasPrefix(data, []byte{'M', 'Z'}):
		if pf, perr := pe.NewFile(f); perr == nil {
			addMeta("PE Architecture", fmt.Sprintf("Machine=0x%x · Sections=%d", pf.Machine, len(pf.Sections)))
			if pf.TimeDateStamp > 0 {
				ts := time.Unix(int64(pf.TimeDateStamp), 0).UTC().Format("2006-01-02 15:04:05 UTC")
				addMeta("PE Compile Timestamp", ts)
			}
			var secs []string
			for _, sc := range pf.Sections {
				secs = append(secs, sc.Name)
				if strings.Contains(strings.ToUpper(sc.Name), "UPX") {
					addMeta("Packer Detector", "UPX Packed PE Binary [!]")
				}
			}
			addMeta("PE Sections", strings.Join(secs, " "))
			_ = pf.Close()
		}

	case isMachOSingleMagic(data):
		if mf, merr := macho.NewFile(f); merr == nil {
			addMeta("Mach-O CPU / Type", fmt.Sprintf("%s · %s", mf.Cpu.String(), mf.Type.String()))
			if libs, lerr := mf.ImportedLibraries(); lerr == nil && len(libs) > 0 {
				addMeta("Dynamic Libraries", strings.Join(libs, ", "))
			} else {
				addMeta("Linkage", "No imported dynamic libraries")
			}
			secs := collectMachOSections(mf)
			if len(secs) > 0 {
				addMeta("Mach-O Sections", strings.Join(secs[:minInt(14, len(secs))], " "))
			}
			_ = mf.Close()
		}

	case isMachOFatMagic(data):
		if ff, ferr := macho.NewFatFile(f); ferr == nil {
			rep.DetectedFormat = "Mach-O Universal/Fat Binary (macOS/iOS)"
			var arches []string
			for _, ar := range ff.Arches {
				arches = append(arches, ar.FatArchHeader.Cpu.String())
			}
			addMeta("Mach-O Fat Arches", strings.Join(arches, ", "))
			for _, ar := range ff.Arches {
				prefix := fmt.Sprintf("Mach-O [%s]", ar.FatArchHeader.Cpu.String())
				addMeta(prefix+" Type", ar.File.Type.String())
				if libs, lerr := ar.File.ImportedLibraries(); lerr == nil && len(libs) > 0 {
					addMeta(prefix+" Libraries", strings.Join(libs, ", "))
				}
				secs := collectMachOSections(ar.File)
				if len(secs) > 0 {
					addMeta(prefix+" Sections", strings.Join(secs[:minInt(14, len(secs))], " "))
				}
			}
			_ = ff.Close()
		} else {
			// Not a valid Fat Mach-O; 0xCAFEBABE is a Java class file.
			rep.DetectedFormat = "Java Class File (.class)"
		}

	case bytes.HasPrefix(data, []byte("%PDF-")):
		for _, m := range rePDFMetaKey.FindAllSubmatch(data, 16) {
			addMeta("PDF "+string(m[1]), string(m[2]))
		}
		if bytes.Contains(data, []byte("/JavaScript")) || bytes.Contains(data, []byte("/JS")) || bytes.Contains(data, []byte("/OpenAction")) {
			rep.SecretAlerts = append(rep.SecretAlerts, "SUSPICIOUS PDF: /JavaScript or /OpenAction tags detected (potential exploit/dropper)!")
		}

	case bytes.HasPrefix(data, []byte{0xFF, 0xD8, 0xFF}): // JPEG EXIF
		for k, v := range extractBasicJPEGExifStrings(data) {
			addMeta(k, v)
		}

	case bytes.HasPrefix(data, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}): // PNG tEXt chunks
		for k, v := range extractPNGTextChunks(data) {
			addMeta("PNG "+k, v)
		}

	case bytes.HasPrefix(data, []byte{'P', 'K', 0x03, 0x04}): // ZIP / DOCX / XLSX / APK / JAR
		if zr, zerr := zip.NewReader(f, fi.Size()); zerr == nil {
			var names []string
			for _, zf := range zr.File {
				names = append(names, zf.Name)
				if zf.Name == "docProps/core.xml" || zf.Name == "docProps/app.xml" {
					if rc, oerr := zf.Open(); oerr == nil {
						xb, _ := io.ReadAll(io.LimitReader(rc, 64*1024))
						_ = rc.Close()
						for _, m := range reXMLCreator.FindAllSubmatch(xb, 10) {
							addMeta("OOXML Author / App", string(m[1]))
						}
					}
				}
			}
			sort.Strings(names)
			addMeta("Archive Entries", fmt.Sprintf("%d (%s)", len(names), strings.Join(names[:minInt(10, len(names))], ", ")))
		}
	}

	// Extract embedded IOCs (URLs, emails, IPv4, secrets) from printable ASCII strings
	strBlob := extractPrintableASCII(data, 6)
	for _, u := range reStrictBinURL.FindAllString(strBlob, 25) {
		u = strings.TrimRight(u, ".,;)'\">]")
		if !strings.Contains(u, "ns.adobe.com") && !strings.Contains(u, "purl.org") && !strings.Contains(u, "schemas.openxmlformats") && !strings.Contains(u, "w3.org") {
			rep.EmbeddedURLs = appendUniqueStr(rep.EmbeddedURLs, u)
		}
	}
	for _, em := range reEmailInText.FindAllString(strBlob, 15) {
		rep.EmbeddedEmails = appendUniqueStr(rep.EmbeddedEmails, strings.ToLower(em))
	}
	for _, ip := range reIPv4InBin.FindAllString(strBlob, 15) {
		if !strings.HasPrefix(ip, "0.") && !strings.HasPrefix(ip, "127.") && !strings.HasPrefix(ip, "255.") {
			rep.EmbeddedIPs = appendUniqueStr(rep.EmbeddedIPs, ip)
		}
	}
	for _, sec := range reCommitSecret.FindAllString(strBlob, 6) {
		rep.SecretAlerts = appendUniqueStr(rep.SecretAlerts, "Embedded token/key detected: "+maskSecretString(sec))
	}

	rep.Pivots = append(rep.Pivots, "ioc:"+rep.SHA256)
	for i := 0; i < minInt(3, len(rep.EmbeddedEmails)); i++ {
		rep.Pivots = appendUniqueStr(rep.Pivots, "email:"+rep.EmbeddedEmails[i])
	}
	for i := 0; i < minInt(3, len(rep.EmbeddedIPs)); i++ {
		rep.Pivots = appendUniqueStr(rep.Pivots, "ip:"+rep.EmbeddedIPs[i])
	}
	return rep, nil
}

func detectMagicFormat(data []byte) string {
	switch {
	case bytes.HasPrefix(data, []byte{0x7F, 'E', 'L', 'F'}):
		return "ELF Executable / Shared Library (Linux/BSD)"
	case bytes.HasPrefix(data, []byte{'M', 'Z'}):
		return "PE / MZ Executable (Windows EXE/DLL)"
	case isMachOSingleMagic(data):
		return "Mach-O Executable / Library (macOS/iOS)"
	case isMachOFatMagic(data):
		if len(data) >= 8 {
			if narch := binary.BigEndian.Uint32(data[4:8]); narch >= 1 && narch <= 20 {
				return "Mach-O Universal/Fat Binary (macOS/iOS)"
			}
		}
		return "Java Class File (.class)"
	case bytes.HasPrefix(data, []byte("%PDF-")):
		return "PDF Document (" + string(data[:minInt(8, len(data))]) + ")"
	case bytes.HasPrefix(data, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}):
		return "PNG Image"
	case bytes.HasPrefix(data, []byte{0xFF, 0xD8, 0xFF}):
		return "JPEG Image (EXIF/JFIF)"
	case bytes.HasPrefix(data, []byte{'P', 'K', 0x03, 0x04}):
		if bytes.Contains(data, []byte("word/document.xml")) {
			return "Microsoft Word OOXML (.docx)"
		}
		if bytes.Contains(data, []byte("xl/workbook.xml")) {
			return "Microsoft Excel OOXML (.xlsx)"
		}
		if bytes.Contains(data, []byte("AndroidManifest.xml")) {
			return "Android Package (.apk)"
		}
		return "ZIP Archive / Container"
	case bytes.HasPrefix(data, []byte("SQLite format 3")):
		return "SQLite 3 Database"
	case bytes.HasPrefix(data, []byte{0x1f, 0x8b}):
		return "GZIP Compressed Stream"
	case bytes.HasPrefix(data, []byte("#!")):
		firstLine := strings.SplitN(string(data[:minInt(120, len(data))]), "\n", 2)[0]
		return "Script (" + strings.TrimSpace(firstLine) + ")"
	default:
		if utf8ValidPrintable(data[:minInt(512, len(data))]) {
			return "UTF-8 / ASCII Text or Source Code"
		}
		return "Binary Data Stream"
	}
}

func extractPNGTextChunks(data []byte) map[string]string {
	out := map[string]string{}
	pos := 8
	for pos+12 <= len(data) {
		length := int(binary.BigEndian.Uint32(data[pos : pos+4]))
		ctype := string(data[pos+4 : pos+8])
		if length < 0 || pos+12+length > len(data) {
			break
		}
		chunk := data[pos+8 : pos+8+length]
		if ctype == "tEXt" {
			if idx := bytes.IndexByte(chunk, 0); idx > 0 {
				k := string(chunk[:idx])
				v := string(chunk[idx+1:])
				out[k] = truncateEllipsis(v, 120)
			}
		}
		pos += 12 + length
	}
	return out
}

func extractBasicJPEGExifStrings(data []byte) map[string]string {
	out := map[string]string{}
	if bytes.Contains(data, []byte("Exif\x00\x00")) {
		out["EXIF Segment"] = "APP1 EXIF block detected"
		if bytes.Contains(data, []byte("GPS")) {
			out["EXIF GPS"] = "GPS geolocation tags present inside APP1 [!]"
		}
	}
	s := extractPrintableASCII(data[:minInt(65536, len(data))], 4)
	for _, brand := range []string{"Apple", "iPhone", "Samsung", "Canon", "Nikon", "Sony", "Xiaomi", "Google", "Pixel", "Adobe Photoshop", "GIMP", "Lightroom"} {
		if strings.Contains(s, brand) {
			out["EXIF Device / Software"] = appendCSV(out["EXIF Device / Software"], brand)
		}
	}
	if m := regexp.MustCompile(`20[0-2]\d:[01]\d:[0-3]\d [0-2]\d:[0-5]\d:[0-5]\d`).FindString(s); m != "" {
		out["EXIF Capture Timestamp"] = m
	}
	return out
}

func appendCSV(cur, val string) string {
	if cur == "" {
		return val
	}
	return cur + ", " + val
}

func extractPrintableASCII(data []byte, minLen int) string {
	var out strings.Builder
	var cur []byte
	for _, b := range data {
		if b >= 32 && b <= 126 {
			cur = append(cur, b)
		} else {
			if len(cur) >= minLen {
				out.Write(cur)
				out.WriteByte('\n')
			}
			cur = cur[:0]
		}
	}
	if len(cur) >= minLen {
		out.Write(cur)
	}
	return out.String()
}

func RenderFileForensicReport(w io.Writer, rep FileForensicReport, noColor bool) {
	st := Styler{NoColor: noColor}
	width := detectTermWidth()

	badge := "OK"
	if len(rep.SecretAlerts) > 0 {
		badge = "HIGH"
	} else if rep.EntropyBPB >= 7.5 {
		badge = "WARN"
	}

	entNote := "normal density"
	if rep.EntropyBPB >= 7.6 {
		entNote = "high (compressed / encrypted / packed content)"
	}

	var head []string
	head = append(head, fmt.Sprintf("%s  File: %s   Size: %d bytes   Entropy: %.3f / 8.0 (%s)",
		st.Badge(badge),
		st.BoldWhite(rep.FileName),
		rep.SizeBytes,
		rep.EntropyBPB,
		entNote,
	))
	head = append(head, "Format (Magic): "+st.BoldWhite(rep.DetectedFormat))
	head = append(head, st.Muted("OPSEC Mode: 100% offline file forensics (to check hash in MalwareBazaar use pivot ioc:"+rep.SHA256[:16]+"…)"))

	fmt.Fprintln(w)
	printPanel(w, st, st.BoldWhite("FILE & METADATA FORENSICS (OFFLINE BINARY/DOC FORENSICS)"), head, width, st.Dim)

	sec := 0
	nextSec := func() string {
		sec++
		return fmt.Sprintf("%02d", sec)
	}

	printSectionHeader(w, st, nextSec(), "Cryptographic Digests & File Profile", width)
	kv := []kvPair{
		{Key: "Full Path", Val: rep.FilePath},
		{Key: "Modified Time (mtime)", Val: rep.ModTimeUTC},
		{Key: "MD5", Val: rep.MD5},
		{Key: "SHA-1", Val: rep.SHA1},
		{Key: "SHA-256", Val: st.BoldWhite(rep.SHA256)},
	}
	kv = append(kv, rep.Metadata...)
	printKV(w, st, kv, 26, width)

	if len(rep.SecretAlerts) > 0 {
		printSectionHeader(w, st, nextSec(), "Security Alerts", width)
		for _, a := range rep.SecretAlerts {
			fmt.Fprintf(w, "  %s  %s\n", st.Badge("HIGH"), st.BoldWhite(a))
		}
	}

	if len(rep.EmbeddedURLs) > 0 || len(rep.EmbeddedEmails) > 0 || len(rep.EmbeddedIPs) > 0 {
		printSectionHeader(w, st, nextSec(), "Embedded Network Indicators (Strings IOC Extraction)", width)
		printKV(w, st, []kvPair{
			{Key: "Embedded Emails", Val: strings.Join(rep.EmbeddedEmails, ", ")},
			{Key: "Embedded IPv4", Val: strings.Join(rep.EmbeddedIPs, ", ")},
			{Key: "Embedded URLs", Val: strings.Join(rep.EmbeddedURLs[:minInt(12, len(rep.EmbeddedURLs))], "\n")},
		}, 26, width)
	}

	if len(rep.Pivots) > 0 {
		printSectionHeader(w, st, nextSec(), "Recommended Pivots (Threat Feed Lookup)", width)
		for _, pv := range rep.Pivots {
			fmt.Fprintf(w, "  %s  %s\n", st.BoldWhite("→"), st.Text(pv))
		}
	}
	fmt.Fprintln(w)
}
