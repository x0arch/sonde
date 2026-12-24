package modules

import (
	"context"
	"fmt"
	"github.com/x0arch/sonde/internal/netx"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

func RunSiteAudit(
	ctx context.Context,
	target string,
	proxy *ProxyConfig,
	timeout time.Duration,
	skipExitCheck, skipCT, skipSubProbe bool,
	maxSubdomains int,
	prog *ProgressUI,
) (FullAuditReport, error) {
	hostname, port, basePath, err := netx.ParseTarget(target)
	if err != nil {
		return FullAuditReport{}, err
	}
	baseDomain := netx.RegisteredDomainGuess(hostname)

	rep := FullAuditReport{
		TargetInput:     target,
		Hostname:        hostname,
		BaseDomain:      baseDomain,
		Port:            port,
		TimestampUTC:    time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
		IPIntel:         []IpIntel{},
		Recommendations: []string{},
	}

	var (
		ctProvider string
		ctMap      map[string]ctEntryInfo
		wildcards  map[string]bool
		wg         sync.WaitGroup
	)

	wg.Add(3)
	go func() {
		defer wg.Done()
		prog.UpdatePhase("opsec", "verifying exit IP")
		rep.Anonymity = netx.CheckExitNode(ctx, proxy, timeout, skipExitCheck)
		if rep.Anonymity.ExitIPMasked != "" {
			prog.DonePhase("opsec", "exit node: "+rep.Anonymity.ExitIPMasked)
		} else {
			prog.DonePhase("opsec", rep.Anonymity.TunnelLabel)
		}
	}()
	go func() {
		defer wg.Done()
		prog.UpdatePhase("dns", "querying DoH → "+hostname)
		rep.DNS = AuditDNS(ctx, hostname, baseDomain, proxy, timeout)
		prog.UpdatePhase("dns", "querying RDAP registries")
		rep.IPIntel = AuditIPs(ctx, rep.DNS, proxy, timeout)
		prog.DonePhase("dns", fmt.Sprintf("network addresses: %d", len(rep.IPIntel)))
	}()
	go func() {
		defer wg.Done()
		prog.UpdatePhase("tls", fmt.Sprintf("%s:%d", hostname, port))
		rep.TLS = AuditTLS(ctx, hostname, port, proxy, timeout)
		if rep.TLS.Available {
			prog.DonePhase("tls", rep.TLS.Protocol)
		} else {
			prog.DonePhase("tls", "session unavailable")
		}
	}()

	if skipCT {
		prog.DonePhase("ct", "disabled (--no-ct)")
	} else {
		wg.Add(1)
		go func() {
			defer wg.Done()
			prog.UpdatePhase("ct", "querying crt.sh / CertSpotter")
			ctProvider, ctMap, wildcards = FetchCTSubdomains(ctx, baseDomain, proxy, timeout)
			prog.DonePhase("ct", fmt.Sprintf("certificate records: %d", len(ctMap)))
		}()
	}

	wg.Wait()

	prog.UpdatePhase("paths", "analyzing DOM, JS modules, and Soft-404 calibration")
	rep.HTTP = AuditHTTP(
		ctx,
		hostname,
		baseDomain,
		port,
		basePath,
		rep.DNS.Records["CNAME"],
		rep.IPIntel,
		proxy,
		timeout,
		func(done, total int) {
			prog.UpdatePhase("paths", fmt.Sprintf("%d/%d signatures", done, total))
		},
	)
	prog.DonePhase("paths", fmt.Sprintf("active endpoints: %d", rep.HTTP.PathMap.ActivePathsFound))

	rep.Subdomains = AggregateSubdomains(
		baseDomain,
		hostname,
		ctProvider,
		ctMap,
		wildcards,
		rep.TLS.SANAll,
		rep.DNS,
		rep.HTTP.FirstPartySubdomains,
	)

	if skipSubProbe || len(rep.Subdomains.Entries) == 0 {
		prog.DonePhase("subs", fmt.Sprintf("hosts: %d", rep.Subdomains.TotalFound))
	} else {
		probeLimit := 80
		if maxSubdomains > probeLimit {
			probeLimit = minInt(maxSubdomains, 150)
		}
		if maxSubdomains == 0 {
			probeLimit = minInt(len(rep.Subdomains.Entries), 150)
		}
		toCheck := minInt(len(rep.Subdomains.Entries), probeLimit)
		prog.UpdatePhase("subs", fmt.Sprintf("0/%d hosts", toCheck))
		ProbeSubdomains(ctx, &rep.Subdomains, proxy, timeout, probeLimit, func(done, total int) {
			prog.UpdatePhase("subs", fmt.Sprintf("%d/%d hosts", done, total))
		})
		prog.DonePhase("subs", fmt.Sprintf("reachable: %d of %d", rep.Subdomains.LiveCount, rep.Subdomains.TotalFound))
	}

	ComputeScoreAndRecommendations(&rep)
	return rep, nil
}

func RenderSiteReport(w io.Writer, audit FullAuditReport, noColor, showRawHeaders bool, maxSubdomains int) {
	st := Styler{NoColor: noColor}
	width := detectTermWidth()

	fmt.Fprintln(w)

	// --- INFRASTRUCTURE AUDIT SUMMARY ---
	anon := audit.Anonymity
	var opsecLine string
	if anon.AnonymousMode {
		torTag := ""
		if anon.IsTorExit != nil {
			if *anon.IsTorExit {
				torTag = " (Tor Exit)"
			} else {
				torTag = " (Proxy/VPN)"
			}
		}
		exitTag := ""
		if anon.ExitIPMasked != "" {
			exitTag = fmt.Sprintf("  •  Exit node: %s%s", anon.ExitIPMasked, torTag)
		}
		opsecLine = fmt.Sprintf("%s %s [%s]%s  •  %s",
			st.Badge("ANON"), anon.TunnelURL, anon.TunnelLabel, exitTag, anon.DNSMode)
	} else {
		opsecLine = fmt.Sprintf("%s Direct connection from local interface (--direct)", st.Badge("DIRECT"))
	}

	sf := audit.HTTP.ServerForensics
	srvSummary := sf.ServerFamily
	if srvSummary == "" {
		srvSummary = sf.PrimaryServer
	}
	if srvSummary == "" {
		srvSummary = "Unidentified (hidden)"
	}
	if sf.ExactVersion != "" && !strings.Contains(srvSummary, sf.ExactVersion) {
		srvSummary = fmt.Sprintf("%s (v%s)", srvSummary, sf.ExactVersion)
	}

	var protParts []string
	for _, p := range audit.HTTP.ProtectionDetected {
		protParts = append(protParts, fmt.Sprintf("%s [%s]", p.Provider, p.Role))
	}
	protText := st.Yellow("No WAF/CDN signatures detected (direct hosting or transparent proxy)")
	if len(protParts) > 0 {
		protText = st.BoldCyan(strings.Join(protParts, ", "))
	}

	var ipList []string
	for _, i := range audit.IPIntel {
		ipList = append(ipList, i.IP)
	}
	ipsStr := "unresolved"
	if len(ipList) > 0 {
		ipsStr = strings.Join(ipList, ", ")
	}

	tlsStr := "Unavailable"
	if audit.TLS.Available {
		proto := orDash(audit.TLS.Protocol)
		alpn := orDash(audit.TLS.ALPN)
		tlsStr = fmt.Sprintf("%s | ALPN: %s", proto, alpn)
		if audit.HTTP.HTTP3Advertised {
			tlsStr += " | HTTP/3 (QUIC)"
		}
	}

	passKV := []kvPair{
		{"Anonymity Layer:", opsecLine},
		{"Target Host:", st.BoldWhite(fmt.Sprintf("%s:%d  (base domain: %s)", audit.Hostname, audit.Port, audit.BaseDomain))},
	}
	if audit.HTTP.FinalURL != "" {
		titleSfx := ""
		if audit.HTTP.PageTitle != "" {
			titleSfx = fmt.Sprintf("  —  «%s»", audit.HTTP.PageTitle)
		}
		passKV = append(passKV, kvPair{
			"Final URL:",
			fmt.Sprintf("%s  [HTTP %d, %.1f ms]%s", audit.HTTP.FinalURL, audit.HTTP.StatusCode, audit.HTTP.TotalLatencyMS, titleSfx),
		})
	} else if audit.HTTP.Error != "" {
		passKV = append(passKV, kvPair{"Connection Status:", st.Red("Transport error: " + audit.HTTP.Error)})
	}
	passKV = append(passKV,
		kvPair{"Network Addresses:", ipsStr},
		kvPair{"Server Core:", st.Bold(srvSummary)},
		kvPair{"Perimeter Defense:", protText},
		kvPair{"Transport Layer:", tlsStr},
		kvPair{"Attack Surface:", fmt.Sprintf(
			"Subdomains: %d (live: %d)  •  Web endpoints: %d  •  Directories: %d  •  External hosts: %d",
			audit.Subdomains.TotalFound,
			audit.Subdomains.LiveCount,
			audit.HTTP.PathMap.ActivePathsFound,
			len(audit.HTTP.PathMap.Sections),
			len(audit.HTTP.ExternalDomains),
		)},
		kvPair{"Security Grade:", st.Grade(audit.Grade, audit.Score)},
	)

	passLines := []string{""}
	passLines = append(passLines, formatKVLines(st, passKV, 23, width-6)...)
	passLines = append(passLines, "")
	panelTitle := st.Bold("INFRASTRUCTURE AUDIT SUMMARY") + "  " + st.Dim("("+audit.TimestampUTC+")")
	printPanel(w, st, panelTitle, passLines, width, st.Dim)

	// --- [01] NETWORK INFRASTRUCTURE, SUBNETS (RDAP), AND DNS POLICIES ---
	printSectionHeader(w, st, "01", "NETWORK INFRASTRUCTURE, SUBNET REGISTRIES (RDAP) & DNS POLICIES", width)
	if len(audit.IPIntel) > 0 {
		var ipRows [][]string
		for _, item := range audit.IPIntel {
			netLabel := strings.Trim(strings.Join(filterNonEmpty(item.NetworkName, item.Handle), " / "), " /")
			if netLabel == "" {
				netLabel = "—"
			}
			ipRows = append(ipRows, []string{
				st.Bold(item.IP),
				orDash(item.CIDR),
				netLabel,
				orDash(item.Organization),
				orDash(item.Country),
				st.Dim(orDash(item.PTR)),
			})
		}
		printTable(w, st, []colSpec{
			{"IP Address", 18, false},
			{"Prefix (CIDR)", 18, false},
			{"Network / Handle", 24, false},
			{"Autonomous Organization", 26, false},
			{"CC", 6, false},
			{"Reverse DNS (PTR)", maxInt(14, width-110), false},
		}, ipRows, width)
		fmt.Fprintln(w)
	}

	var dnsRows [][]string
	for _, rt := range []string{"CNAME", "NS", "MX", "CAA"} {
		vals := audit.DNS.Records[rt]
		if len(vals) > 0 {
			lim := vals
			if len(lim) > 5 {
				lim = lim[:5]
			}
			dnsRows = append(dnsRows, []string{st.Bold(rt), st.Badge("INFO"), strings.Join(lim, "  |  ")})
		} else if rt == "CAA" {
			dnsRows = append(dnsRows, []string{st.Bold("CAA"), st.Badge("WARN"), "Missing (certificate issuance is not restricted to a specific CA)"})
		}
	}
	dnssecOK := audit.DNS.DNSSECValidated || audit.DNS.DNSSECKeys
	dnssecDesc := "Zone is not signed"
	if audit.DNS.DNSSECValidated {
		dnssecDesc = "Cryptographic signature valid (AD=true)"
	} else if audit.DNS.DNSSECKeys {
		dnssecDesc = "DNSKEY keys published"
	}
	dnssecBadge := "INFO"
	if dnssecOK {
		dnssecBadge = "OK"
	}
	dnsRows = append(dnsRows, []string{st.Bold("DNSSEC"), st.Badge(dnssecBadge), dnssecDesc})

	spfBadge := "INFO"
	if audit.DNS.SPF != "" {
		spfBadge = audit.DNS.SPFStatus
	} else if len(audit.DNS.Records["MX"]) > 0 {
		spfBadge = "FAIL"
	}
	dnsRows = append(dnsRows, []string{st.Bold("SPF"), st.Badge(spfBadge), orText(audit.DNS.SPF, "Not configured")})

	dmarcBadge := "INFO"
	if audit.DNS.DMARC != "" {
		dmarcBadge = audit.DNS.DMARCStatus
	} else if len(audit.DNS.Records["MX"]) > 0 {
		dmarcBadge = "FAIL"
	}
	dnsRows = append(dnsRows, []string{st.Bold("DMARC"), st.Badge(dmarcBadge), orText(audit.DNS.DMARC, "Not configured")})

	printTable(w, st, []colSpec{
		{"Resource Record", 16, false},
		{"Status", 8, false},
		{"Value (DNS-over-HTTPS)", maxInt(40, width-32), false},
	}, dnsRows, width)

	// --- [02] SERVER CORE, TECH STACK, AND PERIMETER DEFENSE ---
	if audit.HTTP.Reachable {
		printSectionHeader(w, st, "02", "SERVER CORE, TECH STACK & PERIMETER DEFENSE (WAF / CDN)", width)
		var srvKV []kvPair
		if sf.PrimaryServer != "" {
			srvKV = append(srvKV, kvPair{"Server Header:", sf.PrimaryServer})
		} else {
			srvKV = append(srvKV, kvPair{"Server Header:", st.Dim("Suppressed (not sent)")})
		}
		if sf.ServerFamily != "" {
			verPart := ""
			if sf.ExactVersion != "" {
				verPart = fmt.Sprintf(" (version %s)", sf.ExactVersion)
			}
			notePart := ""
			if sf.VersionNote != "" {
				notePart = " — " + sf.VersionNote
			}
			srvKV = append(srvKV, kvPair{"Core Verification:", sf.ServerFamily + verPart + notePart})
		}
		if sf.ErrorPageBanner != "" {
			srvKV = append(srvKV, kvPair{"HTTP Error Signature:", st.Yellow(sf.ErrorPageBanner)})
		}
		if len(sf.HopBanners) > 1 {
			lim := sf.HopBanners
			if len(lim) > 6 {
				lim = lim[:6]
			}
			srvKV = append(srvKV, kvPair{"Banner Trace:", strings.Join(lim, "  →  ")})
		}
		if sf.ETagAnalysis != "" {
			srvKV = append(srvKV, kvPair{"ETag Header Analysis:", sf.ETagAnalysis})
		}
		if len(sf.ProxyGatewayHints) > 0 {
			srvKV = append(srvKV, kvPair{"Balancers / Gateways:", strings.Join(sf.ProxyGatewayHints, "\n")})
		}
		if len(sf.CacheLayers) > 0 {
			srvKV = append(srvKV, kvPair{"Caching Layer:", strings.Join(sf.CacheLayers, "  |  ")})
		}
		if len(audit.HTTP.ProtectionDetected) > 0 {
			var wLines []string
			for _, p := range audit.HTTP.ProtectionDetected {
				wLines = append(wLines, fmt.Sprintf("%s — %s (%s)", p.Provider, p.Role, p.Evidence))
			}
			srvKV = append(srvKV, kvPair{"WAF / CDN Filtering:", st.Cyan(strings.Join(wLines, "\n"))})
		} else {
			srvKV = append(srvKV, kvPair{"WAF / CDN Filtering:", st.Yellow("No external cloud filter detected via headers, CNAME, or ASN")})
		}
		if len(audit.HTTP.StackSignals) > 0 {
			srvKV = append(srvKV, kvPair{"App Stack / CMS:", strings.Join(audit.HTTP.StackSignals, "\n")})
		} else {
			srvKV = append(srvKV, kvPair{"App Stack / CMS:", st.Dim("No explicit framework signatures exposed")})
		}
		srvKV = append(srvKV, kvPair{
			"Transport Protocol:",
			fmt.Sprintf("%s  •  Forced HTTPS (80→443): %s  •  HTTP/3 (Alt-Svc): %s",
				audit.HTTP.HTTPVersion, yesNo(audit.HTTP.HTTPSEnforced), yesNo(audit.HTTP.HTTP3Advertised)),
		})
		if len(audit.HTTP.Redirects) > 1 {
			var hops []string
			for _, h := range audit.HTTP.Redirects {
				hops = append(hops, fmt.Sprintf("[%d, %.1f ms] %s", h.StatusCode, h.LatencyMS, h.URL))
			}
			srvKV = append(srvKV, kvPair{"Redirect Chain:", strings.Join(hops, "  →  ")})
		}
		for _, ln := range formatKVLines(st, srvKV, 24, width-2) {
			fmt.Fprintln(w, "  "+ln)
		}
	}

	// --- [03] SUBDOMAIN INVENTORY AND HOST REACHABILITY ---
	printSectionHeader(w, st, "03", fmt.Sprintf("SUBDOMAIN INVENTORY FOR %s & HOST STATUS (OSINT / CT)", strings.ToUpper(audit.BaseDomain)), width)
	subRep := audit.Subdomains
	metaParts := []string{
		fmt.Sprintf("Hosts discovered: %s", st.Bold(strconv.Itoa(subRep.TotalFound))),
		fmt.Sprintf("Reachable: %s", st.BoldGreen(strconv.Itoa(subRep.LiveCount))),
		fmt.Sprintf("Probed: %d", subRep.ProbedCount),
	}
	if subRep.CTProvider != "" {
		metaParts = append(metaParts, "Registry: "+subRep.CTProvider)
	}
	if len(subRep.WildcardCerts) > 0 {
		wc := subRep.WildcardCerts
		if len(wc) > 4 {
			wc = wc[:4]
		}
		metaParts = append(metaParts, "Wildcard: "+strings.Join(wc, ", "))
	}
	fmt.Fprintln(w, "  "+strings.Join(metaParts, "  •  "))

	if len(subRep.Entries) > 0 {
		fmt.Fprintln(w)
		lim := subRep.Entries
		if maxSubdomains > 0 && len(lim) > maxSubdomains {
			lim = lim[:maxSubdomains]
		}
		var subRows [][]string
		for _, e := range lim {
			badgeStr := st.HTTPCodeBadge(e.StatusCode, e.ProbeState)
			nameCell := st.Bold(e.Subdomain)
			var detailCell string

			switch e.ProbeState {
			case "LIVE":
				detailCell = st.Green(e.ProbeDetail)
			case "RESTRICTED":
				detailCell = st.Yellow(e.ProbeDetail)
			case "REDIRECT":
				detailCell = st.Cyan(e.ProbeDetail)
			case "HTTP_ERROR", "TLS_ERROR":
				detailCell = st.Red(e.ProbeDetail)
			case "PRIVATE_IP":
				nameCell = e.Subdomain
				detailCell = st.Dim(e.ProbeDetail)
			case "NO_DNS", "DOWN":
				nameCell = st.Dim(e.Subdomain)
				detailCell = st.Dim(e.ProbeDetail)
			default:
				nameCell = st.Dim(e.Subdomain)
				detailCell = st.Dim("Outside active probe limit")
			}

			srcInfo := strings.Join(e.Sources, ", ")
			if e.CTValidUntil != "" {
				if e.CTActive != nil && *e.CTActive {
					srcInfo += fmt.Sprintf(" (CT until %s)", e.CTValidUntil)
				} else {
					srcInfo += fmt.Sprintf(" (expired %s)", e.CTValidUntil)
				}
			}

			subRows = append(subRows, []string{
				nameCell,
				badgeStr,
				detailCell,
				st.Dim(srcInfo),
			})
		}
		printTable(w, st, []colSpec{
			{"Subdomain Host", 32, false},
			{"Code", 8, false},
			{"Host State / Service Response", maxInt(34, width-80), false},
			{"Sources / CT Expiry", 30, false},
		}, subRows, width)

		if maxSubdomains > 0 && len(subRep.Entries) > maxSubdomains {
			fmt.Fprintln(w)
			fmt.Fprintln(w, st.Dim(fmt.Sprintf("  … showing %d of %d hosts (reachable hosts sorted first; full list: --max-subdomains 0)",
				maxSubdomains, len(subRep.Entries))))
		}
	} else {
		fmt.Fprintln(w, st.Dim("  No additional subdomains found in Certificate Transparency logs, SANs, or DNS."))
	}

	// --- [04] ENTRY POINTS, SERVICE ENDPOINTS, AND APP ROUTING ---
	if audit.HTTP.Reachable {
		printSectionHeader(w, st, "04", "ENTRY POINTS, SERVICE ENDPOINTS & APPLICATION ROUTING", width)
		pm := audit.HTTP.PathMap

		fmt.Fprintf(w, "  Catalog signatures: %s  •  JS modules analyzed: %s  •  Active endpoints found: %s\n",
			st.Bold(strconv.Itoa(pm.CatalogChecked)),
			st.Bold(strconv.Itoa(pm.JSBundlesScanned)),
			st.BoldGreen(strconv.Itoa(pm.ActivePathsFound)),
		)

		if len(pm.DiscoveredPaths) > 0 {
			fmt.Fprintln(w)
			var pRows [][]string
			for _, dp := range pm.DiscoveredPaths {
				codeBadge := st.HTTPCodeBadge(dp.StatusCode, dp.State)
				sumCell := dp.Summary
				switch dp.State {
				case "OK":
					sumCell = st.Green(dp.Summary)
				case "AUTH":
					sumCell = st.Yellow(dp.Summary)
				case "REDIRECT":
					sumCell = st.Cyan(dp.Summary)
				default:
					sumCell = st.Dim(dp.Summary)
				}
				pRows = append(pRows, []string{
					st.Bold(dp.Path),
					codeBadge,
					dp.Category,
					strings.Join(dp.Sources, ", "),
					sumCell,
				})
			}
			printTable(w, st, []colSpec{
				{"Endpoint / Route", 28, false},
				{"Code", 8, false},
				{"Resource Class", 26, false},
				{"Source", 18, false},
				{"Response Summary", maxInt(24, width-94), false},
			}, pRows, width)
		} else {
			fmt.Fprintln(w)
			fmt.Fprintln(w, st.Dim("  No public service endpoints found (responses matched 404 / Soft-404)."))
		}

		var pmKV []kvPair
		if len(pm.SitemapsDeclared) > 0 {
			lim := pm.SitemapsDeclared
			if len(lim) > 3 {
				lim = lim[:3]
			}
			pmKV = append(pmKV, kvPair{"Sitemap Indexes:", strings.Join(lim, ", ")})
		}
		if len(pm.Forms) > 0 {
			lim := pm.Forms
			if len(lim) > 6 {
				lim = lim[:6]
			}
			pmKV = append(pmKV, kvPair{"HTML Form Handlers:", strings.Join(lim, "  |  ")})
		}
		if len(pmKV) > 0 {
			fmt.Fprintln(w)
			for _, ln := range formatKVLines(st, pmKV, 24, width-2) {
				fmt.Fprintln(w, "  "+ln)
			}
		}

		if len(pm.Sections) > 0 {
			fmt.Fprintln(w)
			lim := pm.Sections
			if len(lim) > 18 {
				lim = lim[:18]
			}
			var secRows [][]string
			for _, s := range lim {
				secRows = append(secRows, []string{
					st.Bold(s.Prefix),
					strings.Join(s.Sources, ", "),
					strconv.Itoa(s.URLCount),
					st.Dim(s.SamplePath),
				})
			}
			printTable(w, st, []colSpec{
				{"Directory / Prefix", 26, false},
				{"Discovery Sources", 30, false},
				{"Assets", 7, true},
				{"Sample Route", maxInt(28, width-74), false},
			}, secRows, width)
		}
	}

	// --- [05] FRONTEND, JS RECON, AND CLIENT STORAGE ---
	if audit.HTTP.Reachable {
		printSectionHeader(w, st, "05", "FRONTEND, JS RECON & CLIENT STORAGE", width)
		ni := audit.HTTP.NetworkInspector

		var jsMods []string
		for _, wf := range ni.Waterfall {
			if wf.ResourceType == "script" && strings.TrimSpace(wf.ShortPath) != "" {
				jsMods = append(jsMods, wf.ShortPath)
			}
		}

		var revKV []kvPair
		if len(jsMods) > 0 {
			revKV = append(revKV, kvPair{"Site JS Modules:", strings.Join(jsMods, ", ")})
		}
		if len(ni.CustomHeaders) > 0 {
			revKV = append(revKV, kvPair{"Protocol Headers:", strings.Join(ni.CustomHeaders, ", ")})
		}
		if len(ni.AuthMechanisms) > 0 {
			revKV = append(revKV, kvPair{"Auth Scheme:", st.Cyan(strings.Join(ni.AuthMechanisms, "  |  "))})
		}
		if len(ni.ClientStorageKeys) > 0 {
			revKV = append(revKV, kvPair{"Client Storage:", strings.Join(ni.ClientStorageKeys, ", ")})
		}
		if len(ni.RealtimeProtocols) > 0 {
			revKV = append(revKV, kvPair{"Transport Protocols:", st.Cyan(strings.Join(ni.RealtimeProtocols, "  |  "))})
		}
		if len(ni.GraphQLOperations) > 0 {
			revKV = append(revKV, kvPair{"GraphQL Operations:", strings.Join(ni.GraphQLOperations, ", ")})
		}
		if len(ni.SourceMaps) > 0 {
			var smParts []string
			for _, sm := range ni.SourceMaps {
				if sm.Accessible {
					smParts = append(smParts, st.Yellow(fmt.Sprintf("[EXPOSED] %s (%s)", sm.MapURL, formatBytesShort(sm.SizeBytes))))
				} else {
					smParts = append(smParts, st.Dim(fmt.Sprintf("[closed: HTTP %d] %s.map", sm.StatusCode, sm.Module)))
				}
			}
			revKV = append(revKV, kvPair{"Source Maps:", strings.Join(smParts, "  •  ")})
		}

		if len(ni.APICalls) > 0 {
			lim := ni.APICalls
			if len(lim) > 25 {
				lim = lim[:25]
			}
			var apiRows [][]string
			for _, ac := range lim {
				methStyled := st.BoldCyan(ac.Method)
				if ac.Method == "POST" || ac.Method == "PUT" || ac.Method == "DELETE" {
					methStyled = st.BoldYellow(ac.Method)
				} else if ac.Method == "WS" || ac.Method == "SSE" {
					methStyled = st.BoldGreen(ac.Method)
				}
				apiRows = append(apiRows, []string{
					ac.Transport,
					methStyled,
					st.Bold(ac.Endpoint),
					st.Dim(ac.SourceModule),
					ac.ParamsHint,
				})
			}
			printTable(w, st, []colSpec{
				{"Transport / API", 16, false},
				{"Method", 9, false},
				{"Target Endpoint / Pattern", 38, false},
				{"Module", 18, false},
				{"Parameters / Signature", maxInt(22, width-96), false},
			}, apiRows, width)
			if len(revKV) > 0 {
				fmt.Fprintln(w)
			}
		}

		if len(revKV) > 0 {
			for _, ln := range formatKVLines(st, revKV, 24, width-2) {
				fmt.Fprintln(w, "  "+ln)
			}
		} else if len(ni.APICalls) == 0 {
			fmt.Fprintln(w, st.Dim("  No explicit JS modules, client API calls, or storage keys detected."))
		}
	}

	// --- [06] EXTERNAL INTEGRATIONS AND INTEGRITY CONTROL (SRI) ---
	if audit.HTTP.Reachable {
		printSectionHeader(w, st, "06", fmt.Sprintf("EXTERNAL INTEGRATIONS, THIRD-PARTY HOSTS & SRI CHECK (%d)", len(audit.HTTP.ExternalDomains)), width)
		if len(audit.HTTP.ExternalDomains) > 0 {
			lim := audit.HTTP.ExternalDomains
			if len(lim) > 30 {
				lim = lim[:30]
			}
			var extRows [][]string
			for _, e := range lim {
				hasType := func(want string) bool {
					for _, t := range e.UsageTypes {
						if t == want {
							return true
						}
					}
					return false
				}
				var note string
				switch {
				case hasType("script"):
					if e.SRIProtected {
						note = st.Green("Verified (SRI)")
					} else if strings.HasPrefix(e.Category, "Subdomain") {
						note = st.Dim("Internal host (1st-party)")
					} else {
						note = st.Yellow("External JS without SRI hash")
					}
				case hasType("iframe"):
					note = st.Cyan("Embedded frame (iframe)")
				case hasType("form-action"):
					note = st.Yellow("External form target")
				case hasType("websocket"):
					note = st.Cyan("WebSocket channel")
				default:
					note = st.Dim(truncateEllipsis(e.SampleURL, 34))
				}
				extRows = append(extRows, []string{
					st.Bold(e.Domain),
					e.Category,
					strings.Join(e.UsageTypes, ", "),
					strconv.Itoa(e.RefCount),
					note,
				})
			}
			printTable(w, st, []colSpec{
				{"External Host", 30, false},
				{"Functional Class", 30, false},
				{"Connection Type", 22, false},
				{"Refs", 6, true},
				{"Integrity Check (SRI)", maxInt(20, width-102), false},
			}, extRows, width)
		} else {
			fmt.Fprintln(w, st.Green("  Resource is self-contained: no third-party executable scripts, iframes, or external CDNs."))
		}

		if len(audit.HTTP.ExternalLinksDomains) > 0 {
			lim := audit.HTTP.ExternalLinksDomains
			more := ""
			if len(lim) > 14 {
				more = fmt.Sprintf(" (+%d)", len(lim)-14)
				lim = lim[:14]
			}
			fmt.Fprintln(w)
			fmt.Fprintln(w, "  "+st.Dim("Outbound navigation links (<a href>): ")+strings.Join(lim, ", ")+more)
		}
	}

	// --- [07] TRANSPORT CRYPTOGRAPHY (TLS), OWASP POLICIES, AND SESSIONS ---
	printSectionHeader(w, st, "07", "TRANSPORT CRYPTOGRAPHY (TLS), OWASP POLICIES & SESSIONS", width)
	var tlsKV []kvPair
	if !audit.TLS.Available {
		tlsKV = append(tlsKV, kvPair{"TLS Status:", st.BoldRed("TLS cryptographic session unavailable")})
	} else {
		if audit.TLS.Trusted {
			tlsKV = append(tlsKV, kvPair{"X.509 Trust Chain:", st.Green("Verified (trusted CA)")})
		} else {
			tlsKV = append(tlsKV, kvPair{"X.509 Trust Chain:", st.BoldRed("Verification failed: " + audit.TLS.TrustError)})
		}
		tlsKV = append(tlsKV,
			kvPair{
				"Cipher Parameters:",
				fmt.Sprintf("%s (ALPN: %s)  •  %s (%d-bit, PFS: %s)",
					audit.TLS.Protocol, orDash(audit.TLS.ALPN), audit.TLS.CipherName, audit.TLS.CipherBits, yesNo(audit.TLS.ForwardSecrecy)),
			},
			kvPair{
				"Public Key & CA:",
				fmt.Sprintf("%s (%d-bit)  •  Subject: %s  •  Issuer: %s",
					audit.TLS.PubKeyType, audit.TLS.PubKeyBits, audit.TLS.Subject, audit.TLS.Issuer),
			},
		)
		daysStr := "—"
		if audit.TLS.DaysRemaining != nil {
			daysStr = strconv.Itoa(*audit.TLS.DaysRemaining)
		}
		tlsKV = append(tlsKV, kvPair{
			"Validity & SCT:",
			fmt.Sprintf("%s → %s (days left: %s)  •  SCT: %s",
				audit.TLS.NotBefore, audit.TLS.NotAfter, daysStr, yesNo(audit.TLS.HasSCT)),
		})
		if len(audit.TLS.SANAll) > 0 {
			lim := audit.TLS.SANAll
			more := ""
			if audit.TLS.SANCount > 10 {
				more = fmt.Sprintf(" (+%d)", audit.TLS.SANCount-10)
			}
			if len(lim) > 10 {
				lim = lim[:10]
			}
			tlsKV = append(tlsKV, kvPair{"Subject Alt Names:", strings.Join(lim, ", ") + more})
		}
	}
	for _, ln := range formatKVLines(st, tlsKV, 24, width-2) {
		fmt.Fprintln(w, "  "+ln)
	}

	if audit.HTTP.Reachable {
		fmt.Fprintln(w)
		var hdrRows [][]string
		for _, chk := range audit.HTTP.HeaderChecks {
			hdrRows = append(hdrRows, []string{
				st.Bold(chk.Name),
				st.Badge(chk.Status),
				chk.Value,
				chk.Note,
			})
		}
		printTable(w, st, []colSpec{
			{"Security Header (OWASP)", 28, false},
			{"Status", 8, false},
			{"Current Value", 34, false},
			{"Audit Finding", maxInt(24, width-82), false},
		}, hdrRows, width)

		if len(audit.HTTP.Cookies) > 0 {
			fmt.Fprintln(w)
			var ckRows [][]string
			for _, ck := range audit.HTTP.Cookies {
				ckRows = append(ckRows, []string{
					st.Bold(ck.Name),
					st.Badge(ck.Status),
					yesNo(ck.Secure),
					yesNo(ck.HttpOnly),
					orDash(ck.SameSite),
				})
			}
			printTable(w, st, []colSpec{
				{"Cookie Name", 32, false},
				{"Status", 8, false},
				{"Secure", 8, false},
				{"HttpOnly", 10, false},
				{"SameSite", 14, false},
			}, ckRows, width)
		}

		if showRawHeaders && len(audit.HTTP.RawHeaders) > 0 {
			fmt.Fprintln(w)
			keys := make([]string, 0, len(audit.HTTP.RawHeaders))
			for k := range audit.HTTP.RawHeaders {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var rawRows [][]string
			for _, k := range keys {
				rawRows = append(rawRows, []string{st.Bold(k), audit.HTTP.RawHeaders[k]})
			}
			printTable(w, st, []colSpec{
				{"HTTP Response Header", 30, false},
				{"Value", maxInt(40, width-38), false},
			}, rawRows, width)
		}
	}

	fmt.Fprintln(w)
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

func orText(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func yesNo(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}

func filterNonEmpty(items ...string) []string {
	var out []string
	for _, it := range items {
		if strings.TrimSpace(it) != "" {
			out = append(out, it)
		}
	}
	return out
}
