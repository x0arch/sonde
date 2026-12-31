package modules

import (
	"fmt"
	"io"
	"strconv"
	"strings"
)

func formatBandwidth(bps int64) string {
	if bps <= 0 {
		return ""
	}
	mbps := float64(bps*8) / 1_000_000.0
	if mbps >= 1000 {
		return fmt.Sprintf("%.2f Gbps", mbps/1000.0)
	}
	return fmt.Sprintf("%.1f Mbps", mbps)
}

func RenderIPReport(w io.Writer, rep IPCheckReport, noColor bool, maxDomains int) {
	st := Styler{NoColor: noColor}
	width := detectTermWidth()
	const keyW = 25

	tgt := rep.Target
	vrd := rep.Verdict

	var borderFn func(string) string
	var scoreColorFn func(string) string
	badge := "OK"
	switch {
	case tgt.IsBogon:
		borderFn = st.Cyan
		scoreColorFn = st.BoldCyan
		badge = "INFO"
	case vrd.RiskScore < 20:
		borderFn = st.Green
		scoreColorFn = st.BoldGreen
		badge = "OK"
	case vrd.RiskScore < 45:
		borderFn = st.Yellow
		scoreColorFn = st.BoldYellow
		badge = "WARN"
	case vrd.RiskScore < 75:
		borderFn = st.Yellow
		scoreColorFn = st.BoldYellow
		badge = "WARN"
	default:
		borderFn = st.Red
		scoreColorFn = st.BoldRed
		badge = "HIGH"
	}

	title := st.BoldWhite(tgt.IP) + " " + st.Dim("("+tgt.Version+")")
	if tgt.InputDomain != "" {
		title += " ← " + st.BoldCyan(tgt.InputDomain)
	}
	if tgt.IsSelf {
		title += " " + st.Badge("SELF")
	}

	if tgt.IsBogon {
		lines := []string{
			st.Badge(badge) + " " + scoreColorFn(vrd.RiskLevel),
			st.Bold("Address type: ") + vrd.UsageType,
			st.Dim(vrd.Summary),
		}
		for _, r := range vrd.Reasons {
			lines = append(lines, "• "+r)
		}
		fmt.Fprintln(w)
		printPanel(w, st, title, lines, width, borderFn)
		return
	}

	// Risk bar 0..100 (20 blocks)
	filled := (vrd.RiskScore + 2) / 5
	if filled > 20 {
		filled = 20
	}
	bar := strings.Repeat("█", filled) + strings.Repeat("░", 20-filled)

	metaLine := fmt.Sprintf("Tunnel: %s  │  Sources: %d/%d  │  Elapsed: %d ms",
		rep.TunnelMode, rep.SourcesStat.OK, rep.SourcesStat.Queried, rep.DurationMs)
	if tgt.SelfTrace != "" {
		metaLine += "  │  " + tgt.SelfTrace
	}

	if vrd.RiskUnavailable {
		fmt.Fprintln(w)
		printPanel(w, st, title, []string{st.BoldYellow(vrd.RiskLevel), vrd.Summary, st.Dim(metaLine)}, width, st.Yellow)
		renderActivity(w, st, rep.Reputation.ThreatFeeds.Activity, keyW, width)
		return
	}

	headerLines := []string{
		fmt.Sprintf("%s %s  │  Trust: %s",
			st.Badge(badge),
			scoreColorFn(fmt.Sprintf("Risk score: %d/100 [%s] %s", vrd.RiskScore, bar, vrd.RiskLevel)),
			scoreColorFn(vrd.TrustGrade),
		),
		st.Bold("Node profile: ") + st.BoldWhite(vrd.UsageType),
		st.Dim(vrd.Summary),
		st.Dim(metaLine),
	}
	fmt.Fprintln(w)
	printPanel(w, st, title, headerLines, width, borderFn)

	// [01] ISP, BGP ROUTING, RPKI, RDAP, AND PEERINGDB
	printSectionHeader(w, st, "01", "ISP, BGP Routing, RPKI, RDAP & PeeringDB", width)
	netSec := rep.Network
	var netRows []kvPair

	ispVal := firstNonEmpty(netSec.ISP, netSec.Organization, "—")
	if netSec.Organization != "" && !strings.EqualFold(netSec.Organization, netSec.ISP) {
		ispVal += st.Dim("  /  Org: " + netSec.Organization)
	}
	if netSec.Company != "" && !strings.EqualFold(netSec.Company, netSec.ISP) && !strings.EqualFold(netSec.Company, netSec.Organization) {
		ispVal += st.Dim("  /  Company: " + netSec.Company)
	}
	if netSec.OperatorDomain != "" {
		ispVal += "  " + st.Cyan("("+netSec.OperatorDomain+")")
	}
	netRows = append(netRows, kvPair{"ISP / Organization", ispVal})

	asnLine := firstNonEmpty(netSec.ASN, "—")
	if netSec.ASName != "" {
		asnLine += " (" + st.Bold(netSec.ASName) + ")"
	}
	var rirBits []string
	if netSec.RIR != "" {
		rirBits = append(rirBits, netSec.RIR)
	}
	if netSec.RIRRegisteredCountry != "" {
		rirBits = append(rirBits, "block country: "+netSec.RIRRegisteredCountry)
	}
	if netSec.ASNAllocationDate != "" {
		rirBits = append(rirBits, "ASN since "+netSec.ASNAllocationDate)
	}
	if len(rirBits) > 0 {
		asnLine += "  " + st.Dim("["+strings.Join(rirBits, ", ")+"]")
	}
	netRows = append(netRows, kvPair{"ASN / Registry (RIR)", asnLine})

	bgpLine := firstNonEmpty(netSec.BGPPrefix, netSec.RDAPCIDR, "—")
	if netSec.AllocationDate != "" {
		bgpLine += st.Dim("  (allocated: " + netSec.AllocationDate + ")")
	}
	if netSec.RPKIStatus != "" {
		var rpkiBadge string
		switch strings.ToLower(netSec.RPKIStatus) {
		case "valid":
			ml := ""
			if netSec.RPKIMaxLength > 0 {
				ml = fmt.Sprintf(", maxLen /%d", netSec.RPKIMaxLength)
			}
			rpkiBadge = st.BoldGreen("RPKI VALID" + ml)
		case "invalid":
			rpkiBadge = st.BoldRed("RPKI INVALID (route hijack risk!)")
		default:
			rpkiBadge = st.Yellow("RPKI " + strings.ToUpper(netSec.RPKIStatus) + " (ROA not signed)")
		}
		bgpLine += "  │  " + rpkiBadge
	}
	netRows = append(netRows, kvPair{"BGP Prefix & RPKI ROA", bgpLine})

	var rdapParts []string
	if netSec.RDAPNetname != "" {
		rdapParts = append(rdapParts, "netname: "+st.Bold(netSec.RDAPNetname))
	}
	if netSec.RDAPCIDR != "" && netSec.RDAPCIDR != netSec.BGPPrefix {
		rdapParts = append(rdapParts, "CIDR: "+netSec.RDAPCIDR)
	}
	if netSec.IPRange != "" {
		rdapParts = append(rdapParts, "["+netSec.IPRange+"]")
	}
	if netSec.RDAPType != "" {
		rdapParts = append(rdapParts, netSec.RDAPType)
	}
	if netSec.RDAPRegistrationDate != "" || netSec.RDAPLastChangedDate != "" {
		var dts []string
		if netSec.RDAPRegistrationDate != "" {
			dts = append(dts, "reg: "+netSec.RDAPRegistrationDate)
		}
		if netSec.RDAPLastChangedDate != "" {
			dts = append(dts, "mod: "+netSec.RDAPLastChangedDate)
		}
		rdapParts = append(rdapParts, st.Dim("("+strings.Join(dts, ", ")+")"))
	}
	if len(rdapParts) > 0 {
		netRows = append(netRows, kvPair{"Netblock (RDAP / WHOIS)", strings.Join(rdapParts, " • ")})
	}

	if netSec.BGPNeighbours != nil {
		bn := netSec.BGPNeighbours
		neighStr := fmt.Sprintf("Total neighbors: %s  (Upstreams/transit: %s, Downstreams/customers: %d, Peers: %d)",
			st.Bold(strconv.Itoa(bn.TotalUnique)),
			st.BoldCyan(strconv.Itoa(bn.Upstreams)),
			bn.Downstreams,
			bn.Uncertain,
		)
		if len(bn.TopUpstreams) > 0 {
			var ups []string
			for _, u := range bn.TopUpstreams {
				ups = append(ups, fmt.Sprintf("AS%d", u.ASN))
			}
			neighStr += "\n" + st.Dim("Primary transit upstreams: ") + strings.Join(ups, ", ")
		}
		netRows = append(netRows, kvPair{"BGP Neighbors & Upstreams", neighStr})
	}

	if pdb := netSec.PeeringDB; pdb != nil {
		var pParts []string
		if pdb.InfoType != "" {
			pParts = append(pParts, "Type: "+st.Bold(pdb.InfoType))
		}
		if pdb.InfoScope != "" {
			pParts = append(pParts, "Scope: "+pdb.InfoScope)
		}
		if pdb.InfoTraffic != "" {
			pParts = append(pParts, "Traffic: "+st.Bold(pdb.InfoTraffic))
		}
		if pdb.InfoRatio != "" {
			pParts = append(pParts, "Ratio: "+pdb.InfoRatio)
		}
		pParts = append(pParts, fmt.Sprintf("IXPs: %d, Facilities: %d", pdb.IXCount, pdb.FacilityCount))
		if pdb.IRRASSet != "" {
			pParts = append(pParts, "IRR: "+pdb.IRRASSet)
		}
		pdbLine := strings.Join(pParts, " │ ")
		if pdb.Website != "" || pdb.LookingGlass != "" {
			var links []string
			if pdb.Website != "" {
				links = append(links, pdb.Website)
			}
			if pdb.LookingGlass != "" {
				links = append(links, "LG: "+pdb.LookingGlass)
			}
			pdbLine += "  " + st.Dim("("+strings.Join(links, " , ")+")")
		}
		if pdb.Notes != "" {
			pdbLine += "\n" + st.Dim("Operator note: "+pdb.Notes)
		}
		netRows = append(netRows, kvPair{"PeeringDB Profile", pdbLine})
	}

	var abuseDevParts []string
	if len(netSec.AbuseContacts) > 0 {
		abuseDevParts = append(abuseDevParts, "abuse: "+strings.Join(netSec.AbuseContacts, ", "))
	}
	if netSec.DevicesOnIP != nil || netSec.DevicesOnSubnet != nil {
		ipD, subD := "?", "?"
		if netSec.DevicesOnIP != nil {
			ipD = strconv.Itoa(*netSec.DevicesOnIP)
		}
		if netSec.DevicesOnSubnet != nil {
			subD = strconv.Itoa(*netSec.DevicesOnSubnet)
		}
		abuseDevParts = append(abuseDevParts, st.Dim(fmt.Sprintf("device density (ProxyCheck): per IP ~%s, per /24 subnet ~%s", ipD, subD)))
	}
	if len(abuseDevParts) > 0 {
		netRows = append(netRows, kvPair{"Abuse & Network Density", strings.Join(abuseDevParts, "  │  ")})
	}
	printKV(w, st, netRows, keyW, width)

	// [02] GEOLOCATION (7 DATABASES) AND TIMEZONE
	printSectionHeader(w, st, "02", "Geolocation (7 GeoIP DB Consensus), Locale & Timezone", width)
	geo := rep.Geo
	tm := rep.Time
	var geoRows []kvPair

	flagPrefix := ""
	if geo.Flag != "" {
		flagPrefix = geo.Flag + " "
	}
	euTag := ""
	if geo.IsEU != nil {
		if *geo.IsEU {
			euTag = st.Dim(" [EU]")
		} else {
			euTag = st.Dim(" [non-EU]")
		}
	}
	var locParts []string
	locParts = append(locParts, flagPrefix+st.Bold(firstNonEmpty(geo.Country, "?"))+" ("+firstNonEmpty(geo.CountryCode, "?")+")"+euTag)
	if geo.Region != "" {
		reg := geo.Region
		if geo.RegionCode != "" {
			reg += " (" + geo.RegionCode + ")"
		}
		locParts = append(locParts, reg)
	}
	if geo.City != "" {
		locParts = append(locParts, st.Bold(geo.City))
	}
	if geo.District != "" {
		locParts = append(locParts, geo.District)
	}
	if geo.Postal != "" {
		locParts = append(locParts, "postal "+geo.Postal)
	}
	locLine := strings.Join(locParts, ", ")
	if geo.Latitude != nil && geo.Longitude != nil {
		locLine += st.Dim(fmt.Sprintf("  (%.4f, %.4f)", *geo.Latitude, *geo.Longitude))
	}
	geoRows = append(geoRows, kvPair{"Primary Location", locLine})

	var metaCountry []string
	if geo.Continent != "" {
		metaCountry = append(metaCountry, geo.Continent)
	}
	if geo.Capital != "" {
		metaCountry = append(metaCountry, "capital: "+geo.Capital)
	}
	if geo.Currency != "" {
		metaCountry = append(metaCountry, "currency: "+geo.Currency)
	}
	if geo.CallingCode != "" {
		metaCountry = append(metaCountry, "calling code: +"+strings.TrimPrefix(geo.CallingCode, "+"))
	}
	if len(geo.Languages) > 0 {
		metaCountry = append(metaCountry, "languages: "+strings.Join(geo.Languages, ", "))
	}
	if len(metaCountry) > 0 {
		geoRows = append(geoRows, kvPair{"Country Metadata", strings.Join(metaCountry, "  │  ")})
	}

	var srcBadges []string
	for _, gs := range geo.Sources {
		cc := firstNonEmpty(gs.CountryCode, gs.Country, "?")
		ct := ""
		if gs.City != "" {
			ct = "/" + gs.City
		}
		srcBadges = append(srcBadges, fmt.Sprintf("%s: %s%s", gs.Source, st.Bold(cc), ct))
	}
	if len(srcBadges) > 0 {
		prefix := st.BoldGreen("Unanimous") + " — "
		if geo.CountryMismatch {
			prefix = st.BoldYellow("COUNTRY MISMATCH ("+strings.Join(geo.UniqueCountries, " vs ")+")") + " — "
		}
		geoRows = append(geoRows, kvPair{"7 GeoIP DB Consensus", prefix + strings.Join(srcBadges, " │ ")})
	}

	tzLine := firstNonEmpty(tm.Timezone, "—")
	if tm.UTCOffset != "" {
		abbr := ""
		if tm.Abbreviation != "" && !strings.HasPrefix(tm.Abbreviation, "+") && !strings.HasPrefix(tm.Abbreviation, "-") {
			abbr = " " + tm.Abbreviation
		}
		dst := ""
		if tm.IsDST != nil && *tm.IsDST {
			dst = ", DST"
		}
		tzLine += fmt.Sprintf(" (%s%s%s)", tm.UTCOffset, abbr, dst)
	}
	if tm.LocalTime != "" {
		tzLine += "  →  node local time: " + st.BoldWhite(tm.LocalTime)
	}
	if tm.SystemTimezone != "" && tm.MatchesSystemTZ != nil {
		if *tm.MatchesSystemTZ {
			tzLine += "  " + st.Green(fmt.Sprintf("[matches system: %s %s]", tm.SystemTimezone, tm.SystemUTCOffset))
		} else {
			msg := fmt.Sprintf("[system: %s %s — TZ mismatch]", tm.SystemTimezone, tm.SystemUTCOffset)
			if tgt.IsSelf {
				tzLine += "  " + st.BoldYellow(msg)
			} else {
				tzLine += "  " + st.Dim(msg)
			}
		}
	}
	geoRows = append(geoRows, kvPair{"Timezone & Clock", tzLine})
	printKV(w, st, geoRows, keyW, width)

	// [03] VISIBILITY TO WEBSITES AND ANTIFRAUD SYSTEMS
	printSectionHeader(w, st, "03", "Site Visibility (Cloudflare, Streaming, Banking, Email)", width)
	vis := vrd.SiteVisibility
	printKV(w, st, []kvPair{
		{"Cloudflare / Search", vis.CloudflareSearch},
		{"Streaming & Media", vis.StreamingMedia},
		{"Banking / Payments / 3DS", vis.BankingAntifraud},
		{"Account Signups", vis.AccountSignups},
		{"SMTP Mail Reputation", vis.EmailDeliverable},
		{"Geo Consistency", vis.GeoConsistency},
	}, keyW, width)

	// [04] REPUTATION, ANTIFRAUD, THREAT FEEDS, AND DNSBL
	printSectionHeader(w, st, "04", "Antifraud Detectors, Threat Feeds & 12 DNSBL/RBL", width)
	repSec := rep.Reputation
	fl := repSec.Flags
	var repRows []kvPair

	flagsStr := fmt.Sprintf("VPN/Proxy: %s   Datacenter/Hosting: %s   Tor Exit: %s   Mobile: %s   Botnet C2: %s",
		st.BoolFlag(fl.VPNOrProxy, true),
		st.BoolFlag(fl.HostingDatacenter, true),
		st.BoolFlag(fl.TorExit, true),
		st.BoolFlag(fl.Mobile, false),
		st.BoolFlag(fl.BotnetC2, true),
	)
	if fl.KnownGoodRIOT {
		flagsStr += "   " + st.BoldGreen("[GreyNoise RIOT: Known benign public service]")
	}
	repRows = append(repRows, kvPair{"Classification Flags", flagsStr})

	if len(repSec.ProxyDetectors) > 0 {
		repRows = append(repRows, kvPair{"Triggered Detectors", st.Yellow(strings.Join(repSec.ProxyDetectors, " │ "))})
	}

	var scoreEngines []string
	if sc := repSec.Scamalytics; sc != nil {
		sCol := st.BoldGreen
		if sc.Score >= 75 {
			sCol = st.BoldRed
		} else if sc.Score >= 30 {
			sCol = st.BoldYellow
		}
		ext := ""
		if sc.ExternalBlacklist {
			ext = ", ext-blacklist: YES"
		}
		scoreEngines = append(scoreEngines, fmt.Sprintf("Scamalytics: %s (%s%s)", sCol(fmt.Sprintf("%d/100", sc.Score)), firstNonEmpty(sc.Risk, "low"), ext))
	} else {
		scoreEngines = append(scoreEngines, st.Dim("Scamalytics: n/a"))
	}

	if pc := repSec.ProxyCheck; pc != nil {
		pCol := st.BoldGreen
		if pc.Risk >= 66 {
			pCol = st.BoldRed
		} else if pc.Risk >= 33 {
			pCol = st.BoldYellow
		}
		tInfo := firstNonEmpty(pc.Type, "clean")
		scoreEngines = append(scoreEngines, fmt.Sprintf("ProxyCheck: %s (%s)", pCol(fmt.Sprintf("%d/100", pc.Risk)), tInfo))
	}
	if ab := repSec.AbuseIPDB; ab != nil {
		scoreEngines = append(scoreEngines, fmt.Sprintf("AbuseIPDB: %s (%d reports)", st.Bold(fmt.Sprintf("%d%%", ab.ConfidenceScore)), ab.TotalReports))
	}
	repRows = append(repRows, kvPair{"Antifraud Scoring", strings.Join(scoreEngines, "  │  ")})

	// GreyNoise + StopForumSpam
	gnStr := st.Green("not observed scanning")
	if repSec.GreyNoise == nil {
		gnStr = st.Dim("unavailable")
	}
	if gn := repSec.GreyNoise; gn != nil {
		if gn.RIOT {
			gnStr = st.BoldGreen("RIOT — trusted service (" + firstNonEmpty(gn.Name, "known good") + ")")
		} else if gn.Noise {
			if gn.Classification == "malicious" {
				gnStr = st.BoldRed(fmt.Sprintf("MALICIOUS SCANNER (%s, seen %s)", firstNonEmpty(gn.Name, "malicious"), gn.LastSeen))
			} else if gn.Classification == "benign" {
				gnStr = st.Cyan(fmt.Sprintf("benign scanner (%s, seen %s)", firstNonEmpty(gn.Name, "benign"), gn.LastSeen))
			} else {
				gnStr = st.Yellow(fmt.Sprintf("background noise (%s, seen %s)", firstNonEmpty(gn.Classification, "unknown"), gn.LastSeen))
			}
		}
	}
	sfsStr := st.Green("clean")
	if repSec.StopForumSpam == nil {
		sfsStr = st.Dim("unavailable")
	}
	if sfs := repSec.StopForumSpam; sfs != nil && sfs.Appears {
		sfsStr = st.BoldRed(fmt.Sprintf("SPAM DB (%d incidents, %.1f%%, %s)", sfs.Frequency, sfs.Confidence, sfs.LastSeen))
	}
	repRows = append(repRows, kvPair{"Scanners & Spam Activity", fmt.Sprintf("GreyNoise: %s  │  StopForumSpam: %s", gnStr, sfsStr)})

	// Threat Feeds (IPsum, Spamhaus DROP, Feodo, CINS Army)
	tf := repSec.ThreatFeeds
	var feedSummary string
	switch {
	case len(tf.MatchedFeeds) > 0:
		feedSummary = st.BoldRed("LISTED: ") + strings.Join(tf.MatchedFeeds, " │ ")
	case len(tf.Unavailable) == 0:
		feedSummary = st.Green("No matches in IPsum, Spamhaus DROP, Feodo or CINS Army")
	case len(tf.Unavailable) < 4:
		feedSummary = st.Dim("No matches in available lists")
	}
	if len(tf.Unavailable) > 0 {
		if feedSummary != "" {
			feedSummary += "  ·  "
		}
		feedSummary += st.Dim("Unavailable: " + strings.Join(tf.Unavailable, ", "))
	}
	repRows = append(repRows, kvPair{"Threat Intel Feeds (TI)", feedSummary})

	for _, date := range tf.Dates {
		if !date.Old {
			continue
		}
		info := "Last update " + date.LastUpdate
		if date.LastEvent != "" {
			info = "Last online date in the list " + date.LastEvent
		}
		repRows = append(repRows, kvPair{date.Source, st.Yellow("Old data") + "  ·  " + info})
	}
	// Tor Onionoo details if present
	if tor := repSec.TorNode; tor != nil {
		var tParts []string
		if tor.Nickname != "" {
			tParts = append(tParts, "node: "+st.Bold(tor.Nickname))
		}
		if len(tor.Flags) > 0 {
			tParts = append(tParts, "flags: "+strings.Join(tor.Flags, ","))
		}
		if bw := formatBandwidth(tor.AdvertisedBandwidth); bw != "" {
			tParts = append(tParts, "bandwidth: "+bw)
		}
		if tor.FirstSeen != "" {
			fs := tor.FirstSeen
			if len(fs) >= 10 {
				fs = fs[:10]
			}
			tParts = append(tParts, "online since "+fs)
		}
		if tor.Platform != "" {
			tParts = append(tParts, tor.Platform)
		}
		if len(tParts) > 0 {
			repRows = append(repRows, kvPair{"Tor Node Details (Onionoo)", strings.Join(tParts, " │ ")})
		}
	}

	// DNSBL
	dnsbl := repSec.DNSBL
	var dnsblStr string
	if len(dnsbl.Listed) > 0 {
		var hits []string
		for _, h := range dnsbl.Listed {
			hits = append(hits, st.BoldRed(h.Label)+" ("+h.Note+")")
		}
		dnsblStr = st.BoldRed(fmt.Sprintf("BLACKLISTED (%d of %d): ", len(dnsbl.Listed), dnsbl.Checked)) + strings.Join(hits, "; ")
	} else if dnsbl.Checked == 0 {
		dnsblStr = st.Dim("Unavailable")
	} else {
		dnsblStr = st.BoldGreen(fmt.Sprintf("Clean (0 of %d DNSBL lists)", dnsbl.Checked))
		if dnsbl.Skipped > 0 {
			dnsblStr += st.Dim(fmt.Sprintf(" [skipped: %d]", dnsbl.Skipped))
		}
	}
	if len(dnsbl.PolicyInfo) > 0 {
		var pols []string
		for _, p := range dnsbl.PolicyInfo {
			pols = append(pols, p.Label+": "+p.Note)
		}
		dnsblStr += "\n" + st.Dim("Info: "+strings.Join(pols, "; "))
	}
	repRows = append(repRows, kvPair{"Blacklists (12 DNSBL)", dnsblStr})
	printKV(w, st, repRows, keyW, width)
	renderActivity(w, st, tf.Activity, keyW, width)

	// [05] DIRECT SERVER FINGERPRINT (PTR/FCrDNS, TLS X.509, HTTP, SSH, SHODAN)
	printSectionHeader(w, st, "05", "Host Fingerprint: PTR/FCrDNS, TLS Certificate, HTTP/SSH & Shodan Ports", width)
	dom := rep.Domains
	var surfRows []kvPair

	if len(dom.PTRRecords) > 0 {
		ptrLine := st.Bold(strings.Join(dom.PTRRecords, ", "))
		if dom.FCrDNSVerified != nil {
			if *dom.FCrDNSVerified {
				ptrLine += "  " + st.BoldGreen("[FCrDNS verified: PTR ↔ IP]")
			} else {
				resInfo := ""
				if len(dom.FCrDNSResolvedIP) > 0 {
					resInfo = " → " + strings.Join(dom.FCrDNSResolvedIP, ", ")
				}
				ptrLine += "  " + st.Yellow("[FCrDNS mismatch"+resInfo+"]")
			}
		}
		surfRows = append(surfRows, kvPair{"Reverse DNS (PTR)", ptrLine})
	} else {
		surfRows = append(surfRows, kvPair{"Reverse DNS (PTR)", st.Dim("no PTR record")})
	}

	if tp := dom.TLSProbe; tp == nil {
		surfRows = append(surfRows, kvPair{"TLS Probe on IP", st.Dim("disabled (--passive / --no-tls)")})
	} else if !tp.Connected {
		surfRows = append(surfRows, kvPair{fmt.Sprintf("TLS Probe (:%d)", tp.Port), st.Dim("no TLS response (" + firstNonEmpty(tp.Error, "closed") + ")")})
	} else {
		var names []string
		seen := map[string]bool{}
		if tp.SubjectCN != "" {
			seen[strings.ToLower(tp.SubjectCN)] = true
			names = append(names, tp.SubjectCN)
		}
		for _, s := range tp.SANs {
			if !seen[strings.ToLower(s)] {
				seen[strings.ToLower(s)] = true
				names = append(names, s)
			}
		}
		namesView := st.Dim("no DNS names")
		if len(names) > 0 {
			limit := minInt(len(names), 10)
			namesView = st.Green(strings.Join(names[:limit], ", "))
			if len(names) > limit {
				namesView += st.Dim(fmt.Sprintf(" (+%d more)", len(names)-limit))
			}
		}
		var certMeta []string
		if tp.SelfSigned {
			certMeta = append(certMeta, st.BoldYellow("SELF-SIGNED"))
		} else if tp.Issuer != "" {
			certMeta = append(certMeta, "CA: "+tp.Issuer)
		}
		if tp.Expired {
			certMeta = append(certMeta, st.BoldRed("EXPIRED "+tp.NotAfter))
		} else if tp.NotAfter != "" {
			certMeta = append(certMeta, fmt.Sprintf("until %s (%d d)", tp.NotAfter, tp.DaysRemaining))
		}
		if tp.PublicKeyAlgo != "" {
			certMeta = append(certMeta, tp.PublicKeyAlgo)
		}
		if tp.TLSVersion != "" {
			alpn := ""
			if tp.ALPN != "" {
				alpn = "/" + tp.ALPN
			}
			certMeta = append(certMeta, tp.TLSVersion+alpn)
		}
		tlsLine := namesView + "\n" + st.Dim(strings.Join(certMeta, " │ "))
		if tp.SHA256 != "" && len(tp.SHA256) >= 24 {
			tlsLine += st.Dim(" │ SHA256: " + tp.SHA256[:24] + "…")
		}
		surfRows = append(surfRows, kvPair{fmt.Sprintf("TLS Certificate (:%d)", tp.Port), tlsLine})
	}

	if hp := dom.HTTPProbe; hp != nil && hp.StatusCode > 0 {
		var hParts []string
		hParts = append(hParts, fmt.Sprintf("%s://:%d → %s", hp.Scheme, hp.Port, st.Bold(fmt.Sprintf("HTTP %d", hp.StatusCode))))
		if hp.Server != "" {
			hParts = append(hParts, "Server: "+st.Cyan(hp.Server))
		}
		if hp.PoweredBy != "" {
			hParts = append(hParts, "X-Powered-By: "+hp.PoweredBy)
		}
		if hp.CFRay != "" {
			hParts = append(hParts, "CF-Ray: "+hp.CFRay)
		}
		if hp.Title != "" {
			hParts = append(hParts, fmt.Sprintf("Title: «%s»", hp.Title))
		}
		if hp.Location != "" {
			hParts = append(hParts, "Redirect → "+hp.Location)
		}
		surfRows = append(surfRows, kvPair{"HTTP Host Response", strings.Join(hParts, " │ ")})
	}

	if dom.SSHBanner != "" {
		surfRows = append(surfRows, kvPair{"SSH Banner (:22)", st.Cyan(dom.SSHBanner)})
	}

	if sh := dom.Shodan; sh != nil && (len(sh.Ports) > 0 || len(sh.Tags) > 0 || len(sh.Vulns) > 0 || len(sh.CPEs) > 0) {
		var sParts []string
		if len(sh.Ports) > 0 {
			var ps []string
			for _, p := range sh.Ports {
				ps = append(ps, strconv.Itoa(p))
			}
			sParts = append(sParts, "Ports: "+st.BoldWhite(strings.Join(ps, ", ")))
		}
		if len(sh.Tags) > 0 {
			sParts = append(sParts, "Tags: "+st.Yellow(strings.Join(sh.Tags, ", ")))
		}
		if len(sh.CPEs) > 0 {
			var cpes []string
			for i, c := range sh.CPEs {
				if i >= 5 {
					break
				}
				cleanCPE := strings.TrimPrefix(strings.TrimPrefix(c, "cpe:2.3:a:"), "cpe:/a:")
				segs := strings.Split(cleanCPE, ":")
				if len(segs) >= 2 {
					if segs[0] == segs[1] {
						cpes = append(cpes, segs[0])
					} else {
						cpes = append(cpes, segs[0]+"/"+segs[1])
					}
				} else {
					cpes = append(cpes, cleanCPE)
				}
			}
			sParts = append(sParts, "CPEs: "+st.Dim(strings.Join(cpes, ", ")))
		}
		if len(sh.Vulns) > 0 {
			lim := minInt(len(sh.Vulns), 6)
			vStr := strings.Join(sh.Vulns[:lim], ", ")
			if len(sh.Vulns) > lim {
				vStr += fmt.Sprintf(" (+%d)", len(sh.Vulns)-lim)
			}
			sParts = append(sParts, st.BoldRed("Vulns: "+vStr))
		}
		surfRows = append(surfRows, kvPair{"Shodan InternetDB", strings.Join(sParts, "  │  ")})
	} else {
		surfRows = append(surfRows, kvPair{"Shodan InternetDB", st.Dim("no open ports or CVEs recorded in Shodan")})
	}
	printKV(w, st, surfRows, keyW, width)

	// [06] DOMAINS AND SITES ON THIS IP (PASSIVE DNS + URLSCAN)
	printSectionHeader(w, st, "06", fmt.Sprintf("Domains & Websites on This IP (~%d in pDNS, URLScan scans: %d)", dom.PassiveDNSTotal, dom.URLScanTotal), width)
	if len(dom.CombinedDomains) == 0 && len(dom.URLScanSites) == 0 {
		fmt.Fprintln(w, "  "+st.Dim("No linked domains found in public passive DNS databases (clean/dedicated IP)."))
	} else {
		if len(dom.CombinedDomains) > 0 {
			shown := dom.CombinedDomains
			if maxDomains > 0 && len(shown) > maxDomains {
				shown = shown[:maxDomains]
			}
			domLine := strings.Join(shown, ", ")
			if dom.PassiveDNSTotal > len(shown) {
				domLine += st.Dim(fmt.Sprintf("  (showing %d of ~%d)", len(shown), dom.PassiveDNSTotal))
			}
			printKV(w, st, []kvPair{{"Domains on IP", domLine}}, keyW, width)
		}
		if len(dom.URLScanSites) > 0 {
			fmt.Fprintln(w)
			var rows [][]string
			for i, s := range dom.URLScanSites {
				if i >= 6 {
					break
				}
				srv := firstNonEmpty(s.Server, "—")
				stCode := firstNonEmpty(s.Status, "—")
				ttl := firstNonEmpty(s.Title, "—")
				rows = append(rows, []string{
					firstNonEmpty(s.SeenAt, "—"),
					st.Cyan(s.Domain),
					stCode + " / " + srv,
					ttl,
				})
			}
			remW := width - (12 + 28 + 22 + 14)
			if remW < 24 {
				remW = 24
			}
			printTable(w, st, []colSpec{
				{Title: "Scan Date", Width: 10},
				{Title: "Domain (URLScan.io)", Width: 28},
				{Title: "HTTP / Server", Width: 22},
				{Title: "Page Title", Width: remW},
			}, rows)
		}
	}

	// [07] RISK FACTORS AND VERDICT RATIONALE
	printSectionHeader(w, st, "07", "Risk Factors & Verdict Rationale", width)
	for _, r := range vrd.Reasons {
		for idx, wl := range wrapVisibleText(r, width-6) {
			if idx == 0 {
				fmt.Fprintf(w, "  %s %s\n", st.BoldCyan("•"), wl)
			} else {
				fmt.Fprintf(w, "    %s\n", wl)
			}
		}
	}
	fmt.Fprintln(w)
}
