package modules

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

var hostingKeywords = []string{
	"hetzner", "ovh", "digitalocean", "linode", "akamai connected cloud",
	"vultr", "choopa", "contabo", "amazonaws", "amazon.com", "amazon data",
	"google cloud", "microsoft corporation", "azure", "oracle", "cloudflare",
	"fastly", "leaseweb", "m247", "datacamp", "cdn77", "aeza", "timeweb",
	"selectel", "beget", "reg.ru", "firstvds", "vdsina", "pq.hosting",
	"stark industries", "melbikomas", "hostinger", "ionos", "scaleway",
	"online s.a.s", "kamatera", "upcloud", "latitude.sh", "tzulo", "psychz",
	"quadranet", "cogent", "hurricane electric", "equinix", "worldstream",
	"serverius", "frantech", "buyvm", "racknerd", "alphavps", "inferno",
	"fornex", "itldc", "gcore", "edgecenter", "jsc iot", "clouvider",
	"datapacket", "constant company", "hostkey", "hosthatch", "netcup",
	"myloc", "amanah", "velia", "cherry servers", "hivelocity",
	"hosting", "datacenter", "data center", "vps", "dedicated", "cloud",
	"server", "colocation",
}

var vpnHostHints = []string{
	"vpn", "wireguard", "wg-", "wg.", "vless", "vmess", "xray", "3x-ui",
	"marzban", "outline", "amnezia", "shadowsocks", "trojan", "openvpn",
	"ipsec", "ikev2", "proxy", "socks", "tor-exit", "torexit", "nordvpn",
	"expressvpn", "surfshark", "mullvad", "protonvpn", "hide.me", "cyberghost",
}

func countryFlagEmoji(cc string) string {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
		return ""
	}
	r1 := rune(0x1F1E6 + int(cc[0]-'A'))
	r2 := rune(0x1F1E6 + int(cc[1]-'A'))
	return string([]rune{r1, r2})
}

func detectSystemTimezone() string {
	if envTZ := strings.TrimSpace(os.Getenv("TZ")); envTZ != "" && strings.Contains(envTZ, "/") && !strings.HasPrefix(envTZ, "/") {
		return envTZ
	}
	if link, err := filepath.EvalSymlinks("/etc/localtime"); err == nil {
		if idx := strings.Index(link, "/zoneinfo/"); idx >= 0 {
			return link[idx+len("/zoneinfo/"):]
		}
	}
	if b, err := os.ReadFile("/etc/timezone"); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			return s
		}
	}
	loc := time.Now().Location().String()
	if loc == "" || loc == "Local" {
		abbr, off := time.Now().Zone()
		if abbr == "" {
			abbr = "Local"
		}
		return fmt.Sprintf("%s (%s)", abbr, formatUTCOffset(off))
	}
	return loc
}

func formatUTCOffset(seconds int) string {
	totalMin := int(math.Round(float64(seconds) / 60.0))
	sign := "+"
	if totalMin < 0 {
		sign = "-"
		totalMin = -totalMin
	}
	hh := totalMin / 60
	mm := totalMin % 60
	return fmt.Sprintf("UTC%s%02d:%02d", sign, hh, mm)
}

func buildTimeSection(tzName string, fallbackOffset *int, ipwhoIsDST *bool, ipwhoAbbr string) TimeSection {
	nowUTC := time.Now().UTC()
	sysLocal := time.Now()
	_, sysOff := sysLocal.Zone()
	sysTZ := detectSystemTimezone()

	sec := TimeSection{
		Timezone:        tzName,
		OffsetSeconds:   fallbackOffset,
		SystemTimezone:  sysTZ,
		SystemUTCOffset: formatUTCOffset(sysOff),
		SystemOffsetSec: sysOff,
	}

	if tzName != "" {
		if loc, err := time.LoadLocation(tzName); err == nil {
			t := nowUTC.In(loc)
			abbr, off := t.Zone()
			dst := t.IsDST()
			sec.LocalTime = t.Format("2006-01-02 15:04:05")
			sec.Abbreviation = abbr
			sec.OffsetSeconds = &off
			sec.UTCOffset = formatUTCOffset(off)
			sec.IsDST = &dst
		}
	}
	if sec.LocalTime == "" && fallbackOffset != nil {
		loc := time.FixedZone("IP", *fallbackOffset)
		t := nowUTC.In(loc)
		sec.LocalTime = t.Format("2006-01-02 15:04:05")
		sec.UTCOffset = formatUTCOffset(*fallbackOffset)
		sec.Abbreviation = ipwhoAbbr
		sec.IsDST = ipwhoIsDST
	}

	if sec.OffsetSeconds != nil {
		exactName := tzName != "" && sysTZ != "" && tzName == sysTZ
		sameOffset := (*sec.OffsetSeconds == sysOff)
		match := exactName || sameOffset
		sec.MatchesSystemTZ = &match
		sec.ExactNameMatch = exactName
	}
	return sec
}

func trustGradeFromRisk(risk int) string {
	switch {
	case risk <= 10:
		return "A+"
	case risk <= 20:
		return "A"
	case risk <= 35:
		return "B"
	case risk <= 55:
		return "C"
	case risk <= 75:
		return "D"
	default:
		return "F"
	}
}

func BuildIPReport(target ResolvedTarget, raw *RawIntelBundle, proxy *ProxyConfig) IPCheckReport {
	tunnelMode := "DIRECT"
	if proxy != nil {
		tunnelMode = proxy.Label
	}
	rep := IPCheckReport{
		TimestampUTC: time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
		DurationMs:   time.Since(raw.StartedAt).Milliseconds(),
		TunnelMode:   tunnelMode,
		Target:       target,
	}

	if target.IsBogon || (raw.IPAPIIS != nil && raw.IPAPIIS.IsBogon) || (raw.IPInfo != nil && raw.IPInfo.Bogon) {
		rep.Target.IsBogon = true
		rep.Verdict = VerdictSection{
			RiskScore:  0,
			TrustGrade: "N/A",
			RiskLevel:  "LOCAL / BOGON IP",
			UsageType:  "Private / Reserved non-routable address (RFC 1918 / RFC 4193 / Bogon)",
			Summary:    "Address is not routable on the global internet and is invisible to external websites.",
			Reasons:    []string{"Falls within a private, loopback, CGNAT, Fake-IP, or reserved range."},
		}
		return rep
	}

	rdap := parseRDAPMap(raw.RDAP)

	// --- Telemetry summary ---
	queriedCount := raw.Queried + len(raw.Activity)
	var failedList []string
	for k := range raw.Errors {
		failedList = append(failedList, k)
	}
	for _, r := range raw.Activity {
		if r.Status != "fresh" {
			failedList = append(failedList, r.Source)
		}
	}
	sort.Strings(failedList)
	okCount := queriedCount - len(failedList)
	if okCount < 0 {
		okCount = 0
	}
	rep.SourcesStat = SourcesSummary{
		Queried: queriedCount,
		OK:      okCount,
		Failed:  failedList,
	}

	// --- 1. Geo aggregation across up to 7 databases ---
	var geoSources []GeoSourceEntry
	if raw.IPAPI != nil && (raw.IPAPI.CountryCode != "" || raw.IPAPI.Country != "") {
		geoSources = append(geoSources, GeoSourceEntry{
			Source:      "ip-api.com",
			CountryCode: strings.ToUpper(raw.IPAPI.CountryCode),
			Country:     raw.IPAPI.Country,
			Region:      raw.IPAPI.RegionName,
			City:        raw.IPAPI.City,
			Latitude:    raw.IPAPI.Lat,
			Longitude:   raw.IPAPI.Lon,
		})
	}
	if raw.IPWho != nil && (raw.IPWho.CountryCode != "" || raw.IPWho.Country != "") {
		geoSources = append(geoSources, GeoSourceEntry{
			Source:      "ipwho.is",
			CountryCode: strings.ToUpper(raw.IPWho.CountryCode),
			Country:     raw.IPWho.Country,
			Region:      raw.IPWho.Region,
			City:        raw.IPWho.City,
			Latitude:    raw.IPWho.Latitude,
			Longitude:   raw.IPWho.Longitude,
		})
	}
	if raw.IPAPIIS != nil && raw.IPAPIIS.Country != "" {
		cc := ""
		if len(raw.IPAPIIS.Country) == 2 {
			cc = strings.ToUpper(raw.IPAPIIS.Country)
		}
		geoSources = append(geoSources, GeoSourceEntry{
			Source:      "ipapi.is",
			CountryCode: cc,
			Country:     raw.IPAPIIS.Country,
			Region:      raw.IPAPIIS.Region,
			City:        raw.IPAPIIS.City,
			Latitude:    raw.IPAPIIS.Lat,
			Longitude:   raw.IPAPIIS.Lon,
		})
	}
	if raw.ProxyCheck != nil && (raw.ProxyCheck.ISOCode != "" || raw.ProxyCheck.Country != "") {
		geoSources = append(geoSources, GeoSourceEntry{
			Source:      "proxycheck.io",
			CountryCode: strings.ToUpper(raw.ProxyCheck.ISOCode),
			Country:     raw.ProxyCheck.Country,
			Region:      raw.ProxyCheck.Region,
			City:        raw.ProxyCheck.City,
			Latitude:    raw.ProxyCheck.Latitude,
			Longitude:   raw.ProxyCheck.Longitude,
		})
	}
	if raw.IPInfo != nil && raw.IPInfo.Country != "" {
		var lat, lon float64
		if parts := strings.Split(raw.IPInfo.Loc, ","); len(parts) == 2 {
			lat, _ = strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
			lon, _ = strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
		}
		geoSources = append(geoSources, GeoSourceEntry{
			Source:      "ipinfo.io",
			CountryCode: strings.ToUpper(raw.IPInfo.Country),
			Region:      raw.IPInfo.Region,
			City:        raw.IPInfo.City,
			Latitude:    lat,
			Longitude:   lon,
		})
	}
	if raw.FreeIPAPI != nil && (raw.FreeIPAPI.CountryCode != "" || raw.FreeIPAPI.CountryName != "") {
		geoSources = append(geoSources, GeoSourceEntry{
			Source:      "freeipapi.com",
			CountryCode: strings.ToUpper(raw.FreeIPAPI.CountryCode),
			Country:     raw.FreeIPAPI.CountryName,
			Region:      raw.FreeIPAPI.RegionName,
			City:        raw.FreeIPAPI.CityName,
			Latitude:    raw.FreeIPAPI.Latitude,
			Longitude:   raw.FreeIPAPI.Longitude,
		})
	}
	if raw.MaxMindRIPE != nil && len(raw.MaxMindRIPE.Country) == 2 && raw.MaxMindRIPE.Country != "ZZ" {
		geoSources = append(geoSources, GeoSourceEntry{
			Source:      "MaxMind (RIPE)",
			CountryCode: strings.ToUpper(raw.MaxMindRIPE.Country),
			City:        raw.MaxMindRIPE.City,
			Latitude:    raw.MaxMindRIPE.Lat,
			Longitude:   raw.MaxMindRIPE.Lon,
		})
	}

	ccVotes := map[string]int{}
	var uniqCC, uniqCities []string
	seenCC := map[string]bool{}
	seenCity := map[string]bool{}
	for _, gs := range geoSources {
		if len(gs.CountryCode) == 2 && gs.CountryCode[0] >= 'A' && gs.CountryCode[0] <= 'Z' && gs.CountryCode[1] >= 'A' && gs.CountryCode[1] <= 'Z' {
			ccVotes[gs.CountryCode]++
			if !seenCC[gs.CountryCode] {
				seenCC[gs.CountryCode] = true
				uniqCC = append(uniqCC, gs.CountryCode)
			}
		}
		if c := strings.TrimSpace(gs.City); c != "" {
			low := strings.ToLower(c)
			if !seenCity[low] {
				seenCity[low] = true
				uniqCities = append(uniqCities, c)
			}
		}
	}

	// Majority country code
	bestCC := ""
	bestVotes := 0
	for cc, cnt := range ccVotes {
		if cnt > bestVotes {
			bestVotes = cnt
			bestCC = cc
		}
	}
	if bestCC == "" {
		bestCC = firstNonEmpty(rdap.Country)
	}

	var primaryCountry, primaryRegion, primaryRegionCode, primaryCity, district, postal, continent, continentCode string
	var latPtr, lonPtr *float64

	if raw.IPAPI != nil {
		if bestCC == "" || strings.EqualFold(raw.IPAPI.CountryCode, bestCC) {
			primaryCountry = raw.IPAPI.Country
			primaryRegion = raw.IPAPI.RegionName
			primaryRegionCode = raw.IPAPI.Region
			primaryCity = raw.IPAPI.City
			district = raw.IPAPI.District
			postal = raw.IPAPI.Zip
			continent = raw.IPAPI.Continent
			continentCode = raw.IPAPI.ContinentCode
			la, lo := raw.IPAPI.Lat, raw.IPAPI.Lon
			latPtr, lonPtr = &la, &lo
		}
	}
	if raw.IPWho != nil && (primaryCountry == "" || strings.EqualFold(raw.IPWho.CountryCode, bestCC)) {
		primaryCountry = firstNonEmpty(primaryCountry, raw.IPWho.Country)
		primaryRegion = firstNonEmpty(primaryRegion, raw.IPWho.Region)
		primaryRegionCode = firstNonEmpty(primaryRegionCode, raw.IPWho.RegionCode)
		primaryCity = firstNonEmpty(primaryCity, raw.IPWho.City)
		postal = firstNonEmpty(postal, raw.IPWho.Postal)
		continent = firstNonEmpty(continent, raw.IPWho.Continent)
		continentCode = firstNonEmpty(continentCode, raw.IPWho.ContinentCode)
		if latPtr == nil {
			la, lo := raw.IPWho.Latitude, raw.IPWho.Longitude
			latPtr, lonPtr = &la, &lo
		}
	}
	if raw.FreeIPAPI != nil && (primaryCountry == "" || strings.EqualFold(raw.FreeIPAPI.CountryCode, bestCC)) {
		primaryCountry = firstNonEmpty(primaryCountry, raw.FreeIPAPI.CountryName)
		primaryRegion = firstNonEmpty(primaryRegion, raw.FreeIPAPI.RegionName)
		primaryCity = firstNonEmpty(primaryCity, raw.FreeIPAPI.CityName)
		postal = firstNonEmpty(postal, raw.FreeIPAPI.ZipCode)
		continent = firstNonEmpty(continent, raw.FreeIPAPI.Continent)
		continentCode = firstNonEmpty(continentCode, raw.FreeIPAPI.ContinentCode)
	}
	if raw.IPInfo != nil && (primaryCity == "" || strings.EqualFold(raw.IPInfo.Country, bestCC)) {
		primaryRegion = firstNonEmpty(primaryRegion, raw.IPInfo.Region)
		primaryCity = firstNonEmpty(primaryCity, raw.IPInfo.City)
		postal = firstNonEmpty(postal, raw.IPInfo.Postal)
	}
	if raw.ProxyCheck != nil {
		primaryCountry = firstNonEmpty(primaryCountry, raw.ProxyCheck.Country)
		primaryRegion = firstNonEmpty(primaryRegion, raw.ProxyCheck.Region)
		primaryCity = firstNonEmpty(primaryCity, raw.ProxyCheck.City)
		postal = firstNonEmpty(postal, raw.ProxyCheck.Postcode)
		continent = firstNonEmpty(continent, raw.ProxyCheck.Continent)
	}

	var isEU *bool
	var capital, callingCode, borders, currency string
	var langs []string
	if raw.IPWho != nil {
		isEU = raw.IPWho.IsEU
		capital = raw.IPWho.Capital
		callingCode = raw.IPWho.CallingCode
		borders = raw.IPWho.Borders
	}
	if raw.FreeIPAPI != nil {
		capital = firstNonEmpty(capital, raw.FreeIPAPI.Capital)
		if callingCode == "" && len(raw.FreeIPAPI.PhoneCodes) > 0 {
			callingCode = strconv.Itoa(raw.FreeIPAPI.PhoneCodes[0])
		}
		if len(raw.FreeIPAPI.Currencies) > 0 {
			currency = raw.FreeIPAPI.Currencies[0]
		}
		langs = raw.FreeIPAPI.Languages
	}
	if raw.IPAPI != nil {
		currency = firstNonEmpty(raw.IPAPI.Currency, currency)
	}
	if currency == "" && raw.ProxyCheck != nil {
		currency = raw.ProxyCheck.Currency.Code
	}

	rep.Geo = GeoSection{
		Continent:       continent,
		ContinentCode:   continentCode,
		Country:         primaryCountry,
		CountryCode:     bestCC,
		Flag:            countryFlagEmoji(bestCC),
		Capital:         capital,
		IsEU:            isEU,
		Region:          primaryRegion,
		RegionCode:      primaryRegionCode,
		City:            primaryCity,
		District:        district,
		Postal:          postal,
		Latitude:        latPtr,
		Longitude:       lonPtr,
		CallingCode:     callingCode,
		Currency:        currency,
		Languages:       langs,
		Borders:         borders,
		CountryMismatch: len(uniqCC) > 1,
		UniqueCountries: uniqCC,
		UniqueCities:    uniqCities,
		Sources:         geoSources,
	}

	// --- 2. Timezone & Clock ---
	var tzName string
	var offPtr *int
	var ipwhoDST *bool
	var ipwhoAbbr string
	if raw.IPAPI != nil {
		tzName = firstNonEmpty(tzName, raw.IPAPI.Timezone)
		offPtr = raw.IPAPI.Offset
	}
	if raw.IPWho != nil {
		tzName = firstNonEmpty(tzName, raw.IPWho.Timezone.ID)
		if offPtr == nil {
			offPtr = raw.IPWho.Timezone.Offset
		}
		ipwhoDST = raw.IPWho.Timezone.IsDST
		ipwhoAbbr = raw.IPWho.Timezone.Abbr
	}
	if raw.IPInfo != nil {
		tzName = firstNonEmpty(tzName, raw.IPInfo.Timezone)
	}
	if raw.IPAPIIS != nil {
		tzName = firstNonEmpty(tzName, raw.IPAPIIS.Timezone)
	}
	if raw.ProxyCheck != nil {
		tzName = firstNonEmpty(tzName, raw.ProxyCheck.Timezone)
	}
	if tzName == "" && raw.FreeIPAPI != nil && len(raw.FreeIPAPI.TimeZones) > 0 {
		tzName = raw.FreeIPAPI.TimeZones[0]
	}
	rep.Time = buildTimeSection(tzName, offPtr, ipwhoDST, ipwhoAbbr)

	// --- 3. Network, ASN, BGP, RPKI, RDAP, PeeringDB ---
	asnNum := 0
	if raw.RIPENetInfo != nil && len(raw.RIPENetInfo.ASNs) > 0 {
		asnNum = parseASNNumber(raw.RIPENetInfo.ASNs[0])
	}
	if asnNum == 0 && raw.CymruOrigin != nil && raw.CymruOrigin.ASN > 0 {
		asnNum = raw.CymruOrigin.ASN
	}
	if asnNum == 0 && raw.IPWho != nil && raw.IPWho.Connection.ASN > 0 {
		asnNum = raw.IPWho.Connection.ASN
	}
	if asnNum == 0 && raw.IPAPI != nil {
		asnNum = parseASNNumber(raw.IPAPI.AS)
	}
	if asnNum == 0 && raw.ProxyCheck != nil {
		asnNum = parseASNNumber(raw.ProxyCheck.ASN)
	}
	if asnNum == 0 && raw.IPInfo != nil {
		asnNum = parseASNNumber(raw.IPInfo.Org)
	}

	asnStr := ""
	if asnNum > 0 {
		asnStr = fmt.Sprintf("AS%d", asnNum)
	}
	var asName, isp, org, company, operDom, rir, rirCC, allocDate, asnAllocDate, bgpPrefix string
	if raw.IPAPI != nil {
		asName = firstNonEmpty(asName, raw.IPAPI.ASName)
		isp = firstNonEmpty(isp, raw.IPAPI.ISP)
		org = firstNonEmpty(org, raw.IPAPI.Org)
	}
	if raw.CymruASN != nil {
		asName = firstNonEmpty(asName, raw.CymruASN.Name)
		asnAllocDate = raw.CymruASN.Allocated
		rir = firstNonEmpty(rir, raw.CymruASN.RIR)
	}
	if raw.CymruOrigin != nil {
		bgpPrefix = firstNonEmpty(bgpPrefix, raw.CymruOrigin.BGPPrefix)
		rir = firstNonEmpty(rir, raw.CymruOrigin.RIR)
		rirCC = firstNonEmpty(rirCC, raw.CymruOrigin.Country)
		allocDate = raw.CymruOrigin.Allocated
	}
	if raw.RIPENetInfo != nil {
		bgpPrefix = firstNonEmpty(raw.RIPENetInfo.Prefix, bgpPrefix)
	}
	if raw.IPWho != nil {
		isp = firstNonEmpty(isp, raw.IPWho.Connection.ISP)
		org = firstNonEmpty(org, raw.IPWho.Connection.Org)
		operDom = firstNonEmpty(operDom, raw.IPWho.Connection.Domain)
		rir = firstNonEmpty(rir, strings.ToUpper(raw.IPWho.Connection.RIR))
	}
	if raw.ProxyCheck != nil {
		isp = firstNonEmpty(isp, raw.ProxyCheck.Provider)
		org = firstNonEmpty(org, raw.ProxyCheck.Organisation)
		bgpPrefix = firstNonEmpty(bgpPrefix, raw.ProxyCheck.Range)
	}
	if raw.IPAPIIS != nil {
		company = firstNonEmpty(company, raw.IPAPIIS.CompanyStr)
		isp = firstNonEmpty(isp, raw.IPAPIIS.CompanyStr)
	}
	if raw.FreeIPAPI != nil {
		org = firstNonEmpty(org, raw.FreeIPAPI.ASNOrganization)
	}
	if raw.IPInfo != nil && org == "" {
		cleanOrg := raw.IPInfo.Org
		if asnStr != "" && strings.HasPrefix(strings.ToUpper(cleanOrg), asnStr+" ") {
			cleanOrg = strings.TrimSpace(cleanOrg[len(asnStr):])
		}
		org = firstNonEmpty(org, cleanOrg)
	}
	if raw.RIPEAbuse != nil {
		rir = firstNonEmpty(rir, raw.RIPEAbuse.RIR)
	}
	rirCC = firstNonEmpty(rdap.Country, rirCC)

	abuseSet := map[string]bool{}
	var abuseList []string
	addAbuse := func(list []string) {
		for _, e := range list {
			e = strings.TrimSpace(e)
			low := strings.ToLower(e)
			if e != "" && !abuseSet[low] {
				abuseSet[low] = true
				abuseList = append(abuseList, e)
			}
		}
	}
	if raw.RIPEAbuse != nil {
		addAbuse(raw.RIPEAbuse.Contacts)
	}
	addAbuse(rdap.AbuseEmails)

	ipRange := ""
	if rdap.StartAddress != "" && rdap.EndAddress != "" {
		ipRange = rdap.StartAddress + " — " + rdap.EndAddress
	}
	var rpkiStatus string
	var rpkiMaxLen int
	if raw.RIPERPKI != nil {
		rpkiStatus = raw.RIPERPKI.Status
		rpkiMaxLen = raw.RIPERPKI.MaxLength
	}
	var bgpNeigh *BGPNeighbours
	if raw.RIPENeighbours != nil && raw.RIPENeighbours.Neighbours.TotalUnique > 0 {
		n := raw.RIPENeighbours.Neighbours
		bgpNeigh = &n
	}
	var devIP, devSub *int
	if raw.ProxyCheck != nil {
		devIP = raw.ProxyCheck.Devices.Address
		devSub = raw.ProxyCheck.Devices.Subnet
	}

	rep.Network = NetworkSection{
		ISP:                  isp,
		Organization:         org,
		Company:              company,
		ASN:                  asnStr,
		ASNNumber:            asnNum,
		ASName:               asName,
		OperatorDomain:       operDom,
		RIR:                  rir,
		RIRRegisteredCountry: rirCC,
		AllocationDate:       allocDate,
		ASNAllocationDate:    asnAllocDate,
		BGPPrefix:            bgpPrefix,
		RDAPCIDR:             strings.Join(rdap.CIDRs, ", "),
		RDAPHandle:           rdap.Handle,
		RDAPNetname:          rdap.Name,
		RDAPType:             rdap.Type,
		IPRange:              ipRange,
		RDAPRegistrationDate: rdap.Registered,
		RDAPLastChangedDate:  rdap.LastChanged,
		AbuseContacts:        abuseList,
		RPKIStatus:           rpkiStatus,
		RPKIMaxLength:        rpkiMaxLen,
		BGPNeighbours:        bgpNeigh,
		PeeringDB:            raw.PeeringDB,
		DevicesOnIP:          devIP,
		DevicesOnSubnet:      devSub,
	}

	// --- 4. Domains, PTR/FCrDNS, TLS/HTTP/SSH & Passive DNS ---
	seenPTR := map[string]bool{}
	var allPTRs []string
	addPTR := func(s string) {
		s = strings.TrimSuffix(strings.TrimSpace(s), ".")
		low := strings.ToLower(s)
		if s != "" && !seenPTR[low] {
			seenPTR[low] = true
			allPTRs = append(allPTRs, s)
		}
	}
	for _, p := range raw.PTRs {
		addPTR(p)
	}
	if raw.IPAPI != nil {
		addPTR(raw.IPAPI.Reverse)
	}
	if raw.IPAPIIS != nil {
		addPTR(raw.IPAPIIS.Hostname)
	}
	if raw.ProxyCheck != nil {
		addPTR(raw.ProxyCheck.Hostname)
	}
	if raw.IPInfo != nil {
		addPTR(raw.IPInfo.Hostname)
	}

	seenDom := map[string]bool{}
	var combinedDoms []string
	addDom := func(d string) {
		d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
		if d == "" || d == strings.ToLower(target.IP) {
			return
		}
		if !seenDom[d] {
			seenDom[d] = true
			combinedDoms = append(combinedDoms, d)
		}
	}
	for _, p := range allPTRs {
		addDom(p)
	}
	if raw.TLSProbe != nil && raw.TLSProbe.Connected {
		addDom(raw.TLSProbe.SubjectCN)
		for _, san := range raw.TLSProbe.SANs {
			addDom(san)
		}
	}
	if raw.Shodan != nil {
		for _, h := range raw.Shodan.Hostnames {
			addDom(h)
		}
	}
	var urlscanTotal int
	var urlscanSites []URLScanEntry
	if raw.URLScan != nil {
		urlscanTotal = raw.URLScan.Total
		urlscanSites = raw.URLScan.Sites
		for _, s := range raw.URLScan.Sites {
			addDom(s.Domain)
		}
	}
	var rapidTotal int
	if raw.RapidDNS != nil {
		rapidTotal = raw.RapidDNS.Total
		for _, d := range raw.RapidDNS.Domains {
			addDom(d)
		}
	}
	passiveTotal := rapidTotal
	if len(combinedDoms) > passiveTotal {
		passiveTotal = len(combinedDoms)
	}

	rep.Domains = DomainsSection{
		PTRRecords:       allPTRs,
		FCrDNSVerified:   raw.FCrDNSOk,
		FCrDNSResolvedIP: raw.FCrDNSIP,
		TLSProbe:         raw.TLSProbe,
		HTTPProbe:        raw.HTTPProbe,
		SSHBanner:        raw.SSHBanner,
		PassiveDNSTotal:  passiveTotal,
		RapidDNSTotal:    rapidTotal,
		URLScanTotal:     urlscanTotal,
		URLScanSites:     urlscanSites,
		CombinedDomains:  combinedDoms,
		Shodan:           raw.Shodan,
	}

	// --- 5. Reputation, Threat Feeds & Traffic Type Detection ---
	var pcInfo *ProxyCheckInfo
	pcProxy := false
	pcType := ""
	pcRisk := 0
	if raw.ProxyCheck != nil {
		pcProxy = strings.EqualFold(raw.ProxyCheck.Proxy, "yes")
		pcType = strings.TrimSpace(raw.ProxyCheck.Type)
		pcRisk = raw.ProxyCheck.Risk
		opName := strings.TrimSpace(raw.ProxyCheck.Operator.Name)
		if raw.ProxyCheck.Operator.URL != "" && opName != "" {
			opName += " (" + raw.ProxyCheck.Operator.URL + ")"
		}
		pcInfo = &ProxyCheckInfo{
			Proxy:         pcProxy,
			Type:          pcType,
			Risk:          pcRisk,
			Operator:      opName,
			AttackHistory: raw.ProxyCheck.AttackHistory,
		}
	}

	var gnInfo *GreyNoiseInfo
	gnNoise, gnRIOT := false, false
	gnClass, gnName := "", ""
	if raw.GreyNoise != nil {
		gnNoise = raw.GreyNoise.Noise
		gnRIOT = raw.GreyNoise.RIOT
		gnClass = strings.ToLower(strings.TrimSpace(raw.GreyNoise.Classification))
		gnName = strings.TrimSpace(raw.GreyNoise.Name)
		gnInfo = &GreyNoiseInfo{
			Noise:          gnNoise,
			RIOT:           gnRIOT,
			Classification: gnClass,
			Name:           gnName,
			LastSeen:       raw.GreyNoise.LastSeen,
			Link:           raw.GreyNoise.Link,
		}
	}

	var sfsInfo *StopForumInfo
	sfsAppears := false
	sfsFreq := 0
	sfsConf := 0.0
	sfsTor := false
	if raw.StopForumSpam != nil && raw.StopForumSpam.Success == 1 {
		sfsAppears = raw.StopForumSpam.IP.Appears == 1
		sfsFreq = raw.StopForumSpam.IP.Frequency
		sfsConf = raw.StopForumSpam.IP.Confidence
		sfsTor = raw.StopForumSpam.IP.TorExit == 1
		sfsInfo = &StopForumInfo{
			Appears:    sfsAppears,
			Frequency:  sfsFreq,
			Confidence: sfsConf,
			LastSeen:   raw.StopForumSpam.IP.LastSeen,
			TorExit:    sfsTor,
		}
	}

	torDNSBL := false
	for _, h := range raw.DNSBL.Listed {
		if h.Zone == "torexit.dan.me.uk" {
			torDNSBL = true
			break
		}
	}
	scamFlags := map[string]bool{}
	scamScore := 0
	if raw.Scamalytics != nil {
		scamFlags = raw.Scamalytics.Flags
		scamScore = raw.Scamalytics.Score
	}

	shodanTagsLow := map[string]bool{}
	shodanPortsSet := map[int]bool{}
	if raw.Shodan != nil {
		for _, t := range raw.Shodan.Tags {
			shodanTagsLow[strings.ToLower(t)] = true
		}
		for _, p := range raw.Shodan.Ports {
			shodanPortsSet[p] = true
		}
	}

	onionooIsExit := false
	onionooRelay := raw.Onionoo != nil
	if raw.Onionoo != nil {
		for _, fl := range raw.Onionoo.Flags {
			if strings.EqualFold(fl, "Exit") {
				onionooIsExit = true
			}
		}
	}

	isTorExit := raw.TorBulkHit || onionooIsExit || scamFlags["Tor Exit Node"] || strings.EqualFold(pcType, "TOR") || sfsTor || torDNSBL || shodanTagsLow["tor"]
	isTorRelay := isTorExit || onionooRelay

	var torDetails *TorNodeDetails
	if isTorRelay {
		if raw.Onionoo != nil {
			cp := *raw.Onionoo
			cp.InBulkExitList = raw.TorBulkHit
			torDetails = &cp
		} else {
			torDetails = &TorNodeDetails{
				InBulkExitList: raw.TorBulkHit,
				Running:        true,
			}
		}
	}

	// Hosting / Datacenter check
	provBlob := strings.ToLower(strings.Join([]string{isp, org, company, asName, rdap.Name, operDom}, " "))
	kwHosting := false
	for _, kw := range hostingKeywords {
		if strings.Contains(provBlob, kw) {
			kwHosting = true
			break
		}
	}
	pdbHosting := false
	if raw.PeeringDB != nil {
		it := strings.ToLower(raw.PeeringDB.InfoType)
		if strings.Contains(it, "content") || strings.Contains(it, "cloud") || strings.Contains(it, "nsp") {
			pdbHosting = true
		}
	}
	ipwhoHosting := false
	if raw.IPWho != nil {
		ct := strings.ToLower(raw.IPWho.Connection.Type)
		ipwhoHosting = (ct == "hosting" || ct == "datacenter" || ct == "content")
	}
	pcHosting := strings.EqualFold(pcType, "Hosting") || strings.EqualFold(pcType, "DCH") || strings.EqualFold(pcType, "Business")

	isHosting := (raw.IPAPI != nil && raw.IPAPI.Hosting) || ipwhoHosting || pcHosting || scamFlags["Server"] || shodanTagsLow["cloud"] || pdbHosting || kwHosting
	isMobile := raw.IPAPI != nil && raw.IPAPI.Mobile

	// VPN / Proxy detectors
	var proxyDetectors []string
	if pcProxy || strings.EqualFold(pcType, "VPN") || strings.EqualFold(pcType, "SOCKS") || strings.EqualFold(pcType, "SOCKS4") || strings.EqualFold(pcType, "SOCKS5") || strings.EqualFold(pcType, "HTTP") || strings.EqualFold(pcType, "HTTPS") || strings.EqualFold(pcType, "Compromised") {
		lbl := "ProxyCheck"
		if pcType != "" {
			lbl += " (" + pcType + ")"
		}
		if pcInfo != nil && pcInfo.Operator != "" {
			lbl += " [" + pcInfo.Operator + "]"
		}
		proxyDetectors = append(proxyDetectors, lbl)
	}
	if scamFlags["Anonymizing VPN"] {
		proxyDetectors = append(proxyDetectors, "Scamalytics (Anonymizing VPN)")
	}
	if scamFlags["Public Proxy"] || scamFlags["Web Proxy"] {
		proxyDetectors = append(proxyDetectors, "Scamalytics (Public/Web Proxy)")
	}
	if raw.IPAPI != nil && raw.IPAPI.Proxy {
		proxyDetectors = append(proxyDetectors, "ip-api.com (proxy)")
	}
	if raw.FreeIPAPI != nil && raw.FreeIPAPI.IsProxy {
		proxyDetectors = append(proxyDetectors, "FreeIPAPI (isProxy)")
	}
	if shodanTagsLow["vpn"] || shodanTagsLow["proxy"] {
		proxyDetectors = append(proxyDetectors, "Shodan (vpn/proxy tag)")
	}

	hostBlob := strings.ToLower(strings.Join(combinedDoms[:minInt(len(combinedDoms), 40)], " "))
	vpnHostHint := false
	for _, h := range vpnHostHints {
		if strings.Contains(hostBlob, h) {
			vpnHostHint = true
			break
		}
	}
	vpnPortHint := shodanPortsSet[1194] || shodanPortsSet[1701] || shodanPortsSet[1723] || shodanPortsSet[4500] || shodanPortsSet[51820]

	isVPNOrProxy := isTorExit || len(proxyDetectors) > 0 || vpnHostHint || vpnPortHint

	// Threat feeds summary
	var missing []string
	if !raw.IPsumLoaded {
		missing = append(missing, "IPsum")
	}
	if !raw.DropLoaded {
		missing = append(missing, "Spamhaus DROP")
	}
	if !raw.FeodoLoaded {
		missing = append(missing, "Feodo")
	}
	if !raw.CINSLoaded {
		missing = append(missing, "CINS Army")
	}
	var matchedFeeds []string
	if raw.IPsumCount > 0 {
		matchedFeeds = append(matchedFeeds, fmt.Sprintf("IPsum (%d blocklists)", raw.IPsumCount))
	}
	if raw.DropHit {
		matchedFeeds = append(matchedFeeds, fmt.Sprintf("Spamhaus DROP (%s %s)", raw.DropCIDR, raw.DropSBL))
	}
	if raw.FeodoHit {
		matchedFeeds = append(matchedFeeds, fmt.Sprintf("Feodo Botnet C2 (%s)", firstNonEmpty(raw.FeodoMalware, "C2")))
	}
	if raw.CINSHit {
		matchedFeeds = append(matchedFeeds, "CINS Army (Sentinel Active Attacker)")
	}

	rep.Reputation = ReputationSection{
		Flags: TrafficFlags{
			VPNOrProxy:        isVPNOrProxy,
			HostingDatacenter: isHosting,
			TorExit:           isTorExit,
			TorRelay:          isTorRelay,
			Mobile:            isMobile,
			KnownGoodRIOT:     gnRIOT,
			BotnetC2:          raw.FeodoHit,
			SpamhausDROP:      raw.DropHit,
		},
		ProxyDetectors: proxyDetectors,
		Scamalytics:    raw.Scamalytics,
		ProxyCheck:     pcInfo,
		GreyNoise:      gnInfo,
		StopForumSpam:  sfsInfo,
		AbuseIPDB:      raw.AbuseIPDB,
		TorNode:        torDetails,
		ThreatFeeds: ThreatFeedsInfo{
			IPsumCount:       raw.IPsumCount,
			SpamhausDROP:     raw.DropHit,
			SpamhausDROPSBL:  raw.DropSBL,
			SpamhausDROPCIDR: raw.DropCIDR,
			FeodoBotnetC2:    raw.FeodoHit,
			FeodoMalware:     raw.FeodoMalware,
			FeodoStatus:      raw.FeodoStatus,
			CINSArmyBadguy:   raw.CINSHit,
			Dates:            raw.FeedDates,
			Activity:         raw.Activity,
			Unavailable:      missing,
			MatchedFeeds:     matchedFeeds,
		},
		DNSBL: raw.DNSBL,
	}

	// --- 6. Usage Type & Multi-Factor Risk Score (0..100) ---
	var usageType string
	switch {
	case raw.FeodoHit:
		usageType = fmt.Sprintf("Malicious host / Botnet C2 (%s)", firstNonEmpty(raw.FeodoMalware, "Feodo"))
	case isTorExit:
		usageType = "Tor Exit Node"
	case isTorRelay:
		usageType = "Tor Relay"
	case gnRIOT:
		usageType = fmt.Sprintf("Trusted public infrastructure / CDN (%s)", firstNonEmpty(gnName, org, isp))
	case isVPNOrProxy && isHosting:
		usageType = "VPN / Proxy node on datacenter hosting (VPS)"
	case isVPNOrProxy && !isHosting:
		usageType = "Residential / ISP Proxy or commercial VPN"
	case isHosting:
		usageType = "Datacenter / Hosting / Cloud server (VPS / Dedicated)"
	case isMobile:
		usageType = "Mobile carrier (Cellular / CGNAT)"
	default:
		ct := ""
		if raw.IPWho != nil {
			ct = strings.ToLower(raw.IPWho.Connection.Type)
		}
		switch ct {
		case "education":
			usageType = "Educational / academic network"
		case "business":
			usageType = "Corporate network (Enterprise / Business)"
		default:
			usageType = "Residential / fixed-line ISP"
		}
	}

	score := 0
	var reasons []string

	if raw.FeodoHit {
		score += 70
		reasons = append(reasons, fmt.Sprintf("CRITICAL: listed in Feodo Tracker as a botnet C2 server (%s)", firstNonEmpty(raw.FeodoMalware, "malware")))
	}
	if raw.DropHit {
		score += 65
		reasons = append(reasons, fmt.Sprintf("CRITICAL: subnet %s is in Spamhaus DROP (%s — hijacked/criminal block)", raw.DropCIDR, raw.DropSBL))
	}

	if isTorExit {
		score += 55
		reasons = append(reasons, "Active Tor exit node (blocked by most banks, payment processors, and strict Cloudflare rules)")
	} else if isTorRelay {
		score += 30
		reasons = append(reasons, "Listed in Tor consensus (Onionoo) as a relay")
	} else {
		if scamFlags["Anonymizing VPN"] || strings.EqualFold(pcType, "VPN") {
			score += 26
			reasons = append(reasons, "Direct commercial/anonymizing VPN flag: "+strings.Join(proxyDetectors, ", "))
		} else if len(proxyDetectors) > 0 {
			pts := 24
			if len(proxyDetectors) == 1 && scamScore == 0 && pcRisk == 0 {
				pts = 14
			}
			score += pts
			reasons = append(reasons, "Proxy/VPN flag in antifraud databases: "+strings.Join(proxyDetectors, ", "))
		} else if vpnHostHint || vpnPortHint {
			score += 15
			reasons = append(reasons, "Indirect VPN server indicators (hostname/certificate or open VPN ports)")
		}
	}

	if isHosting && !gnRIOT {
		score += 20
		reasons = append(reasons, fmt.Sprintf("Server ASN / datacenter (%s %s) — antifraud sees a non-residential provider", asnStr, firstNonEmpty(isp, org)))
	} else if gnRIOT {
		reasons = append(reasons, fmt.Sprintf("GreyNoise RIOT: IP belongs to a known legitimate service (%s)", firstNonEmpty(gnName, org)))
	}

	abuseScore := 0
	if raw.AbuseIPDB != nil {
		abuseScore = raw.AbuseIPDB.ConfidenceScore
	}
	maxExtFraud := maxInt(scamScore, maxInt(pcRisk, abuseScore))
	switch {
	case maxExtFraud >= 75:
		score += 24
		reasons = append(reasons, fmt.Sprintf("High antifraud score (%d/100 across Scamalytics/ProxyCheck/AbuseIPDB)", maxExtFraud))
	case maxExtFraud >= 40:
		score += 14
		reasons = append(reasons, fmt.Sprintf("Elevated antifraud score (%d/100 across Scamalytics/ProxyCheck/AbuseIPDB)", maxExtFraud))
	case maxExtFraud >= 20:
		score += 6
	}

	if raw.Scamalytics != nil && raw.Scamalytics.ExternalBlacklist {
		score += 10
		reasons = append(reasons, "Scamalytics reports presence in external blocklists")
	}

	if raw.IPsumCount > 0 {
		score += minInt(30, 8+raw.IPsumCount*4)
		reasons = append(reasons, fmt.Sprintf("IPsum Threat Feed: IP appears in %d aggregated threat blacklists", raw.IPsumCount))
	}
	if raw.CINSHit {
		score += 18
		reasons = append(reasons, "CINS Army: IP observed by Sentinel sensors performing hostile scanning")
	}

	if gnNoise {
		switch gnClass {
		case "malicious":
			score += 22
			reasons = append(reasons, fmt.Sprintf("GreyNoise: malicious internet scanning observed from IP (last seen: %s)", raw.GreyNoise.LastSeen))
		case "benign":
			score += 4
			reasons = append(reasons, fmt.Sprintf("GreyNoise: IP seen as a benign search/research scanner (%s)", firstNonEmpty(gnName, "benign")))
		default:
			score += 12
			reasons = append(reasons, fmt.Sprintf("GreyNoise: background scan noise observed from IP (last seen: %s)", raw.GreyNoise.LastSeen))
		}
	}

	if sfsAppears {
		pts := 10
		if sfsFreq >= 10 || sfsConf >= 50 {
			pts = 16
		}
		score += pts
		reasons = append(reasons, fmt.Sprintf("StopForumSpam: %d spam incidents (confidence %.1f%%)", sfsFreq, sfsConf))
	}

	if pcInfo != nil && len(pcInfo.AttackHistory) > 0 {
		tot := pcInfo.AttackHistory["Total"]
		if tot == 0 {
			for _, v := range pcInfo.AttackHistory {
				tot += v
			}
		}
		if tot > 0 {
			score += 10
			reasons = append(reasons, fmt.Sprintf("ProxyCheck recorded brute-force/web attack history from this IP (total: %d)", tot))
		}
	}

	if len(raw.DNSBL.Listed) > 0 {
		var names []string
		for i, h := range raw.DNSBL.Listed {
			if i >= 5 {
				break
			}
			names = append(names, h.Label)
		}
		extra := ""
		if len(raw.DNSBL.Listed) > 5 {
			extra = fmt.Sprintf(" (+%d)", len(raw.DNSBL.Listed)-5)
		}
		score += minInt(34, 10*len(raw.DNSBL.Listed))
		reasons = append(reasons, fmt.Sprintf("Listed in %d DNSBL/RBL blocklists: %s%s", len(raw.DNSBL.Listed), strings.Join(names, ", "), extra))
	}

	if strings.EqualFold(rpkiStatus, "invalid") {
		score += 15
		reasons = append(reasons, "CRITICAL BGP: RPKI ROA status INVALID (possible BGP hijack or ISP routing misconfiguration)")
	}

	if rep.Geo.CountryMismatch {
		var pairs []string
		for _, gs := range geoSources {
			if gs.CountryCode != "" {
				pairs = append(pairs, gs.Source+"="+gs.CountryCode)
			}
		}
		score += 8
		reasons = append(reasons, fmt.Sprintf("Country mismatch across GeoIP databases (%s) — common cause of CAPTCHAs and wrong locale", strings.Join(pairs, ", ")))
	} else if rirCC != "" && bestCC != "" && rirCC != bestCC {
		reasons = append(reasons, fmt.Sprintf("Subnet is legally registered in RIR under %s, while GeoIP announces %s (leased/relocated block)", rirCC, bestCC))
	}

	if target.IsSelf && rep.Time.MatchesSystemTZ != nil && !*rep.Time.MatchesSystemTZ {
		score += 8
		reasons = append(reasons, fmt.Sprintf("Timezone leak: system timezone %s (%s) does not match IP timezone %s (%s) — exposed to sites via JS Intl API",
			rep.Time.SystemTimezone, rep.Time.SystemUTCOffset, rep.Time.Timezone, rep.Time.UTCOffset))
	}

	if raw.FCrDNSOk != nil && !*raw.FCrDNSOk && len(allPTRs) > 0 {
		score += 4
		reasons = append(reasons, fmt.Sprintf("PTR record (%s) fails forward-confirmed rDNS (A/AAAA does not point back to %s)", allPTRs[0], target.IP))
	}

	if raw.TLSProbe != nil && raw.TLSProbe.Connected {
		if raw.TLSProbe.SelfSigned {
			score += 5
			reasons = append(reasons, fmt.Sprintf("Port :%d serves a self-signed TLS certificate (CN: %s) — typical indicator of personal VPN panels/placeholders", raw.TLSProbe.Port, firstNonEmpty(raw.TLSProbe.SubjectCN, "empty")))
		} else if raw.TLSProbe.Expired {
			score += 4
			reasons = append(reasons, fmt.Sprintf("Port :%d serves an expired TLS certificate (expired %s)", raw.TLSProbe.Port, raw.TLSProbe.NotAfter))
		}
	}

	if raw.Shodan != nil && len(raw.Shodan.Vulns) > 0 {
		score += 6
		reasons = append(reasons, fmt.Sprintf("Shodan lists unresolved vulnerabilities for this host (%d CVEs)", len(raw.Shodan.Vulns)))
	}

	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}

	// Informational activity lists cannot establish a trust grade on their own.
	if raw.Queried > 0 && len(raw.Errors) == raw.Queried {
		rep.Verdict = VerdictSection{RiskUnavailable: true, TrustGrade: "N/A", RiskLevel: "Insufficient data", Summary: "All sources used for scoring were unavailable. Try again later."}
		return rep
	}
	if len(reasons) == 0 {
		reasons = append(reasons, "No risk indicators found in the available scoring data.")
	}

	var riskLevel, summary string
	switch {
	case score < 20:
		riskLevel = "LOW RISK (Clean trusted IP)"
		summary = "IP appears clean and natural to search engines, Cloudflare, banking systems, and everyday web browsing."
	case score < 45:
		riskLevel = "MODERATE RISK (Server / Hosting profile)"
		summary = "IP is clean of spam and blocklists, but identified as a server network (datacenter). Most sites open without CAPTCHAs, though strict streaming services and antifraud engines detect a non-residential ASN."
	case score < 75:
		riskLevel = "ELEVATED RISK (Detected as VPN / Proxy / Noisy host)"
		summary = "Noticeable antifraud footprint: expect regular Cloudflare/Google CAPTCHAs, partial streaming blocks, and extra verification (SMS/3DS) on logins and payments."
	default:
		riskLevel = "HIGH RISK (Dirty / Blocked IP)"
		summary = "IP is actively listed in proxy/Tor/spam/attack blacklists. High likelihood of hard blocks (HTTP 403 / Access Denied), endless CAPTCHAs, and signup bans."
	}

	if len(missing) > 0 || raw.DNSBL.Checked == 0 {
		if score < 20 {
			riskLevel = "LOW SCORE (partial data)"
		}
		if score < 45 {
			summary = "Some blocklists were unavailable. The score reflects only the checks that completed."
		}
	}

	// Website Visibility Matrix
	var cfVis, streamVis, bankVis, signupVis, mailVis, geoVis string

	switch {
	case isTorExit || raw.DropHit || raw.FeodoHit || score >= 75:
		cfVis = "Frequent blocks (HTTP 403) and heavy CAPTCHAs"
	case isVPNOrProxy || len(raw.DNSBL.Listed) > 0 || score >= 45:
		cfVis = "Periodic Turnstile / reCAPTCHA challenges (especially on Google Search)"
	case isHosting:
		cfVis = "Open access to ~95% of sites, occasional challenge on strict WAFs"
	default:
		cfVis = "Transparent access without CAPTCHAs (Residential Trust)"
	}

	switch {
	case isTorExit || isVPNOrProxy:
		streamVis = "High chance of blocking by VPN/Proxy databases (Netflix, Disney+, regional TV)"
	case isHosting:
		streamVis = "Datacenter ASN visible — major video services often restrict server subnets"
	default:
		streamVis = "Residential profile — regional media and streaming work normally"
	}

	switch {
	case score >= 55 || isTorExit || len(raw.DNSBL.Listed) > 0 || raw.IPsumCount > 0:
		bankVis = "High risk of declined transactions / antifraud session freeze"
	case isHosting || isVPNOrProxy:
		bankVis = "Heightened scrutiny (timezone, language, and WebRTC consistency matter)"
	default:
		bankVis = "High trust level for banking and payment processing"
	}

	switch {
	case score >= 60 || isTorExit || sfsAppears:
		signupVis = "Frequent signup denial or mandatory rare SMS verification"
	case isHosting || isVPNOrProxy:
		signupVis = "Usually requires SMS/phone verification (Google, Telegram, social, AI services)"
	default:
		signupVis = "New account signups proceed without extra friction"
	}

	spamhausPBL := false
	for _, p := range raw.DNSBL.PolicyInfo {
		if p.Zone == "zen.spamhaus.org" {
			spamhausPBL = true
		}
	}
	hasValidFCrDNS := len(allPTRs) > 0 && raw.FCrDNSOk != nil && *raw.FCrDNSOk
	switch {
	case len(raw.DNSBL.Listed) > 0 || raw.DropHit:
		mailVis = fmt.Sprintf("SMTP blocked (IP listed in %d DNSBL blacklists)", len(raw.DNSBL.Listed))
	case spamhausPBL:
		mailVis = "In Spamhaus PBL (normal for residential/dynamic IPs, direct SMTP blocked by policy)"
	case raw.DNSBL.Checked == 0:
		mailVis = "DNSBL checks unavailable"
	case !hasValidFCrDNS:
		mailVis = "Clean in DNSBL, but missing valid PTR+FCrDNS (mail likely lands in spam without relay)"
	default:
		mailVis = "Suitable for mail (0 DNSBL + verified PTR/FCrDNS)"
	}

	switch {
	case rep.Geo.CountryMismatch:
		geoVis = fmt.Sprintf("Database conflict (%s) — different sites will show different countries", strings.Join(uniqCC, " vs "))
	case rirCC != "" && bestCC != "" && rirCC != bestCC:
		geoVis = fmt.Sprintf("GeoIP says %s (%s), but legacy WHOIS filters may still see %s", primaryCountry, bestCC, rirCC)
	default:
		geoVis = fmt.Sprintf("Unanimous across all %d databases: %s (%s)", len(geoSources), primaryCountry, bestCC)
	}

	rep.Verdict = VerdictSection{
		RiskScore:  score,
		TrustGrade: trustGradeFromRisk(score),
		RiskLevel:  riskLevel,
		UsageType:  usageType,
		Summary:    summary,
		Reasons:    reasons,
		SiteVisibility: VisibilityProfile{
			CloudflareSearch: cfVis,
			StreamingMedia:   streamVis,
			BankingAntifraud: bankVis,
			AccountSignups:   signupVis,
			EmailDeliverable: mailVis,
			GeoConsistency:   geoVis,
		},
	}

	return rep
}
