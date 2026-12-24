package modules

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/x0arch/sonde/internal/netx"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type rawIPAPI struct {
	Status        string  `json:"status"`
	Message       string  `json:"message"`
	Continent     string  `json:"continent"`
	ContinentCode string  `json:"continentCode"`
	Country       string  `json:"country"`
	CountryCode   string  `json:"countryCode"`
	Region        string  `json:"region"`
	RegionName    string  `json:"regionName"`
	City          string  `json:"city"`
	District      string  `json:"district"`
	Zip           string  `json:"zip"`
	Lat           float64 `json:"lat"`
	Lon           float64 `json:"lon"`
	Timezone      string  `json:"timezone"`
	Offset        *int    `json:"offset"`
	Currency      string  `json:"currency"`
	ISP           string  `json:"isp"`
	Org           string  `json:"org"`
	AS            string  `json:"as"`
	ASName        string  `json:"asname"`
	Reverse       string  `json:"reverse"`
	Mobile        bool    `json:"mobile"`
	Proxy         bool    `json:"proxy"`
	Hosting       bool    `json:"hosting"`
}

type rawIPWho struct {
	Success       bool    `json:"success"`
	Continent     string  `json:"continent"`
	ContinentCode string  `json:"continent_code"`
	Country       string  `json:"country"`
	CountryCode   string  `json:"country_code"`
	Region        string  `json:"region"`
	RegionCode    string  `json:"region_code"`
	City          string  `json:"city"`
	Latitude      float64 `json:"latitude"`
	Longitude     float64 `json:"longitude"`
	IsEU          *bool   `json:"is_eu"`
	Postal        string  `json:"postal"`
	CallingCode   string  `json:"calling_code"`
	Capital       string  `json:"capital"`
	Borders       string  `json:"borders"`
	Connection    struct {
		ASN    int    `json:"asn"`
		Org    string `json:"org"`
		ISP    string `json:"isp"`
		Domain string `json:"domain"`
		Type   string `json:"type"`
		RIR    string `json:"rir"`
	} `json:"connection"`
	Timezone struct {
		ID     string `json:"id"`
		Abbr   string `json:"abbr"`
		IsDST  *bool  `json:"is_dst"`
		Offset *int   `json:"offset"`
		UTC    string `json:"utc"`
	} `json:"timezone"`
}

type rawIPAPIIS struct {
	IP       string          `json:"ip"`
	Hostname string          `json:"hostname"`
	IsBogon  bool            `json:"is_bogon"`
	Company  json.RawMessage `json:"company"`
	ASN      json.RawMessage `json:"asn"`
	City     string          `json:"city"`
	Region   string          `json:"region"`
	Country  string          `json:"country"`
	Lat      float64         `json:"lat"`
	Lon      float64         `json:"lon"`
	Timezone string          `json:"timezone"`

	CompanyStr string `json:"-"`
	ASNStr     string `json:"-"`
}

type rawProxyCheckItem struct {
	ASN           string  `json:"asn"`
	Range         string  `json:"range"`
	Hostname      string  `json:"hostname"`
	Provider      string  `json:"provider"`
	Organisation  string  `json:"organisation"`
	Continent     string  `json:"continent"`
	ContinentCode string  `json:"continentcode"`
	Country       string  `json:"country"`
	ISOCode       string  `json:"isocode"`
	Region        string  `json:"region"`
	RegionCode    string  `json:"regioncode"`
	Timezone      string  `json:"timezone"`
	City          string  `json:"city"`
	Postcode      string  `json:"postcode"`
	Latitude      float64 `json:"latitude"`
	Longitude     float64 `json:"longitude"`
	Currency      struct {
		Code   string `json:"code"`
		Name   string `json:"name"`
		Symbol string `json:"symbol"`
	} `json:"currency"`
	Devices struct {
		Address *int `json:"address"`
		Subnet  *int `json:"subnet"`
	} `json:"devices"`
	Proxy    string `json:"proxy"`
	Type     string `json:"type"`
	Risk     int    `json:"risk"`
	Operator struct {
		Name string `json:"name"`
		URL  string `json:"url"`
	} `json:"operator"`
	AttackHistory map[string]int `json:"attack history"`
}

type rawIPInfo struct {
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
	City     string `json:"city"`
	Region   string `json:"region"`
	Country  string `json:"country"`
	Loc      string `json:"loc"`
	Org      string `json:"org"`
	Postal   string `json:"postal"`
	Timezone string `json:"timezone"`
	Bogon    bool   `json:"bogon"`
}

type rawFreeIPAPI struct {
	IPAddress       string   `json:"ipAddress"`
	Latitude        float64  `json:"latitude"`
	Longitude       float64  `json:"longitude"`
	CountryName     string   `json:"countryName"`
	CountryCode     string   `json:"countryCode"`
	Capital         string   `json:"capital"`
	PhoneCodes      []int    `json:"phoneCodes"`
	TimeZones       []string `json:"timeZones"`
	ZipCode         string   `json:"zipCode"`
	CityName        string   `json:"cityName"`
	RegionName      string   `json:"regionName"`
	Continent       string   `json:"continent"`
	ContinentCode   string   `json:"continentCode"`
	Currencies      []string `json:"currencies"`
	Languages       []string `json:"languages"`
	ASN             string   `json:"asn"`
	ASNOrganization string   `json:"asnOrganization"`
	IsProxy         bool     `json:"isProxy"`
}

type rawMaxMindRIPE struct {
	Country  string
	City     string
	Lat      float64
	Lon      float64
	Resource string
}

type rawRIPENetInfo struct {
	Prefix string
	ASNs   []string
}

type rawRIPERPKI struct {
	Status    string
	Prefix    string
	Origin    string
	MaxLength int
}

type rawRIPEAbuse struct {
	Contacts []string
	RIR      string
}

type rawRIPENeighbours struct {
	Neighbours BGPNeighbours
}

type rawCymruOrigin struct {
	ASN       int
	BGPPrefix string
	Country   string
	RIR       string
	Allocated string
}

type rawCymruASN struct {
	ASN       int
	Country   string
	RIR       string
	Allocated string
	Name      string
}

var reASNNum = regexp.MustCompile(`(?i)\b(?:AS)?(\d{1,10})\b`)

func parseASNNumber(s string) int {
	m := reASNNum.FindStringSubmatch(s)
	if len(m) < 2 {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

func fetchIPAPI(ctx context.Context, client *http.Client, ip string) (*rawIPAPI, error) {
	u := fmt.Sprintf("http://ip-api.com/json/%s?fields=66846719", url.PathEscape(ip))
	var out rawIPAPI
	if _, err := netx.FetchJSON(ctx, client, u, nil, &out, 200); err != nil {
		return nil, err
	}
	if out.Status != "success" {
		return nil, fmt.Errorf("ip-api: %s", out.Message)
	}
	return &out, nil
}

func fetchIPWho(ctx context.Context, client *http.Client, ip string) (*rawIPWho, error) {
	u := fmt.Sprintf("https://ipwho.is/%s", url.PathEscape(ip))
	var out rawIPWho
	if _, err := netx.FetchJSON(ctx, client, u, nil, &out, 200); err != nil {
		return nil, err
	}
	if !out.Success {
		return nil, fmt.Errorf("ipwho.is request unsuccessful")
	}
	return &out, nil
}

func decodeStringOrObjName(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err == nil {
		if n, ok := obj["name"].(string); ok {
			if asn, ok2 := obj["asn"].(float64); ok2 {
				return fmt.Sprintf("AS%.0f %s", asn, n)
			}
			return strings.TrimSpace(n)
		}
		if org, ok := obj["org"].(string); ok {
			if asn, ok2 := obj["asn"].(float64); ok2 {
				return fmt.Sprintf("AS%.0f %s", asn, org)
			}
			return strings.TrimSpace(org)
		}
	}
	return ""
}

func fetchIPAPIIS(ctx context.Context, client *http.Client, ip string) (*rawIPAPIIS, error) {
	u := fmt.Sprintf("https://api.ipapi.is/?q=%s", url.QueryEscape(ip))
	var out rawIPAPIIS
	if _, err := netx.FetchJSON(ctx, client, u, nil, &out, 200); err != nil {
		return nil, err
	}
	out.CompanyStr = decodeStringOrObjName(out.Company)
	out.ASNStr = decodeStringOrObjName(out.ASN)
	return &out, nil
}

func fetchProxyCheck(ctx context.Context, client *http.Client, ip string) (*rawProxyCheckItem, error) {
	u := fmt.Sprintf("https://proxycheck.io/v2/%s?vpn=3&asn=1&risk=2&seen=1", url.PathEscape(ip))
	var rawMap map[string]json.RawMessage
	if _, err := netx.FetchJSON(ctx, client, u, nil, &rawMap, 200); err != nil {
		return nil, err
	}
	rawEntry, ok := rawMap[ip]
	if !ok {
		for k, v := range rawMap {
			if k != "status" && k != "message" && k != "query time" {
				rawEntry = v
				ok = true
				break
			}
		}
	}
	if !ok {
		return nil, fmt.Errorf("no IP block in proxycheck response")
	}
	var item rawProxyCheckItem
	if err := json.Unmarshal(rawEntry, &item); err != nil {
		return nil, err
	}
	return &item, nil
}

func fetchIPInfo(ctx context.Context, client *http.Client, ip string) (*rawIPInfo, error) {
	u := fmt.Sprintf("https://ipinfo.io/%s/json", url.PathEscape(ip))
	var out rawIPInfo
	if _, err := netx.FetchJSON(ctx, client, u, map[string]string{"User-Agent": netx.CurlUA}, &out, 200); err != nil {
		return nil, err
	}
	return &out, nil
}

func fetchFreeIPAPI(ctx context.Context, client *http.Client, ip string) (*rawFreeIPAPI, error) {
	u := fmt.Sprintf("https://freeipapi.com/api/json/%s", url.PathEscape(ip))
	var out rawFreeIPAPI
	if _, err := netx.FetchJSON(ctx, client, u, nil, &out, 200); err != nil {
		return nil, err
	}
	return &out, nil
}

func fetchMaxMindRIPE(ctx context.Context, client *http.Client, ip string) (*rawMaxMindRIPE, error) {
	u := fmt.Sprintf("https://stat.ripe.net/data/maxmind-geo-lite/data.json?resource=%s", url.QueryEscape(ip))
	var resp struct {
		Data struct {
			LocatedResources []struct {
				Resource  string `json:"resource"`
				Locations []struct {
					Country   string   `json:"country"`
					City      string   `json:"city"`
					Latitude  float64  `json:"latitude"`
					Longitude float64  `json:"longitude"`
					Resources []string `json:"resources"`
				} `json:"locations"`
			} `json:"located_resources"`
		} `json:"data"`
	}
	if _, err := netx.FetchJSON(ctx, client, u, nil, &resp, 200); err != nil {
		return nil, err
	}
	for _, lr := range resp.Data.LocatedResources {
		for _, loc := range lr.Locations {
			res := lr.Resource
			if len(loc.Resources) > 0 {
				res = loc.Resources[0]
			}
			return &rawMaxMindRIPE{
				Country:  strings.ToUpper(strings.TrimSpace(loc.Country)),
				City:     strings.TrimSpace(loc.City),
				Lat:      loc.Latitude,
				Lon:      loc.Longitude,
				Resource: res,
			}, nil
		}
	}
	return nil, fmt.Errorf("no MaxMind RIPE data")
}

func fetchRDAP(ctx context.Context, client *http.Client, ip string) (map[string]any, error) {
	u := fmt.Sprintf("https://rdap.org/ip/%s", url.PathEscape(ip))
	var out map[string]any
	if _, err := netx.FetchJSON(ctx, client, u, map[string]string{"Accept": "application/rdap+json, application/json"}, &out, 200); err != nil {
		return nil, err
	}
	return out, nil
}

func fetchRIPENetInfo(ctx context.Context, client *http.Client, ip string) (*rawRIPENetInfo, error) {
	u := fmt.Sprintf("https://stat.ripe.net/data/network-info/data.json?resource=%s", url.QueryEscape(ip))
	var resp struct {
		Data struct {
			ASNs   []string `json:"asns"`
			Prefix string   `json:"prefix"`
		} `json:"data"`
	}
	if _, err := netx.FetchJSON(ctx, client, u, nil, &resp, 200); err != nil {
		return nil, err
	}
	if resp.Data.Prefix == "" && len(resp.Data.ASNs) == 0 {
		return nil, fmt.Errorf("no BGP route in RIPEstat")
	}
	return &rawRIPENetInfo{
		Prefix: resp.Data.Prefix,
		ASNs:   resp.Data.ASNs,
	}, nil
}

func fetchRIPERPKI(ctx context.Context, client *http.Client, asn int, prefix string) (*rawRIPERPKI, error) {
	if asn <= 0 || prefix == "" {
		return nil, fmt.Errorf("no ASN/prefix for RPKI")
	}
	u := fmt.Sprintf("https://stat.ripe.net/data/rpki-validation/data.json?resource=%d&prefix=%s", asn, url.QueryEscape(prefix))
	var resp struct {
		Data struct {
			Status         string `json:"status"`
			Prefix         string `json:"prefix"`
			Resource       string `json:"resource"`
			ValidatingROAs []struct {
				Origin    string `json:"origin"`
				Prefix    string `json:"prefix"`
				Validity  string `json:"validity"`
				MaxLength int    `json:"max_length"`
			} `json:"validating_roas"`
		} `json:"data"`
	}
	if _, err := netx.FetchJSON(ctx, client, u, nil, &resp, 200); err != nil {
		return nil, err
	}
	out := &rawRIPERPKI{
		Status: resp.Data.Status,
		Prefix: resp.Data.Prefix,
		Origin: resp.Data.Resource,
	}
	if len(resp.Data.ValidatingROAs) > 0 {
		out.MaxLength = resp.Data.ValidatingROAs[0].MaxLength
	}
	return out, nil
}

func fetchRIPEAbuse(ctx context.Context, client *http.Client, ip string) (*rawRIPEAbuse, error) {
	u := fmt.Sprintf("https://stat.ripe.net/data/abuse-contact-finder/data.json?resource=%s", url.QueryEscape(ip))
	var resp struct {
		Data struct {
			AbuseContacts    []string `json:"abuse_contacts"`
			AuthoritativeRIR string   `json:"authoritative_rir"`
		} `json:"data"`
	}
	if _, err := netx.FetchJSON(ctx, client, u, nil, &resp, 200); err != nil {
		return nil, err
	}
	return &rawRIPEAbuse{
		Contacts: resp.Data.AbuseContacts,
		RIR:      strings.ToUpper(resp.Data.AuthoritativeRIR),
	}, nil
}

func fetchRIPENeighbours(ctx context.Context, client *http.Client, asn int) (*rawRIPENeighbours, error) {
	if asn <= 0 {
		return nil, fmt.Errorf("no ASN")
	}
	u := fmt.Sprintf("https://stat.ripe.net/data/asn-neighbours/data.json?resource=AS%d", asn)
	var resp struct {
		Data struct {
			NeighbourCounts struct {
				Left      int `json:"left"`
				Right     int `json:"right"`
				Unique    int `json:"unique"`
				Uncertain int `json:"uncertain"`
			} `json:"neighbour_counts"`
			Neighbours []struct {
				ASN     int    `json:"asn"`
				Type    string `json:"type"`
				Power   int    `json:"power"`
				V4Peers int    `json:"v4_peers"`
				V6Peers int    `json:"v6_peers"`
			} `json:"neighbours"`
		} `json:"data"`
	}
	if _, err := netx.FetchJSON(ctx, client, u, nil, &resp, 200); err != nil {
		return nil, err
	}
	var upstreams []BGPPeerASN
	for _, n := range resp.Data.Neighbours {
		if n.Type == "left" {
			upstreams = append(upstreams, BGPPeerASN{
				ASN:     n.ASN,
				Power:   n.Power,
				V4Peers: n.V4Peers,
				V6Peers: n.V6Peers,
			})
		}
	}
	sort.Slice(upstreams, func(i, j int) bool {
		return upstreams[i].Power > upstreams[j].Power
	})
	if len(upstreams) > 6 {
		upstreams = upstreams[:6]
	}
	return &rawRIPENeighbours{
		Neighbours: BGPNeighbours{
			TotalUnique:  resp.Data.NeighbourCounts.Unique,
			Upstreams:    resp.Data.NeighbourCounts.Left,
			Downstreams:  resp.Data.NeighbourCounts.Right,
			Uncertain:    resp.Data.NeighbourCounts.Uncertain,
			TopUpstreams: upstreams,
		},
	}, nil
}

func fetchCymruOrigin(ctx context.Context, client *http.Client, addr netip.Addr) (*rawCymruOrigin, error) {
	_, rev := netx.ReverseDNSName(addr)
	zone := "origin.asn.cymru.com"
	if addr.Is6() {
		zone = "origin6.asn.cymru.com"
	}
	res, err := netx.QueryDoH(ctx, client, rev+"."+zone, "TXT", nil)
	if err != nil || res == nil {
		return nil, fmt.Errorf("cymru origin unavailable")
	}
	for _, ans := range res.Answer {
		if ans.Type != 16 {
			continue
		}
		clean := strings.Trim(ans.Data, "\" ")
		parts := strings.Split(clean, "|")
		if len(parts) < 3 {
			continue
		}
		asnFields := strings.Fields(parts[0])
		asn := 0
		if len(asnFields) > 0 {
			asn, _ = strconv.Atoi(asnFields[0])
		}
		out := &rawCymruOrigin{
			ASN:       asn,
			BGPPrefix: strings.TrimSpace(parts[1]),
			Country:   strings.ToUpper(strings.TrimSpace(parts[2])),
		}
		if len(parts) >= 4 {
			out.RIR = strings.ToUpper(strings.TrimSpace(parts[3]))
		}
		if len(parts) >= 5 {
			out.Allocated = strings.TrimSpace(parts[4])
		}
		return out, nil
	}
	return nil, fmt.Errorf("no TXT record at cymru origin")
}

func fetchCymruASN(ctx context.Context, client *http.Client, asn int) (*rawCymruASN, error) {
	if asn <= 0 {
		return nil, fmt.Errorf("no ASN")
	}
	qname := fmt.Sprintf("AS%d.asn.cymru.com", asn)
	res, err := netx.QueryDoH(ctx, client, qname, "TXT", nil)
	if err != nil || res == nil {
		return nil, fmt.Errorf("cymru asn unavailable")
	}
	for _, ans := range res.Answer {
		if ans.Type != 16 {
			continue
		}
		clean := strings.Trim(ans.Data, "\" ")
		parts := strings.Split(clean, "|")
		if len(parts) < 5 {
			continue
		}
		return &rawCymruASN{
			ASN:       asn,
			Country:   strings.ToUpper(strings.TrimSpace(parts[1])),
			RIR:       strings.ToUpper(strings.TrimSpace(parts[2])),
			Allocated: strings.TrimSpace(parts[3]),
			Name:      strings.TrimSpace(parts[4]),
		}, nil
	}
	return nil, fmt.Errorf("no TXT record at cymru asn")
}

func fetchPeeringDB(ctx context.Context, client *http.Client, asn int) (*PeeringDBProfile, error) {
	if asn <= 0 {
		return nil, fmt.Errorf("no ASN")
	}
	u := fmt.Sprintf("https://www.peeringdb.com/api/net?asn=%d", asn)
	var resp struct {
		Data []struct {
			Name          string `json:"name"`
			AKA           string `json:"aka"`
			Website       string `json:"website"`
			LookingGlass  string `json:"looking_glass"`
			IRRASSet      string `json:"irr_as_set"`
			InfoType      string `json:"info_type"`
			InfoTraffic   string `json:"info_traffic"`
			InfoRatio     string `json:"info_ratio"`
			InfoScope     string `json:"info_scope"`
			InfoPrefixes4 int    `json:"info_prefixes4"`
			InfoPrefixes6 int    `json:"info_prefixes6"`
			IXCount       int    `json:"ix_count"`
			FacCount      int    `json:"fac_count"`
			Notes         string `json:"notes"`
		} `json:"data"`
	}
	if _, err := netx.FetchJSON(ctx, client, u, nil, &resp, 200); err != nil {
		return nil, err
	}
	if len(resp.Data) == 0 {
		return nil, fmt.Errorf("no PeeringDB record")
	}
	d := resp.Data[0]
	notes := strings.Join(strings.Fields(d.Notes), " ")
	if len([]rune(notes)) > 160 {
		r := []rune(notes)
		notes = string(r[:160]) + "…"
	}
	return &PeeringDBProfile{
		Name:          strings.TrimSpace(d.Name),
		AKA:           strings.TrimSpace(d.AKA),
		Website:       strings.TrimSpace(d.Website),
		InfoType:      strings.TrimSpace(d.InfoType),
		InfoTraffic:   strings.TrimSpace(d.InfoTraffic),
		InfoRatio:     strings.TrimSpace(d.InfoRatio),
		InfoScope:     strings.TrimSpace(d.InfoScope),
		IRRASSet:      strings.TrimSpace(d.IRRASSet),
		LookingGlass:  strings.TrimSpace(d.LookingGlass),
		PrefixesV4:    d.InfoPrefixes4,
		PrefixesV6:    d.InfoPrefixes6,
		IXCount:       d.IXCount,
		FacilityCount: d.FacCount,
		Notes:         notes,
	}, nil
}

type parsedRDAP struct {
	Handle       string
	Name         string
	Country      string
	Type         string
	StartAddress string
	EndAddress   string
	CIDRs        []string
	Registered   string
	LastChanged  string
	AbuseEmails  []string
}

func parseRDAPMap(m map[string]any) parsedRDAP {
	var out parsedRDAP
	if len(m) == 0 {
		return out
	}
	strVal := func(k string) string {
		if v, ok := m[k].(string); ok {
			return strings.TrimSpace(v)
		}
		return ""
	}
	out.Handle = strVal("handle")
	out.Name = strVal("name")
	out.Country = strings.ToUpper(strVal("country"))
	out.Type = strVal("type")
	out.StartAddress = strVal("startAddress")
	out.EndAddress = strVal("endAddress")

	if cidrs, ok := m["cidr0_cidrs"].([]any); ok {
		for _, item := range cidrs {
			obj, ok := item.(map[string]any)
			if !ok {
				continue
			}
			pref, _ := obj["v4prefix"].(string)
			if pref == "" {
				pref, _ = obj["v6prefix"].(string)
			}
			if length, ok := obj["length"].(float64); ok && pref != "" {
				out.CIDRs = append(out.CIDRs, fmt.Sprintf("%s/%.0f", pref, length))
			}
		}
	}

	if events, ok := m["events"].([]any); ok {
		for _, ev := range events {
			eObj, ok := ev.(map[string]any)
			if !ok {
				continue
			}
			act, _ := eObj["eventAction"].(string)
			dtStr, _ := eObj["eventDate"].(string)
			if len(dtStr) >= 10 {
				dtStr = dtStr[:10]
			}
			switch strings.ToLower(act) {
			case "registration":
				out.Registered = dtStr
			case "last changed":
				out.LastChanged = dtStr
			}
		}
	}

	seenEmails := map[string]bool{}
	var walkEntities func(any)
	walkEntities = func(v any) {
		arr, ok := v.([]any)
		if !ok {
			return
		}
		for _, rawEnt := range arr {
			ent, ok := rawEnt.(map[string]any)
			if !ok {
				continue
			}
			isAbuseRole := false
			if roles, ok := ent["roles"].([]any); ok {
				for _, r := range roles {
					if rs, ok := r.(string); ok && strings.EqualFold(rs, "abuse") {
						isAbuseRole = true
					}
				}
			}
			if vcard, ok := ent["vcardArray"].([]any); ok && len(vcard) >= 2 {
				if entries, ok := vcard[1].([]any); ok {
					for _, e := range entries {
						row, ok := e.([]any)
						if !ok || len(row) < 4 {
							continue
						}
						fieldName, _ := row[0].(string)
						if fieldName == "email" {
							em, _ := row[3].(string)
							em = strings.TrimSpace(em)
							lowEm := strings.ToLower(em)
							if em != "" && (isAbuseRole || strings.Contains(lowEm, "abuse")) && !seenEmails[lowEm] {
								seenEmails[lowEm] = true
								out.AbuseEmails = append(out.AbuseEmails, em)
							}
						}
					}
				}
			}
			walkEntities(ent["entities"])
		}
	}
	walkEntities(m["entities"])

	return out
}
