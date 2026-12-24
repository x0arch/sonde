package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

var dohTypeCodes = map[string]int{
	"A":      1,
	"NS":     2,
	"CNAME":  5,
	"SOA":    6,
	"PTR":    12,
	"MX":     15,
	"TXT":    16,
	"AAAA":   28,
	"DNSKEY": 48,
	"CAA":    257,
}

func reverseDNSName(ipStr string) (string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return "", err
	}
	if addr.Is4() {
		b := addr.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0]), nil
	}
	b := addr.As16()
	const hexDigits = "0123456789abcdef"
	var parts []string
	for i := 15; i >= 0; i-- {
		parts = append(parts, string(hexDigits[b[i]&0x0f]), string(hexDigits[b[i]>>4]))
	}
	return strings.Join(parts, ".") + ".ip6.arpa", nil
}

func dohResolve(ctx context.Context, client *http.Client, qname, rtype string) ([]string, bool) {
	rtype = strings.ToUpper(rtype)
	wantCode := dohTypeCodes[rtype]

	for _, ep := range dohEndpoints {
		u, err := url.Parse(ep)
		if err != nil {
			continue
		}
		q := u.Query()
		q.Set("name", qname)
		q.Set("type", rtype)
		u.RawQuery = q.Encode()

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			continue
		}
		req.Header.Set("Accept", "application/dns-json")
		req.Header.Set("User-Agent", anonUserAgent)

		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
		_ = resp.Body.Close()
		if resp.StatusCode != 200 {
			continue
		}

		var payload struct {
			Status int  `json:"Status"`
			AD     bool `json:"AD"`
			Answer []struct {
				Type int    `json:"type"`
				Data string `json:"data"`
			} `json:"Answer"`
		}
		if json.Unmarshal(body, &payload) != nil {
			continue
		}
		if payload.Status != 0 {
			return nil, payload.AD
		}
		var results []string
		seen := map[string]bool{}
		for _, ans := range payload.Answer {
			if wantCode != 0 && ans.Type != wantCode {
				continue
			}
			val := strings.TrimSpace(ans.Data)
			if val != "" && !seen[val] {
				seen[val] = true
				results = append(results, val)
			}
		}
		return results, payload.AD
	}
	return nil, false
}

func AuditDNS(ctx context.Context, hostname, baseDom string, proxy *ProxyConfig, timeout time.Duration) DnsReport {
	rep := DnsReport{
		Records:     make(map[string][]string),
		PTR:         make(map[string]string),
		SPFStatus:   "FAIL",
		DMARCStatus: "FAIL",
		CAA:         []string{},
	}

	t := timeout
	if t > 6*time.Second {
		t = 6 * time.Second
	}
	client := NewHTTPClient(proxy, t, false, true)
	defer client.CloseIdleConnections()

	if isIPLiteral(hostname) {
		key := "A"
		if strings.Contains(hostname, ":") {
			key = "AAAA"
		}
		rep.Records[key] = []string{hostname}
		if rev, err := reverseDNSName(hostname); err == nil {
			ptrs, _ := dohResolve(ctx, client, rev, "PTR")
			if len(ptrs) > 0 {
				rep.PTR[hostname] = strings.TrimSuffix(ptrs[0], ".")
			}
		}
		return rep
	}

	rtypes := []string{"A", "AAAA", "CNAME", "NS", "MX", "TXT", "CAA", "SOA", "DNSKEY"}
	type resItem struct {
		rt   string
		vals []string
		ad   bool
	}
	ch := make(chan resItem, len(rtypes))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 5)

	for _, rt := range rtypes {
		wg.Add(1)
		go func(rtype string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			vals, ad := dohResolve(ctx, client, hostname, rtype)
			ch <- resItem{rt: rtype, vals: vals, ad: ad}
		}(rt)
	}
	wg.Wait()
	close(ch)

	for item := range ch {
		if (item.rt == "A" || item.rt == "AAAA" || item.rt == "SOA") && item.ad {
			rep.DNSSECValidated = true
		}
		if item.rt == "DNSKEY" {
			if len(item.vals) > 0 {
				rep.DNSSECKeys = true
			}
			continue
		}
		if len(item.vals) > 0 {
			rep.Records[item.rt] = item.vals
		}
	}

	if len(rep.Records["CAA"]) == 0 && baseDom != hostname {
		if caaBase, _ := dohResolve(ctx, client, baseDom, "CAA"); len(caaBase) > 0 {
			rep.Records["CAA"] = caaBase
		}
	}
	if caa, ok := rep.Records["CAA"]; ok {
		rep.CAA = caa
	}

	if !rep.DNSSECKeys && baseDom != hostname {
		dkeys, ad := dohResolve(ctx, client, baseDom, "DNSKEY")
		if len(dkeys) > 0 {
			rep.DNSSECKeys = true
		}
		if ad {
			rep.DNSSECValidated = true
		}
	}

	txtPool := append([]string{}, rep.Records["TXT"]...)
	if baseDom != hostname {
		baseTxt, _ := dohResolve(ctx, client, baseDom, "TXT")
		txtPool = append(txtPool, baseTxt...)
	}
	for _, item := range txtPool {
		cleaned := strings.Trim(strings.ReplaceAll(item, `" "`, ""), `"`)
		if strings.HasPrefix(strings.ToLower(cleaned), "v=spf1") {
			rep.SPF = cleaned
			switch {
			case strings.Contains(cleaned, "-all"):
				rep.SPFStatus = "OK"
			case strings.Contains(cleaned, "~all"):
				rep.SPFStatus = "WARN"
			case strings.Contains(cleaned, "+all") || strings.Contains(cleaned, "?all"):
				rep.SPFStatus = "FAIL"
			default:
				rep.SPFStatus = "WARN"
			}
			break
		}
	}

	dmarcTxts, _ := dohResolve(ctx, client, "_dmarc."+hostname, "TXT")
	if len(dmarcTxts) == 0 && baseDom != hostname {
		dmarcTxts, _ = dohResolve(ctx, client, "_dmarc."+baseDom, "TXT")
	}
	rePolicy := regexp.MustCompile(`(?i)\bp\s*=\s*([a-zA-Z]+)`)
	for _, item := range dmarcTxts {
		cleaned := strings.Trim(strings.ReplaceAll(item, `" "`, ""), `"`)
		if strings.HasPrefix(strings.ToLower(cleaned), "v=dmarc1") {
			rep.DMARC = cleaned
			policy := "none"
			if m := rePolicy.FindStringSubmatch(cleaned); len(m) > 1 {
				policy = strings.ToLower(m[1])
			}
			if policy == "reject" || policy == "quarantine" {
				rep.DMARCStatus = "OK"
			} else {
				rep.DMARCStatus = "WARN"
			}
			break
		}
	}

	var ips []string
	seenIP := map[string]bool{}
	for _, ip := range append(append([]string{}, rep.Records["A"]...), rep.Records["AAAA"]...) {
		if !seenIP[ip] {
			seenIP[ip] = true
			ips = append(ips, ip)
		}
	}
	if len(ips) > 5 {
		ips = ips[:5]
	}
	for _, ip := range ips {
		rev, err := reverseDNSName(ip)
		if err != nil {
			continue
		}
		if ptrs, _ := dohResolve(ctx, client, rev, "PTR"); len(ptrs) > 0 {
			rep.PTR[ip] = strings.TrimSuffix(ptrs[0], ".")
		}
	}
	return rep
}

// ---------------------------------------------------------------------------
// RDAP reconnaissance of IP subnets and autonomous organizations
// ---------------------------------------------------------------------------

func extractVCardOrg(entities []any) string {
	var names []string
	seen := map[string]bool{}

	var walk func(ents []any)
	walk = func(ents []any) {
		for _, rawEnt := range ents {
			ent, ok := rawEnt.(map[string]any)
			if !ok {
				continue
			}
			if vc, ok := ent["vcardArray"].([]any); ok && len(vc) == 2 {
				if props, ok := vc[1].([]any); ok {
					for _, rawProp := range props {
						prop, ok := rawProp.([]any)
						if !ok || len(prop) < 4 {
							continue
						}
						pName, _ := prop[0].(string)
						if pName == "fn" || pName == "org" {
							val := strings.TrimSpace(fmt.Sprint(prop[3]))
							if val != "" && !seen[val] {
								seen[val] = true
								names = append(names, val)
							}
						}
					}
				}
			}
			if sub, ok := ent["entities"].([]any); ok {
				walk(sub)
			}
		}
	}
	walk(entities)
	if len(names) == 0 {
		return ""
	}
	if len(names) > 2 {
		names = names[:2]
	}
	return strings.Join(names, " / ")
}

func lookupRDAPSingle(ctx context.Context, client *http.Client, ip, ptr string) IpIntel {
	ver := 4
	if strings.Contains(ip, ":") {
		ver = 6
	}
	intel := IpIntel{IP: ip, Version: ver, PTR: ptr}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://rdap.org/ip/"+url.PathEscape(ip), nil)
	if err != nil {
		return intel
	}
	req.Header.Set("User-Agent", anonUserAgent)
	req.Header.Set("Accept", "application/rdap+json,application/json")

	resp, err := client.Do(req)
	if err != nil {
		return intel
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 131072))
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		return intel
	}

	var data map[string]any
	if json.Unmarshal(body, &data) != nil {
		return intel
	}
	if v, ok := data["name"].(string); ok {
		intel.NetworkName = v
	}
	if v, ok := data["handle"].(string); ok {
		intel.Handle = v
	}
	if v, ok := data["country"].(string); ok {
		intel.Country = v
	}
	if cidrs, ok := data["cidr0_cidrs"].([]any); ok && len(cidrs) > 0 {
		if c0, ok := cidrs[0].(map[string]any); ok {
			pref, _ := c0["v4prefix"].(string)
			if pref == "" {
				pref, _ = c0["v6prefix"].(string)
			}
			if pref != "" && c0["length"] != nil {
				intel.CIDR = fmt.Sprintf("%s/%v", pref, c0["length"])
			}
		}
	} else {
		sAddr, _ := data["startAddress"].(string)
		eAddr, _ := data["endAddress"].(string)
		if sAddr != "" && eAddr != "" {
			intel.CIDR = sAddr + " - " + eAddr
		}
	}
	if ents, ok := data["entities"].([]any); ok {
		intel.Organization = extractVCardOrg(ents)
	}
	return intel
}

func AuditIPs(ctx context.Context, dnsRep DnsReport, proxy *ProxyConfig, timeout time.Duration) []IpIntel {
	var ips []string
	seen := map[string]bool{}
	for _, ip := range append(append([]string{}, dnsRep.Records["A"]...), dnsRep.Records["AAAA"]...) {
		if !seen[ip] {
			seen[ip] = true
			ips = append(ips, ip)
		}
	}
	if len(ips) == 0 {
		return []IpIntel{}
	}
	if len(ips) > 4 {
		ips = ips[:4]
	}

	t := timeout
	if t > 6*time.Second {
		t = 6 * time.Second
	}
	client := NewHTTPClient(proxy, t, false, true)
	defer client.CloseIdleConnections()

	out := make([]IpIntel, len(ips))
	var wg sync.WaitGroup
	for i, ip := range ips {
		wg.Add(1)
		go func(idx int, addr string) {
			defer wg.Done()
			out[idx] = lookupRDAPSingle(ctx, client, addr, dnsRep.PTR[addr])
		}(i, ip)
	}
	wg.Wait()
	return out
}
