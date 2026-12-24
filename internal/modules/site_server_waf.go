package modules

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type serverBenchmark struct {
	Token      string
	Label      string
	MinVer     []int
	BranchHint string
}

var serverVersionBenchmarks = []serverBenchmark{
	{"nginx", "Nginx", []int{1, 26, 0}, "current branches 1.26+ / 1.27+"},
	{"openresty", "OpenResty (Nginx+Lua)", []int{1, 25, 3}, "current branches 1.25.3+"},
	{"angie", "Angie (Nginx fork)", []int{1, 6, 0}, "current branches 1.6+"},
	{"apache", "Apache HTTP Server", []int{2, 4, 59}, "current releases 2.4.59+"},
	{"litespeed", "LiteSpeed", []int{6, 0}, "LiteSpeed Web Server"},
	{"microsoft-iis", "Microsoft IIS", []int{10, 0}, "IIS 10.0+"},
	{"caddy", "Caddy", []int{2, 7}, "Caddy v2"},
	{"envoy", "Envoy Proxy", []int{1, 29}, "Cloud-Native Proxy"},
	{"tengine", "Tengine (Alibaba Nginx)", []int{2, 4}, "Tengine Web Server"},
	{"gunicorn", "Gunicorn (Python WSGI)", []int{21, 2}, "Python WSGI"},
	{"uvicorn", "Uvicorn (Python ASGI)", []int{0, 29}, "Python ASGI"},
}

func parseVersionTuple(verStr string) []int {
	nums := regexp.MustCompile(`\d+`).FindAllString(verStr, 3)
	out := make([]int, 0, len(nums))
	for _, n := range nums {
		if v, err := strconv.Atoi(n); err == nil {
			out = append(out, v)
		}
	}
	return out
}

func versionLessThan(a, b []int) bool {
	if len(a) == 0 {
		return false
	}
	maxLen := len(a)
	if len(b) > maxLen {
		maxLen = len(b)
	}
	for i := 0; i < maxLen; i++ {
		va, vb := 0, 0
		if i < len(a) {
			va = a[i]
		}
		if i < len(b) {
			vb = b[i]
		}
		if va != vb {
			return va < vb
		}
	}
	return false
}

func joinInts(nums []int) string {
	s := make([]string, len(nums))
	for i, v := range nums {
		s[i] = strconv.Itoa(v)
	}
	return strings.Join(s, ".")
}

var (
	reNginxETag  = regexp.MustCompile(`^([0-9a-f]{7,8})-([0-9a-f]{1,10})$`)
	reS3ETag     = regexp.MustCompile(`^[0-9a-fA-F]{32}(-\d+)?$`)
	reApacheETag = regexp.MustCompile(`^([0-9a-f]{1,9})-([0-9a-f]{12,15})$`)
)

func decodeETagForensics(etag string) string {
	etag = strings.TrimSpace(etag)
	if etag == "" {
		return ""
	}
	weak := strings.HasPrefix(etag, "W/")
	clean := etag
	if weak {
		clean = strings.TrimPrefix(clean, "W/")
	}
	clean = strings.Trim(clean, `"`)

	maxValidTS := time.Now().UTC().Unix() + 86400*30

	if m := reNginxETag.FindStringSubmatch(clean); len(m) == 3 {
		ts, err1 := strconv.ParseInt(m[1], 16, 64)
		size, err2 := strconv.ParseInt(m[2], 16, 64)
		if err1 == nil && err2 == nil && ts >= 946684800 && ts <= maxValidTS {
			dtStr := time.Unix(ts, 0).UTC().Format("2006-01-02 15:04:05 UTC")
			mode := "Strong ETag (direct Nginx static)"
			if weak {
				mode = "Weak ETag (Nginx compression/filtering)"
			}
			return fmt.Sprintf("Nginx signature (<mtime_hex>-<size_hex>): mtime %s, %d bytes (%s)", dtStr, size, mode)
		}
	}

	if reS3ETag.MatchString(clean) {
		part := ""
		if strings.Contains(clean, "-") {
			part = " (Multipart)"
		}
		return "MD5 Object Storage format (AWS S3 / MinIO / Ceph RGW" + part + ")"
	}

	if m := reApacheETag.FindStringSubmatch(clean); len(m) == 3 {
		size, err1 := strconv.ParseInt(m[1], 16, 64)
		usec, err2 := strconv.ParseInt(m[2], 16, 64)
		sec := usec / 1_000_000
		if err1 == nil && err2 == nil && sec >= 946684800 && sec <= maxValidTS {
			dtStr := time.Unix(sec, 0).UTC().Format("2006-01-02 15:04:05 UTC")
			return fmt.Sprintf("Apache HTTPD signature (<size>-<mtime_usec>): %d bytes, mtime %s", size, dtStr)
		}
	}

	mode := "Strong"
	if weak {
		mode = "Weak"
	}
	return fmt.Sprintf("Application ETag (%s): %s", mode, truncateStr(etag, 48))
}

var errorBannerRegexps = []*regexp.Regexp{
	regexp.MustCompile(`(?i)<center>\s*((?:nginx|openresty|angie|tengine)(?:/[0-9A-Za-z._\-]+)?(?:\s*\([^)]+\))?)\s*</center>`),
	regexp.MustCompile(`(?i)<address>\s*(Apache(?:/[0-9A-Za-z._\-]+)?\s*\([^)]+\)[^<]{0,60})</address>`),
	regexp.MustCompile(`(?i)<hr>\s*<center>\s*([A-Za-z0-9._\-/ ()]{3,60})\s*</center>`),
}

func extractErrorPageServerBanner(htmlText string) string {
	if htmlText == "" {
		return ""
	}
	if len(htmlText) > 20000 {
		htmlText = htmlText[:20000]
	}
	reWS := regexp.MustCompile(`\s+`)
	for _, pat := range errorBannerRegexps {
		if m := pat.FindStringSubmatch(htmlText); len(m) > 1 {
			return strings.TrimSpace(reWS.ReplaceAllString(m[1], " "))
		}
	}
	return ""
}

func AnalyzeServerForensics(headers map[string]string, hops []RedirectHop, auxBanners []string, error404Body string) ServerForensics {
	sf := ServerForensics{
		HopBanners:        []string{},
		CacheLayers:       []string{},
		ProxyGatewayHints: []string{},
	}
	lh := make(map[string]string, len(headers))
	for k, v := range headers {
		lh[strings.ToLower(k)] = strings.TrimSpace(v)
	}

	seenBanners := map[string]bool{}
	for _, hop := range hops {
		if hop.Server != "" {
			u, _ := url.Parse(hop.URL)
			scheme := "https"
			if u != nil && u.Scheme != "" {
				scheme = u.Scheme
			}
			entry := fmt.Sprintf("%s (%d): %s", scheme, hop.StatusCode, hop.Server)
			if !seenBanners[entry] {
				seenBanners[entry] = true
				sf.HopBanners = append(sf.HopBanners, entry)
			}
		}
	}
	for _, b := range auxBanners {
		if b != "" && !seenBanners[b] {
			seenBanners[b] = true
			sf.HopBanners = append(sf.HopBanners, b)
		}
	}

	sf.ErrorPageBanner = extractErrorPageServerBanner(error404Body)
	sf.PrimaryServer = lh["server"]

	var candidates []string
	if sf.PrimaryServer != "" {
		candidates = append(candidates, sf.PrimaryServer)
	}
	for _, h := range hops {
		if h.Server != "" {
			candidates = append(candidates, h.Server)
		}
	}
	if sf.ErrorPageBanner != "" {
		candidates = append(candidates, sf.ErrorPageBanner)
	}
	candidates = append(candidates, auxBanners...)

	for _, cand := range candidates {
		for _, bm := range serverVersionBenchmarks {
			re := regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(bm.Token) + `(?:/([0-9][0-9A-Za-z._\-]*))?(?:\s*\(([^)]+)\))?`)
			m := re.FindStringSubmatch(cand)
			if len(m) > 0 {
				ver, osDist := "", ""
				if len(m) > 1 {
					ver = m[1]
				}
				if len(m) > 2 {
					osDist = m[2]
				}
				if sf.ServerFamily == "" || (ver != "" && sf.ExactVersion == "") {
					sf.ServerFamily = bm.Label
					if osDist != "" {
						sf.ServerFamily += " (" + osDist + ")"
					}
					if ver != "" {
						sf.ExactVersion = ver
						vTup := parseVersionTuple(ver)
						if versionLessThan(vTup, bm.MinVer) {
							sf.VersionNote = fmt.Sprintf("branch %s older than %s (%s)", ver, joinInts(bm.MinVer), bm.BranchHint)
						} else {
							sf.VersionNote = fmt.Sprintf("current branch (%s)", bm.BranchHint)
						}
					} else {
						sf.VersionNote = "version hidden (server_tokens off)"
					}
				}
			}
		}
	}

	sf.ETagRaw = lh["etag"]
	sf.ETagAnalysis = decodeETagForensics(sf.ETagRaw)
	if sf.ServerFamily == "" && strings.Contains(sf.ETagAnalysis, "Nginx signature") {
		sf.ServerFamily = "Nginx (detected via ETag structure behind proxy)"
	}

	for _, ckHdr := range []string{"cf-cache-status", "x-cache", "x-cache-status", "x-fastcgi-cache", "x-proxy-cache", "x-varnish", "age", "x-drupal-cache"} {
		if val, ok := lh[ckHdr]; ok && val != "" {
			sf.CacheLayers = append(sf.CacheLayers, fmt.Sprintf("%s: %s", ckHdr, truncateStr(val, 48)))
		}
	}

	proxyHints := []struct {
		Header string
		Desc   string
	}{
		{"x-envoy-upstream-service-time", "Envoy / Istio Mesh"},
		{"x-kong-upstream-latency", "Kong API Gateway"},
		{"x-amzn-trace-id", "AWS ALB"},
		{"x-amzn-requestid", "AWS API Gateway"},
		{"x-amz-id-2", "AWS S3 / MinIO Storage"},
		{"x-goog-generation", "Google Cloud Storage"},
		{"x-azure-ref", "Azure Front Door"},
		{"x-backend-server", "Backend Upstream"},
		{"x-served-by", "Edge Cache Node"},
		{"via", "Proxy chain (Via)"},
	}
	for _, ph := range proxyHints {
		if val, ok := lh[ph.Header]; ok && val != "" {
			sf.ProxyGatewayHints = append(sf.ProxyGatewayHints, fmt.Sprintf("%s (%s: %s)", ph.Desc, ph.Header, truncateStr(val, 45)))
		}
	}

	return sf
}

type sigRule struct {
	Source  string
	Pattern *regexp.Regexp
}

type protectionSig struct {
	Provider string
	Role     string
	Rules    []sigRule
}

var protectionSignatures = []protectionSig{
	{"Cloudflare", "CDN / WAF / Anti-DDoS", []sigRule{{"header:cf-ray", regexp.MustCompile(`(?i).+`)}, {"header:cf-cache-status", regexp.MustCompile(`(?i).+`)}, {"header:server", regexp.MustCompile(`(?i)cloudflare`)}, {"cookie", regexp.MustCompile(`(?i)(__cf_bm|cf_clearance|_cfuvid)`)}, {"cname", regexp.MustCompile(`(?i)\.cdn\.cloudflare\.net`)}}},
	{"AWS CloudFront / WAF", "CDN / Edge WAF", []sigRule{{"header:x-amz-cf-id", regexp.MustCompile(`(?i).+`)}, {"header:x-amz-cf-pop", regexp.MustCompile(`(?i).+`)}, {"header:via", regexp.MustCompile(`(?i)cloudfront\.net`)}, {"header:x-amzn-waf-action", regexp.MustCompile(`(?i).+`)}, {"cname", regexp.MustCompile(`(?i)\.cloudfront\.net`)}}},
	{"Akamai", "CDN / Kona Site Defender", []sigRule{{"header:x-akamai-transformed", regexp.MustCompile(`(?i).+`)}, {"header:akamai-grn", regexp.MustCompile(`(?i).+`)}, {"header:server", regexp.MustCompile(`(?i)AkamaiGHost`)}, {"cookie", regexp.MustCompile(`(?i)(ak_bmsc|bm_sz)`)}, {"cname", regexp.MustCompile(`(?i)\.(akamaiedge\.net|edgesuite\.net|akamai\.net)`)}}},
	{"Fastly", "CDN / Next-Gen WAF", []sigRule{{"header:x-fastly-request-id", regexp.MustCompile(`(?i).+`)}, {"header:fastly-restarts", regexp.MustCompile(`(?i).+`)}, {"header:x-served-by", regexp.MustCompile(`(?i)cache-`)}, {"cname", regexp.MustCompile(`(?i)\.fastly\.net`)}}},
	{"Imperva (Incapsula)", "Cloud WAF / DDoS", []sigRule{{"header:x-cdn", regexp.MustCompile(`(?i)Imperva|Incapsula`)}, {"header:x-iinfo", regexp.MustCompile(`(?i).+`)}, {"cookie", regexp.MustCompile(`(?i)(visid_incap_|incap_ses_)`)}, {"cname", regexp.MustCompile(`(?i)\.incapdns\.net`)}}},
	{"DDoS-Guard", "Anti-DDoS / WAF", []sigRule{{"header:server", regexp.MustCompile(`(?i)ddos-guard`)}, {"cookie", regexp.MustCompile(`(?i)__ddg`)}}},
	{"Qrator Labs", "Anti-DDoS / WAF", []sigRule{{"header:server", regexp.MustCompile(`(?i)qrator`)}, {"cookie", regexp.MustCompile(`(?i)qrator_`)}}},
	{"Servicepipe", "Anti-DDoS / Bot Protection", []sigRule{{"cookie", regexp.MustCompile(`(?i)sp_lit`)}, {"header:x-servicepipe", regexp.MustCompile(`(?i).+`)}}},
	{"StormWall", "Anti-DDoS / WAF", []sigRule{{"header:x-stormwall-protection", regexp.MustCompile(`(?i).+`)}, {"cookie", regexp.MustCompile(`(?i)swp_token`)}}},
	{"Yandex SmartWebSecurity", "Cloud ALB / WAF", []sigRule{{"header:server", regexp.MustCompile(`(?i)^ycalb$`)}, {"header:x-yc-smartwebsecurity", regexp.MustCompile(`(?i).+`)}, {"cookie", regexp.MustCompile(`(?i)smart_captcha`)}}},
	{"Sucuri CloudProxy", "Cloud WAF", []sigRule{{"header:x-sucuri-id", regexp.MustCompile(`(?i).+`)}, {"header:x-sucuri-cache", regexp.MustCompile(`(?i).+`)}, {"header:server", regexp.MustCompile(`(?i)Sucuri/Cloudproxy`)}}},
	{"Vercel Edge", "Edge CDN / Platform", []sigRule{{"header:x-vercel-id", regexp.MustCompile(`(?i).+`)}, {"header:server", regexp.MustCompile(`(?i)^Vercel$`)}, {"cname", regexp.MustCompile(`(?i)vercel-dns\.com`)}}},
	{"Netlify Edge", "Edge CDN / Platform", []sigRule{{"header:x-nf-request-id", regexp.MustCompile(`(?i).+`)}, {"header:server", regexp.MustCompile(`(?i)^Netlify$`)}}},
	{"BunnyCDN", "CDN / Bunny Shield", []sigRule{{"header:server", regexp.MustCompile(`(?i)BunnyCDN`)}, {"header:cdn-pullzone", regexp.MustCompile(`(?i).+`)}, {"header:cdn-uid", regexp.MustCompile(`(?i).+`)}}},
	{"Gcore", "CDN / WAAP", []sigRule{{"header:x-id-fe", regexp.MustCompile(`(?i).+`)}, {"header:x-shard", regexp.MustCompile(`(?i).+`)}, {"cname", regexp.MustCompile(`(?i)\.gcdn\.co`)}}},
	{"Google Cloud Armor / GFE", "Edge Proxy", []sigRule{{"header:via", regexp.MustCompile(`(?i)google`)}, {"header:server", regexp.MustCompile(`(?i)^(gws|ESF|GSE|sffe)$`)}}},
}

func DetectPassiveProtection(headers map[string]string, setCookies, cnames []string, ipIntel []IpIntel) []ProtectionHit {
	found := []ProtectionHit{}
	lh := make(map[string]string, len(headers))
	for k, v := range headers {
		lh[strings.ToLower(k)] = v
	}
	cookieBlob := strings.Join(setCookies, " ; ")
	cnameBlob := strings.Join(cnames, " ")

	existing := map[string]bool{}
	for _, sig := range protectionSignatures {
		var evidence []string
		for _, r := range sig.Rules {
			if strings.HasPrefix(r.Source, "header:") {
				hname := strings.TrimPrefix(r.Source, "header:")
				if hval, ok := lh[hname]; ok && r.Pattern.MatchString(hval) {
					evidence = append(evidence, fmt.Sprintf("%s: %s", hname, truncateStr(hval, 44)))
				}
			} else if r.Source == "cookie" {
				if m := r.Pattern.FindString(cookieBlob); m != "" {
					evidence = append(evidence, "cookie: "+m)
				}
			} else if r.Source == "cname" {
				if m := r.Pattern.FindString(cnameBlob); m != "" {
					evidence = append(evidence, "CNAME: "+m)
				}
			}
		}
		if len(evidence) > 0 {
			if len(evidence) > 3 {
				evidence = evidence[:3]
			}
			found = append(found, ProtectionHit{
				Provider: sig.Provider,
				Role:     sig.Role,
				Evidence: strings.Join(evidence, ", "),
			})
			existing[strings.ToLower(sig.Provider)] = true
		}
	}

	asnMap := []struct {
		Needle string
		Label  string
	}{
		{"cloudflare", "Cloudflare"},
		{"akamai", "Akamai"},
		{"fastly", "Fastly"},
		{"incapsula", "Imperva (Incapsula)"},
		{"ddos-guard", "DDoS-Guard"},
		{"qrator", "Qrator Labs"},
		{"cloudfront", "AWS CloudFront"},
		{"stormwall", "StormWall"},
	}
	for _, intel := range ipIntel {
		blob := strings.ToLower(strings.Join([]string{intel.NetworkName, intel.Organization, intel.PTR}, " "))
		for _, item := range asnMap {
			if strings.Contains(blob, item.Needle) {
				already := false
				for ex := range existing {
					if strings.Contains(ex, item.Needle) {
						already = true
						break
					}
				}
				if !already {
					found = append(found, ProtectionHit{
						Provider: item.Label,
						Role:     "ASN / IP Network",
						Evidence: fmt.Sprintf("RDAP (%s)", intel.IP),
					})
					existing[strings.ToLower(item.Label)] = true
				}
			}
		}
	}
	return found
}

func DetectPassiveStack(headers map[string]string, setCookies []string, body string) []string {
	signals := []string{}
	seen := map[string]bool{}
	addSig := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			signals = append(signals, s)
		}
	}

	lh := make(map[string]string, len(headers))
	for k, v := range headers {
		lh[strings.ToLower(k)] = strings.TrimSpace(v)
	}

	for _, hk := range []struct {
		Key   string
		Label string
	}{
		{"x-powered-by", "Runtime (X-Powered-By)"},
		{"x-aspnet-version", "ASP.NET"},
		{"x-generator", "Generator (X-Generator)"},
		{"x-drupal-cache", "CMS: Drupal"},
		{"x-shopify-stage", "E-Commerce: Shopify"},
	} {
		if v := lh[hk.Key]; v != "" {
			addSig(fmt.Sprintf("%s: %s", hk.Label, truncateStr(v, 70)))
		}
	}

	cookieBlob := strings.Join(setCookies, " ; ")
	for _, ck := range []struct {
		Pat  *regexp.Regexp
		Desc string
	}{
		{regexp.MustCompile(`(?i)\bPHPSESSID=`), "Runtime: PHP (PHPSESSID)"},
		{regexp.MustCompile(`(?i)\blaravel_session=|\bXSRF-TOKEN=`), "Framework: Laravel"},
		{regexp.MustCompile(`(?i)\bcsrftoken=|\bsessionid=`), "Framework: Django"},
		{regexp.MustCompile(`(?i)\bJSESSIONID=`), "Runtime: Java / Servlet"},
		{regexp.MustCompile(`(?i)\bASP\.NET_SessionId=|\b\.AspNetCore\.`), "Runtime: ASP.NET Core"},
		{regexp.MustCompile(`(?i)\bconnect\.sid=`), "Runtime: Node.js / Express"},
		{regexp.MustCompile(`(?i)\b_rails_session=`), "Framework: Ruby on Rails"},
		{regexp.MustCompile(`(?i)\bBITRIX_SM_`), "CMS: 1C-Bitrix"},
		{regexp.MustCompile(`(?i)\bwordpress_|\bwp-settings-`), "CMS: WordPress"},
	} {
		if ck.Pat.MatchString(cookieBlob) {
			addSig(ck.Desc)
		}
	}

	if body != "" {
		snippet := body
		if len(snippet) > 200000 {
			snippet = snippet[:200000]
		}
		gen1 := regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']{1,90})["']`)
		gen2 := regexp.MustCompile(`(?i)<meta[^>]+content=["']([^"']{1,90})["'][^>]+name=["']generator["']`)
		if m := gen1.FindStringSubmatch(snippet); len(m) > 1 {
			addSig("Meta Generator: " + strings.TrimSpace(m[1]))
		} else if m := gen2.FindStringSubmatch(snippet); len(m) > 1 {
			addSig("Meta Generator: " + strings.TrimSpace(m[1]))
		}

		for _, bp := range []struct {
			Pat  *regexp.Regexp
			Desc string
		}{
			{regexp.MustCompile(`(?i)/_next/static/|__NEXT_DATA__`), "Frontend/SSR: Next.js"},
			{regexp.MustCompile(`(?i)/_nuxt/|window\.__NUXT__`), "Frontend/SSR: Nuxt"},
			{regexp.MustCompile(`(?i)data-sveltekit-|__sveltekit_`), "Frontend/SSR: SvelteKit"},
			{regexp.MustCompile(`(?i)window\.__remixContext`), "Frontend/SSR: Remix"},
			{regexp.MustCompile(`(?i)astro-island`), "Frontend: Astro"},
			{regexp.MustCompile(`(?i)\bng-version=["']([0-9.]+)`), "Frontend: Angular"},
			{regexp.MustCompile(`(?i)data-reactroot`), "UI: React"},
			{regexp.MustCompile(`(?i)data-v-[0-9a-f]{6,8}`), "UI: Vue.js"},
			{regexp.MustCompile(`(?i)/wp-content/|/wp-includes/`), "CMS: WordPress"},
			{regexp.MustCompile(`(?i)/bitrix/js/|/bitrix/templates/|BX\.setJSList`), "CMS: 1C-Bitrix"},
			{regexp.MustCompile(`(?i)Drupal\.settings|drupal-settings-json`), "CMS: Drupal"},
			{regexp.MustCompile(`(?i)cdn\.shopify\.com|Shopify\.theme`), "E-Commerce: Shopify"},
			{regexp.MustCompile(`(?i)static\.tildacdn\.com|tilda-blocks`), "Platform: Tilda"},
			{regexp.MustCompile(`(?i)assets\.website-files\.com|data-wf-site`), "Platform: Webflow"},
			{regexp.MustCompile(`(?i)jquery(?:\.min)?\.js(?:\?ver=([0-9.]+))?|jquery-([0-9]+\.[0-9]+\.[0-9]+)`), "JS Library: jQuery"},
		} {
			if m := bp.Pat.FindStringSubmatch(snippet); len(m) > 0 {
				ver := ""
				for _, g := range m[1:] {
					if g != "" {
						ver = g
						break
					}
				}
				if ver != "" {
					addSig(fmt.Sprintf("%s (v%s)", bp.Desc, ver))
				} else {
					addSig(bp.Desc)
				}
			}
		}

		wpThemes := uniqueSortedMatches(regexp.MustCompile(`/wp-content/themes/([a-zA-Z0-9._\-]+)/`).FindAllStringSubmatch(snippet, -1))
		if len(wpThemes) > 0 {
			if len(wpThemes) > 3 {
				wpThemes = wpThemes[:3]
			}
			addSig("WordPress theme: " + strings.Join(wpThemes, ", "))
		}
		wpPlugins := uniqueSortedMatches(regexp.MustCompile(`/wp-content/plugins/([a-zA-Z0-9._\-]+)/`).FindAllStringSubmatch(snippet, -1))
		if len(wpPlugins) > 0 {
			more := ""
			if len(wpPlugins) > 5 {
				more = fmt.Sprintf(" (+%d)", len(wpPlugins)-5)
				wpPlugins = wpPlugins[:5]
			}
			addSig("WordPress plugins: " + strings.Join(wpPlugins, ", ") + more)
		}
	}
	return signals
}

func uniqueSortedMatches(matches [][]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range matches {
		if len(m) > 1 && m[1] != "" && !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	sort.Strings(out)
	return out
}
